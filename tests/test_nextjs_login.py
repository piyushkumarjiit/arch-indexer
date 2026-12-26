"""Login status of Next.js handlers: the handler is read as an anonymous caller."""
# ruff: noqa: E501

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

PKG = '{"dependencies": {"next": "15.0.0", "next-auth": "4.0.0"}}'
AUTH = """import { getServerSession } from "next-auth";
export const getSession = () => getServerSession({});
export function unauthorized() { return Response.json({ error: "no" }, { status: 401 }); }
export async function parseRequest(request, schema, options) {
  let error; let auth = null;
  if (schema) {
    const result = schema.safeParse(request.method === "GET" ? {} : await request.json());
    if (!result.success) error = () => Response.json({}, { status: 400 });
  }
  if (!options?.skipAuth && !error) {
    auth = await getSession();
    if (!auth) error = () => unauthorized();
  }
  return { auth, error };
}
export function withAuth(handler) {
  return async (req, ctx) => {
    const session = await getSession();
    if (!session) return unauthorized();
    return handler(req, ctx);
  };
}
export function withLog(handler) { return async (req, ctx) => handler(req, ctx); }
"""
HEAD = (
    'import { getServerSession } from "next-auth";\n'
    'import { NextResponse } from "next/server";\n'
    'import { getSession, parseRequest, withAuth, withLog } from "../../../lib/auth";\n'
    'import { db } from "../../../lib/db";\n'
)


def _routes(repo: Path, file: str, cache_name: str = ".cache") -> list[dict[str, Any]]:
    cache = repo.parent / f"{repo.name}{cache_name}"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    found = con.execute("SELECT * FROM entrypoints WHERE kind = 'http' AND file_path = ?", (file,))
    return [{**dict(r), "auth_status": resolve_route_auth_status(dict(r))} for r in found]


def _status(tmp_path: Path, body: str, name: str = "app/api/x/route.ts") -> str:
    files = {"package.json": PKG, "lib/auth.ts": AUTH, "lib/db.ts": "export const db = make();"}
    for rel, text in {**files, name: HEAD + body}.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    rows = _routes(tmp_path, name)
    assert len(rows) == 1
    return str(rows[0]["auth_status"])


PROTECTED = {
    "session_null": "const s = await getServerSession({}); if (!s) return new Response(null, { status: 401 });",
    "session_user": "const s = await getSession(); if (!s?.user?.id) return NextResponse.json({}, { status: 403 });",
    "wrapper_returns_error": "const { auth, error } = await parseRequest(req, db.schema); if (error) return error();",
    "try_catch": "try { const s = await getSession(); if (!s) throw new Error('x'); } catch { return new Response('', { status: 401 }); }",
    "bearer": "if (req.headers.get('authorization') !== `Bearer ${process.env.KEY}`) return new Response('', { status: 401 });",
}
NOT_PROTECTED = {
    "no_guard": "",
    "skip_auth": "const { error } = await parseRequest(req, db.schema, { skipAuth: true }); if (error) return error();",
    "session_read_only": "const s = await getSession(); if (!s) console.log('anonymous');",
    "guard_after_answer": "if (req.method) return Response.json({ ok: 1 }); if (!(await getSession())) return new Response('', { status: 401 });",
    "login_endpoint": "const { email } = await req.json(); const u = await db.find(email); if (!u) return new Response('', { status: 401 });",
    "only_when_setting": "if (process.env.PRIVATE === '1') { if (!(await getSession())) return new Response('', { status: 401 }); }",
    "one_branch": "const { a } = await req.json(); if (a === 'del') { if (!(await getSession())) return new Response('', { status: 401 }); }",
    "error_is_200": "if (!(await getSession())) return Response.json({ user: null });",
    "error_dropped": "const { error } = await parseRequest(req, db.schema); if (error) error();",
    "inverted": "if (await getSession()) return new Response('', { status: 401 });",
    "rate_limit": "const ok = await db.limit(req.headers.get('x-forwarded-for')); if (!ok) return new Response('', { status: 429 });",
    "caught_and_ignored": "try { if (!(await getSession())) throw new Error('401'); } catch (e) { console.log(e); }",
    "not_awaited": "const s = getServerSession({}).catch(() => ({ guest: true })); if (!s) return new Response('', { status: 401 });",
    "finally_answers": "try { if (!(await getSession())) return new Response('', { status: 401 }); } finally { return Response.json({ ok: 1 }); }",
}


@pytest.mark.parametrize("case", PROTECTED)
def test_handler_that_refuses_strangers_is_protected(tmp_path: Path, case: str) -> None:
    body = f"export async function GET(req) {{ {PROTECTED[case]} return Response.json(await db.all()); }}"
    assert _status(tmp_path, body) == "protected"


@pytest.mark.parametrize("case", NOT_PROTECTED)
def test_handler_a_stranger_can_reach_is_not_protected(tmp_path: Path, case: str) -> None:
    body = f"export async function GET(req) {{ {NOT_PROTECTED[case]} return Response.json(await db.all()); }}"
    assert _status(tmp_path, body) in {"not_determined", "optional"}


def test_wrapped_handlers(tmp_path: Path) -> None:
    body = "export const GET = {}(async (req) => Response.json(await db.all()));"
    assert _status(tmp_path / "a", body.format("withAuth")) == "protected"
    assert _status(tmp_path / "b", body.format("withLog")) == "not_determined"


def test_pages_handler_needs_a_guard_on_every_method(tmp_path: Path) -> None:
    guard = "if (!(await getSession())) return res.status(401).end();"
    post = f"if (req.method === 'POST') {{ {guard} return res.status(200).json({{}}); }}"
    get = "if (req.method === 'GET') { %s return res.status(200).json({}); }"
    both = "export default async function h(req, res) { " + post + get + " res.status(405).end(); }"
    name = "pages/api/a/x.ts"
    assert _status(tmp_path / "a", both % guard, name) == "protected"
    assert _status(tmp_path / "b", both % "", name) == "not_determined"


def test_editing_only_the_guard_file_equals_a_full_index(tmp_path: Path) -> None:
    body = "export const GET = withAuth(async (req) => Response.json(await db.all()));"
    assert _status(tmp_path, body) == "protected"
    lib = tmp_path / "lib/auth.ts"
    lib.write_text(lib.read_text().replace("if (!session) return unauthorized();", ""))
    [row] = _routes(tmp_path, "app/api/x/route.ts")
    [full] = _routes(tmp_path, "app/api/x/route.ts", ".fresh")
    assert row["auth_status"] == full["auth_status"] != "protected"


@pytest.mark.parametrize(
    ("name", "body"),
    [
        (
            "app/api/x/route.ts",
            'import jwt from "jsonwebtoken";\n'
            "export async function POST(req) {\n"
            "  try {\n"
            "    const { token } = await req.json();\n"
            '    jwt.verify(token, "s");\n'
            "    return Response.json({ ok: 1 });\n"
            "  } catch { return Response.json({}, { status: 401 }); }\n"
            "}\n",
        ),
        (
            "app/api/x/route.ts",
            'import jwt from "jsonwebtoken";\n'
            "export async function GET(req) {\n"
            "  try {\n"
            "    const c = req.cookies.get(process.env.COOKIE_NAME);\n"
            '    jwt.verify(c?.value, "s");\n'
            "    return Response.json({ ok: 1 });\n"
            "  } catch { return Response.json({}, { status: 401 }); }\n"
            "}\n",
        ),
        (
            "pages/api/x.ts",
            'import jwt from "jsonwebtoken";\n'
            "export default async function h(req, res) {\n"
            "  try {\n"
            '    jwt.verify(req.cookies.captcha_token, "s");\n'
            "    return res.status(200).json({ ok: 1 });\n"
            "  } catch { return res.status(401).json({}); }\n"
            "}\n",
        ),
        (
            "pages/api/x.ts",
            'import jwt from "jsonwebtoken";\n'
            "export default async function h(req, res) {\n"
            "  try {\n"
            '    jwt.verify(req.cookies[process.env.COOKIE_NAME], "s");\n'
            "    return res.status(200).json({ ok: 1 });\n"
            "  } catch { return res.status(401).json({}); }\n"
            "}\n",
        ),
    ],
)
def test_non_login_token_sources_are_not_protected(
    tmp_path: Path, name: str, body: str
) -> None:
    assert _status(tmp_path, body, name) != "protected"


def test_opaque_helper_after_session_read_is_not_determined(tmp_path: Path) -> None:
    (tmp_path / "lib").mkdir(parents=True, exist_ok=True)
    body = (
        "async function guard() {\n"
        "  const s = await getServerSession({});\n"
        "  switch (s?.role) { case 'admin': return true; default: return false; }\n"
        "}\n"
        "export async function GET() { await guard(); return Response.json(await db.all()); }\n"
    )
    assert _status(tmp_path, body) == "not_determined"


@pytest.mark.parametrize(
    ("name", "body"),
    [
        (
            "app/api/x/route.ts",
            "export async function GET() {\n"
            "  const s = await getServerSession({});\n"
            "  if (!s) return Response.json({}, { status: db.code });\n"
            "  return Response.json(await db.all());\n"
            "}\n",
        ),
        (
            "app/api/x/route.ts",
            "export async function GET() {\n"
            "  const s = await getServerSession({});\n"
            "  if (!s) return Response.json({}, db.init);\n"
            "  return Response.json(await db.all());\n"
            "}\n",
        ),
        (
            "app/api/x/route.ts",
            "export async function GET() {\n"
            "  const s = await getServerSession({});\n"
            "  if (!s) return new Response(null, { ...db.init });\n"
            "  return Response.json(await db.all());\n"
            "}\n",
        ),
        (
            "pages/api/x.ts",
            "export default async function h(req, res) {\n"
            "  const s = await getServerSession({});\n"
            "  if (!s) return res.status(db.code).json({});\n"
            "  return res.status(200).json(await db.all());\n"
            "}\n",
        ),
    ],
)
def test_unknown_status_code_in_refusal_is_not_determined(
    tmp_path: Path, name: str, body: str
) -> None:
    assert _status(tmp_path, body, name) == "not_determined"
