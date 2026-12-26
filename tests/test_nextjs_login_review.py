"""Next.js handlers: the cases from the code review, and others of the same kind."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

LIB = """import { getServerSession } from "next-auth";
export const CAPTCHA_COOKIE = "captcha_token";
export async function readRole() {
  const s = await getServerSession();
  switch (s?.role) { case "admin": return 1; }
  if (!s) throw new Error("Unauthorized");
}
export async function needUser() {
  const s = await getServerSession();
  if (!s) throw new Error("Unauthorized");
  return s;
}
export async function isSignedIn() { return !!(await getServerSession()); }
"""
HEAD = """import { getServerSession } from "next-auth";
import { redirect } from "next/navigation";
import { NextResponse } from "next/server";
import jwt from "jsonwebtoken";
import { jwtVerify } from "jose";
import { parse } from "cookie";
import getRawBody from "raw-body";
import { errInit, CODE, onDone, getPost } from "some-lib";
import { CAPTCHA_COOKIE, readRole, needUser, isSignedIn } from "../../../lib/helper";
"""
FILES = {"package.json": '{"dependencies": {"next": "15.0.0", "next-auth": "4.0.0"}}'}
APP, PAGES = "app/api/x/route.ts", "pages/api/a/x.ts"
NO = 'return new Response("no", { status: 401 });'
PAGES_NO = 'return res.status(401).json({ error: "no" });'
S = "const s = await getServerSession(); "
AUTH = 'req.headers.get("authorization")'


def _status(tmp_path: Path, body: str, name: str = APP) -> str:
    text = f"export async function GET(req) {{ {body} return Response.json({{ ok: true }}); }}"
    if name == PAGES:
        text = f"export default async function h(req, res) {{ {body} res.json({{ ok: true }}); }}"
    for rel, src in {**FILES, "lib/helper.ts": LIB, name: HEAD + text}.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(src)
    cache = tmp_path.parent / f"{tmp_path.name}.cache"
    run_index(tmp_path, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    [row] = con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")
    return str(resolve_route_auth_status(dict(row)))


def _checked(token: str, no: str = NO) -> str:
    """Read the token first, then refuse when it does not verify."""
    return f"const t = {token}; try {{ jwt.verify(t, process.env.SECRET); }} catch {{ {no} }}"


# What the request carries, but not a login.
OTHER_TOKENS = {
    "json": "(await req.json()).token",
    "text": "await req.text()",
    "form": '(await req.formData()).get("token")',
    "buffer": "Buffer.from(await req.arrayBuffer()).toString()",
    "cloned_request": "(await req.clone().json()).token",
    "body_read_by_a_library": "await getRawBody(req)",
    "library_given_the_request": "(await parse(req)).token",
    "query": 'new URL(req.url).searchParams.get("token")',
    "cookie_named_by_a_setting": "req.cookies.get(process.env.NAME)?.value",
    "cookie_name_built": "req.cookies.get(`${process.env.P}_captcha`)?.value",
    "all_cookies": 'req.cookies.getAll().find((c) => c.name === "captcha")?.value',
    "all_cookies_of_a_name": 'req.cookies.getAll("captcha_token")[0]?.value',
    "cookie_header": 'req.headers.get("cookie")',
    "parsed_cookie_header": 'parse(req.headers.get("cookie")).captcha_token',
    "header_or_body": f"pick({AUTH}, (await req.json()).token)",
    "header_or_body_in_a_list": f"[{AUTH}, (await req.json()).token].find(Boolean)",
    "header_and_body_merged": f"Object.assign({{ token: {AUTH} }}, await req.json()).token",
    "header_and_body_joined": f"`${{(await req.json()).token}}.${{{AUTH}}}`",
    "cookie_or_body": 'pick(req.cookies.get("token"), (await req.json()).token)',
}
OTHER_PAGES_TOKENS = {
    "captcha_cookie": "req.cookies.captcha_token",
    "cookie_named_by_a_setting": "req.cookies[process.env.NAME]",
    "cookie_named_by_a_constant": "req.cookies[CAPTCHA_COOKIE]",
    "any_cookie": "Object.values(req.cookies)[0]",
    "parsed_cookie_header": "parse(req.headers.cookie).captcha_token",
    "session_captcha": "req.session.captcha",
    "session_field_named_by_a_setting": "req.session[process.env.NAME]",
}
NOT_PROTECTED = {
    "verify_with_a_callback": "let user = null; try {"
    f" jwt.verify({AUTH}, process.env.S, (e, u) => {{ user = u; }}); }} catch {{ {NO} }}",
    "verify_with_a_named_callback": f"try {{ jwt.verify({AUTH}, process.env.S, onDone); }}"
    f" catch {{ {NO} }}",
    "verify_error_dropped": f"try {{ await jwtVerify({AUTH}, process.env.S).catch(() => null); }}"
    f" catch {{ {NO} }}",
    "verify_not_awaited": f"try {{ jwtVerify({AUTH}, process.env.S); }} catch {{ {NO} }}",
    "helper_error_dropped": "const s = await needUser().catch(() => null);",
    "helper_not_awaited": "void needUser();",
    "helper_promise_is_never_empty": f"if (!isSignedIn()) {NO}",
    "status_in_the_body": S + "if (!s) return Response.json({ status: 401 });",
    "status_code_in_the_body": S + "if (!s) return NextResponse.json({ statusCode: 403 });",
    "body_status_beside_other_options": S
    + 'if (!s) return Response.json({ status: 401 }, { headers: { a: "b" } });',
    "body_status_beside_the_real_one": S
    + "if (!s) return Response.json({ status: 401 }, { status: 200 });",
    "failed_status_in_the_body": "if (process.env.OPEN) return Response.json({ status: 500 });"
    f" {S} if (!s) {NO}",
    "status_code_is_no_option": S + "if (!s) return Response.json({}, { statusCode: 401 });",
    "redirect_with_a_login_word_in_the_query": 'if (process.env.OLD) redirect("/docs?ref=login");'
    f" {S} if (!s) {NO}",
    "public_page_looked_up_with_the_viewer": S
    + "const id = new URL(req.url).searchParams.get('id');"
    f" const post = await getPost(id, s?.user?.id); if (!post) {NO}",
    "page_from_the_path_looked_up_with_the_viewer": S
    + f"const p = await getPost({{ id: req.nextUrl.pathname, by: s?.user?.id }}); if (!p) {NO}",
    "invite_looked_up_with_the_viewer": S
    + "const { token } = await req.json(); const p = await getPost({ token, by: s?.user?.id });"
    f" if (!p) {NO}",
    "loop_variable": "let u = await getServerSession();"
    f" for (u of (await req.json()).users) {{ console.log(u); }} if (!u) {NO}",
}
PAGES_NOT_PROTECTED = {
    "computed_cookie_name": "const { [process.env.NAME]: t } = req.cookies;"
    f" try {{ jwt.verify(t, process.env.S); }} catch {{ {PAGES_NO} }}",
    "computed_header_name": "const { [process.env.TOKEN_HEADER]: t } = req.headers;"
    f" try {{ jwt.verify(t, process.env.S); }} catch {{ {PAGES_NO} }}",
    "status_in_the_body": S + "if (!s) return res.status(200).json({ status: 401 });",
}
NOT_DETERMINED = {
    "unreadable_guard": "await readRole();",
    "imported_status": S + "if (!s) return Response.json({}, { status: CODE });",
    "imported_options": S + "if (!s) return Response.json({}, errInit);",
    "spread_options": S + "if (!s) return Response.json({ status: 200 }, { ...errInit });",
    "redirect_by_status": S + "if (!s) return new Response(null, { status: 302 });",
}
PAGES_NOT_DETERMINED = {
    "imported_status": S + "if (!s) return res.status(CODE).json({});",
    "redirect_by_status": S + 'if (!s) return res.status(302).setHeader("Location", "/a").end();',
}
OPTIONAL = {
    "text_status_in_the_body": S + 'if (!s) return Response.json({ status: "guest" });',
    "helper_error_dropped": "const s = await needUser().catch(() => null);",
}
PROTECTED = {
    "text_status_in_the_body": S
    + 'if (!s) return Response.json({ status: "error" }, { status: 401 });',
    "status_after_a_spread": S + "if (!s) return Response.json({}, { ...errInit, status: 401 });",
    "body_then_guard": f"const b = await req.json(); {S} if (!s) {NO}",
    "login_page_with_a_query": S + 'if (!s) redirect("/login?next=/docs");',
    "cookie": _checked('req.cookies.get("token")?.value'),
    "async_check": f"try {{ await jwtVerify({AUTH}, process.env.S); }} catch {{ {NO} }}",
    "async_check_error_becomes_null": f"const p = await jwtVerify({AUTH}, process.env.S)"
    f".catch(() => null); if (!p) {NO}",
    "token_from_a_split_header": f"const t = {AUTH}?.split(' ')?.[1]; let u = null;"
    " try { u = jwt.verify(getPost(t, process.env.S), process.env.S); } catch { u = null; }"
    f" if (!u) {NO}",
    "login_looked_up_with_a_setting": f"const u = await getPost({AUTH}, process.env.SECRET);"
    f" if (!u) {NO}",
    "helper": "await needUser();",
    "helper_error_becomes_null": f"const s = await needUser().catch(() => null); if (!s) {NO}",
    "helper_answer": f"if (!(await isSignedIn())) {NO}",
}
PAGES_PROTECTED = {
    "cookie": _checked("req.cookies.token", PAGES_NO),
    "session": _checked("req.session.token", PAGES_NO),
}


@pytest.mark.parametrize("case", OTHER_TOKENS)
def test_a_token_that_is_not_a_login(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, _checked(OTHER_TOKENS[case])) in {"not_determined", "optional"}


@pytest.mark.parametrize("case", OTHER_PAGES_TOKENS)
def test_a_pages_token_that_is_not_a_login(tmp_path: Path, case: str) -> None:
    body = _checked(OTHER_PAGES_TOKENS[case], PAGES_NO)
    assert _status(tmp_path, body, PAGES) in {"not_determined", "optional"}


@pytest.mark.parametrize("case", NOT_PROTECTED)
def test_a_stranger_who_gets_an_answer_is_not_refused(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, NOT_PROTECTED[case]) in {"not_determined", "optional"}


@pytest.mark.parametrize("case", PAGES_NOT_PROTECTED)
def test_a_stranger_who_gets_a_pages_answer(tmp_path: Path, case: str) -> None:
    status = _status(tmp_path, PAGES_NOT_PROTECTED[case], PAGES)
    assert status in {"not_determined", "optional"}


@pytest.mark.parametrize("case", NOT_DETERMINED)
def test_an_unreadable_refusal(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, NOT_DETERMINED[case]) == "not_determined"


@pytest.mark.parametrize("case", PAGES_NOT_DETERMINED)
def test_an_unreadable_pages_refusal(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, PAGES_NOT_DETERMINED[case], PAGES) == "not_determined"


@pytest.mark.parametrize("case", OPTIONAL)
def test_an_open_route_that_reads_the_login(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, OPTIONAL[case]) == "optional"


@pytest.mark.parametrize("case", PROTECTED)
def test_a_real_refusal_is_still_protected(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, PROTECTED[case]) == "protected"


@pytest.mark.parametrize("case", PAGES_PROTECTED)
def test_a_real_pages_refusal_is_still_protected(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, PAGES_PROTECTED[case], PAGES) == "protected"
