"""Next.js handlers: the counterexamples from the adversarial review, and what they must give."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

PKG = '{"dependencies": {"next": "15.0.0", "next-auth": "4.0.0"}}'
LIB = """import { getServerSession } from "next-auth";
import { redirect } from "next/navigation";
import { makeResponses } from "custom-lib";
export async function maybeClear(req) {
  if (!process.env.ALLOW_GUEST) { req.user = await getServerSession(); }
}
export async function findUser(req) {
  if (process.env.CLOSED) return null;
  const s = await getServerSession();
  if (!s) return null;
  return s.user;
}
export async function needUser() {
  const s = await getServerSession();
  if (!s) redirect("/login");
  return s;
}
export const responses = makeResponses();
export const SHARE_HEADER = "x-app-share-token";
export const HOOK_HEADER = "x-webhook-token";
export const CAPTCHA_COOKIE = "captcha_token";
export async function needUserCode() {
  for (let i = 0; i < 3; i++) { console.log(i); }
  if (!(await getServerSession())) throw new ApiError({ code: "unauthorized" });
}
export default { needUserCode };
"""
HEAD = """import { getServerSession } from "next-auth";
import { redirect, permanentRedirect, notFound, unauthorized, forbidden } from "next/navigation";
import { NextResponse } from "next/server";
import jwt from "jsonwebtoken";
import lib, { maybeClear, findUser, needUser } from "../../../lib/helper";
import { responses, SHARE_HEADER, HOOK_HEADER, CAPTCHA_COOKIE } from "../../../lib/helper";
"""
NO = 'return new Response("no", { status: 401 });'
TRY = "try { jwt.verify(%s, process.env.SECRET); } catch { " + NO + " }"

PROTECTED = {
    "helper_with_two_ways_to_find_nobody": f"if (!(await findUser(req))) {NO}",
    "redirect_to_login": 'const s = await getServerSession(); if (!s) redirect("/login");',
    "redirect_to_login_in_a_helper": "await needUser();",
    "helper_in_the_default_export": "await lib.needUserCode();",
    "permanent_redirect_to_login": "if (!(await getServerSession())) permanentRedirect('/login');",
    "next_unauthorized": "if (!(await getServerSession())) unauthorized();",
    "next_forbidden": "if (!(await getServerSession())) forbidden();",
    "not_found_then_guard": "if (process.env.OFF) notFound();"
    f" if (!(await getServerSession())) {NO}",
    "token_in_authorization": TRY % 'req.headers.get("authorization")',
    "token_in_login_header": TRY % 'req.headers.get("x-user-token")',
    "token_header_named_by_a_constant": TRY % "req.headers.get(SHARE_HEADER)",
    "token_in_cookie": TRY % 'req.cookies.get("token")?.value',
    "refresh_cookie": TRY % 'req.cookies.get("refresh_token")?.value',
}
NOT_PROTECTED = {
    "helper_changes_the_request": 'req.user = { id: "guest" }; await maybeClear(req);'
    f" if (!req.user) {NO}",
    "redirect_elsewhere_first": 'if (process.env.LEGACY_PUBLIC) redirect("/public-docs");'
    f" const s = await getServerSession(); if (!s) {NO}",
    "redirect_somewhere_unknown": "if (!(await getServerSession())) redirect(process.env.GO);",
    "redirect_caught": 'try { if (!(await getServerSession())) redirect("/login"); } catch (e) {}',
    "not_found_for_strangers": "const s = await getServerSession(); if (!s) notFound();",
    "webhook_token": TRY % 'req.headers.get("x-webhook-jwt")',
    "webhook_header_named_by_a_constant": TRY % "req.headers.get(HOOK_HEADER)",
    "header_named_by_a_setting": TRY % "req.headers.get(process.env.HEADER)",
    "challenge_token": TRY % 'req.headers.get("x-challenge-token")',
    "app_check_token": TRY % 'req.headers.get("x-app-check-token")',
    "callback_token": TRY % 'req.headers.get("x-callback-jwt")',
    "csrf_cookie": TRY % 'req.cookies.get("csrf_token")?.value',
    "captcha_cookie_named_by_a_constant": TRY % "req.cookies.get(CAPTCHA_COOKIE)?.value",
    "signature_token": TRY % 'req.headers.get("x-signature-token")',
    "token_in_other_header": TRY % 'req.headers.get("x-request-context")',
    "in_operator": 'if (req.headers.get("authorization") in ["banned"])'
    ' { return new Response("banned", { status: 403 }); }',
    "less_than_operator": 'if (req.headers.get("authorization") < ["banned"])'
    ' { return new Response("banned", { status: 403 }); }',
}
# A refusal the reader cannot read is unknown: never ``optional``, which says strangers get in.
NOT_DETERMINED = {
    "unread_response_helper": "const s = await getServerSession();"
    " if (!s) return responses.notAuthenticatedResponse();",
    "unknown_redirect_response": "const s = await getServerSession();"
    " if (!s) return NextResponse.redirect(process.env.LOGIN);",
    "redirect_to_another_page": 'if (!(await getServerSession())) redirect("/home");',
    "redirect_response_to_another_page": "if (!(await getServerSession()))"
    ' return NextResponse.redirect("/home");',
    "redirect_somewhere_unknown": NOT_PROTECTED["redirect_somewhere_unknown"],
    "not_found_for_strangers": NOT_PROTECTED["not_found_for_strangers"],
}


ROUTE = "app/api/x/route.ts"


def _status(tmp_path: Path, body: str, name: str = ROUTE) -> str:
    text = (
        f"{HEAD}export async function GET(req) {{ {body} return Response.json({{ ok: true }}); }}"
    )
    if name != ROUTE:
        text = HEAD + "export default async function h(req, res) {"
        text += f" {body} res.json({{ ok: true }}); }}"
    for rel, src in {"package.json": PKG, "lib/helper.ts": LIB, name: text}.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(src)
    cache = tmp_path.parent / f"{tmp_path.name}.cache"
    run_index(tmp_path, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    [row] = con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")
    return str(resolve_route_auth_status(dict(row)))


@pytest.mark.parametrize("case", PROTECTED)
def test_refused_strangers_are_protected(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, PROTECTED[case]) == "protected"


@pytest.mark.parametrize("case", NOT_PROTECTED)
def test_a_stranger_who_gets_an_answer_is_not_refused(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, NOT_PROTECTED[case]) in {"not_determined", "optional"}


@pytest.mark.parametrize("case", NOT_DETERMINED)
def test_an_unreadable_refusal_is_not_optional(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, NOT_DETERMINED[case]) == "not_determined"


@pytest.mark.parametrize(
    ("url", "status"),
    [
        ("'/login'", "protected"),
        ("'/home'", "not_determined"),
        ("process.env.GO", "not_determined"),
    ],
)
def test_pages_redirect(tmp_path: Path, url: str, status: str) -> None:
    body = f"if (!(await getServerSession())) return res.redirect({url});"
    assert _status(tmp_path, body, "pages/api/a/x.ts") == status
