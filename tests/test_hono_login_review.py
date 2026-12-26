"""Hono middleware: tokens that are not a login, and errors that never reach the visitor."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

HEAD = """import { Hono } from "hono";
import { getCookie, getSignedCookie } from "hono/cookie";
import { verify } from "hono/jwt";
import { getServerSession } from "next-auth";
import jwt from "jsonwebtoken";
import { parse } from "cookie";
const SESSION_COOKIE = "app_session";
const CAPTCHA_COOKIE = "captcha_token";
const needUser = async () => {
  const s = await getServerSession();
  if (!s) throw new Error("Unauthorized");
  return s;
};
const isSignedIn = async () => !!(await getServerSession());
"""
NO = 'return c.text("no", 401);'
AUTH = 'c.req.header("authorization")'


def _status(tmp_path: Path, guard: str) -> str:
    app = f"const app = new Hono(); app.use(async (c, next) => {{ {guard} await next(); }});"
    app += ' app.get("/a", (c) => c.json({ ok: true }));'
    files = {"package.json": '{"dependencies": {"hono": "4.0.0"}}', "src/app.ts": HEAD + app}
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    cache = tmp_path.parent / f"{tmp_path.name}.cache"
    run_index(tmp_path, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    [row] = con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")
    return str(resolve_route_auth_status(dict(row)))


def _checked(token: str) -> str:
    return f"const t = {token}; try {{ await verify(t, c.env.SECRET); }} catch {{ {NO} }}"


OTHER_TOKENS = {
    "json": "(await c.req.json()).token",
    "text": "await c.req.text()",
    "form": "(await c.req.parseBody()).token",
    "validated_body": 'c.req.valid("json").token',
    "query": 'c.req.query("token")',
    "path_parameter": 'c.req.param("token")',
    "raw_request": "(await c.req.raw.clone().json()).token",
    "captcha_cookie": 'getCookie(c, "captcha_token")',
    "captcha_cookie_named_by_a_constant": "getCookie(c, CAPTCHA_COOKIE)",
    "cookie_named_by_a_setting": "getCookie(c, process.env.NAME)",
    "all_cookies": "getCookie(c).captcha_token",
    "signed_captcha_cookie": 'await getSignedCookie(c, c.env.KEY, "captcha_token")',
    "parsed_cookie_header": 'parse(c.req.header("cookie")).captcha_token',
    "webhook_header": 'c.req.header("x-webhook-token")',
    "header_named_by_a_setting": "c.req.header(process.env.NAME)",
}
NOT_PROTECTED = {
    "verify_error_dropped": f"try {{ await verify({AUTH}, c.env.S).catch(() => null); }}"
    f" catch {{ {NO} }}",
    "verify_with_a_callback": f"try {{ jwt.verify({AUTH}, c.env.S, (e, u) => {{"
    f' c.set("user", u); }}); }} catch {{ {NO} }}',
    "helper_error_dropped": f"try {{ await needUser().catch(() => null); }} catch {{ {NO} }}",
    "helper_not_awaited": f"try {{ needUser(); }} catch {{ {NO} }}",
    "helper_promise_is_never_empty": f"if (!isSignedIn()) {NO}",
}
PROTECTED = {
    "cookie": _checked('getCookie(c, "token")'),
    "cookie_named_by_a_constant": _checked("getCookie(c, SESSION_COOKIE)"),
    "signed_cookie": _checked('await getSignedCookie(c, c.env.KEY, "token")'),
    "authorization": _checked(AUTH),
    "helper": f"try {{ await needUser(); }} catch {{ {NO} }}",
    "helper_error_becomes_null": f"const s = await needUser().catch(() => null); if (!s) {NO}",
    "helper_answer": f"if (!(await isSignedIn())) {NO}",
}


@pytest.mark.parametrize("case", OTHER_TOKENS)
def test_a_token_that_is_not_a_login(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, _checked(OTHER_TOKENS[case])) != "protected"


@pytest.mark.parametrize("case", NOT_PROTECTED)
def test_a_stranger_who_gets_past_is_not_refused(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, NOT_PROTECTED[case]) != "protected"


@pytest.mark.parametrize("case", PROTECTED)
def test_a_real_refusal_is_protected(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, PROTECTED[case]) == "protected"


def test_the_status_is_not_read_from_the_body(tmp_path: Path) -> None:
    guard = "const s = await getServerSession(); if (!s) return c.json({ status: 401 });"
    assert _status(tmp_path, guard) != "protected"
