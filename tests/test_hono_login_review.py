"""Hono middleware: tokens that are not a login, and errors that never reach the visitor."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_resolver import UNKNOWN, _path_test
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


def _index_statuses(tmp_path: Path, files: dict[str, str]) -> dict[str, str]:
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    cache = tmp_path.parent / f"{tmp_path.name}.cache"
    run_index(tmp_path, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    return {
        str(r["route_or_trigger"]): str(resolve_route_auth_status(dict(r)))
        for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")
    }


def test_unreadable_and_conditional_guards_invalidate_prior_context_keys(tmp_path: Path) -> None:
    src = (
        HEAD
        + """
const loadUser = async (c: any, next: any) => {
  const s = await getServerSession();
  c.set("user", s?.user ?? null);
  await next();
};
const needUser = async (c: any, next: any) => {
  if (!c.get("user")) return c.text("no", 401);
  await next();
};
const guest = async (c: any, next: any) => {
  c.set("user", { id: "guest" });
  await next();
};
const unreadable = async (c: any, next: any) => {
  switch (c.req.header("x-mode")) {
    case "guest": c.set("user", { id: "guest" }); break;
  }
  await next();
};
const app1 = new Hono();
app1.use("*", loadUser);
app1.use("*", unreadable);
app1.use("*", needUser);
app1.get("/switch-guest", (c) => c.json({ ok: true }));

const app2 = new Hono();
app2.use("*", loadUser);
if (process.env.DEMO) { app2.use("*", guest); }
app2.use("*", needUser);
app2.get("/cond-guest", (c) => c.json({ ok: true }));
"""
    )
    got = _index_statuses(
        tmp_path, {"package.json": '{"dependencies":{"hono":"4.0.0"}}', "src/app.ts": src}
    )
    assert got["/switch-guest"] != "protected"
    assert got["/cond-guest"] != "protected"


def test_multi_mounted_sub_app_and_exact_param_use_are_not_protected(tmp_path: Path) -> None:
    src = (
        HEAD
        + """
const guest = async (c: any, next: any) => {
  c.set("user", { id: "guest" });
  await next();
};
const need = async (c: any, next: any) => {
  if (!c.get("user")) return c.text("no", 401);
  await next();
};
const sub = new Hono();
sub.get("/data", need, (c) => c.json({ ok: true }));

const open = new Hono();
open.use("*", guest);
open.route("/o", sub);

const closed = new Hono();
closed.route("/p", sub);

const paramApp = new Hono();
paramApp.use("/:id", guest);
paramApp.use("*", need);
paramApp.get("/x", (c) => c.json({ ok: true }));
"""
    )
    got = _index_statuses(
        tmp_path, {"package.json": '{"dependencies":{"hono":"4.0.0"}}', "src/app.ts": src}
    )
    data_routes = [k for k in got if k.endswith("/data")]
    assert data_routes
    assert all(got[k] != "protected" for k in data_routes)
    assert got["/x"] != "protected"


def test_optional_slash_and_segment_path_exempt_checks(tmp_path: Path) -> None:
    src = (
        HEAD
        + """
const guard1 = async (c: any, next: any) => {
  if (c.req.path === "/a") return next();
  if (!(await getServerSession())) return c.text("no", 401);
  await next();
};
const guard2 = async (c: any, next: any) => {
  if (!c.req.path.startsWith("/api/")) return next();
  if (!(await getServerSession())) return c.text("no", 401);
  await next();
};
const app = new Hono({ strict: false });
app.use("*", guard1);
app.get("/a/", (c) => c.json({ ok: true }));

const api = new Hono();
api.use("*", guard2);
api.get("/api/:id?", (c) => c.json({ ok: true }));
"""
    )
    got = _index_statuses(
        tmp_path, {"package.json": '{"dependencies":{"hono":"4.0.0"}}', "src/app.ts": src}
    )
    assert got["/a"] != "protected"
    assert got["/api/:id?"] != "protected"
    assert _path_test("/api/:type?/:id?", "is", "/api") == UNKNOWN
    assert _path_test("/api/:type?/:id?", "startsWith", "/api/") == UNKNOWN


def test_hono_parser_edge_cases_and_at_hono_incremental_widening(tmp_path: Path) -> None:
    helper = 'export const setGuest = (c: any) => { c.set("user", { id: "guest" }); };\n'
    app_src = """import { OpenAPIHono } from "@hono/zod-openapi";
import { setGuest } from "./guest";
const app = new OpenAPIHono();
const registerBare = app => {
  app.use("*", async (c: any, next: any) => {
    if (!c.req.header("authorization")) return c.text("no", 401);
    await next();
  });
};
app.use("*", async (c: any, next: any) => { c.set("k"); setGuest(c); await next(); });
app.basePath().get("/bp", (c: any) => c.json({ ok: true }));
app.get("/pub", async (c: any, next: any) => {
  if (!c.get("user")) return c.text("no", 401);
  await next();
}, (c: any) => c.json({ ok: true }));
"""
    files = {
        "package.json": '{"dependencies":{"@hono/zod-openapi":"0.1.0"}}',
        "src/guest.ts": helper,
        "src/app.ts": app_src,
    }
    got = _index_statuses(tmp_path, files)
    assert got["/pub"] != "protected"
    # Incremental run editing only app.ts must still widen src/guest.ts so guest key is known
    got_inc = _index_statuses(
        tmp_path,
        {"src/app.ts": app_src + "\n// edited\n"},
    )
    assert got_inc["/pub"] != "protected"
