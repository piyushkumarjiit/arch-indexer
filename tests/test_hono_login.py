"""Login status of Hono routes: middleware is read, with its path, order and mounts."""
# ruff: noqa: E501

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

LIB = """import { createMiddleware } from "hono/factory";
import { HTTPException } from "hono/http-exception";
import { verify } from "hono/jwt";
export const needUser = createMiddleware(async (c, next) => {
  const token = c.req.header("authorization");
  if (!token) throw new HTTPException(401, { message: "no" });
  await next();
});
export const withPerms = (perms) => createMiddleware(async (c, next) => {
  if (!c.get("user")) return c.json({ perms }, 401);
  await next();
});
export const tokenGuard = async (c, next) => {
  try { await verify(c.req.header("x-user-token"), c.env.SECRET); }
  catch (e) { return c.text("bad", 401); }
  await next();
};
export const maybeUser = async (c, next) => {
  try { c.set("user", await verify(c.req.header("x-user-token"), c.env.SECRET)); } catch (e) {}
  await next();
};
export const concurrencyGuard = async (c, next) => {
  if (c.env.BUSY > 5) return c.text("busy", 429);
  await next();
};
export const sessionLogger = async (c, next) => { console.log(c.get("session")); await next(); };
export const exempt = async (c, next) => {
  if (c.req.path.startsWith("/api/login") || c.req.path === "/api/open") return next();
  if (!c.get("user")) return c.json({}, 401);
  await next();
};
export const guards = [concurrencyGuard, needUser];
"""
HEAD = """import { Hono } from "hono";
import { needUser, withPerms, tokenGuard, maybeUser, concurrencyGuard, sessionLogger, exempt,
  guards } from "./lib";
import { bearerAuth } from "hono/bearer-auth";
import { cors } from "hono/cors";
const h = (c) => c.json({ ok: true });
const app = new Hono();
"""


def _write(repo: Path, files: dict[str, str]) -> None:
    base = {"package.json": '{"dependencies": {"hono": "4.0.0"}}', "src/lib.ts": LIB}
    for rel, text in {**base, **files}.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _index(repo: Path, cache_name: str = ".cache") -> dict[str, str]:
    cache = repo.parent / f"{repo.name}{cache_name}"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    return {r["route_or_trigger"]: resolve_route_auth_status(r) for r in rows}


def _app(tmp_path: Path, body: str, **more: str) -> dict[str, str]:
    _write(tmp_path, {"src/app.ts": HEAD + body, **{f"src/{k}.ts": v for k, v in more.items()}})
    return _index(tmp_path)


PROTECTED = {
    "star": 'app.use("*", needUser); app.get("/x", h);',
    "bare": 'app.use(needUser); app.get("/x", h);',
    "scoped": 'app.use("/x/*", needUser); app.get("/x/y", h);',
    "scope_covers_its_own_root": 'app.use("/x/*", needUser); app.get("/x", h);',
    "inline": 'app.get("/x", needUser, h);',
    "factory": 'app.get("/x", withPerms(["read"]), h);',
    "token": 'app.get("/x", tokenGuard, h);',
    "after_cors": 'app.use(cors()); app.use(needUser); app.get("/x", h);',
    "library": 'app.use("*", bearerAuth({ token: "t" })); app.get("/x", h);',
    "list": 'app.use(...guards); app.get("/x", h);',
    "chain": 'app.basePath("/v1").use(needUser).get("/x", h);',
    "anonymous_function": 'app.use(async (c, next) => { if (!c.get("user")) return c.text("", 401);'
    ' await next(); }); app.get("/x", h);',
}
NOT_PROTECTED = {
    "none": 'app.get("/x", h);',
    "registered_later": 'app.get("/x", h); app.use("*", needUser);',
    "other_path": 'app.use("/admin/*", needUser); app.get("/x", h);',
    "prefix_is_not_a_path_part": 'app.use("/x/*", needUser); app.get("/xy", h);',
    "exact_path_only": 'app.use("/x", needUser); app.get("/x/y", h);',
    "param_pattern": 'app.use("/:id{[0-9]+}/*", needUser); app.get("/me/y", h);',
    "limiter_named_guard": 'app.use(concurrencyGuard); app.get("/x", h);',
    "limiter_member": 'const g = { middleware: concurrencyGuard }; app.get("/x", g.middleware, h);',
    "logger_named_session": 'app.use(sessionLogger); app.get("/x", h);',
    "optional_login": 'app.use(maybeUser); app.get("/x", h);',
    "in_a_branch": 'if (process.env.PRIVATE) { app.use(needUser); } app.get("/x", h);',
    "off_switch": "app.use(async (c, next) => { if (c.env.DISABLE_AUTH) return next();"
    ' if (!c.get("user")) return c.text("", 401); await next(); }); app.get("/x", h);',
    "refusal_not_returned": 'app.use(async (c, next) => { if (!c.get("user")) c.json({}, 401);'
    ' await next(); }); app.get("/x", h);',
    "user_set_for_everyone": 'app.use(async (c, next) => { c.set("user", { guest: true });'
    ' if (!c.get("user")) return c.text("", 401); await next(); }); app.get("/x", h);',
    "another_app": 'const other = new Hono(); other.use(needUser); app.get("/x", h);',
}


@pytest.mark.parametrize("case", PROTECTED)
def test_protected(tmp_path: Path, case: str) -> None:
    assert set(_app(tmp_path, PROTECTED[case]).values()) == {"protected"}


@pytest.mark.parametrize("case", NOT_PROTECTED)
def test_not_protected(tmp_path: Path, case: str) -> None:
    assert set(_app(tmp_path, NOT_PROTECTED[case]).values()) <= {"not_determined", "optional"}


SUB = 'import { Hono } from "hono";\nconst h = (c) => c.json({});\nexport const sub = new Hono();\n'
SUB += 'sub.get("/login", h);\nsub.get("/items", h);\n'


def test_guard_on_the_parent_covers_a_mounted_file_except_its_exempt_paths(tmp_path: Path) -> None:
    body = 'import { sub } from "./sub";\napp.use("/api/*", exempt);\napp.route("/api", sub);'
    got = _app(tmp_path, body, sub=SUB)
    assert {k.rsplit("/", 1)[1]: v for k, v in got.items()} == {
        "login": "not_determined",
        "items": "protected",
    }


def test_mount_before_the_guard_is_not_covered(tmp_path: Path) -> None:
    body = 'import { sub } from "./sub";\napp.route("/api", sub);\napp.use("*", needUser);'
    assert set(_app(tmp_path, body, sub=SUB).values()) == {"not_determined"}


def test_app_mounted_twice_with_one_guarded_mount(tmp_path: Path) -> None:
    body = 'import { sub } from "./sub";\nconst open = new Hono();\nopen.route("/o", sub);\n'
    body += 'app.use("*", needUser);\napp.route("/api", sub);'
    assert set(_app(tmp_path, body, sub=SUB).values()) == {"not_determined"}


def test_base_path_counts_for_exempt_paths(tmp_path: Path) -> None:
    body = 'const api = new Hono().basePath("/api");\napi.use("*", exempt);\n'
    body += 'api.get("/login", h);\napi.get("/items", h);'
    got = _app(tmp_path, body)
    assert got == {"/api/login": "not_determined", "/api/items": "protected"}


def test_unknown_mount_makes_the_path_unknown(tmp_path: Path) -> None:
    body = 'app.use("*", exempt);\napp.get("/items", h);\n'
    body += "const top = new Hono();\ntop.route(process.env.BASE, app);"
    assert _app(tmp_path, body)["/items"] == "not_determined"


def test_editing_only_the_guard_file_equals_a_full_index(tmp_path: Path) -> None:
    assert _app(tmp_path, 'app.use(needUser); app.get("/x", h);') == {"/x": "protected"}
    lib = tmp_path / "src/lib.ts"
    lib.write_text(LIB.replace('if (!token) throw new HTTPException(401, { message: "no" });', ""))
    got = _index(tmp_path)
    assert got == _index(tmp_path, ".fresh")
    assert got["/x"] != "protected"
