"""Hono middleware: the counterexamples from the adversarial review, and what they must give."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

PLAIN = """import { Hono } from "hono";
import { getServerSession } from "next-auth";
const h = (c) => c.json({ ok: true });
const needUser = async (c, next) => {
  if (!c.get("user")) return c.text("no", 401);
  await next();
};
"""
HEAD = (
    PLAIN
    + """const guest = async (c, next) => { c.set("user", { id: "guest" }); await next(); };
const maybeGuest = async (c, next) => {
  if (c.env.DEMO) c.set("user", { id: "guest" });
  await next();
};
const makeGuest = () => ({ id: "guest" });
const callGuest = async (c, next) => { c.set("user", makeGuest()); await next(); };
const trace = async (c, next) => { switch (c.env.LOG) { case "1": console.log("hi"); }
  await next(); };
const loadUser = async (c, next) => {
  const s = await getServerSession();
  c.set("user", s?.user ?? null);
  await next();
};
const unreadable = async (c, next) => { switch (c.env.MODE) { case "demo": c.set("user", 1); }
  await next(); };
"""
)
SUB = 'import { Hono } from "hono";\nconst h = (c) => c.json({});\nexport const sub = new Hono();\n'
SUB += 'sub.get("/data", h);\n'
GUARDED = 'const app = new Hono(); app.use("*", needUser); app.route("/private", sub);'
OPEN = "const open = new Hono(); "
APP = "const app = new Hono(); "


def _index(repo: Path, app: str, sub: str = SUB, head: str = HEAD) -> dict[str, str]:
    files = {
        "package.json": '{"dependencies": {"hono": "4.0.0"}}',
        "src/app.ts": head + app,
        "src/sub.ts": sub,
    }
    for rel, text in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    cache = repo.parent / f"{repo.name}.cache"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    return {r["route_or_trigger"]: resolve_route_auth_status(r) for r in rows}


# One guarded mount of ``sub``, and a second one that anyone can use.
TWO_MOUNTS = {
    "alias_const": (
        'import { sub, pub } from "./sub"; ' + OPEN + 'open.route("/o", pub); ' + GUARDED,
        SUB + "export const pub = sub;",
    ),
    "alias_export_clause": (
        'import { sub, pub } from "./sub"; ' + OPEN + 'open.route("/o", pub); ' + GUARDED,
        SUB + "export { sub as pub };",
    ),
    "alias_in_the_mounting_file": (
        'import { sub } from "./sub"; const pub = sub; '
        + OPEN
        + 'open.route("/o", pub); '
        + GUARDED,
        SUB,
    ),
    "default_and_named": (
        'import pub, { sub } from "./sub"; ' + OPEN + 'open.route("/o", pub); ' + GUARDED,
        SUB + "export default sub;",
    ),
    "loop": (
        'import { sub } from "./sub"; '
        + OPEN
        + 'for (const p of ["/a", "/b"]) { open.route(p, sub); } '
        + GUARDED,
        SUB,
    ),
    "setting_prefix": (
        'import { sub } from "./sub"; ' + OPEN + "open.route(process.env.BASE, sub); " + GUARDED,
        SUB,
    ),
    "picked_by_a_setting": (
        'import { sub } from "./sub"; '
        + OPEN
        + 'open.route("/o", process.env.X ? sub : open); '
        + GUARDED,
        SUB,
    ),
    "one_local_one_from_another_file": (
        'import { sub } from "./sub"; ' + OPEN + 'open.route("/o", sub);',
        SUB + 'const own = new Hono(); own.use("*", async (c, next) => {'
        ' if (!c.get("user")) return c.text("no", 401); await next(); });'
        ' own.route("/p", sub); export { own };',
    ),
}


@pytest.mark.parametrize("case", TWO_MOUNTS)
def test_a_second_open_mount_removes_the_label(tmp_path: Path, case: str) -> None:
    got = _index(tmp_path, *TWO_MOUNTS[case])
    assert got and "protected" not in got.values()


def test_a_loop_of_mounts_under_one_guard_is_protected(tmp_path: Path) -> None:
    app = 'import { sub } from "./sub"; ' + APP + 'app.use("*", needUser); '
    got = _index(tmp_path, app + 'for (const p of ["/a", "/b"]) { app.route(p, sub); }')
    assert set(got.values()) == {"protected"}


EXEMPT = 'app.use("*", async (c, next) => { if (%s) return next();'
EXEMPT += ' if (!c.get("user")) return c.text("no", 401); await next(); });'
NOT_PROTECTED = {
    "exempt_with_a_slash": APP + EXEMPT % 'c.req.path === "/a/"' + 'app.get("/a/", h);',
    "exempt_with_a_slash_not_strict": "const app = new Hono({ strict: false }); "
    + EXEMPT % 'c.req.path === "/a/"'
    + 'app.get("/a", h);',
    "exempt_ends_with_a_slash": APP + EXEMPT % 'c.req.path.endsWith("/")' + 'app.get("/a/", h);',
    "exact_scope_misses_the_slash_route": APP + 'app.use("/a", needUser); app.get("/a/", h);',
    "exempt_on_an_app_given_to_a_function": APP
    + "export function add(app) { "
    + EXEMPT % 'c.req.path.startsWith("/open")'
    + ' app.get("/a", h); }',
    "guest_for_everyone": APP + 'app.use(guest); app.use(needUser); app.get("/a", h);',
    "guest_under_a_setting": APP + 'app.use(maybeGuest); app.use(needUser); app.get("/a", h);',
    "guest_added_in_a_branch": APP
    + 'if (process.env.DEMO) { app.use(guest); } app.use(needUser); app.get("/a", h);',
    "guest_added_after_base_path": APP + 'const v1 = app.basePath("/v1"); app.use(guest);'
    ' v1.use(needUser); v1.get("/a", h);',
    "guest_from_a_middleware_we_cannot_see": APP
    + 'export function add(app) { app.get("/a", needUser, h); }',
    "guest_from_a_helper_on_one_way": "const demo = (c) => { if (c.env.DEMO) "
    'c.set("user", { id: "guest" }); }; '
    + APP
    + 'app.use(async (c, next) => { demo(c); if (!c.get("user")) return c.text("no", 401);'
    ' await next(); }); app.get("/a", h);',
    "guest_on_the_route": APP + 'app.get("/a", guest, needUser, h);',
    "guest_from_a_middleware_we_cannot_read": APP
    + 'app.use(unreadable); app.use(needUser); app.get("/a", h);',
    "guest_kept_past_a_middleware_we_cannot_read": APP
    + 'app.use(callGuest); app.use(trace); app.use(needUser); app.get("/a", h);',
    "guest_from_a_call_we_cannot_read": "const demo = async (c, next) => { switch (c.env.MODE) "
    '{ case "demo": c.set("user", makeGuest()); } await next(); }; '
    + APP
    + 'app.use(demo); app.use(needUser); app.get("/a", h);',
    "guest_under_a_computed_key": 'const k = "user"; const demo = async (c, next) => { '
    'switch (c.env.MODE) { case "demo": c.set(k, { id: "guest" }); } await next(); }; '
    + APP
    + 'app.use(demo); app.use(needUser); app.get("/a", h);',
    "guest_in_an_inline_middleware_we_cannot_read": APP
    + 'app.use(async (c, next) => { switch (c.env.MODE) { case "demo": '
    'c.set("user", makeGuest()); } await next(); }); app.use(needUser); app.get("/a", h);',
    "named_auth_but_answers_200": "const authStatus = (c) => c.json({ in: false }, 200); "
    + APP
    + 'app.get("/a", authStatus, h);',
    "named_auth_but_redirects": 'const authRedirect = (c) => c.redirect("/welcome"); '
    + APP
    + 'app.get("/a", authRedirect, h);',
    "named_auth_but_down": 'const authMaintenance = (c) => c.text("down", 503); '
    + APP
    + 'app.get("/a", authMaintenance, h);',
}
PROTECTED = {
    "user_loaded_first": APP + 'app.use(loadUser); app.use(needUser); app.get("/a", h);',
    "refused_by_a_helper": "const no = (c) => c.json({}, 401); "
    + APP
    + 'app.use(async (c, next) => { if (!c.get("user")) return no(c); await next(); });'
    ' app.get("/a", h);',
    "user_kept_past_a_middleware_we_cannot_read": APP
    + 'app.use(loadUser); app.use(trace); app.use(needUser); app.get("/a", h);',
    "guest_after_the_guard": APP + 'app.use(needUser); app.use(guest); app.get("/a", h);',
    "guest_on_another_path": APP
    + 'app.use("/b/*", guest); app.use("*", needUser); app.get("/a", h);',
    "guard_added_before_base_path": APP
    + 'app.use(needUser); const v1 = app.basePath("/v1"); v1.get("/a", h);',
    "not_exempt": APP + EXEMPT % 'c.req.path === "/b"' + 'app.get("/a", h);',
    "empty_stub_named_auth": "function requireAuth() {} " + APP + 'app.get("/a", requireAuth, h);',
}


@pytest.mark.parametrize("case", NOT_PROTECTED)
def test_a_stranger_gets_in(tmp_path: Path, case: str) -> None:
    got = _index(tmp_path, NOT_PROTECTED[case])
    assert {v for k, v in got.items() if k != "/data"} <= {"not_determined", "optional"}
    assert len(got) == 2


@pytest.mark.parametrize("case", PROTECTED)
def test_strangers_are_refused(tmp_path: Path, case: str) -> None:
    got = _index(tmp_path, PROTECTED[case])
    assert {v for k, v in got.items() if k != "/data"} == {"protected"}


def test_an_app_given_to_a_function_when_nothing_stores_a_guest(tmp_path: Path) -> None:
    app = 'const app = new Hono(); export function add(app) { app.get("/a", needUser, h); }'
    assert _index(tmp_path, app, head=PLAIN)["/a"] == "protected"


# A file that gets its app from elsewhere and never names Hono.
UNNAMED = 'import { needUser, h } from "./app"; export function add({ app }) { %s }'
SHARED = PLAIN + "export { needUser, h }; export const app = new Hono();"


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ('app.get("/x", needUser, h);', "protected"),
        ('app.use("/x", needUser); app.get("/x/more", h);', "not_determined"),
        (
            'if (process.env.TEST) app.use("*", async (c, next) => {'
            ' c.set("user", {} as User); await next(); }); app.get("/x", needUser, h);',
            "not_determined",
        ),
    ],
    ids=["own_guard", "use_is_not_a_prefix", "guest_under_a_setting"],
)
def test_a_file_that_never_names_hono(tmp_path: Path, body: str, status: str) -> None:
    got = _index(tmp_path, SHARED, sub=UNNAMED % body, head="")
    assert set(got.values()) == {status}
