# ruff: noqa: E501
"""Tests for ordered guard propagation over Hono and Fastify mount graphs (PR-2d)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

HONO_HEAD = """import { Hono } from "hono";
const h = (c) => c.json({ ok: true });
export const requireUser = async (c, next) => {
  if (!c.get("user")) return c.text("no", 401);
  await next();
};
export const setHeaderOnly = async (c, next) => {
  c.header("x-test", "1");
  await next();
};
"""

HONO_SUB = """import { Hono } from "hono";
const sub = new Hono();
sub.get("/items", (c) => c.json([]));
export default sub;
"""

FASTIFY_GUARD = """async (request, reply) => {
  try {
    await request.jwtVerify();
  } catch (err) {
    return reply.code(401).send({ error: "unauthorized" });
  }
}"""

FASTIFY_HEADER_HOOK = """async (request, reply) => {
  reply.header("x-test", "1");
}"""


def _index_statuses(
    repo: Path,
    files: dict[str, str],
    deps: dict[str, str],
) -> dict[str, str]:
    all_files = {
        "package.json": (
            '{"dependencies": {' + ", ".join(f'"{k}": "{v}"' for k, v in deps.items()) + "}}"
        ),
        **files,
    }
    for rel, text in all_files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    cache = repo.parent / f"{repo.name}.cache"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    return {r["route_or_trigger"]: resolve_route_auth_status(r) for r in rows}


def _hono(repo: Path, files: dict[str, str]) -> dict[str, str]:
    return _index_statuses(repo, files, {"hono": "4.0.0"})


def _fastify(repo: Path, files: dict[str, str]) -> dict[str, str]:
    return _index_statuses(
        repo,
        files,
        {"fastify": "5.0.0", "@fastify/jwt": "9.0.0", "fastify-plugin": "5.0.0"},
    )


# ---------------------------------------------------------------------------
# Hono positive cases
# ---------------------------------------------------------------------------


def test_hono_star_guard_before_cross_file_route(tmp_path: Path) -> None:
    got = _hono(
        tmp_path,
        {
            "src/guards.ts": HONO_HEAD,
            "src/sub.ts": HONO_SUB,
            "src/app.ts": (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("*", requireUser);\n'
                'app.route("/api", sub);\n'
                "export default app;\n"
            ),
        },
    )
    assert got.get("/api/items") == "protected"


def test_hono_mount_in_condition_after_guard(tmp_path: Path) -> None:
    """Whenever the child is mounted, the guard before it runs, so the route is never open."""
    got = _hono(
        tmp_path,
        {
            "src/guards.ts": HONO_HEAD,
            "src/sub.ts": HONO_SUB,
            "src/app.ts": (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("*", requireUser);\n'
                'if (process.env.MOUNT) { app.route("/api", sub); }\n'
                "export default app;\n"
            ),
        },
    )
    assert got.get("/api/items") == "protected"


def test_hono_prefix_guard_multilevel_cross_file(tmp_path: Path) -> None:
    got = _hono(
        tmp_path,
        {
            "src/guards.ts": HONO_HEAD,
            "src/sub.ts": HONO_SUB,
            "src/mid.ts": (
                'import { Hono } from "hono";\n'
                'import sub from "./sub";\n'
                "const mid = new Hono();\n"
                'mid.route("/v1", sub);\n'
                "export default mid;\n"
            ),
            "src/app.ts": (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import mid from "./mid";\n'
                "const app = new Hono();\n"
                'app.use("/api/*", requireUser);\n'
                'app.route("/api", mid);\n'
                "export default app;\n"
            ),
        },
    )
    assert got.get("/api/v1/items") == "protected"


# ---------------------------------------------------------------------------
# Hono open twins (must NEVER be protected)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "app_ts", "expected_path"),
    [
        (
            "guard_after_mount",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.route("/api", sub);\n'
                'app.use("*", requireUser);\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
        (
            "guard_on_sibling",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                "const sibling = new Hono();\n"
                'sibling.use("*", requireUser);\n'
                'app.route("/api", sub);\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
        (
            "other_prefix_pattern",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("/admin/*", requireUser);\n'
                'app.route("/api", sub);\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
        (
            "api_vs_apiary",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("/api/*", requireUser);\n'
                'app.route("/apiary", sub);\n'
                "export default app;\n"
            ),
            "/apiary/items",
        ),
        (
            "unreadable_pattern",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                "const pat = process.env.GUARD_PREFIX;\n"
                "app.use(pat, requireUser);\n"
                'app.route("/api", sub);\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
        (
            "guard_in_condition",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'if (process.env.AUTH) { app.use("*", requireUser); }\n'
                'app.route("/api", sub);\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
        (
            "mount_in_loop",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("*", requireUser);\n'
                'for (const p of ["/api"]) { app.route(p, sub); }\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
        (
            "mount_in_callback",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("*", requireUser);\n'
                '[sub].forEach((s) => { app.route("/api", s); });\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
        (
            "mount_in_callback_literal_prefix",
            (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("*", requireUser);\n'
                '[1].forEach(() => { app.route("/api", sub); });\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
        (
            "guard_only_sets_header",
            (
                'import { Hono } from "hono";\n'
                'import { setHeaderOnly } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("*", setHeaderOnly);\n'
                'app.route("/api", sub);\n'
                "export default app;\n"
            ),
            "/api/items",
        ),
    ],
)
def test_hono_open_twins(tmp_path: Path, name: str, app_ts: str, expected_path: str) -> None:
    got = _hono(
        tmp_path,
        {
            "src/guards.ts": HONO_HEAD,
            "src/sub.ts": HONO_SUB,
            "src/app.ts": app_ts,
        },
    )
    assert got.get(expected_path) != "protected", f"{name} produced protected: {got}"


def test_hono_two_mounts_one_open(tmp_path: Path) -> None:
    got = _hono(
        tmp_path,
        {
            "src/guards.ts": HONO_HEAD,
            "src/sub.ts": HONO_SUB,
            "src/app.ts": (
                'import { Hono } from "hono";\n'
                'import { requireUser } from "./guards";\n'
                'import sub from "./sub";\n'
                "const app = new Hono();\n"
                'app.use("/private/*", requireUser);\n'
                'app.route("/private", sub);\n'
                "const open = new Hono();\n"
                'open.route("/public", sub);\n'
                "export default app;\n"
            ),
        },
    )
    assert got.get("/public/items") != "protected"


# ---------------------------------------------------------------------------
# Fastify positive cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("hook_kind", ["onRequest", "preValidation", "preHandler"])
def test_fastify_parent_hook_before_register_cross_file(tmp_path: Path, hook_kind: str) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                f'app.addHook("{hook_kind}", {FASTIFY_GUARD});\n'
                "app.register(sub);\n"
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/items") == "protected"


def test_fastify_parent_hook_after_register_cross_file(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                "app.register(sub);\n"
                f'app.addHook("onRequest", {FASTIFY_GUARD});\n'
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/items") == "protected"


def test_fastify_fp_hook_escapes_to_parent_and_following_sibling(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/auth.js": (
                'const fp = require("fastify-plugin");\n'
                "module.exports = fp(async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                "});\n"
            ),
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const auth = require("./auth");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                "app.register(auth);\n"
                "app.register(sub);\n"
                'app.get("/parent", async () => ({ ok: true }));\n'
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/items") == "protected"
    assert got.get("/parent") == "protected"


# ---------------------------------------------------------------------------
# Fastify open twins (must NEVER be protected)
# ---------------------------------------------------------------------------


def test_fastify_plugin_hook_without_fp_stays_encapsulated(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/auth.js": (
                "module.exports = async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                '  fastify.get("/plugin-route", async () => []);\n'
                "};\n"
            ),
            "src/sibling.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/sibling", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const auth = require("./auth");\n'
                'const sibling = require("./sibling");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                "app.register(auth);\n"
                "app.register(sibling);\n"
                'app.get("/parent", async () => ({ ok: true }));\n'
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/plugin-route") == "protected"
    assert got.get("/parent") != "protected"
    assert got.get("/sibling") != "protected"


def test_fastify_guard_only_sets_header_is_open(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                f'app.addHook("onRequest", {FASTIFY_HEADER_HOOK});\n'
                "app.register(sub);\n"
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/items") != "protected"


def test_fastify_guard_in_condition_is_open(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                f'if (process.env.AUTH) {{ app.addHook("onRequest", {FASTIFY_GUARD}); }}\n'
                "app.register(sub);\n"
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/items") != "protected"


def test_fastify_mount_in_condition_after_hook(tmp_path: Path) -> None:
    """A child takes the hooks of its parent whenever it is registered."""
    got = _fastify(
        tmp_path,
        {
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                f'app.addHook("onRequest", {FASTIFY_GUARD});\n'
                "if (process.env.MOUNT) { app.register(sub); }\n"
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/items") == "protected"


def test_fastify_two_mounts_one_open(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/guarded.js": (
                "const sub = require('./sub');\n"
                "module.exports = async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                "  fastify.register(sub);\n"
                "};\n"
            ),
            "src/open.js": (
                "const sub = require('./sub');\n"
                "module.exports = async function (fastify) {\n"
                "  fastify.register(sub);\n"
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                'app.register(require("./guarded"), { prefix: "/private" });\n'
                'app.register(require("./open"), { prefix: "/public" });\n'
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/public/items") != "protected"


def test_fastify_fp_does_not_protect_earlier_parent_route_or_sibling(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/auth.js": (
                'const fp = require("fastify-plugin");\n'
                "module.exports = fp(async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                "});\n"
            ),
            "src/before.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/before-sub", async () => []);\n'
                "};\n"
            ),
            "src/after.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/after-sub", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const auth = require("./auth");\n'
                'const before = require("./before");\n'
                'const after = require("./after");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                'app.get("/before-parent", async () => ({ ok: true }));\n'
                "app.register(before);\n"
                "app.register(auth);\n"
                "app.register(after);\n"
                'app.get("/after-parent", async () => ({ ok: true }));\n'
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/before-parent") != "protected"
    assert got.get("/before-sub") != "protected"
    assert got.get("/after-sub") == "protected"
    assert got.get("/after-parent") == "protected"


def test_fastify_await_register_before_add_hook_is_open(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                "async function setup() {\n"
                "  await app.register(sub);\n"
                f'  app.addHook("onRequest", {FASTIFY_GUARD});\n'
                "}\n"
                "setup();\n"
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/items") != "protected"


def test_fastify_mount_in_loop_and_callback_after_hook(tmp_path: Path) -> None:
    """A child takes the hooks of its parent whenever it is registered."""
    for body in (
        "for (const _ of [1]) { app.register(sub); }\n",
        "[1].forEach(() => { app.register(sub); });\n",
    ):
        sub_dir = tmp_path / ("loop" if "for" in body else "cb")
        got = _fastify(
            sub_dir,
            {
                "src/sub.js": (
                    "module.exports = async function (fastify) {\n"
                    '  fastify.get("/items", async () => []);\n'
                    "};\n"
                ),
                "src/app.js": (
                    'const Fastify = require("fastify");\n'
                    'const sub = require("./sub");\n'
                    "const app = Fastify();\n"
                    'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                    f'app.addHook("onRequest", {FASTIFY_GUARD});\n'
                    f"{body}"
                    "module.exports = app;\n"
                ),
            },
        )
        assert got.get("/items") == "protected"


def test_fastify_conditional_fp_does_not_escape(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/auth.js": (
                'const fp = require("fastify-plugin");\n'
                "module.exports = fp(async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                "});\n"
            ),
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const auth = require("./auth");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                "if (process.env.AUTH) { app.register(auth); }\n"
                "app.register(sub);\n"
                'app.get("/parent", async () => ({ ok: true }));\n'
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/items") != "protected"
    assert got.get("/parent") != "protected"


def test_fastify_helper_mount_respects_fp_order(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/auth.js": (
                'const fp = require("fastify-plugin");\n'
                "module.exports = fp(async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                "});\n"
            ),
            "src/before.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/before-helper", async () => []);\n'
                "};\n"
            ),
            "src/after.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/after-helper", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const auth = require("./auth");\n'
                'const before = require("./before");\n'
                'const after = require("./after");\n'
                "function mountBefore(f) { f.register(before); }\n"
                "function mountAfter(f) { f.register(after); }\n"
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                "mountBefore(app);\n"
                "app.register(auth);\n"
                "mountAfter(app);\n"
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/before-helper") != "protected"
    assert got.get("/after-helper") == "protected"


def test_fastify_fp_encapsulate_true_does_not_escape(tmp_path: Path) -> None:
    got = _fastify(
        tmp_path,
        {
            "src/auth.js": (
                'const fp = require("fastify-plugin");\n'
                "module.exports = fp(\n"
                "  async function (fastify) {\n"
                f'    fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                '    fastify.get("/plugin-route", async () => []);\n'
                "  },\n"
                "  { encapsulate: true }\n"
                ");\n"
            ),
            "src/sub.js": (
                "module.exports = async function (fastify) {\n"
                '  fastify.get("/items", async () => []);\n'
                "};\n"
            ),
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const auth = require("./auth");\n'
                'const sub = require("./sub");\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                "app.register(auth);\n"
                "app.register(sub);\n"
                'app.get("/parent", async () => ({ ok: true }));\n'
                "module.exports = app;\n"
            ),
        },
    )
    assert got.get("/plugin-route") == "protected"
    assert got.get("/items") != "protected"
    assert got.get("/parent") != "protected"


def test_fastify_many_fp_plugins_does_not_blow_up(tmp_path: Path) -> None:
    files = {
        f"src/p{i}.js": (
            'const fp = require("fastify-plugin");\n'
            "module.exports = fp(async function (fastify) {\n"
            f'  fastify.addHook("onRequest", {FASTIFY_HEADER_HOOK});\n'
            "});\n"
        )
        for i in range(20)
    }
    files["src/app.js"] = (
        'const Fastify = require("fastify");\n'
        + "".join(f'const p{i} = require("./p{i}");\n' for i in range(20))
        + "const app = Fastify();\n"
        + "".join(f"app.register(p{i});\n" for i in range(20))
        + 'app.get("/x", async () => ({ ok: true }));\n'
        + "module.exports = app;\n"
    )
    got = _fastify(tmp_path, files)
    assert got.get("/x") != "protected"


@pytest.mark.parametrize(
    "early",
    [
        "if (process.env.EARLY) { app.register(sub); }",
        "[1].forEach(() => { app.register(sub); });",
        "mountSub(); function mountSub() { app.register(sub); }",
    ],
)
def test_fastify_same_child_mounted_before_and_after_fp_is_open(tmp_path: Path, early: str) -> None:
    """The first mount is loaded before the guard, so it leaves the route open."""
    got = _fastify(
        tmp_path,
        {
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const fp = require("fastify-plugin");\n'
                "const auth = fp(async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                "});\n"
                'const sub = async (fastify) => { fastify.get("/items", async () => []); };\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                f"{early}\n"
                "app.register(auth);\n"
                'app.register(sub, { prefix: "/late" });\n'
                "module.exports = app;\n"
            ),
        },
    )
    assert "/items" in got
    assert got["/items"] != "protected"


def test_fastify_mount_in_hoisted_helper_called_before_fp_is_open(tmp_path: Path) -> None:
    """The helper is written below the guard but runs above it, so the route is open."""
    got = _fastify(
        tmp_path,
        {
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const fp = require("fastify-plugin");\n'
                "const auth = fp(async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                "});\n"
                'const sub = async (fastify) => { fastify.get("/items", async () => []); };\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                "mountSub();\n"
                "app.register(auth);\n"
                "function mountSub() { app.register(sub); }\n"
                "module.exports = app;\n"
            ),
        },
    )
    assert "/items" in got
    assert got["/items"] != "protected"


@pytest.mark.parametrize(
    ("path", "calls", "helpers"),
    [
        ("/x", "defineRoutes();", 'function defineRoutes() { app.get("/x", async () => []); }'),
        (
            "/items",
            "outer();",
            "function outer() { mountBefore(app); }\nfunction mountBefore(f) { f.register(sub); }",
        ),
    ],
)
def test_fastify_hoisted_route_or_helper_called_before_fp_is_open(
    tmp_path: Path, path: str, calls: str, helpers: str
) -> None:
    """Written below the guard, but called above it: the route is open."""
    got = _fastify(
        tmp_path,
        {
            "src/app.js": (
                'const Fastify = require("fastify");\n'
                'const fp = require("fastify-plugin");\n'
                "const auth = fp(async function (fastify) {\n"
                f'  fastify.addHook("onRequest", {FASTIFY_GUARD});\n'
                "});\n"
                'const sub = async (fastify) => { fastify.get("/items", async () => []); };\n'
                "const app = Fastify();\n"
                'app.register(require("@fastify/jwt"), { secret: "s" });\n'
                f"{calls}\n"
                "app.register(auth);\n"
                f"{helpers}\n"
                "module.exports = app;\n"
            ),
        },
    )
    assert path in got
    assert got[path] != "protected"
