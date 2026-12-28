# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for TypeScript MountGraph integration (Express, Hono, Fastify)."""

from __future__ import annotations

import contextlib
import io
from pathlib import Path

from arch_indexer.core.auth_status import AUTH_STATUS_NOT_DETERMINED, AUTH_STATUS_PROTECTED
from arch_indexer.core.store import IndexStore
from arch_indexer.export_openapi import build_openapi_spec
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.inventory import build_inventory, format_inventory_text
from arch_indexer.query import _print_entrypoint_row, query_entrypoints


def _full_index(repo: Path, tmp_path: Path) -> tuple[IndexStore, dict]:
    cache = tmp_path / "cache"
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        run_index(repo, cache_dir=cache, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache)
    graph = build_graph(store, repo)
    return store, graph


def _http_rows(store: IndexStore) -> list[dict]:
    rows = store.conn.execute(
        "SELECT kind, method, route_or_trigger, symbol_fqname, "
        "auth_status, auth_symbols_json, confidence, file_path "
        "FROM entrypoints WHERE kind = 'http'"
    ).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# 1. Three traps from PR-2c plan
# ---------------------------------------------------------------------------


def test_hono_trailing_slash_with_mounted_prefix_not_partial(tmp_path: Path) -> None:
    """Trap 1: Hono trailing-slash sentinel must not collide with unknown-prefix '?'."""
    repo = tmp_path / "hono_slash"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (repo / "sub.ts").write_text(
        "import { Hono } from 'hono'\n"
        "export const list = (c: any) => c.json([])\n"
        "const sub = new Hono()\n"
        "sub.get('/users/', list)\n"
        "export default sub\n"
    )
    (repo / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "import sub from './sub'\n"
        "const app = new Hono()\n"
        "app.route('/v1', sub)\n"
        "export default app\n"
    )
    store, _ = _full_index(repo, tmp_path)
    try:
        rows = _http_rows(store)
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0]["route_or_trigger"] == "/v1/users"
    assert "?" not in rows[0]["route_or_trigger"]
    assert rows[0]["confidence"] == "exact"


def test_hono_imported_member_handler_exact_symbol(tmp_path: Path) -> None:
    """Trap 2: ctl.list must resolve to handlers.ctl.list, never handlers.list."""
    repo = tmp_path / "hono_handler"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (repo / "handlers.ts").write_text(
        "export const list = (c: any) => c.text('top')\n"
        "export const ctl = {\n"
        "  list: (c: any) => c.text('ctl'),\n"
        "}\n"
    )
    (repo / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "import { ctl } from './handlers'\n"
        "const app = new Hono()\n"
        "app.get('/x', ctl.list)\n"
        "export default app\n"
    )
    store, _ = _full_index(repo, tmp_path)
    try:
        rows = _http_rows(store)
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0]["route_or_trigger"] == "/x"
    assert rows[0]["symbol_fqname"] is not None
    assert rows[0]["symbol_fqname"].endswith(".ctl.list"), rows[0]["symbol_fqname"]


def test_two_parents_emit_two_routes_express_hono_fastify(tmp_path: Path) -> None:
    """Trap 3: Mounting a router at two prefixes emits one route per mount."""
    # Express
    exp = tmp_path / "exp"
    exp.mkdir()
    (exp / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (exp / "sub.ts").write_text(
        "import { Router } from 'express'\n"
        "const r = Router()\n"
        "r.get('/user', (_req, res) => res.send('ok'))\n"
        "export default r\n"
    )
    (exp / "app.ts").write_text(
        "import express from 'express'\n"
        "import sub from './sub'\n"
        "const app = express()\n"
        "app.use('/v1', sub)\n"
        "app.use('/v2', sub)\n"
    )
    store, _ = _full_index(exp, tmp_path / "c_exp")
    try:
        got_exp = {(r["method"], r["route_or_trigger"]) for r in _http_rows(store)}
    finally:
        store.close()
    assert got_exp == {("GET", "/v1/user"), ("GET", "/v2/user")}

    # Hono
    hono = tmp_path / "hono"
    hono.mkdir()
    (hono / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (hono / "sub.ts").write_text(
        "import { Hono } from 'hono'\n"
        "const sub = new Hono()\n"
        "sub.get('/user', (c) => c.text('ok'))\n"
        "export default sub\n"
    )
    (hono / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "import sub from './sub'\n"
        "const app = new Hono()\n"
        "app.route('/v1', sub)\n"
        "app.route('/v2', sub)\n"
        "export default app\n"
    )
    store, _ = _full_index(hono, tmp_path / "c_hono")
    try:
        got_hono = {(r["method"], r["route_or_trigger"]) for r in _http_rows(store)}
    finally:
        store.close()
    assert got_hono == {("GET", "/v1/user"), ("GET", "/v2/user")}

    # Fastify
    fst = tmp_path / "fst"
    fst.mkdir()
    (fst / "package.json").write_text('{"name":"app","dependencies":{"fastify":"^5.0.0"}}')
    (fst / "sub.ts").write_text(
        "import type { FastifyInstance } from 'fastify'\n"
        "export default async function sub(app: FastifyInstance) {\n"
        "  app.get('/user', async () => 'ok')\n"
        "}\n"
    )
    (fst / "server.ts").write_text(
        "import Fastify from 'fastify'\n"
        "import sub from './sub'\n"
        "const app = Fastify()\n"
        "app.register(sub, { prefix: '/v1' })\n"
        "app.register(sub, { prefix: '/v2' })\n"
    )
    store, _ = _full_index(fst, tmp_path / "c_fst")
    try:
        got_fst = {(r["method"], r["route_or_trigger"]) for r in _http_rows(store)}
    finally:
        store.close()
    assert got_fst == {("GET", "/v1/user"), ("GET", "/v2/user")}


# ---------------------------------------------------------------------------
# 2. Six OPEN-route shapes from item 8 (must NOT become protected)
# ---------------------------------------------------------------------------

_GUARD_TS = (
    "export function guard(req: any, res: any, next: any) {\n"
    "  if (!req.user) return res.status(401).json({ error: 'no' })\n"
    "  next()\n"
    "}\n"
)


def test_open_route_registered_before_use_guard(tmp_path: Path) -> None:
    repo = tmp_path / "open_before"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(_GUARD_TS)
    (repo / "app.ts").write_text(
        "import express from 'express'\n"
        "import { guard } from './auth'\n"
        "const app = express()\n"
        "app.get('/open', (_req, res) => res.send('ok'))\n"
        "app.use(guard)\n"
        "app.get('/secret', (_req, res) => res.send('ok'))\n"
    )
    store, _ = _full_index(repo, tmp_path)
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert by_path["/open"]["auth_status"] != AUTH_STATUS_PROTECTED


def test_open_use_inside_if_or_callback(tmp_path: Path) -> None:
    repo = tmp_path / "open_cond"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(_GUARD_TS)
    (repo / "app.ts").write_text(
        "import express from 'express'\n"
        "import { guard } from './auth'\n"
        "const app = express()\n"
        "if (process.env.ENABLE_AUTH) {\n"
        "  app.use(guard)\n"
        "}\n"
        "app.get('/maybe-open', (_req, res) => res.send('ok'))\n"
    )
    store, _ = _full_index(repo, tmp_path)
    try:
        rows = _http_rows(store)
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0]["auth_status"] != AUTH_STATUS_PROTECTED


def test_open_router_var_reassigned_after_guard(tmp_path: Path) -> None:
    repo = tmp_path / "open_reassign"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(_GUARD_TS)
    (repo / "app.ts").write_text(
        "import express, { Router } from 'express'\n"
        "import { guard } from './auth'\n"
        "const app = express()\n"
        "let r = Router()\n"
        "r.use(guard)\n"
        "r = Router()\n"
        "r.get('/open', (_req, res) => res.send('ok'))\n"
        "app.use('/api', r)\n"
    )
    store, _ = _full_index(repo, tmp_path)
    try:
        rows = _http_rows(store)
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0]["auth_status"] != AUTH_STATUS_PROTECTED


def test_open_same_router_attached_twice_one_guarded_one_not(tmp_path: Path) -> None:
    repo = tmp_path / "open_twice"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(_GUARD_TS)
    (repo / "sub.ts").write_text(
        "import { Router } from 'express'\n"
        "const r = Router()\n"
        "r.get('/items', (_req, res) => res.send('ok'))\n"
        "export default r\n"
    )
    (repo / "app.ts").write_text(
        "import express from 'express'\n"
        "import { guard } from './auth'\n"
        "import sub from './sub'\n"
        "const app = express()\n"
        "app.use('/public', sub)\n"
        "app.use('/private', guard, sub)\n"
    )
    store, _ = _full_index(repo, tmp_path)
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert set(by_path) == {"/public/items", "/private/items"}
    assert by_path["/public/items"]["auth_status"] != AUTH_STATUS_PROTECTED


def test_open_guard_attached_to_sibling_path(tmp_path: Path) -> None:
    repo = tmp_path / "open_sibling"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(_GUARD_TS)
    (repo / "app.ts").write_text(
        "import express from 'express'\n"
        "import { guard } from './auth'\n"
        "const app = express()\n"
        "app.use('/admin', guard)\n"
        "app.get('/health', (_req, res) => res.send('ok'))\n"
    )
    store, _ = _full_index(repo, tmp_path)
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert by_path["/health"]["auth_status"] != AUTH_STATUS_PROTECTED


def test_open_attached_router_reassigned_to_another(tmp_path: Path) -> None:
    repo = tmp_path / "open_reassigned_attached"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(_GUARD_TS)
    (repo / "app.ts").write_text(
        "import express, { Router } from 'express'\n"
        "import { guard } from './auth'\n"
        "const app = express()\n"
        "let sub = Router()\n"
        "sub.use(guard)\n"
        "app.use('/v1', sub)\n"
        "sub = Router()\n"
        "sub.get('/items', (_req, res) => res.send('ok'))\n"
        "app.use('/v2', sub)\n"
    )
    store, _ = _full_index(repo, tmp_path)
    try:
        rows = _http_rows(store)
    finally:
        store.close()
    v2_rows = [r for r in rows if r["route_or_trigger"] == "/v2/items"]
    assert v2_rows
    assert v2_rows[0]["auth_status"] != AUTH_STATUS_PROTECTED


# ---------------------------------------------------------------------------
# 3. Partial-prefix shapes from item 9 + query/inventory/openapi output
# ---------------------------------------------------------------------------


def _assert_partial_outputs(repo: Path, tmp_path: Path, expected_suffix: str) -> None:
    store, graph = _full_index(repo, tmp_path)
    try:
        rows = _http_rows(store)
        assert rows, f"expected routes in {repo}"
        matching = [r for r in rows if r["route_or_trigger"].endswith(expected_suffix)]
        assert matching, f"missing *{expected_suffix} in {rows}"
        for r in matching:
            assert r["confidence"] == "partial"
            assert "?" not in r["route_or_trigger"]
            assert r["auth_status"] == AUTH_STATUS_NOT_DETERMINED

        ep_out, _ = query_entrypoints(store.conn, kind="http")
        assert any(e.get("confidence") == "partial" for e in ep_out)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            for e in ep_out:
                if e.get("confidence") == "partial":
                    _print_entrypoint_row(e)
        assert "confidence=partial(beginning=unknown)" in buf.getvalue()

        inv = build_inventory(store.conn, graph)
        inv_text = format_inventory_text(inv)
        assert "[beginning unknown]" in inv_text

        spec = build_openapi_spec(store.conn, graph, repo_root=repo)
        paths = spec.get("paths", {})
        ops = [
            op for path_item in paths.values() for op in path_item.values() if isinstance(op, dict)
        ]
        assert any(op.get("x-arch-prefix-unknown") is True for op in ops)
    finally:
        store.close()


def test_partial_prefix_from_config_value(tmp_path: Path) -> None:
    repo = tmp_path / "partial_cfg"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (repo / "sub.ts").write_text(
        "import { Hono } from 'hono'\n"
        "const sub = new Hono()\n"
        "sub.get('/users', (c) => c.json([]))\n"
        "export default sub\n"
    )
    (repo / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "import sub from './sub'\n"
        "const cfg = { prefix: process.env.API_PREFIX }\n"
        "const app = new Hono()\n"
        "app.route(cfg.prefix, sub)\n"
        "export default app\n"
    )
    _assert_partial_outputs(repo, tmp_path / "c", "/users")


def test_partial_router_returned_by_wrapper(tmp_path: Path) -> None:
    repo = tmp_path / "partial_wrapper"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "app.ts").write_text(
        "import express, { Router } from 'express'\n"
        "function makeRouter() { return Router() }\n"
        "const r = makeRouter()\n"
        "r.get('/users', (_req, res) => res.send('ok'))\n"
        "const app = express()\n"
        "app.use('/api', r)\n"
    )
    _assert_partial_outputs(repo, tmp_path / "c", "/users")


def test_partial_router_passed_as_param_two_callers(tmp_path: Path) -> None:
    repo = tmp_path / "partial_param"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (repo / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "function mountUsers(r: Hono) {\n"
        "  r.get('/users', (c) => c.json([]))\n"
        "}\n"
        "const app = new Hono()\n"
        "const v1 = new Hono()\n"
        "const v2 = new Hono()\n"
        "mountUsers(v1)\n"
        "mountUsers(v2)\n"
        "app.route('/v1', v1)\n"
        "app.route('/v2', v2)\n"
        "export default app\n"
    )
    _assert_partial_outputs(repo, tmp_path / "c", "/users")


# ---------------------------------------------------------------------------
# 4. Fastify fp() vs plain plugin login encapsulation
# ---------------------------------------------------------------------------


def test_fastify_fp_escapes_hooks_plain_plugin_does_not(tmp_path: Path) -> None:
    from arch_indexer.core.mount_graph import MountGraph

    # 1. MountGraph level: fp() (escape_guards=True) lets hooks reach parent; plain does not.
    mg: MountGraph[str] = MountGraph()
    mg.add_mount("app", "auth_fp", prefix="", order_pos=10, escape_guards=True)
    mg.add_guard("auth_fp", order_pos=5, guard="authHook")
    mg.add_mount("app", "plain", prefix="/plain", order_pos=20, escape_guards=False)
    mg.add_guard("plain", order_pos=15, guard="plainHook")
    root_paths = mg.compose_route("app", path="/root", order_pos=30)
    plain_paths = mg.compose_route("plain", path="/inside", order_pos=25)
    assert root_paths[0].guards == ("authHook",)
    assert plain_paths[0].guards == ("authHook", "plainHook")

    # 2. End-to-end: plain plugin hook stays scoped to /plain/inside and never leaks to /root.
    repo = tmp_path / "fastify_plain_only"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"fastify":"^5.0.0"}}')
    (repo / "plain.js").write_text(
        "'use strict'\n"
        "module.exports = async function plainPlugin(fastify) {\n"
        "  fastify.addHook('preValidation', async (req, reply) => {\n"
        "    try { await req.jwtVerify() } catch (err) { reply.code(401).send('no') }\n"
        "  })\n"
        "  fastify.get('/inside', async () => 'ok')\n"
        "}\n"
    )
    (repo / "server.js").write_text(
        "'use strict'\n"
        "const Fastify = require('fastify')\n"
        "const app = Fastify()\n"
        "app.register(require('@fastify/jwt'), { secret: 's' })\n"
        "app.register(require('./plain'), { prefix: '/plain' })\n"
        "app.get('/root', async () => 'ok')\n"
        "module.exports = app\n"
    )
    store, _ = _full_index(repo, tmp_path / "c2")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert by_path["/root"]["auth_status"] != AUTH_STATUS_PROTECTED
    assert by_path["/plain/inside"]["auth_status"] == AUTH_STATUS_PROTECTED


# ---------------------------------------------------------------------------
# 5. Regression tests for review findings 1-8
# ---------------------------------------------------------------------------


def test_express_subrouter_local_path_guard_scope(tmp_path: Path) -> None:
    repo = tmp_path / "exp_local_scope"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(_GUARD_TS)
    (repo / "sub.ts").write_text(
        "import { Router } from 'express'\n"
        "import { guard } from './auth'\n"
        "const r = Router()\n"
        "r.use('/admin', guard)\n"
        "r.get('/admin/users', (_req, res) => res.send('ok'))\n"
        "r.use('/v1', guard)\n"
        "r.get('/public', (_req, res) => res.send('ok'))\n"
        "export default r\n"
    )
    (repo / "app.ts").write_text(
        "import express from 'express'\n"
        "import sub from './sub'\n"
        "const app = express()\n"
        "app.use('/v1', sub)\n"
    )
    store, _ = _full_index(repo, tmp_path / "c")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert by_path["/v1/admin/users"]["auth_status"] == AUTH_STATUS_PROTECTED
    assert by_path["/v1/public"]["auth_status"] != AUTH_STATUS_PROTECTED


def test_hono_ignores_non_hono_client_calls_and_parses_on_method(tmp_path: Path) -> None:
    repo = tmp_path / "hono_verified"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (repo / "index.ts").write_text(
        "import { createFactory } from 'hono/factory'\n"
        "import axios from 'axios'\n"
        "const factory = createFactory()\n"
        "const app = factory.createApp()\n"
        "app.on('POST', '/submit', async (c) => {\n"
        "  await axios.get('/upstream/items', { headers: {} })\n"
        "  return c.text('ok')\n"
        "})\n"
        "export default app\n"
    )
    store, _ = _full_index(repo, tmp_path / "c")
    try:
        got = {(r["method"], r["route_or_trigger"]) for r in _http_rows(store)}
    finally:
        store.close()
    assert got == {("POST", "/submit")}


def test_express_factory_middleware_not_dropped_as_wrapper_router(tmp_path: Path) -> None:
    repo = tmp_path / "exp_factory_mw"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(
        "export function requireRole(role: string) {\n"
        "  return (req: any, res: any, next: any) => {\n"
        "    if (!req.user) return res.status(401).json({ error: role })\n"
        "    next()\n"
        "  }\n"
        "}\n"
    )
    (repo / "app.ts").write_text(
        "import express from 'express'\n"
        "import { requireRole } from './auth'\n"
        "const app = express()\n"
        "const checkAdmin = requireRole('admin')\n"
        "app.use('/admin', checkAdmin)\n"
        "app.get('/admin/secret', (_req, res) => res.send('ok'))\n"
    )
    store, _ = _full_index(repo, tmp_path / "c")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert by_path["/admin/secret"]["auth_status"] == AUTH_STATUS_PROTECTED


def test_express_use_middleware_before_subrouter_mounts_at_root(tmp_path: Path) -> None:
    repo = tmp_path / "exp_mw_sub"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (repo / "auth.ts").write_text(_GUARD_TS)
    (repo / "sub.ts").write_text(
        "import { Router } from 'express'\n"
        "const r = Router()\n"
        "r.get('/profile', (_req, res) => res.send('ok'))\n"
        "export default r\n"
    )
    (repo / "app.ts").write_text(
        "import express from 'express'\n"
        "import { guard } from './auth'\n"
        "import sub from './sub'\n"
        "const app = express()\n"
        "app.use(guard, sub)\n"
    )
    store, _ = _full_index(repo, tmp_path / "c")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert "/profile" in by_path
    assert by_path["/profile"]["confidence"] != "partial"
    assert by_path["/profile"]["auth_status"] == AUTH_STATUS_PROTECTED


def test_hono_inline_and_function_local_apps_are_exact(tmp_path: Path) -> None:
    repo = tmp_path / "hono_local_exact"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (repo / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "export function createApp() {\n"
        "  const app = new Hono()\n"
        "  app.get('/health', (c) => c.text('ok'))\n"
        "  app.route('/v1', new Hono().get('/users', (c) => c.json([])))\n"
        "  return app\n"
        "}\n"
    )
    store, _ = _full_index(repo, tmp_path / "c")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert set(by_path) == {"/health", "/v1/users"}
    assert by_path["/health"]["confidence"] == "exact"
    assert by_path["/v1/users"]["confidence"] == "exact"


def test_fastify_autoload_nested_register_and_export_clause_fp(tmp_path: Path) -> None:
    repo = tmp_path / "fastify_autoload_nested"
    repo.mkdir()
    (repo / "package.json").write_text(
        '{"name":"app","dependencies":{"fastify":"^5.0.0","@fastify/autoload":"^6.0.0","fastify-plugin":"^5.0.0"}}'
    )
    (repo / "routes" / "api").mkdir(parents=True)
    (repo / "routes" / "api" / "index.ts").write_text(
        "import type { FastifyInstance } from 'fastify'\n"
        "export default async function api(fastify: FastifyInstance) {\n"
        "  fastify.register(async (sub) => {\n"
        "    sub.get('/users', async () => [])\n"
        "  }, { prefix: '/v1' })\n"
        "}\n"
    )
    (repo / "users.ts").write_text(
        "import type { FastifyInstance } from 'fastify'\n"
        "import fp from 'fastify-plugin'\n"
        "async function usersPlugin(app: FastifyInstance) {\n"
        "  app.get('/items', async () => [])\n"
        "}\n"
        "export default fp(usersPlugin)\n"
    )
    (repo / "named.ts").write_text(
        "import type { FastifyInstance } from 'fastify'\n"
        "async function namedPlugin(app: FastifyInstance) {\n"
        "  app.get('/things', async () => [])\n"
        "}\n"
        "export { namedPlugin }\n"
    )
    (repo / "server.ts").write_text(
        "import Fastify from 'fastify'\n"
        "import AutoLoad from '@fastify/autoload'\n"
        "import path from 'path'\n"
        "import usersPlugin from './users'\n"
        "import { namedPlugin } from './named'\n"
        "const app = Fastify()\n"
        "app.register(AutoLoad, { dir: path.join(__dirname, 'routes') })\n"
        "app.register(usersPlugin, { prefix: '/u' })\n"
        "app.register(namedPlugin, { prefix: '/n' })\n"
    )
    store, _ = _full_index(repo, tmp_path / "c")
    try:
        got = {r["route_or_trigger"] for r in _http_rows(store)}
    finally:
        store.close()
    assert "/api/v1/users" in got
    assert "/u/items" in got
    assert "/n/things" in got


def test_hono_namespace_imported_handler_no_star(tmp_path: Path) -> None:
    repo = tmp_path / "hono_ns_handler"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (repo / "handlers.ts").write_text("export const list = (c: any) => c.text('ok')\n")
    (repo / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "import * as handlers from './handlers'\n"
        "const app = new Hono()\n"
        "app.get('/x', handlers.list)\n"
        "export default app\n"
    )
    store, _ = _full_index(repo, tmp_path / "c")
    try:
        rows = _http_rows(store)
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0]["symbol_fqname"] is not None
    assert "*" not in rows[0]["symbol_fqname"]
    assert rows[0]["symbol_fqname"].endswith(".list")


def test_unknown_prefix_does_not_falsely_match_path_scoped_guard(tmp_path: Path) -> None:
    exp = tmp_path / "exp_unk_pfx"
    exp.mkdir()
    (exp / "package.json").write_text('{"name":"app","dependencies":{"express":"^4.19.0"}}')
    (exp / "auth.ts").write_text(_GUARD_TS)
    (exp / "sub.ts").write_text(
        "import { Router } from 'express'\n"
        "const r = Router()\n"
        "r.get('/users', (_req, res) => res.send('ok'))\n"
        "export default r\n"
    )
    (exp / "app.ts").write_text(
        "import express from 'express'\n"
        "import { guard } from './auth'\n"
        "import sub from './sub'\n"
        "const cfg = { prefix: process.env.API_PREFIX }\n"
        "const app = express()\n"
        "app.use('/users', guard)\n"
        "app.use(cfg.prefix, sub)\n"
    )
    store, _ = _full_index(exp, tmp_path / "c_exp")
    try:
        rows = _http_rows(store)
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0]["route_or_trigger"] == "/users"
    assert rows[0]["confidence"] == "partial"
    assert rows[0]["auth_status"] == AUTH_STATUS_NOT_DETERMINED

    hono = tmp_path / "hono_unk_base"
    hono.mkdir()
    (hono / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (hono / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "const cfg = { prefix: process.env.API_PREFIX as string }\n"
        "const needUser = async (c: any, next: any) => {\n"
        "  if (!c.get('user')) return c.text('no', 401)\n"
        "  await next()\n"
        "}\n"
        "const api = new Hono().basePath(cfg.prefix)\n"
        "api.use('/users/*', needUser)\n"
        "api.get('/users', (c) => c.json([]))\n"
        "export default api\n"
    )
    store, _ = _full_index(hono, tmp_path / "c_hono")
    try:
        rows = _http_rows(store)
    finally:
        store.close()
    assert len(rows) == 1
    assert rows[0]["route_or_trigger"] == "/users"
    assert rows[0]["confidence"] == "partial"
    assert rows[0]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_hono_chained_dynamic_basepath_does_not_poison_sibling_routes(tmp_path: Path) -> None:
    repo = tmp_path / "hono_chained_dyn_base"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (repo / "sub.ts").write_text(
        "import { Hono } from 'hono'\n"
        "const sub = new Hono()\n"
        "sub.get('/items', (c) => c.json([]))\n"
        "export default sub\n"
    )
    (repo / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "import sub from './sub'\n"
        "const cfg = { prefix: process.env.API_PREFIX as string }\n"
        "const needUser = async (c: any, next: any) => {\n"
        "  if (!c.get('user')) return c.text('no', 401)\n"
        "  await next()\n"
        "}\n"
        "const h = (c: any) => c.text('ok')\n"
        "const app = new Hono()\n"
        "app.use('/users/*', needUser)\n"
        "app.get('/health', h)\n"
        "app.basePath(cfg.prefix).get('/users', h)\n"
        "app.route('/v1', sub)\n"
        "export default app\n"
    )
    store, _ = _full_index(repo, tmp_path / "c")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert set(by_path) == {"/health", "/users", "/v1/items"}
    assert by_path["/health"]["confidence"] == "exact"
    assert by_path["/v1/items"]["confidence"] == "exact"
    assert by_path["/users"]["confidence"] == "partial"
    assert by_path["/users"]["auth_status"] != AUTH_STATUS_PROTECTED


def test_hono_basepath_use_guard_scope_unknown_vs_known(tmp_path: Path) -> None:
    need_user = (
        "const needUser = async (c: any, next: any) => {\n"
        "  if (!c.get('user')) return c.text('no', 401)\n"
        "  await next()\n"
        "}\n"
    )

    # 1. Dynamic basePath + .use('*', needUser) must not protect /health
    r1 = tmp_path / "dyn_star"
    r1.mkdir()
    (r1 / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (r1 / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "const cfg = { prefix: process.env.API_PREFIX as string }\n"
        + need_user
        + "const h = (c: any) => c.text('ok')\n"
        "const app = new Hono()\n"
        "app.basePath(cfg.prefix).use('*', needUser)\n"
        "app.get('/health', h)\n"
        "export default app\n"
    )
    store, _ = _full_index(r1, tmp_path / "c1")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert by_path["/health"]["auth_status"] != AUTH_STATUS_PROTECTED

    # 2. Dynamic basePath + bare .use(needUser) and .use('/admin/*', needUser)
    r2 = tmp_path / "dyn_bare_and_path"
    r2.mkdir()
    (r2 / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (r2 / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        "const cfg = { prefix: process.env.API_PREFIX as string }\n"
        + need_user
        + "const h = (c: any) => c.text('ok')\n"
        "const app = new Hono()\n"
        "app.basePath(cfg.prefix).use(needUser)\n"
        "app.basePath(cfg.prefix).use('/admin/*', needUser)\n"
        "app.get('/health', h)\n"
        "app.get('/admin/stats', h)\n"
        "export default app\n"
    )
    store, _ = _full_index(r2, tmp_path / "c2")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert by_path["/health"]["auth_status"] != AUTH_STATUS_PROTECTED
    assert by_path["/admin/stats"]["auth_status"] != AUTH_STATUS_PROTECTED

    # 3. Known basePath('/api').use('*', needUser) protects /api/* but not /health
    r3 = tmp_path / "known_api"
    r3.mkdir()
    (r3 / "package.json").write_text('{"name":"app","dependencies":{"hono":"^4.0.0"}}')
    (r3 / "index.ts").write_text(
        "import { Hono } from 'hono'\n"
        + need_user
        + "const h = (c: any) => c.text('ok')\n"
        "const app = new Hono()\n"
        "app.basePath('/api').use('*', needUser)\n"
        "app.get('/health', h)\n"
        "app.basePath('/api').get('/users', h)\n"
        "export default app\n"
    )
    store, _ = _full_index(r3, tmp_path / "c3")
    try:
        by_path = {r["route_or_trigger"]: r for r in _http_rows(store)}
    finally:
        store.close()
    assert by_path["/health"]["auth_status"] != AUTH_STATUS_PROTECTED
    assert by_path["/api/users"]["auth_status"] == AUTH_STATUS_PROTECTED




