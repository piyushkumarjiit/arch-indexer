# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Express router, app, mount guards, path scopes, and D10-D15."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_OPTIONAL,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
)
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.plugins.typescript_plugin import (
    TypeScriptPlugin,
    _regex_scopes,
    _scope_covers,
)


def _index_ts(tmp_path: Path) -> dict[tuple[str, str], dict]:
    files = sorted(
        p
        for p in tmp_path.rglob("*")
        if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
    )
    unit = IndexUnit(
        unit_id="ts:mount-auth",
        name="express",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = TypeScriptPlugin().index_unit_tier2(unit, {})
    return {
        (ep["method"], ep["route_or_trigger"]): ep for ep in res.entrypoints if ep["kind"] == "http"
    }


def _write_auth(tmp_path: Path) -> None:
    (tmp_path / "auth.ts").write_text(
        "export function requireAuth(req, res, next) {\n"
        "  if (!req.user) return res.status(401).json({ error: 'unauthorized' });\n"
        "  next();\n"
        "}\n"
        "export function optionalAuth(req, res, next) {\n"
        "  if (req.headers.authorization) { req.user = { id: 1 }; }\n"
        "  next();\n"
        "}\n"
    )


def test_router_use_order_and_api_vs_api_docs(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "app.get('/before', h);\n"
        "app.use('/api', requireAuth);\n"
        "app.get('/api/users', h);\n"
        "app.get('/api-docs', h);\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/before")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes[("GET", "/api/users")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(routes[("GET", "/api/users")]["auth_symbols_json"]) == ["requireAuth"]
    assert routes[("GET", "/api-docs")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert _scope_covers(("/api", "path", True), "/api-docs") is False
    assert _scope_covers(("/api", "path", True), "/api/users") is True


def test_mount_guard_parent_guard_and_optional_on_app(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "admin.ts").write_text(
        "import { Router } from 'express';\n"
        "const router = Router();\n"
        "router.get('/stats', (req, res) => res.json({}));\n"
        "export default router;\n"
    )
    (tmp_path / "articles.ts").write_text(
        "import { Router } from 'express';\n"
        "import { optionalAuth } from './auth';\n"
        "const router = Router();\n"
        "router.get('/', optionalAuth, (req, res) => res.json([]));\n"
        "export default router;\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import cors from 'cors';\n"
        "import { requireAuth } from './auth';\n"
        "import adminRouter from './admin';\n"
        "import articlesRouter from './articles';\n"
        "const app = express();\n"
        "app.use(cors());\n"
        "app.use('/admin', requireAuth, adminRouter);\n"
        "app.use('/articles', articlesRouter);\n"
        "app.get('/health', (req, res) => res.json({ ok: true }));\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/admin/stats")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/articles")]["auth_status"] == AUTH_STATUS_OPTIONAL
    # S1: Express never states public in 5b-2.
    assert routes[("GET", "/health")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert all(ep["auth_status"] != AUTH_STATUS_PUBLIC for ep in routes.values())


def test_unmounted_router_and_unknown_use_prefix(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "unmounted.ts").write_text(
        "import { Router } from 'express';\n"
        "import { optionalAuth } from './auth';\n"
        "const router = Router();\n"
        "router.get('/items', optionalAuth, (req, res) => res.json([]));\n"
        "export default router;\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "const app = express();\n"
        "function getPrefix() { return '/x'; }\n"
        "app.use(getPrefix(), requireAuth);\n"
        "app.get('/x/items', (req, res) => res.json([]));\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/items")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes[("GET", "/x/items")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_regex_table_limit_and_unsupported_regex(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "app.use(/^\\/$/, requireAuth);\n"
        "app.use(/^\\/(api|v2)/, requireAuth);\n"
        "app.use(/^\\/(?:v3|v4)\\/.*$/, requireAuth);\n"
        "app.use(/^\\/\\d+/, requireAuth);\n"
        "app.use(/^\\/(a|b)(c|d)(e|f)(g|h)(i|j)(k|l)/, requireAuth);\n"
        "app.get('/', h);\n"
        "app.get('/api/users', h);\n"
        "app.get('/v2/users', h);\n"
        "app.get('/v3/users', h);\n"
        "app.get('/open', h);\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/api/users")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/v2/users")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/v3/users")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/open")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED

    assert _regex_scopes(r"^\/$", "") == [("/", "exact", False)]
    assert _regex_scopes(r"^\/", "") == [("/", "exact", False)]
    assert _scope_covers(("/", "exact", False), "/") is True
    assert _scope_covers(("/", "exact", False), "/open") is False
    # "any" mode (from trailing .* / (.*)) matches without a path boundary.
    assert _scope_covers(("/", "any", False), "/open") is True
    assert _regex_scopes(r"^\/(a|b)(c|d)(e|f)(g|h)(i|j)(k|l)", "") == [None]
    assert _regex_scopes(r"^\/\d+", "") == [None]
    assert _regex_scopes(r"^\/api", "g") == [None]


def test_unsafe_control_flow_and_try_never_protected(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "const cond = Boolean(process.env.SECURE);\n"
        "if (cond) { app.use('/if-outside', requireAuth); }\n"
        "app.get('/if-outside/x', h);\n"
        "for (let i = 0; i < 1; i++) { app.use('/loop', requireAuth); }\n"
        "app.get('/loop/x', h);\n"
        "switch (process.env.MODE) { case 'a': app.use('/sw', requireAuth); }\n"
        "app.get('/sw/x', h);\n"
        "cond && app.use('/and', requireAuth);\n"
        "app.get('/and/x', h);\n"
        "try { app.use('/try-outside', requireAuth); } catch (e) {}\n"
        "app.get('/try-outside/x', h);\n"
        "function addLater() { app.use('/fn', requireAuth); }\n"
        "app.get('/fn/x', h);\n"
        "app.get('/after/x', h);\n"
        "app.use('/after', requireAuth);\n"
    )
    routes = _index_ts(tmp_path)
    for ep in routes.values():
        assert ep["auth_status"] != AUTH_STATUS_PROTECTED


def test_d10_conditional_branch_isolation(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "if (process.env.SECURE) { app.use(requireAuth); } else { app.get('/else', h); }\n"
        "try { app.use(requireAuth); } catch (e) { app.get('/catch', h); }\n"
        "process.env.SECURE ? app.use(requireAuth) : app.get('/ternary', h);\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/else")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes[("GET", "/catch")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes[("GET", "/ternary")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_d11_d12_d13_scope_edge_cases(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "app.use(/^api/, requireAuth);\n"
        "app.use(/^\\/API/, requireAuth);\n"
        "app.use('/wild/*', requireAuth);\n"
        "app.get('/api/users', h);\n"
        "app.get('/wild', h);\n"
        "app.get('/wild/items', h);\n"
    )
    routes = _index_ts(tmp_path)
    # D11 & D12: neither /^api/ nor case-sensitive /^\/API/ covers /api/users.
    assert routes[("GET", "/api/users")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    # D13: /wild/* does not cover bare /wild, but does cover /wild/items.
    assert routes[("GET", "/wild")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes[("GET", "/wild/items")]["auth_status"] == AUTH_STATUS_PROTECTED

    assert _regex_scopes(r"^api", "") == [None]
    assert _scope_covers(("/API", "path", False), "/api/users") is False
    assert _scope_covers(("/API", "path", True), "/api/users") is True
    assert _scope_covers(("/wild/*", "path", True), "/wild") is False
    assert _scope_covers(("/wild/*", "path", True), "/wild/") is True
    assert _scope_covers(("/wild/*", "path", True), "/wild/items") is True


def test_d14_guard_and_router_in_same_file(tmp_path: Path) -> None:
    (tmp_path / "auth.ts").write_text(
        "import { Router } from 'express';\n"
        "export const authRouter = Router();\n"
        "authRouter.post('/login', (req, res) => res.json({}));\n"
        "export function requireAuth(req, res, next) {\n"
        "  if (!req.user) return res.status(401).json({ error: 'unauthorized' });\n"
        "  next();\n"
        "}\n"
        "export function optionalAuth(req, res, next) {\n"
        "  if (req.headers.authorization) { req.user = { id: 1 }; }\n"
        "  next();\n"
        "}\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth, optionalAuth } from './auth';\n"
        "const app = express();\n"
        "app.use(requireAuth);\n"
        "app.get('/secret', optionalAuth, (req, res) => res.json({}));\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/secret")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(routes[("GET", "/secret")]["auth_symbols_json"]) == ["requireAuth"]


def test_d15_cjs_require_express_app(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "app.js").write_text(
        "const { optionalAuth } = require('./auth');\n"
        "const app = require('express')();\n"
        "app.get('/opt', optionalAuth, (req, res) => res.json({}));\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/opt")]["auth_status"] == AUTH_STATUS_OPTIONAL


def test_same_file_routers_same_prefix_do_not_collide(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "routers.ts").write_text(
        "import { Router } from 'express';\n"
        "const r1 = Router();\n"
        "const r2 = Router();\n"
        "r1.get('/pub', (req, res) => res.json({}));\n"
        "r2.get('/priv', (req, res) => res.json({}));\n"
        "export { r1 as pubNamed, r2 as privNamed };\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express, { Router } from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "import { pubNamed, privNamed } from './routers';\n"
        "const app = express();\n"
        "const pubLocal = Router();\n"
        "const privLocal = Router();\n"
        "pubLocal.get('/local-pub', (req, res) => res.json({}));\n"
        "privLocal.get('/local-priv', (req, res) => res.json({}));\n"
        "app.use('/api', pubLocal);\n"
        "app.use('/api', pubNamed);\n"
        "app.use('/api', requireAuth);\n"
        "app.use('/api', privLocal);\n"
        "app.use('/api', privNamed);\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/api/local-pub")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes[("GET", "/api/local-priv")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/api/pub")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes[("GET", "/api/priv")]["auth_status"] == AUTH_STATUS_PROTECTED


def test_multi_mounted_local_and_named_routers_not_protected(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "shared.ts").write_text(
        "import { Router } from 'express';\n"
        "export const sharedNamed = Router();\n"
        "sharedNamed.get('/named', (req, res) => res.json({}));\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express, { Router } from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "import { sharedNamed } from './shared';\n"
        "const app = express();\n"
        "const sharedLocal = Router();\n"
        "sharedLocal.get('/local', (req, res) => res.json({}));\n"
        "app.use('/admin', requireAuth, sharedLocal);\n"
        "app.use('/public', sharedLocal);\n"
        "app.use('/admin', requireAuth, sharedNamed);\n"
        "app.use('/public', sharedNamed);\n"
    )
    routes = _index_ts(tmp_path)
    for path in ("/admin/local", "/public/local", "/admin/named", "/public/named"):
        assert routes[("GET", path)]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_conditional_non_login_middleware_preserves_optional(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import morgan from 'morgan';\n"
        "import { optionalAuth } from './auth';\n"
        "const app = express();\n"
        "if (process.env.NODE_ENV !== 'production') {\n"
        "  app.use(morgan('dev'));\n"
        "}\n"
        "app.get('/articles', optionalAuth, (req, res) => res.json([]));\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/articles")]["auth_status"] == AUTH_STATUS_OPTIONAL


def test_regex_prefix_requires_separator_boundary(tmp_path: Path) -> None:
    _write_auth(tmp_path)
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth, optionalAuth } from './auth';\n"
        "import { unknownMw } from './unknown';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "app.use(/^\\/api\\//, unknownMw);\n"
        "app.get('/api/users', optionalAuth, h);\n"
        "app.use(/^\\/v2\\//, requireAuth);\n"
        "app.get('/v2/users', h);\n"
        "app.use(/^\\/doc/, unknownMw);\n"
        "app.get('/doc-items', optionalAuth, h);\n"
        "const app2 = express();\n"
        "app2.use(/^\\//, unknownMw);\n"
        "app2.get('/open', optionalAuth, h);\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/api/users")]["auth_status"] == AUTH_STATUS_OPTIONAL
    assert routes[("GET", "/v2/users")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes[("GET", "/doc-items")]["auth_status"] == AUTH_STATUS_OPTIONAL
    assert routes[("GET", "/open")]["auth_status"] == AUTH_STATUS_OPTIONAL


def test_regex_mount_path_separator_rules(tmp_path: Path) -> None:
    open_dir = tmp_path / "open_cases"
    open_dir.mkdir()
    _write_auth(open_dir)
    (open_dir / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "const h = (req, res) => res.json({});\n"
        "const a1 = express();\n"
        "a1.use(/^\\/api/, requireAuth);\n"
        "a1.get('/api-docs', h);\n"
        "const a2 = express();\n"
        "a2.use(/^\\/api\\//, requireAuth);\n"
        "a2.get('/api/users', h);\n"
        "const a3 = express();\n"
        "a3.use(/^\\/(api|v2)/, requireAuth);\n"
        "a3.get('/v20', h);\n"
        "const a4 = express();\n"
        "a4.use(/^\\/(api|v2)\\//, requireAuth);\n"
        "a4.get('/api/u', h);\n"
        "a4.get('/v2/x', h);\n"
        "const a5 = express();\n"
        "a5.use(/^\\//, requireAuth);\n"
        "a5.get('/open', h);\n"
        "const a6 = express();\n"
        "a6.use(['/api', /^\\/v2/], requireAuth);\n"
        "a6.get('/v2-docs', h);\n"
    )
    open_routes = _index_ts(open_dir)
    for path in ("/api-docs", "/api/users", "/v20", "/api/u", "/v2/x", "/open", "/v2-docs"):
        assert open_routes[("GET", path)]["auth_status"] != AUTH_STATUS_PROTECTED

    wild_dir = tmp_path / "wildcard_cases"
    wild_dir.mkdir()
    _write_auth(wild_dir)
    (wild_dir / "app.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './auth';\n"
        "const h = (req, res) => res.json({});\n"
        "const a7 = express();\n"
        "a7.use(/^\\/api.*/, requireAuth);\n"
        "a7.get('/api-docs', h);\n"
        "const a8 = express();\n"
        "a8.use(/^\\/api\\/.*$/, requireAuth);\n"
        "a8.get('/api/users', h);\n"
    )
    wild_routes = _index_ts(wild_dir)
    assert wild_routes[("GET", "/api-docs")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert wild_routes[("GET", "/api/users")]["auth_status"] == AUTH_STATUS_PROTECTED
