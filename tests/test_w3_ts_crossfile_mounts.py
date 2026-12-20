# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for W3-1 TS/Express cross-file router mounts, barrels, chains, and const prefixes."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_ts(tmp_path: Path) -> list[dict]:
    files = sorted(
        p
        for p in tmp_path.rglob("*")
        if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
    )
    unit = IndexUnit(
        unit_id="ts:w3-1",
        name="w3-1",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = TypeScriptPlugin().index_unit_tier2(unit, {})
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def test_express_barrel_import_export_mount(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "auth.ts").write_text(
        "import { Router } from 'express';\n"
        "export const router = Router();\n"
        "router.post('/login', (req, res) => res.json({}));\n"
        "router.get('/me', (req, res) => res.json({}));\n"
    )
    (tmp_path / "routes" / "webhook.ts").write_text(
        "import { Router } from 'express';\n"
        "export const router = Router();\n"
        "router.post('/add', (req, res) => res.json({}));\n"
    )
    (tmp_path / "routes" / "index.ts").write_text(
        "import { router as auth } from './auth';\n"
        "import { router as webhook } from './webhook';\n"
        "export { auth, webhook };\n"
    )
    (tmp_path / "server.ts").write_text(
        "import express from 'express';\n"
        "import { auth, webhook } from './routes';\n"
        "const app = express();\n"
        "app.use('/auth', auth);\n"
        "app.use('/webhook', webhook);\n"
    )
    routes = _index_ts(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert by_key == {
        ("POST", "/auth/login"),
        ("GET", "/auth/me"),
        ("POST", "/webhook/add"),
    }


def test_express_readdir_glob_mount(tmp_path: Path) -> None:
    (tmp_path / "src" / "api").mkdir(parents=True)
    (tmp_path / "src" / "api" / "record.ts").write_text(
        "import { Router } from 'express';\n"
        "const router = Router();\n"
        "router.get('/robots', (req, res) => res.json([]));\n"
        "export default router;\n"
    )
    (tmp_path / "src" / "api" / "sdk.ts").write_text(
        "import { Router } from 'express';\n"
        "const router = Router();\n"
        "router.post('/sdk/crawl', (req, res) => res.json({}));\n"
        "export default router;\n"
    )
    (tmp_path / "src" / "server.ts").write_text(
        "import express from 'express';\n"
        "import path from 'path';\n"
        "import { readdirSync } from 'fs';\n"
        "const app = express();\n"
        "readdirSync(path.join(__dirname, 'api')).forEach((r) => {\n"
        "  const route = require(path.join(__dirname, 'api', r));\n"
        "  const router = route.default || route;\n"
        "  if (typeof router === 'function') {\n"
        "    app.use('/api', router);\n"
        "  }\n"
        "});\n"
    )
    routes = _index_ts(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert by_key == {
        ("GET", "/api/robots"),
        ("POST", "/api/sdk/crawl"),
    }


def test_express_chained_router_and_route_and_mounts(tmp_path: Path) -> None:
    (tmp_path / "v1.ts").write_text(
        "import { Router } from 'express';\n"
        "export default Router()\n"
        "  .get('/ping', (req, res) => res.send('pong'))\n"
        "  .post('/echo', (req, res) => res.send('echo'));\n"
    )
    (tmp_path / "v2.ts").write_text(
        "import { Router } from 'express';\n"
        "const r = Router().get('/status', (req, res) => res.send('ok'));\n"
        "export { r as v2Router };\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import v1 from './v1';\n"
        "import { v2Router } from './v2';\n"
        "const app = express();\n"
        "app.use('/v1', v1).use('/v2', v2Router);\n"
        "app.route('/items').get((req, res) => res.json([])).post((req, res) => res.json({}));\n"
    )
    routes = _index_ts(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert by_key == {
        ("GET", "/v1/ping"),
        ("POST", "/v1/echo"),
        ("GET", "/v2/status"),
        ("GET", "/items"),
        ("POST", "/items"),
    }


def test_express_string_const_prefixes_and_cjs_exports(tmp_path: Path) -> None:
    (tmp_path / "constants.ts").write_text("export const API_PREFIX = '/api';\n")
    (tmp_path / "users.js").write_text(
        "const router = require('express').Router();\n"
        "const USERS_PATH = '/users';\n"
        "router.get(USERS_PATH, (req, res) => res.json([]));\n"
        "module.exports = { usersRouter: router };\n"
    )
    (tmp_path / "health.js").write_text(
        "const router = require('express').Router();\n"
        "router.get('/health', (req, res) => res.send('ok'));\n"
        "module.exports = router;\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { API_PREFIX } from './constants';\n"
        "const { usersRouter } = require('./users');\n"
        "const healthRouter = require('./health');\n"
        "const V1 = `${API_PREFIX}/v1`;\n"
        "const app = express();\n"
        "const api = express.Router();\n"
        "api.use(usersRouter);\n"
        "app.use(V1, api);\n"
        "app.use(healthRouter);\n"
    )
    routes = _index_ts(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert by_key == {
        ("GET", "/api/v1/users"),
        ("GET", "/health"),
    }
