# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Express .use() filtering, sub-router prefixing, and inline-handler linking."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.indexer import run_index
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.reach import query_reach
from arch_indexer.store import IndexStore


def _index_ts(tmp_path: Path) -> list[dict]:
    files = sorted(
        p
        for p in tmp_path.rglob("*")
        if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
    )
    unit = IndexUnit(
        unit_id="ts:express",
        name="express",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = TypeScriptPlugin().index_unit_tier2(unit, {})
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def test_express_use_filters_static_and_middleware(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        "const express = require('express');\n"
        "const cors = require('cors');\n"
        "const helmet = require('helmet');\n"
        "const app = express();\n"
        "function getHealth(req, res) { res.send('ok'); }\n"
        "function anyCatch(req, res) { res.send('any'); }\n"
        "app.use('/static', express.static('public'));\n"
        "app.use('/assets', serveStatic('dist'));\n"
        "app.use('/api', cors());\n"
        "app.use('/api', helmet());\n"
        "app.use('/api', (req, res, next) => { next(); });\n"
        "app.use('/err', (err, req, res, next) => { res.status(500).end(); });\n"
        "app.get('/health', getHealth);\n"
        "app.all('/any', anyCatch);\n"
    )
    routes = _index_ts(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert by_key == {("GET", "/health"), ("ALL", "/any")}


def test_express_same_file_and_nested_subrouter_prefix(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "const apiRouter = express.Router();\n"
        "const v1Router = express.Router();\n"
        "function listItems(req, res) { res.json([]); }\n"
        "function health(req, res) { res.send('ok'); }\n"
        "v1Router.get('/items', listItems);\n"
        "apiRouter.use('/v1', v1Router);\n"
        "app.use('/api', apiRouter);\n"
        "app.get('/health', health);\n"
    )
    routes = _index_ts(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert by_key == {("GET", "/api/v1/items"), ("GET", "/health")}


def test_express_cross_file_cjs_and_esm_subrouters_keep_routes(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "users.js").write_text(
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "function getUser(req, res) { res.json({}); }\n"
        "router.get('/:id', getUser);\n"
        "module.exports = router;\n"
    )
    (tmp_path / "routes" / "orders.js").write_text(
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "function listOrders(req, res) { res.json([]); }\n"
        "router.get('/', listOrders);\n"
        "module.exports = router;\n"
    )
    (tmp_path / "routes" / "auth.ts").write_text(
        "import { Router } from 'express';\n"
        "const authRouter = Router();\n"
        "function login(req: any, res: any) { res.json({}); }\n"
        "authRouter.post('/login', login);\n"
        "export default authRouter;\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import authRouter from './routes/auth';\n"
        "const usersRouter = require('./routes/users');\n"
        "const app = express();\n"
        "app.use('/users', usersRouter);\n"
        "app.use('/orders', require('./routes/orders'));\n"
        "app.use('/auth', authRouter);\n"
    )
    routes = _index_ts(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert by_key == {
        ("GET", "/users/:id"),
        ("GET", "/orders"),
        ("POST", "/auth/login"),
    }


def test_express_inline_handler_synthetic_linking_and_reach(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "server").mkdir(parents=True)
    (repo / "package.json").write_text(
        json.dumps({"name": "express-inline-test", "dependencies": {"express": "^4.18.0"}})
    )
    (repo / "server" / "db.js").write_text(
        "exports.fetchInfo = function fetchInfo() { return { ok: true }; };\n"
        "exports.saveOrder = function saveOrder() { return { id: 1 }; };\n"
    )
    (repo / "server" / "routes.js").write_text(
        "const express = require('express');\n"
        "const { fetchInfo, saveOrder } = require('./db');\n"
        "const router = express.Router();\n"
        "\n"
        "function registerRoutes(app) {\n"
        "  router.get('/info', async (req, res) => {\n"
        "    const data = fetchInfo();\n"
        "    res.json(data);\n"
        "  });\n"
        "\n"
        "  router.post('/orders', (req, res) => {\n"
        "    const order = saveOrder();\n"
        "    res.json(order);\n"
        "  });\n"
        "\n"
        "  app.use('/api', router);\n"
        "}\n"
        "\n"
        "module.exports = { registerRoutes };\n"
    )
    cache = tmp_path / "cache"
    main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    db_path = next((cache / "repos").glob("*/index.db"))
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT method, route_or_trigger, symbol_fqname, block_end_line "
            "FROM entrypoints WHERE kind = 'http' ORDER BY route_or_trigger"
        ).fetchall()
        assert len(rows) == 2
        by_route = {r[1]: r for r in rows}
        assert "/api/info" in by_route
        assert "/api/orders" in by_route
        info_fq = by_route["/api/info"][2]
        orders_fq = by_route["/api/orders"][2]
        assert info_fq is not None
        assert orders_fq is not None
        assert info_fq != orders_fq
        assert by_route["/api/info"][3] is not None
        assert by_route["/api/orders"][3] is not None

        info_reach = query_reach(conn, "server.db.fetchInfo")
        info_eps = {
            (c["entrypoint"]["method"], c["entrypoint"]["route_or_trigger"])
            for c in info_reach["chains"]
        }
        assert ("GET", "/api/info") in info_eps
        assert ("POST", "/api/orders") not in info_eps

        orders_reach = query_reach(conn, "server.db.saveOrder")
        orders_eps = {
            (c["entrypoint"]["method"], c["entrypoint"]["route_or_trigger"])
            for c in orders_reach["chains"]
        }
        assert ("POST", "/api/orders") in orders_eps
        assert ("GET", "/api/info") not in orders_eps


def test_express_named_router_imports_get_their_own_mount_prefix(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "admin.js").write_text(
        "const express = require('express');\n"
        "const publicRouter = express.Router();\n"
        "const adminRouter = express.Router();\n"
        "function listPublic(req, res) { res.json([]); }\n"
        "function listUsers(req, res) { res.json([]); }\n"
        "publicRouter.get('/items', listPublic);\n"
        "adminRouter.get('/users', listUsers);\n"
        "module.exports = { publicRouter, adminRouter };\n"
    )
    (tmp_path / "auth.ts").write_text(
        "import { Router } from 'express';\n"
        "export function authenticate(req: any, res: any, next: any) { next(); }\n"
        "export const authRouter = Router();\n"
        "function login(req: any, res: any) { res.json({}); }\n"
        "authRouter.post('/login', login);\n"
    )
    (tmp_path / "app.js").write_text(
        "const express = require('express');\n"
        "const { publicRouter, adminRouter } = require('./routes/admin');\n"
        "const { authenticate, authRouter } = require('./auth');\n"
        "const app = express();\n"
        "app.use('/public', publicRouter);\n"
        "app.use('/admin', adminRouter);\n"
        "app.use('/secure', authenticate);\n"
        "app.use('/auth', authRouter);\n"
    )
    routes = _index_ts(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]) for r in routes}
    assert by_key == {
        ("GET", "/public/items"),
        ("GET", "/admin/users"),
        ("POST", "/auth/login"),
    }


def test_express_wrapped_handler_binds_wrapped_function(tmp_path: Path) -> None:
    (tmp_path / "routes.js").write_text(
        "const express = require('express');\n"
        "const asyncHandler = require('express-async-handler');\n"
        "const router = express.Router();\n"
        "function getUser(req, res) { res.json({}); }\n"
        "function registerRoutes(app) {\n"
        "  router.get('/user', asyncHandler(getUser));\n"
        "  router.get('/opaque', makeHandler());\n"
        "  app.use('/api', router);\n"
        "}\n"
    )
    routes = _index_ts(tmp_path)
    by_route = {r["route_or_trigger"]: (r["name"], r["symbol_fqname"]) for r in routes}
    assert by_route == {
        "/api/user": ("getUser", "routes.getUser"),
        "/api/opaque": ("/api/opaque", None),
    }


def test_express_incremental_reindex_keeps_cross_file_prefix(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "package.json").write_text('{"name": "express-inc", "version": "1.0.0"}\n')
    users_file = tmp_path / "routes" / "users.js"
    users_file.write_text(
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "function getUser(req, res) { res.json({}); }\n"
        "router.get('/:id', getUser);\n"
        "module.exports = router;\n"
    )
    app_file = tmp_path / "app.js"
    app_file.write_text(
        "const express = require('express');\n"
        "const usersRouter = require('./routes/users');\n"
        "const app = express();\n"
        "app.use('/users', usersRouter);\n"
    )
    cache_dir = tmp_path / ".cache"
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    def _routes() -> set[tuple[str, str]]:
        with IndexStore(index_db) as store:
            return {
                (ep["method"], ep["route_or_trigger"])
                for ep in list_entrypoints(store.conn)
                if ep["kind"] == "http"
            }

    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    assert _routes() == {("GET", "/users/:id")}

    users_file.write_text(
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "function getUser(req, res) { res.json({ v: 2 }); }\n"
        "function delUser(req, res) { res.end(); }\n"
        "router.get('/:id', getUser);\n"
        "router.delete('/:id', delUser);\n"
        "module.exports = router;\n"
    )
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_dir)
    assert _routes() == {("GET", "/users/:id"), ("DELETE", "/users/:id")}

    app_file.write_text(
        "const express = require('express');\n"
        "const usersRouter = require('./routes/users');\n"
        "const app = express();\n"
        "app.use('/members', usersRouter);\n"
    )
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_dir)
    assert _routes() == {("GET", "/members/:id"), ("DELETE", "/members/:id")}


def test_express_bound_controller_method_binds_method_not_receiver(tmp_path: Path) -> None:
    (tmp_path / "routes.js").write_text(
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "function create(req, res) { res.end(); }\n"
        "const schema = {};\n"
        "class UserController {\n"
        "  getAll(req, res) { res.json([]); }\n"
        "}\n"
        "const userController = new UserController();\n"
        "const userService = {};\n"
        "router.get('/all', userController.getAll.bind(userController));\n"
        "router.post('/new', withSchema(create, schema));\n"
        "router.get('/users', makeListUsers(userService));\n"
    )
    routes = _index_ts(tmp_path)
    by_route = {r["route_or_trigger"]: (r["name"], r["symbol_fqname"]) for r in routes}
    assert by_route == {
        "/all": ("getAll", "routes.UserController.getAll"),
        "/new": ("create", "routes.create"),
        "/users": ("/users", None),
    }


def test_express_partial_reindex_widens_only_express_files(tmp_path: Path) -> None:
    files = {
        "app.js": (
            "const express = require('express');\n"
            "const users = require('./users');\n"
            "const app = express();\n"
            "app.use('/users', users);\n"
        ),
        "users.js": (
            "const { Router } = require('express');\n"
            "const router = Router();\n"
            "module.exports = router;\n"
        ),
        "a.tsx": "import { useRouter } from 'next/router';\nexport const A = () => useRouter();\n",
        "b.tsx": (
            "import i18n from 'i18next';\n"
            "import { useRouter } from 'next/router';\n"
            "i18n.use(plugin);\n"
            "export const B = () => useRouter();\n"
        ),
    }
    path_by_rel = {}
    for rel, text in files.items():
        (tmp_path / rel).write_text(text)
        path_by_rel[rel] = tmp_path / rel
    plugin = TypeScriptPlugin()
    assert plugin.partial_reindex_paths(path_by_rel, ["a.tsx"]) == ["a.tsx"]
    assert plugin.partial_reindex_paths(path_by_rel, ["users.js"]) == ["app.js", "users.js"]


def test_express_wrapper_calls_stay_unbound_except_bind_and_inline(tmp_path: Path) -> None:
    (tmp_path / "ctrl.js").write_text(
        "const express = require('express');\n"
        "const asyncHandler = require('express-async-handler');\n"
        "const router = express.Router();\n"
        "class CreateUserDto {}\n"
        "function create(req, res) { res.end(); }\n"
        "const userService = {};\n"
        "const userController = { getAll(req, res) { res.json([]); } };\n"
        "router.post('/new', withBody(CreateUserDto, create));\n"
        "router.get('/users', makeListUsers(userService));\n"
        "router.get('/all', userController.getAll.bind(userController));\n"
        "router.get('/x', asyncHandler(async (req, res) => {\n"
        "  res.json({});\n"
        "}));\n"
    )
    routes = {r["route_or_trigger"]: r for r in _index_ts(tmp_path)}
    assert set(routes) == {"/new", "/users", "/all", "/x"}
    assert routes["/new"]["symbol_fqname"] is None
    assert routes["/users"]["symbol_fqname"] is None
    assert routes["/all"]["symbol_fqname"] == "ctrl.userController.getAll"
    assert routes["/all"]["name"] == "getAll"
    assert routes["/x"]["symbol_fqname"] == "ctrl.<module>#L11"
    assert routes["/x"]["block_end_line"] == 13


def test_express_call_and_apply_handlers_stay_unbound(tmp_path: Path) -> None:
    (tmp_path / "routes.js").write_text(
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "const userService = {};\n"
        "const ctrl = {\n"
        "  makeListUsers(svc) { return (req, res) => res.json([]); },\n"
        "  makeGetUser(svc) { return (req, res) => res.json({}); },\n"
        "  getAll(req, res) { res.json([]); },\n"
        "};\n"
        "router.get('/users', ctrl.makeListUsers.call(ctrl, userService));\n"
        "router.get('/user', ctrl.makeGetUser.apply(ctrl, [userService]));\n"
        "router.get('/all', ctrl.getAll.bind(ctrl));\n"
    )
    routes = {r["route_or_trigger"]: r for r in _index_ts(tmp_path)}
    assert set(routes) == {"/users", "/user", "/all"}
    assert routes["/users"]["symbol_fqname"] is None
    assert routes["/user"]["symbol_fqname"] is None
    assert routes["/all"]["symbol_fqname"] == "routes.ctrl.getAll"
