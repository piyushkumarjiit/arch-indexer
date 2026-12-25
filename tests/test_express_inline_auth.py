# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Express inline login guards, Class A libraries, R1-R5, and D01-D09."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.core.auth_resolver import (
    EXPRESS_SEMANTICS,
    GuardRef,
    ResolvedTarget,
    resolve_guards,
)
from arch_indexer.core.auth_status import (
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
)
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.indexer import run_index
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_ts(tmp_path: Path) -> dict[tuple[str, str], dict]:
    files = sorted(
        p
        for p in tmp_path.rglob("*")
        if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
    )
    unit = IndexUnit(
        unit_id="ts:inline-auth",
        name="express",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = TypeScriptPlugin().index_unit_tier2(unit, {})
    return {
        (ep["method"], ep["route_or_trigger"]): ep for ep in res.entrypoints if ep["kind"] == "http"
    }


def _make_resolver(files: dict[str, str]):
    def _resolve(name: str, from_file: str) -> ResolvedTarget | None:
        head, _, _rest = name.partition(".")
        for fp, src in files.items():
            if f"function {head}" in src or f"const {head}" in src or "export default" in src:
                return ResolvedTarget(kind="function", file_path=fp, source=src, symbol=name)
        return None

    return _resolve


def test_inline_guards_arrays_route_chain_and_unprotected_audit(tmp_path: Path) -> None:
    (tmp_path / "auth.ts").write_text(
        "export function requireAuth(req, res, next) {\n"
        "  if (!req.user) return res.status(401).json({ error: 'unauthorized' });\n"
        "  next();\n"
        "}\n"
        "export function optionalAuth(req, res, next) {\n"
        "  if (req.headers.authorization) { req.user = { id: 1 }; }\n"
        "  next();\n"
        "}\n"
        "export function rateLimit(req, res, next) {\n"
        "  next();\n"
        "}\n"
    )
    (tmp_path / "routes.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth, optionalAuth, rateLimit } from './auth';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "app.get('/inline', requireAuth, h);\n"
        "app.post('/array', [rateLimit, requireAuth], h);\n"
        "app.route('/chained').post(requireAuth, h);\n"
        "app.get('/optional', optionalAuth, h);\n"
        "app.get('/ratelimit', rateLimit, h);\n"
        "app.get('/public', h);\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/inline")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(routes[("GET", "/inline")]["auth_symbols_json"]) == ["requireAuth"]
    assert routes[("POST", "/array")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("POST", "/chained")]["auth_status"] == AUTH_STATUS_PROTECTED
    # Optional, rate-limit, and unguarded routes must never be marked protected or public in 5b-1.
    for key in [("GET", "/optional"), ("GET", "/ratelimit"), ("GET", "/public")]:
        assert routes[key].get("auth_status") != AUTH_STATUS_PROTECTED
        assert routes[key].get("auth_status") != AUTH_STATUS_PUBLIC
        assert json.loads(routes[key]["auth_symbols_json"]) == []


def test_incremental_reindex_when_only_guard_file_changes(tmp_path: Path) -> None:
    guard = tmp_path / "guard.ts"
    routes = tmp_path / "routes.ts"
    guard.write_text("export function requireAuth(req, res, next) {\n  next();\n}\n")
    routes.write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './guard';\n"
        "const app = express();\n"
        "app.get('/items', requireAuth, (req, res) => res.json([]));\n"
    )
    cache_inc = tmp_path / ".cache_inc"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_inc)

    # Now edit ONLY guard.ts so it refuses anonymous callers.
    guard.write_text(
        "export function requireAuth(req, res, next) {\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "}\n"
    )
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_inc)

    cache_full = tmp_path / ".cache_full"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_full)

    def _read_items(cache_dir: Path) -> tuple[str | None, str]:
        db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
        conn = sqlite3.connect(db_path)
        row = conn.execute(
            "SELECT auth_status, auth_symbols_json FROM entrypoints WHERE route_or_trigger='/items'"
        ).fetchone()
        conn.close()
        assert row is not None
        return row[0], row[1]

    inc_status, inc_syms = _read_items(cache_inc)
    full_status, full_syms = _read_items(cache_full)
    assert inc_status == full_status == AUTH_STATUS_PROTECTED
    assert inc_syms == full_syms


def test_r1_to_r5_and_passport_and_class_a(tmp_path: Path) -> None:
    # R1 (ES default + CJS module.exports), R2 (...rest with literals), R3 (library inside guard),
    # R4 (Promise/then/catch/await), R5 (unreadable helper).
    (tmp_path / "r1_default.js").write_text(
        "export default function(req, res, next) {\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "}\n"
    )
    (tmp_path / "r1_cjs.js").write_text(
        "module.exports = function(req, res, next) {\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "};\n"
    )
    (tmp_path / "helpers.ts").write_text(
        "import { expressjwt } from 'express-jwt';\n"
        "export function restGuard(...roles) {\n"
        "  return (req, res, next) => {\n"
        "    if (!req.user) return res.status(401).end();\n"
        "    next();\n"
        "  };\n"
        "}\n"
        "export function wrappedJwt(req, res, next) {\n"
        "  return expressjwt({ secret: 's', algorithms: ['HS256'] })(req, res, next);\n"
        "}\n"
        "export async function promiseProtected(req, res, next) {\n"
        "  await new Promise((resolve, reject) => {\n"
        "    if (!req.user) return reject(new Error('Unauthorized'));\n"
        "    resolve(true);\n"
        "  }).then(() => next());\n"
        "}\n"
        "export async function promiseCatchAllows(req, res, next) {\n"
        "  await new Promise((resolve, reject) => {\n"
        "    if (!req.user) return reject(new Error('Unauthorized'));\n"
        "    resolve(true);\n"
        "  }).then(() => next()).catch(() => next());\n"
        "}\n"
        "export function opaqueReadsId(req, res, next) {\n"
        "  const cfg = getUnknownConfig('auth');\n"
        "  if (cfg && !req.user) return res.status(401).end();\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "}\n"
        "export function opaqueNoId(req, res, next) {\n"
        "  const ok = checkOpaque();\n"
        "  if (!ok) return res.status(401).end();\n"
        "  next();\n"
        "}\n"
        "function getUnknownConfig(k) {\n"
        "  for (let i = 0; i < 3; i++) {}\n"
        "  return true;\n"
        "}\n"
        "function checkOpaque() {\n"
        "  for (let i = 0; i < 3; i++) {}\n"
        "  return false;\n"
        "}\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import passport from 'passport';\n"
        "import { expressjwt } from 'express-jwt';\n"
        "import r1Default from './r1_default';\n"
        "const r1Cjs = require('./r1_cjs');\n"
        "import {\n"
        "  restGuard,\n"
        "  wrappedJwt,\n"
        "  promiseProtected,\n"
        "  promiseCatchAllows,\n"
        "  opaqueReadsId,\n"
        "  opaqueNoId,\n"
        "} from './helpers';\n"
        "import { importedCb } from './unknown_cb';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "app.get('/r1-def', r1Default, h);\n"
        "app.get('/r1-cjs', r1Cjs, h);\n"
        "app.get('/r2-rest', restGuard('admin', 'user'), h);\n"
        "app.get('/r3-jwt', wrappedJwt, h);\n"
        "app.get('/r4-ok', promiseProtected, h);\n"
        "app.get('/r4-catch', promiseCatchAllows, h);\n"
        "app.get('/r5-id', opaqueReadsId, h);\n"
        "app.get('/r5-noid', opaqueNoId, h);\n"
        "app.get('/pp-jwt', passport.authenticate('jwt', { session: false }), h);\n"
        "app.get('/pp-local', passport.authenticate('local'), h);\n"
        "app.get('/pp-google', passport.authenticate('google', { scope: ['profile'] }), h);\n"
        "app.get('/pp-cb', passport.authenticate('jwt', importedCb), h);\n"
        "app.get('/ejwt-req', expressjwt({ secret: 's' }), h);\n"
        "app.get('/ejwt-opt', expressjwt({ secret: 's', credentialsRequired: false }), h);\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/r1-def")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/r1-cjs")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/r2-rest")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/r3-jwt")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/r4-ok")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/r4-catch")].get("auth_status") != AUTH_STATUS_PROTECTED
    assert routes[("GET", "/r5-id")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/r5-noid")].get("auth_status") != AUTH_STATUS_PROTECTED
    assert routes[("GET", "/pp-jwt")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/pp-local")].get("auth_status") != AUTH_STATUS_PROTECTED
    assert routes[("GET", "/pp-google")].get("auth_status") != AUTH_STATUS_PROTECTED
    assert routes[("GET", "/pp-cb")].get("auth_status") != AUTH_STATUS_PROTECTED
    assert routes[("GET", "/ejwt-req")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/ejwt-opt")].get("auth_status") != AUTH_STATUS_PROTECTED


def test_class_a_flask_httpauth_via_resolved_target_options() -> None:
    def _resolve(name: str, _from_file: str) -> ResolvedTarget | None:
        if name == "auth.login_required":
            return ResolvedTarget(kind="library", library_name="flask_httpauth", options={})
        if name == "auth.login_optional":
            return ResolvedTarget(
                kind="library", library_name="flask_httpauth", options={"optional": True}
            )
        return None

    res_req = resolve_guards([GuardRef("auth.login_required", "app.py")], _resolve)
    assert res_req.status == AUTH_STATUS_PROTECTED
    res_opt = resolve_guards([GuardRef("auth.login_optional", "app.py")], _resolve)
    assert res_opt.status != AUTH_STATUS_PROTECTED


def test_neon_defects_d01_to_d08(tmp_path: Path) -> None:
    (tmp_path / "auth.ts").write_text(
        "export function auth(req, res, next) {\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "}\n"
        "export const guard = auth;\n"
        "export const obj = {\n"
        "  required(req, res, next) {\n"
        "    if (!req.user) return res.status(401).end();\n"
        "    next();\n"
        "  }\n"
        "};\n"
    )
    (tmp_path / "cjs_auth.js").write_text(
        "module.exports = function(req, res, next) {\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "};\n"
    )
    # D06: circular default re-export
    (tmp_path / "cyc_a.ts").write_text("import b from './cyc_b'; export default b;\n")
    (tmp_path / "cyc_b.ts").write_text("import a from './cyc_a'; export default a;\n")
    # D07: empty new Promise()
    (tmp_path / "empty_promise.ts").write_text(
        "export async function emptyPromise(req, res, next) {\n"
        "  await new Promise();\n"
        "  next();\n"
        "}\n"
    )
    # D01, D02, D03, D04, D05, D06, D07, D08
    (tmp_path / "d01.js").write_text(
        "const express = require('express');\n"
        "let { auth } = require('./auth');\n"
        "auth = (req, res, next) => next();\n"
        "const app = express();\n"
        "app.get('/d01', auth, (req, res) => res.json({}));\n"
    )
    (tmp_path / "d02.ts").write_text(
        "import express from 'express';\n"
        "import * as ns from './auth';\n"
        "const app = express();\n"
        "function reg() {\n"
        "  const ns = { guard: (req, res, next) => next() };\n"
        "  app.get('/d02', ns.guard, (req, res) => res.json({}));\n"
        "}\n"
    )
    (tmp_path / "d03.ts").write_text(
        "import express from 'express';\n"
        "import { obj } from './auth';\n"
        "obj.required = (req, res, next) => next();\n"
        "const app = express();\n"
        "app.get('/d03', obj.required, (req, res) => res.json({}));\n"
    )
    (tmp_path / "d04.ts").write_text(
        "import express from 'express';\n"
        "import { guard } from './auth';\n"
        "const app = express();\n"
        "function registerPublic(guard: any) {\n"
        "  app.get('/d04', guard, (req, res) => res.json({}));\n"
        "}\n"
    )
    (tmp_path / "d05.ts").write_text(
        "import express from 'express';\n"
        "import { UnauthorizedError } from 'express-jwt';\n"
        "const app = express();\n"
        "app.get('/d05', UnauthorizedError(), (req, res) => res.json({}));\n"
    )
    (tmp_path / "d06_d07_d08.ts").write_text(
        "import express from 'express';\n"
        "import cyc from './cyc_a';\n"
        "import { emptyPromise } from './empty_promise';\n"
        "const app = express();\n"
        "const h = (req, res) => res.json({});\n"
        "app.get('/d06', cyc, h);\n"
        "app.get('/d07', emptyPromise, h);\n"
        "app.get('/d08', require('./cjs_auth'), h);\n"
    )

    routes = _index_ts(tmp_path)
    for p in ("/d01", "/d02", "/d03", "/d04", "/d05", "/d06", "/d07"):
        assert routes[("GET", p)].get("auth_status") != AUTH_STATUS_PROTECTED, p
    assert routes[("GET", "/d08")]["auth_status"] == AUTH_STATUS_PROTECTED


def test_neon_d09_opaque_scoped_and_rollback() -> None:
    a_src = """
    import { getFlag } from './a_flag';
    export function helperA() {
      return getFlag();
    }
    """
    a_flag_src = """
    export function getFlag() {
      for (let i = 0; i < 3; i++) {}
      return true;
    }
    """
    b_src = """
    import { getFlag } from './b_flag';
    export function helperB() {
      return getFlag();
    }
    """
    b_flag_src = """
    export function getFlag() {
      return false;
    }
    """
    guard_src = """
    import { helperA } from './a';
    import { helperB } from './b';
    export function guard(req, res, next) {
      helperA();
      const u = req.user;
      if (helperB() && !u) return res.status(401).end();
      next();
    }
    """

    def _resolve(name: str, from_file: str) -> ResolvedTarget | None:
        if name == "guard":
            return ResolvedTarget(
                "function", file_path="guard.ts", source=guard_src, symbol="guard"
            )
        if name == "helperA":
            return ResolvedTarget("function", file_path="a.ts", source=a_src, symbol="helperA")
        if name == "helperB":
            return ResolvedTarget("function", file_path="b.ts", source=b_src, symbol="helperB")
        if name == "getFlag" and from_file == "a.ts":
            return ResolvedTarget(
                "function", file_path="a_flag.ts", source=a_flag_src, symbol="getFlag"
            )
        if name == "getFlag" and from_file == "b.ts":
            return ResolvedTarget(
                "function", file_path="b_flag.ts", source=b_flag_src, symbol="getFlag"
            )
        return None

    res = resolve_guards([GuardRef("guard", "routes.ts")], _resolve, EXPRESS_SEMANTICS)
    assert res.status == "optional"
    assert res.reason is None


def test_validate_call_does_not_extract_arg_as_auth_middleware(tmp_path: Path) -> None:
    (tmp_path / "routes.ts").write_text(
        "import express from 'express';\n"
        "const app = express();\n"
        "function validate(x: any) { return (req, res, next) => next(); }\n"
        "const authSchema = {};\n"
        "app.post('/login', validate(authSchema), (req, res) => res.json({}));\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("POST", "/login")].get("auth_status") != AUTH_STATUS_PROTECTED
    assert json.loads(routes[("POST", "/login")]["auth_symbols_json"]) == []


def test_unresolved_guard_fails_closed() -> None:
    res = resolve_guards(
        [GuardRef("missingGuard", "routes.ts")],
        lambda _n, _f: None,
        EXPRESS_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_NOT_DETERMINED
    assert res.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_uptime_kuma_inline_route_patterns_pinned(tmp_path: Path) -> None:
    (tmp_path / "auth.js").write_text(
        "exports.apiAuth = function(req, res, next) {\n"
        "  if (!req.headers.authorization) return res.status(401).end();\n"
        "  next();\n"
        "};\n"
    )
    (tmp_path / "server.js").write_text(
        "const express = require('express');\n"
        "const { apiAuth } = require('./auth');\n"
        "const app = express();\n"
        "app.get('/api/info', apiAuth, (req, res) => res.json({}));\n"
        "app.get('/api/monitors', apiAuth, (req, res) => res.json([]));\n"
        "app.post('/mcp', apiAuth, (req, res) => res.json({}));\n"
        "app.get('/metrics', (req, res) => res.send('ok'));\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/api/info")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/api/monitors")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("POST", "/mcp")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert routes[("GET", "/metrics")].get("auth_status") != AUTH_STATUS_PROTECTED


def test_opaque_helper_called_later_with_req_fails_closed() -> None:
    guard_src = (
        "function guard(req, res, next) {\n"
        "  helper('init');\n"
        "  helper(req, res, next);\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "}\n"
    )
    helper_src = "function helper(a, b, c) { Promise.resolve(a); return unknownConfig(a, b, c); }\n"

    def _resolve(name: str, _from_file: str) -> ResolvedTarget | None:
        if name == "guard":
            return ResolvedTarget(
                "function", file_path="guard.ts", source=guard_src, symbol="guard"
            )
        if name == "helper":
            return ResolvedTarget(
                "function", file_path="helper.ts", source=helper_src, symbol="helper"
            )
        return None

    res = resolve_guards([GuardRef("guard", "routes.ts")], _resolve, EXPRESS_SEMANTICS)
    assert res.status == AUTH_STATUS_NOT_DETERMINED


def test_partial_reindex_widens_non_express_route_importer(tmp_path: Path) -> None:
    files = {
        "guard.ts": "export function requireAuth(req: any, res: any, next: any) { next(); }\n",
        "routes.ts": (
            "import { requireAuth } from './guard';\n"
            "export function register(app: any) {\n"
            "  app.get('/items', requireAuth, (_req: any, res: any) => res.json([]));\n"
            "}\n"
        ),
        "server.ts": (
            "import express from 'express';\n"
            "import fs from 'fs';\n"
            "const app = express();\n"
            "fs.readdirSync('./routes');\n"
        ),
    }
    path_by_rel = {}
    for rel, text in files.items():
        (tmp_path / rel).write_text(text)
        path_by_rel[rel] = tmp_path / rel
    widened = TypeScriptPlugin().partial_reindex_paths(path_by_rel, ["guard.ts"])
    assert "routes.ts" in widened
    assert "server.ts" in widened


def test_empty_route_chain_preserves_inline_guards(tmp_path: Path) -> None:
    (tmp_path / "guard.ts").write_text(
        "export function requireAuth(req: any, res: any, next: any) {\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "}\n"
    )
    (tmp_path / "router.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './guard';\n"
        "const router = express.Router();\n"
        "router.route('').post(requireAuth, (_req, res) => res.json({}));\n"
        "export default router;\n"
    )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import router from './router';\n"
        "const app = express();\n"
        "app.use('/items', router);\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("POST", "/items")]["auth_status"] == AUTH_STATUS_PROTECTED


def test_destructured_and_default_param_shadow_blocks_guard(tmp_path: Path) -> None:
    (tmp_path / "guard.ts").write_text(
        "export function requireAuth(req: any, res: any, next: any) {\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n"
        "}\n"
    )
    (tmp_path / "routes.ts").write_text(
        "import express from 'express';\n"
        "import { requireAuth } from './guard';\n"
        "const app = express();\n"
        "function regDestructured({ requireAuth }: any) {\n"
        "  app.get('/destructured', requireAuth, (_req, res) => res.json({}));\n"
        "}\n"
        "function regDefault(requireAuth = (_req: any, _res: any, next: any) => next()) {\n"
        "  app.get('/default', requireAuth, (_req, res) => res.json({}));\n"
        "}\n"
    )
    routes = _index_ts(tmp_path)
    assert routes[("GET", "/destructured")].get("auth_status") != AUTH_STATUS_PROTECTED
    assert routes[("GET", "/default")].get("auth_status") != AUTH_STATUS_PROTECTED
