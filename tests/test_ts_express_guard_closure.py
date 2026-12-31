# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Express/TypeScript login-error class, absent-cookie, and reason closure."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
)
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.indexer import run_index
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_ts(tmp_path: Path, files: dict[str, str]) -> dict[str, dict]:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    unit = IndexUnit(
        unit_id="ts:guard-closure",
        name="app",
        language="typescript",
        root_dir=tmp_path,
        files=sorted(tmp_path.rglob("*.ts")),
    )
    res = TypeScriptPlugin().index_unit_tier2(unit, {})
    return {
        f"{ep['method']} {ep['route_or_trigger']}": ep
        for ep in res.entrypoints
        if ep["kind"] == "http"
    }


def test_logged_guard_verified_token_and_mapped_error_class_is_protected(tmp_path: Path) -> None:
    """Test 1: logged-style guard with verified token and mapped error class is protected."""
    eps = _index_ts(
        tmp_path,
        {
            "src/errors.ts": (
                "export const ErrorMap = {\n"
                "  UNAUTHORIZED: 401,\n"
                "  FORBIDDEN: 403,\n"
                "} as const;\n"
                "export class AppError extends Error {\n"
                '  type = "UNKNOWN";\n'
                "}\n"
            ),
            "src/middleware.ts": (
                'import { verify } from "jsonwebtoken";\n'
                'import { AppError } from "./errors";\n'
                "class NotLoggedError extends AppError {\n"
                '  type = "UNAUTHORIZED" as const;\n'
                "}\n"
                "const baselogged = async (req: any, useQueryToken = false) => {\n"
                "  if (useQueryToken && req.query.token) {\n"
                "    const u = await lookupPublic(req.query.token);\n"
                "    if (u) return u;\n"
                "  }\n"
                "  const auth = req.cookies.token;\n"
                "  if (!auth) return null;\n"
                "  try {\n"
                '    const payload = verify(auth, "secret");\n'
                "    return payload ? await findUser(payload) : null;\n"
                "  } catch {\n"
                "    return null;\n"
                "  }\n"
                "};\n"
                "export const logged = async (req: any, res: any, next: any) => {\n"
                "  const user = await baselogged(req, false);\n"
                "  if (!user) throw new NotLoggedError();\n"
                "  req.user = user;\n"
                "  next();\n"
                "};\n"
                "export const isLoggedOrGuest = async (req: any, res: any, next: any) => {\n"
                "  const user = await baselogged(req, true);\n"
                "  if (!user) throw new NotLoggedError();\n"
                "  req.user = user;\n"
                "  next();\n"
                "};\n"
            ),
            "src/app.ts": (
                'import express from "express";\n'
                'import { ErrorMap, AppError } from "./errors";\n'
                'import { logged, isLoggedOrGuest } from "./middleware";\n'
                "const app = express();\n"
                'app.get("/me", logged, (req, res) => res.json({ ok: true }));\n'
                'app.get("/feed", isLoggedOrGuest, (req, res) => res.json({ ok: true }));\n'
                "app.use((err: any, req: any, res: any, next: any) => {\n"
                "  if (err instanceof AppError) {\n"
                "    return res.status(ErrorMap[err.type]).send(err);\n"
                "  }\n"
                "  return res.status(500).send(err);\n"
                "});\n"
            ),
        },
    )
    me = eps["GET /me"]
    assert me["auth_status"] == AUTH_STATUS_PROTECTED
    ev = json.loads(me["auth_evidence"])
    assert ev and ":" in ev[0]
    assert "src/middleware.ts:" in ev[0]

    # Test 2: same guard with query-token option on must remain not_determined.
    assert eps["GET /feed"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_next_with_literal_status_error_class_and_branch_mapping(tmp_path: Path) -> None:
    """next(new Err()) with literal 401/403 status or branch-mapped tag is protected."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                "class Direct401Error extends Error {\n"
                "  statusCode = 401;\n"
                "}\n"
                "class TaggedError extends Error {\n"
                '  code = "FORBIDDEN";\n'
                "}\n"
                "const g1 = (req: any, res: any, next: any) => {\n"
                "  if (!req.user) return next(new Direct401Error());\n"
                "  next();\n"
                "};\n"
                "const g2 = (req: any, res: any, next: any) => {\n"
                "  if (!req.user) return next(new TaggedError());\n"
                "  next();\n"
                "};\n"
                "const app = express();\n"
                'app.get("/a", g1, (req, res) => res.json({}));\n'
                'app.get("/b", g2, (req, res) => res.json({}));\n'
                "app.use((err: any, req: any, res: any, next: any) => {\n"
                '  if (err.code === "FORBIDDEN") return res.status(403).end();\n'
                "  res.status(500).end();\n"
                "});\n"
            ),
        },
    )
    assert eps["GET /a"]["auth_status"] == AUTH_STATUS_PROTECTED
    assert eps["GET /b"]["auth_status"] == AUTH_STATUS_PROTECTED


def test_cookie_presence_alone_and_invite_cookie_not_determined(tmp_path: Path) -> None:
    """Test 3: cookie presence check alone and invite cookie stay not_determined."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                "const cookieOnly = (req: any, res: any, next: any) => {\n"
                "  if (!req.cookies.session) return res.status(401).end();\n"
                "  next();\n"
                "};\n"
                "const inviteCookie = (req: any, res: any, next: any) => {\n"
                "  if (!req.cookies.invite) return res.status(401).end();\n"
                "  next();\n"
                "};\n"
                "const app = express();\n"
                'app.get("/c1", cookieOnly, (req, res) => res.json({}));\n'
                'app.get("/c2", inviteCookie, (req, res) => res.json({}));\n'
            ),
        },
    )
    assert eps["GET /c1"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert eps["GET /c2"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_error_class_without_valid_mapping_is_not_determined(tmp_path: Path) -> None:
    """Test 4: error class with no status, mapped to 200, or unmapped stays not_determined."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                "class AuthError extends Error {}\n"
                "class Mapped200Error extends Error {\n"
                '  type = "UNAUTHORIZED";\n'
                "}\n"
                "class UnmappedError extends Error {\n"
                '  type = "UNAUTHENTICATED";\n'
                "}\n"
                "const gNoStatus = (req: any, res: any, next: any) => {\n"
                "  if (!req.user) throw new AuthError();\n"
                "  next();\n"
                "};\n"
                "const g200 = (req: any, res: any, next: any) => {\n"
                "  if (!req.user) throw new Mapped200Error();\n"
                "  next();\n"
                "};\n"
                "const gUnmapped = (req: any, res: any, next: any) => {\n"
                "  if (!req.user) throw new UnmappedError();\n"
                "  next();\n"
                "};\n"
                "const app = express();\n"
                'app.get("/no-status", gNoStatus, (req, res) => res.json({}));\n'
                'app.get("/mapped-200", g200, (req, res) => res.json({}));\n'
                'app.get("/unmapped", gUnmapped, (req, res) => res.json({}));\n'
                "const TABLE = { UNAUTHORIZED: 200 };\n"
                "app.use((err: any, req: any, res: any, next: any) => {\n"
                "  res.status(TABLE[err.type] || 500).end();\n"
                "});\n"
            ),
        },
    )
    assert eps["GET /no-status"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert eps["GET /mapped-200"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert eps["GET /unmapped"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_catch_calling_next_without_error_is_not_determined(tmp_path: Path) -> None:
    """Test 5: a catch block that calls next() without an error makes the guard not_determined."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                "class Auth401Error extends Error {\n"
                "  status = 401;\n"
                "}\n"
                "const g = (req: any, res: any, next: any) => {\n"
                "  try {\n"
                "    if (!req.user) throw new Auth401Error();\n"
                "    next();\n"
                "  } catch {\n"
                "    next();\n"
                "  }\n"
                "};\n"
                "const app = express();\n"
                'app.get("/swallowed", g, (req, res) => res.json({}));\n'
            ),
        },
    )
    assert eps["GET /swallowed"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_root_prefix_gate_startswith_api_is_not_determined(tmp_path: Path) -> None:
    """Test 6: root prefix gate req.url.startsWith('/api') stays not_determined.

    Express matches routes case-insensitively, so a request to ``/API/user`` or
    ``/Api/user`` bypasses ``req.url.startsWith('/api')`` and reaches the handler.
    """
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                "const app = express();\n"
                "app.use((req: any, res: any, next: any) => {\n"
                '  if (req.url.startsWith("/api") && !req.user) {\n'
                "    return res.sendStatus(401);\n"
                "  }\n"
                "  next();\n"
                "});\n"
                'app.get("/api/user", (req, res) => res.json({ ok: true }));\n'
            ),
        },
    )
    assert eps["GET /api/user"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_fastify_unguarded_and_openapi_routes_carry_reason(tmp_path: Path) -> None:
    """Test 7: Fastify, unguarded Express, and OpenAPI not_determined routes carry a reason."""
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"fastify": "4.0.0", "express": "4.19.0"}}', encoding="utf-8"
    )
    (tmp_path / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "src" / "fastify_app.ts").write_text(
        'import Fastify from "fastify";\n'
        "const f = Fastify();\n"
        'f.get("/health", async () => ({ ok: true }));\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "express_app.ts").write_text(
        'import express from "express";\n'
        "const app = express();\n"
        'app.get("/open", (req, res) => res.json({ ok: true }));\n',
        encoding="utf-8",
    )
    (tmp_path / "openapi.yaml").write_text(
        "openapi: 3.0.0\n"
        "info:\n"
        "  title: Demo\n"
        "  version: 1.0.0\n"
        "paths:\n"
        "  /open:\n"
        "    get:\n"
        "      responses:\n"
        '        "200":\n'
        "          description: ok\n"
        "  /spec-only:\n"
        "    get:\n"
        "      responses:\n"
        '        "200":\n'
        "          description: ok\n",
        encoding="utf-8",
    )
    cache = tmp_path.parent / f"{tmp_path.name}.cache"
    run_index(tmp_path, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    assert rows
    for row in rows:
        if row["auth_status"] == AUTH_STATUS_NOT_DETERMINED:
            assert row["auth_status_reason"]
    by_route = {(r["route_or_trigger"], r["rule_id"]): r for r in rows}
    assert by_route[("/health", None)]["auth_status_reason"] == AUTH_REASON_FRAMEWORK_NOT_READ
    assert by_route[("/spec-only", "route_source:openapi")]["auth_status_reason"] == (
        AUTH_REASON_NO_GUARD_DECORATOR
    )
