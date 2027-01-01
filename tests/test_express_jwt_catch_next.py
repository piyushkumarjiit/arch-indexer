# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Express/TS jwt.verify throw-to-catch bare-next() and fallthrough shapes."""
# ruff: noqa: E501

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import (
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    resolve_route_auth_status,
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
        unit_id="ts:jwt-catch",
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


def _index_repo(
    repo: Path, cache_name: str = ".cache", *, force_full: bool = False
) -> dict[str, dict]:
    cache = repo.parent / f"{repo.name}{cache_name}"
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache, force_full=force_full)
    con = sqlite3.connect(RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    finally:
        con.close()
    return {f"{r['method']} {r['route_or_trigger']}": r for r in rows}


def _assert_not_determined(ep: dict) -> None:
    assert ep["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert ep["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD
    assert ep["auth_symbols_json"] == "[]"


def _assert_protected(ep: dict) -> None:
    assert ep["auth_status"] == AUTH_STATUS_PROTECTED
    evidence = json.loads(ep["auth_evidence"] or "[]")
    assert evidence and any(evidence)


def test_express_jwt_verify_catch_bare_next_is_not_determined(tmp_path: Path) -> None:
    """Catch calling bare next() after jwt.verify throw, across header and Bearer extraction variants."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                "const swallow = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok, "k");\n'
                "    next();\n"
                "  } catch {\n"
                "    next();\n"
                "  }\n"
                "};\n"
                "const reqGetSwallow = (req: any, res: any, next: any) => {\n"
                '  const raw = req.get("Authorization");\n'
                "  if (!raw) return res.status(401).end();\n"
                "  try {\n"
                '    const tok = raw.split(" ")[1];\n'
                '    req.user = jwt.verify(tok, "k");\n'
                "    next();\n"
                "  } catch {\n"
                "    next();\n"
                "  }\n"
                "};\n"
                "const apiKeySwallow = (req: any, res: any, next: any) => {\n"
                '  const tok = req.headers["x-api-key"];\n'
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok.replace("Bearer ", ""), "k");\n'
                "    next();\n"
                "  } catch {\n"
                "    next();\n"
                "  }\n"
                "};\n"
                'app.get("/swallow", swallow, (req, res) => res.json({}));\n'
                'app.get("/req-get", reqGetSwallow, (req, res) => res.json({}));\n'
                'app.get("/api-key", apiKeySwallow, (req, res) => res.json({}));\n'
            ),
        },
    )
    for route in ("GET /swallow", "GET /req-get", "GET /api-key"):
        _assert_not_determined(eps[route])


def test_express_jwt_verify_catch_falsy_or_route_skip_next_is_not_determined(
    tmp_path: Path,
) -> None:
    """Catch calling next(null|undefined|false|''|'route'), trailing next('route'), or conditional catch."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                "const mk = (arg: any) => (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok, "k");\n'
                "    next();\n"
                "  } catch {\n"
                "    next(arg);\n"
                "  }\n"
                "};\n"
                "const gNull = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { next(null); }\n'
                "};\n"
                "const gUndef = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { next(undefined); }\n'
                "};\n"
                "const gFalse = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { next(false); }\n'
                "};\n"
                "const gEmpty = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { next(""); }\n'
                "};\n"
                "const gRoute = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { next("route"); }\n'
                "};\n"
                "const gTrailRoute = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); } catch {}\n'
                '  next("route");\n'
                "};\n"
                "const gCond = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok, "k");\n'
                "    next();\n"
                "  } catch (e: any) {\n"
                '    if (e.name === "TokenExpiredError") return res.status(401).end();\n'
                "    next();\n"
                "  }\n"
                "};\n"
                'app.get("/null", gNull, (req, res) => res.json({}));\n'
                'app.get("/undef", gUndef, (req, res) => res.json({}));\n'
                'app.get("/false", gFalse, (req, res) => res.json({}));\n'
                'app.get("/empty", gEmpty, (req, res) => res.json({}));\n'
                'app.get("/route", gRoute, (req, res) => res.json({}));\n'
                'app.get("/trail-route", gTrailRoute, (req, res) => res.json({}));\n'
                'app.get("/cond", gCond, (req, res) => res.json({}));\n'
            ),
        },
    )
    for route in (
        "GET /null",
        "GET /undef",
        "GET /false",
        "GET /empty",
        "GET /route",
        "GET /trail-route",
        "GET /cond",
    ):
        _assert_not_determined(eps[route])


def test_express_jwt_verify_catch_fallthrough_and_missing_return_not_determined(
    tmp_path: Path,
) -> None:
    """Empty/log-only catch fallthrough, missing-return 401 + next(), and nested try/catch swallow."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                "const gEmpty = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); } catch {}\n'
                "  next();\n"
                "};\n"
                "const gLog = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); } catch (e) { console.error(e); }\n'
                "  next();\n"
                "};\n"
                "const gMissingReturn = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok, "k");\n'
                "  } catch (e) {\n"
                "    res.status(401).end();\n"
                "  }\n"
                "  next();\n"
                "};\n"
                "const gNested = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                "    try {\n"
                '      req.user = jwt.verify(tok, "k");\n'
                "    } catch {}\n"
                "    next();\n"
                "  } catch {\n"
                "    return res.status(401).end();\n"
                "  }\n"
                "};\n"
                'app.get("/empty", gEmpty, (req, res) => res.json({}));\n'
                'app.get("/log", gLog, (req, res) => res.json({}));\n'
                'app.get("/missing-return", gMissingReturn, (req, res) => res.json({}));\n'
                'app.get("/nested", gNested, (req, res) => res.json({}));\n'
            ),
        },
    )
    for route in ("GET /empty", "GET /log", "GET /missing-return", "GET /nested"):
        _assert_not_determined(eps[route])


def test_express_jwt_verify_catch_missing_return_next_err_is_cautious_not_determined(
    tmp_path: Path,
) -> None:
    """Cautious loss: catch (e) { next(e); } followed by next() stays not_determined."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                "const gNextErrNoReturn = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok, "k");\n'
                "  } catch (e) {\n"
                "    next(e);\n"
                "  }\n"
                "  next();\n"
                "};\n"
                'app.get("/next-err-fallthrough", gNextErrNoReturn, (req, res) => res.json({}));\n'
            ),
        },
    )
    _assert_not_determined(eps["GET /next-err-fallthrough"])


def test_express_jwt_verify_helper_and_async_jose_swallow_not_determined(
    tmp_path: Path,
) -> None:
    """Helper returning null on jwt.verify catch, jose .catch(() => next()/null), and unawaited jwtVerify."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                'import * as jose from "jose";\n'
                "const app = express();\n"
                "function decode(tok: string) {\n"
                '  try { return jwt.verify(tok, "k"); } catch { return null; }\n'
                "}\n"
                "const gHelper = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  req.user = decode(tok);\n"
                "  next();\n"
                "};\n"
                "const gJoseNext = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  jose.jwtVerify(tok, new Uint8Array()).then(() => next()).catch(() => next());\n"
                "};\n"
                "const gJoseNull = async (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  req.user = await jose.jwtVerify(tok, new Uint8Array()).catch(() => null);\n"
                "  next();\n"
                "};\n"
                "const gJoseUnawaited = async (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                "    jose.jwtVerify(tok, new Uint8Array());\n"
                "  } catch {\n"
                "    return res.status(401).end();\n"
                "  }\n"
                "  next();\n"
                "};\n"
                'app.get("/helper", gHelper, (req, res) => res.json({}));\n'
                'app.get("/jose-next", gJoseNext, (req, res) => res.json({}));\n'
                'app.get("/jose-null", gJoseNull, (req, res) => res.json({}));\n'
                'app.get("/jose-unawaited", gJoseUnawaited, (req, res) => res.json({}));\n'
            ),
        },
    )
    for route in ("GET /helper", "GET /jose-next", "GET /jose-null", "GET /jose-unawaited"):
        _assert_not_determined(eps[route])


def test_express_multi_header_apikey_branch_then_jwt_swallow_not_determined(
    tmp_path: Path,
) -> None:
    """Multi-header guards (x-api-key + authorization) open regardless of header read order."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                "const gBothRead = (req: any, res: any, next: any) => {\n"
                '  const k = req.headers["x-api-key"];\n'
                "  const a = req.headers.authorization;\n"
                "  if (!k && !a) return res.status(401).end();\n"
                "  if (k) return res.status(403).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(a, "k");\n'
                "    next();\n"
                "  } catch {\n"
                "    next();\n"
                "  }\n"
                "};\n"
                "const gShortCircuit = (req: any, res: any, next: any) => {\n"
                '  const k = req.headers["x-api-key"];\n'
                "  if (k) return res.status(403).end();\n"
                "  const a = req.headers.authorization;\n"
                "  if (!a) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(a, "k");\n'
                "    next();\n"
                "  } catch {\n"
                "    next();\n"
                "  }\n"
                "};\n"
                'app.get("/both-read", gBothRead, (req, res) => res.json({}));\n'
                'app.get("/short-circuit", gShortCircuit, (req, res) => res.json({}));\n'
            ),
        },
    )
    _assert_not_determined(eps["GET /both-read"])
    _assert_not_determined(eps["GET /short-circuit"])


def test_express_jwt_verify_options_var_in_try_swallow_not_determined(
    tmp_path: Path,
) -> None:
    """jwt.verify(tok, key, VERIFY_OPTS) inside try (direct and via helper) with catch next()."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                'const VERIFY_OPTS = { algorithms: ["HS256"] as const };\n'
                "function verifyIt(tok: string) {\n"
                '  return jwt.verify(tok, "k", VERIFY_OPTS);\n'
                "}\n"
                "const gDirect = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok, "k", VERIFY_OPTS);\n'
                "    next();\n"
                "  } catch {\n"
                "    next();\n"
                "  }\n"
                "};\n"
                "const gHelper = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                "    req.user = verifyIt(tok);\n"
                "    next();\n"
                "  } catch {\n"
                "    next();\n"
                "  }\n"
                "};\n"
                'app.get("/opts-direct", gDirect, (req, res) => res.json({}));\n'
                'app.get("/opts-helper", gHelper, (req, res) => res.json({}));\n'
            ),
        },
    )
    _assert_not_determined(eps["GET /opts-direct"])
    _assert_not_determined(eps["GET /opts-helper"])


def test_express_helper_unreadable_branch_then_jwt_swallow_not_determined(
    tmp_path: Path,
) -> None:
    """Helper with an earlier unreadable switch branch followed by caught jwt.verify -> null."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                "function decodeAny(t: string) {\n"
                '  if (t.startsWith("Basic ")) {\n'
                "    switch (t.length) {\n"
                "      case 0:\n"
                "        return null;\n"
                "      default:\n"
                "        return { basic: true };\n"
                "    }\n"
                "  }\n"
                '  try { return jwt.verify(t, "k"); } catch { return null; }\n'
                "}\n"
                "const g = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  req.user = decodeAny(tok);\n"
                "  next();\n"
                "};\n"
                'app.get("/unreadable-branch", g, (req, res) => res.json({}));\n'
            ),
        },
    )
    _assert_not_determined(eps["GET /unreadable-branch"])


def test_express_jwt_verify_finally_and_switch_before_try_not_determined(
    tmp_path: Path,
) -> None:
    """try/catch/finally (loud finally) and switch-before-try across named, asyncHandler, inline arrow."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                "const asyncHandler = (fn: any) => (req: any, res: any, next: any) =>\n"
                "  Promise.resolve(fn(req, res, next)).catch(next);\n"
                "const gFinallyAssign = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); } catch {} finally { req.t = 1; }\n'
                "  next();\n"
                "};\n"
                "const gFinallyNext = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); } catch {} finally { next(); }\n'
                "};\n"
                "const gSwitchBefore = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  switch (req.method) { case "GET": break; }\n'
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { next(); }\n'
                "};\n"
                "const gAsyncHandler = asyncHandler(async (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); } catch {} finally { next(); }\n'
                "});\n"
                'app.get("/finally-assign", gFinallyAssign, (req, res) => res.json({}));\n'
                'app.get("/finally-next", gFinallyNext, (req, res) => res.json({}));\n'
                'app.get("/switch-before", gSwitchBefore, (req, res) => res.json({}));\n'
                'app.get("/async-handler", gAsyncHandler, (req, res) => res.json({}));\n'
                "app.get(\n"
                '  "/inline-finally",\n'
                "  (req: any, res: any, next: any) => {\n"
                "    const tok = req.headers.authorization;\n"
                "    if (!tok) return res.status(401).end();\n"
                '    try { req.user = jwt.verify(tok, "k"); } catch {} finally { next(); }\n'
                "  },\n"
                "  (req, res) => res.json({}),\n"
                ");\n"
            ),
        },
    )
    for route in (
        "GET /finally-assign",
        "GET /finally-next",
        "GET /switch-before",
        "GET /async-handler",
        "GET /inline-finally",
    ):
        _assert_not_determined(eps[route])


def test_express_jwt_decode_and_obj_lookup_in_catch_not_determined(
    tmp_path: Path,
) -> None:
    """catch { req.user = jwt.decode(tok) } and lookup({ token: tok }) followed by if (!req.user) 401."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                "const gDecode = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok, "k");\n'
                "  } catch {\n"
                "    req.user = jwt.decode(tok);\n"
                "  }\n"
                "  if (!req.user) return res.status(401).end();\n"
                "  next();\n"
                "};\n"
                "const gLookup = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  try {\n"
                '    req.user = jwt.verify(tok, "k");\n'
                "  } catch {\n"
                "    req.user = lookup({ token: tok });\n"
                "  }\n"
                "  if (!req.user) return res.status(401).end();\n"
                "  next();\n"
                "};\n"
                'app.get("/decode", gDecode, (req, res) => res.json({}));\n'
                'app.get("/lookup", gLookup, (req, res) => res.json({}));\n'
            ),
        },
    )
    _assert_not_determined(eps["GET /decode"])
    _assert_not_determined(eps["GET /lookup"])


def test_cross_framework_jwt_catch_swallow_not_determined_and_safe_protected(
    tmp_path: Path,
) -> None:
    """Hono, Next.js App Router, and NestJS CanActivate open shapes -> not_determined; safe -> protected."""
    hono_dir = tmp_path / "hono"
    hono_files = {
        "package.json": '{"dependencies": {"hono": "4.0.0"}}',
        "src/app.ts": (
            'import { Hono } from "hono";\n'
            'import { verify } from "hono/jwt";\n'
            "const app = new Hono();\n"
            "const openGuard = async (c: any, next: any) => {\n"
            '  const tok = c.req.header("authorization");\n'
            '  if (!tok) return c.text("no", 401);\n'
            '  try { await verify(tok, "k"); await next(); } catch { await next(); }\n'
            "};\n"
            "const safeGuard = async (c: any, next: any) => {\n"
            '  const tok = c.req.header("authorization");\n'
            '  if (!tok) return c.text("no", 401);\n'
            '  try { await verify(tok, "k"); } catch { return c.text("no", 401); }\n'
            "  await next();\n"
            "};\n"
            'app.get("/open", openGuard, (c) => c.json({ ok: true }));\n'
            'app.get("/safe", safeGuard, (c) => c.json({ ok: true }));\n'
        ),
    }
    for rel, text in hono_files.items():
        p = hono_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    hono_rows = _index_repo(hono_dir)
    assert resolve_route_auth_status(hono_rows["GET /open"]) == AUTH_STATUS_NOT_DETERMINED
    assert resolve_route_auth_status(hono_rows["GET /safe"]) == AUTH_STATUS_PROTECTED

    next_dir = tmp_path / "nextjs"
    next_files = {
        "package.json": '{"dependencies": {"next": "15.0.0", "jsonwebtoken": "9.0.0"}}',
        "app/api/open/route.ts": (
            'import { NextResponse } from "next/server";\n'
            'import jwt from "jsonwebtoken";\n'
            "export async function GET(req: any) {\n"
            '  const tok = req.headers.get("authorization");\n'
            "  if (!tok) return NextResponse.json({}, { status: 401 });\n"
            '  try { jwt.verify(tok, "k"); } catch {}\n'
            "  return NextResponse.json({ ok: true });\n"
            "}\n"
        ),
        "app/api/safe/route.ts": (
            'import { NextResponse } from "next/server";\n'
            'import jwt from "jsonwebtoken";\n'
            "export async function GET(req: any) {\n"
            '  const tok = req.headers.get("authorization");\n'
            "  if (!tok) return NextResponse.json({}, { status: 401 });\n"
            '  try { jwt.verify(tok, "k"); } catch { return NextResponse.json({}, { status: 401 }); }\n'
            "  return NextResponse.json({ ok: true });\n"
            "}\n"
        ),
    }
    for rel, text in next_files.items():
        p = next_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    next_rows = _index_repo(next_dir)
    assert resolve_route_auth_status(next_rows["GET /api/open"]) == AUTH_STATUS_NOT_DETERMINED
    assert resolve_route_auth_status(next_rows["GET /api/safe"]) == AUTH_STATUS_PROTECTED

    nest_dir = tmp_path / "nestjs"
    nest_eps = _index_ts(
        nest_dir,
        {
            "src/guards.ts": (
                'import { CanActivate, ExecutionContext, Injectable } from "@nestjs/common";\n'
                'import jwt from "jsonwebtoken";\n'
                "@Injectable()\n"
                "export class OpenGuard implements CanActivate {\n"
                "  canActivate(context: ExecutionContext): boolean {\n"
                "    const req = context.switchToHttp().getRequest();\n"
                "    const tok = req.headers.authorization;\n"
                "    if (!tok) return false;\n"
                '    try { jwt.verify(tok, "k"); return true; } catch { return true; }\n'
                "  }\n"
                "}\n"
                "@Injectable()\n"
                "export class SafeGuard implements CanActivate {\n"
                "  canActivate(context: ExecutionContext): boolean {\n"
                "    const req = context.switchToHttp().getRequest();\n"
                "    const tok = req.headers.authorization;\n"
                "    if (!tok) return false;\n"
                '    try { jwt.verify(tok, "k"); return true; } catch { return false; }\n'
                "  }\n"
                "}\n"
            ),
            "src/ctrl.ts": (
                'import { Controller, Get, UseGuards } from "@nestjs/common";\n'
                'import { OpenGuard, SafeGuard } from "./guards";\n'
                '@Controller("items")\n'
                "export class ItemsController {\n"
                '  @Get("open")\n'
                "  @UseGuards(OpenGuard)\n"
                "  getOpen() { return []; }\n"
                '  @Get("safe")\n'
                "  @UseGuards(SafeGuard)\n"
                "  getSafe() { return []; }\n"
                "}\n"
            ),
        },
    )
    assert nest_eps["GET /items/open"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert nest_eps["GET /items/safe"]["auth_status"] == AUTH_STATUS_PROTECTED


def test_express_pass1_next_route_controls_stay_not_determined(tmp_path: Path) -> None:
    """No-header return next('route') controls must stay not_determined and never become optional."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                "const app = express();\n"
                "const g1 = (req: any, res: any, next: any) => {\n"
                '  if (!req.headers.authorization) return next("route");\n'
                "  next();\n"
                "};\n"
                "const g2 = (req: any, res: any, next: any) => {\n"
                '  if (!req.headers.authorization) return next("route");\n'
                "  if (!req.user) return res.status(401).end();\n"
                "  next();\n"
                "};\n"
                'app.get("/r1", g1, (req, res) => res.json({}));\n'
                'app.get("/r2", g2, (req, res) => res.json({}));\n'
            ),
        },
    )
    assert eps["GET /r1"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert eps["GET /r2"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_express_jwt_verify_safe_catch_shapes_stay_protected(tmp_path: Path) -> None:
    """Safe catch, refusal, callback, multi-header, and header-presence controls stay protected."""
    eps = _index_ts(
        tmp_path,
        {
            "src/app.ts": (
                'import express from "express";\n'
                'import jwt from "jsonwebtoken";\n'
                "const app = express();\n"
                'const VERIFY_OPTS = { algorithms: ["HS256"] as const };\n'
                "function helperWithUnreadable(t: string) {\n"
                '  if (t.startsWith("Basic ")) { switch (t.length) { default: return { b: true }; } }\n'
                '  try { return jwt.verify(t, "k"); } catch { return null; }\n'
                "}\n"
                "const gNextErr = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch (err) { next(err); }\n'
                "};\n"
                "const gBearerSlice = (req: any, res: any, next: any) => {\n"
                "  const h = req.headers.authorization;\n"
                '  if (!h || !h.startsWith("Bearer ")) return res.status(401).end();\n'
                '  try { req.user = jwt.verify(h.slice(7), "k"); next(); } catch (err) { return next(err); }\n'
                "};\n"
                "const gCatch401 = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { return res.status(401).end(); }\n'
                "};\n"
                "const gCatch403 = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { res.status(403).end(); }\n'
                "};\n"
                "const gCatchThrow = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch (err) { throw err; }\n'
                "};\n"
                "const gCatchRouter = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); next(); } catch { next("router"); }\n'
                "};\n"
                "const gPostTryNull = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k"); } catch { req.user = null; }\n'
                "  if (!req.user) return res.status(401).end();\n"
                "  next();\n"
                "};\n"
                "const gMultiSwitchSafe = (req: any, res: any, next: any) => {\n"
                '  const k = req.headers["x-api-key"];\n'
                "  if (k) { switch (k) { default: return res.status(403).end(); } }\n"
                "  const a = req.headers.authorization;\n"
                "  if (!a) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(a, "k"); next(); } catch { return res.status(401).end(); }\n'
                "};\n"
                "const gOptsSafe = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { req.user = jwt.verify(tok, "k", VERIFY_OPTS); next(); } catch { return res.status(401).end(); }\n'
                "};\n"
                "const gCb3InTry = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { jwt.verify(tok, "k", (e: any, u: any) => { if (e) return res.status(401).end(); req.user = u; next(); }); } catch { return res.status(401).end(); }\n'
                "};\n"
                "const gCb3OutTry = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  jwt.verify(tok, "k", (e: any, u: any) => { if (e) return res.status(401).end(); req.user = u; next(); });\n'
                "};\n"
                "const gCb4InTry = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  try { jwt.verify(tok, "k", VERIFY_OPTS, (e: any, u: any) => { if (e) return res.status(401).end(); req.user = u; next(); }); } catch { return res.status(401).end(); }\n'
                "};\n"
                "const gHelperSafe = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  req.user = helperWithUnreadable(tok);\n"
                "  if (!req.user) return res.status(401).end();\n"
                "  next();\n"
                "};\n"
                "const gHdrOnlySwitch = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  switch (req.method) { case "GET": break; }\n'
                "  next();\n"
                "};\n"
                "const gCbSwitchBefore = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  switch (req.method) { case "GET": break; }\n'
                '  try { jwt.verify(tok, "k", (e: any, u: any) => { if (e) return res.status(401).end(); req.user = u; next(); }); } catch { return res.status(401).end(); }\n'
                "};\n"
                "const gUncaught = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                '  req.user = jwt.verify(tok, "k");\n'
                "  next();\n"
                "};\n"
                "const gHdrOnly = (req: any, res: any, next: any) => {\n"
                "  const tok = req.headers.authorization;\n"
                "  if (!tok) return res.status(401).end();\n"
                "  next();\n"
                "};\n"
                "const gDualBasicJwt = (req: any, res: any, next: any) => {\n"
                "  const h = req.headers.authorization;\n"
                "  if (!h) return res.status(401).end();\n"
                '  if (h.startsWith("Basic ")) return res.status(403).end();\n'
                '  try { req.user = jwt.verify(h, "k"); next(); } catch { return res.status(401).end(); }\n'
                "};\n"
                'app.get("/next-err", gNextErr, (req, res) => res.json({}));\n'
                'app.get("/bearer-slice", gBearerSlice, (req, res) => res.json({}));\n'
                'app.get("/catch-401", gCatch401, (req, res) => res.json({}));\n'
                'app.get("/catch-403", gCatch403, (req, res) => res.json({}));\n'
                'app.get("/catch-throw", gCatchThrow, (req, res) => res.json({}));\n'
                'app.get("/catch-router", gCatchRouter, (req, res) => res.json({}));\n'
                'app.get("/post-try-null", gPostTryNull, (req, res) => res.json({}));\n'
                'app.get("/multi-switch-safe", gMultiSwitchSafe, (req, res) => res.json({}));\n'
                'app.get("/opts-safe", gOptsSafe, (req, res) => res.json({}));\n'
                'app.get("/cb3-in", gCb3InTry, (req, res) => res.json({}));\n'
                'app.get("/cb3-out", gCb3OutTry, (req, res) => res.json({}));\n'
                'app.get("/cb4-in", gCb4InTry, (req, res) => res.json({}));\n'
                'app.get("/helper-safe", gHelperSafe, (req, res) => res.json({}));\n'
                'app.get("/hdr-only-switch", gHdrOnlySwitch, (req, res) => res.json({}));\n'
                'app.get("/cb-switch-before", gCbSwitchBefore, (req, res) => res.json({}));\n'
                'app.get("/uncaught", gUncaught, (req, res) => res.json({}));\n'
                'app.get("/hdr-only", gHdrOnly, (req, res) => res.json({}));\n'
                'app.get("/dual-basic-jwt", gDualBasicJwt, (req, res) => res.json({}));\n'
            ),
        },
    )
    for route in (
        "GET /next-err",
        "GET /bearer-slice",
        "GET /catch-401",
        "GET /catch-403",
        "GET /catch-throw",
        "GET /catch-router",
        "GET /post-try-null",
        "GET /multi-switch-safe",
        "GET /opts-safe",
        "GET /cb3-in",
        "GET /cb3-out",
        "GET /cb4-in",
        "GET /helper-safe",
        "GET /hdr-only-switch",
        "GET /cb-switch-before",
        "GET /uncaught",
        "GET /hdr-only",
        "GET /dual-basic-jwt",
    ):
        _assert_protected(eps[route])


def test_express_jwt_catch_helper_incremental_reindex_equivalence(
    tmp_path: Path,
) -> None:
    """Editing only helper.ts between open and safe catch yields identical incremental vs full status."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"dependencies": {"express": "4.18.0"}}', encoding="utf-8")
    (repo / "src" / "guard.ts").write_text(
        'import express from "express";\n'
        'import { verifyHelper } from "./helper";\n'
        "const app = express();\n"
        "const guard = (req: any, res: any, next: any) => {\n"
        "  const tok = req.headers.authorization;\n"
        "  if (!tok) return res.status(401).end();\n"
        "  verifyHelper(tok, res, next);\n"
        "};\n"
        'app.get("/x", guard, (req, res) => res.json({}));\n',
        encoding="utf-8",
    )
    open_helper = (
        'import jwt from "jsonwebtoken";\n'
        "export function verifyHelper(tok: string, res: any, next: any) {\n"
        '  try { jwt.verify(tok, "k"); next(); } catch { next(); }\n'
        "}\n"
    )
    safe_helper = (
        'import jwt from "jsonwebtoken";\n'
        "export function verifyHelper(tok: string, res: any, next: any) {\n"
        '  try { jwt.verify(tok, "k"); next(); } catch { return res.status(401).end(); }\n'
        "}\n"
    )

    (repo / "src" / "helper.ts").write_text(open_helper, encoding="utf-8")
    inc_open = _index_repo(repo, cache_name=".cache_inc")
    full_open = _index_repo(repo, cache_name=".cache_full_open", force_full=True)
    assert inc_open["GET /x"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert inc_open["GET /x"]["auth_status"] == full_open["GET /x"]["auth_status"]

    (repo / "src" / "helper.ts").write_text(safe_helper, encoding="utf-8")
    inc_safe = _index_repo(repo, cache_name=".cache_inc")
    full_safe = _index_repo(repo, cache_name=".cache_full_safe", force_full=True)
    assert inc_safe["GET /x"]["auth_status"] == AUTH_STATUS_PROTECTED
    assert inc_safe["GET /x"]["auth_status"] == full_safe["GET /x"]["auth_status"]

    (repo / "src" / "helper.ts").write_text(open_helper, encoding="utf-8")
    inc_open2 = _index_repo(repo, cache_name=".cache_inc")
    assert inc_open2["GET /x"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
