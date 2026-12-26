"""Express guards that drop a login error must not be labeled protected."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import (
    AUTH_STATUS_OPTIONAL,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    resolve_route_auth_status,
)
from arch_indexer.indexer import run_index

HEAD = """import express from "express";
async function getUser(req: any) {
  if (!req.headers.authorization) {
    throw new Error("Unauthorized");
  }
  return { id: "user-1" };
}
async function requireUser(req: any) {
  if (!req.headers.authorization) {
    throw new Error("Unauthorized");
  }
  return { id: "user-1" };
}
"""


def _status(tmp_path: Path, guard_body: str) -> str:
    app = (
        "const app = express();\n"
        f"async function guard(req: any, res: any, next: any) {{\n  {guard_body}\n}}\n"
        'app.get("/items", guard, (req, res) => res.json({ ok: true }));\n'
    )
    files = {
        "package.json": '{"dependencies": {"express": "4.19.0"}}',
        "src/app.ts": HEAD + app,
    }
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    cache = tmp_path.parent / f"{tmp_path.name}.cache"
    run_index(tmp_path, offline=True, tier2_only=True, cache_dir=cache)
    con = sqlite3.connect(RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache).index_db)
    con.row_factory = sqlite3.Row
    [row] = con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")
    return str(resolve_route_auth_status(dict(row)))


DROPPED_USED_WITHOUT_REFUSAL = {
    "catch_null_used": "const u = await getUser(req).catch(() => null); req.user = u; next();",
    "catch_undefined_used": (
        "const u = await getUser(req).catch(() => undefined); req.user = u; next();"
    ),
    "catch_empty_block_used": "const u = await getUser(req).catch(() => {}); req.user = u; next();",
    "then_two_args_null_used": (
        "const u = await getUser(req).then(u => u, () => null); req.user = u; next();"
    ),
}

DROPPED_UNCHECKED = {
    "catch_null_unchecked": "await getUser(req).catch(() => null); next();",
    "catch_undefined_unchecked": "await getUser(req).catch(() => undefined); next();",
    "catch_empty_block_unchecked": "await getUser(req).catch(() => {}); next();",
    "then_two_args_null_unchecked": "await getUser(req).then(u => u, () => null); next();",
}

REAL_REFUSALS = {
    "catch_null_then_401": (
        "const u = await getUser(req).catch(() => null);\n"
        "  if (!u) return res.status(401).end();\n"
        "  req.user = u;\n"
        "  next();"
    ),
    "catch_undefined_then_401": (
        "const u = await getUser(req).catch(() => undefined);\n"
        "  if (!u) return res.status(401).end();\n"
        "  next();"
    ),
    "await_require_user_no_catch": "await requireUser(req); next();",
    "catch_next": "getUser(req).then((u) => { req.user = u; next(); }).catch(next);",
    "catch_401": (
        "getUser(req).then((u) => { req.user = u; next(); }).catch(() => res.status(401).end());"
    ),
}


@pytest.mark.parametrize("case", list(DROPPED_USED_WITHOUT_REFUSAL))
def test_dropped_error_used_without_refusal_is_public(tmp_path: Path, case: str) -> None:
    status = _status(tmp_path, DROPPED_USED_WITHOUT_REFUSAL[case])
    assert status in {AUTH_STATUS_PUBLIC, AUTH_STATUS_OPTIONAL}


@pytest.mark.parametrize("case", list(DROPPED_UNCHECKED))
def test_dropped_error_unchecked_is_public(tmp_path: Path, case: str) -> None:
    status = _status(tmp_path, DROPPED_UNCHECKED[case])
    assert status in {AUTH_STATUS_PUBLIC, AUTH_STATUS_OPTIONAL}


@pytest.mark.parametrize("case", list(REAL_REFUSALS))
def test_real_refusal_stays_protected(tmp_path: Path, case: str) -> None:
    assert _status(tmp_path, REAL_REFUSALS[case]) == AUTH_STATUS_PROTECTED
