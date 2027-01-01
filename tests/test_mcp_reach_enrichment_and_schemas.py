# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-2: reach entrypoint enrichment, staleness_warning, and honest tool schemas."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers


def _seed_reach_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                {
                    "path": "src/api/routes.py",
                    "module": "mod:api",
                    "language": "python",
                    "sha256": "f1",
                    "line_count": 50,
                    "tier": "tree-sitter",
                },
                {
                    "path": "src/svc/orders.py",
                    "module": "mod:svc",
                    "language": "python",
                    "sha256": "f2",
                    "line_count": 30,
                    "tier": "tree-sitter",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.api.routes.create_order",
                    "name": "create_order",
                    "kind": "function",
                    "file_path": "src/api/routes.py",
                    "start_line": 10,
                    "end_line": 18,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "app.api.routes.health",
                    "name": "health",
                    "kind": "function",
                    "file_path": "src/api/routes.py",
                    "start_line": 22,
                    "end_line": 25,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s2",
                },
                {
                    "fqname": "app.api.routes.feed",
                    "name": "feed",
                    "kind": "function",
                    "file_path": "src/api/routes.py",
                    "start_line": 30,
                    "end_line": 35,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s3",
                },
                {
                    "fqname": "app.api.routes.unknown_ep",
                    "name": "unknown_ep",
                    "kind": "function",
                    "file_path": "src/api/routes.py",
                    "start_line": 40,
                    "end_line": 45,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s4",
                },
                {
                    "fqname": "app.api.routes.cli_sync",
                    "name": "cli_sync",
                    "kind": "function",
                    "file_path": "src/api/routes.py",
                    "start_line": 47,
                    "end_line": 50,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s5",
                },
                {
                    "fqname": "app.svc.orders.save_order",
                    "name": "save_order",
                    "kind": "function",
                    "file_path": "src/svc/orders.py",
                    "start_line": 5,
                    "end_line": 15,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s6",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "create_order",
                    "method": "post",
                    "route_or_trigger": "/api/orders",
                    "file_path": "src/api/routes.py",
                    "line": 10,
                    "symbol_fqname": "app.api.routes.create_order",
                    "auth_symbols_json": json.dumps(["login_required"]),
                    "auth_status": "protected",
                    "auth_evidence": json.dumps(["src/api/routes.py:9"]),
                },
                {
                    "kind": "http",
                    "name": "health",
                    "method": "get",
                    "route_or_trigger": "/health",
                    "file_path": "src/api/routes.py",
                    "line": 22,
                    "symbol_fqname": "app.api.routes.health",
                    "auth_status": "public",
                    "auth_status_reason": "no_guard_decorator_found",
                },
                {
                    "kind": "http",
                    "name": "feed",
                    "method": "get",
                    "route_or_trigger": "/api/feed",
                    "file_path": "src/api/routes.py",
                    "line": 30,
                    "symbol_fqname": "app.api.routes.feed",
                    "auth_status": "optional",
                    "auth_evidence": json.dumps(["src/api/routes.py:29"]),
                },
                {
                    "kind": "http",
                    "name": "unknown_ep",
                    "method": "delete",
                    "route_or_trigger": "/api/orders/{id}",
                    "file_path": "src/api/routes.py",
                    "line": 40,
                    "symbol_fqname": "app.api.routes.unknown_ep",
                    "auth_status": "not_determined",
                    "auth_status_reason": "unresolved_guard",
                },
                {
                    "kind": "cli",
                    "name": "cli_sync",
                    "method": "",
                    "route_or_trigger": "orders:sync",
                    "file_path": "src/api/routes.py",
                    "line": 47,
                    "symbol_fqname": "app.api.routes.cli_sync",
                    "auth_status": "not_determined",
                },
            ]
        )
        store.replace_call_edges(
            [
                {
                    "caller_fqname": fq,
                    "callee_fqname": "app.svc.orders.save_order",
                    "file_path": "src/api/routes.py",
                    "line": line,
                    "edge_kind": "direct",
                }
                for fq, line in (
                    ("app.api.routes.create_order", 12),
                    ("app.api.routes.health", 24),
                    ("app.api.routes.feed", 32),
                    ("app.api.routes.unknown_ep", 42),
                    ("app.api.routes.cli_sync", 49),
                )
            ]
        )
    finally:
        store.close()
    (repo / "docs").mkdir(parents=True, exist_ok=True)
    (repo / "docs" / "graph.json").write_text(
        json.dumps({"schema_version": "1.2", "nodes": [], "edges": []}), encoding="utf-8"
    )
    return repo, cache_dir


@pytest.mark.parametrize(
    ("fqname", "exp_method", "exp_status", "exp_proof"),
    [
        (
            "app.api.routes.create_order",
            "POST",
            "protected",
            "rule:python.login src/api/routes.py:9",
        ),
        (
            "app.api.routes.health",
            "GET",
            "public",
            "rule:python.login no_guard_decorator_found",
        ),
        (
            "app.api.routes.feed",
            "GET",
            "optional",
            "rule:python.login src/api/routes.py:29",
        ),
        (
            "app.api.routes.unknown_ep",
            "DELETE",
            "not_determined",
            "unknown:unresolved_guard",
        ),
    ],
)
def test_reach_enriches_http_entrypoints_with_method_auth_and_proof(
    tmp_path: Path,
    fqname: str,
    exp_method: str,
    exp_status: str,
    exp_proof: str,
) -> None:
    repo, cache_dir = _seed_reach_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch(
            "reach",
            {"target": "app.svc.orders.save_order", "direction": "backward", "max_depth": 2},
        )
        assert res["found"] is True
        by_fq = {n["fqname"]: n for n in res["nodes"]}
        eps = by_fq[fqname]["entrypoints"]
        assert len(eps) == 1
        ep = eps[0]
        assert ep["kind"] == "http"
        assert ep["method"] == exp_method
        assert ep["file_line"].startswith("src/api/routes.py:")
        assert ep["login_status"] == exp_status
        assert ep["login_proof"] == exp_proof
    finally:
        handlers.close()


def test_reach_omits_login_proof_on_non_http_entrypoints(tmp_path: Path) -> None:
    repo, cache_dir = _seed_reach_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch(
            "reach",
            {"target": "app.svc.orders.save_order", "direction": "backward", "max_depth": 2},
        )
        by_fq = {n["fqname"]: n for n in res["nodes"]}
        cli_eps = by_fq["app.api.routes.cli_sync"]["entrypoints"]
        assert len(cli_eps) == 1
        assert cli_eps[0]["kind"] == "cli"
        assert cli_eps[0]["method"] == ""
        assert cli_eps[0]["file_line"] == "src/api/routes.py:47"
        assert cli_eps[0]["login_status"] == "not_determined"
        assert "login_proof" not in cli_eps[0]
    finally:
        handlers.close()


def test_reach_legacy_db_without_auth_columns(tmp_path: Path) -> None:
    repo = tmp_path / "legacy_repo"
    cache_dir = tmp_path / "legacy_cache"
    repo.mkdir()
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"
    store = IndexStore(db_path)
    try:
        store.insert_files(
            [
                {
                    "path": "src/app.py",
                    "module": "mod:app",
                    "language": "python",
                    "sha256": "f1",
                    "line_count": 10,
                    "tier": "tree-sitter",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.handler",
                    "name": "handler",
                    "kind": "function",
                    "file_path": "src/app.py",
                    "start_line": 1,
                    "end_line": 5,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "h1",
                }
            ]
        )
    finally:
        store.close()

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            DROP TABLE entrypoints;
            CREATE TABLE entrypoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL, name TEXT NOT NULL, method TEXT,
                route_or_trigger TEXT NOT NULL, file_path TEXT NOT NULL,
                line INTEGER NOT NULL, symbol_fqname TEXT
            );
            INSERT INTO entrypoints (
                kind, name, method, route_or_trigger, file_path, line, symbol_fqname
            )
            VALUES ('http', 'handler', 'get', '/legacy', 'src/app.py', 1, 'app.handler');
            """
        )
        conn.commit()
    finally:
        conn.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("reach", {"target": "app.handler", "direction": "both"})
        assert res["found"] is True
        ep = res["nodes"][0]["entrypoints"][0]
        assert ep["method"] == "GET"
        assert ep["file_line"] == "src/app.py:1"
        assert ep["login_status"] == "not_determined"
        assert ep["login_proof"] == "unknown:reason_not_recorded"
    finally:
        handlers.close()


def test_reach_attaches_staleness_warning_only_when_stale(tmp_path: Path) -> None:
    repo, cache_dir = _seed_reach_repo(tmp_path)
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )
    head_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.set_meta("created_at_commit", head_sha)
    finally:
        store.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        fresh = handlers.dispatch("reach", {"target": "app.svc.orders.save_order"})
        assert "staleness_warning" not in fresh

        (repo / "README.md").write_text("updated\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True
        )
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-m", "second"],
            check=True,
            capture_output=True,
        )
        stale_hit = handlers.dispatch("reach", {"target": "app.svc.orders.save_order"})
        assert "staleness_warning" in stale_hit
        assert "stale" in stale_hit["staleness_warning"].lower()

        stale_miss = handlers.dispatch("reach", {"target": "nonexistent_symbol_xyz"})
        assert stale_miss["found"] is False
        assert "staleness_warning" in stale_miss
    finally:
        handlers.close()


@pytest.mark.parametrize(
    ("tool_name", "required_terms"),
    [
        ("api_inventory", ("file:line", "not_determined", "compact")),
        ("entrypoints", ("file:line", "not_determined", "api_inventory")),
        ("arch_map", ("staleness", "coverage")),
        ("def", ("file:line", "static")),
        ("refs", ("file:line", "static")),
        ("reach", ("login_status", "login_proof", "static")),
        ("blast_radius", ("static", "graph.json")),
        ("flow_trace", ("static", "call_edges")),
    ],
)
def test_tool_schemas_honesty_and_size_budget(
    tmp_path: Path, tool_name: str, required_terms: tuple[str, ...]
) -> None:
    repo, cache_dir = _seed_reach_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, default_format="compact")
    try:
        schemas = handlers.tool_schemas()
        serialized = json.dumps(schemas)
        assert len(serialized) < 6500, f"tools/list payload too large: {len(serialized)} chars"
        by_name: dict[str, Any] = {s["name"]: s for s in schemas}
        desc = by_name[tool_name]["description"].lower()
        for term in required_terms:
            assert term in desc, f"{tool_name} description missing {term!r}: {desc!r}"
        assert (
            by_name["api_inventory"]["inputSchema"]["properties"]["format"]["default"] == "compact"
        )
    finally:
        handlers.close()


def test_reach_warm_latency_under_50ms(tmp_path: Path) -> None:
    repo, cache_dir = _seed_reach_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        handlers.dispatch("reach", {"target": "app.svc.orders.save_order", "direction": "backward"})
        t0 = time.perf_counter()
        handlers.dispatch("reach", {"target": "app.svc.orders.save_order", "direction": "backward"})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"warm reach took {elapsed_ms:.2f} ms"
    finally:
        handlers.close()
