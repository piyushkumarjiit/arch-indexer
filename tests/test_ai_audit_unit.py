# SPDX-License-Identifier: FSL-1.1-ALv2
"""Unit tests for arch_indexer.checks.ai_audit."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from arch_indexer.checks.ai_audit import filter_noise_rule_violations, run_ai_audit
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore


def _violation(
    source: str,
    target: str,
    edge_kind: str = "calls",
    file: str = "src/a.py",
    line: int = 10,
    rule: str = "no-cross-layer",
) -> dict[str, Any]:
    return {
        "rule": rule,
        "source_node": source,
        "target_node": target,
        "edge_kind": edge_kind,
        "file": file,
        "line": line,
    }


def _edge(
    source: str,
    target: str,
    kind: str = "calls",
    file: str = "src/a.py",
    line: int = 10,
    signal: str | None = None,
) -> dict[str, Any]:
    edge: dict[str, Any] = {
        "source": source,
        "target": target,
        "kind": kind,
        "file": file,
        "line": line,
    }
    if signal is not None:
        edge["metadata"] = {"signal": signal}
    return edge


def test_filter_noise_rule_violations_semantics() -> None:
    graph = {
        "edges": [
            _edge("sym:a", "sym:dto", "calls", "src/a.py", 10, signal="noise"),
            _edge("sym:a", "sym:svc", "calls", "src/a.py", 20, signal="arch"),
            # Same key has both noise and arch edges -> preserved (noise - arch).
            _edge("sym:a", "sym:both", "calls", "src/a.py", 30, signal="noise"),
            _edge("sym:a", "sym:both", "calls", "src/a.py", 30, signal="arch"),
            # Evidence edge even if noise-tagged -> preserved.
            _edge("sym:a", "sym:ev", "evidence", "src/a.py", 40, signal="noise"),
        ]
    }
    violations = [
        _violation("sym:a", "sym:dto", "calls", "src/a.py", 10),
        _violation("sym:a", "sym:svc", "calls", "src/a.py", 20),
        _violation("sym:a", "sym:both", "calls", "src/a.py", 30),
        _violation("sym:a", "sym:ev", "evidence", "src/a.py", 40),
    ]

    filtered = filter_noise_rule_violations(violations, graph)
    assert [v["target_node"] for v in filtered] == ["sym:svc", "sym:both", "sym:ev"]


def test_run_ai_audit_graph_only_without_index_db(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"

    graph = {
        "nodes": [
            {
                "id": "fe:wired",
                "kind": "frontend_caller",
                "file": "frontend/api.ts",
                "line": 5,
                "metadata": {"method": "GET", "route": "/api/items"},
            },
            {
                "id": "fe:ghost",
                "kind": "frontend_caller",
                "file": "frontend/api.ts",
                "line": 12,
                "metadata": {"method": "POST", "route": "/api/ghost"},
            },
            {
                "id": "fe:test",
                "kind": "frontend_caller",
                "file": "tests/api.test.ts",
                "line": 3,
                "metadata": {"method": "GET", "route": "/api/test-only"},
            },
            {
                "id": "be:wired",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 10,
                "symbol": "list_items",
                "metadata": {"kind": "http", "method": "GET", "route": "/api/items"},
            },
            {
                "id": "be:unwired",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 25,
                "symbol": "orphan_handler",
                "metadata": {
                    "kind": "http",
                    "method": "DELETE",
                    "route": "/api/orphan",
                    "symbol_fqname": "backend.routes.orphan_handler",
                },
            },
            {
                "id": "be:health",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 40,
                "symbol": "health",
                "metadata": {"kind": "http", "method": "GET", "route": "/health"},
            },
            {
                "id": "be:swagger",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 45,
                "symbol": "swagger_ui",
                "metadata": {"kind": "http", "method": "GET", "route": "/swagger-ui.html"},
            },
            {
                "id": "be:cli",
                "kind": "entrypoint",
                "file": "backend/cli.py",
                "line": 1,
                "symbol": "main",
                "metadata": {"kind": "cli", "route": "cli:main"},
            },
        ],
        "edges": [
            {"source": "fe:wired", "target": "be:wired", "kind": "http_request"},
        ],
    }

    report = run_ai_audit(graph, repo, cache_dir=cache_dir)
    assert report["index_db_used"] is False
    assert report["include_infra"] is False
    assert [r["route"] for r in report["dead_fe_routes"]] == ["/api/ghost"]
    assert [r["route"] for r in report["unwired_handlers"]] == ["/api/orphan"]
    assert report["summary"] == {
        "dead_fe_routes": 1,
        "unwired_handlers": 1,
        "total_dead_routes": 2,
        "unprotected_mutating_routes": 0,
        "potential_secrets": 0,
    }

    report_infra = run_ai_audit(graph, repo, cache_dir=cache_dir, include_infra=True)
    assert report_infra["include_infra"] is True
    assert [r["route"] for r in report_infra["unwired_handlers"]] == [
        "/api/orphan",
        "/health",
        "/swagger-ui.html",
    ]


def test_run_ai_audit_graph_only_internal_calls_wiring(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"

    graph = {
        "nodes": [
            {
                "id": "sym:backend.worker.run",
                "kind": "symbol",
                "file": "backend/worker.py",
                "line": 5,
            },
            {
                "id": "ep:POST:/api/internal",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 10,
                "symbol": "called_internally",
                "metadata": {
                    "kind": "http",
                    "method": "POST",
                    "route": "/api/internal",
                    "symbol_fqname": "backend.routes.called_internally",
                },
            },
            {
                "id": "ep:POST:/api/self",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 20,
                "symbol": "recursive_only",
                "metadata": {
                    "kind": "http",
                    "method": "POST",
                    "route": "/api/self",
                    "symbol_fqname": "backend.routes.recursive_only",
                },
            },
        ],
        "edges": [
            {
                "source": "sym:backend.worker.run",
                "target": "ep:POST:/api/internal",
                "kind": "calls",
            },
            {
                "source": "ep:POST:/api/self",
                "target": "ep:POST:/api/self",
                "kind": "calls",
            },
        ],
    }

    report = run_ai_audit(graph, repo, cache_dir=cache_dir)
    assert report["index_db_used"] is False
    assert [r["route"] for r in report["unwired_handlers"]] == ["/api/self"]


def test_run_ai_audit_with_index_db_wiring_signals(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    cache_paths.ensure_dirs()

    with IndexStore(cache_paths.index_db) as store:
        store.conn.execute(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line) "
            "VALUES (?, ?, ?, ?)",
            ("backend.worker.run", "backend.routes.called_internally", "backend/worker.py", 12),
        )
        store.conn.execute(
            'INSERT INTO "references" (symbol_fqname, file_path, line, col, ref_kind) '
            "VALUES (?, ?, ?, ?, ?)",
            ("backend.routes.tested_handler", "tests/test_routes.py", 8, 1, "call"),
        )
        store.conn.execute(
            'INSERT INTO "references" (symbol_fqname, file_path, line, col, ref_kind) '
            "VALUES (?, ?, ?, ?, ?)",
            ("backend.routes.still_unwired", "backend/docs.py", 3, 1, "mention"),
        )
        store.conn.commit()

    graph = {
        "nodes": [
            {
                "id": "be:called",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 10,
                "symbol": "called_internally",
                "metadata": {
                    "kind": "http",
                    "method": "POST",
                    "route": "/api/internal",
                    "symbol_fqname": "backend.routes.called_internally",
                },
            },
            {
                "id": "be:tested",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 20,
                "symbol": "tested_handler",
                "metadata": {
                    "kind": "http",
                    "method": "GET",
                    "route": "/api/tested",
                    "symbol_fqname": "backend.routes.tested_handler",
                },
            },
            {
                "id": "be:unwired",
                "kind": "entrypoint",
                "file": "backend/routes.py",
                "line": 30,
                "symbol": "still_unwired",
                "metadata": {
                    "kind": "http",
                    "method": "GET",
                    "route": "/api/unwired",
                    "symbol_fqname": "backend.routes.still_unwired",
                },
            },
        ],
        "edges": [],
    }

    report = run_ai_audit(graph, repo, cache_dir=cache_dir)
    assert report["index_db_used"] is True
    assert report["dead_fe_routes"] == []
    assert [r["symbol_fqname"] for r in report["unwired_handlers"]] == [
        "backend.routes.still_unwired"
    ]


def test_run_ai_audit_empty_graph_falls_back_to_entrypoints_table(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    cache_paths.ensure_dirs()

    insert_ep = (
        "INSERT INTO entrypoints "
        "(kind, name, method, route_or_trigger, file_path, line, symbol_fqname) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    with IndexStore(cache_paths.index_db) as store:
        store.conn.execute(
            insert_ep,
            ("http", "get_users", "GET", "/api/users", "backend/users.py", 15, "backend.users.get"),
        )
        store.conn.execute(
            insert_ep,
            ("api_call", "fetchUsers", "GET", "/api/users", "frontend/users.ts", 4, ""),
        )
        store.conn.execute(
            insert_ep,
            ("api_call", "ghostCall", "POST", "/api/ghost", "frontend/users.ts", 9, ""),
        )
        store.conn.commit()

    report = run_ai_audit({"nodes": [], "edges": []}, repo, cache_dir=cache_dir)
    assert report["index_db_used"] is True
    assert [r["route"] for r in report["dead_fe_routes"]] == ["/api/ghost"]
    assert report["unwired_handlers"] == []
