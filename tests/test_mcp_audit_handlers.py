# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for read-only MCP architecture_violations and dead_routes handlers (P3-06b2)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import McpToolError, ReadOnlyMcpHandlers


def _seed_audit_repo(tmp_path: Path, *, with_graph: bool = True) -> tuple[Path, Path]:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / ".arch-indexer.toml").write_text(
        '[arch.rules]\nforbid = ["mod:api -> mod:dto", "mod:api -> mod:db"]\n', encoding="utf-8"
    )
    files = [
        ("src/api/orders.py", "api"),
        ("src/dto/order_dto.py", "dto"),
        ("src/db/order_repo.py", "db"),
        ("web/app.ts", "web"),
        ("tests/test_orders.py", "tests"),
    ]
    syms = [
        ("app.api.list_orders", "list_orders", "src/api/orders.py", 10),
        ("app.api.dead_ep", "dead_ep", "src/api/orders.py", 20),
        ("app.api.internal_ep", "internal_ep", "src/api/orders.py", 30),
        ("app.api.tested_ep", "tested_ep", "src/api/orders.py", 40),
        ("app.api.health", "health", "src/api/orders.py", 50),
        ("app.api.metrics", "metrics", "src/api/orders.py", 60),
        ("app.api.helper", "helper", "src/api/orders.py", 70),
    ]
    eps = [
        ("http", m, r, fq, "src/api/orders.py", ln)
        for m, r, fq, ln in [
            ("GET", "/api/orders", "app.api.list_orders", 10),
            ("POST", "/api/unused", "app.api.dead_ep", 20),
            ("GET", "/api/internal", "app.api.internal_ep", 30),
            ("GET", "/api/tested", "app.api.tested_ep", 40),
            ("GET", "/health", "app.api.health", 50),
            ("GET", "/actuator/metrics", "app.api.metrics", 60),
        ]
    ] + [
        ("api_call", "GET", "/api/orders", "web.app.fetchOrders", "web/app.ts", 12),
        ("api_call", "POST", "/api/ghost", "web.app.postGhost", "web/app.ts", 24),
    ]
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                {
                    "path": f,
                    "language": "python",
                    "module": m,
                    "tier": "scip",
                    "line_count": 20,
                    "sha256": f"s{i}",
                }
                for i, (f, m) in enumerate(files)
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": fq,
                    "name": nm,
                    "kind": "function",
                    "file_path": fp,
                    "start_line": ln,
                    "end_line": ln + 5,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": f"b-{nm}",
                }
                for fq, nm, fp, ln in syms
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": k,
                    "method": m,
                    "route_or_trigger": r,
                    "symbol_fqname": fq,
                    "file_path": fp,
                    "line": ln,
                    "name": fq.rsplit(".", 1)[-1],
                }
                for k, m, r, fq, fp, ln in eps
            ]
        )
        store.replace_call_edges(
            [
                {
                    "caller_fqname": "app.api.helper",
                    "callee_fqname": "app.api.internal_ep",
                    "file_path": "src/api/orders.py",
                    "line": 72,
                    "edge_kind": "call",
                }
            ]
        )
        store.insert_references(
            [
                {
                    "symbol_fqname": "app.api.tested_ep",
                    "file_path": "tests/test_orders.py",
                    "line": 8,
                    "col": 4,
                    "ref_kind": "call",
                }
            ]
        )
    finally:
        store.close()

    if with_graph:
        (repo / "docs").mkdir()
        nodes = [
            {
                "id": nid,
                "kind": kind,
                "module_id": mod,
                "file": fp,
                "line": ln,
                "symbol": sym,
                "metadata": {"kind": mk, "method": m, "route": r},
            }
            for nid, kind, mod, fp, ln, sym, mk, m, r in [
                (
                    "ep:list_orders",
                    "entrypoint",
                    "mod:api",
                    "src/api/orders.py",
                    10,
                    "app.api.list_orders",
                    "http",
                    "GET",
                    "/api/orders",
                ),
                (
                    "ep:dead_ep",
                    "entrypoint",
                    "mod:api",
                    "src/api/orders.py",
                    20,
                    "app.api.dead_ep",
                    "http",
                    "POST",
                    "/api/unused",
                ),
                (
                    "fe:fetch_orders",
                    "frontend_caller",
                    "mod:web",
                    "web/app.ts",
                    12,
                    "/api/orders",
                    "api_call",
                    "GET",
                    "/api/orders",
                ),
                (
                    "fe:ghost",
                    "frontend_caller",
                    "mod:web",
                    "web/app.ts",
                    24,
                    "/api/ghost",
                    "api_call",
                    "POST",
                    "/api/ghost",
                ),
            ]
        ]
        graph = {
            "modules": [
                {"id": f"mod:{m}", "path": fp.rsplit("/", 1)[0], "language": "python"}
                for fp, m in files[:4]
            ],
            "files": [{"path": fp, "module_id": f"mod:{m}"} for fp, m in files[:4]],
            "nodes": nodes,
            "edges": [
                {
                    "source": "fe:fetch_orders",
                    "target": "ep:list_orders",
                    "kind": "http_request",
                    "file": "web/app.ts",
                    "line": 12,
                },
                {
                    "source": "mod:api",
                    "target": "mod:dto",
                    "kind": "calls",
                    "file": "src/api/orders.py",
                    "line": 15,
                    "metadata": {"target_role": "dto", "signal": "noise"},
                },
                {
                    "source": "mod:api",
                    "target": "mod:db",
                    "kind": "calls",
                    "file": "src/api/orders.py",
                    "line": 16,
                    "metadata": {"target_role": "repository", "signal": "arch"},
                },
            ],
        }
        (repo / "docs" / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    return repo, cache_dir


def test_audit_schemas_and_validation(tmp_path: Path) -> None:
    repo, cache_dir = _seed_audit_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        assert {"architecture_violations", "dead_routes"} <= {
            s["name"] for s in handlers.tool_schemas()
        }
        with pytest.raises(McpToolError):
            handlers.dispatch("architecture_violations", {"signal_only": "yes"})
        with pytest.raises(McpToolError):
            handlers.dispatch("dead_routes", {"include_infra": 1})
    finally:
        handlers.close()


def test_architecture_violations_filtering_and_cache(tmp_path: Path) -> None:
    repo, cache_dir = _seed_audit_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        filtered = handlers.dispatch("architecture_violations", {})
        assert filtered["found"] is True and filtered["signal_only"] is True
        assert filtered["summary"]["rule_violations"] == 1
        assert filtered["summary"]["filtered_noise_violations"] == 1
        assert [v["rule"] for v in filtered["rule_violations"]] == ["mod:api -> mod:db"]

        with patch("arch_indexer.mcp.audit_handlers.check_arch") as mock_check:
            t0 = time.perf_counter()
            unfiltered = handlers.dispatch("architecture_violations", {"signal_only": False})
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            mock_check.assert_not_called()
        assert elapsed_ms < 50.0
        assert (
            unfiltered["summary"]["rule_violations"] == 2
            and unfiltered["summary"]["filtered_noise_violations"] == 0
        )
    finally:
        handlers.close()


def test_architecture_violations_missing_graph_and_config_invalidation(tmp_path: Path) -> None:
    repo, cache_dir = _seed_audit_repo(tmp_path, with_graph=False)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        missing = handlers.dispatch("architecture_violations", {})
        assert (
            missing["found"] is False
            and missing["valid"] is True
            and missing["summary"]["total_violations"] == 0
        )
    finally:
        handlers.close()

    repo2, cache2 = _seed_audit_repo(tmp_path / "repo2", with_graph=True)
    handlers2 = ReadOnlyMcpHandlers(repo2, cache_dir=cache2)
    try:
        assert handlers2.dispatch("architecture_violations", {})["summary"]["rule_violations"] == 1
        (repo2 / ".arch-indexer.toml").write_text("[arch.rules]\nforbid = []\n", encoding="utf-8")
        assert handlers2.dispatch("architecture_violations", {})["summary"]["rule_violations"] == 0
    finally:
        handlers2.close()


def test_dead_routes_graph_and_infra_filtering(tmp_path: Path) -> None:
    repo, cache_dir = _seed_audit_repo(tmp_path, with_graph=True)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("dead_routes", {})
        assert res["include_infra"] is False
        assert [(r["method"], r["route"]) for r in res["dead_fe_routes"]] == [
            ("POST", "/api/ghost")
        ]
        assert [(r["method"], r["route"]) for r in res["unwired_be_routes"]] == [
            ("POST", "/api/unused")
        ]
        assert res["summary"] == {
            "dead_fe_routes": 1,
            "unwired_be_routes": 1,
            "total_dead_routes": 2,
        }

        with_infra = handlers.dispatch("dead_routes", {"include_infra": True})
        assert {(r["method"], r["route"]) for r in with_infra["unwired_be_routes"]} == {
            ("POST", "/api/unused"),
            ("GET", "/health"),
            ("GET", "/actuator/metrics"),
        }
    finally:
        handlers.close()


def test_dead_routes_db_fallback_without_graph(tmp_path: Path) -> None:
    repo, cache_dir = _seed_audit_repo(tmp_path, with_graph=False)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("dead_routes", {})
        assert [(r["method"], r["route"]) for r in res["dead_fe_routes"]] == [
            ("POST", "/api/ghost")
        ]
        assert [(r["method"], r["route"]) for r in res["unwired_be_routes"]] == [
            ("POST", "/api/unused")
        ]
    finally:
        handlers.close()


def test_dead_routes_filters_test_fe_graph_nodes_and_matches_root_route(tmp_path: Path) -> None:
    repo, cache_dir = _seed_audit_repo(tmp_path / "g", with_graph=True)
    graph_path = repo / "docs" / "graph.json"
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    graph["nodes"].append(
        {
            "id": "fe:test_call",
            "kind": "frontend_caller",
            "module_id": "mod:tests",
            "file": "tests/test_orders.ts",
            "line": 5,
            "symbol": "/api/test-only",
            "metadata": {"kind": "api_call", "method": "GET", "route": "/api/test-only"},
        }
    )
    graph_path.write_text(json.dumps(graph), encoding="utf-8")
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("dead_routes", {})
        assert [(r["method"], r["route"]) for r in res["dead_fe_routes"]] == [
            ("POST", "/api/ghost")
        ]
    finally:
        handlers.close()

    repo_db, cache_db = _seed_audit_repo(tmp_path / "db", with_graph=False)
    store = IndexStore(cache_db / "repos" / get_repo_cache_id(repo_db) / "index.db")
    try:
        store.insert_symbols(
            [
                {
                    "fqname": "app.api.root_ep",
                    "name": "root_ep",
                    "kind": "function",
                    "file_path": "src/api/orders.py",
                    "start_line": 80,
                    "end_line": 85,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "b-root_ep",
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/",
                    "symbol_fqname": "app.api.root_ep",
                    "file_path": "src/api/orders.py",
                    "line": 80,
                    "name": "root_ep",
                },
                {
                    "kind": "api_call",
                    "method": "GET",
                    "route_or_trigger": "/",
                    "symbol_fqname": "web.app.fetchRoot",
                    "file_path": "web/app.ts",
                    "line": 30,
                    "name": "fetchRoot",
                },
            ]
        )
    finally:
        store.close()
    handlers_db = ReadOnlyMcpHandlers(repo_db, cache_dir=cache_db)
    try:
        res_db = handlers_db.dispatch("dead_routes", {})
        assert [(r["method"], r["route"]) for r in res_db["dead_fe_routes"]] == [
            ("POST", "/api/ghost")
        ]
        assert [(r["method"], r["route"]) for r in res_db["unwired_be_routes"]] == [
            ("POST", "/api/unused")
        ]
    finally:
        handlers_db.close()
