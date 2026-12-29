# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for MCP graph pre-indexing and mtime-keyed cache invalidation."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers, audit_handlers, flow_handler
from arch_indexer.mcp.handlers import _collect_graph_impact


def _write_graph(graph_path: Path, payload: dict) -> None:
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    graph_path.write_text(json.dumps(payload), encoding="utf-8")
    st = graph_path.stat()
    os.utime(graph_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))


def _bump_db_mtime(db_path: Path) -> None:
    st = db_path.stat()
    os.utime(db_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))


def _seed_repo(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"
    graph_path = repo / "docs" / "graph.json"

    store = IndexStore(db_path)
    try:
        store.insert_files(
            [
                {
                    "path": "src/api/orders.py",
                    "language": "python",
                    "module": "mod:api",
                    "tier": "scip",
                    "line_count": 40,
                    "sha256": "s1",
                },
                {
                    "path": "src/svc/order_svc.py",
                    "language": "python",
                    "module": "mod:svc",
                    "tier": "scip",
                    "line_count": 40,
                    "sha256": "s2",
                },
                {
                    "path": "web/app.ts",
                    "language": "typescript",
                    "module": "mod:web",
                    "tier": "scip",
                    "line_count": 20,
                    "sha256": "s3",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.api.create_order",
                    "name": "create_order",
                    "kind": "function",
                    "file_path": "src/api/orders.py",
                    "start_line": 10,
                    "end_line": 20,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "b1",
                },
                {
                    "fqname": "app.svc.save_order",
                    "name": "save_order",
                    "kind": "function",
                    "file_path": "src/svc/order_svc.py",
                    "start_line": 15,
                    "end_line": 30,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "b2",
                },
            ]
        )
        store.replace_call_edges(
            [
                {
                    "caller_fqname": "app.api.create_order",
                    "callee_fqname": "app.svc.save_order",
                    "file_path": "src/api/orders.py",
                    "line": 14,
                    "edge_kind": "call",
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "create_order",
                    "method": "POST",
                    "route_or_trigger": "/api/orders",
                    "symbol_fqname": "app.api.create_order",
                    "file_path": "src/api/orders.py",
                    "line": 10,
                },
                {
                    "kind": "http",
                    "name": "health",
                    "method": "GET",
                    "route_or_trigger": "/health",
                    "symbol_fqname": "app.api.health",
                    "file_path": "src/api/orders.py",
                    "line": 30,
                },
            ]
        )
        store.conn.commit()
    finally:
        store.close()

    graph_payload = {
        "files": [
            {"path": "src/api/orders.py", "module_id": "mod:api"},
            {"path": "src/svc/order_svc.py", "module_id": "mod:svc"},
            {"path": "web/app.ts", "module_id": "mod:web"},
        ],
        "data_stores": [{"id": "ds:orders_db", "name": "orders_db", "kind": "sql"}],
        "external_sinks": [],
        "unlinked_external_sinks": [],
        "resources": [],
        "sidecars": [],
        "nodes": [
            {
                "id": "ep:create_order",
                "kind": "entrypoint",
                "symbol": "app.api.create_order",
                "file": "src/api/orders.py",
                "line": 10,
                "module_id": "mod:api",
                "metadata": {"kind": "http", "method": "POST", "route": "/api/orders"},
            },
            {
                "id": "sym:save_order",
                "kind": "symbol",
                "symbol": "app.svc.save_order",
                "file": "src/svc/order_svc.py",
                "line": 15,
                "module_id": "mod:svc",
            },
            {
                "id": "fe:createOrder",
                "kind": "frontend_caller",
                "label": "createOrder",
                "file": "web/app.ts",
                "line": 5,
                "metadata": {"method": "POST", "route": "/api/orders"},
            },
            {
                "id": "fe:deadCall",
                "kind": "frontend_caller",
                "label": "deadCall",
                "file": "web/app.ts",
                "line": 12,
                "metadata": {"method": "GET", "route": "/api/ghost"},
            },
        ],
        "edges": [
            {
                "source": "fe:createOrder",
                "target": "ep:create_order",
                "kind": "http_request",
                "file": "web/app.ts",
                "line": 5,
            },
            {
                "source": "sym:save_order",
                "target": "ds:orders_db",
                "kind": "db_write",
                "file": "src/svc/order_svc.py",
                "line": 22,
            },
        ],
    }
    _write_graph(graph_path, graph_payload)
    return repo, cache_dir, db_path, graph_path


def test_indexed_outputs_match_unindexed_baseline(tmp_path: Path) -> None:
    repo, cache_dir, _, _ = _seed_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        store, _ = handlers.open_store()
        graph = handlers.load_graph()

        # Verify _collect_graph_impact matches with and without graph_index.
        base_mods, base_bounds = _collect_graph_impact(
            store.conn,
            graph,
            {"app.svc.save_order"},
            {"src/svc/order_svc.py"},
            set(),
            graph_index=None,
        )
        idx_mods, idx_bounds = _collect_graph_impact(
            store.conn,
            graph,
            {"app.svc.save_order"},
            {"src/svc/order_svc.py"},
            set(),
            graph_index=handlers.get_graph_index(),
        )
        expected_bounds = [{"id": "ds:orders_db", "name": "orders_db", "kind": "sql"}]
        assert idx_mods == base_mods == ["mod:svc"]
        assert idx_bounds == base_bounds == expected_bounds

        # Verify _collect_graph_edges matches with and without graph_index.
        base_edges = flow_handler._collect_graph_edges(
            graph,
            {"app.api.create_order", "app.svc.save_order"},
            {"ep:create_order"},
            {"ds:orders_db"},
            False,
            graph_index=None,
        )
        idx_edges = flow_handler._collect_graph_edges(
            graph,
            {"app.api.create_order", "app.svc.save_order"},
            {"ep:create_order"},
            {"ds:orders_db"},
            False,
            graph_index=handlers.get_graph_index(),
        )
        expected_edges = (
            [
                {
                    "id": "fe:createOrder",
                    "label": "createOrder",
                    "file": "web/app.ts",
                    "line": 5,
                    "method": "POST",
                    "route": "/api/orders",
                    "target_entrypoint": "ep:create_order",
                }
            ],
            [
                {
                    "direction": "frontend",
                    "caller": "fe:createOrder",
                    "callee": "ep:create_order",
                    "file_path": "web/app.ts",
                    "line": 5,
                    "edge_kind": "http_request",
                    "depth": 0,
                }
            ],
            [
                {
                    "direction": "boundary",
                    "caller": "sym:save_order",
                    "callee": "ds:orders_db",
                    "file_path": "src/svc/order_svc.py",
                    "line": 22,
                    "edge_kind": "db_write",
                    "depth": None,
                }
            ],
        )
        assert idx_edges == base_edges == expected_edges

        # Verify cold vs warm dispatch results are identical across tools and
        # match the seeded oracle.
        dispatch_cases = [
            (
                "blast_radius",
                {"file_or_symbol": "app.svc.save_order"},
                lambda r: (
                    r["impacted_modules"] == ["mod:api", "mod:svc"]
                    and r["impacted_boundaries"]
                    == [{**expected_bounds[0], "proof": "rule:boundary"}]
                ),
            ),
            (
                "blast_radius",
                {"file_or_symbol": "src/svc/order_svc.py"},
                lambda r: (
                    r["impacted_modules"] == ["mod:api", "mod:svc"]
                    and r["impacted_boundaries"]
                    == [{**expected_bounds[0], "proof": "rule:boundary"}]
                ),
            ),
            (
                "flow_trace",
                {"route_or_symbol": "POST /api/orders"},
                lambda r: (
                    r["found"] is True
                    and [c["id"] for c in r["frontend_callers"]] == ["fe:createOrder"]
                    and r["boundaries"] == expected_bounds
                ),
            ),
            (
                "flow_trace",
                {"route_or_symbol": "app.svc.save_order"},
                lambda r: (
                    r["found"] is True
                    and [c["id"] for c in r["frontend_callers"]] == ["fe:createOrder"]
                    and r["boundaries"] == expected_bounds
                ),
            ),
            (
                "dead_routes",
                {"include_infra": False},
                lambda r: (
                    r["summary"]["dead_fe_routes"] == 1 and r["summary"]["unwired_be_routes"] == 0
                ),
            ),
            (
                "dead_routes",
                {"include_infra": True},
                lambda r: (
                    r["summary"]["dead_fe_routes"] == 1 and r["summary"]["unwired_be_routes"] == 1
                ),
            ),
        ]
        for tool, args, check in dispatch_cases:
            first = handlers.dispatch(tool, args)
            second = handlers.dispatch(tool, args)
            assert first == second
            assert check(first), f"Oracle check failed for {tool}({args}): {first}"
    finally:
        handlers.close()


def test_cache_hits_and_graph_json_invalidation(tmp_path: Path) -> None:
    repo, cache_dir, _, graph_path = _seed_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        with patch.object(
            flow_handler,
            "_load_entrypoint_candidates",
            wraps=flow_handler._load_entrypoint_candidates,
        ) as ep_spy:
            r1 = handlers.dispatch("flow_trace", {"route_or_symbol": "POST /api/orders"})
            r2 = handlers.dispatch("flow_trace", {"route_or_symbol": "app.svc.save_order"})
            assert ep_spy.call_count == 1
            assert len(r1["frontend_callers"]) == 1
            assert r2["boundaries"] == [{"id": "ds:orders_db", "name": "orders_db", "kind": "sql"}]

        with patch.object(
            audit_handlers,
            "_collect_be_http_entrypoints",
            wraps=audit_handlers._collect_be_http_entrypoints,
        ) as dr_spy:
            d1 = handlers.dispatch("dead_routes", {"include_infra": False})
            d2 = handlers.dispatch("dead_routes", {"include_infra": False})
            d3 = handlers.dispatch("dead_routes", {"include_infra": True})
            d4 = handlers.dispatch("dead_routes", {"include_infra": True})
            assert dr_spy.call_count == 2  # once for False, once for True
            assert d1 == d2
            assert d3 == d4
            assert d1["summary"]["dead_fe_routes"] == 1
            assert d1["summary"]["unwired_be_routes"] == 0
            assert d3["summary"]["unwired_be_routes"] == 1  # /health included

        # Mutate graph.json: add a new external sink and link fe:deadCall -> ep:create_order.
        updated = json.loads(graph_path.read_text(encoding="utf-8"))
        updated["external_sinks"].append({"id": "ext:billing", "name": "billing"})
        updated["edges"].append(
            {
                "source": "sym:save_order",
                "target": "ext:billing",
                "kind": "http_call",
                "file": "src/svc/order_svc.py",
                "line": 25,
            }
        )
        updated["edges"].append(
            {
                "source": "fe:deadCall",
                "target": "ep:create_order",
                "kind": "http_request",
                "file": "web/app.ts",
                "line": 12,
            }
        )
        _write_graph(graph_path, updated)

        br = handlers.dispatch("blast_radius", {"file_or_symbol": "app.svc.save_order"})
        assert [b["id"] for b in br["impacted_boundaries"]] == ["ds:orders_db", "ext:billing"]

        ft = handlers.dispatch("flow_trace", {"route_or_symbol": "POST /api/orders"})
        assert len(ft["frontend_callers"]) == 2
        assert [b["id"] for b in ft["boundaries"]] == ["ds:orders_db", "ext:billing"]

        dr_after = handlers.dispatch("dead_routes", {"include_infra": False})
        assert dr_after["summary"]["dead_fe_routes"] == 0
    finally:
        handlers.close()


def test_index_db_invalidation(tmp_path: Path) -> None:
    repo, cache_dir, db_path, _ = _seed_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        ft_before = handlers.dispatch("flow_trace", {"route_or_symbol": "DELETE /api/orders/1"})
        assert ft_before["found"] is False

        dr_before = handlers.dispatch("dead_routes", {"include_infra": False})
        assert dr_before["summary"]["unwired_be_routes"] == 0

        # Mutate index.db: add a new symbol and unwired HTTP entrypoint.
        store = IndexStore(db_path)
        try:
            store.insert_symbols(
                [
                    {
                        "fqname": "app.api.delete_order",
                        "name": "delete_order",
                        "kind": "function",
                        "file_path": "src/api/orders.py",
                        "start_line": 35,
                        "end_line": 40,
                        "start_col": 0,
                        "end_col": 1,
                        "body_sha256": "b3",
                    }
                ]
            )
            store.insert_entrypoints(
                [
                    {
                        "kind": "http",
                        "name": "delete_order",
                        "method": "DELETE",
                        "route_or_trigger": "/api/orders/{id}",
                        "symbol_fqname": "app.api.delete_order",
                        "file_path": "src/api/orders.py",
                        "line": 35,
                    }
                ]
            )
            store.conn.commit()
        finally:
            store.close()
        _bump_db_mtime(db_path)

        ft_after = handlers.dispatch("flow_trace", {"route_or_symbol": "DELETE /api/orders/1"})
        assert ft_after["found"] is True
        assert ft_after["seeds"] == ["app.api.delete_order"]

        dr_after = handlers.dispatch("dead_routes", {"include_infra": False})
        assert dr_after["summary"]["unwired_be_routes"] == 1
        assert dr_after["unwired_be_routes"][0]["route"] == "/api/orders/{id}"
    finally:
        handlers.close()
