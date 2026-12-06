# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for read-only MCP flow_trace handler (P3-06b1)."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import McpToolError, ReadOnlyMcpHandlers


def _seed_flow_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        files = [
            ("web/checkout.ts", "web"),
            ("src/api/orders.py", "api"),
            ("src/svc/order_svc.py", "svc"),
            ("src/repo/order_repo.py", "repo"),
            ("tests/test_orders.py", "tests"),
        ]
        store.insert_files(
            [
                {
                    "path": f,
                    "language": "python",
                    "module": m,
                    "tier": "scip",
                    "line_count": 30,
                    "sha256": f"f-{i}",
                }
                for i, (f, m) in enumerate(files)
            ]
        )
        syms = [
            ("app.api.create_order", "create_order", "function", "src/api/orders.py", 10),
            ("app.api.get_order", "get_order", "function", "src/api/orders.py", 30),
            ("app.svc.OrderSvc.process", "process", "method", "src/svc/order_svc.py", 12),
            ("app.repo.OrderRepo.save", "save", "method", "src/repo/order_repo.py", 8),
            ("tests.test_orders.test_flow", "test_flow", "function", "tests/test_orders.py", 5),
        ]
        store.insert_symbols(
            [
                {
                    "fqname": fq,
                    "name": nm,
                    "kind": k,
                    "file_path": fp,
                    "start_line": ln,
                    "end_line": ln + 10,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": f"s-{nm}",
                }
                for fq, nm, k, fp, ln in syms
            ]
        )
        eps = [
            ("POST", "/api/orders", "app.api.create_order", 10, "create_order"),
            ("GET", "/api/orders/{id}", "app.api.get_order", 30, "get_order"),
        ]
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "method": m,
                    "route_or_trigger": r,
                    "symbol_fqname": fq,
                    "file_path": "src/api/orders.py",
                    "line": ln,
                    "name": nm,
                }
                for m, r, fq, ln, nm in eps
            ]
        )
        roles = [
            ("app.api.create_order", "controller", "route"),
            ("app.api.get_order", "controller", "route"),
            ("app.svc.OrderSvc.process", "service", "service"),
            ("app.repo.OrderRepo.save", "repository", "repo"),
        ]
        store.replace_symbol_roles([{"fqname": fq, "role": r, "reason": rs} for fq, r, rs in roles])
        edges = [
            ("app.api.create_order", "app.svc.OrderSvc.process", "src/api/orders.py", 15),
            ("app.svc.OrderSvc.process", "app.repo.OrderRepo.save", "src/svc/order_svc.py", 20),
            ("tests.test_orders.test_flow", "app.svc.OrderSvc.process", "tests/test_orders.py", 9),
        ]
        store.replace_call_edges(
            [
                {
                    "caller_fqname": c,
                    "callee_fqname": t,
                    "file_path": fp,
                    "line": ln,
                    "edge_kind": "call",
                }
                for c, t, fp, ln in edges
            ]
        )
    finally:
        store.close()

    docs = repo / "docs"
    docs.mkdir(parents=True)
    graph = {
        "schema_version": "1.2",
        "files": [{"path": f, "module_id": f"mod:{m}"} for f, m in files[:4]],
        "nodes": [
            {
                "id": "fe:web/checkout.ts:14",
                "kind": "frontend_caller",
                "label": "POST /api/orders",
                "file": "web/checkout.ts",
                "line": 14,
                "symbol": "/api/orders",
                "module_id": "mod:web",
                "metadata": {"kind": "api_call", "method": "POST", "route": "/api/orders"},
            },
            {
                "id": "ep:POST:/api/orders",
                "kind": "entrypoint",
                "symbol": "app.api.create_order",
                "file": "src/api/orders.py",
                "line": 10,
                "module_id": "mod:api",
                "metadata": {"kind": "http", "method": "POST", "route": "/api/orders"},
            },
            {
                "id": "svc:order",
                "kind": "service",
                "symbol": "app.svc.OrderSvc.process",
                "file": "src/svc/order_svc.py",
                "module_id": "mod:svc",
            },
            {
                "id": "repo:order",
                "kind": "service",
                "symbol": "app.repo.OrderRepo.save",
                "file": "src/repo/order_repo.py",
                "module_id": "mod:repo",
            },
        ],
        "edges": [
            {
                "source": "fe:web/checkout.ts:14",
                "target": "ep:POST:/api/orders",
                "kind": "http_request",
                "file": "web/checkout.ts",
                "line": 14,
            },
            {
                "source": "repo:order",
                "target": "ds:postgres",
                "kind": "reads_writes",
                "file": "src/repo/order_repo.py",
                "line": 12,
            },
            {
                "source": "svc:order",
                "target": "ext:stripe",
                "kind": "calls_external",
                "file": "src/svc/order_svc.py",
                "line": 22,
            },
        ],
        "data_stores": [{"id": "ds:postgres", "kind": "postgres", "label": "Postgres"}],
        "external_sinks": [{"id": "ext:stripe", "kind": "http", "label": "Stripe"}],
        "resources": [],
        "sidecars": [],
    }
    (docs / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    return repo, cache_dir


def test_flow_trace_schema_validation_and_numeric_rejection(tmp_path: Path) -> None:
    repo, cache_dir = _seed_flow_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        assert "flow_trace" in {s["name"] for s in handlers.tool_schemas()}
        for bad in ("123", "0", "-5", ""):
            with pytest.raises(McpToolError):
                handlers.dispatch("flow_trace", {"route_or_symbol": bad})
        with pytest.raises(McpToolError):
            handlers.dispatch("flow_trace", {"route_or_symbol": "/api/orders", "max_depth": 99})
        store, _ = handlers.open_store()
        assert store.read_only is True
    finally:
        handlers.close()


def test_flow_trace_by_route_string_end_to_end(tmp_path: Path) -> None:
    repo, cache_dir = _seed_flow_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("flow_trace", {"route_or_symbol": "POST /api/orders"})
        assert res["found"] is True and res["mode"] == "route"
        assert [fe["id"] for fe in res["frontend_callers"]] == ["fe:web/checkout.ts:14"]
        assert [ep["graph_id"] for ep in res["entrypoints"]] == ["ep:POST:/api/orders"]
        assert [s["fqname"] for s in res["services"]] == [
            "app.api.create_order",
            "app.svc.OrderSvc.process",
            "app.repo.OrderRepo.save",
        ]
        assert [b["id"] for b in res["boundaries"]] == ["ds:postgres", "ext:stripe"]
        assert {"http_request", "call", "calls_external", "reads_writes"} <= {
            e["edge_kind"] for e in res["edges"]
        }

        t0 = time.perf_counter()
        second = handlers.dispatch("flow_trace", {"route_or_symbol": "POST /api/orders"})
        assert (time.perf_counter() - t0) * 1000.0 < 50.0
        assert json.dumps(res, sort_keys=True) == json.dumps(second, sort_keys=True)

        param_res = handlers.dispatch("flow_trace", {"route_or_symbol": "/api/orders/42?expand=1"})
        assert param_res["found"] is True
        assert [ep["route_or_trigger"] for ep in param_res["entrypoints"]] == ["/api/orders/{id}"]

        miss = handlers.dispatch("flow_trace", {"route_or_symbol": "DELETE /api/orders"})
        assert miss["found"] is False and miss["entrypoints"] == []
    finally:
        handlers.close()


def test_flow_trace_by_symbol_and_include_tests(tmp_path: Path) -> None:
    repo, cache_dir = _seed_flow_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("flow_trace", {"route_or_symbol": "OrderSvc.process"})
        assert res["found"] is True and res["mode"] == "symbol"
        assert [fe["id"] for fe in res["frontend_callers"]] == ["fe:web/checkout.ts:14"]
        assert [ep["graph_id"] for ep in res["entrypoints"]] == ["ep:POST:/api/orders"]
        svc_fqs = {s["fqname"] for s in res["services"]}
        assert {
            "app.api.create_order",
            "app.svc.OrderSvc.process",
            "app.repo.OrderRepo.save",
        } <= svc_fqs
        assert "tests.test_orders.test_flow" not in svc_fqs
        assert [b["id"] for b in res["boundaries"]] == ["ds:postgres", "ext:stripe"]

        with_tests = handlers.dispatch(
            "flow_trace", {"route_or_symbol": "OrderSvc.process", "include_tests": True}
        )
        assert "tests.test_orders.test_flow" in {s["fqname"] for s in with_tests["services"]}

        miss = handlers.dispatch("flow_trace", {"route_or_symbol": "NoSuchSymbol"})
        assert miss["found"] is False and miss["services"] == []
    finally:
        handlers.close()


def test_flow_trace_excludes_api_call_non_http_and_multi_method_collision(tmp_path: Path) -> None:
    repo, cache_dir = _seed_flow_repo(tmp_path)
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"
    store = IndexStore(db_path)
    try:
        store.insert_symbols(
            [
                {
                    "fqname": "app.api.list_orders",
                    "name": "list_orders",
                    "kind": "function",
                    "file_path": "src/api/orders.py",
                    "start_line": 5,
                    "end_line": 9,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s-list",
                },
                {
                    "fqname": "web.checkout.fetch_order",
                    "name": "fetch_order",
                    "kind": "function",
                    "file_path": "web/checkout.ts",
                    "start_line": 18,
                    "end_line": 22,
                    "start_col": 0,
                    "end_col": 1,
                    "body_sha256": "s-fe",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/api/orders",
                    "symbol_fqname": "app.api.list_orders",
                    "file_path": "src/api/orders.py",
                    "line": 5,
                    "name": "list_orders",
                },
                {
                    "kind": "api_call",
                    "method": "GET",
                    "route_or_trigger": "/api/orders/42",
                    "symbol_fqname": "web.checkout.fetch_order",
                    "file_path": "web/checkout.ts",
                    "line": 18,
                    "name": "fetch",
                },
                {
                    "kind": "cli",
                    "method": "",
                    "route_or_trigger": "orders",
                    "symbol_fqname": "app.api.list_orders",
                    "file_path": "src/api/orders.py",
                    "line": 40,
                    "name": "orders_cli",
                },
            ]
        )
    finally:
        store.close()

    graph_path = repo / "docs" / "graph.json"
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    graph["nodes"].extend(
        [
            {
                "id": "ep:GET:/api/orders",
                "kind": "entrypoint",
                "symbol": "app.api.list_orders",
                "file": "src/api/orders.py",
                "line": 5,
                "module_id": "mod:api",
                "metadata": {"kind": "http", "method": "GET", "route": "/api/orders"},
            },
            {
                "id": "fe:web/checkout.ts:25",
                "kind": "frontend_caller",
                "label": "GET /api/orders",
                "file": "web/checkout.ts",
                "line": 25,
                "symbol": "/api/orders",
                "module_id": "mod:web",
                "metadata": {"kind": "api_call", "method": "GET", "route": "/api/orders"},
            },
        ]
    )
    graph["edges"].append(
        {
            "source": "fe:web/checkout.ts:25",
            "target": "ep:GET:/api/orders",
            "kind": "http_request",
            "file": "web/checkout.ts",
            "line": 25,
        }
    )
    graph_path.write_text(json.dumps(graph), encoding="utf-8")

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        param_res = handlers.dispatch("flow_trace", {"route_or_symbol": "GET /api/orders/42"})
        assert param_res["found"] is True
        assert [ep["route_or_trigger"] for ep in param_res["entrypoints"]] == ["/api/orders/{id}"]
        assert [ep["kind"] for ep in param_res["entrypoints"]] == ["http"]

        fe_sym = handlers.dispatch("flow_trace", {"route_or_symbol": "web.checkout.fetch_order"})
        assert fe_sym["found"] is True
        assert fe_sym["entrypoints"] == []

        get_res = handlers.dispatch("flow_trace", {"route_or_symbol": "GET /api/orders"})
        assert [ep["graph_id"] for ep in get_res["entrypoints"]] == ["ep:GET:/api/orders"]
        assert [fe["id"] for fe in get_res["frontend_callers"]] == ["fe:web/checkout.ts:25"]

        post_res = handlers.dispatch("flow_trace", {"route_or_symbol": "POST /api/orders"})
        assert [ep["graph_id"] for ep in post_res["entrypoints"]] == ["ep:POST:/api/orders"]
        assert [fe["id"] for fe in post_res["frontend_callers"]] == ["fe:web/checkout.ts:14"]

        assert handlers.dispatch("flow_trace", {"route_or_symbol": "GET /orders"})["found"] is False
        assert handlers.dispatch("flow_trace", {"route_or_symbol": "/orders"})["found"] is False
    finally:
        handlers.close()
