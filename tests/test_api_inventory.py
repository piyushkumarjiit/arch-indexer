# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for OpenAPI security ingestion, AppSec inventory engine, CLI, and MCP tool."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from arch_indexer.cli import main as cli_main
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.spec_openapi import OpenAPIRouteSource
from arch_indexer.core.store import IndexStore
from arch_indexer.inventory import (
    build_inventory,
    format_inventory_csv,
    format_inventory_json,
    format_inventory_text,
)
from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _seed_inventory_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    paths.index_db.parent.mkdir(parents=True, exist_ok=True)

    store = IndexStore(paths.index_db)
    try:
        store.insert_files(
            [
                {
                    "path": "src/orders.py",
                    "language": "python",
                    "module": "orders",
                    "line_count": 60,
                    "tier": "tier2",
                    "sha256": "a",
                },
                {
                    "path": "src/health.py",
                    "language": "python",
                    "module": "infra",
                    "line_count": 20,
                    "tier": "tier2",
                    "sha256": "b",
                },
                {
                    "path": "web/client.ts",
                    "language": "typescript",
                    "module": "web",
                    "line_count": 10,
                    "tier": "tier2",
                    "sha256": "c",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "orders.create_order",
                    "name": "create_order",
                    "kind": "function",
                    "file_path": "src/orders.py",
                    "start_line": 10,
                    "end_line": 25,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "orders.save_order",
                    "name": "save_order",
                    "kind": "function",
                    "file_path": "src/orders.py",
                    "start_line": 30,
                    "end_line": 40,
                    "body_sha256": "s2",
                },
                {
                    "fqname": "orders.list_orders",
                    "name": "list_orders",
                    "kind": "function",
                    "file_path": "src/orders.py",
                    "start_line": 45,
                    "end_line": 55,
                    "body_sha256": "s3",
                },
                {
                    "fqname": "health.check",
                    "name": "check",
                    "kind": "function",
                    "file_path": "src/health.py",
                    "start_line": 5,
                    "end_line": 10,
                    "body_sha256": "s4",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "create_order",
                    "method": "POST",
                    "route_or_trigger": '/api/orders, "v1"',
                    "file_path": "src/orders.py",
                    "line": 10,
                    "col": 0,
                    "block_end_line": 25,
                    "symbol_fqname": "orders.create_order",
                    "auth_symbols_json": "[]",
                    "confidence": "exact",
                    "rule_id": "python:fastapi",
                },
                {
                    "kind": "http",
                    "name": "list_orders",
                    "method": "GET",
                    "route_or_trigger": "/api/orders",
                    "file_path": "src/orders.py",
                    "line": 45,
                    "col": 0,
                    "block_end_line": 55,
                    "symbol_fqname": "orders.list_orders",
                    "auth_symbols_json": '["require_auth"]',
                    "confidence": "exact",
                    "rule_id": "python:fastapi",
                },
                {
                    "kind": "http",
                    "name": "check",
                    "method": "POST",
                    "route_or_trigger": "/health",
                    "file_path": "src/health.py",
                    "line": 5,
                    "col": 0,
                    "block_end_line": 10,
                    "symbol_fqname": "health.check",
                    "auth_symbols_json": "[]",
                    "confidence": "exact",
                    "rule_id": "python:fastapi",
                },
                {
                    "kind": "api_call",
                    "name": "fetchOrders",
                    "method": "GET",
                    "route_or_trigger": "/api/orders",
                    "file_path": "web/client.ts",
                    "line": 3,
                    "col": 0,
                    "block_end_line": 5,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                    "confidence": "heuristic",
                    "rule_id": "ts:fetch",
                },
            ]
        )
        store.conn.execute(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
            "VALUES (?, ?, ?, ?, ?)",
            ("orders.create_order", "orders.save_order", "src/orders.py", 15, "call"),
        )
        store.replace_dataflow_edges(
            [
                {
                    "id": "df1",
                    "tool": "opengrep",
                    "tool_version": "1.0.0",
                    "rule_id": "py.sqli",
                    "entry_id": 'ep:POST:/api/orders, "v1"',
                    "source_fqname": "orders.create_order",
                    "source_file": "src/orders.py",
                    "source_line": 10,
                    "sink_fqname": "orders.save_order",
                    "sink_file": "src/orders.py",
                    "sink_line": 35,
                    "sink_boundary_id": "ds:postgres:orders",
                    "path_json": "[]",
                    "payload_hint": None,
                    "sarif_fingerprint": "fp1",
                }
            ]
        )
        store.conn.commit()
    finally:
        store.close()

    graph: dict[str, Any] = {
        "files": [{"path": "src/orders.py", "module_id": "orders"}],
        "data_stores": [{"id": "ds:postgres:orders", "name": "orders"}],
        "external_sinks": [{"id": "ext:stripe:api", "name": "stripe"}],
        "sidecars": [{"id": "svc:redis:cache", "name": "redis"}],
        "resources": [{"id": "res:bucket:uploads", "name": "uploads"}],
        "nodes": [
            {
                "id": "n_save",
                "symbol": "orders.save_order",
                "file": "src/orders.py",
                "line": 30,
                "module_id": "orders",
            },
            {
                "id": "n_list",
                "symbol": "orders.list_orders",
                "file": "src/orders.py",
                "line": 45,
                "module_id": "orders",
            },
        ],
        "edges": [
            {
                "source": "n_save",
                "target": "ds:postgres:orders",
                "kind": "data_store",
                "file": "src/orders.py",
            },
            {
                "source": "n_save",
                "target": "ext:stripe:api",
                "kind": "external",
                "file": "src/orders.py",
            },
            {
                "source": "n_save",
                "target": "svc:redis:cache",
                "kind": "sidecar",
                "file": "src/orders.py",
            },
            {
                "source": "n_list",
                "target": "ds:postgres:orders",
                "kind": "data_store",
                "file": "src/orders.py",
            },
            {
                "source": "ep:POST:/health",
                "target": "res:bucket:uploads",
                "kind": "resource",
                "file": "src/health.py",
            },
        ],
        "coverage_diagnostics": [{"unit_id": "u1", "reason": "partial", "framework": "fastapi"}],
    }
    _write(repo / "docs" / "graph.json", json.dumps(graph))
    return repo, cache_dir


def test_openapi_route_source_extracts_security_and_empty_override(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(
        repo / "openapi.yaml",
        "\n".join(
            [
                "openapi: 3.0.3",
                "info:",
                "  title: Orders API",
                "  version: '1.0'",
                "components:",
                "  securitySchemes:",
                "    BearerAuth:",
                "      type: http",
                "      scheme: bearer",
                "    ApiKeyAuth:",
                "      type: apiKey",
                "      in: header",
                "      name: X-API-Key",
                "security:",
                "  - BearerAuth: []",
                "paths:",
                "  /orders:",
                "    get:",
                "      operationId: app.listOrders",
                "      responses: {'200': {description: OK}}",
                "    post:",
                "      operationId: createOrder",
                "      security:",
                "        - ApiKeyAuth: []",
                "      responses: {'201': {description: Created}}",
                "    delete:",
                "      operationId: deleteOrder",
                "      security:",
                "        - {}",
                "        - BearerAuth: []",
                "      responses: {'204': {description: No Content}}",
                "  /health:",
                "    get:",
                "      operationId: healthCheck",
                "      security: []",
                "      responses: {'200': {description: OK}}",
            ]
        ),
    )
    _write(repo / "app.py", "def list_orders(): pass\n")

    paths = RepoCachePaths.from_repo(repo, cache_dir_override=tmp_path / "cache")
    paths.index_db.parent.mkdir(parents=True, exist_ok=True)
    store = IndexStore(paths.index_db)
    try:
        store.insert_files(
            [
                {
                    "path": "app.py",
                    "language": "python",
                    "module": "app",
                    "line_count": 1,
                    "tier": "tier2",
                    "sha256": "x",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.listOrders",
                    "name": "listOrders",
                    "kind": "function",
                    "file_path": "app.py",
                    "start_line": 1,
                    "end_line": 1,
                    "body_sha256": "s0",
                }
            ]
        )
        units = [IndexUnit(unit_id="py:root", name="py:root", language="python", root_dir=repo)]
        routes = OpenAPIRouteSource().extract_routes(repo, store.conn, units)
    finally:
        store.close()

    by_op = {
        (r["method"], r["route_or_trigger"]): json.loads(r["auth_symbols_json"]) for r in routes
    }
    assert by_op[("GET", "/orders")] == ["BearerAuth"]
    assert by_op[("POST", "/orders")] == ["ApiKeyAuth"]
    assert by_op[("DELETE", "/orders")] == []
    assert by_op[("GET", "/health")] == []


def test_inventory_joins_routes_auth_datastores_sinks_and_dataflow(tmp_path: Path) -> None:
    repo, cache_dir = _seed_inventory_repo(tmp_path)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))

    store = IndexStore(paths.index_db, read_only=True)
    try:
        payload = build_inventory(store.conn, graph)
    finally:
        store.close()

    assert payload["total"] == 3
    assert all(item["kind"] != "api_call" for item in payload["items"])

    by_name = {item["symbol_fqname"]: item for item in payload["items"]}
    post_orders = by_name["orders.create_order"]
    assert post_orders["id"] == 'ep:POST:/api/orders, "v1"'
    assert post_orders["authenticated"] is False
    assert post_orders["unprotected_mutating"] is True
    assert post_orders["auth_symbols"] == []
    assert post_orders["data_stores"] == ["ds:postgres:orders"]
    assert post_orders["external_sinks"] == ["ext:stripe:api"]
    assert post_orders["sidecars"] == ["svc:redis:cache"]
    assert post_orders["dataflow_taint_count"] == 1
    assert post_orders["module_id"] == "orders"

    get_orders = by_name["orders.list_orders"]
    assert get_orders["authenticated"] is True
    assert get_orders["unprotected_mutating"] is False
    assert get_orders["auth_symbols"] == ["require_auth"]
    assert get_orders["data_stores"] == ["ds:postgres:orders"]
    assert get_orders["dataflow_taint_count"] == 0

    health = by_name["health.check"]
    assert health["unprotected_mutating"] is False
    assert health["shared_resources"] == ["res:bucket:uploads"]

    summary = payload["summary"]
    assert summary["by_kind"] == {"http": 3}
    assert summary["authenticated"] == 1
    assert summary["unauthenticated"] == 2
    assert summary["unprotected_mutating_count"] == 1
    assert summary["distinct_data_stores"] == ["ds:postgres:orders"]
    assert summary["distinct_external_sinks"] == ["ext:stripe:api"]
    assert summary["coverage_diagnostics_count"] == 1


def test_inventory_filters_and_formats(tmp_path: Path, capsys: Any) -> None:
    repo, cache_dir = _seed_inventory_repo(tmp_path)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))

    store = IndexStore(paths.index_db, read_only=True)
    try:
        unauth = build_inventory(store.conn, graph, unauthenticated_only=True)
        assert [i["symbol_fqname"] for i in unauth["items"]] == [
            "orders.create_order",
            "health.check",
        ]

        mut = build_inventory(store.conn, graph, mutating_only=True)
        assert [i["symbol_fqname"] for i in mut["items"]] == [
            "orders.create_order",
            "health.check",
        ]

        ds = build_inventory(store.conn, graph, datastore="ds:postgres:orders")
        assert [i["symbol_fqname"] for i in ds["items"]] == [
            "orders.list_orders",
            "orders.create_order",
        ]

        p1 = build_inventory(store.conn, graph)
        p2 = build_inventory(store.conn, graph)
    finally:
        store.close()

    assert format_inventory_json(p1) == format_inventory_json(p2)
    assert format_inventory_text(p1) == format_inventory_text(p2)
    csv1 = format_inventory_csv(p1)
    assert csv1 == format_inventory_csv(p2)

    parsed_rows = list(csv.reader(io.StringIO(csv1)))
    assert len(parsed_rows) == 4
    assert any(row[2] == '/api/orders, "v1"' for row in parsed_rows[1:])

    rc = cli_main(
        [
            "query",
            str(repo),
            "inventory",
            "--unauthenticated-only",
            "--mutating-only",
            "--datastore",
            "ds:postgres:orders",
            "--format",
            "json",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert [i["symbol_fqname"] for i in out["items"]] == ["orders.create_order"]


def test_mcp_api_inventory_read_only(tmp_path: Path) -> None:
    repo, cache_dir = _seed_inventory_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        schemas = {s["name"]: s for s in handlers.tool_schemas()}
        assert "api_inventory" in schemas
        assert set(schemas["api_inventory"]["inputSchema"]["properties"]) >= {
            "kind",
            "unauthenticated_only",
            "mutating_only",
            "datastore",
            "max_depth",
            "limit",
            "include_tests",
        }

        res = handlers.dispatch(
            "api_inventory",
            {"unauthenticated_only": True, "datastore": "ds:postgres:orders"},
        )
        assert res["found"] is True
        assert res["total"] == 1
        assert res["items"][0]["symbol_fqname"] == "orders.create_order"
        assert handlers._store is not None
        assert handlers._store.read_only is True
    finally:
        handlers.close()


def test_cli_inventory_malformed_graph_returns_error(tmp_path: Path, capsys: Any) -> None:
    repo, cache_dir = _seed_inventory_repo(tmp_path)
    _write(repo / "docs" / "graph.json", "{not valid json")
    rc = cli_main(["query", str(repo), "inventory", "--cache-dir", str(cache_dir)])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Error:" in captured.err


def _seed_honesty_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    paths.index_db.parent.mkdir(parents=True, exist_ok=True)

    store = IndexStore(paths.index_db)
    try:
        store.insert_files(
            [
                {
                    "path": "src/routes.py",
                    "language": "python",
                    "module": "routes",
                    "line_count": 100,
                    "tier": "tier2",
                    "sha256": "r1",
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "protected_get",
                    "method": "GET",
                    "route_or_trigger": "/api/protected",
                    "file_path": "src/routes.py",
                    "line": 10,
                    "col": 0,
                    "block_end_line": 15,
                    "symbol_fqname": "routes.protected_get",
                    "auth_symbols_json": '["require_auth"]',
                    "auth_status": "protected",
                    "confidence": "exact",
                    "rule_id": "python:fastapi",
                },
                {
                    "kind": "http",
                    "name": "public_post",
                    "method": "POST",
                    "route_or_trigger": "/api/public-write",
                    "file_path": "src/routes.py",
                    "line": 20,
                    "col": 0,
                    "block_end_line": 25,
                    "symbol_fqname": "routes.public_post",
                    "auth_symbols_json": "[]",
                    "auth_status": "public",
                    "confidence": "exact",
                    "rule_id": "python:fastapi",
                },
                {
                    "kind": "http",
                    "name": "unknown_post",
                    "method": "POST",
                    "route_or_trigger": "/api/unknown-write",
                    "file_path": "src/routes.py",
                    "line": 30,
                    "col": 0,
                    "block_end_line": 35,
                    "symbol_fqname": "routes.unknown_post",
                    "auth_symbols_json": "[]",
                    "auth_status": "not_determined",
                    "confidence": "exact",
                    "rule_id": "python:fastapi",
                },
                {
                    "kind": "http",
                    "name": "unknown_get",
                    "method": "GET",
                    "route_or_trigger": "/api/unknown-read",
                    "file_path": "src/routes.py",
                    "line": 40,
                    "col": 0,
                    "block_end_line": 45,
                    "symbol_fqname": "routes.unknown_get",
                    "auth_symbols_json": "[]",
                    "auth_status": "not_determined",
                    "confidence": "exact",
                    "rule_id": "python:fastapi",
                },
                {
                    "kind": "http",
                    "name": "unknown_health_post",
                    "method": "POST",
                    "route_or_trigger": "/health",
                    "file_path": "src/routes.py",
                    "line": 50,
                    "col": 0,
                    "block_end_line": 55,
                    "symbol_fqname": "routes.unknown_health_post",
                    "auth_symbols_json": "[]",
                    "auth_status": "not_determined",
                    "confidence": "exact",
                    "rule_id": "python:fastapi",
                },
            ]
        )
        store.conn.commit()
    finally:
        store.close()
    return repo, cache_dir


def test_mcp_api_inventory_not_determined_omits_contradictory_booleans(tmp_path: Path) -> None:
    repo, cache_dir = _seed_honesty_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {})
        by_route = {item["route_or_trigger"]: item for item in res["items"]}

        protected = by_route["/api/protected"]
        assert protected["login_status"] == "protected"
        assert protected["authenticated"] is True
        assert protected["unprotected_mutating"] is False

        public = by_route["/api/public-write"]
        assert public["login_status"] == "public"
        assert public["authenticated"] is False
        assert public["unprotected_mutating"] is True

        for route in ("/api/unknown-write", "/api/unknown-read", "/health"):
            row = by_route[route]
            assert row["login_status"] == "not_determined"
            assert "authenticated" not in row
            assert "unprotected_mutating" not in row

        assert by_route["/api/unknown-write"]["review_login"] is True
        assert by_route["/api/unknown-read"].get("review_login") is not True
        assert by_route["/health"].get("review_login") is not True
    finally:
        handlers.close()


def test_mcp_api_inventory_summary_accurate_when_truncated_by_limit(tmp_path: Path) -> None:
    repo, cache_dir = _seed_honesty_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"limit": 1})
        assert res["total"] == 5
        assert res["returned"] == 1
        assert res["total"] > res["returned"]
        summary = res["summary"]
        assert summary["authenticated"] == 1
        assert summary["unauthenticated"] == 1
        assert summary["login_not_determined"] == 3
        assert summary["unprotected_mutating_count"] == 1
        assert summary["review_login_count"] == 1
    finally:
        handlers.close()


def test_mcp_api_inventory_unauthenticated_only_keeps_unknowns_visible(tmp_path: Path) -> None:
    repo, cache_dir = _seed_honesty_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("api_inventory", {"unauthenticated_only": True})
        by_route = {item["route_or_trigger"]: item for item in res["items"]}
        assert "/api/protected" not in by_route
        assert "/api/public-write" in by_route
        for route in ("/api/unknown-write", "/api/unknown-read", "/health"):
            assert route in by_route
            assert by_route[route]["login_status"] == "not_determined"
            assert "authenticated" not in by_route[route]
            assert "unprotected_mutating" not in by_route[route]
    finally:
        handlers.close()
