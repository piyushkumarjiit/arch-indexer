# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for deterministic OpenAPI 3.1.0 export engine and CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from arch_indexer.cli import main as cli_main
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.spec_openapi import discover_openapi_specs
from arch_indexer.core.store import IndexStore


def _seed_export_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "sample-repo"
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
                    "line_count": 80,
                    "tier": "tier2",
                    "sha256": "a1",
                },
                {
                    "path": "src/users.ts",
                    "language": "typescript",
                    "module": "users",
                    "line_count": 50,
                    "tier": "tier2",
                    "sha256": "a2",
                },
                {
                    "path": "src/health.py",
                    "language": "python",
                    "module": "infra",
                    "line_count": 20,
                    "tier": "tier2",
                    "sha256": "a3",
                },
                {
                    "path": "web/client.ts",
                    "language": "typescript",
                    "module": "web",
                    "line_count": 15,
                    "tier": "tier2",
                    "sha256": "a4",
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
                    "fqname": "orders.get_order",
                    "name": "get_order",
                    "kind": "function",
                    "file_path": "src/orders.py",
                    "start_line": 45,
                    "end_line": 55,
                    "body_sha256": "s3",
                },
                {
                    "fqname": "orders.delete_order",
                    "name": "delete_order",
                    "kind": "function",
                    "file_path": "src/orders.py",
                    "start_line": 60,
                    "end_line": 70,
                    "body_sha256": "s4",
                },
                {
                    "fqname": "users.get_user",
                    "name": "get_user",
                    "kind": "function",
                    "file_path": "src/users.ts",
                    "start_line": 5,
                    "end_line": 15,
                    "body_sha256": "s5",
                },
                {
                    "fqname": "users.get_post",
                    "name": "get_post",
                    "kind": "function",
                    "file_path": "src/users.ts",
                    "start_line": 20,
                    "end_line": 30,
                    "body_sha256": "s6",
                },
                {
                    "fqname": "users.wildcard_handler",
                    "name": "wildcard_handler",
                    "kind": "function",
                    "file_path": "src/users.ts",
                    "start_line": 35,
                    "end_line": 45,
                    "body_sha256": "s7",
                },
                {
                    "fqname": "health.check",
                    "name": "check",
                    "kind": "function",
                    "file_path": "src/health.py",
                    "start_line": 1,
                    "end_line": 10,
                    "body_sha256": "s8",
                },
            ]
        )
        store.conn.executemany(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
            "VALUES (?, ?, ?, ?, ?)",
            [
                ("orders.create_order", "orders.save_order", "src/orders.py", 15, "call"),
                ("orders.save_order", "ds:postgres", "src/orders.py", 35, "boundary"),
                ("orders.create_order", "ext:stripe.com", "src/orders.py", 18, "boundary"),
            ],
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "create_order",
                    "file_path": "src/orders.py",
                    "line": 10,
                    "method": "POST",
                    "route_or_trigger": "/orders",
                    "symbol_fqname": "orders.create_order",
                    "confidence": "high",
                    "rule_id": "python:fastapi",
                    "auth_symbols_json": json.dumps(["require_jwt"]),
                },
                {
                    "kind": "http",
                    "name": "get_order",
                    "file_path": "src/orders.py",
                    "line": 45,
                    "method": "GET",
                    "route_or_trigger": "/orders/<int:id>",
                    "symbol_fqname": "orders.get_order",
                    "confidence": "high",
                    "rule_id": "python:flask",
                    "auth_symbols_json": json.dumps(["api_key_header"]),
                },
                {
                    "kind": "http",
                    "name": "delete_order",
                    "file_path": "src/orders.py",
                    "line": 60,
                    "method": "DELETE",
                    "route_or_trigger": "/orders/{order_id:uuid}",
                    "symbol_fqname": "orders.delete_order",
                    "confidence": "high",
                    "rule_id": "python:fastapi",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "get_user",
                    "file_path": "src/users.ts",
                    "line": 5,
                    "method": "GET",
                    "route_or_trigger": "/users/:user_id",
                    "symbol_fqname": "users.get_user",
                    "confidence": "medium",
                    "rule_id": "ts:express",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "get_post",
                    "file_path": "src/users.ts",
                    "line": 20,
                    "method": "GET",
                    "route_or_trigger": "/posts/[slug]",
                    "symbol_fqname": "users.get_post",
                    "confidence": "medium",
                    "rule_id": "ts:nextjs",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "wildcard_handler",
                    "file_path": "src/users.ts",
                    "line": 35,
                    "method": "ANY",
                    "route_or_trigger": "/proxy",
                    "symbol_fqname": "users.wildcard_handler",
                    "confidence": "medium",
                    "rule_id": "ts:express",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "health_check",
                    "file_path": "src/health.py",
                    "line": 1,
                    "method": "GET",
                    "route_or_trigger": "/health",
                    "symbol_fqname": "health.check",
                    "confidence": "high",
                    "rule_id": "python:fastapi",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "rpc_create_order",
                    "file_path": "src/orders.py",
                    "line": 75,
                    "method": "POST",
                    "route_or_trigger": "/acme.v1.OrderService/CreateOrder",
                    "symbol_fqname": "orders.create_order",
                    "confidence": "high",
                    "rule_id": "route_source:proto_connect",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "api_call",
                    "name": "fetchOrders",
                    "file_path": "web/client.ts",
                    "line": 5,
                    "method": "GET",
                    "route_or_trigger": "/fe-only-route",
                    "symbol_fqname": None,
                    "confidence": "high",
                    "rule_id": "ts:fetch",
                    "auth_symbols_json": "[]",
                },
            ]
        )
        store.conn.execute(
            "INSERT INTO units (unit_id, language, tier, files_count, indexed_at_commit) "
            "VALUES (?, ?, ?, ?, ?)",
            ("unit-py", "python", "tier2", 2, "abc1234"),
        )
        store.conn.commit()
    finally:
        store.close()

    docs_dir = repo / "docs"
    docs_dir.mkdir()
    graph: dict[str, Any] = {
        "generated_at_commit": "abc1234",
        "modules": [
            {"id": "orders", "files": ["src/orders.py"]},
            {"id": "users", "files": ["src/users.ts"]},
            {"id": "infra", "files": ["src/health.py"]},
        ],
        "edges": [],
        "boundaries": [],
    }
    (docs_dir / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    return repo, cache_dir


def test_export_openapi_31_structure_and_path_param_normalization(
    tmp_path: Path, capsys: Any
) -> None:
    repo, cache_dir = _seed_export_repo(tmp_path)
    rc = cli_main(
        [
            "export",
            "openapi",
            str(repo),
            "--format",
            "json",
            "--title",
            "Sample Service",
            "--api-version",
            "2.0.0",
            "--server",
            "https://api.example.com",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)

    assert doc["openapi"] == "3.1.0"
    assert doc["info"] == {
        "title": "Sample Service",
        "version": "2.0.0",
        "x-arch-commit": "abc1234",
        "x-arch-repo": "sample-repo",
    }
    assert doc["servers"] == [{"url": "https://api.example.com"}]

    paths = doc["paths"]
    assert "/orders/{id}" in paths
    assert paths["/orders/{id}"]["get"]["parameters"] == [
        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
    ]

    assert "/orders/{order_id}" in paths
    assert paths["/orders/{order_id}"]["delete"]["parameters"] == [
        {
            "name": "order_id",
            "in": "path",
            "required": True,
            "schema": {"type": "string", "format": "uuid"},
        }
    ]

    assert "/users/{user_id}" in paths
    assert paths["/users/{user_id}"]["get"]["parameters"] == [
        {"name": "user_id", "in": "path", "required": True, "schema": {"type": "string"}}
    ]

    assert "/posts/{slug}" in paths
    assert paths["/posts/{slug}"]["get"]["parameters"] == [
        {"name": "slug", "in": "path", "required": True, "schema": {"type": "string"}}
    ]

    assert "/proxy" in paths
    assert "x-arch-any-operations" in paths["/proxy"]
    assert paths["/proxy"]["x-arch-any-operations"][0]["x-arch-method"] == "ANY"


def test_export_openapi_security_schemes_and_unprotected_mutating_extension(
    tmp_path: Path, capsys: Any
) -> None:
    repo, cache_dir = _seed_export_repo(tmp_path)
    rc = cli_main(
        [
            "export",
            "openapi",
            str(repo),
            "--format",
            "json",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)

    schemes = doc["components"]["securitySchemes"]
    assert schemes["require_jwt"]["type"] == "http"
    assert schemes["require_jwt"]["scheme"] == "bearer"
    assert schemes["require_jwt"]["bearerFormat"] == "JWT"
    assert schemes["api_key_header"]["type"] == "apiKey"
    assert schemes["api_key_header"]["in"] == "header"

    post_orders = doc["paths"]["/orders"]["post"]
    assert post_orders["security"] == [{"require_jwt": []}]
    assert post_orders["tags"] == ["orders"]
    assert post_orders["x-arch-source"] == "src/orders.py:10"
    assert post_orders["x-arch-symbol"] == "orders.create_order"
    assert post_orders["x-arch-datastores"] == ["ds:postgres"]
    assert post_orders["x-arch-external-sinks"] == ["ext:stripe.com"]
    assert "x-arch-unprotected-mutating" not in post_orders

    del_order = doc["paths"]["/orders/{order_id}"]["delete"]
    assert "security" not in del_order
    assert del_order["x-arch-unprotected-mutating"] is True


def test_export_openapi_excludes_api_calls_and_infra_unless_opted_in(
    tmp_path: Path, capsys: Any
) -> None:
    repo, cache_dir = _seed_export_repo(tmp_path)

    rc = cli_main(
        ["export", "openapi", str(repo), "--format", "json", "--cache-dir", str(cache_dir)]
    )
    assert rc == 0
    default_doc = json.loads(capsys.readouterr().out)
    assert "/fe-only-route" not in default_doc["paths"]
    assert "/health" not in default_doc["paths"]
    assert "/acme.v1.OrderService/CreateOrder" not in default_doc["paths"]

    rc2 = cli_main(
        [
            "export",
            "openapi",
            str(repo),
            "--format",
            "json",
            "--include-internal",
            "--include-rpc",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc2 == 0
    full_doc = json.loads(capsys.readouterr().out)
    assert "/fe-only-route" not in full_doc["paths"]
    assert "/health" in full_doc["paths"]
    assert "/acme.v1.OrderService/CreateOrder" in full_doc["paths"]


def test_export_openapi_yaml_and_json_byte_identical_determinism(
    tmp_path: Path, capsys: Any
) -> None:
    repo, cache_dir = _seed_export_repo(tmp_path)
    out_yaml_1 = tmp_path / "out" / "nested" / "openapi1.yaml"
    out_yaml_2 = tmp_path / "out" / "nested" / "openapi2.yaml"
    out_json_1 = tmp_path / "out" / "openapi1.json"
    out_json_2 = tmp_path / "out" / "openapi2.json"

    for out_path, fmt in (
        (out_yaml_1, "yaml"),
        (out_yaml_2, "yaml"),
        (out_json_1, "json"),
        (out_json_2, "json"),
    ):
        rc = cli_main(
            [
                "export",
                "openapi",
                str(repo),
                "--format",
                fmt,
                "--out",
                str(out_path),
                "--cache-dir",
                str(cache_dir),
            ]
        )
        assert rc == 0

    assert out_yaml_1.read_bytes() == out_yaml_2.read_bytes()
    assert out_json_1.read_bytes() == out_json_2.read_bytes()

    missing_repo = tmp_path / "missing-repo"
    missing_repo.mkdir()
    rc_missing = cli_main(
        [
            "export",
            "openapi",
            str(missing_repo),
            "--cache-dir",
            str(tmp_path / "empty-cache"),
        ]
    )
    assert rc_missing == 1
    assert capsys.readouterr().err


def test_export_openapi_roundtrip_parseable_by_spec_openapi(tmp_path: Path) -> None:
    repo, cache_dir = _seed_export_repo(tmp_path)
    yaml_out = repo / "openapi.yaml"
    json_out = repo / "openapi.json"

    assert (
        cli_main(
            [
                "export",
                "openapi",
                str(repo),
                "--format",
                "yaml",
                "--out",
                str(yaml_out),
                "--cache-dir",
                str(cache_dir),
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "export",
                "openapi",
                str(repo),
                "--format",
                "json",
                "--out",
                str(json_out),
                "--cache-dir",
                str(cache_dir),
            ]
        )
        == 0
    )

    parsed_yaml = yaml.safe_load(yaml_out.read_text(encoding="utf-8"))
    parsed_json = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed_yaml == parsed_json
    assert parsed_yaml["openapi"] == "3.1.0"
    assert {"openapi", "info", "paths"} <= set(parsed_yaml)

    discovered = discover_openapi_specs(repo)
    rel_paths = {rel for rel, _, _ in discovered}
    assert {"openapi.yaml", "openapi.json"} <= rel_paths


def test_export_openapi_keeps_versioned_rest_and_proto_http_routes(
    tmp_path: Path, capsys: Any
) -> None:
    repo = tmp_path / "proto-rest-repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    paths.index_db.parent.mkdir(parents=True, exist_ok=True)

    store = IndexStore(paths.index_db)
    try:
        store.insert_files(
            [
                {
                    "path": "src/api.py",
                    "language": "python",
                    "module": "api",
                    "line_count": 30,
                    "tier": "tier2",
                    "sha256": "p1",
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "list_orders_v1",
                    "file_path": "src/api.py",
                    "line": 1,
                    "method": "GET",
                    "route_or_trigger": "/v1.0/orders",
                    "symbol_fqname": None,
                    "confidence": "high",
                    "rule_id": "python:fastapi",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "create_user_v2",
                    "file_path": "src/api.py",
                    "line": 5,
                    "method": "POST",
                    "route_or_trigger": "/v2.1/users",
                    "symbol_fqname": None,
                    "confidence": "high",
                    "rule_id": "ts:express",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "OrderService.GetOrder",
                    "file_path": "src/api.py",
                    "line": 10,
                    "method": "GET",
                    "route_or_trigger": "/v1/proto-orders/{id}",
                    "symbol_fqname": None,
                    "confidence": "heuristic",
                    "rule_id": "route_source:proto",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "OrderService.CreateOrder",
                    "file_path": "src/api.py",
                    "line": 15,
                    "method": "POST",
                    "route_or_trigger": "/acme.v1.OrderService/CreateOrder",
                    "symbol_fqname": None,
                    "confidence": "heuristic",
                    "rule_id": "route_source:proto",
                    "auth_symbols_json": "[]",
                },
            ]
        )
        store.conn.commit()
    finally:
        store.close()

    rc = cli_main(
        ["export", "openapi", str(repo), "--format", "json", "--cache-dir", str(cache_dir)]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert "/v1.0/orders" in doc["paths"]
    assert "/v2.1/users" in doc["paths"]
    assert "/v1/proto-orders/{id}" in doc["paths"]
    assert "/acme.v1.OrderService/CreateOrder" not in doc["paths"]

    rc2 = cli_main(
        [
            "export",
            "openapi",
            str(repo),
            "--format",
            "json",
            "--include-rpc",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc2 == 0
    doc_with_rpc = json.loads(capsys.readouterr().out)
    assert "/acme.v1.OrderService/CreateOrder" in doc_with_rpc["paths"]


def test_export_openapi_normalizes_regex_brace_path_params(
    tmp_path: Path, capsys: Any
) -> None:
    repo = tmp_path / "regex-param-repo"
    repo.mkdir()
    cache_dir = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    paths.index_db.parent.mkdir(parents=True, exist_ok=True)

    store = IndexStore(paths.index_db)
    try:
        store.insert_files(
            [
                {
                    "path": "src/routes.go",
                    "language": "go",
                    "module": "routes",
                    "line_count": 20,
                    "tier": "tier2",
                    "sha256": "r1",
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "get_user",
                    "file_path": "src/routes.go",
                    "line": 1,
                    "method": "GET",
                    "route_or_trigger": "/users/{id:[0-9]+}",
                    "symbol_fqname": None,
                    "confidence": "high",
                    "rule_id": "go:chi",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "get_item",
                    "file_path": "src/routes.go",
                    "line": 5,
                    "method": "GET",
                    "route_or_trigger": "/items/{code:[A-Z]{2}-[0-9]{4}}",
                    "symbol_fqname": None,
                    "confidence": "high",
                    "rule_id": "go:mux",
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "http",
                    "name": "get_account",
                    "file_path": "src/routes.go",
                    "line": 10,
                    "method": "GET",
                    "route_or_trigger": "/accounts/{account_id:uuid}",
                    "symbol_fqname": None,
                    "confidence": "high",
                    "rule_id": "python:fastapi",
                    "auth_symbols_json": "[]",
                },
            ]
        )
        store.conn.commit()
    finally:
        store.close()

    rc = cli_main(
        ["export", "openapi", str(repo), "--format", "json", "--cache-dir", str(cache_dir)]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    paths_obj = doc["paths"]

    assert "/users/{id:[0-9]+}" not in paths_obj
    assert "/items/{code:[A-Z]{2}-[0-9]{4}}" not in paths_obj
    assert paths_obj["/users/{id}"]["get"]["parameters"] == [
        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
    ]
    assert paths_obj["/items/{code}"]["get"]["parameters"] == [
        {"name": "code", "in": "path", "required": True, "schema": {"type": "string"}}
    ]
    assert paths_obj["/accounts/{account_id}"]["get"]["parameters"] == [
        {
            "name": "account_id",
            "in": "path",
            "required": True,
            "schema": {"type": "string", "format": "uuid"},
        }
    ]
