"""Tests for PR-W4-11: cross-unit route-source deduplication & replace-on-upgrade."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.spec_openapi import (
    _UnitScopeResolver,
    canonical_route_path,
    deduplicate_route_entrypoints,
)
from arch_indexer.core.spec_proto import ProtoRouteSource, _dedup_proto_routes
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import _run_route_sources, run_index


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _http_eps(eps: list[dict[str, object]], method: str, path: str) -> list[dict[str, object]]:
    target = canonical_route_path(path)
    return [
        ep
        for ep in eps
        if ep.get("kind") == "http"
        and str(ep.get("method") or "ANY").upper() == method.upper()
        and canonical_route_path(str(ep.get("route_or_trigger") or "")) == target
    ]


def test_cross_unit_root_openapi_dedups_against_unit_handler_route(tmp_path: Path) -> None:
    """Root-level openapi.yaml (unit='.') + Go/proto route in unit must emit 1 row, not 2."""
    db_path = tmp_path / "index.db"
    _write(tmp_path / "server/go.mod", "module example.com/app\n\ngo 1.22\n")
    _write(tmp_path / "server/api.go", "package api\nfunc CreateMemo() {}\n")
    _write(
        tmp_path / "openapi.yaml",
        """openapi: 3.0.3
info: {title: Memos, version: '1.0'}
paths:
  /api/memos:
    post:
      summary: Create memo
""",
    )

    store = IndexStore(db_path)
    try:
        store.insert_unit_data(
            files=[
                {
                    "path": "server/api.go",
                    "language": "go",
                    "sha256": "a" * 64,
                    "line_count": 2,
                    "module": "api",
                    "tier": "tree-sitter",
                    "unit_id": "go:server",
                }
            ],
            symbols=[
                {
                    "fqname": "api.CreateMemo",
                    "name": "CreateMemo",
                    "kind": "function",
                    "file_path": "server/api.go",
                    "start_line": 2,
                    "end_line": 2,
                    "body_sha256": "b" * 64,
                }
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "POST /api/memos",
                    "method": "POST",
                    "route_or_trigger": "/api/memos",
                    "file_path": "server/api.go",
                    "line": 2,
                    "symbol_fqname": "api.CreateMemo",
                    "rule_id": None,
                }
            ],
        )
        unit = IndexUnit(
            unit_id="go:server",
            name="server",
            language="go",
            root_dir=tmp_path / "server",
            files=[tmp_path / "server/api.go"],
        )
        existing = store.get_entrypoint_records()
        # Case 1: existing unit route with handler + candidate root openapi without handler.
        cand_handlerless = [
            {
                "kind": "http",
                "name": "POST /api/memos",
                "method": "POST",
                "route_or_trigger": "/api/memos",
                "file_path": "openapi.yaml",
                "line": 5,
                "symbol_fqname": None,
                "confidence": "heuristic",
                "rule_id": "route_source:openapi",
            }
        ]
        to_insert = deduplicate_route_entrypoints(
            existing, cand_handlerless, repo_root=tmp_path, conn=store.conn, units=[unit]
        )
        assert to_insert == []

        # Case 2: both in candidate_eps (root handlerless openapi + unit handler-bearing proto).
        cand_mixed = [
            cand_handlerless[0],
            {
                "kind": "http",
                "name": "MemoService.CreateMemo",
                "method": "POST",
                "route_or_trigger": "/api/memos",
                "file_path": "proto/memo.proto",
                "line": 10,
                "symbol_fqname": "api.CreateMemo",
                "confidence": "exact",
                "rule_id": "route_source:proto",
            },
        ]
        to_insert_mixed = deduplicate_route_entrypoints(
            [], cand_mixed, repo_root=tmp_path, conn=store.conn, units=[unit]
        )
        assert len(to_insert_mixed) == 1
        assert to_insert_mixed[0]["symbol_fqname"] == "api.CreateMemo"
    finally:
        store.close()


def test_run_route_sources_replaces_superseded_handlerless_row_on_upgrade(tmp_path: Path) -> None:
    """Upgrading a handlerless route in _run_route_sources deletes the superseded row."""
    db_path = tmp_path / "index.db"
    _write(
        tmp_path / "openapi.yaml",
        """openapi: 3.0.3
info: {title: Memos, version: '1.0'}
paths:
  /api/memos:
    post:
      operationId: CreateMemo
""",
    )
    _write(tmp_path / "server/go.mod", "module example.com/app\n\ngo 1.22\n")
    _write(tmp_path / "server/api.go", "package api\nfunc CreateMemo() {}\n")

    class _StubSource:
        def __init__(self, rows: list[dict[str, object]]) -> None:
            self._rows = rows

        def extract_routes(
            self, repo_root: Path, conn: object, units: list[IndexUnit]
        ) -> list[dict[str, object]]:
            return list(self._rows)

    store = IndexStore(db_path)
    try:
        store.insert_unit_data(
            files=[
                {
                    "path": "server/api.go",
                    "language": "go",
                    "sha256": "a" * 64,
                    "line_count": 2,
                    "module": "api",
                    "tier": "tree-sitter",
                    "unit_id": "go:server",
                }
            ],
            symbols=[
                {
                    "fqname": "api.CreateMemo",
                    "name": "CreateMemo",
                    "kind": "function",
                    "file_path": "server/api.go",
                    "start_line": 2,
                    "end_line": 2,
                    "body_sha256": "b" * 64,
                }
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "POST /api/memos",
                    "method": "POST",
                    "route_or_trigger": "/api/memos",
                    "file_path": "openapi.yaml",
                    "line": 5,
                    "symbol_fqname": None,
                    "rule_id": "route_source:openapi",
                }
            ],
        )
        unit = IndexUnit(
            unit_id="go:server",
            name="server",
            language="go",
            root_dir=tmp_path / "server",
            files=[tmp_path / "server/api.go"],
        )
        existing = store.get_entrypoint_records()
        upgraded_source = _StubSource(
            [
                {
                    "kind": "http",
                    "name": "MemoService.CreateMemo",
                    "method": "POST",
                    "route_or_trigger": "/api/memos",
                    "file_path": "proto/memo.proto",
                    "line": 12,
                    "symbol_fqname": "api.CreateMemo",
                    "auth_symbols_json": "[]",
                    "col": 0,
                    "block_end_line": None,
                    "confidence": "exact",
                    "rule_id": "route_source:proto",
                }
            ]
        )
        eps = _run_route_sources([upgraded_source], tmp_path, store, [unit], existing, None)
        post_memos = _http_eps(eps, "POST", "/api/memos")
        assert len(post_memos) == 1
        assert post_memos[0]["symbol_fqname"] == "api.CreateMemo"
    finally:
        store.close()


def test_proto_route_source_dedups_mirrored_proto_directories(tmp_path: Path) -> None:
    """Mirrored/generated .proto copies must not emit duplicate (method, path) routes."""
    repo = tmp_path / "mirrored-proto"
    _write(repo / "go.mod", "module example.com/memos\n\ngo 1.22\n")
    proto_text = """syntax = "proto3";
package memos.api.v1;

service MemoService {
  rpc CreateMemo(CreateMemoRequest) returns (Memo) {
    option (google.api.http) = {
      post: "/api/v1/memos"
    };
  }
}
"""
    _write(repo / "proto/api/v1/memo_service.proto", proto_text)
    _write(repo / "gen/proto/api/v1/memo_service.proto", proto_text)
    _write(
        repo / "server/memo.go",
        """package server
type MemoHandler struct{}
func Wire() { RegisterMemoServiceHandlerServer(nil, &MemoHandler{}) }
func (h *MemoHandler) CreateMemo() {}
""",
    )

    store = IndexStore(tmp_path / "index.db")
    try:
        store.insert_unit_data(
            files=[
                {
                    "path": "server/memo.go",
                    "language": "go",
                    "sha256": "a" * 64,
                    "line_count": 4,
                    "module": "server",
                    "tier": "tree-sitter",
                    "unit_id": "go:root",
                }
            ],
            symbols=[
                {
                    "fqname": "server.MemoHandler.CreateMemo",
                    "name": "CreateMemo",
                    "kind": "method",
                    "file_path": "server/memo.go",
                    "start_line": 4,
                    "end_line": 4,
                    "body_sha256": "b" * 64,
                }
            ],
        )
        unit = IndexUnit(
            unit_id="go:root",
            name="root",
            language="go",
            root_dir=repo,
            files=[repo / "server/memo.go"],
        )
        routes = ProtoRouteSource().extract_routes(repo, store.conn, [unit])
        post_memos = _http_eps(routes, "POST", "/api/v1/memos")
        assert len(post_memos) == 1
        assert post_memos[0]["file_path"] == "proto/api/v1/memo_service.proto"
    finally:
        store.close()


def test_distinct_microservice_units_preserve_both_routes(tmp_path: Path) -> None:
    """Negative over-dedup guard: routes in two distinct microservice units are both preserved."""
    repo = tmp_path / "microservices"
    _write(repo / "svc_a/go.mod", "module example.com/svca\n\ngo 1.22\n")
    _write(
        repo / "svc_a/openapi.json",
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "SvcA", "version": "1.0"},
                "paths": {
                    "/orders": {
                        "post": {
                            "operationId": "CreateOrder",
                            "x-handler": "main.go#CreateOrder",
                            "summary": "Create order",
                        }
                    },
                    "/health": {
                        "get": {
                            "operationId": "HealthA",
                            "x-handler": "main.go#HealthA",
                            "summary": "Health A",
                        }
                    },
                },
            }
        ),
    )
    _write(
        repo / "svc_a/main.go",
        "package main\nfunc main() {}\nfunc CreateOrder() {}\nfunc HealthA() {}\n",
    )

    _write(repo / "svc_b/go.mod", "module example.com/svcb\n\ngo 1.22\n")
    _write(
        repo / "svc_b/openapi.json",
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "SvcB", "version": "1.0"},
                "paths": {
                    "/users": {
                        "get": {
                            "operationId": "ListUsers",
                            "x-handler": "main.go#ListUsers",
                            "summary": "List users",
                        }
                    },
                    "/health": {
                        "get": {
                            "operationId": "HealthB",
                            "x-handler": "main.go#HealthB",
                            "summary": "Health B",
                        }
                    },
                },
            }
        ),
    )
    _write(
        repo / "svc_b/main.go",
        "package main\nfunc main() {}\nfunc ListUsers() {}\nfunc HealthB() {}\n",
    )

    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    store = IndexStore(paths.index_db)
    try:
        eps = store.get_entrypoint_records()
    finally:
        store.close()

    assert len(_http_eps(eps, "POST", "/orders")) == 1
    assert len(_http_eps(eps, "GET", "/users")) == 1
    assert len(_http_eps(eps, "GET", "/health")) == 2


def test_dedup_proto_routes_preserves_distinct_microservice_units(tmp_path: Path) -> None:
    """Distinct non-root units with different handlers or RPC names must not over-merge."""
    _write(tmp_path / "svc_a/go.mod", "module example.com/svca\n\ngo 1.22\n")
    _write(
        tmp_path / "svc_a/health.go",
        "package svc_a\ntype HealthServer struct{}\nfunc (h *HealthServer) Check() {}\n",
    )
    _write(tmp_path / "svc_b/go.mod", "module example.com/svcb\n\ngo 1.22\n")
    _write(
        tmp_path / "svc_b/health.go",
        "package svc_b\ntype HealthServer struct{}\nfunc (h *HealthServer) Check() {}\n",
    )

    store = IndexStore(tmp_path / "index.db")
    try:
        store.insert_unit_data(
            files=[
                {
                    "path": "svc_a/health.go",
                    "language": "go",
                    "sha256": "a" * 64,
                    "line_count": 3,
                    "module": "svc_a",
                    "tier": "tree-sitter",
                    "unit_id": "go:svc_a",
                },
                {
                    "path": "svc_b/health.go",
                    "language": "go",
                    "sha256": "b" * 64,
                    "line_count": 3,
                    "module": "svc_b",
                    "tier": "tree-sitter",
                    "unit_id": "go:svc_b",
                },
            ],
            symbols=[
                {
                    "fqname": "svc_a.HealthServer.Check",
                    "name": "Check",
                    "kind": "method",
                    "file_path": "svc_a/health.go",
                    "start_line": 3,
                    "end_line": 3,
                    "body_sha256": "c" * 64,
                },
                {
                    "fqname": "svc_b.HealthServer.Check",
                    "name": "Check",
                    "kind": "method",
                    "file_path": "svc_b/health.go",
                    "start_line": 3,
                    "end_line": 3,
                    "body_sha256": "d" * 64,
                },
            ],
        )
        units = [
            IndexUnit(
                unit_id="go:svc_a",
                name="svc_a",
                language="go",
                root_dir=tmp_path / "svc_a",
                files=[tmp_path / "svc_a/health.go"],
            ),
            IndexUnit(
                unit_id="go:svc_b",
                name="svc_b",
                language="go",
                root_dir=tmp_path / "svc_b",
                files=[tmp_path / "svc_b/health.go"],
            ),
        ]
        resolver = _UnitScopeResolver(tmp_path, store.conn, units)

        # Case 1: same RPC name on same path, distinct handlers in distinct units -> keep both.
        same_rpc_routes = [
            {
                "kind": "http",
                "name": "HealthService.Check",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "svc_a/health.proto",
                "line": 10,
                "symbol_fqname": "svc_a.HealthServer.Check",
            },
            {
                "kind": "http",
                "name": "HealthService.Check",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "svc_b/health.proto",
                "line": 10,
                "symbol_fqname": "svc_b.HealthServer.Check",
            },
        ]
        kept_same_rpc = _dedup_proto_routes(same_rpc_routes, resolver, store.conn)
        assert {ep["symbol_fqname"] for ep in kept_same_rpc} == {
            "svc_a.HealthServer.Check",
            "svc_b.HealthServer.Check",
        }

        # Case 2: distinct RPC names on same path where one is handlerless -> keep both.
        mixed_rpc_routes = [
            {
                "kind": "http",
                "name": "SvcA.Status",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "svc_a/status.proto",
                "line": 5,
                "symbol_fqname": "svc_a.HealthServer.Check",
            },
            {
                "kind": "http",
                "name": "SvcB.Ping",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "svc_b/ping.proto",
                "line": 5,
                "symbol_fqname": None,
            },
        ]
        kept_mixed_rpc = _dedup_proto_routes(mixed_rpc_routes, resolver, store.conn)
        assert {ep["name"] for ep in kept_mixed_rpc} == {"SvcA.Status", "SvcB.Ping"}

        # Case 3: mirrored copy of the same RPC where one is handlerless -> still deduplicates.
        mirrored_routes = [
            {
                "kind": "http",
                "name": "HealthService.Check",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "svc_a/health.proto",
                "line": 10,
                "symbol_fqname": "svc_a.HealthServer.Check",
            },
            {
                "kind": "http",
                "name": "HealthService.Check",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "svc_b/gen/health.proto",
                "line": 10,
                "symbol_fqname": None,
            },
        ]
        kept_mirrored = _dedup_proto_routes(mirrored_routes, resolver, store.conn)
        assert len(kept_mirrored) == 1
        assert kept_mirrored[0]["symbol_fqname"] == "svc_a.HealthServer.Check"
    finally:
        store.close()


def test_incremental_restores_superseded_plugin_entrypoint_when_spec_removed(
    tmp_path: Path,
) -> None:
    """Purging rule entrypoints must restore superseded plugin rows unless their file was purged."""
    _write(tmp_path / "server/go.mod", "module example.com/app\n\ngo 1.22\n")
    _write(tmp_path / "server/api.go", "package api\nfunc ListWidgets() {}\n")

    class _StubSource:
        def __init__(self, rows: list[dict[str, object]]) -> None:
            self._rows = rows

        def extract_routes(
            self, repo_root: Path, conn: object, units: list[IndexUnit]
        ) -> list[dict[str, object]]:
            return list(self._rows)

    store = IndexStore(tmp_path / "index.db")
    try:
        store.insert_unit_data(
            files=[
                {
                    "path": "server/api.go",
                    "language": "go",
                    "sha256": "a" * 64,
                    "line_count": 2,
                    "module": "api",
                    "tier": "tree-sitter",
                    "unit_id": "go:server",
                }
            ],
            symbols=[
                {
                    "fqname": "api.ListWidgets",
                    "name": "ListWidgets",
                    "kind": "function",
                    "file_path": "server/api.go",
                    "start_line": 2,
                    "end_line": 2,
                    "body_sha256": "b" * 64,
                }
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "GET /widgets",
                    "method": "GET",
                    "route_or_trigger": "/widgets",
                    "file_path": "server/api.go",
                    "line": 2,
                    "symbol_fqname": None,
                    "rule_id": None,
                }
            ],
        )
        unit = IndexUnit(
            unit_id="go:server",
            name="server",
            language="go",
            root_dir=tmp_path / "server",
            files=[tmp_path / "server/api.go"],
        )
        upgraded_source = _StubSource(
            [
                {
                    "kind": "http",
                    "name": "listWidgets",
                    "method": "GET",
                    "route_or_trigger": "/widgets",
                    "file_path": "openapi.yaml",
                    "line": 5,
                    "symbol_fqname": "api.ListWidgets",
                    "auth_symbols_json": "[]",
                    "col": 0,
                    "block_end_line": None,
                    "confidence": "exact",
                    "rule_id": "route_source:openapi",
                }
            ]
        )

        # Run 1: route_source:openapi upgrades and supersedes the handlerless plugin row.
        eps1 = _run_route_sources(
            [upgraded_source], tmp_path, store, [unit], store.get_entrypoint_records(), None
        )
        widgets1 = _http_eps(eps1, "GET", "/widgets")
        assert len(widgets1) == 1
        assert widgets1[0]["rule_id"] == "route_source:openapi"
        assert widgets1[0]["symbol_fqname"] == "api.ListWidgets"

        # Run 2 (incremental, server/api.go unchanged, openapi.yaml removed):
        # purge_rule_entrypoints deletes route_source:openapi and restores the plugin row.
        store.purge_rule_entrypoints()
        eps2 = _run_route_sources(
            [_StubSource([])], tmp_path, store, [unit], store.get_entrypoint_records(), None
        )
        widgets2 = _http_eps(eps2, "GET", "/widgets")
        assert len(widgets2) == 1
        assert widgets2[0]["rule_id"] is None
        assert widgets2[0]["symbol_fqname"] is None

        # Run 3: if server/api.go itself is purged after being superseded, it is not resurrected.
        _run_route_sources(
            [upgraded_source], tmp_path, store, [unit], store.get_entrypoint_records(), None
        )
        store.purge_files(["server/api.go"])
        store.purge_rule_entrypoints()
        assert _http_eps(store.get_entrypoint_records(), "GET", "/widgets") == []
    finally:
        store.close()
