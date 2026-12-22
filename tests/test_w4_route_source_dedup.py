"""Tests for PR-W4-11: cross-unit route-source deduplication & replace-on-upgrade."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.spec_openapi import canonical_route_path, deduplicate_route_entrypoints
from arch_indexer.core.spec_proto import ProtoRouteSource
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
