"""Tests for Protobuf google.api.http RouteSource (PR-W2-4b-1)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.spec_openapi import canonical_route_path
from arch_indexer.core.spec_proto import (
    normalize_aip_path,
    parse_proto_text,
)
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _index_and_read(
    repo: Path, cache_dir: Path, *, force_full: bool = False
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    run_index(repo, offline=True, force_full=force_full, cache_dir=cache_dir)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    store = IndexStore(paths.index_db)
    try:
        eps = sorted(
            store.get_entrypoint_records(),
            key=lambda e: (
                str(e.get("method") or ""),
                str(e.get("route_or_trigger") or ""),
                str(e.get("file_path") or ""),
                int(e.get("line") or 0),
            ),
        )
    finally:
        store.close()
    return graph, eps


def _normalize_graph(graph: dict[str, Any]) -> dict[str, Any]:
    out = dict(graph)
    out.pop("generated_at", None)
    out.pop("timings", None)
    out.pop("stats", None)
    return out


def test_aip_path_normalization_matches_openapi_canonical_key() -> None:
    assert normalize_aip_path("/api/v1/{name=memos/*}") == "/api/v1/memos/{name}"
    assert normalize_aip_path("/api/v1/{parent=users/*}/memos") == "/api/v1/users/{parent}/memos"
    assert (
        normalize_aip_path("/api/v1/{name=users/*/memos/*}") == "/api/v1/users/{param}/memos/{name}"
    )
    assert normalize_aip_path("/api/v1/{name=memos/**}") == "/api/v1/memos/{name}"
    assert normalize_aip_path("/api/v1/{name=memos/*}:archive") == "/api/v1/memos/{name}:archive"
    assert normalize_aip_path("/api/v1/{id}") == "/api/v1/{id}"

    # Canonical key must match OpenAPI's canonical_route_path identically.
    assert canonical_route_path(normalize_aip_path("/api/v1/{name=memos/*}")) == (
        canonical_route_path("/api/v1/memos/{memo}")
    )
    assert canonical_route_path(normalize_aip_path("/api/v1/{name=users/*/memos/*}")) == (
        canonical_route_path("/api/v1/users/{user}/memos/{memo}")
    )


def test_parse_proto_google_api_http_and_additional_bindings() -> None:
    proto = """syntax = "proto3";
package memos.api.v1;

import "google/api/annotations.proto";

// Commented out service should be ignored:
// service FakeService {
//   rpc FakeRpc(Req) returns (Resp) {
//     option (google.api.http) = { get: "/api/v1/fake" };
//   }
// }

/* Block comment with braces { } and rpc:
   rpc Ignored(Req) returns (Resp) {
     option (google.api.http) = { post: "/api/v1/ignored" };
   }
*/

service MemoService {
  rpc ListMemos(ListMemosRequest) returns (ListMemosResponse) {
    option (google.api.http) = {
      get: "/api/v1/memos"
      additional_bindings {
        get: "/api/v1/{parent=users/*}/memos"
      }
      additional_bindings: {
        get: "/api/v1/all-memos"
      }
    };
  }

  rpc GetMemo(GetMemoRequest) returns (Memo) {
    option (google.api.http) = {
      get: "/api/v1/{name=memos/*}"
    };
  }

  rpc CreateMemo(CreateMemoRequest) returns (Memo) {
    option (google.api.http) = {
      post: "/api/v1/memos"
      body: "memo"
    };
  }

  rpc ArchiveMemo(ArchiveMemoRequest) returns (Memo) {
    option (google.api.http) = {
      custom: {
        kind: "HEAD"
        path: "/api/v1/{name=memos/*}:archive"
      }
    };
  }

  rpc StreamMemos(stream StreamRequest) returns (stream Memo);
}
"""
    parsed = parse_proto_text(proto)
    assert parsed.package == "memos.api.v1"
    assert len(parsed.services) == 1
    svc = parsed.services[0]
    assert svc.name == "MemoService"
    bindings = [(r.name, b.method, b.path, b.line) for r in svc.rpcs for b in r.http_bindings]
    assert [(n, m, p) for n, m, p, _ in bindings] == [
        ("ListMemos", "GET", "/api/v1/memos"),
        ("ListMemos", "GET", "/api/v1/{parent=users/*}/memos"),
        ("ListMemos", "GET", "/api/v1/all-memos"),
        ("GetMemo", "GET", "/api/v1/{name=memos/*}"),
        ("CreateMemo", "POST", "/api/v1/memos"),
        ("ArchiveMemo", "HEAD", "/api/v1/{name=memos/*}:archive"),
    ]
    assert all(line > 0 for _, _, _, line in bindings)


def test_unwired_proto_only_negative_repo_emits_zero_routes(tmp_path: Path) -> None:
    repo = tmp_path / "proto-only"
    _write(
        repo / "proto/api/v1/memo_service.proto",
        """syntax = "proto3";
package memos.api.v1;

service MemoService {
  rpc ListMemos(ListMemosRequest) returns (ListMemosResponse) {
    option (google.api.http) = { get: "/api/v1/memos" };
  }
  rpc GetMemo(GetMemoRequest) returns (Memo) {
    option (google.api.http) = { get: "/api/v1/{name=memos/*}" };
  }
}
""",
    )
    _, eps = _index_and_read(repo, tmp_path / "cache", force_full=True)
    http_eps = [e for e in eps if e.get("kind") == "http"]
    assert http_eps == []


def test_unwired_proto_with_test_servicer_fake_emits_zero_routes(tmp_path: Path) -> None:
    repo = tmp_path / "proto-test-fake"
    _write(
        repo / "proto/order/v1/order.proto",
        """syntax = "proto3";
package order.v1;

service OrderService {
  rpc GetOrder(GetOrderRequest) returns (Order) {
    option (google.api.http) = { get: "/api/v1/orders/{id}" };
  }
}
""",
    )
    _write(
        repo / "tests/test_order.py",
        """class OrderServiceServicer:
    pass


class FakeOrder(OrderServiceServicer):
    pass
""",
    )
    _, eps = _index_and_read(repo, tmp_path / "cache", force_full=True)
    http_eps = [e for e in eps if e.get("kind") == "http"]
    assert http_eps == []


def test_unwired_proto_with_unrelated_bare_name_callable_emits_zero_routes(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "proto-unrelated-callable"
    _write(
        repo / "proto/status/v1/status.proto",
        """syntax = "proto3";
package status.v1;

service StatusService {
  rpc Health(HealthRequest) returns (HealthResponse) {
    option (google.api.http) = { get: "/api/v1/health" };
  }
}
""",
    )
    _write(
        repo / "src/db.py",
        """class DB:
    def Health(self):
        return True
""",
    )
    _, eps = _index_and_read(repo, tmp_path / "cache", force_full=True)
    http_eps = [e for e in eps if e.get("kind") == "http"]
    assert http_eps == []


def test_proto_google_api_http_dedupes_against_openapi_and_excludes_generated(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "memos-like"
    _write(
        repo / "go.mod",
        "module example.com/memos\n\ngo 1.22\n",
    )
    # Generated files that MUST be excluded from handler linking
    _write(
        repo / "proto/gen/api/v1/memo_service.pb.go",
        """package v1
type UnimplementedMemoServiceServer struct{}
func (UnimplementedMemoServiceServer) ListMemos() {}
func (UnimplementedMemoServiceServer) GetMemo() {}
type MemoServiceClient struct{}
func (MemoServiceClient) ListMemos() {}
""",
    )
    _write(
        repo / "proto/api/v1/memo_service.proto",
        """syntax = "proto3";
package memos.api.v1;

service MemoService {
  rpc ListMemos(ListMemosRequest) returns (ListMemosResponse) {
    option (google.api.http) = {
      get: "/api/v1/memos"
      additional_bindings {
        get: "/api/v1/{parent=users/*}/memos"
      }
    };
  }
  rpc GetMemo(GetMemoRequest) returns (Memo) {
    option (google.api.http) = {
      get: "/api/v1/{name=memos/*}"
    };
  }
  rpc DeleteMemo(DeleteMemoRequest) returns (Empty) {
    option (google.api.http) = {
      delete: "/api/v1/{name=memos/*}"
    };
  }
}
""",
    )
    # Committed OpenAPI spec covering 2 of the 4 bindings (with OpenAPI-style param names)
    _write(
        repo / "proto/gen/openapi.yaml",
        """openapi: 3.0.3
info: {title: Memos, version: '1.0'}
paths:
  /api/v1/memos:
    get:
      operationId: APIV1Service.ListMemos
  /api/v1/memos/{memo}:
    get:
      operationId: APIV1Service.GetMemo
""",
    )
    # Real Go server wiring & handler struct
    _write(
        repo / "server/router/api/v1/memo_service.go",
        """package v1

type APIV1Service struct{}

func RegisterRoutes() {
    RegisterMemoServiceHandlerServer(nil, &APIV1Service{})
}

func (s *APIV1Service) ListMemos() {}
func (s *APIV1Service) GetMemo() {}
func (s *APIV1Service) DeleteMemo() {}
""",
    )

    _, eps = _index_and_read(repo, tmp_path / "cache", force_full=True)
    http_eps = [e for e in eps if e.get("kind") == "http"]
    keys = [
        (str(e.get("method")).upper(), canonical_route_path(str(e.get("route_or_trigger"))))
        for e in http_eps
    ]
    # Zero duplicates between openapi.yaml and .proto, and both route sources contributed
    assert len(keys) == len(set(keys))
    assert {e.get("rule_id") for e in http_eps} == {
        "route_source:openapi",
        "route_source:proto",
    }
    assert set(keys) == {
        ("GET", "/api/v1/memos"),
        ("GET", "/api/v1/users/{param}/memos"),
        ("GET", "/api/v1/memos/{param}"),
        ("DELETE", "/api/v1/memos/{param}"),
    }
    # Handlers linked to APIV1Service, never UnimplementedMemoServiceServer or MemoServiceClient
    for ep in http_eps:
        sym = str(ep.get("symbol_fqname") or "")
        assert "Unimplemented" not in sym
        assert "Client" not in sym
        assert "APIV1Service" in sym


def test_incremental_proto_edit_equivalence(tmp_path: Path) -> None:
    repo = tmp_path / "proto-edit-equiv"
    _write(repo / "go.mod", "module example.com/app\n\ngo 1.22\n")
    proto_path = repo / "proto/v1/item.proto"
    server_path = repo / "server/item.go"

    _write(
        proto_path,
        """syntax = "proto3";
package app.v1;

service ItemService {
  rpc GetItem(GetItemRequest) returns (Item) {
    option (google.api.http) = { get: "/api/v1/{name=items/*}" };
  }
}
""",
    )
    _write(
        server_path,
        """package server
type ItemHandler struct{}
func Wire() { RegisterItemServiceHandlerServer(nil, &ItemHandler{}) }
func (h *ItemHandler) GetItem() {}
func (h *ItemHandler) CreateItem() {}
""",
    )

    inc_cache = tmp_path / "cache-inc"
    _index_and_read(repo, inc_cache, force_full=True)

    # Edit .proto to add CreateItem RPC
    _write(
        proto_path,
        """syntax = "proto3";
package app.v1;

service ItemService {
  rpc GetItem(GetItemRequest) returns (Item) {
    option (google.api.http) = { get: "/api/v1/{name=items/*}" };
  }
  rpc CreateItem(CreateItemRequest) returns (Item) {
    option (google.api.http) = { post: "/api/v1/items" body: "*" };
  }
}
""",
    )
    inc_graph, inc_eps = _index_and_read(repo, inc_cache, force_full=False)
    cold_graph, cold_eps = _index_and_read(repo, tmp_path / "cache-cold", force_full=True)
    assert _normalize_graph(inc_graph) == _normalize_graph(cold_graph)
    assert inc_eps == cold_eps
    assert {
        (e["method"], canonical_route_path(e["route_or_trigger"]))
        for e in inc_eps
        if e["kind"] == "http"
    } == {
        ("GET", "/api/v1/items/{param}"),
        ("POST", "/api/v1/items"),
    }
