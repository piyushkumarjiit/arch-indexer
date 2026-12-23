"""Tests for Proto google.api.http -> Go APIService.* binding and reach."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.reach import query_reach


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_proto_google_api_http_binds_to_go_api_service_not_connect_or_distractor(
    tmp_path: Path,
) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _write(repo / "go.mod", "module example.com/app\n\ngo 1.22\n")
    _write(
        repo / "proto" / "api" / "memo_service.proto",
        """syntax = "proto3";
package app.api;
service MemoService {
  rpc CreateMemo(CreateMemoRequest) returns (Memo) {
    option (google.api.http) = { post: "/api/memos" };
  }
  rpc GetMemo(GetMemoRequest) returns (Memo) {
    option (google.api.http) = { get: "/api/{name=memos/*}" };
  }
}
""",
    )
    _write(
        repo / "proto" / "gen" / "api" / "memo_service_grpc.pb.go",
        """package apipb
import "context"
type MemoServiceServer interface {
	CreateMemo(context.Context, any) (any, error)
	GetMemo(context.Context, any) (any, error)
}
type UnimplementedMemoServiceServer struct{}
func (UnimplementedMemoServiceServer) CreateMemo(context.Context, any) (any, error) {
	return nil, nil
}
func (UnimplementedMemoServiceServer) GetMemo(context.Context, any) (any, error) {
	return nil, nil
}
func RegisterMemoServiceHandlerServer(ctx context.Context, mux any, s MemoServiceServer) error {
	return nil
}
""",
    )
    _write(
        repo / "proto" / "gen" / "api" / "apiconnect" / "memo_service.connect.go",
        """package apiconnect
import "context"
type MemoServiceHandler interface {
	CreateMemo(context.Context, any) (any, error)
	GetMemo(context.Context, any) (any, error)
}
func NewMemoServiceHandler(svc MemoServiceHandler) (string, any) { return "", nil }
""",
    )
    _write(
        repo / "internal" / "webhook" / "webhook.go",
        "package webhook\nfunc PostAsync(url string) {}\n",
    )
    _write(
        repo / "server" / "api" / "api.go",
        """package api
import (
	"context"
	apipb "example.com/app/proto/gen/api"
	"example.com/app/proto/gen/api/apiconnect"
)
type APIService struct { apipb.UnimplementedMemoServiceServer }
func (s *APIService) NewHandler(ctx context.Context) error {
	_ = apipb.RegisterMemoServiceHandlerServer(ctx, nil, s)
	apiconnect.NewMemoServiceHandler(NewConnectServiceHandler(s))
	return nil
}
""",
    )
    _write(
        repo / "server" / "api" / "connect_services.go",
        """package api
import "context"
type ConnectServiceHandler struct { APIService *APIService }
func NewConnectServiceHandler(s *APIService) *ConnectServiceHandler {
	return &ConnectServiceHandler{APIService: s}
}
func (s *ConnectServiceHandler) CreateMemo(ctx context.Context, req any) (any, error) {
	return s.APIService.CreateMemo(ctx, nil)
}
func (s *ConnectServiceHandler) GetMemo(ctx context.Context, req any) (any, error) {
	return s.APIService.GetMemo(ctx, nil)
}
""",
    )
    _write(
        repo / "server" / "api" / "memo_service.go",
        """package api
import (
	"context"
	"example.com/app/internal/webhook"
)
func (s *APIService) CreateMemo(ctx context.Context, req any) (any, error) {
	s.dispatchWebhook()
	return nil, nil
}
func (s *APIService) GetMemo(ctx context.Context, req any) (any, error) { return nil, nil }
func (s *APIService) dispatchWebhook() { webhook.PostAsync("https://example.com/hook") }
""",
    )
    _write(
        repo / "server" / "api" / "memo_import.go",
        "package api\ntype memoImporter struct{}\nfunc (m *memoImporter) createMemo() {}\n",
    )

    run_index(repo, offline=True, force_full=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    store = IndexStore(paths.index_db)
    try:
        by_route = {
            (e["method"], e["route_or_trigger"]): e["symbol_fqname"]
            for e in store.get_entrypoint_records()
        }
    finally:
        store.close()
    assert by_route[("POST", "/api/memos")] == "server.api.APIService.CreateMemo"
    assert by_route[("GET", "/api/memos/{name}")] == "server.api.APIService.GetMemo"

    conn = sqlite3.connect(str(paths.index_db))
    conn.row_factory = sqlite3.Row
    try:
        res = query_reach(conn, "example.com/app/internal/webhook.PostAsync", repo=repo)
    finally:
        conn.close()
    assert any(
        c["entrypoint"]["route_or_trigger"] == "/api/memos" and len(c["edges"]) >= 2
        for c in res["chains"]
    )


def test_go_wrapped_func_literal_sse_handler_reach(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _write(repo / "go.mod", "module example.com/app\n\ngo 1.22\n")
    _write(
        repo / "internal" / "httphandler" / "handler.go",
        """package httphandler
import "net/http"
func Func(fn func(http.ResponseWriter, *http.Request) error) http.Handler { return nil }
func GET(h http.Handler, opts any) http.Handler { return h }
""",
    )
    _write(
        repo / "server" / "api" / "sse.go",
        """package api
import (
	"net/http"
	"example.com/app/internal/httphandler"
)
func RegisterSSERoutes(mux *http.ServeMux) {
	mux.Handle("/api/sse", httphandler.GET(httphandler.Func(
		func(w http.ResponseWriter, r *http.Request) error { return handleSSE(w, r) },
	), nil))
}
func handleSSE(w http.ResponseWriter, r *http.Request) error { return nil }
""",
    )
    run_index(repo, offline=True, force_full=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    conn = sqlite3.connect(str(paths.index_db))
    conn.row_factory = sqlite3.Row
    try:
        res = query_reach(conn, "example.com/app/server/api.handleSSE", repo=repo)
    finally:
        conn.close()
    assert any(c["entrypoint"]["route_or_trigger"] == "/api/sse" for c in res["chains"])


def test_go_cobra_local_run_e_unwrapping_and_scoping(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _write(repo / "go.mod", "module example.com/app\n\ngo 1.22\n")
    _write(
        repo / "cmd" / "app" / "main.go",
        """package main
import "github.com/spf13/cobra"

func runServer() error { return nil }
func helper() {}

func main() {
	cmd := &cobra.Command{
		Use: "serve",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServer()
		},
	}
	_ = cmd.Execute()
}

func multiStmt() {
	m := &cobra.Command{
		Use: "multi",
		RunE: func(cmd *cobra.Command, args []string) error {
			helper()
			return runServer()
		},
	}
	_ = m.Execute()
}

func other(cmd *cobra.Command) {
	_ = cmd.Execute()
}
""",
    )
    run_index(repo, offline=True, force_full=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    store = IndexStore(paths.index_db)
    try:
        cli_by_use = {
            e["route_or_trigger"]: e["symbol_fqname"]
            for e in store.get_entrypoint_records()
            if e["kind"] == "cli"
        }
    finally:
        store.close()
    assert cli_by_use["serve"] == "cmd.app.runServer"

    conn = sqlite3.connect(str(paths.index_db))
    conn.row_factory = sqlite3.Row
    try:
        res = query_reach(conn, "example.com/app/cmd/app.runServer", repo=repo)
        refs = conn.execute(
            "SELECT line, symbol_fqname FROM \"references\" WHERE ref_kind = 'call'"
        ).fetchall()
    finally:
        conn.close()
    refs_by_line: dict[int, set[str]] = {}
    for row in refs:
        refs_by_line.setdefault(row["line"], set()).add(row["symbol_fqname"])
    lines = (repo / "cmd" / "app" / "main.go").read_text(encoding="utf-8").splitlines()
    main_exec_line = next(i for i, line in enumerate(lines, 1) if "_ = cmd.Execute()" in line)
    multi_exec_line = next(i for i, line in enumerate(lines, 1) if "_ = m.Execute()" in line)
    other_exec_line = next(
        i for i, line in enumerate(lines, 1) if "_ = cmd.Execute()" in line and i > multi_exec_line
    )
    assert "cmd.app.runServer" in refs_by_line.get(main_exec_line, set())
    assert "cmd.app.multiStmt" not in refs_by_line.get(multi_exec_line, set())
    assert "cmd.app.runServer" not in refs_by_line.get(other_exec_line, set())
    assert any(c["entrypoint"]["kind"] == "main" for c in res["chains"])


def test_go_wrapped_func_literal_does_not_misbind_shadowed_param(tmp_path: Path) -> None:
    repo, cache = tmp_path / "repo", tmp_path / "cache"
    _write(repo / "go.mod", "module example.com/app\n\ngo 1.22\n")
    _write(
        repo / "internal" / "httphandler" / "handler.go",
        """package httphandler
import "net/http"
type Context struct{}
func (c *Context) Close() error { return nil }
func Func(fn func(c *Context) error) http.Handler { return nil }
""",
    )
    _write(
        repo / "server" / "api" / "close.go",
        """package api
import (
	"net/http"
	"example.com/app/internal/httphandler"
)
type Client struct{}
func (c *Client) Close() error { return nil }

func Register(mux *http.ServeMux, c *Client) {
	mux.Handle("/api/close", httphandler.Func(
		func(c *httphandler.Context) error { return c.Close() },
	))
}
""",
    )
    run_index(repo, offline=True, force_full=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    store = IndexStore(paths.index_db)
    try:
        by_route = {
            e["route_or_trigger"]: e["symbol_fqname"] for e in store.get_entrypoint_records()
        }
    finally:
        store.close()
    assert by_route["/api/close"] != "server.api.Client.Close"
