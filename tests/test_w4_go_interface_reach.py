# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go structural interface satisfaction, embeds contract, and chained calls (W4-6a)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.mcp import ReadOnlyMcpHandlers
from arch_indexer.plugins.go_plugin import GoPlugin


def test_go_structural_interface_dispatch_and_reach(tmp_path: Path) -> None:
    repo = tmp_path / "go_iface_reach"
    (repo / "api").mkdir(parents=True)
    (repo / "database").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/gotify\n\ngo 1.23\n", encoding="utf-8")
    (repo / "api" / "message.go").write_text(
        """package api

import "github.com/gin-gonic/gin"

type MessageDatabase interface {
\tCreateMessage(msg string) error
\tGetMessage(id int) (string, error)
}

type MessageAPI struct {
\tDB MessageDatabase
}

func (a *MessageAPI) Create(c *gin.Context) {
\t_ = a.DB.CreateMessage("hello")
}
""",
        encoding="utf-8",
    )
    (repo / "database" / "gorm.go").write_text(
        """package database

type GormDatabase struct{}

func (d *GormDatabase) CreateMessage(msg string) error { return nil }
func (d *GormDatabase) GetMessage(id int) (string, error) { return "", nil }
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
\t"example.com/gotify/api"
\t"github.com/gin-gonic/gin"
)

func main() {
\tr := gin.Default()
\tmsgAPI := &api.MessageAPI{}
\tr.POST("/messages", msgAPI.Create)
}
""",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        reach = handlers.dispatch(
            "reach",
            {
                "target": "database.GormDatabase.CreateMessage",
                "direction": "backward",
                "max_depth": 4,
            },
        )
        assert reach["found"] is True
        node_fqs = {n["fqname"] for n in reach["nodes"]}
        assert "api.MessageAPI.Create" in node_fqs
        assert any(
            e["caller"] == "api.MessageAPI.Create"
            and e["callee"] == "database.GormDatabase.CreateMessage"
            and e["edge_kind"] == "dispatch"
            for e in reach["edges"]
        )
    finally:
        handlers.close()


def test_go_interface_return_chained_call(tmp_path: Path) -> None:
    repo = tmp_path / "go_chained"
    (repo / "model").mkdir(parents=True)
    (repo / "sqlite").mkdir(parents=True)
    (repo / "api").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/navidrome\n\ngo 1.23\n", encoding="utf-8")
    (repo / "model" / "datastore.go").write_text(
        """package model

import "context"

type UserRepository interface {
\tFindByUsernameWithPassword(username string) error
\tCountAll() int
}

type DataStore interface {
\tUser(ctx context.Context) UserRepository
\tPing() error
}
""",
        encoding="utf-8",
    )
    (repo / "sqlite" / "store.go").write_text(
        """package sqlite

import (
\t"context"
\t"example.com/navidrome/model"
)

type UserRepo struct{}

func (u *UserRepo) FindByUsernameWithPassword(username string) error { return nil }
func (u *UserRepo) CountAll() int { return 0 }

type Store struct{}

func (s *Store) User(ctx context.Context) model.UserRepository { return &UserRepo{} }
func (s *Store) Ping() error { return nil }
""",
        encoding="utf-8",
    )
    (repo / "api" / "auth.go").write_text(
        """package api

import (
\t"context"
\t"net/http"
\t"example.com/navidrome/model"
)

type AuthHandler struct {
\tds model.DataStore
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
\tctx := context.Background()
\t_ = h.ds.User(ctx).FindByUsernameWithPassword("alice")
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"example.com/navidrome/api"
)

func main() {
\th := &api.AuthHandler{}
\thttp.HandleFunc("POST /auth/login", h.Login)
}
""",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        reach = handlers.dispatch(
            "reach",
            {
                "target": "sqlite.UserRepo.FindByUsernameWithPassword",
                "direction": "backward",
                "max_depth": 5,
            },
        )
        assert reach["found"] is True
        node_fqs = {n["fqname"] for n in reach["nodes"]}
        assert "api.AuthHandler.Login" in node_fqs
        assert any(
            e["caller"] == "api.AuthHandler.Login"
            and e["callee"] == "sqlite.UserRepo.FindByUsernameWithPassword"
            and e["edge_kind"] == "dispatch"
            for e in reach["edges"]
        )
    finally:
        handlers.close()


def test_go_embedded_struct_embeds_relation_and_method_promotion(tmp_path: Path) -> None:
    repo = tmp_path / "go_embeds"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example.com/embeds\n\ngo 1.23\n\n"
        "require github.com/pocketbase/pocketbase v0.23.0\n",
        encoding="utf-8",
    )
    (repo / "repo.go").write_text(
        """package main

import "github.com/pocketbase/pocketbase"

type FullRepo interface {
\tSave() error
\tDelete() error
\tFind() error
}

type sqlRepository struct{}

func (r *sqlRepository) Save() error { return nil }
func (r *sqlRepository) Delete() error { return nil }

type UserRepo struct {
\tsqlRepository
\t*pocketbase.PocketBase
}

func (u *UserRepo) Find() error { return nil }

func UseBase(r *sqlRepository) {
\t_ = r.Save()
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    assert result.success

    embeds_rels = {
        (r["source_fqname"], r["target_fqname"])
        for r in result.symbol_relations
        if r["kind"] == "embeds"
    }
    assert ("main.UserRepo", "main.sqlRepository") in embeds_rels
    assert ("main.UserRepo", "github.com/pocketbase/pocketbase.PocketBase") in embeds_rels

    impl_rels = {
        (r["source_fqname"], r["target_fqname"])
        for r in result.symbol_relations
        if r["kind"] == "implements"
    }
    assert ("main.UserRepo", "main.FullRepo") in impl_rels

    # Verify `embeds` does NOT trigger `graph.py:_dispatch_edges` when calling `sqlRepository.Save`
    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)
    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        dispatch_edges = [e for e in store.get_call_edge_records() if e["edge_kind"] == "dispatch"]
        assert not any(
            e["caller_fqname"] == "main.UseBase" and "UserRepo" in e["callee_fqname"]
            for e in dispatch_edges
        )


def test_go_mock_guard_prevents_fanout_cap_truncation(tmp_path: Path) -> None:
    repo = tmp_path / "go_mocks"
    (repo / "api").mkdir(parents=True)
    (repo / "database").mkdir(parents=True)
    (repo / "mocks").mkdir(parents=True)
    (repo / "sub" / "mock").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/mockguard\n\ngo 1.23\n", encoding="utf-8")
    (repo / "api" / "db.go").write_text(
        """package api

import "github.com/gin-gonic/gin"

type MessageDatabase interface {
\tCreateMessage(msg string) error
\tGetMessage(id int) error
}

type MessageAPI struct {
\tDB MessageDatabase
}

func (a *MessageAPI) Create(c *gin.Context) {
\t_ = a.DB.CreateMessage("hi")
}
""",
        encoding="utf-8",
    )
    (repo / "database" / "gorm.go").write_text(
        """package database

type GormDatabase struct{}

func (d *GormDatabase) CreateMessage(msg string) error { return nil }
func (d *GormDatabase) GetMessage(id int) error { return nil }
""",
        encoding="utf-8",
    )
    # 7 mocks in mocks/mock_db.go (MockGen header) + 3 in *_mock.go / mock_*.go / mock/
    mock_structs = "\n".join(
        f"type MockDB{i} struct{{}}\n"
        f"func (m *MockDB{i}) CreateMessage(msg string) error {{ return nil }}\n"
        f"func (m *MockDB{i}) GetMessage(id int) error {{ return nil }}"
        for i in range(7)
    )
    (repo / "mocks" / "mock_db.go").write_text(
        f"// Code generated by MockGen. DO NOT EDIT.\npackage mocks\n\n{mock_structs}\n",
        encoding="utf-8",
    )
    (repo / "database" / "db_mock.go").write_text(
        """package database

type MockDB7 struct{}
func (m *MockDB7) CreateMessage(msg string) error { return nil }
func (m *MockDB7) GetMessage(id int) error { return nil }
""",
        encoding="utf-8",
    )
    (repo / "database" / "mock_helper.go").write_text(
        """package database

type MockDB8 struct{}
func (m *MockDB8) CreateMessage(msg string) error { return nil }
func (m *MockDB8) GetMessage(id int) error { return nil }
""",
        encoding="utf-8",
    )
    (repo / "sub" / "mock" / "gen.go").write_text(
        """package mock

type MockDB9 struct{}
func (m *MockDB9) CreateMessage(msg string) error { return nil }
func (m *MockDB9) GetMessage(id int) error { return nil }
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
\t"example.com/mockguard/api"
\t"github.com/gin-gonic/gin"
)

func main() {
\tr := gin.Default()
\th := &api.MessageAPI{}
\tr.POST("/msg", h.Create)
}
""",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        rels = store.conn.execute(
            "SELECT source_fqname, target_fqname, kind "
            "FROM symbol_relations WHERE kind = 'implements'"
        ).fetchall()
        impl_sources = {r[0] for r in rels}
        assert "database.GormDatabase" in impl_sources
        assert not any("MockDB" in s for s in impl_sources)

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        reach = handlers.dispatch(
            "reach",
            {
                "target": "database.GormDatabase.CreateMessage",
                "direction": "backward",
                "max_depth": 4,
            },
        )
        assert reach["found"] is True
        assert "api.MessageAPI.Create" in {n["fqname"] for n in reach["nodes"]}
    finally:
        handlers.close()


def test_go_empty_and_stdlib_single_method_interfaces_excluded(tmp_path: Path) -> None:
    repo = tmp_path / "go_excluded"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/excl\n\ngo 1.23\n", encoding="utf-8")
    (repo / "types.go").write_text(
        """package main

type Any interface{}
type Stringer interface { String() string }
type Err interface { Error() string }
type Closer interface { Close() error }
type Reader interface { Read(p []byte) (int, error) }
type Writer interface { Write(p []byte) (int, error) }
type Handler interface { ServeHTTP(w int, r int) }

type Foo struct{}

func (f *Foo) String() string { return "" }
func (f *Foo) Error() string { return "" }
func (f *Foo) Close() error { return nil }
func (f *Foo) Read(p []byte) (int, error) { return 0, nil }
func (f *Foo) Write(p []byte) (int, error) { return 0, nil }
func (f *Foo) ServeHTTP(w int, r int) {}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    assert result.success
    impl_rels = [r for r in result.symbol_relations if r["kind"] == "implements"]
    assert impl_rels == []


def test_go_chained_call_route_handler_and_wrapped_handler(tmp_path: Path) -> None:
    repo = tmp_path / "go_chained_handler"
    (repo / "api").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/chained\n\ngo 1.23\n", encoding="utf-8")
    (repo / "api" / "handler.go").write_text(
        """package api

import "github.com/gin-gonic/gin"

type UserHandler struct{}

func (h *UserHandler) List(c *gin.Context) {}

type Server struct{}

func (s *Server) UserHandler() *UserHandler { return &UserHandler{} }
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
\t"example.com/chained/api"
\t"github.com/gin-gonic/gin"
)

func wrap(h gin.HandlerFunc) gin.HandlerFunc { return h }

func main() {
\tr := gin.Default()
\ts := &api.Server{}
\tr.GET("/users", s.UserHandler().List)
\tr.GET("/wrapped", wrap(s.UserHandler().List))
}
""",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        eps = store.conn.execute(
            "SELECT route_or_trigger, method, name, symbol_fqname FROM entrypoints"
        ).fetchall()
        ep_map = {(r[1], r[0]): (r[2], r[3]) for r in eps}
        assert ep_map.get(("GET", "/users")) == ("List", "api.UserHandler.List")
        assert ep_map.get(("GET", "/wrapped")) == ("List", "api.UserHandler.List")


def test_go_extra_context_route_helper_promoted_handler(tmp_path: Path) -> None:
    repo = tmp_path / "go_extra_ctx"
    repo.mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/extrac\n\ngo 1.23\n", encoding="utf-8")
    (repo / "base.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

type BaseHandler struct{}

func (b *BaseHandler) Ping(c *gin.Context) {}

type AppHandler struct {
\tBaseHandler
}
""",
        encoding="utf-8",
    )
    (repo / "routes.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

func mountRoutes(r *gin.Engine, path string, h *AppHandler) {
\tr.GET(path, h.Ping)
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

func main() {
\tr := gin.Default()
\th := &AppHandler{}
\tmountRoutes(r, "/ping", h)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    full_unit = units[0]
    file_records, symbol_records = plugin.extract_definitions(full_unit)

    # Simulate incremental extraction where main.go is the target unit file and
    # routes.go + base.go are resolved via extra_context_files.
    from dataclasses import replace

    from arch_indexer.plugins.base import build_name_table

    partial_unit = replace(full_unit, files=[repo / "main.go"])
    symbol_context = {
        "unit_files": {full_unit.unit_id: full_unit.files},
        "file_records": {"go": file_records},
        "fqnames": {"go": [s["fqname"] for s in symbol_records]},
        "names": {"go": build_name_table(symbol_records, file_records)},
    }
    ref_res = plugin.index_unit_tier2(
        partial_unit,
        symbol_context=symbol_context,
        definitions=(file_records, symbol_records),
    )
    assert ref_res.success
    ep_map = {
        (ep.get("method"), ep["route_or_trigger"]): ep["name"]
        for ep in ref_res.entrypoints
    }
    assert ep_map.get(("GET", "/ping")) == "Ping"

