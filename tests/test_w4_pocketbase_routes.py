# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PocketBase (Go) HTTP route extraction and catalog promotion (W4-2a)."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.framework_detect import builtin_framework_specs, detect_framework_coverage
from arch_indexer.plugins.go_plugin import GoPlugin


def _index_go_repo(repo: Path) -> list[dict]:
    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    assert result.success
    return [ep for ep in result.entrypoints if ep["kind"] == "http"]


def test_pocketbase_onserve_group_and_chained_bindfunc(tmp_path: Path) -> None:
    repo = tmp_path / "pb_onserve"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example.com/pbapp\n\ngo 1.23\n\nrequire github.com/pocketbase/pocketbase v0.23.0\n",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
\t"github.com/pocketbase/pocketbase"
\t"github.com/pocketbase/pocketbase/apis"
\t"github.com/pocketbase/pocketbase/core"
)

type Handler struct{}

func (h *Handler) list(e *core.RequestEvent) error { return nil }

func main() {
\tapp := pocketbase.New()
\th := &Handler{}
\tapp.OnServe().BindFunc(func(e *core.ServeEvent) error {
\t\tg := e.Router.Group("/api/v1")
\t\tg.GET("/items", h.list).BindFunc(apis.RequireAuth())
\t\treturn e.Next()
\t})
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    assert len(eps) == 1
    ep = eps[0]
    assert ep["method"] == "GET"
    assert ep["route_or_trigger"] == "/api/v1/items"
    assert ep["symbol_fqname"] == "main.Handler.list"
    auth = json.loads(ep["auth_symbols_json"])
    assert "apis.RequireAuth" in auth


def test_pocketbase_methods_nested_groups_helpers_and_auth(tmp_path: Path) -> None:
    repo = tmp_path / "pb_full"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example.com/beszel\n\ngo 1.23\n\n"
        "require ganigeorgiev.com/pocketbase/pocketbase v0.43.1\n",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"

\t"ganigeorgiev.com/pocketbase/pocketbase"
\t"ganigeorgiev.com/pocketbase/pocketbase/apis"
\t"ganigeorgiev.com/pocketbase/pocketbase/core"
\t"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
)

type Server struct{}

func (s *Server) ping(e *core.RequestEvent) error { return nil }
func (s *Server) create(e *core.RequestEvent) error { return nil }
func (s *Server) catchAll(e *core.RequestEvent) error { return nil }
func (s *Server) custom(e *core.RequestEvent) error { return nil }
func (s *Server) info(e *core.RequestEvent) error { return nil }
func (s *Server) detail(e *core.RequestEvent) error { return nil }

func registerRouter(r *router.Router[*core.RequestEvent], s *Server) {
\tr.GET("/health", s.ping)
\tr.POST("/items", s.create).Bind(apis.RequireAuth())
\tr.Any("/fallback", s.catchAll)
\tr.Route(http.MethodDelete, "/items/{id}", s.custom)
}

func registerGroup(g *router.RouterGroup[*core.RequestEvent], s *Server) {
\tg.BindFunc(apis.RequireSuperuserAuth())
\tg.GET("/detail", s.detail)
}

func main() {
\tapp := pocketbase.New()
\ts := &Server{}
\tapp.OnServe().BindFunc(func(e *core.ServeEvent) error {
\t\tregisterRouter(e.Router, s)
\t\tapi := e.Router.Group("/api")
\t\tv1 := api.Group("/v1")
\t\tv1.GET("/info", s.info)
\t\tregisterGroup(v1, s)
\t\treturn e.Next()
\t})
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("GET", "/health") in by_route
    assert ("POST", "/items") in by_route
    assert ("ANY", "/fallback") in by_route
    assert ("DELETE", "/items/{id}") in by_route
    assert ("GET", "/api/v1/info") in by_route
    assert ("GET", "/api/v1/detail") in by_route

    assert by_route[("GET", "/health")]["symbol_fqname"] == "main.Server.ping"
    assert "apis.RequireAuth" in json.loads(by_route[("POST", "/items")]["auth_symbols_json"])
    assert "apis.RequireSuperuserAuth" in json.loads(
        by_route[("GET", "/api/v1/detail")]["auth_symbols_json"]
    )


def test_pocketbase_framework_detect_supported(tmp_path: Path) -> None:
    specs = {s.framework: s for s in builtin_framework_specs()}
    assert "pocketbase" in specs
    assert specs["pocketbase"].language == "go"
    assert specs["pocketbase"].auth_extraction is True

    for mod_line in (
        "github.com/pocketbase/pocketbase v0.23.0",
        "ganigeorgiev.com/pocketbase/pocketbase v0.43.1",
    ):
        repo = tmp_path / mod_line.split("/")[0]
        repo.mkdir(parents=True, exist_ok=True)
        (repo / "go.mod").write_text(
            f"module example.com/app\n\ngo 1.23\n\nrequire {mod_line}\n",
            encoding="utf-8",
        )
        (repo / "main.go").write_text("package main\n", encoding="utf-8")
        diags = detect_framework_coverage(
            repo,
            [{"path": "main.go", "language": "go", "unit_id": "go:root", "ecosystem": "go"}],
            [
                {
                    "kind": "http",
                    "name": "GET /ping",
                    "method": "GET",
                    "route_or_trigger": "/ping",
                    "file_path": "main.go",
                    "line": 1,
                    "symbol_fqname": "main.ping",
                }
            ],
        )
        assert diags == []


def test_pocketbase_non_router_struct_emits_zero_routes(tmp_path: Path) -> None:
    repo = tmp_path / "pb_negative"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example.com/pbneg\n\ngo 1.23\n\nrequire github.com/pocketbase/pocketbase v0.23.0\n",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import _ "github.com/pocketbase/pocketbase"

type Cache struct{}

func (c *Cache) GET(k string, fn func()) {}

func main() {
\tcache := &Cache{}
\tcache.GET("/k", func() {})
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    assert eps == []


def test_pocketbase_inline_route_handler_inline_group_and_helper_bindfunc(tmp_path: Path) -> None:
    repo = tmp_path / "pb_regressions"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example.com/pbreg\n\ngo 1.23\n\nrequire github.com/pocketbase/pocketbase v0.23.0\n",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"

\t"github.com/pocketbase/pocketbase"
\t"github.com/pocketbase/pocketbase/apis"
\t"github.com/pocketbase/pocketbase/core"
\t"github.com/pocketbase/pocketbase/tools/router"
)

type Handler struct{}

func (h *Handler) list(e *core.RequestEvent) error   { return nil }
func (h *Handler) detail(e *core.RequestEvent) error { return nil }
func (h *Handler) item(e *core.RequestEvent) error   { return nil }

func registerGroup(g *router.RouterGroup[*core.RequestEvent], h *Handler) {
\tg.GET("/detail", h.detail)
}

func registerWithPrefix(r *router.Router[*core.RequestEvent], prefix string, h *Handler) {
\tg := r.Group(prefix).BindFunc(apis.RequireAuth())
\tg.GET("/list", h.list)
\tr.Route(http.MethodPatch, "/inline-helper", func(re *core.RequestEvent) error {
\t\treturn nil
\t})
}

func registerWithDirectBind(r *router.Router[*core.RequestEvent], path string, h *Handler) {
\tr.BindFunc(apis.RequireAuth())
\tr.GET(path, h.item)
}

func main() {
\tapp := pocketbase.New()
\th := &Handler{}
\tapp.OnServe().BindFunc(func(e *core.ServeEvent) error {
\t\te.Router.Route(http.MethodDelete, "/items/{id}", func(re *core.RequestEvent) error {
\t\t\treturn nil
\t\t})
\t\tregisterGroup(e.Router.Group("/api/v1"), h)
\t\tregisterWithPrefix(e.Router, "/admin", h)
\t\tregisterWithDirectBind(e.Router, "/direct", h)
\t\treturn e.Next()
\t})
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("DELETE", "/items/{id}") in by_route
    assert ("GET", "/api/v1/detail") in by_route
    assert ("GET", "/admin/list") in by_route
    assert ("PATCH", "/inline-helper") in by_route
    assert ("GET", "/direct") in by_route
    assert "apis.RequireAuth" in json.loads(by_route[("GET", "/admin/list")]["auth_symbols_json"])
    assert "apis.RequireAuth" in json.loads(by_route[("GET", "/direct")]["auth_symbols_json"])


def test_non_pocketbase_internal_router_package_not_misclassified(tmp_path: Path) -> None:
    repo = tmp_path / "chi_internal_router"
    repo.mkdir()
    (repo / "go.mod").write_text(
        "module example.com/chiapp\n\ngo 1.23\n\nrequire github.com/go-chi/chi/v5 v5.1.0\n",
        encoding="utf-8",
    )
    (repo / "router").mkdir()
    (repo / "router" / "router.go").write_text(
        """package router

import "github.com/go-chi/chi/v5"

type Router struct {
\tchi.Router
}

func NewRouter() *Router {
\treturn &Router{Router: chi.NewRouter()}
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"

\t"example.com/chiapp/router"
\t"github.com/go-chi/chi/v5"
)

func getHealth(w http.ResponseWriter, r *http.Request) {}
func getUsers(w http.ResponseWriter, r *http.Request)  {}
func postItem(w http.ResponseWriter, r *http.Request)  {}

func mountExtra(r *router.Router) {
\tr.Post("/items", postItem)
}

func main() {
\tr := router.NewRouter()
\tr.Get("/health", getHealth)
\tr.Route("/api", func(sub chi.Router) {
\t\tsub.Get("/users", getUsers)
\t})
\tmountExtra(r)
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("GET", "/health") in by_route
    assert ("GET", "/api/users") in by_route
    assert ("POST", "/items") in by_route

