# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go MountGraph integration, partial confidence, and edge cases."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import pytest

from arch_indexer.core.store import IndexStore
from arch_indexer.export_openapi import build_openapi_spec
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.inventory import build_inventory, format_inventory_text
from arch_indexer.plugins.go_plugin import GoPlugin
from arch_indexer.query import _print_entrypoint_row, query_entrypoints


def _index_go(repo: Path) -> list[dict]:
    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    assert result.success
    return [ep for ep in result.entrypoints if ep["kind"] == "http"]


def _full_index(repo: Path, tmp_path: Path) -> tuple[IndexStore, dict]:
    cache = tmp_path / "cache"
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        run_index(repo, cache_dir=cache, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache)
    graph = build_graph(store, repo)
    return store, graph


def test_two_functions_same_var_name(tmp_path: Path) -> None:
    repo = tmp_path / "same_var"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

func h(c *gin.Context) {}

func setupA(r *gin.Engine) {
	api := r.Group("/a")
	register(api)
}

func setupB(r *gin.Engine) {
	api := r.Group("/b")
	registerB(api)
}

func register(g *gin.RouterGroup) {
	g.GET("/items", h)
}

func registerB(g *gin.RouterGroup) {
	g.GET("/items", h)
}
""",
        encoding="utf-8",
    )
    eps = _index_go(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/a/items") in routes
    assert ("GET", "/b/items") in routes
    assert ("GET", "/items") not in routes


def test_unknown_group_prefix_is_partial_and_not_determined(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "unknown_prefix"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

type Config struct{ Prefix string }

func list(c *gin.Context) {}

func main() {
	cfg := Config{Prefix: "/dynamic"}
	r := gin.Default()
	v1 := r.Group(cfg.Prefix)
	v1.GET("/users", list)
	r.Run()
}
""",
        encoding="utf-8",
    )
    store, graph = _full_index(repo, tmp_path)
    try:
        rows, total = query_entrypoints(store.conn, kind="http")
        assert total == 1
        ep = rows[0]
        assert ep["route_or_trigger"] == "/users"
        assert "?" not in ep["route_or_trigger"]
        assert ep["confidence"] == "partial"
        assert ep["login_status"] == "not_determined"

        _print_entrypoint_row(ep)
        out = capsys.readouterr().out
        assert "unknown" in out.lower() or "partial" in out.lower()

        inv = build_inventory(store.conn, graph)
        http_items = [i for i in inv["items"] if i["kind"] == "http"]
        assert len(http_items) == 1
        assert http_items[0]["confidence"] == "partial"
        inv_text = format_inventory_text(inv)
        assert "unknown" in inv_text.lower() or "partial" in inv_text.lower()

        spec = build_openapi_spec(store.conn, graph, repo_root=repo)
        op = spec["paths"]["/users"]["get"]
        assert op["x-arch-confidence"] == "partial"
        assert op.get("x-arch-prefix-unknown") is True
        assert "unknown" in (op.get("description") or "").lower()
    finally:
        store.close()


def test_untraced_struct_field_router_is_partial_and_not_determined(tmp_path: Path) -> None:
    repo = tmp_path / "struct_field"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "server.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

type Server struct {
	router *gin.Engine
	api    *gin.RouterGroup
}

func list(c *gin.Context) {}

func main() {
	s := &Server{router: gin.New()}
	s.api = s.router.Group("/api")
	s.routes()
	s.router.Run()
}

func (s *Server) routes() {
	s.api.GET("/users", list)
}
""",
        encoding="utf-8",
    )
    eps = _index_go(repo)
    assert len(eps) == 1
    ep = eps[0]
    assert ep["route_or_trigger"] == "/users"
    assert ep["confidence"] == "partial"
    assert ep["auth_status"] == "not_determined"


def test_two_parents_produce_two_routes_with_independent_login(tmp_path: Path) -> None:
    repo = tmp_path / "two_parents"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"github.com/gin-gonic/gin"
)

func list(c *gin.Context) {}

func authMw(c *gin.Context) {
	c.AbortWithStatus(http.StatusUnauthorized)
}

func register(rg gin.IRouter) {
	rg.GET("/items", list)
}

func main() {
	r := gin.Default()
	v1 := r.Group("/v1")
	v1.Use(authMw)
	register(v1)

	v2 := r.Group("/v2")
	register(v2)
	r.Run()
}
""",
        encoding="utf-8",
    )
    eps = _index_go(repo)
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert "/v1/items" in by_route
    assert "/v2/items" in by_route
    assert "/items" not in by_route
    assert json.loads(by_route["/v1/items"]["auth_symbols_json"]) != []
    assert json.loads(by_route["/v2/items"]["auth_symbols_json"]) == []


def test_guard_registered_after_route_does_not_apply(tmp_path: Path) -> None:
    repo = tmp_path / "late_guard"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"github.com/gin-gonic/gin"
)

func openHandler(c *gin.Context) {}
func secretHandler(c *gin.Context) {}

func authMw(c *gin.Context) {
	c.AbortWithStatus(http.StatusUnauthorized)
}

func main() {
	r := gin.Default()
	api := r.Group("/api")
	api.GET("/open", openHandler)
	api.Use(authMw)
	api.GET("/secret", secretHandler)
	r.Run()
}
""",
        encoding="utf-8",
    )
    eps = _index_go(repo)
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert json.loads(by_route["/api/open"]["auth_symbols_json"]) == []
    assert "authMw" in json.loads(by_route["/api/secret"]["auth_symbols_json"])


def test_cross_fn_inline_guard_order_pos_and_no_leak(tmp_path: Path) -> None:
    repo = tmp_path / "cross_fn_inline_guard"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"github.com/gin-gonic/gin"
)

func list(c *gin.Context) {}

func authMw(c *gin.Context) {
	c.AbortWithStatus(http.StatusUnauthorized)
}

func register(rg gin.IRouter) {
	rg.GET("/items", list)
}

func main() {
	r := gin.Default()
	register(r.Group("/v1", authMw))
	register(r.Group("/v2"))
	r.Run()
}
""",
        encoding="utf-8",
    )
    eps = _index_go(repo)
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert "/v1/items" in by_route
    assert "/v2/items" in by_route
    assert "authMw" in json.loads(by_route["/v1/items"]["auth_symbols_json"])
    assert json.loads(by_route["/v2/items"]["auth_symbols_json"]) == []


def test_returned_router_factory_guards_survive_smaller_caller_offset(tmp_path: Path) -> None:
    repo = tmp_path / "returned_factory_guards"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"github.com/gin-gonic/gin"
)

func list(c *gin.Context) {}

func authMw(c *gin.Context) {
	c.AbortWithStatus(http.StatusUnauthorized)
}

func main() {
	g := makeRouter()
	g.GET("/users", list)

	api := makeGroup()
	api.GET("/orders", list)
}

func makeRouter() *gin.Engine {
	r := gin.Default()
	r.Use(authMw)
	return r
}

func makeGroup() gin.IRouter {
	r := gin.Default()
	return r.Group("/api", authMw)
}
""",
        encoding="utf-8",
    )
    eps = _index_go(repo)
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert "/users" in by_route
    assert "/api/orders" in by_route
    assert "authMw" in json.loads(by_route["/users"]["auth_symbols_json"])
    assert "authMw" in json.loads(by_route["/api/orders"]["auth_symbols_json"])


def test_struct_field_subgroups_preserve_prefix_and_partial_confidence(tmp_path: Path) -> None:
    repo = tmp_path / "struct_field_subgroups"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

type Server struct {
	api    *gin.RouterGroup
	engine *gin.Engine
}

func list(c *gin.Context) {}

func (s *Server) Register() {
	s.api.GET("/direct", list)
	s.api.Group("/v1").GET("/chained", list)
	v2 := s.api.Group("/v2")
	v2.GET("/local", list)
	s.engine.Group("/root").GET("/health", list)
}
""",
        encoding="utf-8",
    )
    eps = _index_go(repo)
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert "/direct" in by_route
    assert "/v1/chained" in by_route
    assert "/v2/local" in by_route
    assert "/root/health" in by_route
    for route in ("/direct", "/v1/chained", "/v2/local"):
        assert by_route[route]["confidence"] == "partial"
        assert by_route[route]["auth_status"] == "not_determined"
    assert by_route["/root/health"]["confidence"] == "exact"


_GIN = """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func h(c *gin.Context) {}

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}

func reg(g gin.IRouter) { g.GET("/a", h) }
"""

_CHI = """package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func h(w http.ResponseWriter, r *http.Request) {}

func wrap(x http.Handler) http.Handler { return x }

type H struct{ http.Handler }
"""


def _routes(tmp_path: Path, source: str) -> dict[str, dict]:
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(source, encoding="utf-8")
    return {ep["route_or_trigger"]: ep for ep in _index_go(repo)}


@pytest.mark.parametrize(
    "body",
    [
        # The router is handed back before the guard is added.
        """func New(dev bool) *gin.Engine {
	r := gin.New()
	if dev {
		return r
	}
	r.Use(Auth())
	return r
}

func main() {
	r := New(true)
	r.GET("/a", h)
}
""",
        # Another router may have taken the guarded one's place.
        """func run(dev bool) {
	r := gin.New()
	r.Use(Auth())
	if dev {
		r = gin.New()
	}
	reg(r)
}
""",
        """func run(dev bool) {
	open := gin.New()
	g := gin.New()
	g.Use(Auth())
	if dev {
		g = open
	}
	g.GET("/a", h)
}
""",
        # The function that adds the guard may never run.
        """func run() {
	r := gin.New()
	s := func() { r.Use(Auth()) }
	_ = s
	r.GET("/a", h)
}
""",
        # The factory returns a different router from the one it guards.
        """func build(r *gin.Engine) *gin.Engine {
	r.Use(Auth())
	return fresh(r)
}

func fresh(r *gin.Engine) *gin.Engine { return gin.New() }

func main() {
	q := build(gin.New())
	q.GET("/a", h)
}
""",
    ],
    ids=["early_return", "reassigned", "reassigned_alias", "closure_not_called", "other_router"],
)
def test_guard_seen_through_the_graph_is_not_proof(tmp_path: Path, body: str) -> None:
    eps = _routes(tmp_path, _GIN + "\n" + body)
    assert eps["/a"]["auth_status"] == "not_determined"


@pytest.mark.parametrize(
    "api",
    [
        """func api() *H {
	r := chi.NewRouter()
	r.Get("/x", h)
	return &H{r}
}
""",
        """func api() http.Handler {
	r := chi.NewRouter()
	r.Get("/x", h)
	return wrap(wrap(r))
}
""",
        """func api() http.HandlerFunc {
	r := chi.NewRouter()
	r.Get("/x", h)
	return func(w http.ResponseWriter, q *http.Request) { r.ServeHTTP(w, q) }
}
""",
        """func api() http.Handler {
	if dev {
		q := chi.NewRouter()
		q.Get("/dev", h)
		return q
	}
	r := chi.NewRouter()
	r.Get("/x", h)
	return r
}

var dev bool
""",
    ],
    ids=["struct", "wrapped", "closure", "second_return"],
)
def test_mounted_factory_keeps_prefix_however_the_router_is_returned(
    tmp_path: Path, api: str
) -> None:
    main = '\nfunc main() {\n\tm := chi.NewRouter()\n\tm.Mount("/adm", api())\n}\n'
    eps = _routes(tmp_path, _CHI + "\n" + api + main)
    assert "/adm/x" in eps
    assert "/x" not in eps
    assert "/dev" not in eps


def test_group_on_package_variable_keeps_prefix(tmp_path: Path) -> None:
    body = """var R *gin.Engine

func Init() {
	R = gin.New()
	g := R.Group("/g")
	g.GET("/b", h)
	reg(g)
}
"""
    eps = _routes(tmp_path, _GIN + "\n" + body)
    assert set(eps) == {"/g/b", "/g/a"}


def test_router_from_a_factory_is_listed_once_when_mounted(tmp_path: Path) -> None:
    body = """func newRouter() *chi.Mux {
	r := chi.NewRouter()
	return r
}

func api() http.Handler {
	r := newRouter()
	r.Get("/x", h)
	return r
}

func main() {
	m := chi.NewRouter()
	m.Mount("/adm", api())
}
"""
    assert set(_routes(tmp_path, _CHI + "\n" + body)) == {"/adm/x"}


def test_routes_added_to_a_factory_router_before_it_is_mounted(tmp_path: Path) -> None:
    body = """func newRouter() *chi.Mux {
	r := chi.NewRouter()
	r.Get("/built", h)
	return r
}

func main() {
	m := chi.NewRouter()
	r := newRouter()
	r.Get("/x", h)
	m.Mount("/adm", r)
}
"""
    assert set(_routes(tmp_path, _CHI + "\n" + body)) == {"/adm/x", "/adm/built"}
