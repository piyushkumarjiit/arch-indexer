# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go handler symbol resolution, router-param forwarding, path.Join, and http.Method*."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.plugins.go_plugin import GoPlugin


def _index_go_repo(repo: Path) -> list[dict]:
    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    assert result.success
    return [ep for ep in result.entrypoints if ep["kind"] == "http"]


def test_constructor_return_type_binding(tmp_path: Path) -> None:
    repo = tmp_path / "ctor_ret"
    (repo / "api").mkdir(parents=True)
    (repo / "router").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "api" / "oidc.go").write_text(
        """package api

import "github.com/gin-gonic/gin"

type OIDCAPI struct{}

func NewOIDC() *OIDCAPI { return &OIDCAPI{} }

func NewOIDCWithErr() (*OIDCAPI, error) { return &OIDCAPI{}, nil }

func (a *OIDCAPI) Authorize(c *gin.Context) {}
func (a *OIDCAPI) LoginHandler() gin.HandlerFunc { return func(c *gin.Context) {} }
func (a *OIDCAPI) Callback(c *gin.Context) {}
""",
        encoding="utf-8",
    )

    (repo / "router" / "router.go").write_text(
        """package router

import (
\t"example.com/app/api"
\t"github.com/gin-gonic/gin"
)

func Create() *gin.Engine {
\tg := gin.Default()
\toidc := api.NewOIDC()
\tg.GET("/auth/oidc/authorize", oidc.Authorize)
\tg.GET("/auth/oidc/login", oidc.LoginHandler())
\toidc2, _ := api.NewOIDCWithErr()
\tg.POST("/auth/oidc/callback", oidc2.Callback)
\treturn g
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}
    assert by_route[("GET", "/auth/oidc/authorize")] == "api.OIDCAPI.Authorize"
    assert by_route[("GET", "/auth/oidc/login")] == "api.OIDCAPI.LoginHandler"
    assert by_route[("POST", "/auth/oidc/callback")] == "api.OIDCAPI.Callback"


def test_call_expression_and_wrapper_closure_handlers(tmp_path: Path) -> None:
    repo = tmp_path / "handlers"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "handlers.go").write_text(
        """package handlers

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type API struct{}

func (a *API) uploadImage() http.HandlerFunc { return nil }
func (a *API) doMulti(w http.ResponseWriter, r *http.Request) {}
func getPlaylist() http.HandlerFunc { return nil }
func directWrap(w http.ResponseWriter, r *http.Request) {}

func Routes() http.Handler {
\ta := &API{}
\tr := chi.NewRouter()
\tr.Post("/image", a.uploadImage())
\tr.Get("/playlist", func(w http.ResponseWriter, r *http.Request) {
\t\tgetPlaylist()(w, r)
\t})
\tr.Get("/direct", func(w http.ResponseWriter, r *http.Request) {
\t\tdirectWrap(w, r)
\t})
\tr.Get("/multi", func(w http.ResponseWriter, r *http.Request) {
\t\t_ = r.URL
\t\ta.doMulti(w, r)
\t})
\treturn r
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}
    assert by_route[("POST", "/image")] == "handlers.API.uploadImage"
    assert by_route[("GET", "/playlist")] == "handlers.getPlaylist"
    assert by_route[("GET", "/direct")] == "handlers.directWrap"
    assert by_route[("GET", "/multi")] == "handlers.Routes"


def test_chi_router_param_call_forwarding(tmp_path: Path) -> None:
    repo = tmp_path / "chi_fwd"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "api.go").write_text(
        """package api

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type Router struct{}

func (a *Router) routes() http.Handler {
\tr := chi.NewRouter()
\ta.addArtistRoute(r)
\tr.Route("/nested", func(sub chi.Router) {
\t\ta.addTagRoute(sub)
\t})
\treturn r
}

func (a *Router) addArtistRoute(r chi.Router) {
\tr.Get("/artist", a.listArtists)
\ta.recurseA(r)
}

func (a *Router) addTagRoute(r chi.Router) {
\tr.Get("/tag", a.listTags)
}

func (a *Router) recurseA(r chi.Router) {
\ta.recurseB(r)
}

func (a *Router) recurseB(r chi.Router) {
\tr.Get("/cycle", a.listArtists)
\ta.recurseA(r)
}

func (a *Router) listArtists(w http.ResponseWriter, r *http.Request) {}
func (a *Router) listTags(w http.ResponseWriter, r *http.Request) {}

func main() {
\ta := &Router{}
\troot := chi.NewRouter()
\troot.Mount("/api", a.routes())
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/api/artist") in routes
    assert ("GET", "/api/nested/tag") in routes
    assert ("GET", "/api/cycle") in routes
    assert ("GET", "/artist") not in routes
    assert ("GET", "/tag") not in routes


def test_path_join_suffix_resolution(tmp_path: Path) -> None:
    repo = tmp_path / "path_join"
    (repo / "consts").mkdir(parents=True)
    (repo / "server").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "consts" / "consts.go").write_text(
        """package consts

const URLPathAPI = "/api"
""",
        encoding="utf-8",
    )

    (repo / "server" / "server.go").write_text(
        """package server

import (
\t"net/http"
\t"path"
\t"example.com/app/consts"
\t"github.com/go-chi/chi/v5"
)

func login(w http.ResponseWriter, r *http.Request) {}
func events(w http.ResponseWriter, r *http.Request) {}
func plain(w http.ResponseWriter, r *http.Request) {}

func Setup(basePath string) http.Handler {
\tr := chi.NewRouter()
\tr.Route(path.Join(basePath, "/auth"), func(r chi.Router) {
\t\tr.Post("/login", login)
\t})
\tr.Handle(path.Join(basePath, consts.URLPathAPI, "events"), http.HandlerFunc(events))
\tr.Get(path.Join(basePath, "plain"), plain)
\treturn r
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("POST", "/auth/login") in routes
    assert ("ANY", "/api/events") in routes
    assert not any(p.endswith("/plain") for _, p in routes)


def test_http_method_consts_gin_staticfs_and_one_arg_verb(tmp_path: Path) -> None:
    repo = tmp_path / "gin_ext"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "router.go").write_text(
        """package router

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
\t"github.com/go-chi/chi/v5"
)

func mcp(c *gin.Context) {}
func handleItem(c *gin.Context) {}
func chiItem(w http.ResponseWriter, r *http.Request) {}

func Create() *gin.Engine {
\tg := gin.Default()
\tg.Match([]string{http.MethodGet, http.MethodPost, http.MethodDelete}, "/mcp", mcp)
\tg.Handle(http.MethodPatch, "/item", handleItem)
\tg.StaticFS("/image", http.Dir("/tmp"))
\tg.OPTIONS("/*any")
\treturn g
}

func ChiRoutes() http.Handler {
\tr := chi.NewRouter()
\tr.Method(http.MethodPut, "/chi-item", http.HandlerFunc(chiItem))
\treturn r
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/mcp") in routes
    assert ("POST", "/mcp") in routes
    assert ("DELETE", "/mcp") in routes
    assert ("ANY", "/mcp") not in routes
    assert ("PATCH", "/item") in routes
    assert ("GET", "/image/*filepath") in routes
    assert ("HEAD", "/image/*filepath") in routes
    assert ("OPTIONS", "/*any") in routes
    assert ("PUT", "/chi-item") in routes


def test_single_call_inline_closure_not_treated_as_wrapper(tmp_path: Path) -> None:
    repo = tmp_path / "inline_closure"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
\t"github.com/go-chi/chi/v5"
)

func main() {
\tg := gin.Default()
\tg.GET("/ping", func(c *gin.Context) { c.JSON(200, gin.H{}) })
\tg.GET("/old", func(c *gin.Context) { c.Redirect(302, "/new") })
\tr := chi.NewRouter()
\tr.Get("/raw", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}
    assert by_route[("GET", "/ping")] == "main.main"
    assert by_route[("GET", "/old")] == "main.main"
    assert by_route[("GET", "/raw")] == "main.main"


def test_external_adapter_calls_do_not_become_handler_symbols(tmp_path: Path) -> None:
    repo = tmp_path / "adapters"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
\t"github.com/go-chi/chi/v5"
)

func list(w http.ResponseWriter, r *http.Request) {}

func main() {
\tg := gin.Default()
\tg.GET("/w", gin.WrapF(list))
\tg.StaticFS("/image", http.Dir("/tmp"))
\tr := chi.NewRouter()
\tr.Handle("/s", http.StripPrefix("/s", http.FileServer(http.Dir("/tmp"))))
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}
    assert by_route[("GET", "/w")] == "main.list"
    assert by_route[("GET", "/image/*filepath")] == "main.main"
    assert by_route[("HEAD", "/image/*filepath")] == "main.main"
    s_symbols = {sym for (_m, route), sym in by_route.items() if route == "/s"}
    assert s_symbols == {"main.main"}


def test_handler_symbol_is_indexed_callable_or_enclosing(tmp_path: Path) -> None:
    repo = tmp_path / "callable_invariant"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
\tginpkg "github.com/gin-gonic/gin"
\t"github.com/go-chi/chi/v5"
\t"github.com/prometheus/client_golang/prometheus/promhttp"
\text "github.com/example/ext"
)

type CustomHandler struct{}

func (h *CustomHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {}

func list(w http.ResponseWriter, r *http.Request) {}
func getPlaylist() http.HandlerFunc { return nil }
func directWrap(w http.ResponseWriter, r *http.Request) {}

func main() {
\tg := gin.Default()
\tg.GET("/wrapf", gin.WrapF(list))
\tg.GET("/alias", ginpkg.WrapF(list))
\tmux := http.NewServeMux()
\tg.GET("/mux", gin.WrapH(mux))
\tfs := http.FileServer(http.Dir("/tmp"))
\tg.GET("/fs", gin.WrapH(fs))
\tg.GET("/metrics", gin.WrapH(promhttp.Handler()))
\tch := &CustomHandler{}
\tg.GET("/custom", gin.WrapH(ch))
\tg.GET("/redirect", func(c *gin.Context) { c.Redirect(302, "/x") })
\tg.GET("/shadow", func(a *gin.Context) { a.JSON(a) })

\tr := chi.NewRouter()
\tr.Get("/hf", http.HandlerFunc(list))
\tvar localVar http.HandlerFunc
\tr.Get("/localvar", http.HandlerFunc(localVar))
\tr.Get("/playlist", func(w http.ResponseWriter, r *http.Request) { getPlaylist()(w, r) })
\tr.Get("/direct", func(w http.ResponseWriter, r *http.Request) { directWrap(w, r) })
\tr.Get("/ext", func(w http.ResponseWriter, r *http.Request) { ext.Handle(w, r) })
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {ep["route_or_trigger"]: ep["symbol_fqname"] for ep in eps}
    for route in ("/wrapf", "/alias", "/hf"):
        assert by_route[route] == "main.list", route
    assert by_route["/playlist"] == "main.getPlaylist"
    assert by_route["/direct"] == "main.directWrap"
    for route in (
        "/mux",
        "/fs",
        "/metrics",
        "/custom",
        "/redirect",
        "/shadow",
        "/localvar",
        "/ext",
    ):
        assert by_route[route] == "main.main", route


def test_multi_rhs_constructor_return_type_binding(tmp_path: Path) -> None:
    repo = tmp_path / "multi_rhs"
    (repo / "api").mkdir(parents=True)
    (repo / "router").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "api" / "api.go").write_text(
        """package api

import "github.com/gin-gonic/gin"

type A struct{}
type B struct{}

func NewA() *A { return &A{} }
func NewB() *B { return &B{} }

func (a *A) Handle(c *gin.Context) {}
func (b *B) Handle(c *gin.Context) {}
""",
        encoding="utf-8",
    )

    (repo / "router" / "router.go").write_text(
        """package router

import (
\t"example.com/app/api"
\t"github.com/gin-gonic/gin"
)

func Create() *gin.Engine {
\tg := gin.Default()
\ta, b := api.NewA(), api.NewB()
\tg.GET("/a", a.Handle)
\tg.GET("/b", b.Handle)
\treturn g
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {ep["route_or_trigger"]: ep["symbol_fqname"] for ep in eps}
    assert by_route["/a"] == "api.A.Handle"
    assert by_route["/b"] == "api.B.Handle"


def test_middleware_wrapper_resolves_to_wrapped_handler(tmp_path: Path) -> None:
    repo = tmp_path / "mw_wrap"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "main.go").write_text(
        """package main

import (
\t"database/sql"
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func list(w http.ResponseWriter, r *http.Request) {}
func withAuth(h http.HandlerFunc) http.HandlerFunc { return h }
func withLog(h http.HandlerFunc) http.HandlerFunc { return h }
func NewHandler(db *sql.DB) http.HandlerFunc { return nil }

func main() {
\tvar db *sql.DB
\tr := chi.NewRouter()
\tr.Get("/x", withAuth(list))
\thttp.HandleFunc("/y", withAuth(list))
\tr.Get("/nested", withAuth(withLog(list)))
\tr.Get("/closure", func(w http.ResponseWriter, r *http.Request) { withAuth(list)(w, r) })
\tr.Get("/factory", NewHandler(db))
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    by_route = {ep["route_or_trigger"]: ep["symbol_fqname"] for ep in eps}
    for route in ("/x", "/y", "/nested", "/closure"):
        assert by_route[route] == "main.list", route
    assert by_route["/factory"] == "main.NewHandler"
