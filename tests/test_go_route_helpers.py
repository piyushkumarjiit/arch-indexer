# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go parameterized route-registration helpers and Gin leading-slash join."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.plugins.go_plugin import GoPlugin


def _index_go_repo(repo: Path) -> tuple[list[dict], set[str], set[str]]:
    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    assert result.success
    http_eps = [ep for ep in result.entrypoints if ep["kind"] == "http"]
    known_fqs = {s["fqname"] for s in result.symbols}
    callable_fqs = {s["fqname"] for s in result.symbols if s["kind"] in ("function", "method")}
    return http_eps, known_fqs, callable_fqs


def test_multihop_string_concat_route_helpers(tmp_path: Path) -> None:
    repo = tmp_path / "subsonic"
    (repo / "server" / "subsonic").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "server" / "subsonic" / "api.go").write_text(
        """package subsonic

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type Router struct{}
type handler func(r *http.Request) (any, error)
type handlerRaw func(w http.ResponseWriter, r *http.Request) (any, error)

func (api *Router) Ping(r *http.Request) (any, error) { return nil, nil }
func (api *Router) GetUsers(r *http.Request) (any, error) { return nil, nil }
func (api *Router) Stream(w http.ResponseWriter, r *http.Request) (any, error) { return nil, nil }
func requireAdmin(next http.Handler) http.Handler { return next }

func (api *Router) routes() http.Handler {
\tr := chi.NewRouter()
\tr.Route("/rest", func(r chi.Router) {
\t\th(r, "ping", api.Ping)
\t\thr(r, "stream", api.Stream)
\t\th(r.With(requireAdmin), "getUsers", api.GetUsers)
\t})
\treturn r
}

func h(r chi.Router, path string, f handler) {
\thr(r, path, func(_ http.ResponseWriter, r *http.Request) (any, error) {
\t\treturn f(r)
\t})
}

func hr(r chi.Router, path string, f handlerRaw) {
\thandle := func(w http.ResponseWriter, r *http.Request) {
\t\t_, _ = f(w, r)
\t}
\taddHandler(r, path, handle)
}

func addHandler(r chi.Router, path string, handle func(w http.ResponseWriter, r *http.Request)) {
\tr.HandleFunc("/"+path, handle)
\tr.HandleFunc("/"+path+".view", handle)
}
""",
        encoding="utf-8",
    )

    eps, _, callable_fqs = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}

    for path in ("/rest/ping", "/rest/ping.view"):
        assert ("ANY", path) in by_route
        assert by_route[("ANY", path)]["symbol_fqname"] == "server.subsonic.Router.Ping"

    for path in ("/rest/stream", "/rest/stream.view"):
        assert ("ANY", path) in by_route
        assert by_route[("ANY", path)]["symbol_fqname"] == "server.subsonic.Router.Stream"

    for path in ("/rest/getUsers", "/rest/getUsers.view"):
        assert ("ANY", path) in by_route
        assert by_route[("ANY", path)]["symbol_fqname"] == "server.subsonic.Router.GetUsers"
        assert "requireAdmin" in by_route[("ANY", path)]["auth_symbols_json"]

    # Zero uninstantiated helper-body routes and every symbol is an indexed callable.
    assert ("ANY", "/") not in by_route
    assert ("ANY", "/.view") not in by_route
    for ep in eps:
        assert ep["symbol_fqname"] in callable_fqs


def test_variadic_string_loop_route_helper(tmp_path: Path) -> None:
    repo = tmp_path / "variadic"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "routes.go").write_text(
        """package api

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

const deprecatedPath = "search"

func routes() http.Handler {
\tr := chi.NewRouter()
\th501(r, "getPodcasts", "createUser")
\th410(r, deprecatedPath, "hls")
\treturn r
}

func h501(r chi.Router, paths ...string) {
\tfor _, path := range paths {
\t\thandle := func(w http.ResponseWriter, r *http.Request) {
\t\t\tw.WriteHeader(http.StatusNotImplemented)
\t\t}
\t\taddHandler(r, path, handle)
\t}
}

func h410(r chi.Router, paths ...string) {
\tfor _, path := range paths {
\t\taddHandler(r, path, func(w http.ResponseWriter, r *http.Request) {
\t\t\tw.WriteHeader(http.StatusGone)
\t\t})
\t}
}

func addHandler(r chi.Router, path string, handle func(w http.ResponseWriter, r *http.Request)) {
\tr.HandleFunc("/"+path, handle)
\tr.HandleFunc("/"+path+".view", handle)
}
""",
        encoding="utf-8",
    )

    eps, _, callable_fqs = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}

    for p in ("/getPodcasts", "/getPodcasts.view", "/createUser", "/createUser.view"):
        assert by_route[("ANY", p)] == "api.h501"
    for p in ("/search", "/search.view", "/hls", "/hls.view"):
        assert by_route[("ANY", p)] == "api.h410"
    assert ("ANY", "/") not in by_route
    assert all(fq in callable_fqs for fq in by_route.values())


def test_route_prefix_and_bool_flag_helper_and_no_raw_fps(tmp_path: Path) -> None:
    repo = tmp_path / "nativeapi"
    (repo / "server" / "nativeapi").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "server" / "nativeapi" / "native_api.go").write_text(
        """package nativeapi

import (
\t"net/http"
\t"github.com/deluan/rest"
\t"github.com/go-chi/chi/v5"
)

type Router struct{}

func dynamicFlag() bool { return true }

func (api *Router) routes() http.Handler {
\tr := chi.NewRouter()
\tr.Group(func(r chi.Router) {
\t\tr.Use(authMiddleware)
\t\trx(r, "/user", nil, true)
\t\trx(r, "/album", nil, false)
\t\trx(r, "/transcoding", nil, dynamicFlag())
\t})
\treturn r
}

func authMiddleware(next http.Handler) http.Handler { return next }

func rx[T any](r chi.Router, pathPrefix string, repo rest.Repository[T], persistable bool) {
\tr.Route(pathPrefix, func(r chi.Router) {
\t\tr.Get("/", rest.GetAll(repo))
\t\tif persistable {
\t\t\tr.Post("/", rest.Post(repo))
\t\t}
\t\tr.Route("/{id}", func(r chi.Router) {
\t\t\tr.Get("/", rest.Get(repo))
\t\t\tif persistable {
\t\t\t\tr.Put("/", rest.Put(repo))
\t\t\t\tr.Delete("/", rest.Delete(repo))
\t\t\t}
\t\t})
\t})
}

func unusedHelper(r chi.Router, prefix string) {
\tr.Route(prefix, func(r chi.Router) {
\t\tr.Get("/", rest.GetAll(nil))
\t\tr.Get("/{id}", rest.Get(nil))
\t})
}
""",
        encoding="utf-8",
    )

    eps, _, callable_fqs = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}

    # persistable=true -> all 5 CRUD routes
    assert routes >= {
        ("GET", "/user"),
        ("POST", "/user"),
        ("GET", "/user/{id}"),
        ("PUT", "/user/{id}"),
        ("DELETE", "/user/{id}"),
    }
    # persistable=false -> read-only routes only
    assert ("GET", "/album") in routes
    assert ("GET", "/album/{id}") in routes
    assert ("POST", "/album") not in routes
    assert ("PUT", "/album/{id}") not in routes
    assert ("DELETE", "/album/{id}") not in routes
    # non-literal bool -> conservative unconditional-only
    assert ("GET", "/transcoding") in routes
    assert ("GET", "/transcoding/{id}") in routes
    assert ("POST", "/transcoding") not in routes
    assert ("PUT", "/transcoding/{id}") not in routes
    assert ("DELETE", "/transcoding/{id}") not in routes

    # Zero raw uninstantiated FPs from rx or unusedHelper bodies
    assert ("GET", "/") not in routes
    assert ("POST", "/") not in routes
    assert ("GET", "/{id}") not in routes
    assert ("PUT", "/{id}") not in routes
    assert ("DELETE", "/{id}") not in routes

    # Handler-symbol invariant: external rest.* falls back to indexed helper fqname
    for ep in eps:
        assert ep["symbol_fqname"] == "server.nativeapi.rx"
        assert ep["symbol_fqname"] in callable_fqs
        assert "authMiddleware" in ep["auth_symbols_json"]


def test_helper_external_handler_arg_falls_back_to_enclosing(tmp_path: Path) -> None:
    repo = tmp_path / "ext_handler"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "app.go").write_text(
        """package app

import (
\t"net/http"
\t"github.com/deluan/rest"
\t"github.com/go-chi/chi/v5"
)

func register(r chi.Router, p string, h http.HandlerFunc) {
\tr.Get("/"+p, h)
}

func setup() http.Handler {
\tr := chi.NewRouter()
\tlocalFn := func(w http.ResponseWriter, r *http.Request) {}
\tregister(r, "ext", rest.GetAll(nil))
\tregister(r, "local", localFn)
\treturn r
}
""",
        encoding="utf-8",
    )

    eps, _, callable_fqs = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}
    assert by_route[("GET", "/ext")] == "app.setup"
    assert by_route[("GET", "/local")] == "app.setup"
    assert all(fq in callable_fqs for fq in by_route.values())


def test_gin_root_relative_path_leading_slash(tmp_path: Path) -> None:
    repo = tmp_path / "gotify_like"
    (repo / "router").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")

    (repo / "router" / "router.go").write_text(
        """package router

import "github.com/gin-gonic/gin"

func Create() *gin.Engine {
\tg := gin.New()
\tg.GET("version", func(ctx *gin.Context) {})
\tg.GET("gotifyinfo", func(ctx *gin.Context) {})
\tg.GET("/health", func(ctx *gin.Context) {})
\treturn g
}
""",
        encoding="utf-8",
    )

    eps, _, callable_fqs = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}
    assert ("GET", "/version") in by_route
    assert ("GET", "/gotifyinfo") in by_route
    assert ("GET", "/health") in by_route
    assert ("GET", "version") not in by_route
    assert ("GET", "gotifyinfo") not in by_route
    for fq in by_route.values():
        assert fq in callable_fqs
        assert ".func" not in fq


def test_variadic_helper_with_fixed_prefix_param(tmp_path: Path) -> None:
    repo = tmp_path / "variadic_prefix"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "app.go").write_text(
        """package app

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func H(w http.ResponseWriter, r *http.Request) {}

func reg(r chi.Router, prefix string, paths ...string) {
\tfor _, p := range paths {
\t\tr.Get(prefix+"/"+p, H)
\t}
}

func setup() http.Handler {
\tr := chi.NewRouter()
\treg(r, "/api", "a", "b")
\treturn r
}
""",
        encoding="utf-8",
    )

    eps, _, _ = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}
    assert by_route == {("GET", "/api/a"): "app.H", ("GET", "/api/b"): "app.H"}


def test_helper_framework_specific_argument_rules(tmp_path: Path) -> None:
    repo = tmp_path / "fw_rules"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "app.go").write_text(
        """package app

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
\t"github.com/labstack/echo/v4"
)

func eh(c echo.Context) error { return nil }
func authMW(next echo.HandlerFunc) echo.HandlerFunc { return next }
func gh(c *gin.Context) {}
func fn(w http.ResponseWriter, r *http.Request) {}

func regEcho(e *echo.Echo, p string) {
\te.GET("/"+p, eh, authMW)
}

func regGin(g *gin.Engine, p string) {
\tg.Handle("POST", "/"+p, gh)
}

func regMux(m *http.ServeMux, p string) {
\tm.HandleFunc("GET /"+p, fn)
}

func setup() {
\te := echo.New()
\tregEcho(e, "items")
\tg := gin.New()
\tregGin(g, "things")
\tm := http.NewServeMux()
\tregMux(m, "users")
}
""",
        encoding="utf-8",
    )

    eps, _, _ = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert set(by_route) == {("GET", "/items"), ("POST", "/things"), ("GET", "/users")}
    assert by_route[("GET", "/items")]["symbol_fqname"] == "app.eh"
    assert "authMW" in by_route[("GET", "/items")]["auth_symbols_json"]
    assert by_route[("POST", "/things")]["symbol_fqname"] == "app.gh"
    assert by_route[("GET", "/users")]["symbol_fqname"] == "app.fn"


def test_helper_concrete_handler_keeps_symbol(tmp_path: Path) -> None:
    repo = tmp_path / "concrete_handler"
    (repo / "routes").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "routes" / "routes.go").write_text(
        """package routes

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func H(w http.ResponseWriter, r *http.Request) {}

func Register(r chi.Router, p string) {
\tr.Get("/"+p, H)
\tr.Get("/static", H)
}

func Setup() http.Handler {
\tr := chi.NewRouter()
\tRegister(r, "x")
\treturn r
}
""",
        encoding="utf-8",
    )

    eps, _, _ = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep["symbol_fqname"] for ep in eps}
    assert by_route[("GET", "/x")] == "routes.H"
    assert by_route[("GET", "/static")] == "routes.H"


def test_helper_nonbare_concrete_handlers_keep_symbol(tmp_path: Path) -> None:
    repo = tmp_path / "nonbare_handler"
    (repo / "routes").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "routes" / "routes.go").write_text(
        """package routes

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type Svc struct{}

func NewSvc() *Svc { return &Svc{} }
func (s *Svc) List(w http.ResponseWriter, r *http.Request) {}
func H(w http.ResponseWriter, r *http.Request) {}

func Register(r chi.Router, p string) {
\tsvc := NewSvc()
\tr.Get("/"+p, H)
\tr.Get("/wrapped", http.HandlerFunc(H))
\tr.Get("/local", svc.List)
\tr.Get("/lit", func(w http.ResponseWriter, q *http.Request) { H(w, q) })
}
""",
        encoding="utf-8",
    )
    (repo / "routes" / "setup.go").write_text(
        """package routes

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func Setup() http.Handler {
\tr := chi.NewRouter()
\tRegister(r, "x")
\treturn r
}
""",
        encoding="utf-8",
    )

    eps, _, _ = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert by_route[("GET", "/x")]["symbol_fqname"] == "routes.H"
    assert by_route[("GET", "/wrapped")]["symbol_fqname"] == "routes.H"
    assert by_route[("GET", "/local")]["symbol_fqname"] == "routes.Svc.List"
    assert by_route[("GET", "/local")]["name"] == "List"
    assert by_route[("GET", "/lit")]["symbol_fqname"] == "routes.H"


def test_helper_literal_routes_emitted_without_call_site(tmp_path: Path) -> None:
    repo = tmp_path / "uncalled_helper"
    (repo / "api").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "api" / "api.go").write_text(
        """package api

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func H(w http.ResponseWriter, r *http.Request) {}

func Register(r chi.Router, version string) {
\tr.Get("/"+version+"/users", H)
\tr.Get("/health", H)
}
""",
        encoding="utf-8",
    )

    eps, _, _ = _index_go_repo(repo)
    assert [(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in eps] == [
        ("GET", "/health", "api.H")
    ]


def test_helper_literal_route_not_duplicated_by_instantiation(tmp_path: Path) -> None:
    repo = tmp_path / "called_helper"
    (repo / "api").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "api" / "api.go").write_text(
        """package api

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func H(w http.ResponseWriter, r *http.Request) {}

func Register(r chi.Router, version string) {
\tr.Get("/"+version+"/users", H)
\tr.Get("/health", H)
}

func Setup() http.Handler {
\tr := chi.NewRouter()
\tRegister(r, "v1")
\tRegister(r, "v2")
\treturn r
}
""",
        encoding="utf-8",
    )

    eps, _, _ = _index_go_repo(repo)
    routes = sorted((ep["method"], ep["route_or_trigger"]) for ep in eps)
    assert routes == [("GET", "/health"), ("GET", "/v1/users"), ("GET", "/v2/users")]
    assert all(ep["symbol_fqname"] == "api.H" for ep in eps)


def test_helper_inline_group_chain_keeps_param_prefix(tmp_path: Path) -> None:
    repo = tmp_path / "gin_inline_group"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "app.go").write_text(
        """package app

import "github.com/gin-gonic/gin"

func H(c *gin.Context) {}

func Register(r *gin.Engine, v string) {
\tr.GET("/"+v+"/a", H)
\tr.Group("/"+v).GET("/users", H)
}

func Setup() {
\tr := gin.New()
\tRegister(r, "v1")
}
""",
        encoding="utf-8",
    )

    eps, _, _ = _index_go_repo(repo)
    routes = sorted((ep["method"], ep["route_or_trigger"]) for ep in eps)
    assert routes == [("GET", "/v1/a"), ("GET", "/v1/users")]
    assert all(ep["symbol_fqname"] == "app.H" for ep in eps)


def test_helper_inline_with_chain_keeps_route_and_middleware(tmp_path: Path) -> None:
    repo = tmp_path / "chi_inline_with"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "app.go").write_text(
        """package app

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func H(w http.ResponseWriter, r *http.Request) {}
func Auth(next http.Handler) http.Handler { return next }

func Register(r chi.Router, v string) {
\tr.With(Auth).Get("/"+v+"/b", H)
\tr.With(Auth).Route("/"+v+"/c", func(r chi.Router) {
\t\tr.Get("/", H)
\t})
}

func Setup() http.Handler {
\tr := chi.NewRouter()
\tRegister(r, "v1")
\treturn r
}
""",
        encoding="utf-8",
    )

    eps, _, _ = _index_go_repo(repo)
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert set(by_route) == {("GET", "/v1/b"), ("GET", "/v1/c")}
    for ep in eps:
        assert ep["symbol_fqname"] == "app.H"
        assert "Auth" in ep["auth_symbols_json"]
