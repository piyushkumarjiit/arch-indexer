# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go chi r.Mount, mount wrappers, const prefixes, and Gin chained Group/Match."""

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


def test_chi_mount_direct_and_factory(tmp_path: Path) -> None:
    repo = tmp_path / "chi_mount"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func newSubRouter() chi.Router {
\tr := chi.NewRouter()
\tr.Get("/users", listUsers)
\tr.Post("/users", createUser)
\treturn r
}

func listUsers(w http.ResponseWriter, r *http.Request) {}
func createUser(w http.ResponseWriter, r *http.Request) {}

func main() {
\tr := chi.NewRouter()
\tr.Mount("/api", newSubRouter())
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/api/users") in routes
    assert ("POST", "/api/users") in routes
    assert ("GET", "/users") not in routes
    assert ("POST", "/users") not in routes


def test_chi_mount_wrapper_const_concat_and_routes_method(tmp_path: Path) -> None:
    repo = tmp_path / "navidrome_like"
    (repo / "consts").mkdir(parents=True)
    (repo / "nativeapi").mkdir(parents=True)
    (repo / "server").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/nd\n", encoding="utf-8")

    (repo / "consts" / "consts.go").write_text(
        """package consts

const (
\tURLPathNativeAPI = "/api"
\tURLPathRest      = "/rest"
)
""",
        encoding="utf-8",
    )

    (repo / "nativeapi" / "nativeapi.go").write_text(
        """package nativeapi

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type Router struct{}

func New() *Router {
\treturn &Router{}
}

func (api *Router) Routes() http.Handler {
\tr := chi.NewRouter()
\tr.Route("/album", func(r chi.Router) {
\t\tr.Get("/", api.getAlbums)
\t\tr.Get("/{id}", api.getAlbum)
\t})
\treturn r
}

func (api *Router) getAlbums(w http.ResponseWriter, r *http.Request) {}
func (api *Router) getAlbum(w http.ResponseWriter, r *http.Request) {}
""",
        encoding="utf-8",
    )

    (repo / "server" / "server.go").write_text(
        """package server

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
\t"example.com/nd/consts"
\t"example.com/nd/nativeapi"
)

type Server struct {
\trouter chi.Router
}

func (s *Server) MountRouter(desc string, urlPath string, sub http.Handler) {
\ts.router.Mount(urlPath, sub)
}

func (s *Server) InitRoutes() {
\ts.MountRouter("Native API", consts.URLPathNativeAPI+"/v1", nativeapi.New().Routes())
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/api/v1/album") in routes
    assert ("GET", "/api/v1/album/{id}") in routes
    assert ("GET", "/album") not in routes
    assert ("GET", "/album/{id}") not in routes


def test_chi_mount_factory_struct_routes_without_explicit_routes_call(tmp_path: Path) -> None:
    repo = tmp_path / "factory_routes"
    (repo / "subsonic").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/sub\n", encoding="utf-8")

    (repo / "subsonic" / "router.go").write_text(
        """package subsonic

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type Router struct{}

func CreateSubRouter() *Router {
\treturn &Router{}
}

func (s *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {}

func (s *Router) Routes() http.Handler {
\tr := chi.NewRouter()
\tr.Get("/ping", s.ping)
\treturn r
}

func (s *Router) ping(w http.ResponseWriter, r *http.Request) {}
""",
        encoding="utf-8",
    )

    (repo / "main.go").write_text(
        """package main

import (
\t"github.com/go-chi/chi/v5"
\t"example.com/sub/subsonic"
)

func main() {
\tr := chi.NewRouter()
\tr.Mount("/rest", subsonic.CreateSubRouter())
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/rest/ping") in routes
    assert ("GET", "/ping") not in routes


def test_gin_chained_group_use_and_match_split(tmp_path: Path) -> None:
    repo = tmp_path / "gotify_like"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/gotify\n", encoding="utf-8")
    (repo / "router.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

func authRequired() gin.HandlerFunc { return nil }
func createUser(c *gin.Context) {}
func health(c *gin.Context) {}

func Create(g *gin.Engine) {
\tg.Group("/user").Use(authRequired()).POST("", createUser)
\tg.Match([]string{"GET", "HEAD"}, "/health", health)
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("POST", "/user") in routes
    assert ("POST", "/") not in routes
    assert ("GET", "/health") in routes
    assert ("HEAD", "/health") in routes
    assert ("GET,HEAD", "/health") not in routes

    user_ep = next(ep for ep in eps if ep["method"] == "POST" and ep["route_or_trigger"] == "/user")
    assert "authRequired" in user_ep["auth_symbols_json"]


def test_chi_mount_wrapper_via_server_factory_var(tmp_path: Path) -> None:
    repo = tmp_path / "factory_server"
    (repo / "server").mkdir(parents=True)
    (repo / "api").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/fsvc\n", encoding="utf-8")

    (repo / "server" / "server.go").write_text(
        """package server

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type Server struct {
\trouter chi.Router
}

func (s *Server) MountRouter(desc, urlPath string, sub http.Handler) {
\ts.router.Group(func(r chi.Router) {
\t\tr.Mount(urlPath, sub)
\t})
}
""",
        encoding="utf-8",
    )

    (repo / "api" / "api.go").write_text(
        """package api

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type Router struct{}

func (rt *Router) routes() http.Handler {
\tr := chi.NewRouter()
\tr.Get("/status", rt.status)
\treturn r
}

func (rt *Router) status(w http.ResponseWriter, r *http.Request) {}
""",
        encoding="utf-8",
    )

    (repo / "main.go").write_text(
        """package main

import (
\t"example.com/fsvc/api"
\t"example.com/fsvc/server"
)

func CreateServer() *server.Server {
\treturn nil
}

func CreateAPIRouter() *api.Router {
\treturn nil
}

func startServer() func() error {
\treturn func() error {
\t\ta := CreateServer()
\t\ta.MountRouter("API", "/api", CreateAPIRouter())
\t\treturn nil
\t}
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/api/status") in routes
    assert ("GET", "/status") not in routes


def test_chi_mount_local_router_variable(tmp_path: Path) -> None:
    repo = tmp_path / "chi_local_mount"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func listUsers(w http.ResponseWriter, r *http.Request) {}

func main() {
\tr := chi.NewRouter()
\tapi := chi.NewRouter()
\tapi.Get("/users", listUsers)
\tr.Mount("/api", api)
\tr.Get("/health", listUsers)
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/api/users") in routes
    assert ("GET", "/users") not in routes
    assert ("GET", "/health") in routes


def test_chi_self_mounting_router_terminates(tmp_path: Path) -> None:
    repo = tmp_path / "chi_self_mount"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type Node struct {
\tchildren []*Node
}

func NewNode() *Node { return &Node{} }

func (n *Node) info(w http.ResponseWriter, r *http.Request) {}

func (n *Node) Routes() http.Handler {
\tr := chi.NewRouter()
\tr.Get("/info", n.info)
\tfor range n.children {
\t\tr.Mount("/child", NewNode().Routes())
\t}
\treturn r
}

func main() {
\troot := chi.NewRouter()
\troot.Mount("/v1", NewNode().Routes())
\thttp.ListenAndServe(":8080", root)
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/v1/info") in routes


def test_chi_mutually_mounting_factories_terminate(tmp_path: Path) -> None:
    repo = tmp_path / "chi_mutual_mount"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func ping(w http.ResponseWriter, r *http.Request) {}

func routerA() chi.Router {
\tr := chi.NewRouter()
\tr.Get("/a", ping)
\tr.Mount("/b", routerB())
\treturn r
}

func routerB() chi.Router {
\tr := chi.NewRouter()
\tr.Get("/b", ping)
\tr.Mount("/a", routerA())
\treturn r
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    assert {ep["method"] for ep in eps} == {"GET"}


def test_chi_nested_local_mounts_compose_prefixes(tmp_path: Path) -> None:
    repo = tmp_path / "chi_nested_local_mount"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func list(w http.ResponseWriter, r *http.Request) {}

func main() {
\tr := chi.NewRouter()
\tv1 := chi.NewRouter()
\tusers := chi.NewRouter()
\tusers.Get("/list", list)
\tv1.Mount("/users", users)
\tr.Mount("/v1", v1)
\thttp.ListenAndServe(":8080", r)
}
""",
        encoding="utf-8",
    )

    routes = {(ep["method"], ep["route_or_trigger"]) for ep in _index_go_repo(repo)}
    assert ("GET", "/v1/users/list") in routes
    assert ("GET", "/users/list") not in routes


def test_parameter_shadowing_package_const_is_not_resolved(tmp_path: Path) -> None:
    repo = tmp_path / "chi_const_shadow"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

const path = "/const"

func h(w http.ResponseWriter, r *http.Request) {}

func reg(r chi.Router, path string) {
\tr.Get(path, h)
}

func local(r chi.Router) {
\tpath := "/dynamic" + "/x"
\t_ = path
\tr.Post(path, h)
}

func direct(r chi.Router) {
\tr.Put(path, h)
}
""",
        encoding="utf-8",
    )

    routes = {(ep["method"], ep["route_or_trigger"]) for ep in _index_go_repo(repo)}
    assert ("GET", "/const") not in routes
    assert ("POST", "/const") not in routes
    assert ("PUT", "/const") in routes


def _write_main(tmp_path: Path, name: str, body: str) -> Path:
    repo = tmp_path / name
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
    header = 'package main\n\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n\n'
    header += "func h(w http.ResponseWriter, r *http.Request) {}\n\n"
    (repo / "main.go").write_text(header + body, encoding="utf-8")
    return repo


def _routes(repo: Path) -> set[tuple[str, str]]:
    return {(ep["method"], ep["route_or_trigger"]) for ep in _index_go_repo(repo)}


def test_chi_mount_factory_assigned_to_variable(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_factory_var",
        """func newAdmin() http.Handler {
\tr := chi.NewRouter()
\tr.Get("/x", h)
\treturn r
}

func main() {
\tr := chi.NewRouter()
\ta := newAdmin()
\tr.Mount("/admin", a)
\thttp.ListenAndServe(":8080", r)
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/admin/x") in routes
    assert ("GET", "/x") not in routes


def test_chi_mount_wrapper_with_factory_variable(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_wrapper_factory_var",
        """type Server struct{ router chi.Router }

func (s *Server) MountRouter(desc, urlPath string, sub http.Handler) {
\ts.router.Mount(urlPath, sub)
}

func CreateAPIRouter() http.Handler {
\tr := chi.NewRouter()
\tr.Get("/ping", h)
\treturn r
}

func NewServer() *Server { return &Server{router: chi.NewRouter()} }

func main() {
\ts := NewServer()
\ta := CreateAPIRouter()
\ts.MountRouter("API", "/api", a)
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/api/ping") in routes
    assert ("GET", "/ping") not in routes


def test_chi_mount_inside_route_closure_of_mounted_router(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_closure_mounted_var",
        """func main() {
\tr := chi.NewRouter()
\tv1 := chi.NewRouter()
\tu := chi.NewRouter()
\tu.Get("/l", h)
\tv1.Route("/a", func(sr chi.Router) {
\t\tsr.Mount("/b", u)
\t})
\tr.Mount("/v1", v1)
\tr.Get("/top", h)
\thttp.ListenAndServe(":8080", r)
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/v1/a/b/l") in routes
    assert ("GET", "/a/b/l") not in routes
    assert ("GET", "/top") in routes


def test_chi_combined_closures_nested_mounts_and_factories(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_combined",
        """func newUsers() chi.Router {
\tr := chi.NewRouter()
\tr.Get("/list", h)
\treturn r
}

func newAdmin() http.Handler {
\tr := chi.NewRouter()
\tr.Post("/reset", h)
\treturn r
}

func main() {
\tr := chi.NewRouter()
\tapi := chi.NewRouter()
\tv1 := chi.NewRouter()
\tadmin := newAdmin()
\tr.Route("/svc", func(r chi.Router) {
\t\tr.Mount("/api", api)
\t})
\tapi.Mount("/v1", v1)
\tv1.Group(func(g chi.Router) {
\t\tg.Mount("/users", newUsers())
\t\tg.Mount("/admin", admin)
\t})
\tr.Get("/health", h)
\thttp.ListenAndServe(":8080", r)
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/svc/api/v1/users/list") in routes
    assert ("POST", "/svc/api/v1/admin/reset") in routes
    assert ("GET", "/health") in routes
    assert ("GET", "/list") not in routes
    assert ("POST", "/reset") not in routes


def test_gin_group_chain_assigned_to_variable_keeps_prefix_and_auth(tmp_path: Path) -> None:
    repo = tmp_path / "gin_chain_var"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/gotify\n", encoding="utf-8")
    (repo / "router.go").write_text(
        """package main

import "github.com/gin-gonic/gin"

func requireAdmin() gin.HandlerFunc { return nil }
func h(c *gin.Context) {}

func Create() {
\tr := gin.Default()
\tauthAdmin := r.Group("/user").Use(requireAdmin())
\tauthAdmin.GET("/x", h)
\tv := r.Group("/a").Group("/b")
\tv.POST("/c", h)
}
""",
        encoding="utf-8",
    )

    eps = _index_go_repo(repo)
    routes = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    assert ("GET", "/user/x") in routes
    assert ("GET", "/x") not in routes
    assert ("POST", "/a/b/c") in routes
    admin_ep = next(ep for ep in eps if ep["route_or_trigger"] == "/user/x")
    assert "requireAdmin" in admin_ep["auth_symbols_json"]
    c_ep = next(ep for ep in eps if ep["route_or_trigger"] == "/a/b/c")
    assert "requireAdmin" not in c_ep["auth_symbols_json"]


def test_chi_same_router_name_in_sibling_route_closures(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_sibling_closures",
        """func main() {
\tr := chi.NewRouter()
\tr.Route("/a", func(sr chi.Router) {
\t\tapi := chi.NewRouter()
\t\tapi.Get("/x", h)
\t\tsr.Mount("/m", api)
\t})
\tr.Route("/b", func(sr chi.Router) {
\t\tapi := chi.NewRouter()
\t\tapi.Get("/y", h)
\t\tsr.Mount("/n", api)
\t})
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/a/m/x") in routes
    assert ("GET", "/b/n/y") in routes
    assert ("GET", "/b/n/x") not in routes


def test_chi_same_router_name_in_sibling_blocks(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_sibling_blocks",
        """func main() {
\tr := chi.NewRouter()
\t{
\t\tapi := chi.NewRouter()
\t\tapi.Get("/x", h)
\t\tr.Mount("/a", api)
\t}
\t{
\t\tapi := chi.NewRouter()
\t\tapi.Get("/y", h)
\t}
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/a/x") in routes
    assert ("GET", "/y") in routes
    assert ("GET", "/a/y") not in routes


def test_chi_router_mounted_at_multiple_prefixes(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_multi_mount",
        """func main() {
\tr := chi.NewRouter()
\tapi := chi.NewRouter()
\tapi.Get("/x", h)
\tapi.Route("/sub", func(sr chi.Router) {
\t\tsr.Get("/y", h)
\t})
\tr.Mount("/a", api)
\tr.Mount("/b", api)
}
""",
    )
    routes = _routes(repo)
    assert {("GET", "/a/x"), ("GET", "/b/x"), ("GET", "/a/sub/y"), ("GET", "/b/sub/y")} <= routes
    assert ("GET", "/x") not in routes


def test_chi_mount_on_unrelated_router_inside_route_closure(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_closure_unrelated",
        """func main() {
\tr := chi.NewRouter()
\tother := chi.NewRouter()
\tv1 := chi.NewRouter()
\tu := chi.NewRouter()
\tu.Get("/l", h)
\tv1.Route("/a", func(sr chi.Router) {
\t\tother.Mount("/b", u)
\t})
\tr.Mount("/v1", v1)
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/b/l") in routes
    assert ("GET", "/a/b/l") not in routes
    assert ("GET", "/v1/a/b/l") not in routes


def test_local_bindings_shadow_package_consts_everywhere(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_shadow_all",
        """const path = "/const"
const grp = "/grp"
const mnt = "/mnt"

func shortVar(r chi.Router) {
\tpath := "/" + "dyn"
\tr.Get(path, h)
}

func varDecl(r chi.Router) {
\tvar grp string
\tr.Route(grp, func(sr chi.Router) { sr.Get("/g", h) })
}

func rangeVar(r chi.Router, xs []string) {
\tfor _, mnt := range xs {
\t\tsub := chi.NewRouter()
\t\tsub.Get("/m", h)
\t\tr.Mount(mnt, sub)
\t}
}

func direct(r chi.Router) {
\tr.Put(path, h)
\tr.Route(grp, func(sr chi.Router) { sr.Delete("/g", h) })
\tsub := chi.NewRouter()
\tsub.Patch("/m", h)
\tr.Mount(mnt, sub)
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/const") not in routes
    assert ("GET", "/grp/g") not in routes
    assert ("GET", "/mnt/m") not in routes
    assert ("PUT", "/const") in routes
    assert ("DELETE", "/grp/g") in routes
    assert ("PATCH", "/mnt/m") in routes


def test_chi_mount_through_aliased_router_keeps_ancestor_prefix(tmp_path: Path) -> None:
    repo = _write_main(
        tmp_path,
        "chi_alias_mount",
        """func requireAuth(next http.Handler) http.Handler { return next }

func main() {
\tr := chi.NewRouter()
\tv1 := chi.NewRouter()
\ta := v1.With(requireAuth)
\tadm := chi.NewRouter()
\tadm.Get("/x", h)
\ta.Mount("/admin", adm)
\tb := v1
\tpub := chi.NewRouter()
\tpub.Get("/y", h)
\tb.Mount("/pub", pub)
\tvar c = v1.Use(requireAuth)
\tops := chi.NewRouter()
\tops.Get("/z", h)
\tc.Mount("/ops", ops)
\tr.Mount("/v1", v1)
}
""",
    )
    routes = _routes(repo)
    assert ("GET", "/v1/admin/x") in routes
    assert ("GET", "/v1/pub/y") in routes
    assert ("GET", "/v1/ops/z") in routes
    assert ("GET", "/admin/x") not in routes
