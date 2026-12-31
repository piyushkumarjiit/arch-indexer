# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go dispatch tables, http.HandleFunc wrappers, and honest unknown paths."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.auth_status import AUTH_STATUS_NOT_DETERMINED, AUTH_STATUS_PROTECTED
from arch_indexer.core.framework_detect import detect_framework_coverage
from arch_indexer.plugins.go_plugin import GoPlugin


def _index_go(tmp_path: Path, name: str, files: dict[str, str]) -> tuple[list[dict], set[str]]:
    repo = tmp_path / name
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    assert result.success
    http_eps = [ep for ep in result.entrypoints if ep["kind"] == "http"]
    callable_fqs = {s["fqname"] for s in result.symbols if s["kind"] in ("function", "method")}
    return http_eps, callable_fqs


def test_dispatch_map_routes(tmp_path: Path) -> None:
    """Literal map of path->handler and path->struct iterated into http.HandleFunc / mux.Handle."""
    eps, callable_fqs = _index_go(
        tmp_path,
        "dispatch_map",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func healthHandler(w http.ResponseWriter, r *http.Request) {}
func usersHandler(w http.ResponseWriter, r *http.Request) {}
func listItems(w http.ResponseWriter, r *http.Request) {}
func createItem(w http.ResponseWriter, r *http.Request) {}

type routeEntry struct {
\tmethod  string
\thandler http.HandlerFunc
}

func register() {
\troutes := map[string]http.HandlerFunc{
\t\t"/health": healthHandler,
\t\t"/users":  usersHandler,
\t}
\tfor path, h := range routes {
\t\thttp.HandleFunc(path, h)
\t}

\tr := chi.NewRouter()
\tchiRoutes := map[string]routeEntry{
\t\t"/items":     {method: "GET", handler: listItems},
\t\t"/items/new": {method: "POST", handler: createItem},
\t}
\tfor path, entry := range chiRoutes {
\t\tr.MethodFunc(entry.method, path, entry.handler)
\t}
}
""",
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("ANY", "/health") in by_route
    assert by_route[("ANY", "/health")]["symbol_fqname"] == "main.healthHandler"
    assert ("ANY", "/users") in by_route
    assert by_route[("ANY", "/users")]["symbol_fqname"] == "main.usersHandler"
    assert ("GET", "/items") in by_route
    assert by_route[("GET", "/items")]["symbol_fqname"] == "main.listItems"
    assert ("POST", "/items/new") in by_route
    assert by_route[("POST", "/items/new")]["symbol_fqname"] == "main.createItem"
    for ep in eps:
        assert ep["symbol_fqname"] in callable_fqs


def test_dispatch_slice_of_structs_routes(tmp_path: Path) -> None:
    """Literal slice of structs (keyed, positional, and package-level var) iterated into router."""
    eps, callable_fqs = _index_go(
        tmp_path,
        "dispatch_slice",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
)

type routeDef struct {
\tMethod  string
\tPath    string
\tHandler http.HandlerFunc
}

func getConfig(w http.ResponseWriter, r *http.Request) {}
func saveConfig(w http.ResponseWriter, r *http.Request) {}
func pingHandler(w http.ResponseWriter, r *http.Request) {}

var pkgRoutes = []routeDef{
\t{Method: "GET", Path: "/api/ping", Handler: pingHandler},
}

func register(mux *http.ServeMux) {
\tlocalRoutes := []routeDef{
\t\t{Method: "GET", Path: "/api/config", Handler: getConfig},
\t\t{"POST", "/api/config", saveConfig},
\t}
\tfor _, rt := range localRoutes {
\t\tmux.HandleFunc(rt.Method+" "+rt.Path, rt.Handler)
\t}
\tfor _, rt := range pkgRoutes {
\t\tmux.HandleFunc(rt.Method+" "+rt.Path, rt.Handler)
\t}
}
""",
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("GET", "/api/config") in by_route
    assert by_route[("GET", "/api/config")]["symbol_fqname"] == "main.getConfig"
    assert ("POST", "/api/config") in by_route
    assert by_route[("POST", "/api/config")]["symbol_fqname"] == "main.saveConfig"
    assert ("GET", "/api/ping") in by_route
    assert by_route[("GET", "/api/ping")]["symbol_fqname"] == "main.pingHandler"
    for ep in eps:
        assert ep["symbol_fqname"] in callable_fqs


def test_single_level_http_wrapper(tmp_path: Path) -> None:
    """Local wrapper around http.HandleFunc / http.Handle resolves literal and constant paths."""
    eps, callable_fqs = _index_go(
        tmp_path,
        "single_wrapper",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import "net/http"

const statusPath = "/status"

func handleStatus(w http.ResponseWriter, r *http.Request) {}
func handleUpload(w http.ResponseWriter, r *http.Request) {}

func registerRoute(path string, handler http.HandlerFunc) {
\thttp.HandleFunc(path, handler)
}

func main() {
\tregisterRoute(statusPath, handleStatus)
\tregisterRoute("/upload", handleUpload)
}
""",
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("ANY", "/status") in by_route
    assert by_route[("ANY", "/status")]["symbol_fqname"] == "main.handleStatus"
    assert ("ANY", "/upload") in by_route
    assert by_route[("ANY", "/upload")]["symbol_fqname"] == "main.handleUpload"
    assert len(eps) == 2
    for ep in eps:
        assert ep["symbol_fqname"] in callable_fqs


def test_nested_http_wrapper(tmp_path: Path) -> None:
    """Nested wrappers around http.HandleFunc compose prefixes, middleware, and handlers."""
    eps, callable_fqs = _index_go(
        tmp_path,
        "nested_wrapper",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import "net/http"

func withAuth(next http.HandlerFunc) http.HandlerFunc {
\treturn func(w http.ResponseWriter, r *http.Request) {
\t\tnext(w, r)
\t}
}

func listUsers(w http.ResponseWriter, r *http.Request) {}
func deleteUser(w http.ResponseWriter, r *http.Request) {}

func registerBase(path string, h http.HandlerFunc) {
\thttp.HandleFunc(path, h)
}

func registerAPI(subpath string, h http.HandlerFunc) {
\tregisterBase("/api/v1"+subpath, withAuth(h))
}

func main() {
\tregisterAPI("/users", listUsers)
\tregisterAPI("/users/delete", deleteUser)
}
""",
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("ANY", "/api/v1/users") in by_route
    assert by_route[("ANY", "/api/v1/users")]["symbol_fqname"] == "main.listUsers"
    assert "withAuth" in by_route[("ANY", "/api/v1/users")]["auth_symbols_json"]
    assert ("ANY", "/api/v1/users/delete") in by_route
    assert by_route[("ANY", "/api/v1/users/delete")]["symbol_fqname"] == "main.deleteUser"
    assert len(eps) == 2
    for ep in eps:
        assert ep["symbol_fqname"] in callable_fqs


def test_non_literal_path_kept_as_honest_unknown(tmp_path: Path) -> None:
    """Non-literal paths stay visible as partial/unknown routes instead of dropping them."""
    repo = tmp_path / "non_literal"
    eps, _ = _index_go(
        tmp_path,
        "non_literal",
        {
            "go.mod": (
                "module example.com/app\n\ngo 1.22\n\nrequire github.com/go-chi/chi/v5 v5.0.12\n"
            ),
            "main.go": """package main

import (
\t"net/http"
\t"os"
)

func dynamicHandler(w http.ResponseWriter, r *http.Request) {}
func wrappedDynamicHandler(w http.ResponseWriter, r *http.Request) {}

func registerRoute(path string, h http.HandlerFunc) {
\thttp.HandleFunc(path, h)
}

func main() {
\tdynPath := os.Getenv("ROUTE_PATH")
\thttp.HandleFunc(dynPath, dynamicHandler)
\tregisterRoute(os.Getenv("WRAPPED_PATH"), wrappedDynamicHandler)
}
""",
        },
    )
    assert len(eps) == 2
    by_sym = {ep["symbol_fqname"]: ep for ep in eps}
    for sym in ("main.dynamicHandler", "main.wrappedDynamicHandler"):
        assert sym in by_sym
        ep = by_sym[sym]
        assert "<unknown>" in ep["route_or_trigger"]
        assert ep["confidence"] == "partial"
        assert ep["auth_status"] == AUTH_STATUS_NOT_DETERMINED

    diags = detect_framework_coverage(
        repo,
        file_rows=[
            {"path": "go.mod", "language": "go", "unit_id": "go:."},
            {"path": "main.go", "language": "go", "unit_id": "go:."},
        ],
        entrypoint_rows=eps,
    )
    assert any(d["reason"] == "framework_detected_no_routes" for d in diags)


def test_untyped_non_router_calls_not_emitted_as_unknown_routes(tmp_path: Path) -> None:
    """Untyped non-HTTP calls in files importing chi/gin/echo do not emit /<unknown> routes."""
    eps, _ = _index_go(
        tmp_path,
        "untyped_non_router",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"context"
\t"net/http"
\t"os"
\t"github.com/go-chi/chi/v5"
)

type Req struct{ ID string }
type Obj struct{ Key string }

func handleReal(w http.ResponseWriter, r *http.Request) {}

func doWork(ctx context.Context, r chi.Router, req Req, obj Obj) {
\tstore, cache := getStores()
\tstore.Get(ctx, req.ID)
\tcache.Delete(ctx, obj.Key)
\tr.Get(os.Getenv("DYN_ROUTE"), handleReal)
}
""",
        },
    )
    assert len(eps) == 1
    assert eps[0]["method"] == "GET"
    assert eps[0]["route_or_trigger"] == "/<unknown>"
    assert eps[0]["symbol_fqname"] == "main.handleReal"


def test_env_path_vars_respect_shadowing_reassignment_and_lookupenv_ok(tmp_path: Path) -> None:
    """Shadowed, reassigned, range-bound, and LookupEnv ok vars do not emit /<unknown>."""
    eps, _ = _index_go(
        tmp_path,
        "env_shadowing",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"os"
\t"github.com/go-chi/chi/v5"
)

var path = os.Getenv("OUTER_PATH")

func hShadowParam(w http.ResponseWriter, r *http.Request) {}
func hShadowClosure(w http.ResponseWriter, r *http.Request) {}
func hShadowRoute(w http.ResponseWriter, r *http.Request) {}
func hReassignedNonEnv(w http.ResponseWriter, r *http.Request) {}
func hRangeVar(w http.ResponseWriter, r *http.Request) {}
func hLookupOk(w http.ResponseWriter, r *http.Request) {}
func hReassignedEnv(w http.ResponseWriter, r *http.Request) {}
func hLookupVal(w http.ResponseWriter, r *http.Request) {}

func withShadowedParam(r chi.Router, path string) {
\tr.Get(path, hShadowParam)
}

func setup(r chi.Router, other string, items []string) {
\tfn := func(path string) {
\t\tr.Get(path, hShadowClosure)
\t}
\tfn(other)

\tr.Route("/sub", func(path chi.Router) {
\t\tpath.Get(other, hShadowRoute)
\t})

\tp := os.Getenv("TEMP_ENV")
\tp = other
\tr.Get(p, hReassignedNonEnv)

\tfor _, path := range items {
\t\tr.Get(path, hRangeVar)
\t}

\tval, ok := os.LookupEnv("LOOKUP_PATH")
\t_ = ok
\tr.Get(ok, hLookupOk)
\tr.Get(val, hLookupVal)

\tvar lateEnv string
\tlateEnv = os.Getenv("LATE_ENV")
\tr.Get(lateEnv, hReassignedEnv)
}
""",
        },
    )
    syms = {ep["symbol_fqname"] for ep in eps}
    assert syms == {"main.hLookupVal", "main.hReassignedEnv"}
    for ep in eps:
        assert ep["route_or_trigger"] == "/<unknown>"


def test_variadic_helper_unknown_does_not_taint_literal_routes(tmp_path: Path) -> None:
    """A non-literal variadic arg does not downgrade sibling literal routes in the same call."""
    eps, _ = _index_go(
        tmp_path,
        "variadic_partial",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"os"
\t"github.com/go-chi/chi/v5"
)

func requireAuth(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tif r.Header.Get("Authorization") == "" {
\t\t\thttp.Error(w, "unauthorized", http.StatusUnauthorized)
\t\t\treturn
\t\t}
\t\tnext.ServeHTTP(w, r)
\t})
}

func sharedHandler(w http.ResponseWriter, r *http.Request) {}

func registerAll(r chi.Router, h http.HandlerFunc, paths ...string) {
\tfor _, p := range paths {
\t\tr.Get(p, h)
\t}
}

func setup(r chi.Router) {
\tr.Use(requireAuth)
\tregisterAll(r, sharedHandler, "/known", os.Getenv("DYN_PATH"))
}
""",
        },
    )
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert "/known" in by_route
    known_ep = by_route["/known"]
    assert known_ep["confidence"] == "exact"
    assert known_ep["auth_status"] == AUTH_STATUS_PROTECTED
    assert "requireAuth" in known_ep["auth_symbols_json"]

    assert "/<unknown>" in by_route
    unk_ep = by_route["/<unknown>"]
    assert unk_ep["confidence"] == "partial"
    assert unk_ep["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_dispatch_table_parameter_shadowing(tmp_path: Path) -> None:
    """Function, method, and closure parameters shadow same-named package dispatch tables."""
    eps, _ = _index_go(
        tmp_path,
        "param_shadow",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type routeDef struct {
\tMethod  string
\tPath    string
\tHandler http.HandlerFunc
}

func pkgHandler(w http.ResponseWriter, r *http.Request) {}
func realHandler(w http.ResponseWriter, r *http.Request) {}

var routes = []routeDef{
\t{Method: "GET", Path: "/pkg-only", Handler: pkgHandler},
}

func registerList(r chi.Router, routes []routeDef) {
\tfor _, rt := range routes {
\t\tr.MethodFunc(rt.Method, rt.Path, rt.Handler)
\t}
\tr.Get("/real", realHandler)
}

func registerClosure(r chi.Router) {
\tfn := func(routes []routeDef) {
\t\tfor _, rt := range routes {
\t\t\tr.MethodFunc(rt.Method, rt.Path, rt.Handler)
\t\t}
\t}
\tfn(nil)
}
""",
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("GET", "/real") in by_route
    assert ("GET", "/pkg-only") not in by_route


def test_helper_callsite_handler_middleware_preserved(tmp_path: Path) -> None:
    """Direct route-helper calls preserve call-site middleware and proven guards."""
    eps, _ = _index_go(
        tmp_path,
        "helper_callsite_mw",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import "net/http"

func requireAuth(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tif r.Header.Get("Authorization") == "" {
\t\t\thttp.Error(w, "unauthorized", http.StatusUnauthorized)
\t\t\treturn
\t\t}
\t\tnext.ServeHTTP(w, r)
\t})
}

func adminHandler(w http.ResponseWriter, r *http.Request) {}
func publicHandler(w http.ResponseWriter, r *http.Request) {}

func registerRoute(path string, h http.Handler) {
\thttp.Handle(path, h)
}

func main() {
\tregisterRoute("/admin", requireAuth(http.HandlerFunc(adminHandler)))
\tregisterRoute("/public", http.HandlerFunc(publicHandler))
}
""",
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("ANY", "/admin") in by_route
    admin_ep = by_route[("ANY", "/admin")]
    assert "requireAuth" in admin_ep["auth_symbols_json"]
    assert admin_ep["auth_status"] == AUTH_STATUS_PROTECTED
    assert admin_ep["symbol_fqname"] == "main.adminHandler"
    assert ("ANY", "/public") in by_route
    assert "requireAuth" not in by_route[("ANY", "/public")]["auth_symbols_json"]


def test_dispatch_table_in_chi_closure_and_local_var_shadowing(tmp_path: Path) -> None:
    """Local dispatch tables survive r.Route closures, and local var shadows pkg table."""
    eps, _ = _index_go(
        tmp_path,
        "chi_closure_shadow",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func listUsers(w http.ResponseWriter, r *http.Request) {}
func createUser(w http.ResponseWriter, r *http.Request) {}
func pkgHandler(w http.ResponseWriter, r *http.Request) {}

var routes = map[string]http.HandlerFunc{
\t"/pkg-only": pkgHandler,
}

func register(r chi.Router) {
\tlocalRoutes := map[string]http.HandlerFunc{
\t\t"/users": listUsers,
\t}
\tr.Route("/api", func(sub chi.Router) {
\t\tfor p, h := range localRoutes {
\t\t\tsub.Get(p, h)
\t\t}
\t\tsub.Post("/users", createUser)
\t})
}

func shadowPkg(r chi.Router) {
\tvar routes []string
\tfor _, p := range routes {
\t\tr.Get(p, pkgHandler)
\t}
}
""",
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("GET", "/api/users") in by_route
    assert by_route[("GET", "/api/users")]["symbol_fqname"] == "main.listUsers"
    assert ("POST", "/api/users") in by_route
    assert ("GET", "/pkg-only") not in by_route


def test_dispatch_pointer_to_struct_entries(tmp_path: Path) -> None:
    """Pointer-to-struct dispatch entries (&routeDef{...} and []*struct{...}) are parsed."""
    eps, callable_fqs = _index_go(
        tmp_path,
        "dispatch_ptr_structs",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type routeDef struct {
\tMethod  string
\tPath    string
\tHandler http.HandlerFunc
}

func getA(w http.ResponseWriter, r *http.Request) {}
func postB(w http.ResponseWriter, r *http.Request) {}
func getC(w http.ResponseWriter, r *http.Request) {}

func register(r chi.Router) {
\tslicePtrs := []*routeDef{
\t\t&routeDef{Method: "GET", Path: "/a", Handler: getA},
\t}
\tfor _, rt := range slicePtrs {
\t\tr.MethodFunc(rt.Method, rt.Path, rt.Handler)
\t}

\tmapPtrs := map[string]*routeDef{
\t\t"/b": &routeDef{Method: "POST", Handler: postB},
\t}
\tfor p, rt := range mapPtrs {
\t\tr.MethodFunc(rt.Method, p, rt.Handler)
\t}

\tinlinePtrs := []*struct {
\t\tMethod  string
\t\tPath    string
\t\tHandler http.HandlerFunc
\t}{
\t\t&{"GET", "/c", getC},
\t}
\tfor _, rt := range inlinePtrs {
\t\tr.MethodFunc(rt.Method, rt.Path, rt.Handler)
\t}
}
""",
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("GET", "/a") in by_route
    assert by_route[("GET", "/a")]["symbol_fqname"] == "main.getA"
    assert ("POST", "/b") in by_route
    assert by_route[("POST", "/b")]["symbol_fqname"] == "main.postB"
    assert ("GET", "/c") in by_route
    assert by_route[("GET", "/c")]["symbol_fqname"] == "main.getC"
    for ep in eps:
        assert ep["symbol_fqname"] in callable_fqs


def test_field_concat_and_non_literal_dispatch_not_emitted_as_unknown(tmp_path: Path) -> None:
    """Field paths, field+literal concats, and non-literal dispatch loops do not emit /<unknown>."""
    eps, _ = _index_go(
        tmp_path,
        "field_and_wrap_dispatch",
        {
            "go.mod": (
                "module example.com/app\n\ngo 1.22\n\nrequire github.com/go-chi/chi/v5 v5.0.12\n"
            ),
            "main.go": """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type ServerOptions struct {
\tBaseURL string
}

type Server struct {
\trouter  chi.Router
\tappRoot string
}

func listGrants(w http.ResponseWriter, r *http.Request) {}
func newConnectSvc() (string, http.Handler) { return "/svc/", nil }

func wrap(path string, h http.Handler) struct {
\tpath    string
\thandler http.Handler
} {
\treturn struct {
\t\tpath    string
\t\thandler http.Handler
\t}{path, h}
}

func (s *Server) mount(options ServerOptions, mux *http.ServeMux) {
\ts.router.Get("/*", func(w http.ResponseWriter, r *http.Request) {})
\ts.router.Get(s.appRoot, func(w http.ResponseWriter, r *http.Request) {})
\ts.router.Get(options.BaseURL+"/auth/grants", listGrants)

\thandlers := []struct {
\t\tpath    string
\t\thandler http.Handler
\t}{
\t\twrap(newConnectSvc()),
\t}
\tfor _, h := range handlers {
\t\tmux.Handle(h.path, h.handler)
\t}
}
""",
        },
    )
    routes = [(ep["method"], ep["route_or_trigger"]) for ep in eps]
    assert routes == [("GET", "/*")]
