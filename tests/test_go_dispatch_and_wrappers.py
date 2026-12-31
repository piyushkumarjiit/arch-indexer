# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go dispatch tables, http.HandleFunc wrappers, and honest unknown paths."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.auth_status import AUTH_STATUS_NOT_DETERMINED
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
    assert not any(
        d["reason"] in ("framework_detected_no_routes", "low_route_coverage") for d in diags
    )
