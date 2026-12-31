# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for generic Go router/group login-guard propagation across Go frameworks."""

from __future__ import annotations

import contextlib
import io
from pathlib import Path

import pytest

from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
)
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.query import query_entrypoints


def _index_go(tmp_path: Path, name: str, files: dict[str, str]) -> dict[str, dict]:
    repo = tmp_path / name
    cache = tmp_path / f"cache_{name}"
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        run_index(repo, cache_dir=cache, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache)
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        return {f"{ep['method']} {ep['route_or_trigger']}": ep for ep in eps}
    finally:
        store.close()


@pytest.mark.parametrize(
    ("name", "go_mod", "main_go", "expected_protected", "expected_unprotected"),
    [
        (
            "gin_group_and_helper_guard",
            "module example.com/ginapp\n\ngo 1.22\n",
            """package main

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
)

type Auth struct{}

func (a *Auth) abort401(c *gin.Context) {
\tc.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
}

func (a *Auth) RequireClient(c *gin.Context) {
\ttok := c.GetHeader("Authorization")
\tif tok == "" {
\t\ta.abort401(c)
\t\treturn
\t}
\tc.Next()
}

func Logger() gin.HandlerFunc {
\treturn func(c *gin.Context) {
\t\tc.Header("X-Req", "1")
\t\tc.Next()
\t}
}

func handler(c *gin.Context) {}

func main() {
\tr := gin.New()
\ta := &Auth{}
\tr.Use(Logger())
\tr.GET("/public", handler)
\tapi := r.Group("/api")
\tapi.Use(a.RequireClient)
\tapi.GET("/items", handler)
}
""",
            {"GET /api/items"},
            {"GET /public"},
        ),
        (
            "echo_group_guard_and_logger",
            "module example.com/echoapp\n\ngo 1.22\n",
            """package main

import (
\t"net/http"
\t"github.com/labstack/echo/v4"
)

func RequireSession(next echo.HandlerFunc) echo.HandlerFunc {
\treturn func(c echo.Context) error {
\t\tif _, err := c.Cookie("session"); err != nil {
\t\t\treturn c.Redirect(http.StatusFound, "/login")
\t\t}
\t\treturn next(c)
\t}
}

func CORS(next echo.HandlerFunc) echo.HandlerFunc {
\treturn func(c echo.Context) error {
\t\tc.Response().Header().Set("Access-Control-Allow-Origin", "*")
\t\treturn next(c)
\t}
}

func h(c echo.Context) error { return nil }

func main() {
\te := echo.New()
\te.Use(CORS)
\te.GET("/health", h)
\tg := e.Group("/admin", RequireSession)
\tg.GET("/users", h)
}
""",
            {"GET /admin/users"},
            {"GET /health"},
        ),
        (
            "chi_route_group_and_optional",
            "module example.com/chiapp\n\ngo 1.22\n",
            """package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

type API struct{}

func (a *API) userFromToken(r *http.Request) (string, bool) {
\treturn r.Header.Get("X-Token"), r.Header.Get("X-Token") != ""
}

func (a *API) Authenticate(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\t_, ok := a.userFromToken(r)
\t\tif !ok {
\t\t\thttp.Error(w, "Unauthorized", http.StatusUnauthorized)
\t\t\treturn
\t\t}
\t\tnext.ServeHTTP(w, r)
\t})
}

func RequestLogger(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tnext.ServeHTTP(w, r)
\t})
}

func h(w http.ResponseWriter, r *http.Request) {}

func main() {
\tr := chi.NewRouter()
\tapi := &API{}
\tr.Use(RequestLogger)
\tr.Get("/ping", h)
\tr.Group(func(sub chi.Router) {
\t\tsub.Use(api.Authenticate)
\t\tsub.Get("/me", h)
\t})
}
""",
            {"GET /me"},
            {"GET /ping"},
        ),
        (
            "fiber_group_guard_and_logger",
            "module example.com/fiberapp\n\ngo 1.22\n",
            """package main

import "github.com/gofiber/fiber/v2"

func RequireToken() fiber.Handler {
\treturn func(c *fiber.Ctx) error {
\t\ttok := c.Get("Authorization")
\t\tif tok == "" {
\t\t\treturn c.SendStatus(fiber.StatusUnauthorized)
\t\t}
\t\treturn c.Next()
\t}
}

func Logger() fiber.Handler {
\treturn func(c *fiber.Ctx) error {
\t\treturn c.Next()
\t}
}

func h(c *fiber.Ctx) error { return nil }

func main() {
\tapp := fiber.New()
\tapp.Use(Logger())
\tapp.Get("/public", h)
\tapi := app.Group("/api", RequireToken())
\tapi.Get("/secret", h)
}
""",
            {"GET /api/secret"},
            {"GET /public"},
        ),
        (
            "gorilla_mux_subrouter_guard",
            "module example.com/muxapp\n\ngo 1.22\n",
            """package main

import (
\t"net/http"
\t"github.com/gorilla/mux"
)

func RequireAPIKey(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tif r.Header.Get("X-API-Key") == "" {
\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)
\t\t\treturn
\t\t}
\t\tnext.ServeHTTP(w, r)
\t})
}

func CORS(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tw.Header().Set("Access-Control-Allow-Origin", "*")
\t\tnext.ServeHTTP(w, r)
\t})
}

func h(w http.ResponseWriter, r *http.Request) {}

func main() {
\tr := mux.NewRouter()
\tr.Use(CORS)
\tr.HandleFunc("/health", h).Methods("GET")
\tsub := r.PathPrefix("/v1").Subrouter()
\tsub.Use(RequireAPIKey)
\tsub.HandleFunc("/orders", h).Methods("GET")
}
""",
            {"GET /v1/orders"},
            {"GET /health"},
        ),
        (
            "net_http_wrapper_guard",
            "module example.com/stdapp\n\ngo 1.22\n",
            """package main

import "net/http"

func RequireAuth(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tif r.Header.Get("Authorization") == "" {
\t\t\thttp.Error(w, "unauthorized", http.StatusUnauthorized)
\t\t\treturn
\t\t}
\t\tnext.ServeHTTP(w, r)
\t})
}

func LogWrap(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tnext.ServeHTTP(w, r)
\t})
}

func h(w http.ResponseWriter, r *http.Request) {}

func main() {
\tmux := http.NewServeMux()
\tmux.Handle("/public", LogWrap(http.HandlerFunc(h)))
\tmux.Handle("/private", RequireAuth(http.HandlerFunc(h)))
}
""",
            {"ANY /private"},
            {"ANY /public"},
        ),
        (
            "pocketbase_group_and_helper_inherit",
            "module example.com/pbapp\n\ngo 1.23\n",
            """package main

import (
\t"github.com/pocketbase/pocketbase"
\t"github.com/pocketbase/pocketbase/apis"
\t"github.com/pocketbase/pocketbase/core"
\t"github.com/pocketbase/pocketbase/tools/router"
)

func CustomAuth(e *core.RequestEvent) error {
\tif e.Auth == nil {
\t\treturn e.UnauthorizedError("login required", nil)
\t}
\treturn e.Next()
}

func LogOnly(e *core.RequestEvent) error {
\treturn e.Next()
}

func registerSub(g *router.RouterGroup[*core.RequestEvent]) {
\tg.GET("/nested", func(e *core.RequestEvent) error { return nil })
}

func main() {
\tapp := pocketbase.New()
\tapp.OnServe().BindFunc(func(e *core.ServeEvent) error {
\t\te.Router.GET("/public", func(e *core.RequestEvent) error { return nil }).BindFunc(LogOnly)
\t\te.Router.GET("/custom", func(e *core.RequestEvent) error { return nil }).BindFunc(CustomAuth)
\t\tapi := e.Router.Group("/api")
\t\tapi.Bind(apis.RequireAuth())
\t\tregisterSub(api)
\t\treturn e.Next()
\t})
}
""",
            {"GET /custom", "GET /api/nested"},
            {"GET /public"},
        ),
    ],
)
def test_go_router_guard_propagation(
    tmp_path: Path,
    name: str,
    go_mod: str,
    main_go: str,
    expected_protected: set[str],
    expected_unprotected: set[str],
) -> None:
    """Verified login guards protect routes across Go routers; non-auth middleware does not."""
    by_route = _index_go(tmp_path, name, {"go.mod": go_mod, "main.go": main_go})
    for key in expected_protected:
        assert key in by_route, f"missing {key} in {sorted(by_route)}"
        assert by_route[key]["login_status"] == AUTH_STATUS_PROTECTED, key
    for key in expected_unprotected:
        assert key in by_route, f"missing {key} in {sorted(by_route)}"
        assert by_route[key]["login_status"] == AUTH_STATUS_NOT_DETERMINED, key
