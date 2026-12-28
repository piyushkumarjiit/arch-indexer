"""Tests for Go guard body reading across frameworks, methods, packages, and open traps."""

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


def _index_go(tmp_path: Path, name: str, files: dict[str, str]) -> dict[str, list[str]]:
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
    finally:
        store.close()
    out: dict[str, list[str]] = {}
    for ep in eps:
        out.setdefault(ep["route_or_trigger"], []).append(ep["login_status"])
    return out


def test_go_method_and_cross_package_guards(tmp_path: Path) -> None:
    """Guards that are struct methods or live in another package of the same module."""
    statuses = _index_go(
        tmp_path,
        "method_pkg",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "auth/guard.go": (
                "package auth\n"
                'import "net/http"\n'
                "func RequireLogin(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\tif r.Header.Get("Authorization") == "" {\n'
                '\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tnext.ServeHTTP(w, r)\n"
                "\t})\n"
                "}\n"
            ),
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/go-chi/chi/v5"\n'
                '\t"example.com/app/auth"\n'
                ")\n"
                "type Server struct{}\n"
                "func (s *Server) CheckAuth(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\tif r.Header.Get("Authorization") == "" {\n'
                "\t\t\tw.WriteHeader(http.StatusForbidden)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tnext.ServeHTTP(w, r)\n"
                "\t})\n"
                "}\n"
                "func list(w http.ResponseWriter, r *http.Request) {}\n"
                "func main() {\n"
                "\ts := &Server{}\n"
                "\tr := chi.NewRouter()\n"
                '\tr.With(s.CheckAuth).Get("/method", list)\n'
                '\tr.With(auth.RequireLogin).Get("/pkg", list)\n'
                "}\n"
            ),
        },
    )
    assert statuses["/method"] == [AUTH_STATUS_PROTECTED]
    assert statuses["/pkg"] == [AUTH_STATUS_PROTECTED]


def test_go_echo_guard_and_header_var_copy(tmp_path: Path) -> None:
    """Echo middleware and header copied to a local variable before checking."""
    statuses = _index_go(
        tmp_path,
        "echo_var",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/labstack/echo/v4"\n'
                ")\n"
                "func GuardVar() echo.MiddlewareFunc {\n"
                "\treturn func(next echo.HandlerFunc) echo.HandlerFunc {\n"
                "\t\treturn func(c echo.Context) error {\n"
                '\t\t\ttok := c.Request().Header.Get("Authorization")\n'
                '\t\t\tif tok == "" {\n'
                '\t\t\t\treturn echo.NewHTTPError(http.StatusUnauthorized, "no")\n'
                "\t\t\t}\n"
                "\t\t\treturn next(c)\n"
                "\t\t}\n"
                "\t}\n"
                "}\n"
                "func GuardInlineInit(next echo.HandlerFunc) echo.HandlerFunc {\n"
                "\treturn func(c echo.Context) error {\n"
                '\t\tif tok := c.Request().Header.Get("Authorization"); tok == "" {\n'
                "\t\t\treturn c.NoContent(http.StatusUnauthorized)\n"
                "\t\t}\n"
                "\t\treturn next(c)\n"
                "\t}\n"
                "}\n"
                "func list(c echo.Context) error { return nil }\n"
                "func main() {\n"
                "\te := echo.New()\n"
                '\tg := e.Group("/v1", GuardVar())\n'
                '\tg.GET("/items", list)\n'
                '\te.GET("/direct", list, GuardInlineInit)\n'
                "}\n"
            ),
        },
    )
    assert statuses["/v1/items"] == [AUTH_STATUS_PROTECTED]
    assert statuses["/direct"] == [AUTH_STATUS_PROTECTED]


def test_go_header_copied_to_variable_gin_and_chi(tmp_path: Path) -> None:
    """Gin and Chi guards that copy the Authorization header to a variable first."""
    statuses = _index_go(
        tmp_path,
        "hdr_var",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/gin-gonic/gin"\n'
                '\t"github.com/go-chi/chi/v5"\n'
                ")\n"
                "func GinVar() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\tvar h = c.GetHeader("Authorization")\n'
                '\t\tif h == "" {\n'
                "\t\t\tc.AbortWithStatusJSON(401, nil)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func ChiVar(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\th := r.Header.Get("Authorization")\n'
                "\t\tif len(h) == 0 {\n"
                '\t\t\thttp.Error(w, "no", 401)\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tnext.ServeHTTP(w, r)\n"
                "\t})\n"
                "}\n"
                "func listGin(c *gin.Context) {}\n"
                "func listChi(w http.ResponseWriter, r *http.Request) {}\n"
                "func main() {\n"
                "\tg := gin.Default()\n"
                "\tg.Use(GinVar())\n"
                '\tg.GET("/gin", listGin)\n'
                "\tc := chi.NewRouter()\n"
                "\tc.Use(ChiVar)\n"
                '\tc.Get("/chi", listChi)\n'
                "}\n"
            ),
        },
    )
    assert statuses["/gin"] == [AUTH_STATUS_PROTECTED]
    assert statuses["/chi"] == [AUTH_STATUS_PROTECTED]


def test_go_conditional_mount_keeps_prior_guards(tmp_path: Path) -> None:
    """A router attached under a condition still gets every guard placed on it before."""
    statuses = _index_go(
        tmp_path,
        "cond_mount",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/go-chi/chi/v5"\n'
                ")\n"
                "func LoggedIn(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\tif r.Header.Get("Authorization") == "" {\n'
                '\t\t\thttp.Error(w, "no", 401)\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tnext.ServeHTTP(w, r)\n"
                "\t})\n"
                "}\n"
                "func list(w http.ResponseWriter, r *http.Request) {}\n"
                "var enableAdmin bool\n"
                "func main() {\n"
                "\tr := chi.NewRouter()\n"
                "\tadmin := chi.NewRouter()\n"
                "\tadmin.Use(LoggedIn)\n"
                '\tadmin.Get("/users", list)\n'
                "\tif enableAdmin {\n"
                '\t\tr.Mount("/admin", admin)\n'
                "\t}\n"
                "}\n"
            ),
        },
    )
    assert statuses["/admin/users"] == [AUTH_STATUS_PROTECTED]


@pytest.mark.parametrize(
    ("case_name", "files", "route"),
    [
        (
            "missing-return-http",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "func BadGuard(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n\tr := chi.NewRouter()\n"
                    '\tr.Use(BadGuard)\n\tr.Get("/open", list)\n}\n'
                ),
            },
            "/open",
        ),
        (
            "missing-abort-gin",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/gin-gonic/gin"\n)\n'
                    "func BadGin() gin.HandlerFunc {\n"
                    "\treturn func(c *gin.Context) {\n"
                    '\t\tif c.GetHeader("Authorization") == "" {\n'
                    "\t\t\tc.JSON(http.StatusUnauthorized, nil)\n"
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tc.Next()\n"
                    "\t}\n"
                    "}\n"
                    "func list(c *gin.Context) {}\n"
                    "func main() {\n\tr := gin.Default()\n"
                    '\tr.Use(BadGin())\n\tr.GET("/open", list)\n}\n'
                ),
            },
            "/open",
        ),
        (
            "only-logged",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"log"\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "func LogOnly(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\tlog.Println("missing auth")\n'
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n\tr := chi.NewRouter()\n"
                    '\tr.Use(LogOnly)\n\tr.Get("/open", list)\n}\n'
                ),
            },
            "/open",
        ),
        (
            "skips-path-or-method",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "func SkipOptions(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Method == "OPTIONS" {\n'
                    "\t\t\tnext.ServeHTTP(w, r)\n"
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n\tr := chi.NewRouter()\n"
                    '\tr.Use(SkipOptions)\n\tr.Get("/open", list)\n}\n'
                ),
            },
            "/open",
        ),
        (
            "debug-flag-turns-off",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "var debugMode bool\n"
                    "func DebugGuard(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif !debugMode && r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n\tr := chi.NewRouter()\n"
                    '\tr.Use(DebugGuard)\n\tr.Get("/open", list)\n}\n'
                ),
            },
            "/open",
        ),
        (
            "never-attached",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    'func main() {\n\tr := chi.NewRouter()\n\tr.Get("/open", list)\n}\n'
                ),
            },
            "/open",
        ),
        (
            "sibling-group",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\tr := chi.NewRouter()\n"
                    "\tr.Group(func(priv chi.Router) {\n"
                    "\t\tpriv.Use(LoggedIn)\n"
                    '\t\tpriv.Get("/priv", list)\n'
                    "\t})\n"
                    "\tr.Group(func(pub chi.Router) {\n"
                    '\t\tpub.Get("/open", list)\n'
                    "\t})\n"
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "unread-middleware-fills-header",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "inject/inject.go": (
                    "package inject\n"
                    'import "net/http"\n'
                    "func FillHeader(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tr.Header.Set("Authorization", "Bearer dev")\n'
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                ),
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n'
                    '\t"github.com/go-chi/chi/v5"\n\t"example.com/app/inject"\n)\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\tr := chi.NewRouter()\n"
                    "\tr.Use(inject.FillHeader)\n"
                    "\tr.Use(LoggedIn)\n"
                    '\tr.Get("/open", list)\n'
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "package-var-not-cross-package-guard",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "auth/guard.go": (
                    "package auth\n"
                    'import "net/http"\n'
                    "func RequireLogin(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                ),
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "var RequireLogin = func(next http.Handler) http.Handler { return next }\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\tr := chi.NewRouter()\n"
                    "\tr.Use(RequireLogin)\n"
                    '\tr.Get("/open", list)\n'
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "local-var-shadows-imported-guard-pkg",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "auth/guard.go": (
                    "package auth\n"
                    'import "net/http"\n'
                    "func RequireLogin(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                ),
                "main.go": (
                    "package main\n"
                    "import (\n"
                    '\t"net/http"\n'
                    '\t"github.com/go-chi/chi/v5"\n'
                    '\t"example.com/app/auth"\n'
                    '\t"example.com/ext"\n'
                    ")\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\t_ = auth.RequireLogin\n"
                    "\tauth := ext.NewNoopAuth()\n"
                    "\tr := chi.NewRouter()\n"
                    "\tr.Use(auth.RequireLogin)\n"
                    '\tr.Get("/open", list)\n'
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "early-return-before-listen-and-serve",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import "net/http"\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\tmux := http.NewServeMux()\n"
                    '\tmux.HandleFunc("GET /open", list)\n'
                    "\tdevMode := true\n"
                    "\tif devMode {\n"
                    '\t\thttp.ListenAndServe(":8080", mux)\n'
                    "\t\treturn\n"
                    "\t}\n"
                    '\thttp.ListenAndServe(":8080", LoggedIn(mux))\n'
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "if-err-listen-and-serve-inside-closure",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import "net/http"\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\tmux := http.NewServeMux()\n"
                    '\tmux.HandleFunc("GET /open", list)\n'
                    "\t_ = func() {\n"
                    '\t\tif err := http.ListenAndServe(":8080", LoggedIn(mux)); err != nil {}\n'
                    "\t}\n"
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "go-unguarded-listen-before-wrapped",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import "net/http"\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\tmux := http.NewServeMux()\n"
                    '\tmux.HandleFunc("GET /open", list)\n'
                    '\tgo http.ListenAndServe(":8081", mux)\n'
                    '\thttp.ListenAndServe(":8080", LoggedIn(mux))\n'
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "wrapped-listen-before-go-unguarded",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import "net/http"\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\tmux := http.NewServeMux()\n"
                    '\tmux.HandleFunc("GET /open", list)\n'
                    '\thttp.ListenAndServe(":8080", LoggedIn(mux))\n'
                    '\tgo http.ListenAndServe(":8081", mux)\n'
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "if-unguarded-listen-no-return-before-wrapped",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"log"\n\t"net/http"\n)\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func main() {\n"
                    "\tmux := http.NewServeMux()\n"
                    '\tmux.HandleFunc("GET /open", list)\n'
                    "\tdevMode := true\n"
                    "\tif devMode {\n"
                    '\t\tlog.Fatal(http.ListenAndServe(":8080", mux))\n'
                    "\t}\n"
                    '\thttp.ListenAndServe(":8080", LoggedIn(mux))\n'
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "factory-two-returns-one-unguarded",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func newRouter(dev bool) chi.Router {\n"
                    "\tg := chi.NewRouter()\n"
                    "\tg.Use(LoggedIn)\n"
                    "\to := chi.NewRouter()\n"
                    "\tif dev {\n"
                    "\t\treturn o\n"
                    "\t}\n"
                    "\treturn g\n"
                    "}\n"
                    "func main() {\n"
                    "\tr := newRouter(true)\n"
                    '\tr.Get("/open", list)\n'
                    "}\n"
                ),
            },
            "/open",
        ),
        (
            "factory-with-branch-and-fresh-unguarded",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                    "func LoggedIn(next http.Handler) http.Handler {\n"
                    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                    '\t\tif r.Header.Get("Authorization") == "" {\n'
                    '\t\t\thttp.Error(w, "no", 401)\n'
                    "\t\t\treturn\n"
                    "\t\t}\n"
                    "\t\tnext.ServeHTTP(w, r)\n"
                    "\t})\n"
                    "}\n"
                    "func list(w http.ResponseWriter, r *http.Request) {}\n"
                    "func newRouter(dev bool) chi.Router {\n"
                    "\tr := chi.NewRouter()\n"
                    "\tif dev {\n"
                    "\t\treturn chi.NewRouter()\n"
                    "\t}\n"
                    "\treturn r.With(LoggedIn)\n"
                    "}\n"
                    "func main() {\n"
                    "\tr := newRouter(true)\n"
                    '\tr.Get("/open", list)\n'
                    "}\n"
                ),
            },
            "/open",
        ),
    ],
)
def test_go_open_shapes_never_protected(
    tmp_path: Path, case_name: str, files: dict[str, str], route: str
) -> None:
    """Every open shape must read as not_determined, never protected."""
    statuses = _index_go(tmp_path, case_name, files)
    assert statuses[route] == [AUTH_STATUS_NOT_DETERMINED]


def test_go_two_parents_only_one_guarded(tmp_path: Path) -> None:
    """Two parents mounting the same sub-router: only the guarded mount is protected."""
    statuses = _index_go(
        tmp_path,
        "two_parents",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                'import (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
                "func LoggedIn(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\tif r.Header.Get("Authorization") == "" {\n'
                '\t\t\thttp.Error(w, "no", 401)\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tnext.ServeHTTP(w, r)\n"
                "\t})\n"
                "}\n"
                "func list(w http.ResponseWriter, r *http.Request) {}\n"
                "func main() {\n"
                "\tsub := chi.NewRouter()\n"
                '\tsub.Get("/items", list)\n'
                "\tr := chi.NewRouter()\n"
                "\tr.Group(func(priv chi.Router) {\n"
                "\t\tpriv.Use(LoggedIn)\n"
                '\t\tpriv.Mount("/priv", sub)\n'
                "\t})\n"
                "\tr.Group(func(pub chi.Router) {\n"
                '\t\tpub.Mount("/pub", sub)\n'
                "\t})\n"
                "}\n"
            ),
        },
    )
    assert statuses["/priv/items"] == [AUTH_STATUS_PROTECTED]
    assert statuses["/pub/items"] == [AUTH_STATUS_NOT_DETERMINED]


def test_go_if_err_listen_and_serve_protects_top_level(tmp_path: Path) -> None:
    """Top-level `if err := http.ListenAndServe(..., LoggedIn(mux)); err != nil` protects mux."""
    statuses = _index_go(
        tmp_path,
        "if_err_listen",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                'import "net/http"\n'
                "func LoggedIn(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\tif r.Header.Get("Authorization") == "" {\n'
                '\t\t\thttp.Error(w, "no", 401)\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tnext.ServeHTTP(w, r)\n"
                "\t})\n"
                "}\n"
                "func list(w http.ResponseWriter, r *http.Request) {}\n"
                "func main() {\n"
                "\tmux := http.NewServeMux()\n"
                '\tmux.HandleFunc("GET /items", list)\n'
                '\tif err := http.ListenAndServe(":8080", LoggedIn(mux)); err != nil {}\n'
                "}\n"
            ),
        },
    )
    assert statuses["/items"] == [AUTH_STATUS_PROTECTED]


def test_go_net_http_handler_factory_preserved(tmp_path: Path) -> None:
    """`mux.HandleFunc("GET /items", makeHandler(db))` resolves to makeHandler."""
    repo = tmp_path / "factory"
    cache = tmp_path / "cache_factory"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        "package main\n"
        'import "net/http"\n'
        "func makeHandler(db any) http.HandlerFunc {\n"
        "\treturn func(w http.ResponseWriter, r *http.Request) {}\n"
        "}\n"
        "func main() {\n"
        "\tvar db any\n"
        "\tmux := http.NewServeMux()\n"
        '\tmux.HandleFunc("GET /items", makeHandler(db))\n'
        "}\n",
        encoding="utf-8",
    )
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        run_index(repo, cache_dir=cache, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache)
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
    finally:
        store.close()
    assert len(eps) == 1
    assert eps[0]["route_or_trigger"] == "/items"
    assert eps[0]["name"] == "makeHandler"


_LOGIN_PKG = (
    'package auth\n\nimport "net/http"\n\n'
    "func Login(next http.Handler) http.Handler {\n"
    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
    '\t\tif r.Header.Get("Authorization") == "" {\n'
    '\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n\t\t\treturn\n\t\t}\n'
    "\t\tnext.ServeHTTP(w, r)\n\t})\n}\n"
)
_LIST = "func list(w http.ResponseWriter, r *http.Request) {}\n"


def test_go_plain_server_keeps_router_guards(tmp_path: Path) -> None:
    """Serving a router directly does not undo the guards registered on it with ``Use``."""
    statuses = _index_go(
        tmp_path,
        "plain_server",
        {
            "go.mod": "module ex.com/a\n\ngo 1.22\n\nrequire github.com/go-chi/chi/v5 v5.0.0\n",
            "auth/a.go": _LOGIN_PKG,
            "api/api.go": (
                'package api\n\nimport (\n\t"net/http"\n\n\t"github.com/go-chi/chi/v5"\n)\n\n'
                'func Items(r chi.Router) { r.Get("/items", list) }\n\n' + _LIST
            ),
            "main.go": (
                'package main\n\nimport (\n\t"net/http"\n\n\t"ex.com/a/api"\n\t"ex.com/a/auth"\n'
                '\t"github.com/go-chi/chi/v5"\n)\n\n'
                "func main() {\n\tr := chi.NewRouter()\n\tr.Use(auth.Login)\n\tapi.Items(r)\n"
                '\thttp.ListenAndServe(":3000", r)\n}\n'
            ),
        },
    )
    assert statuses["/items"] == [AUTH_STATUS_PROTECTED]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ('\thttp.ListenAndServe(":80", auth.Login(mux))\n', AUTH_STATUS_PROTECTED),
        (
            '\tadd(mux)\n\thttp.ListenAndServe(":80", auth.Login(mux))\n',
            AUTH_STATUS_PROTECTED,
        ),
        (
            '\ts := &http.Server{Addr: ":81", Handler: mux}\n\tgo s.ListenAndServe()\n'
            '\thttp.ListenAndServe(":80", auth.Login(mux))\n',
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            '\tvar h http.Handler = mux\n\tgo http.ListenAndServe(":81", h)\n'
            '\thttp.ListenAndServe(":80", auth.Login(mux))\n',
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            '\tgo http.ListenAndServe(":80", auth.Login(mux))\n\thttp.ListenAndServe(":81", mux)\n',
            AUTH_STATUS_NOT_DETERMINED,
        ),
    ],
)
def test_go_server_wrapper_counts_only_for_its_sole_server(
    tmp_path: Path, body: str, expected: str
) -> None:
    """A login wrapped round the server is proof only if nothing else can serve the mux."""
    statuses = _index_go(
        tmp_path,
        "sole_server",
        {
            "go.mod": "module ex.com/a\n\ngo 1.22\n",
            "auth/a.go": _LOGIN_PKG,
            "main.go": (
                'package main\n\nimport (\n\t"net/http"\n\n\t"ex.com/a/auth"\n)\n\n' + _LIST + "\n"
                'func add(m *http.ServeMux) { m.HandleFunc("/there", list) }\n\n'
                'func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc("/here", list)\n'
                + body
                + "}\n"
            ),
        },
    )
    assert statuses["/here"] == [expected]


def test_go_bare_return_makes_router_factory_ambiguous(tmp_path: Path) -> None:
    """A bare return may hand back another router than the guarded one."""
    statuses = _index_go(
        tmp_path,
        "bare_return",
        {
            "go.mod": "module ex.com/a\n\ngo 1.22\n\nrequire github.com/go-chi/chi/v5 v5.0.0\n",
            "auth/a.go": _LOGIN_PKG,
            "main.go": (
                'package main\n\nimport (\n\t"net/http"\n\n\t"ex.com/a/auth"\n'
                '\t"github.com/go-chi/chi/v5"\n)\n\n' + _LIST + "\n"
                "func build(dev bool) (r chi.Router) {\n\tg := chi.NewRouter()\n"
                "\tg.Use(auth.Login)\n\tif dev {\n\t\tr = chi.NewRouter()\n\t\treturn\n\t}\n"
                "\treturn g\n}\n\n"
                'func main() {\n\tr := build(true)\n\tr.Get("/here", list)\n'
                '\thttp.ListenAndServe(":3000", r)\n}\n'
            ),
        },
    )
    assert statuses["/here"] == [AUTH_STATUS_NOT_DETERMINED]


@pytest.mark.parametrize(
    ("helper", "call"),
    [
        (
            "func logging(h http.Handler) http.Handler { return h }\n",
            '\tgo http.ListenAndServe(":81", logging(mux))\n',
        ),
        (
            'func admin(m *http.ServeMux) { go http.ListenAndServe(":81", m) }\n',
            "\tadmin(mux)\n",
        ),
    ],
)
def test_go_server_wrapper_is_no_proof_beside_a_second_server(
    tmp_path: Path, helper: str, call: str
) -> None:
    """A second server reached through a helper serves the same mux without the login."""
    statuses = _index_go(
        tmp_path,
        "second_server",
        {
            "go.mod": "module ex.com/a\n\ngo 1.22\n",
            "auth/a.go": _LOGIN_PKG,
            "main.go": (
                'package main\n\nimport (\n\t"net/http"\n\n\t"ex.com/a/auth"\n)\n\n'
                + _LIST
                + helper
                + "\nfunc main() {\n\tmux := http.NewServeMux()\n"
                + '\tmux.HandleFunc("/here", list)\n'
                + call
                + '\thttp.ListenAndServe(":80", auth.Login(mux))\n}\n'
            ),
        },
    )
    assert statuses["/here"] == [AUTH_STATUS_NOT_DETERMINED]
