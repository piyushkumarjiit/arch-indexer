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
