# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for Go guard holes and false gin route detection."""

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


def _index_go_eps(tmp_path: Path, name: str, files: dict[str, str]) -> list[dict]:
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
        return eps
    finally:
        store.close()


def test_project_group_method_does_not_carry_guards(tmp_path: Path) -> None:
    """A project's own Group method that discards middleware must not mark routes protected."""
    eps = _index_go_eps(
        tmp_path,
        "project_group",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/gin-gonic/gin"\n'
                ")\n"
                "type MyRouter struct {\n"
                "\t*gin.Engine\n"
                "}\n"
                "func (m *MyRouter) Group(p string, h ...gin.HandlerFunc) *gin.RouterGroup {\n"
                "\treturn m.Engine.Group(p)\n"
                "}\n"
                "func RequireAuth() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\tif c.GetHeader("Authorization") == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func secret(c *gin.Context) {}\n"
                "type App struct {\n"
                "\tr *MyRouter\n"
                "}\n"
                "type SubRouter struct {\n"
                "\t*MyRouter\n"
                "}\n"
                "func main() {\n"
                "\tm := &MyRouter{Engine: gin.New()}\n"
                '\tg := m.Group("/api", RequireAuth())\n'
                '\tg.GET("/secret", secret)\n'
                '\tm.Group("/direct", RequireAuth()).GET("/direct-secret", secret)\n'
                '\tm.Group("/direct", RequireAuth()).Group("/v1").GET("/chained-secret", secret)\n'
                "\ta := &App{r: m}\n"
                '\tg2 := a.r.Group("/field", RequireAuth())\n'
                '\tg2.GET("/field-secret", secret)\n'
                "\tsr := &SubRouter{MyRouter: m}\n"
                '\tg3 := sr.Group("/embed", RequireAuth())\n'
                '\tg3.GET("/embed-secret", secret)\n'
                "}\n"
            ),
        },
    )
    assert len(eps) == 5
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert set(by_route) == {
        "/api/secret",
        "/direct/direct-secret",
        "/direct/v1/chained-secret",
        "/field/field-secret",
        "/embed/embed-secret",
    }
    for ep in eps:
        assert ep["login_status"] == AUTH_STATUS_NOT_DETERMINED
        assert ep["confidence"] == "partial"


@pytest.mark.parametrize(
    ("name", "code"),
    [
        (
            "gin_blank_call",
            (
                "package main\n"
                'import ("net/http"; "github.com/gin-gonic/gin")\n'
                "func verify(t string) (string, error) { return t, nil }\n"
                "func Guard() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\ttok := c.GetHeader("Authorization")\n'
                '\t\tif tok == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\t_, _ = verify(tok)\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                "\tr.Use(Guard())\n"
                '\tr.GET("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "gin_if_no_refusal",
            (
                "package main\n"
                'import ("log"; "net/http"; "github.com/gin-gonic/gin")\n'
                "func verify(t string) error { return nil }\n"
                "func Guard() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\ttok := c.GetHeader("Authorization")\n'
                '\t\tif tok == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tif err := verify(tok); err != nil {\n"
                "\t\t\tlog.Println(err)\n"
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                "\tr.Use(Guard())\n"
                '\tr.GET("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "gin_switch_no_refusal",
            (
                "package main\n"
                'import ("log"; "net/http"; "github.com/gin-gonic/gin")\n'
                "func verify(t string) bool { return false }\n"
                "func Guard() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\ttok := c.GetHeader("Authorization")\n'
                '\t\tif tok == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tswitch verify(tok) {\n"
                "\t\tcase false:\n"
                '\t\t\tlog.Println("bad")\n'
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                "\tr.Use(Guard())\n"
                '\tr.GET("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "net_http_ignored_check",
            (
                "package main\n"
                'import ("net/http"; "github.com/go-chi/chi/v5")\n'
                "func verify(t string) error { return nil }\n"
                "func Guard(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\ttok := r.Header.Get("Authorization")\n'
                '\t\tif tok == "" {\n'
                '\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\t_ = verify(tok)\n"
                "\t\tnext.ServeHTTP(w, r)\n"
                "\t})\n"
                "}\n"
                "func h(w http.ResponseWriter, r *http.Request) {}\n"
                "func main() {\n"
                "\tr := chi.NewRouter()\n"
                '\tr.With(Guard).Get("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "echo_ignored_check",
            (
                "package main\n"
                'import ("log"; "net/http"; "github.com/labstack/echo/v4")\n'
                "func verify(t string) error { return nil }\n"
                "func Guard(next echo.HandlerFunc) echo.HandlerFunc {\n"
                "\treturn func(c echo.Context) error {\n"
                '\t\ttok := c.Request().Header.Get("Authorization")\n'
                '\t\tif tok == "" {\n'
                '\t\t\treturn echo.NewHTTPError(http.StatusUnauthorized, "no")\n'
                "\t\t}\n"
                "\t\tif err := verify(tok); err != nil {\n"
                "\t\t\tlog.Println(err)\n"
                "\t\t}\n"
                "\t\treturn next(c)\n"
                "\t}\n"
                "}\n"
                "func h(c echo.Context) error { return nil }\n"
                "func main() {\n"
                "\te := echo.New()\n"
                "\te.Use(Guard)\n"
                '\te.GET("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "gin_else_if_no_refusal",
            (
                "package main\n"
                'import ("log"; "net/http"; "github.com/gin-gonic/gin")\n'
                "func verify(t string) error { return nil }\n"
                "func Guard() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\ttok := c.GetHeader("Authorization")\n'
                '\t\tif tok == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t} else if err := verify(tok); err != nil {\n"
                "\t\t\tlog.Println(err)\n"
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                "\tr.Use(Guard())\n"
                '\tr.GET("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "gin_else_blank_call",
            (
                "package main\n"
                'import ("net/http"; "github.com/gin-gonic/gin")\n'
                "func verify(t string) (string, error) { return t, nil }\n"
                "func Guard() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\ttok := c.GetHeader("Authorization")\n'
                '\t\tif tok == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t} else {\n"
                "\t\t\t_, _ = verify(tok)\n"
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                "\tr.Use(Guard())\n"
                '\tr.GET("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "gin_var_spec_multivar_blank",
            (
                "package main\n"
                'import ("net/http"; "github.com/gin-gonic/gin")\n'
                "func verify(t string) (string, error) { return t, nil }\n"
                "func Guard() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\ttok := c.GetHeader("Authorization")\n'
                '\t\tif tok == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tvar user, _ = verify(tok)\n"
                "\t\t_ = user\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                "\tr.Use(Guard())\n"
                '\tr.GET("/x", h)\n'
                "}\n"
            ),
        ),
    ],
)
def test_ignored_token_check_is_not_determined(tmp_path: Path, name: str, code: str) -> None:
    """Middleware that refuses missing header but ignores a failed check is not proven."""
    eps = _index_go_eps(
        tmp_path,
        name,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": code,
        },
    )
    assert len(eps) == 1
    assert eps[0]["login_status"] == AUTH_STATUS_NOT_DETERMINED


@pytest.mark.parametrize(
    ("name", "code"),
    [
        (
            "gin_double_refusal",
            (
                "package main\n"
                'import ("net/http"; "github.com/gin-gonic/gin")\n'
                "func verify(t string) (string, error) { return t, nil }\n"
                "func Guard() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\ttok := c.GetHeader("Authorization")\n'
                '\t\tif tok == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\t_, err := verify(tok)\n"
                "\t\tif err != nil {\n"
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                "\tr.Use(Guard())\n"
                '\tr.GET("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "net_http_double_refusal",
            (
                "package main\n"
                'import ("net/http"; "github.com/go-chi/chi/v5")\n'
                "func verify(t string) error { return nil }\n"
                "func Guard(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\ttok := r.Header.Get("Authorization")\n'
                '\t\tif tok == "" {\n'
                '\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tif err := verify(tok); err != nil {\n"
                '\t\t\thttp.Error(w, "bad", http.StatusUnauthorized)\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tnext.ServeHTTP(w, r)\n"
                "\t})\n"
                "}\n"
                "func h(w http.ResponseWriter, r *http.Request) {}\n"
                "func main() {\n"
                "\tr := chi.NewRouter()\n"
                '\tr.With(Guard).Get("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "echo_double_refusal",
            (
                "package main\n"
                'import ("net/http"; "github.com/labstack/echo/v4")\n'
                "func verify(t string) error { return nil }\n"
                "func Guard(next echo.HandlerFunc) echo.HandlerFunc {\n"
                "\treturn func(c echo.Context) error {\n"
                '\t\ttok := c.Request().Header.Get("Authorization")\n'
                '\t\tif tok == "" {\n'
                '\t\t\treturn echo.NewHTTPError(http.StatusUnauthorized, "no")\n'
                "\t\t}\n"
                "\t\tif err := verify(tok); err != nil {\n"
                '\t\t\treturn echo.NewHTTPError(http.StatusUnauthorized, "bad")\n'
                "\t\t}\n"
                "\t\treturn next(c)\n"
                "\t}\n"
                "}\n"
                "func h(c echo.Context) error { return nil }\n"
                "func main() {\n"
                "\te := echo.New()\n"
                "\te.Use(Guard)\n"
                '\te.GET("/x", h)\n'
                "}\n"
            ),
        ),
        (
            "gin_else_if_refusal",
            (
                "package main\n"
                'import ("net/http"; "github.com/gin-gonic/gin")\n'
                "func verify(t string) error { return nil }\n"
                "func Guard() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\ttok := c.GetHeader("Authorization")\n'
                '\t\tif tok == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t} else if err := verify(tok); err != nil {\n"
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                "\tr.Use(Guard())\n"
                '\tr.GET("/x", h)\n'
                "}\n"
            ),
        ),
    ],
)
def test_double_refusal_guard_stays_protected(tmp_path: Path, name: str, code: str) -> None:
    """Middleware that refuses both missing header and failed check stays protected."""
    eps = _index_go_eps(
        tmp_path,
        name,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": code,
        },
    )
    assert len(eps) == 1
    assert eps[0]["login_status"] == AUTH_STATUS_PROTECTED


def test_zap_any_beside_gin_route_is_not_a_route(tmp_path: Path) -> None:
    """Calls on imported packages like zap.Any must not be detected as gin routes."""
    eps = _index_go_eps(
        tmp_path,
        "zap_any",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"github.com/gin-gonic/gin"\n'
                '\t"go.uber.org/zap"\n'
                ")\n"
                "func ok(c *gin.Context) {\n"
                '\tzap.L().Info("msg", zap.Any("data", c.Request.URL.Path))\n'
                "}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                '\tr.GET("/ok", ok)\n'
                "}\n"
            ),
        },
    )
    routes = [(ep["method"], ep["route_or_trigger"]) for ep in eps]
    assert routes == [("GET", "/ok")]


@pytest.mark.parametrize(
    ("name", "files"),
    [
        (
            "zerolog_chained_any",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    "import (\n"
                    '\t"github.com/gin-gonic/gin"\n'
                    '\t"github.com/rs/zerolog/log"\n'
                    ")\n"
                    "func ok(c *gin.Context) {\n"
                    '\tlog.Info().Any("data", c.Request.URL.Path).Msg("hi")\n'
                    "}\n"
                    "func main() {\n"
                    "\tr := gin.New()\n"
                    '\tr.GET("/ok", ok)\n'
                    "}\n"
                ),
            },
        ),
        (
            "bare_any",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    "import (\n"
                    '\t"github.com/gin-gonic/gin"\n'
                    '\t. "go.uber.org/zap"\n'
                    ")\n"
                    "func ok(c *gin.Context) {\n"
                    '\t_ = Any("data", c.Request.URL.Path)\n'
                    "}\n"
                    "func main() {\n"
                    "\tr := gin.New()\n"
                    '\tr.GET("/ok", ok)\n'
                    "}\n"
                ),
            },
        ),
        (
            "gin_new_chained_get",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "main.go": (
                    "package main\n"
                    'import "github.com/gin-gonic/gin"\n'
                    "func ok(c *gin.Context) {}\n"
                    "func main() {\n"
                    '\tgin.New().GET("/ok", ok)\n'
                    "}\n"
                ),
            },
        ),
        (
            "own_module_factory_chained_get",
            {
                "go.mod": "module example.com/app\n\ngo 1.22\n",
                "routes/routes.go": (
                    "package routes\n"
                    "type Router struct{}\n"
                    "func NewRouter() *Router { return &Router{} }\n"
                    "func (r *Router) GET(p string, h any) {}\n"
                ),
                "main.go": (
                    "package main\n"
                    "import (\n"
                    '\t"example.com/app/routes"\n'
                    '\t"github.com/gin-gonic/gin"\n'
                    ")\n"
                    "func ok(c *gin.Context) {}\n"
                    "func main() {\n"
                    '\troutes.NewRouter().GET("/ok", ok)\n'
                    "}\n"
                ),
            },
        ),
    ],
)
def test_untyped_route_receiver_filtering(tmp_path: Path, name: str, files: dict[str, str]) -> None:
    """Chained external log builders and bare calls are ignored; router factories stay routes."""
    eps = _index_go_eps(tmp_path, name, files)
    routes = [(ep["method"], ep["route_or_trigger"]) for ep in eps]
    assert routes == [("GET", "/ok")]
    if name == "own_module_factory_chained_get":
        assert eps[0]["confidence"] == "exact"


def test_project_group_keeps_prefix_as_partial(tmp_path: Path) -> None:
    """A project's own Group drops guards but keeps its literal prefix, marked partial.

    The project method's body is not read, so the address cannot be claimed exact;
    a real gin Group beside it stays exact with its full path and its guard.
    """
    eps = _index_go_eps(
        tmp_path,
        "project_group_prefix",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/gin-gonic/gin"\n'
                ")\n"
                "type MyRouter struct {\n"
                "\t*gin.Engine\n"
                "}\n"
                "func (m *MyRouter) Group(p string, h ...gin.HandlerFunc) *gin.RouterGroup {\n"
                "\treturn m.Engine.Group(p)\n"
                "}\n"
                "func RequireAuth() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\tif c.GetHeader("Authorization") == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func leaky(c *gin.Context) {}\n"
                "func guarded(c *gin.Context) {}\n"
                "func main() {\n"
                "\te := gin.New()\n"
                "\tm := &MyRouter{Engine: e}\n"
                '\tg := m.Group("/api", RequireAuth())\n'
                '\tg.GET("/leaky", leaky)\n'
                '\treal := e.Group("/real", RequireAuth())\n'
                '\treal.GET("/guarded", guarded)\n'
                "}\n"
            ),
        },
    )
    by_handler = {ep["name"]: ep for ep in eps}
    assert set(by_handler) == {"leaky", "guarded"}
    leaky = by_handler["leaky"]
    assert leaky["confidence"] == "partial"
    assert leaky["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert leaky["route_or_trigger"] == "/api/leaky"
    real = by_handler["guarded"]
    assert real["confidence"] == "exact"
    assert real["route_or_trigger"] == "/real/guarded"
    assert real["login_status"] == AUTH_STATUS_PROTECTED
