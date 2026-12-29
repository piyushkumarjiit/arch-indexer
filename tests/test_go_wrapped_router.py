# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for wrapped/unknown Go routers, non-router calls, and leading-slash joining."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.core.auth_status import AUTH_STATUS_NOT_DETERMINED
from arch_indexer.plugins.go_plugin import GoPlugin


def _index_go(tmp_path: Path, name: str, files: dict[str, str]) -> list[dict]:
    repo = tmp_path / name
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    result = plugin.index_unit_tier2(units[0])
    assert result.success
    return [ep for ep in result.entrypoints if ep["kind"] == "http"]


def test_unknown_router_constructor_is_partial_without_guessing_prefix(tmp_path: Path) -> None:
    """Routes on an unknown router constructor stay partial and never guess its string as prefix."""
    eps = _index_go(
        tmp_path,
        "wrapped_router",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"github.com/gin-gonic/gin"\n'
                '\t"example.com/ext/router"\n'
                ")\n"
                "func UserModel(c *gin.Context) {}\n"
                "func main() {\n"
                '\tg1 := router.New("/demo/form")\n'
                '\tg1.GET("/userModel", "", UserModel)\n'
                "}\n"
            ),
        },
    )
    assert len(eps) == 1
    ep = eps[0]
    assert ep["method"] == "GET"
    assert ep["route_or_trigger"] == "/userModel"
    assert ep["confidence"] == "partial"
    assert ep["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_non_router_call_with_non_address_arg_is_not_a_route(tmp_path: Path) -> None:
    """Calls like ctx.Any("user", u) on a non-router value must not be emitted as routes."""
    eps = _index_go(
        tmp_path,
        "non_router_any",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"github.com/gin-gonic/gin"\n'
                '\t"go.uber.org/zap"\n'
                ")\n"
                "type AppCtx struct{}\n"
                "func handler(c *gin.Context, ctx *AppCtx, log *zap.Logger, u any) {\n"
                '\tc.Any("user", u)\n'
                '\tctx.Any("user", u)\n'
                '\tlog.Any("field", u)\n'
                "}\n"
                "func ok(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                '\tr.GET("/ok", ok)\n'
                "}\n"
            ),
        },
    )
    routes = [(ep["method"], ep["route_or_trigger"]) for ep in eps]
    assert routes == [("GET", "/ok")]


def test_registered_path_without_leading_slash_joined_with_one_slash(tmp_path: Path) -> None:
    """Paths without a leading slash are normalized/joined with exactly one slash."""
    eps = _index_go(
        tmp_path,
        "no_leading_slash",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"github.com/gin-gonic/gin"\n'
                '\t"example.com/ext/router"\n'
                ")\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                '\tr.GET("users", h)\n'
                '\tg := r.Group("/api")\n'
                '\tg.POST("items", h)\n'
                '\tw := router.New("/demo/table")\n'
                '\tw.POST("list", "", h)\n'
                "}\n"
            ),
        },
    )
    by_route = {(ep["method"], ep["route_or_trigger"]): ep for ep in eps}
    assert ("GET", "/users") in by_route
    assert ("POST", "/api/items") in by_route
    assert ("POST", "/list") in by_route
    assert by_route[("GET", "/users")]["confidence"] == "exact"
    assert by_route[("POST", "/api/items")]["confidence"] == "exact"
    assert by_route[("POST", "/list")]["confidence"] == "partial"


_NEIGHBOUR_CASES: list[tuple[str, str, str, str, str]] = [
    (
        "gin_default",
        '"github.com/gin-gonic/gin"',
        "gin.Default()",
        "*gin.Engine",
        "func h(c *gin.Context) {}\n",
    ),
    (
        "gin_new",
        '"github.com/gin-gonic/gin"',
        "gin.New()",
        "*gin.Engine",
        "func h(c *gin.Context) {}\n",
    ),
    (
        "echo",
        '"github.com/labstack/echo/v4"',
        "echo.New()",
        "*echo.Echo",
        "func h(c echo.Context) error { return nil }\n",
    ),
    (
        "chi",
        '"github.com/go-chi/chi/v5"\n\t"net/http"',
        "chi.NewRouter()",
        "*chi.Mux",
        "func h(w http.ResponseWriter, r *http.Request) {}\n",
    ),
    (
        "net_http",
        '"net/http"',
        "http.NewServeMux()",
        "*http.ServeMux",
        "func h(w http.ResponseWriter, r *http.Request) {}\n",
    ),
]


def _reg_stmt(fw: str, recv: str) -> str:
    if fw == "chi":
        return f'{recv}.Get("/ping", h)'
    if fw == "net_http":
        return f'{recv}.HandleFunc("/ping", h)'
    return f'{recv}.GET("/ping", h)'


@pytest.mark.parametrize(("fw", "imp", "ctor", "rtype", "handler"), _NEIGHBOUR_CASES)
@pytest.mark.parametrize("shape", ["same_func", "struct_field", "param"])
def test_honest_neighbour_routers_stay_exact(
    tmp_path: Path,
    fw: str,
    imp: str,
    ctor: str,
    rtype: str,
    handler: str,
    shape: str,
) -> None:
    """Standard Go routers in same func, traced struct field, and param remain exact."""
    if shape == "same_func":
        body = f"func main() {{\n\tr := {ctor}\n\t{_reg_stmt(fw, 'r')}\n}}\n"
    elif shape == "struct_field":
        body = (
            f"type App struct {{\n\tr {rtype}\n}}\n"
            f"func main() {{\n\tapp := &App{{r: {ctor}}}\n\t{_reg_stmt(fw, 'app.r')}\n}}\n"
        )
    else:
        body = (
            f"func register(r {rtype}) {{\n\t{_reg_stmt(fw, 'r')}\n}}\n"
            f"func main() {{\n\tr := {ctor}\n\tregister(r)\n}}\n"
        )
    eps = _index_go(
        tmp_path,
        f"{fw}_{shape}",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": f"package main\nimport (\n\t{imp}\n)\n{handler}{body}",
        },
    )
    assert len(eps) == 1
    assert eps[0]["route_or_trigger"] == "/ping"
    assert eps[0]["confidence"] == "exact"


@pytest.mark.parametrize(
    ("shape", "body"),
    [
        (
            "typed_param",
            'func reg(g *router.Group) {\n\tg.GET("list", h)\n}\nfunc main() {}\n',
        ),
        (
            "internal_factory",
            "func mk() *router.Group { return nil }\n"
            "func main() {\n"
            "\tg := mk()\n"
            '\tg.GET("list", h)\n'
            "}\n",
        ),
        (
            "var_decl",
            'func main() {\n\tvar g *router.Group\n\tg.GET("list", h)\n}\n',
        ),
    ],
)
def test_wrapped_router_slashless_routes_stay_partial(
    tmp_path: Path,
    shape: str,
    body: str,
) -> None:
    """Slashless routes on typed-param, factory and var-decl wrapped routers stay partial."""
    eps = _index_go(
        tmp_path,
        f"wrapped_{shape}",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"github.com/gin-gonic/gin"\n'
                '\t"example.com/ext/router"\n'
                ")\n"
                "func h(c *gin.Context) {}\n"
                f"{body}"
            ),
        },
    )
    assert len(eps) == 1
    assert eps[0]["method"] == "GET"
    assert eps[0]["route_or_trigger"] == "/list"
    assert eps[0]["confidence"] == "partial"


def test_proven_non_router_with_handler_arg_is_still_ignored(tmp_path: Path) -> None:
    """Proven non-routers (logger packages, empty internal structs) do not emit slashless calls."""
    eps = _index_go(
        tmp_path,
        "proven_non_router",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"github.com/gin-gonic/gin"\n'
                '\t"go.uber.org/zap"\n'
                ")\n"
                "type AppCtx struct{}\n"
                "func h(c *gin.Context) {}\n"
                "func f(ctx *AppCtx, log *zap.Logger) {\n"
                '\tctx.Any("user", h)\n'
                '\tlog.Any("field", h)\n'
                "}\n"
                "func main() {\n"
                "\tr := gin.New()\n"
                '\tr.GET("/ok", h)\n'
                "}\n"
            ),
        },
    )
    assert [(ep["method"], ep["route_or_trigger"]) for ep in eps] == [("GET", "/ok")]


def test_internal_group_factory_and_embedded_group_wrapper_are_partial(tmp_path: Path) -> None:
    """Zero-arg group factories and untraced embedded-group wrappers never report exact."""
    eps = _index_go(
        tmp_path,
        "group_factory_partial",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                'import "github.com/gin-gonic/gin"\n'
                "var engine = gin.New()\n"
                'func api() *gin.RouterGroup { return engine.Group("/api") }\n'
                "func newRoot() *gin.Engine { return gin.New() }\n"
                "type Group struct{ *gin.RouterGroup }\n"
                "func newGroup(r *gin.Engine, p string) *Group { return &Group{r.Group(p)} }\n"
                "func h(c *gin.Context) {}\n"
                "func main() {\n"
                '\tapi().GET("/users", h)\n'
                '\tnewRoot().GET("/health", h)\n'
                '\tg := newGroup(engine, "/admin")\n'
                '\tg.GET("/items", h)\n'
                "}\n"
            ),
        },
    )
    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/users"]["confidence"] == "partial"
    assert by_route["/items"]["confidence"] == "partial"
    assert by_route["/health"]["confidence"] == "exact"


def test_own_zero_arg_factory_wrapping_a_router_field_is_partial(tmp_path: Path) -> None:
    """A project factory whose struct holds a router field may carry a lost prefix: partial."""
    eps = _index_go(
        tmp_path,
        "own_factory_router_field",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "routes/routes.go": (
                "package routes\n"
                'import "github.com/gin-gonic/gin"\n'
                "type Router struct{ g *gin.RouterGroup }\n"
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
    )
    assert [(ep["method"], ep["route_or_trigger"]) for ep in eps] == [("GET", "/ok")]
    assert eps[0]["confidence"] == "partial"


@pytest.mark.parametrize(
    ("name", "code"),
    [
        (
            "chi_router_factory",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func NewRouter(cfg string) chi.Router {\n\tr := chi.NewRouter()\n"
            '\tr.Get("/in", h)\n\treturn r\n}\n'
            'func main() {\n\tr := NewRouter("cfg")\n\tr.Get("/x", h)\n}\n',
        ),
        (
            "chi_router_factory_chained",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func NewRouter() chi.Router {\n\tr := chi.NewRouter()\n\treturn r\n}\n"
            'func main() {\n\tNewRouter().Get("/x", h)\n}\n',
        ),
        (
            "mux_router_factory",
            'package main\nimport (\n\t"net/http"\n\t"github.com/gorilla/mux"\n)\n'
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func NewRouter(s string) *mux.Router {\n\treturn mux.NewRouter()\n}\n"
            'func main() {\n\tr := NewRouter("a")\n\tr.HandleFunc("/x", h)\n}\n',
        ),
        (
            "gin_irouter_factory",
            'package main\nimport "github.com/gin-gonic/gin"\n'
            "func h(c *gin.Context) {}\n"
            "func NewR() gin.IRouter {\n\treturn gin.New()\n}\n"
            'func main() {\n\tr := NewR()\n\tr.GET("/x", h)\n}\n',
        ),
        (
            "chi_router_struct_field",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "type Server struct{ r chi.Router }\n"
            'func main() {\n\ts := &Server{r: chi.NewRouter()}\n\ts.r.Get("/x", h)\n}\n',
        ),
        (
            "chi_router_embedded",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "type App struct{ chi.Router }\n"
            'func main() {\n\ta := &App{chi.NewRouter()}\n\ta.Get("/x", h)\n}\n',
        ),
    ],
)
def test_traced_interface_and_root_router_factories_stay_exact(
    tmp_path: Path,
    name: str,
    code: str,
) -> None:
    """Factories and struct literals traced to a fresh root router stay exact."""
    eps = _index_go(
        tmp_path,
        name,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": code,
        },
    )
    assert eps
    assert all(ep["confidence"] == "exact" for ep in eps)


def test_mounted_fresh_root_factory_and_struct_field_never_emit_unprefixed_exact(
    tmp_path: Path,
) -> None:
    """Fresh routers that are mounted under a prefix never report unprefixed routes as exact."""
    sub_eps = _index_go(
        tmp_path,
        "mounted_fresh_factory",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/go-chi/chi/v5"\n'
                ")\n"
                "var root = chi.NewRouter()\n"
                "func h(w http.ResponseWriter, r *http.Request) {}\n"
                "func sub() chi.Router {\n"
                "\tr := chi.NewRouter()\n"
                '\troot.Mount("/api", r)\n'
                "\treturn r\n"
                "}\n"
                'func main() {\n\tsub().Get("/x", h)\n}\n'
            ),
        },
    )
    assert len(sub_eps) == 1
    assert sub_eps[0]["confidence"] == "partial"

    field_eps = _index_go(
        tmp_path,
        "mounted_struct_field",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/go-chi/chi/v5"\n'
                ")\n"
                "type Server struct{ r chi.Router }\n"
                "var root = chi.NewRouter()\n"
                "func h(w http.ResponseWriter, r *http.Request) {}\n"
                "func main() {\n"
                "\ts := &Server{r: chi.NewRouter()}\n"
                '\troot.Mount("/api", s.r)\n'
                '\ts.r.Get("/x", h)\n'
                "}\n"
            ),
        },
    )
    assert len(field_eps) == 1
    assert field_eps[0]["route_or_trigger"] == "/api/x"


def test_own_zero_arg_factory_with_non_router_field_is_partial(tmp_path: Path) -> None:
    """A project router struct with any field (such as a string prefix) stays partial."""
    eps = _index_go(
        tmp_path,
        "own_factory_prefix_field",
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "routes/routes.go": (
                "package routes\n"
                "type Router struct{ prefix string }\n"
                'func NewRouter() *Router { return &Router{prefix: "/api"} }\n'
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
    )
    assert [(ep["method"], ep["route_or_trigger"]) for ep in eps] == [("GET", "/ok")]
    assert eps[0]["confidence"] == "partial"


@pytest.mark.parametrize(
    ("name", "code"),
    [
        (
            "returned_struct_field",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func New() *Server {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\treturn s\n}\n'
            'func main() {\n\ts := New()\n\troot.Mount("/api", s.r)\n}\n',
        ),
        (
            "returned_embedded_struct",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type App struct{ chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func New() *App {\n\ta := &App{chi.NewRouter()}\n\ta.Get("/x", h)\n\treturn a\n}\n'
            'func main() {\n\ta := New()\n\troot.Mount("/api", a)\n}\n',
        ),
        (
            "passed_as_arg",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func mountIt(s *Server) { root.Mount("/api", s.r) }\n'
            "func main() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\tmountIt(s)\n\ts.r.Get("/x", h)\n}\n',
        ),
        (
            "r7_map_store",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "var reg = map[string]*Server{}\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func build() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\treg["a"] = s\n}\n'
            'func main() {\n\tbuild()\n\troot.Mount("/api", reg["a"].r)\n}\n',
        ),
        (
            "r7_slice_store",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "var reg = make([]*Server, 1)\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func build() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\treg[0] = s\n}\n'
            'func main() {\n\tbuild()\n\troot.Mount("/api", reg[0].r)\n}\n',
        ),
        (
            "r7_pointer_deref_store",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func build(out *Server) {\n\ts := Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\t*out = s\n}\n'
            'func main() {\n\tvar s Server\n\tbuild(&s)\n\troot.Mount("/api", s.r)\n}\n',
        ),
        (
            "r7_channel_send",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "var ch = make(chan *Server, 1)\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func build() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\tch <- s\n}\n'
            'func main() {\n\tbuild()\n\ts := <-ch\n\troot.Mount("/api", s.r)\n}\n',
        ),
        (
            "local_alias_then_return",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func New() *Server {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\tt := s\n\treturn t\n}\n'
            'func main() {\n\ts := New()\n\troot.Mount("/api", s.r)\n}\n',
        ),
        (
            "return_router_field_directly",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "var reg = map[string]chi.Router{}\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func build() chi.Router {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\treturn s.r\n}\n'
            'func main() {\n\treg["a"] = build()\n\troot.Mount("/api", reg["a"])\n}\n',
        ),
        (
            "closure_capture",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func build() func() *Server {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\treturn func() *Server { return s }\n}\n'
            'func main() {\n\tfn := build()\n\troot.Mount("/api", fn().r)\n}\n',
        ),
        (
            "project_method_call_on_struct",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func (s *Server) attach() { root.Mount("/api", s.r) }\n'
            "func main() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\ts.attach()\n}\n',
        ),
        (
            "address_of_router_field",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func main() {\n\ts := &Server{r: chi.NewRouter()}\n\ts.r.Get("/x", h)\n'
            '\tp := &s.r\n\troot.Mount("/api", *p)\n}\n',
        ),
        (
            "concrete_root_field_in_escaping_struct",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r *chi.Mux }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func New() *Server {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\treturn s\n}\n'
            'func main() {\n\ts := New()\n\troot.Mount("/api", s.r)\n}\n',
        ),
        (
            "local_router_aliased_into_struct_then_mounted",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func main() {\n\tr := chi.NewRouter()\n\ts := &Server{r: r}\n"
            '\troot.Mount("/api", r)\n\ts.r.Get("/x", h)\n}\n',
        ),
        (
            "field_reassigned_after_construction",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func sub() chi.Router { g := chi.NewRouter(); root.Mount("/api", g); return g }\n'
            "func main() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r = sub()\n\ts.r.Get("/x", h)\n}\n',
        ),
        (
            "r8_inline_map_literal_key",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "var root = chi.NewRouter()\n"
            "var reg map[*Server]bool\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func build() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\treg = map[*Server]bool{s: true}\n}\n'
            'func main() {\n\tbuild()\n\tfor k := range reg {\n\t\troot.Mount("/api", k.r)\n\t}\n}\n',
        ),
        (
            "r8_named_map_literal_key",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "type Reg map[*Server]bool\n"
            "var root = chi.NewRouter()\n"
            "var reg Reg\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func build() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\treg = Reg{s: true}\n}\n'
            'func main() {\n\tbuild()\n\tfor k := range reg {\n\t\troot.Mount("/api", k.r)\n\t}\n}\n',
        ),
        (
            "r9_own_http_pkg_server_handler",
            'package main\nimport (\n\t"net/http"\n\t"example.com/app/http"\n'
            '\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func main() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\t_ = &http.Server{Handler: s.r}\n}\n',
        ),
        (
            "r9_method_value_passed_as_arg",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "func (s *Server) attach() {}\n"
            "func useFn(fn func()) {}\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func main() {\n\ts := &Server{r: chi.NewRouter()}\n"
            '\ts.r.Get("/x", h)\n\tuseFn(s.attach)\n}\n',
        ),
    ],
)
def test_escaping_struct_router_is_partial(
    tmp_path: Path,
    name: str,
    code: str,
) -> None:
    """Routers held in a struct with any non-harmless use stay partial."""
    eps = _index_go(
        tmp_path,
        name,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": code,
        },
    )
    assert [(ep["method"], ep["route_or_trigger"]) for ep in eps] == [("GET", "/x")]
    assert eps[0]["confidence"] == "partial"


@pytest.mark.parametrize(
    ("name", "code"),
    [
        (
            "struct_field_served_by_net_http",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r chi.Router }\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func main() {\n\ts := &Server{r: chi.NewRouter()}\n\ts.r.Get("/x", h)\n'
            '\thttp.ListenAndServe(":8080", s.r)\n}\n',
        ),
        (
            "embedded_struct_served_by_net_http",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type App struct{ chi.Router }\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            "func main() {\n\ta := &App{chi.NewRouter()}\n\ta.Get(\"/x\", h)\n"
            '\thttp.ListenAndServe(":8080", a)\n}\n',
        ),
        (
            "http_server_handler_field",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct{ r *chi.Mux }\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func main() {\n\ts := &Server{r: chi.NewRouter()}\n\ts.r.Get("/x", h)\n'
            '\tsrv := &http.Server{Addr: ":80", Handler: s.r}\n'
            "\tsrv.ListenAndServe()\n}\n",
        ),
        (
            "http_server_handler_embedded",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type App struct{ chi.Router }\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func main() {\n\ta := &App{chi.NewRouter()}\n\ta.Get("/x", h)\n'
            '\tsrv := &http.Server{Addr: ":80", Handler: a}\n'
            "\tsrv.ListenAndServe()\n}\n",
        ),
        (
            "non_router_declared_field_read",
            'package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n'
            "type Server struct {\n\tr    *chi.Mux\n\tname string\n}\n"
            "func h(w http.ResponseWriter, r *http.Request) {}\n"
            'func main() {\n\ts := &Server{r: chi.NewRouter()}\n\ts.r.Get("/x", h)\n'
            "\tprintln(s.name)\n}\n",
        ),
    ],
)
def test_harmless_struct_serve_stays_exact(tmp_path: Path, name: str, code: str) -> None:
    """Struct routers used only for route registration and net/http serving stay exact."""
    eps = _index_go(
        tmp_path,
        name,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": code,
        },
    )
    assert [(ep["method"], ep["route_or_trigger"]) for ep in eps] == [("GET", "/x")]
    assert eps[0]["confidence"] == "exact"
