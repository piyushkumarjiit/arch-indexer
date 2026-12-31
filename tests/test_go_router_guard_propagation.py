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


def test_fiber_no_prefix_leak_and_qualified_guard_matching(tmp_path: Path) -> None:
    """Fiber group guards must not leak by path prefix or unqualified short name."""
    by_route = _index_go(
        tmp_path,
        "fiber_isolation",
        {
            "go.mod": "module example.com/fiberiso\n\ngo 1.22\n",
            "pkgA/guard.go": """package pkgA

import "github.com/gofiber/fiber/v2"

func Auth() fiber.Handler {
\treturn func(c *fiber.Ctx) error {
\t\tif c.Get("Authorization") == "" {
\t\t\treturn c.SendStatus(fiber.StatusUnauthorized)
\t\t}
\t\treturn c.Next()
\t}
}
""",
            "pkgB/nop.go": """package pkgB

import "github.com/gofiber/fiber/v2"

func Auth() fiber.Handler {
\treturn func(c *fiber.Ctx) error {
\t\treturn c.Next()
\t}
}
""",
            "main.go": """package main

import (
\t"github.com/gofiber/fiber/v2"
\t"example.com/fiberiso/pkgA"
\t"example.com/fiberiso/pkgB"
)

func h(c *fiber.Ctx) error { return nil }

func main() {
\tapp := fiber.New()
\tapp.Post("/api/login", h)
\tapp.Get("/public", h)
\tapp.Get("/wrong-pkg", pkgB.Auth(), h)
\t_ = app.Group("/", pkgA.Auth())
\tapi := app.Group("/api", pkgA.Auth())
\tapi.Get("/users", h)
}
""",
        },
    )
    assert by_route["GET /api/users"]["login_status"] == AUTH_STATUS_PROTECTED
    assert by_route["POST /api/login"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["GET /public"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["GET /wrong-pkg"]["login_status"] == AUTH_STATUS_NOT_DETERMINED


def test_go_guard_rejects_passthrough_and_non_auth_bypasses(tmp_path: Path) -> None:
    """Non-aborting redirects, early returns, nested ifs, and non-auth hints stay open."""
    by_route = _index_go(
        tmp_path,
        "bypasses",
        {
            "go.mod": "module example.com/bypasses\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"net/url"
\t"strings"
\t"github.com/gin-gonic/gin"
\t"github.com/labstack/echo/v4"
)

var authEnabled = true

func GinRedirectNoAbort(c *gin.Context) {
\tif c.GetHeader("Authorization") == "" {
\t\tc.Redirect(http.StatusFound, "/login")
\t\treturn
\t}
\tc.Next()
}

func GinEarlyReturn(c *gin.Context) {
\tif !authEnabled {
\t\treturn
\t}
\tif c.GetHeader("Authorization") == "" {
\t\tc.AbortWithStatus(http.StatusUnauthorized)
\t\treturn
\t}
\tc.Next()
}

func GinIPAllowlist(c *gin.Context) {
\tif c.ClientIP() != "127.0.0.1" {
\t\tc.AbortWithStatus(http.StatusForbidden)
\t\treturn
\t}
\tc.Next()
}

func abort401(c *gin.Context) {
\tc.AbortWithStatus(http.StatusUnauthorized)
}

func GinNestedOptional(c *gin.Context) {
\th := c.GetHeader("Authorization")
\tif tok, ok := strings.CutPrefix(h, "Bearer "); ok {
\t\tif tok == "bad" {
\t\t\tabort401(c)
\t\t\treturn
\t\t}
\t}
\tc.Next()
}

func EchoNestedOptional(next echo.HandlerFunc) echo.HandlerFunc {
\treturn func(c echo.Context) error {
\t\th := c.Request().Header.Get("Authorization")
\t\tif tok, ok := strings.CutPrefix(h, "Bearer "); ok {
\t\t\tif tok == "bad" {
\t\t\t\treturn echo.NewHTTPError(http.StatusUnauthorized, "bad")
\t\t\t}
\t\t}
\t\treturn next(c)
\t}
}

func NetHTTPOptionalMetric(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\t_, _ = url.Parse(r.Referer())
\t\trecordMetric(r, http.StatusUnauthorized)
\t\tnext.ServeHTTP(w, r)
\t})
}

func recordMetric(r *http.Request, code int) {}
func ginH(c *gin.Context) {}
func echoH(c echo.Context) error { return nil }
func stdH(w http.ResponseWriter, r *http.Request) {}

func main() {
\tg := gin.New()
\tg.GET("/gin-redir", GinRedirectNoAbort, ginH)
\tg.GET("/gin-early", GinEarlyReturn, ginH)
\tg.GET("/gin-ip", GinIPAllowlist, ginH)
\tg.GET("/gin-nested", GinNestedOptional, ginH)

\te := echo.New()
\te.GET("/echo-nested", echoH, EchoNestedOptional)

\tmux := http.NewServeMux()
\tmux.Handle("/std-metric", NetHTTPOptionalMetric(http.HandlerFunc(stdH)))
}
""",
        },
    )
    for key in (
        "GET /gin-redir",
        "GET /gin-early",
        "GET /gin-ip",
        "GET /gin-nested",
        "GET /echo-nested",
        "ANY /std-metric",
    ):
        assert by_route[key]["login_status"] == AUTH_STATUS_NOT_DETERMINED, key


def test_fiber_config_disabling_hooks_and_branch_reassignment(tmp_path: Path) -> None:
    """Fiber New(Config{Next:...}) and branch/reassigned routers must not leak guards."""
    by_route = _index_go(
        tmp_path,
        "fiber_cfg_branch",
        {
            "go.mod": "module example.com/fibercfg\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"github.com/gofiber/fiber/v2"
\t"github.com/gofiber/fiber/v2/middleware/basicauth"
\t"github.com/gofiber/fiber/v2/middleware/keyauth"
)

var authEnabled = true

func RequireToken() fiber.Handler {
\treturn func(c *fiber.Ctx) error {
\t\tif c.Get("Authorization") == "" {
\t\t\treturn c.SendStatus(fiber.StatusUnauthorized)
\t\t}
\t\treturn c.Next()
\t}
}

func skipAll(c *fiber.Ctx) bool { return true }
func allowAnon(c *fiber.Ctx, err error) error { return c.Next() }
func h(c *fiber.Ctx) error { return nil }

func main() {
\tapp := fiber.New()
\tbadKey := app.Group("/bad-key", keyauth.New(keyauth.Config{ErrorHandler: allowAnon}))
\tbadKey.Get("/open1", h)

\tbadBasic := app.Group("/bad-basic", basicauth.New(basicauth.Config{Next: skipAll}))
\tbadBasic.Get("/open2", h)

\tokCfg := basicauth.Config{Users: map[string]string{"a": "b"}}
\t_ = okCfg
\tokBasic := app.Group("/ok-basic", basicauth.New(basicauth.Config{
\t\tUsers: map[string]string{"a": "b"},
\t}))
\tokBasic.Get("/closed", h)

\tif authEnabled {
\t\tapi := app.Group("/api", RequireToken())
\t\tapi.Get("/admin", h)
\t} else {
\t\tapi := app.Group("/api")
\t\tapi.Get("/public", h)
\t}

\tr := app.Group("/r", RequireToken())
\tr = fiber.New()
\tr.Get("/reassigned", h)
}
""",
        },
    )
    assert by_route["GET /ok-basic/closed"]["login_status"] == AUTH_STATUS_PROTECTED
    assert by_route["GET /api/admin"]["login_status"] == AUTH_STATUS_PROTECTED
    for key in (
        "GET /bad-key/open1",
        "GET /bad-basic/open2",
        "GET /api/public",
        "GET /reassigned",
    ):
        assert by_route[key]["login_status"] == AUTH_STATUS_NOT_DETERMINED, key


def test_net_http_helper_refusal_without_return_stays_open(tmp_path: Path) -> None:
    """Calling a refusal helper inside an if without return in net/http must not mark protected."""
    by_route = _index_go(
        tmp_path,
        "std_helper_no_ret",
        {
            "go.mod": "module example.com/stdnoret\n\ngo 1.22\n",
            "main.go": """package main

import "net/http"

func write401(w http.ResponseWriter) {
\thttp.Error(w, "unauthorized", http.StatusUnauthorized)
}

func MissingReturn(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tif r.Header.Get("Authorization") == "" {
\t\t\twrite401(w)
\t\t}
\t\tnext.ServeHTTP(w, r)
\t})
}

func h(w http.ResponseWriter, r *http.Request) {}

func main() {
\tmux := http.NewServeMux()
\tmux.Handle("/open", MissingReturn(http.HandlerFunc(h)))
}
""",
        },
    )
    assert by_route["ANY /open"]["login_status"] == AUTH_STATUS_NOT_DETERMINED


def test_proven_go_middleware_factories_with_positional_args(tmp_path: Path) -> None:
    """Non-config proven Go auth middleware factories with arguments remain protected."""
    by_route = _index_go(
        tmp_path,
        "proven_pos_args",
        {
            "go.mod": "module example.com/posargs\n\ngo 1.23\n",
            "main.go": """package main

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
\t"github.com/go-chi/chi/v5"
\t"github.com/go-chi/chi/v5/middleware"
\t"github.com/go-chi/jwtauth/v5"
\techojwt "github.com/labstack/echo-jwt/v4"
\t"github.com/labstack/echo/v4"
\t"github.com/pocketbase/pocketbase"
\t"github.com/pocketbase/pocketbase/apis"
\t"github.com/pocketbase/pocketbase/core"
)

func ginH(c *gin.Context) {}
func echoH(c echo.Context) error { return nil }
func chiH(w http.ResponseWriter, r *http.Request) {}

func main() {
\tg := gin.New()
\tg.Use(gin.BasicAuthForRealm(gin.Accounts{"u": "p"}, "realm"))
\tg.GET("/gin-basic", ginH)

\te := echo.New()
\te.Use(echojwt.JWT([]byte("secret")))
\te.GET("/echo-jwt", echoH)

\tr := chi.NewRouter()
\tr.Group(func(sub chi.Router) {
\t\tsub.Use(middleware.BasicAuth("realm", map[string]string{"u": "p"}))
\t\tsub.Get("/chi-basic", chiH)
\t})
\tr.Group(func(sub chi.Router) {
\t\tsub.Use(jwtauth.Authenticator(nil))
\t\tsub.Get("/chi-jwt", chiH)
\t})

\tpb := pocketbase.New()
\tpb.OnServe().BindFunc(func(e *core.ServeEvent) error {
\t\te.Router.GET("/pb-users", func(e *core.RequestEvent) error {
\t\t\treturn nil
\t\t}).Bind(apis.RequireAuth("users"))
\t\treturn e.Next()
\t})
}
""",
        },
    )
    for key in (
        "GET /gin-basic",
        "GET /echo-jwt",
        "GET /chi-basic",
        "GET /chi-jwt",
        "GET /pb-users",
    ):
        assert by_route[key]["login_status"] == AUTH_STATUS_PROTECTED, key


def test_fiber_conditional_outer_reassignment_and_goto_stay_open(tmp_path: Path) -> None:
    """Conditional reassignment of an outer router variable and goto functions stay open."""
    by_route = _index_go(
        tmp_path,
        "fiber_cond_reassign",
        {
            "go.mod": "module example.com/fibercond\n\ngo 1.22\n",
            "main.go": """package main

import "github.com/gofiber/fiber/v2"

var publicMode = true

func RequireToken() fiber.Handler {
\treturn func(c *fiber.Ctx) error {
\t\tif c.Get("Authorization") == "" {
\t\t\treturn c.SendStatus(fiber.StatusUnauthorized)
\t\t}
\t\treturn c.Next()
\t}
}

func h(c *fiber.Ctx) error { return nil }

func main() {
\tapp := fiber.New()
\tr := app.Group("/api", RequireToken())
\tif publicMode {
\t\tr = app.Group("/api")
\t}
\tr.Get("/data", h)
}
""",
        },
    )
    assert by_route["GET /api/data"]["login_status"] == AUTH_STATUS_NOT_DETERMINED


def test_go_guard_false_positive_bypasses_stay_open(tmp_path: Path) -> None:
    """Uncalled closures, loops, non-returning status calls, and else-only Gin
    refusals stay open.
    """
    by_route = _index_go(
        tmp_path,
        "guard_bypasses",
        {
            "go.mod": "module example.com/bypasses\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"strings"
\t"github.com/gin-gonic/gin"
\t"github.com/gofiber/fiber/v2"
\t"github.com/labstack/echo/v4"
\t"github.com/pocketbase/pocketbase"
\t"github.com/pocketbase/pocketbase/core"
)

func GinClosureBypass(c *gin.Context) {
\t_ = c.GetHeader("Authorization")
\tonFail := func() {
\t\tc.AbortWithStatus(http.StatusUnauthorized)
\t}
\t_ = onFail
\tc.Next()
}

func GinElseOnlyBypass(c *gin.Context) {
\tif c.Request.Method == "GET" {
\t} else {
\t\tc.AbortWithStatus(http.StatusUnauthorized)
\t\treturn
\t}
\t_ = c.GetHeader("Authorization")
}

func NetHTTPLoopBypass(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tfor _, tok := range strings.Fields(r.Header.Get("Authorization")) {
\t\t\tif tok == "banned" {
\t\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)
\t\t\t\treturn
\t\t\t}
\t\t}
\t\tnext.ServeHTTP(w, r)
\t})
}

func FiberNoReturnBypass(c *fiber.Ctx) error {
\tif c.Get("Authorization") == "" {
\t\tc.Status(fiber.StatusUnauthorized)
\t}
\treturn c.Next()
}

func EchoNoReturnBypass(next echo.HandlerFunc) echo.HandlerFunc {
\treturn func(c echo.Context) error {
\t\tif c.Request().Header.Get("Authorization") == "" {
\t\t\tc.NoContent(http.StatusUnauthorized)
\t\t}
\t\treturn next(c)
\t}
}

func PBNoReturnBypass(e *core.RequestEvent) error {
\tif e.Request.Header.Get("Authorization") == "" {
\t\te.UnauthorizedError("denied", nil)
\t}
\treturn e.Next()
}

func ginH(c *gin.Context) {}
func fiberH(c *fiber.Ctx) error { return nil }
func echoH(c echo.Context) error { return nil }
func httpH(w http.ResponseWriter, r *http.Request) {}

func main() {
\tg := gin.New()
\tg.Group("/gin-closure", GinClosureBypass).GET("/x", ginH)
\tg.Group("/gin-else", GinElseOnlyBypass).GET("/x", ginH)

\tmux := http.NewServeMux()
\tmux.Handle("/http-loop", NetHTTPLoopBypass(http.HandlerFunc(httpH)))

\tf := fiber.New()
\tf.Group("/fiber-noret", FiberNoReturnBypass).Get("/x", fiberH)

\te := echo.New()
\te.Group("/echo-noret", EchoNoReturnBypass).GET("/x", echoH)

\tpb := pocketbase.New()
\tpb.OnServe().BindFunc(func(se *core.ServeEvent) error {
\t\tse.Router.GET("/pb-noret", func(re *core.RequestEvent) error {
\t\t\treturn nil
\t\t}).BindFunc(PBNoReturnBypass)
\t\treturn se.Next()
\t})
}
""",
        },
    )
    for key in (
        "GET /gin-closure/x",
        "GET /gin-else/x",
        "ANY /http-loop",
        "GET /fiber-noret/x",
        "GET /echo-noret/x",
        "GET /pb-noret",
    ):
        assert by_route[key]["login_status"] == AUTH_STATUS_NOT_DETERMINED, key


def test_gin_redirect_with_abort_and_return_is_protected(tmp_path: Path) -> None:
    """Gin conditional c.Redirect paired with c.Abort() and return proves protection."""
    by_route = _index_go(
        tmp_path,
        "gin_redirect_abort",
        {
            "go.mod": "module example.com/ginredir\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
)

func RedirectThenAbort(c *gin.Context) {
\tif c.GetHeader("Authorization") == "" {
\t\tc.Redirect(http.StatusFound, "/login")
\t\tc.Abort()
\t\treturn
\t}
\tc.Next()
}

func AbortThenRedirect(c *gin.Context) {
\tif c.GetHeader("Authorization") == "" {
\t\tc.Abort()
\t\tc.Redirect(http.StatusFound, "/login")
\t\treturn
\t}
\tc.Next()
}

func ginH(c *gin.Context) {}

func main() {
\tg := gin.New()
\tg.Group("/a", RedirectThenAbort).GET("/x", ginH)
\tg.Group("/b", AbortThenRedirect).GET("/x", ginH)
}
""",
        },
    )
    assert by_route["GET /a/x"]["login_status"] == AUTH_STATUS_PROTECTED
    assert by_route["GET /b/x"]["login_status"] == AUTH_STATUS_PROTECTED


def test_fiber_bare_block_shadowing_and_expr_use_prefix_do_not_leak(tmp_path: Path) -> None:
    """Bare lexical blocks and slice/expr Fiber Use prefixes must not leak guards.

    Guards must not leak to public routes.
    """
    by_route = _index_go(
        tmp_path,
        "fiber_block_and_use_prefix",
        {
            "go.mod": "module example.com/fiberleak\n\ngo 1.22\n",
            "main.go": """package main

import "github.com/gofiber/fiber/v2"

func RequireToken() fiber.Handler {
\treturn func(c *fiber.Ctx) error {
\t\tif c.Get("Authorization") == "" {
\t\t\treturn c.SendStatus(fiber.StatusUnauthorized)
\t\t}
\t\treturn c.Next()
\t}
}

func h(c *fiber.Ctx) error { return nil }

func main() {
\tapp := fiber.New()
\tbase := "/api"
\tapp.Use([]string{"/api", "/admin"}, RequireToken())
\tapp.Use(base+"/v2", RequireToken())
\tapp.Use(base[:2], RequireToken())
\tapp.Get("/public", h)

\tr := app.Group("/pub")
\t{
\t\tr := app.Group("/admin", RequireToken())
\t\tr.Get("/secret", h)
\t}
\tr.Get("/open", h)

\tg := app.Group("/guarded", RequireToken())
\t{
\t\tg = app.Group("/reassigned")
\t}
\tg.Get("/after", h)
}
""",
        },
    )
    assert by_route["GET /public"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["GET /admin/secret"]["login_status"] == AUTH_STATUS_PROTECTED
    open_ep = by_route.get("GET /pub/open") or by_route["GET /admin/open"]
    assert open_ep["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["GET /reassigned/after"]["login_status"] == AUTH_STATUS_NOT_DETERMINED


def test_helper_with_unrelated_same_named_ctx_param_is_not_guard(tmp_path: Path) -> None:
    """Calling a helper with an unrelated param named c/w must not inherit caller HTTP ctx."""
    by_route = _index_go(
        tmp_path,
        "helper_param_collision",
        {
            "go.mod": "module example.com/helpercoll\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
)

type MetricClient struct{}

func (m *MetricClient) AbortWithStatus(code int) {}

func logMetric(c *MetricClient) {
\tc.AbortWithStatus(http.StatusUnauthorized)
}

func NotAGuard(c *gin.Context) {
\t_ = c.GetHeader("Authorization")
\tlogMetric(&MetricClient{})
\tc.Next()
}

func h(c *gin.Context) {}

func main() {
\tr := gin.New()
\tr.Use(NotAGuard)
\tr.GET("/open", h)
}
""",
        },
    )
    assert by_route["GET /open"]["login_status"] == AUTH_STATUS_NOT_DETERMINED


def test_fiber_cross_package_refusal_helper_is_protected(tmp_path: Path) -> None:
    """Cross-package Fiber refusal helpers must resolve via collect_own_guards_for_unit."""
    by_route = _index_go(
        tmp_path,
        "fiber_cross_pkg_helper",
        {
            "go.mod": "module example.com/fibercross\n\ngo 1.22\n",
            "auth/reject.go": """package auth

import "github.com/gofiber/fiber/v2"

func Reject401(c *fiber.Ctx) error {
\treturn c.SendStatus(fiber.StatusUnauthorized)
}
""",
            "mw/guard.go": """package mw

import (
\t"example.com/fibercross/auth"
\t"github.com/gofiber/fiber/v2"
)

func RequireToken() fiber.Handler {
\treturn func(c *fiber.Ctx) error {
\t\tif c.Get("Authorization") == "" {
\t\t\treturn auth.Reject401(c)
\t\t}
\t\treturn c.Next()
\t}
}
""",
            "main.go": """package main

import (
\t"example.com/fibercross/mw"
\t"github.com/gofiber/fiber/v2"
)

func h(c *fiber.Ctx) error { return nil }

func main() {
\tapp := fiber.New()
\tapp.Get("/public", h)
\tapi := app.Group("/api", mw.RequireToken())
\tapi.Get("/secret", h)
}
""",
        },
    )
    assert by_route["GET /public"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["GET /api/secret"]["login_status"] == AUTH_STATUS_PROTECTED


def test_gin_guard_early_return_after_aborting_helper_stays_protected(tmp_path: Path) -> None:
    """`if a.evaluateToken(c) { return }` is safe when the helper itself aborts the context.

    Mirrors gotify's RequireApplicationToken (pinned SHA f9b1bc65, auth/authentication.go):
    the helper either accepted the caller or already aborted, then the guard refuses.
    A plain non-aborting early return (`if !enabled { return }`) must still stay open.
    """
    by_route = _index_go(
        tmp_path,
        "gin_helper_return",
        {
            "go.mod": "module example.com/ginhelper\n\ngo 1.22\n",
            "main.go": """package main

import (
\t"errors"
\t"github.com/gin-gonic/gin"
)

type Auth struct{ enabled bool }

func (a *Auth) evaluateToken(ctx *gin.Context) bool {
\ttok := ctx.GetHeader("X-Gotify-Key")
\tif tok == "bad" {
\t\tctx.AbortWithError(403, errors.New("forbidden"))
\t\treturn true
\t}
\treturn tok == "good"
}

func (a *Auth) isEnabled(ctx *gin.Context) bool { return a.enabled }

func (a *Auth) abort401(ctx *gin.Context) {
\tctx.AbortWithError(401, errors.New("need token"))
}

func (a *Auth) RequireApplicationToken(ctx *gin.Context) {
\tif a.evaluateToken(ctx) {
\t\treturn
\t}
\ta.abort401(ctx)
}

func (a *Auth) SkipWhenDisabled(ctx *gin.Context) {
\tif a.isEnabled(ctx) {
\t\treturn
\t}
\tif ctx.GetHeader("Authorization") == "" {
\t\ta.abort401(ctx)
\t\treturn
\t}
\tctx.Next()
}

func h(c *gin.Context) {}

func main() {
\ta := &Auth{}
\tg := gin.New()
\tg.GET("/mcp", a.RequireApplicationToken, h)
\tg.GET("/skip", a.SkipWhenDisabled, h)
}
""",
        },
    )
    assert by_route["GET /mcp"]["login_status"] == AUTH_STATUS_PROTECTED
    assert by_route["GET /skip"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
