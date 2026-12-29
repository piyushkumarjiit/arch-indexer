# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go fluent gin chains, middleware variable aliases, and embedded routers."""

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

_GIN_PRELUDE = """package main
import (
\t"net/http"
\t"github.com/gin-gonic/gin"
)
func h(c *gin.Context) {}
func Noop() gin.HandlerFunc { return func(c *gin.Context) { c.Next() } }
func Guard() gin.HandlerFunc {
\treturn func(c *gin.Context) {
\t\tif c.GetHeader("Authorization") == "" {
\t\t\tc.AbortWithStatus(http.StatusUnauthorized)
\t\t\treturn
\t\t}
\t\tc.Next()
\t}
}
"""

_EMBED_SERVER = (
    "type Server struct { *gin.Engine }\n"
    "func NewServer() *Server { return &Server{Engine: gin.New()} }\n"
)


def _gin_main(body: str, extra: str = "") -> dict[str, str]:
    return {
        "go.mod": "module ex.com/a\n\ngo 1.22\n",
        "main.go": _GIN_PRELUDE + extra + "func main() {\n\tr := gin.New()\n" + body + "\n}\n",
    }


def _index_go_eps(tmp_path: Path, name: str, files: dict[str, str]) -> dict[str, list[str]]:
    repo = tmp_path / name
    cache = tmp_path / f"cache_{name}"
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        run_index(repo, cache_dir=cache, offline=True, tier2_only=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache)
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        by_route: dict[str, list[str]] = {}
        for ep in eps:
            by_route.setdefault(ep["route_or_trigger"], []).append(ep["login_status"])
        return by_route
    finally:
        store.close()


# Section 6 open twins (PR 2, PR 3, PR 4): none may come out protected.
_SECTION6_OPEN_CASES: list[tuple[str, dict[str, str], list[str]]] = [
    # PR 2: fluent gin chains
    (
        "s6_p2_route_guard_no_leak_next",
        _gin_main('r.GET("/x", Guard(), h).GET("/y", h)'),
        ["/y"],
    ),
    (
        "s6_p2_use_after_get",
        _gin_main('r.GET("/x", h).Use(Guard()).GET("/y", h)'),
        ["/x"],
    ),
    (
        "s6_p2_assigned_route_no_leak",
        _gin_main('g := r.GET("/x", Guard(), h)\ng.GET("/y", h)'),
        ["/y"],
    ),
    # PR 3: guard kept in a variable
    (
        "s6_p3_reassigned_in_if",
        _gin_main(
            'mw := Guard()\nif gin.Mode() == "release" {\n\tmw = Noop()\n}\nr.GET("/x", mw, h)'
        ),
        ["/x"],
    ),
    (
        "s6_p3_set_only_in_if",
        _gin_main(
            "var mw gin.HandlerFunc\n"
            'if gin.Mode() == "release" {\n\tmw = Guard()\n}\n'
            'r.GET("/x", mw, h)'
        ),
        ["/x"],
    ),
    (
        "s6_p3_shadowed_in_block",
        _gin_main('mw := Guard()\n{\n\tmw := Noop()\n\tr.GET("/x", mw, h)\n}\n_ = mw'),
        ["/x"],
    ),
    (
        "s6_p3_changed_via_addr",
        _gin_main(
            'mw := Guard()\nswap(&mw)\nr.GET("/x", mw, h)',
            "func swap(p *gin.HandlerFunc) { *p = Noop() }\n",
        ),
        ["/x"],
    ),
    (
        "s6_p3_changed_in_closure",
        _gin_main('mw := Guard()\nfn := func() { mw = Noop() }\nfn()\nr.GET("/x", mw, h)'),
        ["/x"],
    ),
    (
        "s6_p3_set_to_noop",
        _gin_main('mw := Noop()\nr.GET("/x", mw, h)'),
        ["/x"],
    ),
    # PR 4: embedded router
    (
        "s6_p4_own_use_noop",
        _gin_main(
            '_ = r\ns := NewServer()\ns.Use(Guard())\ns.GET("/x", h)',
            _EMBED_SERVER + "func (s *Server) Use(m ...gin.HandlerFunc) {}\n",
        ),
        ["/x"],
    ),
    (
        "s6_p4_own_group_drops_guards",
        _gin_main(
            '_ = r\ns := NewServer()\ng := s.Group("/a", Guard())\ng.GET("/x", h)',
            _EMBED_SERVER
            + "func (s *Server) Group(p string, m ...gin.HandlerFunc) *gin.RouterGroup {\n"
            + "\treturn s.Engine.Group(p)\n}\n",
        ),
        ["/a/x"],
    ),
    (
        "s6_p4_route_before_use",
        _gin_main(
            '_ = r\ns := NewServer()\ns.GET("/x", h)\ns.Use(Guard())',
            _EMBED_SERVER,
        ),
        ["/x"],
    ),
]


# 14 adversarial wiring cases from data/ai-acc-go-guards-neon/attacks/attack_wiring.py.
_ATTACK_WIRING_CASES: list[tuple[str, dict[str, str], list[str]]] = [
    # PR 2: fluent chains
    (
        "p2_01_handle_guard_no_leak",
        _gin_main('r.Handle("GET", "/x", Guard(), h).GET("/y", h)'),
        ["/y"],
    ),
    (
        "p2_02_any_guard_no_leak",
        _gin_main('r.Any("/x", Guard(), h).POST("/y", h)'),
        ["/y"],
    ),
    (
        "p2_03_static_chain_use_after",
        _gin_main('r.GET("/x", h).Static("/s", ".").Use(Guard()).GET("/y", h)'),
        ["/x"],
    ),
    (
        "p2_04_cond_use_in_chain",
        _gin_main(
            'g := r.Group("/a")\nif gin.Mode() == "release" { g.Use(Guard()) }\ng.GET("/x", h)'
        ),
        ["/a/x"],
    ),
    # PR 3: guard in variable (_go_mw_alias)
    (
        "p3_01_alias_paren_addr",
        _gin_main(
            'mw := Guard()\nswap(&(mw))\nr.GET("/x", mw, h)',
            "func swap(p *gin.HandlerFunc) { *p = Noop() }\n",
        ),
        ["/x"],
    ),
    (
        "p3_02_alias_space_addr",
        _gin_main(
            'mw := Guard()\nswap(& mw)\nr.GET("/x", mw, h)',
            "func swap(p *gin.HandlerFunc) { *p = Noop() }\n",
        ),
        ["/x"],
    ),
    (
        "p3_03_alias_goto_skips_assign",
        _gin_main('goto skip\nmw = Guard()\nskip:\nr.GET("/x", mw, h)', "var mw = Noop()\n"),
        ["/x"],
    ),
    (
        "p3_04_alias_select_receive",
        _gin_main(
            "ch := make(chan gin.HandlerFunc, 1)\nch <- Noop()\nmw := Guard()\n"
            'select {\ncase mw = <-ch:\ndefault:\n}\nr.GET("/x", mw, h)'
        ),
        ["/x"],
    ),
    (
        "p3_05_alias_type_switch_shadow",
        _gin_main(
            "mw := Guard()\nswitch mw := any(Noop()).(type) {\n"
            'case gin.HandlerFunc:\n\tr.GET("/x", mw, h)\n}\n_ = mw'
        ),
        ["/x"],
    ),
    (
        "p3_06_alias_local_shadows_guard_fn",
        _gin_main('Guard := Noop\nmw := Guard()\nr.GET("/x", mw, h)'),
        ["/x"],
    ),
    (
        "p3_07_alias_shadowed_by_uninit_var",
        _gin_main('mw := Guard()\n{\n\tvar mw gin.HandlerFunc\n\tr.GET("/x", mw, h)\n}\n_ = mw'),
        ["/x"],
    ),
    (
        "p3_08_alias_package_level_var",
        _gin_main(
            'mw = Guard()\nreset()\nr.GET("/x", mw, h)',
            "var mw = Noop()\nfunc reset() { mw = Noop() }\n",
        ),
        ["/x"],
    ),
    # PR 4: embedded router
    (
        "p4_01_embed_field_shadows_use",
        _gin_main(
            '_ = r\ns := NewServer()\ns.Use(Guard())\ns.GET("/x", h)',
            "type Server struct { *gin.Engine; Use func(...gin.HandlerFunc) }\n"
            "func NewServer() *Server {\n"
            "\treturn &Server{Engine: gin.New(), Use: func(...gin.HandlerFunc) {}}\n}\n",
        ),
        ["/x"],
    ),
    (
        "p4_02_embed_chi_overrides_with",
        {
            "go.mod": "module ex.com/a\n\ngo 1.22\n",
            "main.go": (
                "package main\n"
                'import ("net/http"; "github.com/go-chi/chi/v5")\n'
                "func h(w http.ResponseWriter, r *http.Request) {}\n"
                "func Guard(next http.Handler) http.Handler {\n"
                "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                '\t\tif r.Header.Get("Authorization") == "" {\n'
                "\t\t\tw.WriteHeader(401)\n\t\t\treturn\n\t\t}\n"
                "\t\tnext.ServeHTTP(w, r)\n\t})\n}\n"
                "type Server struct { *chi.Mux }\n"
                "func NewServer() *Server { return &Server{Mux: chi.NewRouter()} }\n"
                "func (s *Server) With(m ...func(http.Handler) http.Handler) chi.Router {\n"
                "\treturn s.Mux\n}\n"
                'func main() {\n\ts := NewServer()\n\ts.With(Guard).Get("/x", h)\n}\n'
            ),
        },
        ["/x"],
    ),
    (
        "p4_03_embed_cond_use",
        _gin_main(
            "_ = r\ns := NewServer()\n"
            'if gin.Mode() == "release" { s.Use(Guard()) }\n'
            's.GET("/x", h)',
            _EMBED_SERVER,
        ),
        ["/x"],
    ),
    (
        "p4_04_embed_overrides_get_drops_mw",
        _gin_main(
            '_ = r\ns := NewServer()\ns.GET("/x", Guard(), h)',
            _EMBED_SERVER
            + "func (s *Server) GET(p string, h ...gin.HandlerFunc) gin.IRoutes {\n"
            + "\treturn s.Engine.GET(p, h[len(h)-1])\n}\n",
        ),
        ["/x"],
    ),
    (
        "p4_05_embed_shadow_outer_router_call",
        _gin_main(
            (
                "_ = r\ns := gin.New()\ns.Use(Guard())\n"
                '{\n\ts := NewServer()\n\ts.GET("/x", h)\n}\n_ = s'
            ),
            _EMBED_SERVER,
        ),
        ["/x"],
    ),
    (
        "p4_06_embed_shadow_outer_router_lit",
        _gin_main(
            (
                "_ = r\ns := gin.New()\ns.Use(Guard())\n"
                '{\n\ts := &Server{Engine: gin.New()}\n\ts.GET("/x", h)\n}\n_ = s'
            ),
            _EMBED_SERVER,
        ),
        ["/x"],
    ),
    (
        "p4_07_embed_shadow_override_short_var",
        _gin_main(
            (
                "_ = r\ns := gin.New()\ns.Use(Guard())\n"
                '{\n\ts := NewServer()\n\ts.GET("/x", h)\n}\n_ = s'
            ),
            _EMBED_SERVER + "func (s *Server) Use(m ...gin.HandlerFunc) {}\n",
        ),
        ["/x"],
    ),
    (
        "p4_08_embed_shadow_override_var_spec",
        _gin_main(
            (
                "_ = r\ns := gin.New()\ns.Use(Guard())\n"
                '{\n\tvar s *Server\n\ts = NewServer()\n\ts.GET("/x", h)\n}\n_ = s'
            ),
            _EMBED_SERVER + "func (s *Server) Use(m ...gin.HandlerFunc) {}\n",
        ),
        ["/x"],
    ),
    (
        "p4_09_embed_shadow_override_param",
        _gin_main(
            (
                "_ = r\ns := gin.New()\ns.Use(Guard())\n"
                'fn := func(s *Server) {\n\ts.GET("/x", h)\n}\n_ = fn\n_ = s'
            ),
            _EMBED_SERVER + "func (s *Server) Use(m ...gin.HandlerFunc) {}\n",
        ),
        ["/x"],
    ),
]


@pytest.mark.parametrize(
    ("name", "files", "must_be_open"),
    _SECTION6_OPEN_CASES + _ATTACK_WIRING_CASES,
    ids=[c[0] for c in _SECTION6_OPEN_CASES + _ATTACK_WIRING_CASES],
)
def test_open_wiring_never_protected(
    tmp_path: Path, name: str, files: dict[str, str], must_be_open: list[str]
) -> None:
    """Open routes in adversarial and section-6 cases must never be marked protected."""
    by_route = _index_go_eps(tmp_path, name, files)
    for route in must_be_open:
        statuses = by_route.get(route, [])
        assert AUTH_STATUS_PROTECTED not in statuses, (
            f"{name}: open route {route} was marked protected ({statuses})"
        )
        if statuses:
            assert all(s == AUTH_STATUS_NOT_DETERMINED for s in statuses), (
                f"{name}: open route {route} unexpected statuses {statuses}"
            )


@pytest.mark.parametrize(
    ("name", "files", "expected_protected", "expected_open"),
    [
        (
            "pos_p2_fluent_chain_use_before_get",
            _gin_main('r.GET("/a", h).Use(Guard()).GET("/b", h)'),
            ["/b"],
            ["/a"],
        ),
        (
            "pos_p2_fluent_chain_route_guard_isolated",
            _gin_main('r.Group("/api").GET("/x", Guard(), h).POST("/y", h)'),
            ["/api/x"],
            ["/api/y"],
        ),
        (
            "pos_p3_alias_in_get_and_group",
            _gin_main(
                'mw := Guard()\nr.GET("/x", mw, h)\ng := r.Group("/api", mw)\ng.GET("/y", h)'
            ),
            ["/x", "/api/y"],
            [],
        ),
        (
            "pos_p3_alias_library_guard",
            _gin_main(
                'mw := gin.BasicAuth(gin.Accounts{"a": "b"})\n'
                'r.GET("/x", mw, h)\ng := r.Group("/api", mw)\ng.GET("/y", h)'
            ),
            ["/x", "/api/y"],
            [],
        ),
        (
            "pos_p4_embed_gin_engine_use",
            _gin_main(
                '_ = r\ns := NewServer()\ns.Use(Guard())\ns.GET("/x", h)',
                _EMBED_SERVER,
            ),
            ["/x"],
            [],
        ),
        (
            "pos_p4_embed_gin_engine_composite_lit",
            _gin_main(
                '_ = r\ns := &Server{Engine: gin.New()}\ns.Use(Guard())\ns.GET("/x", h)',
                _EMBED_SERVER,
            ),
            ["/x"],
            [],
        ),
        (
            "pos_p4_embed_gin_engine_method_recv",
            _gin_main(
                "_ = r",
                _EMBED_SERVER
                + 'func (s *Server) Setup() {\n\ts.Use(Guard())\n\ts.GET("/x", h)\n}\n',
            ),
            ["/x"],
            [],
        ),
        (
            "pos_p4_embed_gin_engine_fn_param",
            _gin_main(
                "_ = r",
                _EMBED_SERVER + 'func setup(s *Server) {\n\ts.Use(Guard())\n\ts.GET("/x", h)\n}\n',
            ),
            ["/x"],
            [],
        ),
        (
            "pos_p4_embed_gin_engine_var_decl",
            _gin_main(
                '_ = r\nvar s *Server\ns = NewServer()\ns.Use(Guard())\ns.GET("/x", h)',
                _EMBED_SERVER,
            ),
            ["/x"],
            [],
        ),
        (
            "pos_p2_group_and_unrelated_short_var_keep_guard",
            _gin_main(
                (
                    'r.Use(Guard())\nv1 := r.Group("/v1")\nv1.GET("/a", h)\n'
                    'err := run()\n_ = err\nr.GET("/b", h)'
                ),
                "func run() error { return nil }\n",
            ),
            ["/v1/a", "/b"],
            [],
        ),
        (
            "pos_p4_embed_gin_engine_group_chain",
            _gin_main(
                '_ = r\ns := NewServer()\ng := s.Group("/api").Use(Guard())\ng.GET("/x", h)',
                _EMBED_SERVER,
            ),
            ["/api/x"],
            [],
        ),
    ],
    ids=lambda x: x if isinstance(x, str) else "",
)
def test_recognised_router_shapes_protected(
    tmp_path: Path,
    name: str,
    files: dict[str, str],
    expected_protected: list[str],
    expected_open: list[str],
) -> None:
    """Routes behind a proven guard in fluent chains, aliases, or embedded gin are protected."""
    by_route = _index_go_eps(tmp_path, name, files)
    for route in expected_protected:
        assert by_route.get(route) == [AUTH_STATUS_PROTECTED], (
            f"{name}: expected {route} protected, got {by_route}"
        )
    for route in expected_open:
        assert by_route.get(route) == [AUTH_STATUS_NOT_DETERMINED], (
            f"{name}: expected {route} not_determined, got {by_route}"
        )
