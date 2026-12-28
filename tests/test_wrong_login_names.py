"""Tests that Go and NestJS never judge login by name and readers trust auth_status."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.arch_map import build_arch_map
from arch_indexer.bench.score import _check_neg_controls, _score_login
from arch_indexer.checks.ai_audit import run_ai_audit
from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    resolve_route_auth_status,
)
from arch_indexer.core.mermaid_gen import _node_label
from arch_indexer.core.store import IndexStore
from arch_indexer.export_openapi import build_openapi_spec
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.inventory import build_inventory, format_inventory_text
from arch_indexer.plugins.scip_routes import _propagate_inherited_routes
from arch_indexer.query import query_entrypoints


def _index_repo(repo: Path, cache_dir: Path) -> tuple[IndexStore, dict[str, Any]]:
    run_index(repo, cache_dir=cache_dir, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    graph = build_graph(store, repo)
    return store, graph


def test_go_session_loader_and_verifier_without_authenticator(tmp_path: Path) -> None:
    """Go middleware names and token parsers without refusal must be not_determined."""
    repo = tmp_path / "go_auth"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/goauth\ngo 1.21\n", encoding="utf-8")
    (repo / "main.go").write_text(
        "package main\n"
        "import (\n"
        '    "net/http"\n'
        '    "github.com/go-chi/chi/v5"\n'
        '    "github.com/go-chi/jwtauth/v5"\n'
        ")\n"
        "func SessionLoader(next http.Handler) http.Handler {\n"
        "    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
        "        next.ServeHTTP(w, r)\n"
        "    })\n"
        "}\n"
        "func listPublic(w http.ResponseWriter, r *http.Request) {}\n"
        "func listVerifiedOnly(w http.ResponseWriter, r *http.Request) {}\n"
        "func listProtected(w http.ResponseWriter, r *http.Request) {}\n"
        "func main() {\n"
        '    tokenAuth := jwtauth.New("HS256", []byte("secret"), nil)\n'
        "    r := chi.NewRouter()\n"
        "    r.Group(func(r chi.Router) {\n"
        "        r.Use(SessionLoader)\n"
        '        r.Get("/session-open", listPublic)\n'
        "    })\n"
        "    r.Group(func(r chi.Router) {\n"
        "        r.Use(jwtauth.Verifier(tokenAuth))\n"
        '        r.Get("/verifier-only", listVerifiedOnly)\n'
        "    })\n"
        "    r.Group(func(r chi.Router) {\n"
        "        r.Use(jwtauth.Verifier(tokenAuth))\n"
        "        r.Use(jwtauth.Authenticator(tokenAuth))\n"
        '        r.Get("/jwt-protected", listProtected)\n'
        "    })\n"
        "}\n",
        encoding="utf-8",
    )

    store, graph = _index_repo(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        raw_rows = {
            r["route_or_trigger"]: dict(r)
            for r in store.conn.execute(
                "SELECT route_or_trigger, auth_status, auth_status_reason "
                "FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/session-open"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["/verifier-only"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["/jwt-protected"]["login_status"] == AUTH_STATUS_PROTECTED

    assert raw_rows["/session-open"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert raw_rows["/session-open"]["auth_status_reason"]
    assert raw_rows["/verifier-only"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert raw_rows["/verifier-only"]["auth_status_reason"]
    assert raw_rows["/jwt-protected"]["auth_status"] == AUTH_STATUS_PROTECTED


def test_go_gin_basic_auth_twin_vs_unproven_name(tmp_path: Path) -> None:
    """Gin BasicAuth (exact import path) stays protected; custom AuthRequired is not_determined."""
    repo = tmp_path / "gin_auth"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/ginauth\ngo 1.21\n", encoding="utf-8")
    (repo / "main.go").write_text(
        "package main\n"
        'import "github.com/gin-gonic/gin"\n'
        "func AuthRequired() gin.HandlerFunc { return func(c *gin.Context) { c.Next() } }\n"
        "func openHandler(c *gin.Context) {}\n"
        "func adminHandler(c *gin.Context) {}\n"
        "func main() {\n"
        "    r := gin.Default()\n"
        '    r.GET("/open-twin", AuthRequired(), openHandler)\n'
        '    r.GET("/basic-protected", gin.BasicAuth(gin.Accounts{"u": "p"}), adminHandler)\n'
        "}\n",
        encoding="utf-8",
    )

    store, _ = _index_repo(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/open-twin"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["/basic-protected"]["login_status"] == AUTH_STATUS_PROTECTED


def test_nestjs_throttler_swagger_custom_decorator_base_class_and_global_guard(
    tmp_path: Path,
) -> None:
    """NestJS must not treat ThrottlerGuard/ApiBearerAuth as login or unknown shapes as public."""
    repo = tmp_path / "nest_auth"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text(
        json.dumps({"name": "nest-auth", "dependencies": {"@nestjs/core": "^10.0.0"}}),
        encoding="utf-8",
    )
    (repo / "src" / "app.module.ts").write_text(
        "import { Module } from '@nestjs/common';\n@Module({})\nexport class AppModule {}\n",
        encoding="utf-8",
    )
    (repo / "src" / "cats.controller.ts").write_text(
        "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
        "import { AuthGuard } from '@nestjs/passport';\n"
        "import { ApiBearerAuth } from '@nestjs/swagger';\n"
        "import { ThrottlerGuard } from '@nestjs/throttler';\n"
        "\n"
        "@Controller('cats')\n"
        "export class CatsController {\n"
        "  @Get('throttled')\n"
        "  @UseGuards(ThrottlerGuard)\n"
        "  throttled() {}\n"
        "\n"
        "  @Get('swagger-only')\n"
        "  @ApiBearerAuth()\n"
        "  swaggerOnly() {}\n"
        "\n"
        "  @Get('custom-dec')\n"
        "  @Auth('admin')\n"
        "  customDec() {}\n"
        "\n"
        "  @Get('passport-protected')\n"
        "  @ApiBearerAuth()\n"
        "  @UseGuards(AuthGuard('jwt'))\n"
        "  passportProtected() {}\n"
        "\n"
        "  @Get('public-plain')\n"
        "  publicPlain() {}\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "base.controller.ts").write_text(
        "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
        "import { AuthGuard } from '@nestjs/passport';\n"
        "\n"
        "@UseGuards(AuthGuard('jwt'))\n"
        "export class BaseController {}\n"
        "\n"
        "@Controller('dogs')\n"
        "export class DogsController extends BaseController {\n"
        "  @Get('inherited')\n"
        "  inherited() {}\n"
        "\n"
        "  @Get('explicit-protected')\n"
        "  @UseGuards(AuthGuard('jwt'))\n"
        "  explicitProtected() {}\n"
        "}\n",
        encoding="utf-8",
    )

    store, _ = _index_repo(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/cats/throttled"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["/cats/swagger-only"]["login_status"] == AUTH_STATUS_PUBLIC
    assert by_route["/cats/custom-dec"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["/cats/passport-protected"]["login_status"] == AUTH_STATUS_PROTECTED
    assert by_route["/cats/public-plain"]["login_status"] == AUTH_STATUS_PUBLIC
    assert by_route["/dogs/inherited"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["/dogs/explicit-protected"]["login_status"] == AUTH_STATUS_PROTECTED


def test_nestjs_global_guard_twins(tmp_path: Path) -> None:
    """Global guard makes unguarded routes not_determined, while explicit Passport is protected."""
    repo = tmp_path / "nest_global"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text(
        json.dumps({"name": "nest-global", "dependencies": {"@nestjs/core": "^10.0.0"}}),
        encoding="utf-8",
    )
    (repo / "src" / "main.ts").write_text(
        "import { NestFactory } from '@nestjs/core';\n"
        "import { AppModule } from './app.module';\n"
        "async function bootstrap() {\n"
        "  const app = await NestFactory.create(AppModule);\n"
        "  app.useGlobalGuards(new MyGlobalGuard());\n"
        "}\n"
        "bootstrap();\n",
        encoding="utf-8",
    )
    (repo / "src" / "items.controller.ts").write_text(
        "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
        "import { AuthGuard } from '@nestjs/passport';\n"
        "\n"
        "@Controller('items')\n"
        "export class ItemsController {\n"
        "  @Get('open-or-global')\n"
        "  list() {}\n"
        "\n"
        "  @Get('explicit-protected')\n"
        "  @UseGuards(AuthGuard('jwt'))\n"
        "  secret() {}\n"
        "}\n",
        encoding="utf-8",
    )

    store, _ = _index_repo(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/items/open-or-global"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["/items/explicit-protected"]["login_status"] == AUTH_STATUS_PROTECTED


def test_resolve_route_auth_status_and_readers_trust_explicit_status(tmp_path: Path) -> None:
    """Explicit auth_status=not_determined must override non-empty auth_symbols_json."""
    row = {
        "auth_status": AUTH_STATUS_NOT_DETERMINED,
        "auth_symbols_json": '["ThrottlerGuard"]',
        "file_path": "src/app.controller.ts",
        "method": "POST",
        "route_or_trigger": "/items",
    }
    assert resolve_route_auth_status(row) == AUTH_STATUS_NOT_DETERMINED

    # Scorer _score_login must use resolved status and separate public vs not_determined.
    key_routes = [
        {"method": "GET", "path": "/a", "auth_level": "required"},
        {"method": "GET", "path": "/b", "auth_level": "required"},
        {"method": "GET", "path": "/c", "auth_level": "none"},
    ]
    emitted_routes = [
        {
            "method": "GET",
            "route_or_trigger": "/a",
            "auth_status": AUTH_STATUS_NOT_DETERMINED,
            "auth_symbols_json": '["SessionLoader"]',
        },
        {
            "method": "GET",
            "route_or_trigger": "/b",
            "auth_status": AUTH_STATUS_PUBLIC,
            "auth_symbols_json": "[]",
        },
        {
            "method": "GET",
            "route_or_trigger": "/c",
            "auth_status": AUTH_STATUS_NOT_DETERMINED,
            "auth_symbols_json": '["ThrottlerGuard"]',
        },
    ]
    pr, details = _score_login(key_routes, emitted_routes)
    assert pr["tp"] == 0
    assert pr["fp"] == 0
    assert pr["fn"] == 2
    assert details["missed_shown_public"] == 1
    assert details["missed_not_determined"] == 1
    assert details["public_shown_protected"] == 0

    # Negative-control check must not treat ThrottlerGuard with not_determined as protected.
    neg = _check_neg_controls(
        [{"id": "nc1", "kind": "not_unprotected_route", "method": "POST", "path": "/c"}],
        audit=None,
        emitted_routes=[
            {
                "method": "POST",
                "route_or_trigger": "/c",
                "file_path": "src/c.ts",
                "auth_status": AUTH_STATUS_NOT_DETERMINED,
                "auth_symbols_json": '["ThrottlerGuard"]',
            }
        ],
    )
    assert neg["not_tested_reasons"]["shown_protected"] == 0

    # Downstream readers (inventory, arch_map, openapi, ai_audit) on indexed NestJS throttler route.
    repo = tmp_path / "readers"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text(
        json.dumps({"name": "readers", "dependencies": {"@nestjs/core": "^10.0.0"}}),
        encoding="utf-8",
    )
    (repo / "src" / "items.controller.ts").write_text(
        "import { Controller, Get, Post, UseGuards } from '@nestjs/common';\n"
        "import { AuthGuard } from '@nestjs/passport';\n"
        "import { ThrottlerGuard } from '@nestjs/throttler';\n"
        "@Controller('items')\n"
        "export class ItemsController {\n"
        "  @Post()\n"
        "  @UseGuards(ThrottlerGuard)\n"
        "  create() {}\n"
        "  @Get('secret')\n"
        "  @UseGuards(AuthGuard('jwt'))\n"
        "  secret() {}\n"
        "}\n",
        encoding="utf-8",
    )
    store, graph = _index_repo(repo, tmp_path / "cache")
    try:
        inv = build_inventory(store.conn, graph)
        inv_text = format_inventory_text(inv)
        spec = build_openapi_spec(store.conn, graph)
        amap = build_arch_map(store.conn, repo_root=repo)
        audit = run_ai_audit(graph, repo, cache_dir=tmp_path / "cache")
    finally:
        store.close()

    by_inv = {item["route_or_trigger"]: item for item in inv["items"]}
    assert by_inv["/items"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_inv["/items"]["authenticated"] is False
    assert "auth=[not_determined]" in inv_text
    assert "[auth:ThrottlerGuard]" not in amap["map_text"]
    assert "[not_determined]" in amap["map_text"]
    op = spec["paths"]["/items"]["post"]
    assert op.get("x-arch-login-status") == AUTH_STATUS_NOT_DETERMINED
    assert "security" not in op
    assert len(audit["unprotected_mutating_routes"]) == 1

    graph_by_route = {
        n["metadata"]["route"]: n
        for n in graph["nodes"]
        if n.get("kind") == "entrypoint" and n.get("metadata", {}).get("route")
    }
    assert graph_by_route["/items"]["metadata"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert "auth" not in graph_by_route["/items"]["metadata"]
    assert graph_by_route["/items/secret"]["metadata"]["login_status"] == AUTH_STATUS_PROTECTED
    assert graph_by_route["/items/secret"]["metadata"].get("auth")

    assert "auth:" not in _node_label(
        {
            "id": "ep:POST:/items",
            "label": "POST /items",
            "metadata": {"auth": ["ThrottlerGuard"], "login_status": AUTH_STATUS_NOT_DETERMINED},
        }
    )
    assert "auth:" not in _node_label(
        {
            "id": "ep:GET:/docs",
            "label": "GET /docs",
            "metadata": {"auth": ["ApiBearerAuth"], "login_status": AUTH_STATUS_PUBLIC},
        }
    )
    assert "auth: AuthGuard" in _node_label(
        {
            "id": "ep:GET:/secret",
            "label": "GET /secret",
            "metadata": {"auth": ["AuthGuard"], "login_status": AUTH_STATUS_PROTECTED},
        }
    )


def test_scip_inherited_route_respects_explicit_auth_status_over_symbols() -> None:
    """SCIP inherited routes must keep explicit not_determined/public over auth_symbols."""
    entrypoints = [
        {
            "kind": "http",
            "name": "BaseCtrl.create",
            "method": "POST",
            "route_or_trigger": "/items",
            "file_path": "base.ts",
            "line": 10,
            "symbol_fqname": "base.BaseCtrl.create",
            "auth_symbols_json": '["ThrottlerGuard"]',
            "auth_status": AUTH_STATUS_NOT_DETERMINED,
            "auth_status_reason": AUTH_REASON_UNRESOLVED_GUARD,
        },
        {
            "kind": "http",
            "name": "ExistingChild.create",
            "method": "POST",
            "route_or_trigger": "/items",
            "file_path": "existing_child.ts",
            "line": 5,
            "symbol_fqname": "existing_child.ExistingChild.create",
            "auth_symbols_json": "[]",
            "auth_status": AUTH_STATUS_PUBLIC,
            "auth_status_reason": None,
        },
        {
            "kind": "http",
            "name": "BaseCtrl.docs",
            "method": "GET",
            "route_or_trigger": "/docs",
            "file_path": "base.ts",
            "line": 20,
            "symbol_fqname": "base.BaseCtrl.docs",
            "auth_symbols_json": '["ApiBearerAuth"]',
            "auth_status": AUTH_STATUS_PUBLIC,
            "auth_status_reason": None,
        },
        {
            "kind": "http",
            "name": "ExistingChild.docs",
            "method": "GET",
            "route_or_trigger": "/docs",
            "file_path": "existing_child.ts",
            "line": 15,
            "symbol_fqname": "existing_child.ExistingChild.docs",
            "auth_symbols_json": "[]",
            "auth_status": None,
            "auth_status_reason": None,
        },
    ]
    symbols = [
        {
            "fqname": "base.BaseCtrl.create",
            "name": "create",
            "kind": "method",
            "file_path": "base.ts",
            "start_line": 10,
            "end_line": 12,
            "start_col": 2,
        },
        {
            "fqname": "base.BaseCtrl.docs",
            "name": "docs",
            "kind": "method",
            "file_path": "base.ts",
            "start_line": 20,
            "end_line": 22,
            "start_col": 2,
        },
        {
            "fqname": "existing_child.ExistingChild.create",
            "name": "create",
            "kind": "method",
            "file_path": "existing_child.ts",
            "start_line": 5,
            "end_line": 7,
            "start_col": 2,
        },
        {
            "fqname": "existing_child.ExistingChild.docs",
            "name": "docs",
            "kind": "method",
            "file_path": "existing_child.ts",
            "start_line": 15,
            "end_line": 17,
            "start_col": 2,
        },
        {
            "fqname": "new_child.NewChild.create",
            "name": "create",
            "kind": "method",
            "file_path": "new_child.ts",
            "start_line": 5,
            "end_line": 7,
            "start_col": 2,
        },
        {
            "fqname": "new_child.NewChild.docs",
            "name": "docs",
            "kind": "method",
            "file_path": "new_child.ts",
            "start_line": 15,
            "end_line": 17,
            "start_col": 2,
        },
    ]
    relations = [
        {
            "source_fqname": "existing_child.ExistingChild",
            "target_fqname": "base.BaseCtrl",
            "kind": "extends",
            "file_path": "existing_child.ts",
            "line": 1,
        },
        {
            "source_fqname": "new_child.NewChild",
            "target_fqname": "base.BaseCtrl",
            "kind": "extends",
            "file_path": "new_child.ts",
            "line": 1,
        },
    ]

    result = _propagate_inherited_routes(entrypoints, symbols, relations)
    by_key = {(r["file_path"], r["route_or_trigger"]): r for r in result}

    assert by_key[("existing_child.ts", "/items")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert (
        by_key[("existing_child.ts", "/items")]["auth_status_reason"]
        == AUTH_REASON_UNRESOLVED_GUARD
    )
    assert by_key[("new_child.ts", "/items")]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert (
        by_key[("new_child.ts", "/items")]["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD
    )
    assert by_key[("existing_child.ts", "/docs")]["auth_status"] == AUTH_STATUS_PUBLIC
    assert by_key[("existing_child.ts", "/docs")]["auth_status_reason"] is None
    assert by_key[("new_child.ts", "/docs")]["auth_status"] == AUTH_STATUS_PUBLIC
    assert by_key[("new_child.ts", "/docs")]["auth_status_reason"] is None


def test_go_proven_middleware_with_non_matching_alias_and_helper(tmp_path: Path) -> None:
    """Proven Go middleware with a non-matching alias/name must stay protected with auth symbols."""
    repo = tmp_path / "echo_alias"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/echoalias\ngo 1.21\n", encoding="utf-8")
    (repo / "main.go").write_text(
        "package main\n"
        "import (\n"
        '    "github.com/labstack/echo/v4"\n'
        '    ej "github.com/labstack/echo-jwt/v4"\n'
        ")\n"
        "func handler(c echo.Context) error { return nil }\n"
        "func registerHelper(g *echo.Group, path string) {\n"
        "    g.Use(ej.WithConfig(ej.Config{}))\n"
        "    g.GET(path, handler)\n"
        "}\n"
        "func main() {\n"
        "    e := echo.New()\n"
        '    e.GET("/inline", handler, ej.WithConfig(ej.Config{}))\n'
        '    e.Group("/grp").Use(ej.WithConfig(ej.Config{})).GET("/chained", handler)\n'
        '    sub := e.Group("/sub")\n'
        "    sub.Use(ej.WithConfig(ej.Config{}))\n"
        '    sub.GET("/direct", handler)\n'
        '    registerHelper(e.Group("/hlp"), "/helper")\n'
        "}\n",
        encoding="utf-8",
    )

    store, graph = _index_repo(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        spec = build_openapi_spec(store.conn, graph)
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    for route in ("/inline", "/grp/chained", "/sub/direct", "/hlp/helper"):
        assert by_route[route]["login_status"] == AUTH_STATUS_PROTECTED, route
        assert "ej.WithConfig" in by_route[route]["auth_symbols"], route
        assert "security" in spec["paths"][route]["get"], route


def test_go_unaliased_echo_jwt_default_identifier(tmp_path: Path) -> None:
    """Unaliased github.com/labstack/echo-jwt/v4 resolves echojwt.* as protected."""
    repo = tmp_path / "echo_unaliased"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/echounaliased\ngo 1.21\n", encoding="utf-8")
    (repo / "main.go").write_text(
        "package main\n"
        "import (\n"
        '    "github.com/labstack/echo/v4"\n'
        '    "github.com/labstack/echo-jwt/v4"\n'
        ")\n"
        "func handler(c echo.Context) error { return nil }\n"
        "func registerHelper(g *echo.Group, path string) {\n"
        "    g.Use(echojwt.WithConfig(echojwt.Config{}))\n"
        "    g.GET(path, handler)\n"
        "}\n"
        "func main() {\n"
        "    e := echo.New()\n"
        '    sub := e.Group("/jwt")\n'
        '    sub.Use(echojwt.JWT([]byte("secret")))\n'
        '    sub.GET("/direct", handler)\n'
        '    registerHelper(e.Group("/hlp"), "/cfg")\n'
        "}\n",
        encoding="utf-8",
    )

    store, graph = _index_repo(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        spec = build_openapi_spec(store.conn, graph)
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/jwt/direct"]["login_status"] == AUTH_STATUS_PROTECTED
    assert "echojwt.JWT" in by_route["/jwt/direct"]["auth_symbols"]
    assert "security" in spec["paths"]["/jwt/direct"]["get"]
    assert by_route["/hlp/cfg"]["login_status"] == AUTH_STATUS_PROTECTED
    assert "echojwt.WithConfig" in by_route["/hlp/cfg"]["auth_symbols"]
    assert "security" in spec["paths"]["/hlp/cfg"]["get"]


def test_go_with_config_disabling_keys_and_non_literal_args(tmp_path: Path) -> None:
    """Go WithConfig calls are proven only for literal structs without disabling keys."""
    repo = tmp_path / "go_with_config"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/gowithcfg\ngo 1.21\n", encoding="utf-8")
    (repo / "main.go").write_text(
        "package main\n"
        "import (\n"
        '    "github.com/labstack/echo/v4"\n'
        '    "github.com/labstack/echo/v4/middleware"\n'
        '    "github.com/labstack/echo-jwt/v4"\n'
        ")\n"
        "func handler(c echo.Context) error { return nil }\n"
        "func registerHelper(g *echo.Group, path string) {\n"
        "    g.GET(path, handler)\n"
        "}\n"
        "func main() {\n"
        "    e := echo.New()\n"
        '    key := []byte("secret")\n'
        "    cfg := echojwt.Config{SigningKey: key}\n"
        '    e.Group("/skip").Use(\n'
        "        echojwt.WithConfig(echojwt.Config{\n"
        "            Skipper: func(c echo.Context) bool { return true },\n"
        "        }),\n"
        '    ).GET("/r", handler)\n'
        '    e.GET("/key-continue", handler, middleware.KeyAuthWithConfig(\n'
        "        middleware.KeyAuthConfig{ContinueOnIgnoredError: true},\n"
        "    ))\n"
        '    v := e.Group("/var")\n'
        "    v.Use(echojwt.WithConfig(cfg))\n"
        '    v.GET("/r", handler)\n'
        '    registerHelper(e.Group("/hlp-err").Use(\n'
        "        echojwt.WithConfig(echojwt.Config{ErrorHandler: nil}),\n"
        '    ), "/r")\n'
        '    ok := e.Group("/ok")\n'
        "    ok.Use(echojwt.WithConfig(echojwt.Config{SigningKey: key}))\n"
        '    ok.GET("/r", handler)\n'
        "}\n",
        encoding="utf-8",
    )

    store, _ = _index_repo(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        raw_rows = {
            r["route_or_trigger"]: dict(r)
            for r in store.conn.execute(
                "SELECT route_or_trigger, auth_status, auth_status_reason "
                "FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    for route in ("/skip/r", "/key-continue", "/var/r", "/hlp-err/r"):
        assert by_route[route]["login_status"] == AUTH_STATUS_NOT_DETERMINED, route
        assert raw_rows[route]["auth_status"] == AUTH_STATUS_NOT_DETERMINED, route
        assert raw_rows[route]["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD, route
    assert by_route["/ok/r"]["login_status"] == AUTH_STATUS_PROTECTED
    assert raw_rows["/ok/r"]["auth_status"] == AUTH_STATUS_PROTECTED
    assert raw_rows["/ok/r"]["auth_status_reason"] is None


def test_nestjs_passport_auth_guard_argument_validation(tmp_path: Path) -> None:
    """NestJS AuthGuard is proven only for non-anonymous string literal or array of literals."""
    repo = tmp_path / "nest_auth_guard_args"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text(
        json.dumps({"name": "nest-args", "dependencies": {"@nestjs/core": "^10.0.0"}}),
        encoding="utf-8",
    )
    (repo / "src" / "items.controller.ts").write_text(
        "import { Controller, Get, UseGuards } from '@nestjs/common';\n"
        "import { AuthGuard } from '@nestjs/passport';\n"
        "const someVariable = 'jwt';\n"
        "@Controller('items')\n"
        "export class ItemsController {\n"
        "  @Get('empty')\n"
        "  @UseGuards(AuthGuard())\n"
        "  empty() {}\n"
        "\n"
        "  @Get('var')\n"
        "  @UseGuards(AuthGuard(someVariable))\n"
        "  varGuard() {}\n"
        "\n"
        "  @Get('anon')\n"
        "  @UseGuards(AuthGuard('anonymous'))\n"
        "  anon() {}\n"
        "\n"
        "  @Get('mixed-anon')\n"
        "  @UseGuards(AuthGuard(['jwt', 'anonymous']))\n"
        "  mixedAnon() {}\n"
        "\n"
        "  @Get('jwt')\n"
        "  @UseGuards(AuthGuard('jwt'))\n"
        "  jwtOnly() {}\n"
        "\n"
        "  @Get('multi-lit')\n"
        "  @UseGuards(AuthGuard(['jwt', 'local']))\n"
        "  multiLit() {}\n"
        "}\n",
        encoding="utf-8",
    )

    store, _ = _index_repo(repo, tmp_path / "cache")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        raw_rows = {
            r["route_or_trigger"]: dict(r)
            for r in store.conn.execute(
                "SELECT route_or_trigger, auth_status, auth_status_reason "
                "FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    for route in ("/items/empty", "/items/var", "/items/anon", "/items/mixed-anon"):
        assert by_route[route]["login_status"] == AUTH_STATUS_NOT_DETERMINED, route
        assert raw_rows[route]["auth_status"] == AUTH_STATUS_NOT_DETERMINED, route
        assert raw_rows[route]["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD, route
    for route in ("/items/jwt", "/items/multi-lit"):
        assert by_route[route]["login_status"] == AUTH_STATUS_PROTECTED, route
        assert raw_rows[route]["auth_status"] == AUTH_STATUS_PROTECTED, route
        assert raw_rows[route]["auth_status_reason"] is None


def test_go_fiber_and_httprouter_packs_do_not_prove_login_by_name(tmp_path: Path) -> None:
    """Go fiber and httprouter packs emit not_determined; non-Go packs remain unchanged."""
    fiber_repo = tmp_path / "go_fiber"
    fiber_repo.mkdir()
    (fiber_repo / "go.mod").write_text(
        "module example.com/gofiber\ngo 1.21\nrequire github.com/gofiber/fiber/v2 v2.52.0\n",
        encoding="utf-8",
    )
    (fiber_repo / "main.go").write_text(
        "package main\n"
        'import "github.com/gofiber/fiber/v2"\n'
        "func authMiddleware(c *fiber.Ctx) error { return c.Next() }\n"
        "func listItems(c *fiber.Ctx) error { return nil }\n"
        "func main() {\n"
        "    app := fiber.New()\n"
        '    app.Post("/items", authMiddleware, listItems)\n'
        '    app.Get("/health", listItems)\n'
        "}\n",
        encoding="utf-8",
    )
    store, _ = _index_repo(fiber_repo, tmp_path / "cache_fiber")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        raw_rows = {
            r["route_or_trigger"]: dict(r)
            for r in store.conn.execute(
                "SELECT route_or_trigger, auth_status, auth_status_reason, auth_symbols_json "
                "FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/items"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert "authMiddleware" in by_route["/items"]["auth_symbols"]
    assert raw_rows["/items"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert raw_rows["/items"]["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD
    assert by_route["/health"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert raw_rows["/health"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert raw_rows["/health"]["auth_status_reason"] == AUTH_REASON_FRAMEWORK_NOT_READ

    hr_repo = tmp_path / "go_httprouter"
    hr_repo.mkdir()
    (hr_repo / "go.mod").write_text(
        "module example.com/gohr\ngo 1.21\nrequire github.com/julienschmidt/httprouter v1.3.0\n",
        encoding="utf-8",
    )
    (hr_repo / "main.go").write_text(
        "package main\n"
        "import (\n"
        '    "net/http"\n'
        '    "github.com/julienschmidt/httprouter"\n'
        ")\n"
        "func authMiddleware(h httprouter.Handle) httprouter.Handle { return h }\n"
        "func getUser(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {}\n"
        "func main() {\n"
        "    r := httprouter.New()\n"
        '    r.GET("/users", authMiddleware, getUser)\n'
        '    r.GET("/open", getUser)\n'
        "}\n",
        encoding="utf-8",
    )
    store, _ = _index_repo(hr_repo, tmp_path / "cache_hr")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
        raw_rows = {
            r["route_or_trigger"]: dict(r)
            for r in store.conn.execute(
                "SELECT route_or_trigger, auth_status, auth_status_reason "
                "FROM entrypoints WHERE kind = 'http'"
            ).fetchall()
        }
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/users"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert "authMiddleware" in by_route["/users"]["auth_symbols"]
    assert raw_rows["/users"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert raw_rows["/users"]["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD
    assert by_route["/open"]["login_status"] == AUTH_STATUS_NOT_DETERMINED
    assert raw_rows["/open"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert raw_rows["/open"]["auth_status_reason"] == AUTH_REASON_FRAMEWORK_NOT_READ

    poem_repo = tmp_path / "rust_poem"
    (poem_repo / "src").mkdir(parents=True)
    (poem_repo / "Cargo.toml").write_text(
        '[package]\nname = "poemapp"\nversion = "0.1.0"\n[dependencies]\npoem = "3"\n',
        encoding="utf-8",
    )
    (poem_repo / "src" / "main.rs").write_text(
        "use poem::{get, Route, EndpointExt};\n"
        "fn secret() {}\n"
        "fn main() {\n"
        '    let _app = Route::new().at("/secret", get(secret).with(auth_middleware));\n'
        "}\n",
        encoding="utf-8",
    )
    store, _ = _index_repo(poem_repo, tmp_path / "cache_poem")
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
    finally:
        store.close()

    by_route = {ep["route_or_trigger"]: ep for ep in eps}
    assert by_route["/secret"]["login_status"] == AUTH_STATUS_PROTECTED
