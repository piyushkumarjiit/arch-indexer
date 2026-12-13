# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for NestJS decorator-based HTTP routes and auth guard metadata."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.indexer import run_index
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.store import IndexStore


def _index_nestjs_files(tmp_path: Path) -> list[dict]:
    files = sorted(
        p for p in tmp_path.rglob("*") if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx"}
    )
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:nestjs",
        name="nestjs",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def test_nestjs_controller_string_path_and_method_decorator(tmp_path: Path) -> None:
    ctrl_dir = tmp_path / "src" / "articles"
    ctrl_dir.mkdir(parents=True)
    (ctrl_dir / "articles.controller.ts").write_text(
        "import { Controller, Get, Post, Put, Patch, Delete, All, Head, Options }"
        " from '@nestjs/common';\n"
        "\n"
        "@Controller('articles')\n"
        "export class ArticlesController {\n"
        "  @Get()\n"
        "  findAll() {}\n"
        "\n"
        "  @Post(':slug/comments')\n"
        "  createComment() {}\n"
        "\n"
        "  @Put(':slug')\n"
        "  replace() {}\n"
        "\n"
        "  @Patch(':slug')\n"
        "  update() {}\n"
        "\n"
        "  @Delete(':slug')\n"
        "  remove() {}\n"
        "\n"
        "  @All('catch')\n"
        "  catchAll() {}\n"
        "\n"
        "  @Head(':slug')\n"
        "  headOne() {}\n"
        "\n"
        "  @Options(':slug')\n"
        "  optionsOne() {}\n"
        "}\n"
    )

    routes = _index_nestjs_files(tmp_path)
    by_method = {r["method"]: r for r in routes}

    assert set(by_method) == {"GET", "POST", "PUT", "PATCH", "DELETE", "ALL", "HEAD", "OPTIONS"}
    assert by_method["GET"]["route_or_trigger"] == "/articles"
    assert by_method["POST"]["route_or_trigger"] == "/articles/:slug/comments"
    assert by_method["POST"]["symbol_fqname"] == (
        "src.articles.articles.controller.ArticlesController.createComment"
    )
    assert by_method["POST"]["name"] == "createComment"
    assert by_method["POST"]["file_path"] == "src/articles/articles.controller.ts"
    assert by_method["POST"]["line"] == 9
    assert by_method["PUT"]["route_or_trigger"] == "/articles/:slug"
    assert by_method["PATCH"]["route_or_trigger"] == "/articles/:slug"
    assert by_method["DELETE"]["route_or_trigger"] == "/articles/:slug"
    assert by_method["ALL"]["route_or_trigger"] == "/articles/catch"
    assert by_method["HEAD"]["route_or_trigger"] == "/articles/:slug"
    assert by_method["OPTIONS"]["route_or_trigger"] == "/articles/:slug"


def test_nestjs_object_controller_with_version_and_global_prefix(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "import { NestFactory } from '@nestjs/core';\n"
        "import { AppModule } from './app.module';\n"
        "\n"
        "async function bootstrap() {\n"
        "  const app = await NestFactory.create(AppModule);\n"
        "  app.setGlobalPrefix('api', { exclude: ['/'] });\n"
        "  app.enableVersioning({ type: VersioningType.URI });\n"
        "  await app.listen(3000);\n"
        "}\n"
        "bootstrap();\n"
    )

    home_dir = src_dir / "home"
    home_dir.mkdir()
    (home_dir / "home.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "\n"
        "@Controller()\n"
        "export class HomeController {\n"
        "  @Get()\n"
        "  appInfo() {}\n"
        "}\n"
    )

    auth_dir = src_dir / "auth"
    auth_dir.mkdir()
    (auth_dir / "auth.controller.ts").write_text(
        "import { Controller, Post } from '@nestjs/common';\n"
        "\n"
        "@Controller({ path: 'auth', version: '1' })\n"
        "export class AuthController {\n"
        "  @Post('email/login')\n"
        "  login() {}\n"
        "}\n"
    )

    routes = _index_nestjs_files(tmp_path)
    by_path = {(r["method"], r["route_or_trigger"]): r for r in routes}

    assert ("GET", "/") in by_path
    assert ("POST", "/api/v1/auth/email/login") in by_path
    assert by_path[("POST", "/api/v1/auth/email/login")]["symbol_fqname"] == (
        "src.auth.auth.controller.AuthController.login"
    )


def test_nestjs_use_guards_and_api_bearer_auth_metadata(tmp_path: Path) -> None:
    users_dir = tmp_path / "src" / "users"
    users_dir.mkdir(parents=True)
    (users_dir / "users.controller.ts").write_text(
        "import { Controller, Get, Post, UseGuards } from '@nestjs/common';\n"
        "import { AuthGuard } from '@nestjs/passport';\n"
        "import { ApiBearerAuth } from '@nestjs/swagger';\n"
        "\n"
        "@ApiBearerAuth()\n"
        "@UseGuards(AuthGuard('jwt'), RolesGuard)\n"
        "@Controller('users')\n"
        "export class UsersController {\n"
        "  @Get()\n"
        "  findAll() {}\n"
        "\n"
        "  @Post()\n"
        "  @UseGuards(ThrottlerGuard, RolesGuard)\n"
        "  create() {}\n"
        "}\n"
    )

    routes = _index_nestjs_files(tmp_path)
    by_method = {r["method"]: r for r in routes}

    assert json.loads(by_method["GET"]["auth_symbols_json"]) == [
        "ApiBearerAuth",
        "AuthGuard('jwt')",
        "RolesGuard",
    ]
    assert json.loads(by_method["POST"]["auth_symbols_json"]) == [
        "ApiBearerAuth",
        "AuthGuard('jwt')",
        "RolesGuard",
        "ThrottlerGuard",
    ]


def test_nestjs_non_exported_class_and_ignores_non_controllers_and_specs(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "health.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "\n"
        "@Controller('health')\n"
        "class HealthController {\n"
        "  @Get()\n"
        "  check() {}\n"
        "}\n"
    )
    (src_dir / "health.service.ts").write_text(
        "import { Injectable, Get } from '@nestjs/common';\n"
        "\n"
        "@Injectable()\n"
        "export class HealthService {\n"
        "  @Get()\n"
        "  notARoute() {}\n"
        "}\n"
    )
    (src_dir / "health.controller.spec.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "\n"
        "@Controller('spec')\n"
        "export class SpecController {\n"
        "  @Get()\n"
        "  ignored() {}\n"
        "}\n"
    )

    routes = _index_nestjs_files(tmp_path)
    assert len(routes) == 1
    assert routes[0]["method"] == "GET"
    assert routes[0]["route_or_trigger"] == "/health"


def test_nestjs_global_prefix_from_register_as_config_default(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    cfg_dir = src_dir / "config"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "app.config.ts").write_text(
        "import { registerAs } from '@nestjs/config';\n"
        "export default registerAs('app', () => {\n"
        "  return {\n"
        "    apiPrefix: process.env.API_PREFIX || 'api',\n"
        "  };\n"
        "});\n"
    )
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "import { NestFactory } from '@nestjs/core';\n"
        "async function bootstrap() {\n"
        "  const app = await NestFactory.create({});\n"
        "  app.setGlobalPrefix(configService.getOrThrow('app.apiPrefix', { infer: true }), {\n"
        "    exclude: ['/'],\n"
        "  });\n"
        "  app.enableVersioning({ type: VersioningType.URI });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "orders.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller({ path: 'orders', version: '1' })\n"
        "export class OrdersController {\n"
        "  @Get(':id')\n"
        "  findOne() {}\n"
        "}\n"
    )
    (src_dir / "root.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller()\n"
        "export class RootController {\n"
        "  @Get()\n"
        "  root() {}\n"
        "}\n"
    )

    routes = _index_nestjs_files(tmp_path)
    by_path = {(r["method"], r["route_or_trigger"]): r for r in routes}
    assert ("GET", "/") in by_path
    assert ("GET", "/api/v1/orders/:id") in by_path


def test_nestjs_controller_and_method_paths_resolve_module_consts(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "async function bootstrap() {\n"
        "  app.setGlobalPrefix('api');\n"
        "  app.enableVersioning({ type: VersioningType.URI });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "users.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "const USERS_PATH = 'users';\n"
        "export const BY_ID = ':id';\n"
        "@Controller({ path: USERS_PATH, version: '1' })\n"
        "export class UsersController {\n"
        "  @Get(BY_ID)\n"
        "  findOne() {}\n"
        "}\n"
    )
    (src_dir / "teams.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "const TEAMS = 'teams';\n"
        "@Controller(TEAMS)\n"
        "export class TeamsController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/api/v1/users/:id"), ("GET", "/api/teams")}


def test_nestjs_unresolvable_object_path_is_not_treated_as_root(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "users.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { USERS_PATH } from './paths';\n"
        "@Controller({ path: USERS_PATH, version: '1' })\n"
        "export class UsersController {\n"
        "  @Get(':id')\n"
        "  findOne() {}\n"
        "}\n"
    )

    routes = _index_nestjs_files(tmp_path)
    assert not any(r["route_or_trigger"] in ("/:id", "/v1/:id") for r in routes)


def test_nestjs_e2e_bootstrap_does_not_override_app_prefix(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "async function bootstrap() {\n  app.setGlobalPrefix('api');\n}\nbootstrap();\n"
    )
    (src_dir / "orders.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller('orders')\n"
        "export class OrdersController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
    )
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "app.e2e-spec.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "beforeAll(async () => {\n"
        "  app.setGlobalPrefix('test-api');\n"
        "  app.enableVersioning({ type: VersioningType.URI, defaultVersion: '9' });\n"
        "});\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/api/orders")}


def test_nestjs_object_controller_shorthand_path(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "async function bootstrap() {\n"
        "  app.enableVersioning({ type: VersioningType.URI });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "users.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "const path = 'users';\n"
        "@Controller({ path, version: '1' })\n"
        "export class UsersController {\n"
        "  @Get(':id')\n"
        "  findOne() {}\n"
        "}\n"
    )
    (src_dir / "teams.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { path } from './paths';\n"
        "@Controller({ path, version: '1' })\n"
        "export class TeamsController {\n"
        "  @Get(':id')\n"
        "  findOne() {}\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/v1/users/:id")}


def test_nestjs_versions_and_versioning_options_resolve_module_consts(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "const type = VersioningType.URI;\n"
        "const DEFAULT_VERSION = '7';\n"
        "const VERSION_PREFIX = 'ver';\n"
        "async function bootstrap() {\n"
        "  app.setGlobalPrefix('api');\n"
        "  app.enableVersioning({\n"
        "    type, prefix: VERSION_PREFIX, defaultVersion: DEFAULT_VERSION,\n"
        "  });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "users.controller.ts").write_text(
        "import { Controller, Get, Version } from '@nestjs/common';\n"
        "import { IMPORTED_VERSION } from './versions';\n"
        "const API_VERSION = '1';\n"
        "const version = '2';\n"
        "const V3 = '3';\n"
        "@Controller({ path: 'users', version: API_VERSION })\n"
        "export class UsersController {\n"
        "  @Get(':id')\n"
        "  findOne() {}\n"
        "\n"
        "  @Version(V3)\n"
        "  @Get('latest')\n"
        "  latest() {}\n"
        "}\n"
        "@Controller({ path: 'teams', version })\n"
        "export class TeamsController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
        "@Version(IMPORTED_VERSION)\n"
        "@Controller('orgs')\n"
        "export class OrgsController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {
        ("GET", "/api/ver1/users/:id"),
        ("GET", "/api/ver3/users/latest"),
        ("GET", "/api/ver2/teams"),
    }


def test_nestjs_shorthand_non_uri_versioning_type_adds_no_segment(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "const type = VersioningType.HEADER;\n"
        "async function bootstrap() {\n"
        "  app.enableVersioning({ type, header: 'X-Version' });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "users.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller({ path: 'users', version: '1' })\n"
        "export class UsersController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/users")}


def test_nestjs_unresolvable_versions_skip_routes_instead_of_guessing(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "async function bootstrap() {\n"
        "  app.enableVersioning({ type: VersioningType.URI });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "users.controller.ts").write_text(
        "import { Controller, Get, Version } from '@nestjs/common';\n"
        "import { IMPORTED_VERSION } from './versions';\n"
        "@Controller({ path: 'users', version: '1' })\n"
        "export class UsersController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "\n"
        "  @Version(IMPORTED_VERSION)\n"
        "  @Get('beta')\n"
        "  beta() {}\n"
        "}\n"
        "@Controller({ path: 'orgs', version: IMPORTED_VERSION })\n"
        "export class OrgsController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
        "@Version(['2', IMPORTED_VERSION])\n"
        "@Controller('teams')\n"
        "export class TeamsController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/v1/users")}


def test_nestjs_unresolvable_versioning_type_skips_versioned_routes(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VERSIONING } from './config';\n"
        "async function bootstrap() {\n"
        "  app.enableVersioning({ type: VERSIONING });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "users.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller({ path: 'users', version: '1' })\n"
        "export class UsersController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
        "@Controller('health')\n"
        "export class HealthController {\n"
        "  @Get()\n"
        "  check() {}\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/health")}


def test_nestjs_global_prefix_exclude_resolves_module_consts(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { RequestMethod } from '@nestjs/common';\n"
        "const HEALTH = 'health';\n"
        "const STATUS = 'status';\n"
        "const method = RequestMethod.GET;\n"
        "async function bootstrap() {\n"
        "  app.setGlobalPrefix('api', { exclude: [HEALTH, { path: STATUS, method }] });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "ops.controller.ts").write_text(
        "import { Controller, Get, Post } from '@nestjs/common';\n"
        "@Controller()\n"
        "export class OpsController {\n"
        "  @Get('health')\n"
        "  health() {}\n"
        "\n"
        "  @Get('status')\n"
        "  status() {}\n"
        "\n"
        "  @Post('status')\n"
        "  setStatus() {}\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/health"), ("GET", "/status"), ("POST", "/api/status")}


def test_nestjs_unresolvable_global_prefix_skips_prefixed_routes(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { API_PREFIX } from './config';\n"
        "async function bootstrap() {\n"
        "  app.setGlobalPrefix(API_PREFIX, { exclude: ['health'] });\n"
        "}\n"
        "bootstrap();\n"
    )
    (src_dir / "ops.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller()\n"
        "export class OpsController {\n"
        "  @Get('health')\n"
        "  health() {}\n"
        "\n"
        "  @Get('users')\n"
        "  users() {}\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/health")}


def _write_unresolved_version_controllers(src_dir: Path) -> None:
    (src_dir / "users.controller.ts").write_text(
        "import { Controller, Get, Version } from '@nestjs/common';\n"
        "import { API_V } from './versions';\n"
        "@Controller('users')\n"
        "export class UsersController {\n"
        "  @Version(API_V)\n"
        "  @Get('beta')\n"
        "  beta() {}\n"
        "}\n"
        "@Controller({ path: 'orgs', version: API_V })\n"
        "export class OrgsController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
        "@Controller('teams')\n"
        "export class TeamsController {\n"
        "  @Get()\n"
        "  list() {}\n"
        "}\n"
    )


def test_nestjs_unresolvable_versions_emit_paths_with_header_versioning(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "import { DEFAULT_V } from './versions';\n"
        "async function bootstrap() {\n"
        "  app.enableVersioning({\n"
        "    type: VersioningType.HEADER, header: 'X-API-Version', defaultVersion: DEFAULT_V,\n"
        "  });\n"
        "}\n"
        "bootstrap();\n"
    )
    _write_unresolved_version_controllers(src_dir)

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/users/beta"), ("GET", "/orgs"), ("GET", "/teams")}


def test_nestjs_unresolvable_versions_emit_paths_without_versioning(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    _write_unresolved_version_controllers(src_dir)

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/users/beta"), ("GET", "/orgs"), ("GET", "/teams")}


def test_nestjs_unresolvable_versions_skip_only_unknown_routes_with_uri_versioning(
    tmp_path: Path,
) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "async function bootstrap() {\n"
        "  app.enableVersioning({ type: VersioningType.URI });\n"
        "}\n"
        "bootstrap();\n"
    )
    _write_unresolved_version_controllers(src_dir)

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_nestjs_files(tmp_path)}
    assert routes == {("GET", "/teams")}


def _write_incremental_nest_app(src_dir: Path, *, versioning: str) -> None:
    (src_dir / "main.ts").write_text(
        "import { VersioningType } from '@nestjs/common';\n"
        "import { NestFactory } from '@nestjs/core';\n"
        "import { AppModule } from './app.module';\n"
        "\n"
        "async function bootstrap() {\n"
        "  const app = await NestFactory.create(AppModule);\n"
        "  app.setGlobalPrefix('api');\n"
        f"  app.enableVersioning({{ type: VersioningType.{versioning} }});\n"
        "  await app.listen(3000);\n"
        "}\n"
        "bootstrap();\n"
    )


def _indexed_http_routes(repo: Path, cache_dir: Path) -> set[tuple[str, str]]:
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        return {
            (ep["method"], ep["route_or_trigger"])
            for ep in list_entrypoints(store.conn, kind="http")
        }


def test_nestjs_incremental_reindex_keeps_routes_consistent_with_bootstrap(
    tmp_path: Path,
) -> None:
    # Oracle: a NestJS route is globalPrefix + (URI version segment) + controller + method
    # path, regardless of which files changed since the last index; an incremental run must
    # produce the same routes as a fresh full index of the same sources.
    src_dir = tmp_path / "src"
    (src_dir / "users").mkdir(parents=True)
    (src_dir / "orgs").mkdir(parents=True)
    _write_incremental_nest_app(src_dir, versioning="URI")
    (src_dir / "users" / "users.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "\n"
        "@Controller({ path: 'users', version: '1' })\n"
        "export class UsersController {\n"
        "  @Get(':id')\n"
        "  findOne() {}\n"
        "}\n"
    )
    orgs_ctrl = src_dir / "orgs" / "orgs.controller.ts"
    orgs_ctrl.write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "\n"
        "@Controller('orgs')\n"
        "export class OrgsController {\n"
        "  @Get('list')\n"
        "  list() {}\n"
        "}\n"
    )
    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    assert _indexed_http_routes(tmp_path, cache_dir) == {
        ("GET", "/api/v1/users/:id"),
        ("GET", "/api/orgs/list"),
    }

    # Editing only a controller must keep the global prefix from main.ts.
    orgs_ctrl.write_text(orgs_ctrl.read_text() + "// touched\n")
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_dir)
    assert _indexed_http_routes(tmp_path, cache_dir) == {
        ("GET", "/api/v1/users/:id"),
        ("GET", "/api/orgs/list"),
    }

    # Editing only main.ts must update routes of unchanged controllers.
    _write_incremental_nest_app(src_dir, versioning="HEADER")
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_dir)
    assert _indexed_http_routes(tmp_path, cache_dir) == {
        ("GET", "/api/users/:id"),
        ("GET", "/api/orgs/list"),
    }


def test_nestjs_incremental_reindex_after_deleting_files_matches_full_index(
    tmp_path: Path,
) -> None:
    # Oracle: an incremental index must store the same routes as a fresh full index of the
    # same sources. Deleting a helper an unchanged controller imports must not strip the
    # global prefix from that controller's re-extracted routes, and deleting the bootstrap
    # file must strip the prefix/version from every unchanged controller.
    src_dir = tmp_path / "src"
    (src_dir / "users").mkdir(parents=True)
    (src_dir / "orgs").mkdir(parents=True)
    _write_incremental_nest_app(src_dir, versioning="URI")
    (src_dir / "users" / "users.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "\n"
        "@Controller({ path: 'users', version: '1' })\n"
        "export class UsersController {\n"
        "  @Get(':id')\n"
        "  findOne() {}\n"
        "}\n"
    )
    helper = src_dir / "orgs" / "orgs.util.ts"
    helper.write_text("export function formatOrg(x: string) { return x; }\n")
    (src_dir / "orgs" / "orgs.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "import { formatOrg } from './orgs.util';\n"
        "\n"
        "@Controller('orgs')\n"
        "export class OrgsController {\n"
        "  @Get('list')\n"
        "  list() { return formatOrg('x'); }\n"
        "}\n"
    )
    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)

    helper.unlink()
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_dir)
    assert _indexed_http_routes(tmp_path, cache_dir) == {
        ("GET", "/api/v1/users/:id"),
        ("GET", "/api/orgs/list"),
    }

    (src_dir / "main.ts").unlink()
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_dir)
    incremental = _indexed_http_routes(tmp_path, cache_dir)
    assert incremental == {("GET", "/users/:id"), ("GET", "/orgs/list")}

    full_cache = tmp_path / ".cache-full"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=full_cache)
    assert incremental == _indexed_http_routes(tmp_path, full_cache)
