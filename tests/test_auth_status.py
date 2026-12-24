"""Acceptance tests for PR 4: route login status (`auth_status`) and combined methods."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from arch_indexer.arch_map import build_arch_map
from arch_indexer.bench.score import score_repo
from arch_indexer.checks.ai_audit import run_ai_audit
from arch_indexer.core.store import (
    IndexStore,
    stash_superseded_entrypoints,
)
from arch_indexer.export_openapi import build_openapi_spec
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.inventory import build_inventory, format_inventory_text
from arch_indexer.plugins.scip_routes import _propagate_inherited_routes


def _index_and_open(repo: Path, cache_dir: Path) -> tuple[IndexStore, dict[str, Any]]:
    run_index(repo, cache_dir=cache_dir, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache_dir)
    graph = build_graph(store, repo)
    return store, graph


def test_uninspected_frameworks_read_not_determined_across_surfaces(tmp_path: Path) -> None:
    """Express, Next.js, Fastify, Axum, Go and proto without login read not_determined."""
    repo = tmp_path / "polyglot"
    (repo / "src").mkdir(parents=True)
    (repo / "app" / "api" / "nextitems").mkdir(parents=True)
    (repo / "proto").mkdir(parents=True)

    (repo / "package.json").write_text(
        json.dumps(
            {
                "name": "polyglot",
                "dependencies": {
                    "express": "^4.18.0",
                    "fastify": "^4.0.0",
                    "next": "^14.0.0",
                },
            }
        ),
        encoding="utf-8",
    )
    (repo / "src" / "express_app.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "function listExpress(req, res) { res.json([]); }\n"
        "app.get('/express-items', listExpress);\n",
        encoding="utf-8",
    )
    (repo / "src" / "fastify_app.js").write_text(
        "const fastify = require('fastify')();\n"
        "async function listFastify(req, reply) { return []; }\n"
        "fastify.get('/fastify-items', listFastify);\n",
        encoding="utf-8",
    )
    (repo / "app" / "api" / "nextitems" / "route.ts").write_text(
        "export async function GET() { return Response.json([]); }\n",
        encoding="utf-8",
    )
    (repo / "go.mod").write_text("module example.com/poly\ngo 1.21\n", encoding="utf-8")
    (repo / "main.go").write_text(
        'package main\nimport "net/http"\n'
        "type ItemServiceServer struct{}\n"
        "func (s *ItemServiceServer) ListItems() {}\n"
        "func goHandler(w http.ResponseWriter, r *http.Request) {}\n"
        'func main() { http.HandleFunc("/go-items", goHandler) }\n',
        encoding="utf-8",
    )
    (repo / "Cargo.toml").write_text(
        '[package]\nname = "poly"\nversion = "0.1.0"\n[dependencies]\naxum = "0.7"\n',
        encoding="utf-8",
    )
    (repo / "src" / "main.rs").write_text(
        "use axum::{Router, routing::get};\n"
        "async fn axum_handler() {}\n"
        'fn app() -> Router { Router::new().route("/axum-items", get(axum_handler)) }\n',
        encoding="utf-8",
    )
    (repo / "proto" / "items.proto").write_text(
        'syntax = "proto3";\npackage items;\n'
        "message Req {}\nmessage Resp {}\n"
        "service ItemService {\n"
        "  rpc ListItems(Req) returns (Resp) {\n"
        '    option (google.api.http) = { get: "/v1/proto-items" };\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    store, graph = _index_and_open(repo, cache_dir)
    try:
        inv = build_inventory(store.conn, graph)
        inv_text = format_inventory_text(inv)
        spec = build_openapi_spec(store.conn, graph)
        arch_map = build_arch_map(store.conn, repo_root=repo)
    finally:
        store.close()

    by_route = {item["route_or_trigger"]: item for item in inv["items"]}
    for route in (
        "/express-items",
        "/fastify-items",
        "/api/nextitems",
        "/go-items",
        "/axum-items",
        "/v1/proto-items",
    ):
        assert route in by_route, f"missing route {route}"
        assert by_route[route]["login_status"] == "not_determined", route

    assert "[public]" not in arch_map["map_text"]
    assert "[not_determined]" in arch_map["map_text"]
    assert "auth=[NONE]" not in inv_text
    assert "auth=[not_determined]" in inv_text

    ep_nodes = [
        n
        for n in graph["nodes"]
        if n.get("kind") == "entrypoint" and n.get("metadata", {}).get("kind") == "http"
    ]
    assert ep_nodes
    for node in ep_nodes:
        assert node["metadata"]["login_status"] == "not_determined"

    for path_item in spec["paths"].values():
        for op in path_item.values():
            if isinstance(op, dict):
                assert op.get("x-arch-login-status") == "not_determined"
                assert "security" not in op


def test_fastapi_public_vs_unresolved_guard(tmp_path: Path) -> None:
    """FastAPI Depends(get_db) -> public; factory/header reader -> not_determined."""
    repo = tmp_path / "fastapi_app"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "fa"\nversion = "0.1.0"\ndependencies = ["fastapi"]\n',
        encoding="utf-8",
    )
    (repo / "main.py").write_text(
        "from fastapi import Depends, FastAPI, Request\n"
        "from fastapi.security import OAuth2PasswordRequestForm\n\n"
        "app = FastAPI()\n\n"
        "def get_db():\n"
        "    return {'ok': True}\n\n"
        "def make_guard():\n"
        "    def _inner():\n"
        "        return True\n"
        "    return _inner\n\n"
        "@app.get('/public-db')\n"
        "def public_db(db=Depends(get_db)):\n"
        "    return db\n\n"
        "@app.post('/token')\n"
        "def login(form: OAuth2PasswordRequestForm = Depends(OAuth2PasswordRequestForm)):\n"
        "    return {'token': 'x'}\n\n"
        "@app.get('/factory-guard')\n"
        "def factory_guard(ok=Depends(make_guard())):\n"
        "    return {'ok': ok}\n\n"
        "@app.get('/header-reader')\n"
        "def header_reader(request: Request):\n"
        "    return {'auth': request.headers.get('authorization')}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    store, graph = _index_and_open(repo, cache_dir)
    try:
        inv = build_inventory(store.conn, graph)
    finally:
        store.close()

    by_route = {item["route_or_trigger"]: item for item in inv["items"]}
    assert by_route["/public-db"]["login_status"] == "public"
    assert by_route["/token"]["login_status"] == "public"
    assert by_route["/factory-guard"]["login_status"] == "not_determined"
    assert by_route["/header-reader"]["login_status"] == "not_determined"


def test_csharp_allow_anonymous_and_nestjs_app_guard(tmp_path: Path) -> None:
    """C# AllowAnonymous reads public; NestJS with APP_GUARD reads not_determined."""
    cs_repo = tmp_path / "cs_app"
    cs_repo.mkdir()
    (cs_repo / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n', encoding="utf-8"
    )
    (cs_repo / "Program.cs").write_text(
        "using Microsoft.AspNetCore.Authorization;\n"
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddAuthorization(options => {\n"
        "    options.FallbackPolicy = new AuthorizationPolicyBuilder()\n"
        "        .RequireAuthenticatedUser().Build();\n"
        "});\n"
        "var app = builder.Build();\n"
        'app.MapGet("/anon", [AllowAnonymous] () => "ok").AllowAnonymous();\n'
        'app.MapGet("/implicit", () => "maybe");\n',
        encoding="utf-8",
    )
    cs_store, cs_graph = _index_and_open(cs_repo, tmp_path / "cs_cache")
    try:
        cs_inv = build_inventory(cs_store.conn, cs_graph)
    finally:
        cs_store.close()
    cs_by_route = {item["route_or_trigger"]: item for item in cs_inv["items"]}
    assert cs_by_route["/anon"]["login_status"] == "public"
    assert cs_by_route["/implicit"]["login_status"] == "not_determined"

    nest_repo = tmp_path / "nest_app"
    (nest_repo / "src").mkdir(parents=True)
    (nest_repo / "package.json").write_text(
        json.dumps({"name": "nest", "dependencies": {"@nestjs/core": "^10.0.0"}}),
        encoding="utf-8",
    )
    (nest_repo / "src" / "app.module.ts").write_text(
        "import { Module } from '@nestjs/common';\n"
        "import { APP_GUARD } from '@nestjs/core';\n"
        "@Module({ providers: [{ provide: APP_GUARD, useValue: {} }] })\n"
        "export class AppModule {}\n",
        encoding="utf-8",
    )
    (nest_repo / "src" / "items.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller('items')\n"
        "export class ItemsController {\n"
        "  @Get()\n"
        "  findAll() { return []; }\n"
        "}\n",
        encoding="utf-8",
    )
    nest_store, nest_graph = _index_and_open(nest_repo, tmp_path / "nest_cache")
    try:
        nest_inv = build_inventory(nest_store.conn, nest_graph)
    finally:
        nest_store.close()
    nest_by_route = {item["route_or_trigger"]: item for item in nest_inv["items"]}
    assert nest_by_route["/items"]["login_status"] == "not_determined"


def test_openapi_explicit_empty_security_vs_missing(tmp_path: Path) -> None:
    """OpenAPI security: [] reads public; missing security reads not_determined."""
    repo = tmp_path / "oas_app"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "oas"\nversion = "0.1.0"\ndependencies = ["flask"]\n',
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.get('/ping')\ndef ping(): return 'ok'\n",
        encoding="utf-8",
    )
    (repo / "openapi.yaml").write_text(
        "openapi: 3.0.3\ninfo:\n  title: Test\n  version: '1.0'\npaths:\n"
        "  /ping:\n"
        "    get:\n"
        "      operationId: ping\n"
        "      responses:\n        '200': {description: ok}\n"
        "  /open:\n"
        "    get:\n"
        "      operationId: open_ep\n"
        "      security: []\n"
        "      responses:\n        '200': {description: ok}\n"
        "  /unknown:\n"
        "    get:\n"
        "      operationId: unknown_ep\n"
        "      responses:\n        '200': {description: ok}\n",
        encoding="utf-8",
    )
    store, graph = _index_and_open(repo, tmp_path / "cache")
    try:
        inv = build_inventory(store.conn, graph)
    finally:
        store.close()
    by_route = {item["route_or_trigger"]: item for item in inv["items"]}
    assert by_route["/open"]["login_status"] == "public"
    assert by_route["/unknown"]["login_status"] == "not_determined"


def test_old_22_index_without_auth_status_columns_readonly_and_upgrade(tmp_path: Path) -> None:
    """A 2.2 index without the new columns reads not_determined and upgrades on write."""
    db_path = tmp_path / "old_index.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        PRAGMA user_version = 2;
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO meta VALUES ('schema_version', '2.2');
        CREATE TABLE files (
            path TEXT PRIMARY KEY, language TEXT NOT NULL, sha256 TEXT NOT NULL,
            line_count INTEGER NOT NULL, module TEXT NOT NULL, tier TEXT NOT NULL,
            fallback_reason TEXT, unit_id TEXT, ecosystem TEXT
        );
        INSERT INTO files VALUES (
            'app.js', 'javascript', 'abc', 5, 'root', 'tree-sitter', NULL, 'u1', 'npm'
        );
        CREATE TABLE symbols (
            fqname TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, file_path TEXT NOT NULL,
            start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, body_sha256 TEXT NOT NULL,
            visibility TEXT, decorators_json TEXT, symbol_role TEXT
        );
        CREATE TABLE entrypoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, name TEXT NOT NULL,
            method TEXT, route_or_trigger TEXT NOT NULL, file_path TEXT NOT NULL,
            line INTEGER NOT NULL, symbol_fqname TEXT, auth_symbols_json TEXT,
            col INTEGER, block_end_line INTEGER, confidence TEXT, rule_id TEXT
        );
        INSERT INTO entrypoints (
            kind, name, method, route_or_trigger, file_path, line, auth_symbols_json
        )
        VALUES ('http', 'getItems', 'GET', '/items', 'app.js', 3, '[]');
        CREATE TABLE infra_artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
            file_path TEXT NOT NULL, line INTEGER NOT NULL, summary_json TEXT NOT NULL
        );
        """
    )
    conn.close()

    with IndexStore(db_path, read_only=True) as ro:
        cols = {r[1] for r in ro.conn.execute("PRAGMA table_info('entrypoints')").fetchall()}
        assert "auth_status" not in cols
        inv = build_inventory(ro.conn, {"nodes": [], "edges": [], "files": []})
        assert inv["items"][0]["login_status"] == "not_determined"
        arch_map = build_arch_map(ro.conn)
        assert "[not_determined]" in arch_map["map_text"]

    with IndexStore(db_path, read_only=False) as rw:
        cols = {r[1] for r in rw.conn.execute("PRAGMA table_info('entrypoints')").fetchall()}
        assert "auth_status" in cols
        assert "auth_status_reason" in cols


def test_superseded_route_keeps_auth_status_after_stash_and_restore(tmp_path: Path) -> None:
    """Stash and restore preserves auth_status and auth_status_reason."""
    db_path = tmp_path / "stash.db"
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "app.py",
                    "language": "python",
                    "sha256": "123",
                    "line_count": 10,
                    "module": "root",
                    "tier": "tree-sitter",
                }
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "ping",
                    "method": "GET",
                    "route_or_trigger": "/ping",
                    "file_path": "app.py",
                    "line": 5,
                    "auth_symbols_json": "[]",
                    "auth_status": "public",
                    "auth_status_reason": None,
                }
            ],
        )
        rid = store.conn.execute("SELECT id FROM entrypoints").fetchone()[0]
        with store.conn:
            stash_superseded_entrypoints(store.conn, [rid])
            store.conn.execute("DELETE FROM entrypoints WHERE id = ?", (rid,))
        store.purge_rule_entrypoints()
        rows = store.get_entrypoint_records()
        assert len(rows) == 1
        assert rows[0]["auth_status"] == "public"


def test_incremental_index_equals_full_after_app_config_loses_login(tmp_path: Path) -> None:
    """Incremental index matches full index after a route in app_config.py loses its login."""
    repo = tmp_path / "inc_repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "inc"\nversion = "0.1.0"\ndependencies = ["fastapi"]\n',
        encoding="utf-8",
    )
    app_cfg = repo / "app_config.py"
    app_cfg.write_text(
        "from fastapi import Depends, FastAPI\n"
        "from fastapi.security import OAuth2PasswordBearer\n"
        "oauth2 = OAuth2PasswordBearer(tokenUrl='token')\n"
        "app = FastAPI()\n"
        "@app.get('/cfg')\n"
        "def cfg(tok=Depends(oauth2)):\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    inc_cache = tmp_path / "inc_cache"
    run_index(repo, cache_dir=inc_cache, offline=True)

    app_cfg.write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/cfg')\n"
        "def cfg():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    run_index(repo, cache_dir=inc_cache, offline=True)

    full_cache = tmp_path / "full_cache"
    run_index(repo, cache_dir=full_cache, offline=True)

    with (
        IndexStore.from_repo(repo, cache_dir_override=inc_cache) as s_inc,
        IndexStore.from_repo(repo, cache_dir_override=full_cache) as s_full,
    ):
        inc_eps = s_inc.get_entrypoint_records()
        full_eps = s_full.get_entrypoint_records()
        assert len(inc_eps) == len(full_eps) == 1
        assert inc_eps[0]["auth_status"] == full_eps[0]["auth_status"] == "public"
        assert inc_eps[0]["auth_symbols_json"] == full_eps[0]["auth_symbols_json"] == "[]"


def test_inherited_route_keeps_parent_status() -> None:
    """Inherited route copies parent's auth_status and auth_status_reason."""
    entrypoints = [
        {
            "kind": "http",
            "name": "BaseCtrl.list",
            "method": "GET",
            "route_or_trigger": "/items",
            "file_path": "base.py",
            "line": 10,
            "symbol_fqname": "base.BaseCtrl.list",
            "auth_symbols_json": "[]",
            "auth_status": "public",
            "auth_status_reason": None,
        }
    ]
    symbols = [
        {
            "fqname": "base.BaseCtrl.list",
            "name": "list",
            "kind": "method",
            "file_path": "base.py",
            "start_line": 10,
            "end_line": 12,
            "start_col": 4,
        },
        {
            "fqname": "child.ChildCtrl.list",
            "name": "list",
            "kind": "method",
            "file_path": "child.py",
            "start_line": 5,
            "end_line": 8,
            "start_col": 4,
        },
    ]
    relations = [
        {
            "source_fqname": "child.ChildCtrl",
            "target_fqname": "base.BaseCtrl",
            "kind": "extends",
            "file_path": "child.py",
            "line": 1,
        }
    ]
    result = _propagate_inherited_routes(entrypoints, symbols, relations)
    inherited = [r for r in result if r["file_path"] == "child.py"]
    assert len(inherited) == 1
    assert inherited[0]["auth_status"] == "public"


def test_combined_get_post_unprotected_mutating_flagged_in_audit_and_inventory(
    tmp_path: Path,
) -> None:
    """An unprotected GET,POST route beside a protected one is flagged."""
    repo = tmp_path / "flask_combo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "fc"\nversion = "0.1.0"\ndependencies = ["flask", "flask-login"]\n',
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        "from flask import Flask\n"
        "from flask_login import login_required\n"
        "app = Flask(__name__)\n"
        "@app.route('/secret', methods=['GET'])\n"
        "@login_required\n"
        "def secret(): return 'ok'\n"
        "@app.route('/combo', methods=['GET', 'POST'])\n"
        "def combo(): return 'ok'\n",
        encoding="utf-8",
    )
    store, graph = _index_and_open(repo, tmp_path / "cache")
    try:
        inv = build_inventory(store.conn, graph)
        combo_item = next(i for i in inv["items"] if i["route_or_trigger"] == "/combo")
        assert combo_item["unprotected_mutating"] is True
    finally:
        store.close()

    audit = run_ai_audit(graph, repo, cache_dir=tmp_path / "cache")
    flagged_routes = {r["route"] for r in audit["unprotected_mutating_routes"]}
    assert "/combo" in flagged_routes


def test_combined_get_post_matches_separate_key_routes_without_fp(tmp_path: Path) -> None:
    """A GET,POST emitted route matches separate GET and POST key routes with 0 FP."""
    db_path = tmp_path / "combo.db"
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "app.py",
                    "language": "python",
                    "sha256": "abc",
                    "line_count": 10,
                    "module": "root",
                    "tier": "tree-sitter",
                }
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "combo",
                    "method": "GET,POST",
                    "route_or_trigger": "/combo",
                    "file_path": "app.py",
                    "line": 10,
                    "symbol_fqname": "app.combo",
                    "auth_symbols_json": "[]",
                }
            ],
        )
    key_data = {
        "repo": "combo-bench",
        "http_routes": [
            {"method": "GET", "path": "/combo", "handler_symbol": "app.combo"},
            {"method": "POST", "path": "/combo", "handler_symbol": "app.combo"},
        ],
    }
    graph = {"nodes": [], "edges": [], "files": [{"path": "app.py", "language": "python"}]}
    res = score_repo(key_data, graph=graph, db_path=db_path)
    http = res["scores"]["http_routes"]
    assert http["tp"] == 2
    assert http["fp"] == 0
    assert http["fn"] == 0


def test_csharp_and_nestjs_incremental_unit_auth_widening(tmp_path: Path) -> None:
    """C# top-level Program.cs FallbackPolicy and NestJS app.module.ts APP_GUARD widen reindex."""
    cs_repo = tmp_path / "cs_inc"
    cs_repo.mkdir()
    (cs_repo / "App.csproj").write_text(
        "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><PropertyGroup>"
        "<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    prog = cs_repo / "Program.cs"
    prog.write_text(
        "var builder = WebApplication.CreateBuilder(args);\n"
        "builder.Services.AddAuthorization(o => {\n"
        "    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();\n"
        "});\n",
        encoding="utf-8",
    )
    ctrl_dir = cs_repo / "Controllers"
    ctrl_dir.mkdir()
    ctrl = ctrl_dir / "ItemsController.cs"
    ctrl.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "[ApiController]\n"
        "[Route(\"items\")]\n"
        "public class ItemsController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public string Get() => \"ok\";\n"
        "}\n",
        encoding="utf-8",
    )
    cs_cache = tmp_path / "cs_cache"
    run_index(cs_repo, cache_dir=cs_cache, offline=True)

    # Editing controller alone must still see Program.cs FallbackPolicy.
    ctrl.write_text(
        "using Microsoft.AspNetCore.Mvc;\n"
        "namespace App.Controllers;\n"
        "[ApiController]\n"
        "[Route(\"items\")]\n"
        "public class ItemsController : ControllerBase {\n"
        "    [HttpGet]\n"
        "    public string Get() => \"v2\";\n"
        "}\n",
        encoding="utf-8",
    )
    run_index(cs_repo, cache_dir=cs_cache, offline=True)
    with IndexStore.from_repo(cs_repo, cache_dir_override=cs_cache) as s:
        # Top-level Program.cs also yields a pre-existing ``main`` entrypoint.
        eps = [e for e in s.get_entrypoint_records() if e["kind"] == "http"]
        assert len(eps) == 1
        assert eps[0]["auth_status"] == "not_determined"

    # Removing FallbackPolicy from top-level Program.cs must re-index controller to public.
    prog.write_text(
        "var builder = WebApplication.CreateBuilder(args);\n",
        encoding="utf-8",
    )
    run_index(cs_repo, cache_dir=cs_cache, offline=True)
    with IndexStore.from_repo(cs_repo, cache_dir_override=cs_cache) as s:
        # Top-level Program.cs also yields a pre-existing ``main`` entrypoint.
        eps = [e for e in s.get_entrypoint_records() if e["kind"] == "http"]
        assert len(eps) == 1
        assert eps[0]["auth_status"] == "public"

    # Sibling: NestJS removing APP_GUARD and @nestjs/core from app.module.ts widens to controllers.
    ts_repo = tmp_path / "ts_inc"
    ts_repo.mkdir()
    (ts_repo / "package.json").write_text(
        '{"name": "nest-inc", "dependencies": {"@nestjs/core": "10.0.0"}}\n',
        encoding="utf-8",
    )
    (ts_repo / "tsconfig.json").write_text('{"compilerOptions": {}}\n', encoding="utf-8")
    mod = ts_repo / "app.module.ts"
    mod.write_text(
        "import { Module } from '@nestjs/common';\n"
        "import { APP_GUARD } from '@nestjs/core';\n"
        "@Module({ providers: [{ provide: APP_GUARD, useValue: {} }] })\n"
        "export class AppModule {}\n",
        encoding="utf-8",
    )
    (ts_repo / "items.controller.ts").write_text(
        "import { Controller, Get } from '@nestjs/common';\n"
        "@Controller('items')\n"
        "export class ItemsController {\n"
        "  @Get()\n"
        "  findAll() { return []; }\n"
        "}\n",
        encoding="utf-8",
    )
    ts_cache = tmp_path / "ts_cache"
    run_index(ts_repo, cache_dir=ts_cache, offline=True)
    with IndexStore.from_repo(ts_repo, cache_dir_override=ts_cache) as s:
        assert s.get_entrypoint_records()[0]["auth_status"] == "not_determined"

    mod.write_text(
        "import { Module } from '@nestjs/common';\n"
        "@Module({})\n"
        "export class AppModule {}\n",
        encoding="utf-8",
    )
    run_index(ts_repo, cache_dir=ts_cache, offline=True)
    with IndexStore.from_repo(ts_repo, cache_dir_override=ts_cache) as s:
        assert s.get_entrypoint_records()[0]["auth_status"] == "public"


def test_fastapi_factory_handler_and_implicit_depends_not_determined(tmp_path: Path) -> None:
    """FastAPI nested factory handlers with auth signals and implicit Depends() are not_determined."""
    repo = tmp_path / "fastapi_edge"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "fe"\nversion = "0.1.0"\ndependencies = ["fastapi"]\n',
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        "from typing import Annotated\n"
        "from fastapi import Depends, FastAPI, Request, Security\n"
        "class CustomAuthGuard:\n"
        "    pass\n"
        "ImplicitDep = Annotated[CustomAuthGuard, Depends()]\n"
        "ImplicitSec = Annotated[CustomAuthGuard, Security()]\n"
        "def create_app() -> FastAPI:\n"
        "    app = FastAPI()\n"
        "    @app.get('/nested-headers')\n"
        "    def nested_headers(request: Request):\n"
        "        return {'auth': request.headers.get('authorization')}\n"
        "    @app.get('/implicit-dep')\n"
        "    def implicit_dep(guard: CustomAuthGuard = Depends()):\n"
        "        return {'ok': True}\n"
        "    @app.get('/alias-implicit-dep')\n"
        "    def alias_implicit_dep(guard: ImplicitDep):\n"
        "        return {'ok': True}\n"
        "    @app.get('/alias-implicit-sec')\n"
        "    def alias_implicit_sec(guard: ImplicitSec):\n"
        "        return {'ok': True}\n"
        "    return app\n",
        encoding="utf-8",
    )
    store, graph = _index_and_open(repo, tmp_path / "cache")
    try:
        inv = build_inventory(store.conn, graph)
        empty_refs = store.conn.execute(
            'SELECT COUNT(*) FROM "references" WHERE symbol_fqname = \'\''
        ).fetchone()[0]
        assert empty_refs == 0
    finally:
        store.close()
    by_route = {item["route_or_trigger"]: item for item in inv["items"]}
    assert by_route["/nested-headers"]["login_status"] == "not_determined"
    assert by_route["/implicit-dep"]["login_status"] == "not_determined"
    assert by_route["/alias-implicit-dep"]["login_status"] == "not_determined"
    assert by_route["/alias-implicit-sec"]["login_status"] == "not_determined"
    assert by_route["/alias-implicit-sec"]["auth_symbols"] == []


def test_old_22_index_allow_anonymous_in_graph_and_query(tmp_path: Path) -> None:
    """Pre-PR4 2.2 index with allow_anonymous_route resolves public in graph and query."""
    from arch_indexer.graph import build_graph
    from arch_indexer.query import _enrich_entrypoint_rows

    db_path = tmp_path / "old_22_anon.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        PRAGMA user_version = 2;
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO meta VALUES ('schema_version', '2.2');
        CREATE TABLE files (
            path TEXT PRIMARY KEY, language TEXT NOT NULL, sha256 TEXT NOT NULL,
            line_count INTEGER NOT NULL, module TEXT NOT NULL, tier TEXT NOT NULL,
            fallback_reason TEXT, unit_id TEXT, ecosystem TEXT
        );
        INSERT INTO files VALUES (
            'Controllers/PublicController.cs', 'csharp', 'abc', 10, 'root', 'tree-sitter', NULL, 'u1', 'dotnet'
        );
        CREATE TABLE symbols (
            fqname TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, file_path TEXT NOT NULL,
            start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, body_sha256 TEXT NOT NULL,
            visibility TEXT, decorators_json TEXT, symbol_role TEXT
        );
        CREATE TABLE "references" (
            id INTEGER PRIMARY KEY AUTOINCREMENT, symbol_fqname TEXT NOT NULL,
            file_path TEXT NOT NULL, line INTEGER NOT NULL, col INTEGER NOT NULL,
            ref_kind TEXT NOT NULL, ref_role TEXT
        );
        CREATE TABLE relations (
            source_fqname TEXT NOT NULL, target_fqname TEXT NOT NULL, kind TEXT NOT NULL,
            file_path TEXT NOT NULL, line INTEGER NOT NULL
        );
        CREATE TABLE entrypoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, name TEXT NOT NULL,
            method TEXT, route_or_trigger TEXT NOT NULL, file_path TEXT NOT NULL,
            line INTEGER NOT NULL, symbol_fqname TEXT, auth_symbols_json TEXT,
            col INTEGER, block_end_line INTEGER, confidence TEXT, rule_id TEXT
        );
        INSERT INTO entrypoints (
            kind, name, method, route_or_trigger, file_path, line, auth_symbols_json
        )
        VALUES ('http', 'Get', 'GET', '/health', 'Controllers/PublicController.cs', 5, '[]');
        CREATE TABLE infra_artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
            file_path TEXT NOT NULL, line INTEGER NOT NULL, summary_json TEXT NOT NULL
        );
        INSERT INTO infra_artifacts (kind, file_path, line, summary_json)
        VALUES (
            'allow_anonymous_route',
            'Controllers/PublicController.cs',
            5,
            '{"method": "GET", "route": "/health", "symbol_fqname": ""}'
        );
        """
    )
    conn.close()

    with IndexStore(db_path, read_only=True) as ro:
        graph = build_graph(ro, tmp_path)
        ep_node = next(n for n in graph["nodes"] if n["kind"] == "entrypoint")
        assert ep_node["metadata"]["login_status"] == "public"

        rows = [dict(r) for r in ro.conn.execute("SELECT * FROM entrypoints").fetchall()]
        enriched = _enrich_entrypoint_rows(ro.conn, rows)
        assert enriched[0]["login_status"] == "public"


def test_scip_inherited_route_preserves_existing_auth_symbols() -> None:
    """Merging a public base route into a child with auth_symbols_json keeps protected."""
    entrypoints = [
        {
            "kind": "http",
            "name": "BaseCtrl.list",
            "method": "GET",
            "route_or_trigger": "/items",
            "file_path": "base.py",
            "line": 10,
            "symbol_fqname": "base.BaseCtrl.list",
            "auth_symbols_json": "[]",
            "auth_status": "public",
            "auth_status_reason": None,
        },
        {
            "kind": "http",
            "name": "ChildCtrl.list",
            "method": "GET",
            "route_or_trigger": "/items",
            "file_path": "child.py",
            "line": 5,
            "symbol_fqname": "child.ChildCtrl.list",
            "auth_symbols_json": '["@RequireAuth"]',
            "auth_status": None,
            "auth_status_reason": None,
        },
    ]
    symbols = [
        {
            "fqname": "base.BaseCtrl.list",
            "name": "list",
            "kind": "method",
            "file_path": "base.py",
            "start_line": 10,
            "end_line": 12,
            "start_col": 4,
        },
        {
            "fqname": "child.ChildCtrl.list",
            "name": "list",
            "kind": "method",
            "file_path": "child.py",
            "start_line": 5,
            "end_line": 8,
            "start_col": 4,
        },
    ]
    relations = [
        {
            "source_fqname": "child.ChildCtrl",
            "target_fqname": "base.BaseCtrl",
            "kind": "extends",
            "file_path": "child.py",
            "line": 1,
        }
    ]
    result = _propagate_inherited_routes(entrypoints, symbols, relations)
    child_ep = next(r for r in result if r["file_path"] == "child.py")
    assert child_ep["auth_status"] == "protected"
