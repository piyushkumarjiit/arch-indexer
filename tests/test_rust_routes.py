# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-R2: Rust entrypoints & HTTP routes (CLI main, Axum, Actix-web)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.indexer import run_index
from arch_indexer.reach import query_reach


def _index_crate(root: Path, name: str, files: dict[str, str]) -> tuple[dict, sqlite3.Connection]:
    (root / "Cargo.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache_dir = root / ".cache"
    assert run_index(root, offline=True, cache_dir=cache_dir) in (0, 2)
    graph = json.loads((root / "docs" / "graph.json").read_text(encoding="utf-8"))
    return graph, sqlite3.connect(next((cache_dir / "repos").glob("*/index.db")))


def _http_eps(conn: sqlite3.Connection) -> dict[tuple[str, str], str]:
    rows = conn.execute(
        "SELECT method, route_or_trigger, symbol_fqname FROM entrypoints WHERE kind = 'http'"
    ).fetchall()
    return {(r[0], r[1]): r[2] for r in rows}


def test_cli_main_and_tokio_main_reach(tmp_path: Path) -> None:
    graph, conn = _index_crate(
        tmp_path,
        "cli-app",
        {
            "src/main.rs": (
                "mod worker;\nuse worker::run;\n\n"
                "#[tokio::main]\nasync fn main() {\n    run().await;\n}\n"
            ),
            "src/worker.rs": "pub async fn run() {\n    step();\n}\nfn step() {}\n",
            "tests/integration.rs": "fn main() {}\n",
        },
    )
    try:
        assert "ep:main:main" in {n["id"] for n in graph["nodes"]}
        eps = conn.execute(
            "SELECT kind, name, symbol_fqname, file_path FROM entrypoints"
        ).fetchall()
        assert eps == [("main", "main", "cli_app.main", "src/main.rs")]
        assert "cli_app.main" in {
            c["entrypoint"]["symbol_fqname"] for c in query_reach(conn, "run")["chains"]
        }
        assert "cli_app.main" in {
            c["entrypoint"]["symbol_fqname"] for c in query_reach(conn, "step")["chains"]
        }
    finally:
        conn.close()


def test_sync_fn_main_excludes_cfg_test(tmp_path: Path) -> None:
    _, conn = _index_crate(
        tmp_path,
        "sync-cli",
        {
            "src/main.rs": (
                "fn helper() {}\nfn main() { helper(); }\n"
                "#[cfg(test)]\nmod tests { fn main() {} }\n"
            )
        },
    )
    try:
        assert conn.execute("SELECT kind, name, symbol_fqname FROM entrypoints").fetchall() == [
            ("main", "main", "sync_cli.main")
        ]
        assert query_reach(conn, "helper")["count"] >= 1
    finally:
        conn.close()


def test_axum_nested_router_and_reach(tmp_path: Path) -> None:
    graph, conn = _index_crate(
        tmp_path,
        "axum-api",
        {
            "src/main.rs": (
                "mod handlers;\nmod service;\nmod db;\n"
                "use axum::{Router, routing::{get, post}};\nuse handlers::{create, list};\n\n"
                'fn sub_router() -> Router { Router::new().route("/health", get(health)) }\n'
                "async fn health() {}\n\n"
                "#[tokio::main]\nasync fn main() {\n"
                '    let users = Router::new().route("/users/:id", post(create).get(list));\n'
                '    let _app = Router::new().nest("/api", users).nest("/sys", sub_router())'
                '.nest("/inline", Router::new().route("/ping/:key", get(health)));\n}\n'
            ),
            "src/handlers.rs": (
                "use crate::service;\n"
                "pub async fn create() { service::create_user().await; }\n"
                "pub async fn list() {}\n"
            ),
            "src/service.rs": "use crate::db;\npub async fn create_user() { db::insert_user(); }\n",
            "src/db.rs": "pub fn insert_user() {}\n",
        },
    )
    try:
        node_ids = {n["id"] for n in graph["nodes"]}
        assert {
            "ep:POST:/api/users/{id}",
            "ep:GET:/api/users/{id}",
            "ep:GET:/sys/health",
            "ep:GET:/inline/ping/{key}",
        } <= node_ids
        assert "ep:POST:/users/{id}" not in node_ids
        assert "ep:GET:/health" not in node_ids
        http_eps = _http_eps(conn)
        assert http_eps[("POST", "/api/users/{id}")] == "axum_api.handlers.create"
        assert http_eps[("GET", "/api/users/{id}")] == "axum_api.handlers.list"
        assert ("POST", "/api/users/{id}") in {
            (c["entrypoint"]["method"], c["entrypoint"]["route_or_trigger"])
            for c in query_reach(conn, "insert_user")["chains"]
            if c["entrypoint"]["kind"] == "http"
        }
    finally:
        conn.close()


def test_actix_web_attributes_and_scope(tmp_path: Path) -> None:
    graph, conn = _index_crate(
        tmp_path,
        "actix-api",
        {
            "src/main.rs": (
                "use actix_web::{App, get, post, put, delete, patch, web};\n"
                '#[post("/items")]\nasync fn create_item() {}\n'
                '#[get("/items/{id}")]\nasync fn get_item() {}\n'
                '#[put("/items/{id}")]\nasync fn update_item() {}\n'
                '#[delete("/items/{id}")]\nasync fn delete_item() {}\n'
                '#[patch("/items/{id}")]\nasync fn patch_item() {}\n'
                "async fn health() {}\n"
                "#[actix_web::main]\nasync fn main() {\n"
                '    let _app = App::new().service(web::scope("/api").service(get_item)'
                ".service(update_item).service(delete_item).service(patch_item)"
                '.route("/health", web::get().to(health)));\n}\n'
            ),
        },
    )
    try:
        node_ids = {n["id"] for n in graph["nodes"]}
        assert {
            "ep:POST:/items",
            "ep:GET:/api/items/{id}",
            "ep:PUT:/api/items/{id}",
            "ep:DELETE:/api/items/{id}",
            "ep:PATCH:/api/items/{id}",
            "ep:GET:/api/health",
        } <= node_ids
        assert "ep:GET:/items/{id}" not in node_ids
        http_eps = _http_eps(conn)
        assert http_eps[("POST", "/items")] == "actix_api.create_item"
        assert http_eps[("GET", "/api/items/{id}")] == "actix_api.get_item"
        assert http_eps[("GET", "/api/health")] == "actix_api.health"
    finally:
        conn.close()


def test_actix_httpserver_closure_route_attr_and_single_decorator_facts(tmp_path: Path) -> None:
    graph, conn = _index_crate(
        tmp_path,
        "actix-srv",
        {
            "src/main.rs": (
                "use actix_web::{App, HttpServer, get, route, web};\n"
                '#[get("/items/{id}")]\nasync fn get_item() {}\n'
                '#[route("/multi", method = "GET", method = "POST")]\nasync fn multi() {}\n'
                "async fn health() {}\n"
                "#[actix_web::main]\nasync fn main() -> std::io::Result<()> {\n"
                "    HttpServer::new(|| {\n"
                "        App::new()\n"
                '            .service(web::scope("/api").service(get_item).service(multi))\n'
                '            .route("/health", web::get().to(health))\n'
                "    })\n"
                '    .bind("127.0.0.1:8080")?\n'
                "    .run()\n"
                "    .await\n"
                "}\n"
            ),
        },
    )
    try:
        http_eps = _http_eps(conn)
        assert http_eps[("GET", "/api/items/{id}")] == "actix_srv.get_item"
        assert http_eps[("GET", "/api/multi")] == "actix_srv.multi"
        assert http_eps[("POST", "/api/multi")] == "actix_srv.multi"
        assert http_eps[("GET", "/health")] == "actix_srv.health"
        assert ("GET", "/items/{id}") not in http_eps
        assert ("GET", "/multi") not in http_eps
        node_ids = {n["id"] for n in graph["nodes"]}
        assert {
            "ep:GET:/api/items/{id}",
            "ep:GET:/api/multi",
            "ep:POST:/api/multi",
            "ep:GET:/health",
        } <= node_ids
        decorator_names = [
            r[0]
            for r in conn.execute(
                "SELECT name_text FROM facts WHERE kind = 'decorator' ORDER BY line, name_text"
            ).fetchall()
        ]
        assert decorator_names == ["get", "route", "actix_web::main"]
    finally:
        conn.close()


def test_axum_serve_inline_and_nested_local_chain_prefix(tmp_path: Path) -> None:
    _, conn = _index_crate(
        tmp_path,
        "axum-nested",
        {
            "src/main.rs": (
                "use axum::{Router, routing::get};\n"
                "async fn list_users() {}\n"
                "async fn ping() {}\n"
                "async fn metrics() {}\n"
                "async fn audit() {}\n"
                'fn ops_router() -> Router { Router::new().route("/metrics", get(metrics)) }\n'
                'fn admin_router() -> Router { Router::new().route("/audit", get(audit)) }\n'
                "#[tokio::main]\nasync fn main() {\n"
                '    let users = Router::new().route("/users/:id", get(list_users));\n'
                "    let admin = admin_router();\n"
                "    axum::serve(\n"
                "        listener,\n"
                '        Router::new().nest("/api", users.with_state(state))'
                '.nest("/ops", ops_router().with_state(state))'
                '.nest("/admin", admin.layer(auth))'
                '.route("/ping", get(ping)),\n'
                "    ).await.unwrap();\n"
                "}\n"
            ),
        },
    )
    try:
        http_eps = _http_eps(conn)
        assert http_eps[("GET", "/api/users/{id}")] == "axum_nested.list_users"
        assert http_eps[("GET", "/ops/metrics")] == "axum_nested.metrics"
        assert http_eps[("GET", "/admin/audit")] == "axum_nested.audit"
        assert http_eps[("GET", "/ping")] == "axum_nested.ping"
        assert ("GET", "/users/{id}") not in http_eps
        assert ("GET", "/metrics") not in http_eps
        assert ("GET", "/audit") not in http_eps
    finally:
        conn.close()


def test_actix_nested_scope_var_and_helper_fn_preserve_prefix(tmp_path: Path) -> None:
    _, conn = _index_crate(
        tmp_path,
        "actix-nested",
        {
            "src/main.rs": (
                "use actix_web::{App, HttpServer, Scope, get, web};\n"
                '#[get("/items/{id}")]\nasync fn get_item() {}\n'
                '#[get("/users/{id}")]\nasync fn get_user() {}\n'
                'fn v2_scope() -> Scope { web::scope("/v2").service(get_user) }\n'
                "#[actix_web::main]\nasync fn main() -> std::io::Result<()> {\n"
                "    HttpServer::new(|| {\n"
                '        let v1 = web::scope("/v1").service(get_item);\n'
                "        App::new().service(\n"
                '            web::scope("/api")\n'
                "                .service(v1.wrap(auth))\n"
                "                .service(v2_scope().wrap(auth)),\n"
                "        )\n"
                "    })\n"
                '    .bind("127.0.0.1:8080")?\n'
                "    .run()\n"
                "    .await\n"
                "}\n"
            ),
        },
    )
    try:
        http_eps = _http_eps(conn)
        assert http_eps[("GET", "/api/v1/items/{id}")] == "actix_nested.get_item"
        assert http_eps[("GET", "/api/v2/users/{id}")] == "actix_nested.get_user"
        assert ("GET", "/v1/items/{id}") not in http_eps
        assert ("GET", "/items/{id}") not in http_eps
        assert ("GET", "/v2/users/{id}") not in http_eps
        assert ("GET", "/users/{id}") not in http_eps
    finally:
        conn.close()


def test_axum_method_router_local_with_state_and_wrapper(tmp_path: Path) -> None:
    _, conn = _index_crate(
        tmp_path,
        "axum-method-router",
        {
            "src/main.rs": (
                "use axum::{Router, routing::{MethodRouter, get}};\n"
                "async fn list_models() {}\n"
                "async fn list_gemini() {}\n"
                "async fn get_gemini() {}\n"
                "fn main() {\n"
                "    let list = get(list_models).with_state(());\n"
                "    let list = list.layer(());\n"
                "    let gemini = |r: MethodRouter<()>| r.with_state(());\n"
                "    let _app = Router::new()\n"
                '        .route("/v1/models", list)\n'
                '        .route("/v1beta/models", gemini(get(list_gemini)))\n'
                '        .route("/v1beta/models/{model}", gemini(get(get_gemini)));\n'
                "}\n"
            ),
        },
    )
    try:
        http_eps = _http_eps(conn)
        assert http_eps[("GET", "/v1/models")] == "axum_method_router.list_models"
        assert http_eps[("GET", "/v1beta/models")] == "axum_method_router.list_gemini"
        assert http_eps[("GET", "/v1beta/models/{model}")] == "axum_method_router.get_gemini"
    finally:
        conn.close()


def test_rust_const_endpoint_table_and_format_macro(tmp_path: Path) -> None:
    _, conn = _index_crate(
        tmp_path,
        "const-endpoints",
        {
            "src/main.rs": (
                'const MOUNT: &str = "/mcp";\n'
                "mod endpoints {\n"
                '    pub const CHAT: &[&str] = &["POST /v1/chat/completions"];\n'
                "    pub const VIDEOS: &[&str] = &[\n"
                '        "POST /v1/videos",\n'
                '        "GET /v1/videos/{id}",\n'
                "    ];\n"
                '    pub const PASS: &[&str] = &["ANY /* (every other request)"];\n'
                "}\n"
                'const KINDS: &[(&str, &str)] = &[("video", "POST /v1/videos/generations")];\n'
                "#[cfg(test)]\n"
                "mod tests {\n"
                '    const TEST_ONLY: &[&str] = &["GET /internal/test"];\n'
                "}\n"
                "fn mcp_endpoints() -> Vec<String> {\n"
                "    let mut eps = vec![\n"
                '        format!("POST {MOUNT}/{{name}}"),\n'
                '        format!("GET {MOUNT}/{{name}}"),\n'
                '        format!("DELETE {MOUNT}/{{name}}"),\n'
                "    ];\n"
                '    eps.extend(["POST", "GET", "DELETE"].map(|m|\n'
                '        format!("{m} {MOUNT} (all servers)")\n'
                "    ));\n"
                "    eps\n"
                "}\n"
                "fn main() {}\n"
            ),
        },
    )
    try:
        http_eps = _http_eps(conn)
        assert ("POST", "/v1/chat/completions") in http_eps
        assert ("POST", "/v1/videos") in http_eps
        assert ("GET", "/v1/videos/{id}") in http_eps
        assert ("POST", "/mcp/{name}") in http_eps
        assert ("GET", "/mcp/{name}") in http_eps
        assert ("DELETE", "/mcp/{name}") in http_eps
        assert ("GET", "/mcp") in http_eps
        assert ("DELETE", "/mcp") in http_eps
        assert ("POST", "/v1/videos/generations") not in http_eps
        assert ("GET", "/internal/test") not in http_eps
        assert ("ANY", "/*") not in http_eps
    finally:
        conn.close()


def test_rust_macro_filter_lifetimes_let_map_and_non_router_recv(tmp_path: Path) -> None:
    _, conn = _index_crate(
        tmp_path,
        "rust-route-fixes",
        {
            "src/config.rs": 'pub const MOUNT: &str = "/mcp";\n',
            "src/main.rs": (
                "mod config;\n"
                "use axum::{Router, routing::post};\n"
                "use crate::config::MOUNT;\n"
                "pub const STATIC_CHAT: &'static [&'static str] = "
                '&["POST /v1/chat/completions"];\n'
                'pub const MIXED_LIFE: &[&\'static str] = &["GET /v1/models"];\n'
                "async fn create_item() {}\n"
                "async fn get_wrapped() {}\n"
                "fn log_and_build(map: std::collections::HashMap<&str, &str>) -> Vec<String> {\n"
                '    tracing::info!("GET /health");\n'
                '    println!("DELETE /v1/foo");\n'
                '    anyhow::bail!("GET /v1/bar (unsupported)");\n'
                '    let _raw = vec!["GET /not-format"];\n'
                '    let _fmt_vec = vec![format!("HEAD {MOUNT}/{{id}}")];\n'
                '    let mut eps = ["POST", "GET"].map(|m| format!("{m} {MOUNT}/{{name}}"));\n'
                '    eps = ["PUT", "PATCH"].map(|m| format!("{m} {MOUNT}"));\n'
                "    eps.to_vec()\n"
                "}\n"
                "fn main() {\n"
                '    let val = map.get("k");\n'
                '    let _res = client.post("http://example.com");\n'
                "    let _app = Router::new()\n"
                '        .route("/v1/items", wrap(val, post(create_item)))\n'
                '        .route("/v1/wrapped", self.wrap(get(get_wrapped)));\n'
                "}\n"
            ),
        },
    )
    try:
        http_eps = _http_eps(conn)
        assert ("POST", "/v1/chat/completions") in http_eps
        assert ("GET", "/v1/models") in http_eps
        assert ("HEAD", "/mcp/{id}") in http_eps
        assert ("POST", "/mcp/{name}") in http_eps
        assert ("GET", "/mcp/{name}") in http_eps
        assert ("PUT", "/mcp") in http_eps
        assert ("PATCH", "/mcp") in http_eps
        assert http_eps[("POST", "/v1/items")] == "rust_route_fixes.create_item"
        assert http_eps[("GET", "/v1/wrapped")] == "rust_route_fixes.get_wrapped"
        assert ("GET", "/v1/items") not in http_eps
        assert ("GET", "/health") not in http_eps
        assert ("DELETE", "/v1/foo") not in http_eps
        assert ("GET", "/v1/bar") not in http_eps
        assert ("GET", "/not-format") not in http_eps
    finally:
        conn.close()
