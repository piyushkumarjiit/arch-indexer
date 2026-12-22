# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W4-3: Rust impl-block & turbofish Axum routes + non-workspace Cargo exclusion."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.indexer import run_index


def _index_repo(root: Path, files: dict[str, str]) -> sqlite3.Connection:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache_dir = root / ".cache"
    assert run_index(root, offline=True, cache_dir=cache_dir) in (0, 2)
    return sqlite3.connect(next((cache_dir / "repos").glob("*/index.db")))


def _http_eps(conn: sqlite3.Connection) -> dict[tuple[str, str], str | None]:
    rows = conn.execute(
        "SELECT method, route_or_trigger, symbol_fqname FROM entrypoints WHERE kind = 'http'"
    ).fetchall()
    return {(r[0], r[1]): r[2] for r in rows}


def test_impl_block_and_turbofish_axum_router(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "gw"\nversion = "0.1.0"\n',
            "src/lib.rs": (
                "use axum::{routing::{get, post}, Router};\n"
                "pub struct AppState;\n"
                "pub struct Server;\n"
                "async fn chat() {}\n"
                "async fn status() {}\n\n"
                "impl Server {\n"
                "    pub fn router(&self) -> Router<AppState> {\n"
                '        Router::<AppState>::new().route("/v1/chat", post(chat))\n'
                "    }\n"
                "    pub fn mount_all() -> Router<AppState> {\n"
                '        Router::<AppState>::new().nest("/api", Self::sub_router())\n'
                "    }\n"
                "    fn sub_router() -> Router<AppState> {\n"
                '        Router::default().route("/status", get(status))\n'
                "    }\n"
                "}\n"
            ),
        },
    )
    try:
        eps = _http_eps(conn)
        assert eps.get(("POST", "/v1/chat")) == "gw.chat"
        assert eps.get(("GET", "/api/status")) == "gw.status"
    finally:
        conn.close()


def test_mutating_router_param_and_const_path(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "svc"\nversion = "0.1.0"\n',
            "src/consts.rs": 'pub const ITEM_PATH: &str = "/items";\n',
            "src/lib.rs": (
                "mod consts;\n"
                "use axum::{routing::get, Router};\n"
                "use crate::consts::ITEM_PATH;\n\n"
                'const API_PREFIX: &str = "/v1";\n\n'
                "pub struct AppState;\n"
                "async fn list_items() {}\n"
                "async fn health() {}\n"
                "async fn root_ping() {}\n\n"
                "fn add_routes(r: Router<AppState>) -> Router<AppState> {\n"
                "    r.route(ITEM_PATH, get(list_items))\n"
                "}\n\n"
                "fn configure(r: &mut Router) {\n"
                '    r.route("/health", get(health));\n'
                "}\n\n"
                "pub fn main_router() -> Router<AppState> {\n"
                "    let mut r = Router::new();\n"
                "    r = add_routes(r);\n"
                '    let r = r.route("/ping", get(root_ping));\n'
                "    let mut plain = Router::new();\n"
                "    configure(&mut plain);\n"
                "    Router::new().nest(API_PREFIX, r).merge(plain)\n"
                "}\n"
            ),
        },
    )
    try:
        eps = _http_eps(conn)
        assert eps.get(("GET", "/v1/items")) == "svc.list_items"
        assert eps.get(("GET", "/v1/ping")) == "svc.root_ping"
        assert eps.get(("GET", "/health")) == "svc.health"
    finally:
        conn.close()


def test_workspace_members_vs_non_workspace_nested_pkg(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": (
                "[workspace]\n"
                'members = ["crates/*"]\n\n'
                "[workspace.dependencies]\n"
                'shared_routes = { path = "libs/shared_routes" }\n'
            ),
            "crates/api/Cargo.toml": (
                '[package]\nname = "api"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'axum = "0.7"\n'
                "shared_routes = { workspace = true }\n"
            ),
            "crates/api/src/lib.rs": (
                "use axum::{routing::get, Router};\n"
                "async fn ok() {}\n"
                "pub fn router() -> Router {\n"
                '    Router::new().route("/ok", get(ok))\n'
                "}\n"
            ),
            "libs/shared_routes/Cargo.toml": (
                '[package]\nname = "shared_routes"\nversion = "0.1.0"\n\n'
                '[dependencies]\naxum = "0.7"\n'
            ),
            "libs/shared_routes/src/lib.rs": (
                "use axum::{routing::get, Router};\n"
                "async fn shared() {}\n"
                "pub fn router() -> Router {\n"
                '    Router::new().route("/shared", get(shared))\n'
                "}\n"
            ),
            "tools/standalone/Cargo.toml": (
                '[package]\nname = "standalone"\nversion = "0.1.0"\n\n'
                '[dependencies]\naxum = "0.7"\nloco-rs = "0.12"\n'
            ),
            "tools/standalone/src/lib.rs": (
                "use axum::Router;\n"
                "use loco_rs::controller::{Routes, get};\n"
                "async fn nope() {}\n"
                "pub fn axum_router() -> Router {\n"
                '    Router::new().route("/nope-axum", axum::routing::get(nope))\n'
                "}\n"
                "pub fn loco_routes() -> Routes {\n"
                '    Routes::new().add("/nope-loco", get(nope))\n'
                "}\n"
            ),
        },
    )
    try:
        eps = _http_eps(conn)
        assert ("GET", "/ok") in eps
        assert ("GET", "/shared") in eps
        assert ("GET", "/nope-axum") not in eps
        assert ("GET", "/nope-loco") not in eps
    finally:
        conn.close()


def test_turbofish_generic_helper_and_chained_methods(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "tf"\nversion = "0.1.0"\n',
            "src/lib.rs": (
                "use axum::{routing::{get, post}, Router};\n"
                "pub struct AppState;\n"
                "pub struct Server;\n"
                "async fn chat() {}\n"
                "async fn local_h() {}\n"
                "async fn status() {}\n"
                "async fn info() {}\n"
                "async fn items() {}\n\n"
                "fn free_router<S>() -> Router<S> {\n"
                '    Router::new().route("/items", get(items))\n'
                "}\n\n"
                "impl Server {\n"
                "    pub fn router(&self, s: AppState) -> Router {\n"
                '        let r = Router::<AppState>::new();\n'
                '        let r = r.with_state::<AppState>(s).route("/v1/local", get(local_h));\n'
                "        Router::<AppState>::new()\n"
                "            .with_state::<AppState>(AppState)\n"
                '            .route("/v1/chat", post(chat))\n'
                '            .nest("/api", Self::sub_router::<AppState>())\n'
                '            .nest("/self", self.inst_router::<AppState>())\n'
                '            .nest("/free", free_router::<AppState>())\n'
                "            .merge(r)\n"
                "    }\n"
                "    fn sub_router<S>() -> Router<S> {\n"
                '        Router::default().route("/status", get(status))\n'
                "    }\n"
                "    fn inst_router<S>(&self) -> Router<S> {\n"
                '        Router::default().route("/info", get(info))\n'
                "    }\n"
                "}\n"
            ),
        },
    )
    try:
        eps = _http_eps(conn)
        assert eps.get(("POST", "/v1/chat")) == "tf.chat"
        assert eps.get(("GET", "/v1/local")) == "tf.local_h"
        assert eps.get(("GET", "/api/status")) == "tf.status"
        assert eps.get(("GET", "/self/info")) == "tf.info"
        assert eps.get(("GET", "/free/items")) == "tf.items"
        assert ("GET", "/status") not in eps
        assert ("GET", "/info") not in eps
        assert ("GET", "/items") not in eps
    finally:
        conn.close()


def test_workspace_transitive_path_deps_exclude_prefix_and_rocket_mounts(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": (
                "[workspace]\n"
                'members = ["crates/*", "excluded/*"]\n'
                'exclude = ["excluded"]\n'
            ),
            "crates/api/Cargo.toml": (
                '[package]\nname = "api"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'axum = "0.7"\n'
                'rocket = "0.5"\n'
                'mid = { path = "../../libs/mid" }\n'
            ),
            "crates/api/src/lib.rs": (
                "use rocket::get;\n"
                '#[get("/ping")]\n'
                "pub fn ping() {}\n"
            ),
            "libs/mid/Cargo.toml": (
                '[package]\nname = "mid"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'leaf = { path = "../leaf" }\n'
            ),
            "libs/mid/src/lib.rs": "pub fn mid_fn() {}\n",
            "libs/leaf/Cargo.toml": (
                '[package]\nname = "leaf"\nversion = "0.1.0"\n\n'
                '[dependencies]\naxum = "0.7"\n'
            ),
            "libs/leaf/src/lib.rs": (
                "use axum::{routing::get, Router};\n"
                "async fn leaf_h() {}\n"
                "pub fn router() -> Router {\n"
                '    Router::new().route("/leaf", get(leaf_h))\n'
                "}\n"
            ),
            "excluded/nested/Cargo.toml": (
                '[package]\nname = "nested"\nversion = "0.1.0"\n\n'
                '[dependencies]\naxum = "0.7"\nrocket = "0.5"\n'
            ),
            "excluded/nested/src/lib.rs": (
                "use axum::{routing::get as axum_get, Router};\n"
                "use rocket::{get, routes};\n"
                "async fn nope() {}\n"
                "pub fn router() -> Router {\n"
                '    Router::new().route("/excluded-nested", axum_get(nope))\n'
                "}\n"
                '#[get("/bad-only")]\n'
                "pub fn bad_only() {}\n"
                "pub fn launch() {\n"
                '    rocket::build().mount("/bad", routes![ping, bad_only]);\n'
                "}\n"
            ),
        },
    )
    try:
        eps = _http_eps(conn)
        assert ("GET", "/leaf") in eps
        assert ("GET", "/ping") in eps
        assert ("GET", "/excluded-nested") not in eps
        assert ("GET", "/bad/ping") not in eps
        assert ("GET", "/bad-only") not in eps
        assert ("GET", "/bad/bad-only") not in eps
    finally:
        conn.close()
