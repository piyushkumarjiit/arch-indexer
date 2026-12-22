# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W4-7a: Rust crate/super/self resolution, wrapper & dyn Trait unwrapping."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.facts import extract_facts
from arch_indexer.indexer import run_index


def _index_repo(root: Path, files: dict[str, str]) -> sqlite3.Connection:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache_dir = root / ".cache"
    assert run_index(root, offline=True, cache_dir=cache_dir) in (0, 2)
    return sqlite3.connect(next((cache_dir / "repos").glob("*/index.db")))


def _call_edges(conn: sqlite3.Connection) -> set[tuple[str, str]]:
    rows = conn.execute("SELECT caller_fqname, callee_fqname FROM call_edges").fetchall()
    return {(str(r[0]), str(r[1])) for r in rows}


def _job_eps(conn: sqlite3.Connection) -> list[tuple[str, str | None]]:
    rows = conn.execute(
        "SELECT route_or_trigger, symbol_fqname FROM entrypoints WHERE kind = 'job'"
    ).fetchall()
    return [(str(r[0]), r[1]) for r in rows]


def test_crate_super_self_call_resolution(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n',
            "src/lib.rs": "pub mod boot;\npub mod cli;\npub mod api;\n",
            "src/boot.rs": "pub fn start() {}\n",
            "src/cli.rs": (
                "pub fn main() {\n"
                "    crate::boot::start();\n"
                "    self::helper();\n"
                "}\n"
                "fn helper() {}\n"
            ),
            "src/api/mod.rs": "pub mod v1;\n",
            "src/api/v1.rs": ("pub fn dispatch() {\n    super::super::boot::start();\n}\n"),
        },
    )
    try:
        edges = _call_edges(conn)
        assert ("demo.cli.main", "demo.boot.start") in edges
        assert ("demo.cli.main", "demo.cli.helper") in edges
        assert ("demo.api.v1.dispatch", "demo.boot.start") in edges
    finally:
        conn.close()


def test_state_arc_and_wrapper_chain_resolution(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "svc_app"\nversion = "0.1.0"\n',
            "src/lib.rs": (
                "use axum::{extract::State, routing::get, Router};\n"
                "use std::sync::{Arc, Mutex};\n\n"
                "pub struct MySvc;\n"
                "impl MySvc {\n"
                "    pub async fn run(&self) {}\n"
                "}\n\n"
                "pub async fn handle_state(State(svc): State<Arc<MySvc>>) {\n"
                "    svc.run().await;\n"
                "}\n\n"
                "pub async fn handle_mutex(svc: Arc<Mutex<MySvc>>) {\n"
                "    svc.lock().await.run().await;\n"
                "}\n\n"
                "pub async fn handle_spawn(State(svc): State<Arc<MySvc>>) {\n"
                "    tokio::spawn(async move {\n"
                "        svc.clone().run().await;\n"
                "    });\n"
                "}\n\n"
                "pub fn router() -> Router {\n"
                '    Router::new().route("/run", get(handle_state))\n'
                "}\n"
            ),
        },
    )
    try:
        edges = _call_edges(conn)
        assert ("svc_app.handle_state", "svc_app.MySvc.run") in edges
        assert ("svc_app.handle_mutex", "svc_app.MySvc.run") in edges
        assert ("svc_app.handle_spawn", "svc_app.MySvc.run") in edges
    finally:
        conn.close()


def test_dyn_trait_option_arc_and_struct_field_dispatch(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "queue_app"\nversion = "0.1.0"\n',
            "src/lib.rs": "pub mod bg;\npub mod pg;\npub mod health;\n",
            "src/bg.rs": ("pub trait QueueProvider {\n    fn ping(&self);\n}\n"),
            "src/pg.rs": (
                "use crate::bg::QueueProvider;\n"
                "pub fn db_ping() {}\n"
                "pub struct PgQueue;\n"
                "impl QueueProvider for PgQueue {\n"
                "    fn ping(&self) {\n"
                "        db_ping();\n"
                "    }\n"
                "}\n"
            ),
            "src/health.rs": (
                "use std::sync::Arc;\n"
                "use crate::bg::QueueProvider;\n\n"
                "pub struct AppContext {\n"
                "    pub queue_provider: Option<Arc<dyn QueueProvider + Send + Sync>>,\n"
                "}\n\n"
                "pub fn check_param(queue: Option<Arc<dyn QueueProvider>>) {\n"
                "    queue.as_ref().ping();\n"
                "}\n\n"
                "pub fn check_field(app: &AppContext) {\n"
                "    app.queue_provider.ping();\n"
                "}\n"
            ),
        },
    )
    try:
        edges = _call_edges(conn)
        assert ("queue_app.health.check_param", "queue_app.bg.QueueProvider.ping") in edges
        assert ("queue_app.health.check_param", "queue_app.pg.PgQueue.ping") in edges
        assert ("queue_app.health.check_field", "queue_app.bg.QueueProvider.ping") in edges
        assert ("queue_app.health.check_field", "queue_app.pg.PgQueue.ping") in edges
        assert ("queue_app.pg.PgQueue.ping", "queue_app.pg.db_ping") in edges
    finally:
        conn.close()


def test_loco_queue_provider_job_entrypoint_and_display_negative(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": (
                '[package]\nname = "worker_app"\nversion = "0.1.0"\n'
                '[dependencies]\nloco-rs = "0.12"\n'
            ),
            "src/lib.rs": (
                "use loco_rs::bgworker::QueueProvider;\n"
                "use std::fmt::{Display, Formatter, Result};\n\n"
                "pub struct PgQueue;\n"
                "impl QueueProvider for PgQueue {\n"
                "    async fn run(&self) {}\n"
                "}\n\n"
                "pub struct Foo;\n"
                "impl Display for Foo {\n"
                "    fn fmt(&self, _f: &mut Formatter<'_>) -> Result { Ok(()) }\n"
                "}\n"
            ),
        },
    )
    try:
        jobs = _job_eps(conn)
        assert ("QueueProvider:PgQueue", "worker_app.PgQueue.run") in jobs
        assert all("Foo" not in trig for trig, _ in jobs)
    finally:
        conn.close()


def test_vec_is_not_transparent_wrapper() -> None:
    import tree_sitter_rust as tsrust
    from tree_sitter import Language, Parser

    source = (
        b"pub struct MySvc;\n"
        b"impl MySvc { pub fn run(&self) {} }\n"
        b"pub fn bad(items: Vec<MySvc>) {\n"
        b"    items.run();\n"
        b"}\n"
    )
    tree = Parser(Language(tsrust.language())).parse(source)
    facts = extract_facts(
        "rust",
        "src/lib.rs",
        source,
        tree,
        "demo",
        known_fqnames={"demo.MySvc", "demo.MySvc.run", "demo.bad"},
        known_names={"MySvc": "demo.MySvc"},
    )
    calls = [f for f in facts if f["kind"] == "call" and f["name_text"] == "items.run"]
    assert len(calls) == 1
    assert calls[0]["name_fqname"] is None


def test_impl_on_wrapper_type_preserves_wrapper_fqname(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "wrap_app"\nversion = "0.1.0"\n',
            "src/lib.rs": (
                "pub trait MyTrait { fn tag(&self); }\n"
                "pub struct State<T>(pub T);\n"
                "impl<T> State<T> {\n"
                "    pub fn get(&self) -> &T { &self.0 }\n"
                "}\n"
                "pub struct Box<T>(pub T);\n"
                "impl<T> MyTrait for Box<T> {\n"
                "    fn tag(&self) {}\n"
                "}\n"
            ),
        },
    )
    try:
        symbols = {
            r[0] for r in conn.execute("SELECT fqname FROM symbols WHERE fqname LIKE 'wrap_app.%'")
        }
        assert "wrap_app.State.get" in symbols
        assert "wrap_app.T.get" not in symbols
        assert "wrap_app.Box.tag" in symbols
        assert "wrap_app.T.tag" not in symbols
        inherits = {
            (r[0], r[1])
            for r in conn.execute(
                "SELECT source_fqname, target_fqname FROM symbol_relations "
                "WHERE kind = 'implements'"
            )
        }
        assert ("wrap_app.Box", "wrap_app.MyTrait") in inherits
        assert ("wrap_app.T", "wrap_app.MyTrait") not in inherits
    finally:
        conn.close()


def test_field_chain_and_self_chain_without_workspace_crates() -> None:
    import tree_sitter_rust as tsrust
    from tree_sitter import Language, Parser

    source = (
        b"pub struct App { pub q: Queue }\n"
        b"impl App {\n"
        b"    pub fn run(&self) {}\n"
        b"    pub fn handle(&self) {\n"
        b"        self.lock().await.run();\n"
        b"        self.q.ping();\n"
        b"    }\n"
        b"}\n"
    )
    tree = Parser(Language(tsrust.language())).parse(source)
    facts = extract_facts(
        "rust",
        "src/health.rs",
        source,
        tree,
        "demo.health",
        known_fqnames={
            "demo.health.App",
            "demo.health.App.run",
            "demo.health.App.handle",
            "demo.bg.Queue",
            "demo.bg.Queue.ping",
        },
        known_names={"App": "demo.health.App"},
        field_types={("demo.health.App", "q"): "demo.bg.Queue"},
    )
    calls = {f["name_text"]: f["name_fqname"] for f in facts if f["kind"] == "call"}
    assert calls["self.lock().await.run"] == "demo.health.App.run"
    assert calls["self.q.ping"] == "demo.bg.Queue.ping"


def test_struct_field_super_and_self_relative_paths(tmp_path: Path) -> None:
    conn = _index_repo(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "rel_app"\nversion = "0.1.0"\n',
            "src/lib.rs": "pub mod bg;\npub mod health;\n",
            "src/bg.rs": "pub trait QueueProvider { fn ping(&self); }\n",
            "src/health.rs": (
                "use std::sync::Arc;\n"
                "pub mod sub {\n"
                "    pub struct Inner;\n"
                "    impl Inner { pub fn poke(&self) {} }\n"
                "}\n"
                "pub struct App {\n"
                "    pub q: Option<Arc<dyn super::bg::QueueProvider>>,\n"
                "    pub inner: self::sub::Inner,\n"
                "}\n"
                "pub fn check(app: &App) {\n"
                "    app.q.ping();\n"
                "    app.inner.poke();\n"
                "}\n"
            ),
        },
    )
    try:
        edges = _call_edges(conn)
        assert ("rel_app.health.check", "rel_app.bg.QueueProvider.ping") in edges
        assert ("rel_app.health.check", "rel_app.health.sub.Inner.poke") in edges
    finally:
        conn.close()
