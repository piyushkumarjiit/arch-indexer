# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for A-6b2: Rust reach closure (trait/router/CLI/reexport/return-type chains)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.indexer import run_index
from arch_indexer.reach import query_reach


def _index_crate(root: Path, name: str, files: dict[str, str]) -> sqlite3.Connection:
    (root / "Cargo.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache_dir = root / ".cache"
    assert run_index(root, offline=True, cache_dir=cache_dir) in (0, 2)
    return sqlite3.connect(next((cache_dir / "repos").glob("*/index.db")))


def test_rust_cli_submod_reexport_and_macro_reach(tmp_path: Path) -> None:
    conn = _index_crate(
        tmp_path,
        "cli_demo",
        {
            "src/lib.rs": (
                "pub mod cli;\n"
                "pub mod flags;\n"
                "pub use cli::execute;\n"
                "fn secret_helper() -> i32 { 1 }\n"
                'pub fn build_payload() { let _ = json!({ "v": secret_helper() }); }\n'
            ),
            "src/cli.rs": "pub fn execute() { crate::build_payload(); }\n",
            "src/flags/mod.rs": "pub mod parse;\npub use parse::parse;\n",
            "src/flags/parse.rs": "pub fn parse() -> i32 { 42 }\n",
            "src/main.rs": (
                "mod flags;\n"
                "fn main() {\n"
                "    let _ = flags::parse();\n"
                "    cli_demo::execute();\n"
                "}\n"
            ),
        },
    )
    try:
        assert query_reach(conn, "cli_demo.flags.parse.parse")["count"] >= 1
        assert query_reach(conn, "cli_demo.cli.execute")["count"] >= 1
        assert query_reach(conn, "cli_demo.secret_helper")["count"] >= 1
    finally:
        conn.close()


def test_rust_turbofish_tuple_struct_and_trait_dispatch_reach(tmp_path: Path) -> None:
    conn = _index_crate(
        tmp_path,
        "trait_demo",
        {
            "src/bg.rs": (
                "pub trait Driver { fn dequeue(); }\n"
                "pub struct PgDriver;\n"
                "impl Driver for PgDriver { fn dequeue() { pg_dequeue(); } }\n"
                "pub fn pg_dequeue() {}\n"
                "pub struct Registry;\n"
                "impl Registry { pub fn run<D: Driver>(&self) { D::dequeue(); } }\n"
                "pub trait QueueProvider { fn ping(&self); fn run(&self); }\n"
                "pub struct Queue(pub Box<dyn QueueProvider>);\n"
                "impl Queue {\n"
                "    pub fn ping(&self) { self.0.ping(); }\n"
                "    pub fn run(&self) { self.0.run(); }\n"
                "}\n"
                "pub struct PgQueue { pub registry: Registry }\n"
                "impl QueueProvider for PgQueue {\n"
                "    fn ping(&self) { pg_ping(); }\n"
                "    fn run(&self) { self.registry.run::<PgDriver>(); }\n"
                "}\n"
                "pub fn pg_ping() {}\n"
            ),
            "src/main.rs": (
                "mod bg;\n"
                "use bg::{PgQueue, Queue, QueueProvider};\n"
                "pub struct Ctx { pub queue: Option<Queue> }\n"
                "fn start<H>() { }\n"
                "fn dispatch_common<H>(ctx: &Ctx) {\n"
                "    if let Some(q) = &ctx.queue { q.ping(); q.run(); }\n"
                "}\n"
                "fn main() {\n"
                "    let ctx = Ctx { queue: None };\n"
                "    start::<()>();\n"
                "    dispatch_common::<()>(&ctx);\n"
                "}\n"
            ),
        },
    )
    try:
        assert query_reach(conn, "trait_demo.bg.pg_ping")["count"] >= 1
        assert query_reach(conn, "trait_demo.bg.pg_dequeue")["count"] >= 1
    finally:
        conn.close()


def test_rust_return_type_struct_literal_and_closure_reach(tmp_path: Path) -> None:
    conn = _index_crate(
        tmp_path,
        "ret_demo",
        {
            "src/main.rs": (
                "pub struct Worker;\n"
                "impl Worker { pub fn work(&self) { leaf_work(); } }\n"
                "pub fn leaf_work() {}\n"
                "pub struct Args;\n"
                "impl Args { pub fn make_worker(&self) -> Result<Worker, ()> { Ok(Worker) } }\n"
                "pub struct AuthUser { pub id: i64 }\n"
                "impl AuthUser { pub fn to_jwt(&self) -> i64 { self.id } }\n"
                "pub struct Store;\n"
                "impl Store { pub fn create_task_in(&self) { leaf_store(); } }\n"
                "pub fn leaf_store() {}\n"
                "fn with_store<F: FnOnce(&Store)>(f: F) { f(&Store); }\n"
                "fn main() {\n"
                "    let args = Args;\n"
                "    if let Ok(w) = args.make_worker() { w.work(); }\n"
                "    let _ = AuthUser { id: 1 }.to_jwt();\n"
                "    with_store(|s| s.create_task_in());\n"
                "}\n"
            )
        },
    )
    try:
        assert query_reach(conn, "ret_demo.leaf_work")["count"] >= 1
        assert query_reach(conn, "ret_demo.AuthUser.to_jwt")["count"] >= 1
        assert query_reach(conn, "ret_demo.leaf_store")["count"] >= 1
    finally:
        conn.close()


def test_rust_chain_wrappers_and_annotated_tuple_struct_reach(tmp_path: Path) -> None:
    conn = _index_crate(
        tmp_path,
        "chain_demo",
        {
            "src/main.rs": (
                "pub trait Provider { fn ping(&self); }\n"
                "pub struct PgProvider;\n"
                "impl Provider for PgProvider { fn ping(&self) { leaf_ping(); } }\n"
                "pub fn leaf_ping() {}\n"
                "pub struct Queue(\n"
                "    /// primary provider\n"
                "    #[allow(dead_code)]\n"
                "    pub Box<dyn Provider>,\n"
                "    /* tag */\n"
                "    u32,\n"
                ");\n"
                "impl Queue { pub fn ping(&self) { self.0.ping(); } }\n"
                "pub struct Ctx { pub queue: Option<Queue> }\n"
                "fn run_chain(ctx: &Ctx) {\n"
                "    ctx.queue.as_ref().unwrap().ping();\n"
                "}\n"
                "fn main() {\n"
                "    let ctx = Ctx { queue: None };\n"
                "    run_chain(&ctx);\n"
                "}\n"
            )
        },
    )
    try:
        assert query_reach(conn, "chain_demo.leaf_ping")["count"] >= 1
    finally:
        conn.close()


def test_rust_bare_call_and_macro_method_call_precision(tmp_path: Path) -> None:
    conn = _index_crate(
        tmp_path,
        "prec_demo",
        {
            "src/main.rs": (
                "pub fn free_leaf() {}\n"
                "pub fn run() { free_leaf(); }\n"
                "pub struct Worker {}\n"
                "impl Worker {\n"
                "    pub fn run(&self) { run(); }\n"
                "}\n"
                "pub fn parse() -> i32 { 1 }\n"
                "pub fn format_val(s: &str) {\n"
                '    println!("{}", s.parse());\n'
                '    let _ = json!({ "v": s.parse(), "n": other_mod::parse() });\n'
                "}\n"
                "fn main() {\n"
                "    let w = Worker {};\n"
                "    w.run();\n"
                '    format_val("42");\n'
                "}\n"
            )
        },
    )
    try:
        assert query_reach(conn, "prec_demo.free_leaf")["count"] >= 1
        assert query_reach(conn, "prec_demo.parse")["count"] == 0
        worker_run_calls = conn.execute(
            'SELECT COUNT(*) FROM "references" WHERE symbol_fqname = ?',
            ("prec_demo.Worker.run",),
        ).fetchone()[0]
        assert worker_run_calls == 1
    finally:
        conn.close()


def test_rust_uniq_fallback_methods_only_and_known_receiver(tmp_path: Path) -> None:
    conn = _index_crate(
        tmp_path,
        "uniq_demo",
        {
            "src/main.rs": (
                "pub fn parse() -> i32 { 1 }\n"
                "pub struct Other {}\n"
                "impl Other { pub fn clone(&self) -> i32 { 2 } }\n"
                "pub struct Worker {}\n"
                "impl Worker { pub fn work(&self) {} }\n"
                "pub struct Store;\n"
                "impl Store { pub fn create_task_in(&self) {} }\n"
                "fn with_store<F: FnOnce(&Store)>(f: F) { f(&Store); }\n"
                "fn main() {\n"
                '    let _ = "42".parse();\n'
                "    let w = Worker {};\n"
                "    let _ = w.clone();\n"
                "    w.work();\n"
                "    with_store(|s| s.create_task_in());\n"
                "}\n"
            )
        },
    )
    try:
        assert query_reach(conn, "uniq_demo.parse")["count"] == 0
        assert query_reach(conn, "uniq_demo.Other.clone")["count"] == 0
        assert query_reach(conn, "uniq_demo.Worker.work")["count"] >= 1
        assert query_reach(conn, "uniq_demo.Store.create_task_in")["count"] >= 1
    finally:
        conn.close()
