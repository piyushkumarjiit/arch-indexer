# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-R1: Rust core plugin (units, symbols, imports, Cargo.toml deps)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import tree_sitter_rust as tsrust
from tree_sitter import Language, Parser

from arch_indexer.core.plugin_types import ecosystem_for_language
from arch_indexer.core.toolchain import detect_languages
from arch_indexer.dependencies import build_dependencies, discover_manifests
from arch_indexer.indexer import run_index
from arch_indexer.plugins.rust_plugin import RustPlugin


def test_rust_grammar_abi_14_loads_and_parses() -> None:
    lang = Language(tsrust.language())
    parser = Parser(lang)
    sample = b"""
/// A sample user model.
#[derive(Debug, Clone)]
pub struct User {
    pub id: u64,
}

pub trait Runner {
    fn run(&self);
}

impl Runner for User {
    fn run(&self) {
        println!("running {}", self.id);
    }
}
"""
    tree = parser.parse(sample)
    assert tree.root_node.has_error is False


def test_cargo_workspace_units_and_dependencies(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\nserde = "1.0"\n',
        encoding="utf-8",
    )
    core_dir = tmp_path / "crates" / "core-crate"
    (core_dir / "src").mkdir(parents=True)
    (core_dir / "Cargo.toml").write_text(
        '[package]\nname = "core-crate"\nversion = "0.1.0"\n\n[dependencies]\nanyhow = "1.0"\n',
        encoding="utf-8",
    )
    (core_dir / "src" / "lib.rs").write_text("pub mod service;\n", encoding="utf-8")
    (core_dir / "src" / "service.rs").write_text("pub fn run() {}\n", encoding="utf-8")

    app_dir = tmp_path / "crates" / "app-crate"
    (app_dir / "src").mkdir(parents=True)
    (app_dir / "Cargo.toml").write_text(
        '[package]\nname = "app-crate"\nversion = "0.1.0"\n\n'
        '[dependencies]\ncore-crate = { path = "../core-crate" }\n',
        encoding="utf-8",
    )
    (app_dir / "src" / "main.rs").write_text(
        "use core_crate::service::run;\n\nfn main() {\n    run();\n}\n",
        encoding="utf-8",
    )

    assert ecosystem_for_language("rust") == "cargo"
    assert "rust" in detect_languages(tmp_path)

    plugin = RustPlugin()
    units = plugin.detect(tmp_path)
    assert {u.name for u in units} == {"core_crate", "app_crate"}

    manifests = discover_manifests(
        tmp_path,
        ["Cargo.toml", "crates/core-crate/Cargo.toml", "crates/app-crate/Cargo.toml"],
    )
    deps = build_dependencies([], [], manifests)
    dep_pkgs = {(d["ecosystem"], d["package"]) for d in deps["packages"]}
    assert ("cargo", "serde") in dep_pkgs
    assert ("cargo", "anyhow") in dep_pkgs


def test_rust_symbols_trait_impl_and_cross_crate_use(tmp_path: Path) -> None:
    core_dir = tmp_path / "crates" / "core-crate"
    (core_dir / "src").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/*"]\n', encoding="utf-8")
    (core_dir / "Cargo.toml").write_text(
        '[package]\nname = "core-crate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (core_dir / "src" / "lib.rs").write_text("pub mod service;\n", encoding="utf-8")
    (core_dir / "src" / "service.rs").write_text(
        "pub struct S;\npub trait T {\n    fn run(&self);\n}\n"
        "impl T for S {\n    fn run(&self) {}\n}\n"
        "pub fn execute() {}\n",
        encoding="utf-8",
    )

    app_dir = tmp_path / "crates" / "app-crate"
    (app_dir / "src").mkdir(parents=True)
    (app_dir / "Cargo.toml").write_text(
        '[package]\nname = "app-crate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (app_dir / "src" / "main.rs").write_text(
        "use core_crate::service::execute;\n\npub fn start() {\n    execute();\n}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    code = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert code in (0, 2)

    # Incremental no-op re-index produces zero delta.
    code2 = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert code2 in (0, 2)

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    delta_path = next((cache_dir / "repos").glob("*/index-delta.json"))
    delta = json.loads(delta_path.read_text(encoding="utf-8"))
    assert delta["counts"] and all(v == 0 for v in delta["counts"].values())
    node_ids = {n["id"] for n in graph["nodes"]}
    assert "sym:core_crate.service.S" in node_ids
    assert "sym:core_crate.service.T" in node_ids

    db_path = next((cache_dir / "repos").glob("*/index.db"))
    with sqlite3.connect(db_path) as conn:
        sym_fqnames = {row[0] for row in conn.execute("SELECT fqname FROM symbols")}
        import_refs = {
            (row[0], row[1])
            for row in conn.execute("SELECT ref_kind, symbol_fqname FROM 'references'")
        }
    assert "core_crate.service.S.run" in sym_fqnames
    assert ("import", "core_crate.service.execute") in import_refs

    edges = {(e["source"], e["kind"], e["target"]) for e in graph["edges"]}
    assert ("sym:core_crate.service.S", "implements", "sym:core_crate.service.T") in edges
    assert ("sym:app_crate.start", "calls", "sym:core_crate.service.execute") in edges
