# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-R1: Rust core plugin (units, symbols, imports, Cargo.toml deps)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import tree_sitter_rust as tsrust
from tree_sitter import Language, Parser

from arch_indexer.core.ast_roles import RefRole, classify_ast_roles, collect_imported_packages
from arch_indexer.core.module_identity import ModuleOptions, _segments_by_file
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


def test_rust_use_self_and_multi_super(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "my-crate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src" / "a").mkdir(parents=True)
    (tmp_path / "src" / "lib.rs").write_text("pub mod util;\npub mod a;\n", encoding="utf-8")
    (tmp_path / "src" / "util.rs").write_text("pub fn ping() {}\n", encoding="utf-8")
    (tmp_path / "src" / "a" / "mod.rs").write_text("pub mod b;\n", encoding="utf-8")
    (tmp_path / "src" / "a" / "b.rs").write_text(
        "use super::super::util::ping;\n"
        "use crate::util::{self, ping as p};\n"
        "use crate::a::{self as a_mod};\n\n"
        "pub fn run() {\n    ping();\n    p();\n}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    code = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert code in (0, 2)

    db_path = next((cache_dir / "repos").glob("*/index.db"))
    with sqlite3.connect(db_path) as conn:
        import_refs = {
            row[0]
            for row in conn.execute(
                "SELECT symbol_fqname FROM 'references' WHERE ref_kind = 'import'"
            )
        }
    assert "my_crate.util.ping" in import_refs
    assert "my_crate.util" in import_refs
    assert "my_crate.a" in import_refs
    assert "my_crate.util.self" not in import_refs
    assert "my_crate.a.self" not in import_refs
    assert "my_crate.a.super.util.ping" not in import_refs


def test_rust_inline_mod_scope_and_external_mod_decl(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "my-crate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "service.rs").write_text("pub fn run() {}\n", encoding="utf-8")
    (tmp_path / "src" / "lib.rs").write_text(
        "pub mod service;\n\n"
        "pub mod inner {\n"
        "    use crate::service::run;\n"
        "    pub trait T {\n        fn go(&self);\n    }\n"
        "    pub struct S;\n"
        "    impl T for S {\n        fn go(&self) {\n            run();\n        }\n    }\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    code = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert code in (0, 2)

    db_path = next((cache_dir / "repos").glob("*/index.db"))
    with sqlite3.connect(db_path) as conn:
        import_refs = {
            row[0]
            for row in conn.execute(
                "SELECT symbol_fqname FROM 'references' WHERE ref_kind = 'import'"
            )
        }
    assert "my_crate.service" in import_refs
    assert "my_crate.service.run" in import_refs

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    edges = {(e["source"], e["kind"], e["target"]) for e in graph["edges"]}
    assert ("sym:my_crate.inner.S", "implements", "sym:my_crate.inner.T") in edges
    assert ("sym:my_crate.inner.S.go", "calls", "sym:my_crate.service.run") in edges


def test_rust_mod_rs_module_identity() -> None:
    rows = [
        {"path": "src/lib.rs", "language": "rust", "module": "core_crate"},
        {"path": "src/http/mod.rs", "language": "rust", "module": "core_crate.http"},
        {"path": "src/http/client.rs", "language": "rust", "module": "core_crate.http.client"},
    ]
    segs = _segments_by_file(rows, ModuleOptions())
    assert segs["src/lib.rs"] == ("core_crate",)
    assert segs["src/http/mod.rs"] == ("core_crate", "http")
    assert segs["src/http/client.rs"] == ("core_crate", "http")


def test_rust_pub_use_ast_roles() -> None:
    src = (
        b"pub use serde::Deserialize;\npub(crate) use ::sqlx::PgPool;\nfn f() { sqlx::query(); }\n"
    )
    tree = Parser(Language(tsrust.language())).parse(src)
    pkgs = collect_imported_packages(tree.root_node, "rust", src)
    assert "serde" in pkgs
    assert "sqlx" in pkgs
    assert "pub use serde" not in pkgs

    roles = classify_ast_roles(src, "rust", [(3, 9)])
    assert roles[(3, 9)] == RefRole.PACKAGE_QUALIFIER


def test_rust_workspace_member_boundary(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    (outside / "src").mkdir(parents=True)
    (outside / "Cargo.toml").write_text(
        '[package]\nname = "outside"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (outside / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / "crates" / "ok" / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["../outside", "crates/*", "crates/link"]\n',
        encoding="utf-8",
    )
    (repo / "crates" / "ok" / "Cargo.toml").write_text(
        '[package]\nname = "ok"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (repo / "crates" / "ok" / "src" / "lib.rs").write_text("pub fn y() {}\n", encoding="utf-8")
    (repo / "crates" / "link").symlink_to(outside)

    units = RustPlugin().detect(repo)
    assert {u.name for u in units} == {"ok"}


def test_rust_let_mut_alias_and_constructor_receiver(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "my-crate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "lib.rs").write_text(
        "pub struct Client;\n"
        "impl Client {\n"
        "    pub fn new() -> Self { Client }\n"
        "    pub fn send(&self) {}\n"
        "}\n"
        "pub fn work(mut c2: Client) {\n"
        "    let mut client = Client::new();\n"
        "    client.send();\n"
        "    c2.send();\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    code = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert code in (0, 2)

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    edges = {(e["source"], e["kind"], e["target"]) for e in graph["edges"]}
    assert ("sym:my_crate.work", "calls", "sym:my_crate.Client.send") in edges


def test_rust_std_crates_excluded_from_cargo_deps(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "my-crate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    manifests = discover_manifests(tmp_path, ["Cargo.toml"])
    facts = [
        {
            "kind": "import",
            "file_path": "src/lib.rs",
            "line": 1,
            "name_fqname": "proc_macro::TokenStream",
            "extra_json": json.dumps({"canonical_root": "proc_macro"}),
        },
        {
            "kind": "import",
            "file_path": "src/lib.rs",
            "line": 2,
            "name_fqname": "test::Bencher",
            "extra_json": json.dumps({"canonical_root": "test"}),
        },
        {
            "kind": "import",
            "file_path": "src/lib.rs",
            "line": 3,
            "name_fqname": "serde::Deserialize",
            "extra_json": json.dumps({"canonical_root": "serde"}),
        },
    ]
    deps = build_dependencies(facts, [], manifests)
    dep_pkgs = {(d["ecosystem"], d["package"]) for d in deps["packages"]}
    assert ("cargo", "proc_macro") not in dep_pkgs
    assert ("cargo", "test") not in dep_pkgs
    assert ("cargo", "serde") in dep_pkgs


def test_rust_inline_mod_call_resolution(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "my-crate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "lib.rs").write_text(
        "pub fn helper() {}\n\n"
        "pub mod inner {\n"
        "    pub struct Client;\n"
        "    impl Client {\n"
        "        pub fn new() -> Self { Client }\n"
        "        pub fn send(&self) {}\n"
        "    }\n"
        "    pub fn helper() {}\n"
        "    pub fn run() {\n"
        "        let c = Client::new();\n"
        "        c.send();\n"
        "        helper();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    code = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert code in (0, 2)

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    edges = {(e["source"], e["kind"], e["target"]) for e in graph["edges"]}
    assert ("sym:my_crate.inner.run", "calls", "sym:my_crate.inner.Client.new") in edges
    assert ("sym:my_crate.inner.run", "calls", "sym:my_crate.inner.Client.send") in edges
    assert ("sym:my_crate.inner.run", "calls", "sym:my_crate.inner.helper") in edges
    assert ("sym:my_crate.inner.run", "calls", "sym:my_crate.helper") not in edges


def test_rust_scoped_type_qualifier_preserved(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "my-crate"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "traits.rs").write_text(
        "pub trait Runner {\n    fn run(&self);\n}\n", encoding="utf-8"
    )
    (tmp_path / "src" / "http.rs").write_text(
        "pub struct Client;\nimpl Client {\n    pub fn send(&self) {}\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "other.rs").write_text("pub trait Display {}\n", encoding="utf-8")
    (tmp_path / "src" / "lib.rs").write_text(
        "pub mod traits;\npub mod http;\npub mod other;\n"
        "use crate::traits;\nuse crate::http;\n\n"
        "pub struct User;\n"
        "impl std::fmt::Display for User {}\n"
        "impl traits::Runner for User {\n    fn run(&self) {}\n}\n"
        "pub fn call_http(c: http::Client) {\n    c.send();\n}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    code = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert code in (0, 2)

    graph = json.loads((tmp_path / "docs" / "graph.json").read_text(encoding="utf-8"))
    edges = {(e["source"], e["kind"], e["target"]) for e in graph["edges"]}
    assert ("sym:my_crate.User", "implements", "sym:my_crate.traits.Runner") in edges
    assert ("sym:my_crate.User", "implements", "sym:my_crate.other.Display") not in edges
    assert ("sym:my_crate.call_http", "calls", "sym:my_crate.http.Client.send") in edges


def test_rust_workspace_member_dot_includes_root_package(tmp_path: Path) -> None:
    # Cargo allows the workspace root package to list itself as a member
    # (ripgrep: members = [".", "crates/*"]); detect() must not crash on it.
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "rg-root"\nversion = "0.1.0"\n\n'
        '[workspace]\nmembers = [".", "./", "crates/*"]\n',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    sub = tmp_path / "crates" / "grep-core"
    (sub / "src").mkdir(parents=True)
    (sub / "Cargo.toml").write_text(
        '[package]\nname = "grep-core"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (sub / "src" / "lib.rs").write_text("pub fn search() {}\n", encoding="utf-8")

    units = RustPlugin().detect(tmp_path)
    assert {u.name for u in units} == {"rg_root", "grep_core"}


def test_rust_bin_target_custom_path_fqname_and_crate_use(tmp_path: Path) -> None:
    """[[bin]] with a custom path (e.g. ripgrep's crates/core/main.rs) roots its module tree."""
    from arch_indexer.reach import query_reach

    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "ripgrep-demo"\nversion = "0.1.0"\n\n'
        '[[bin]]\nname = "rg"\npath = "crates/core/main.rs"\n',
        encoding="utf-8",
    )
    (tmp_path / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
    flags_dir = tmp_path / "crates" / "core" / "flags"
    flags_dir.mkdir(parents=True)
    (tmp_path / "crates" / "core" / "main.rs").write_text(
        "mod flags;\n\nfn main() {\n    flags::parse::parse();\n}\n",
        encoding="utf-8",
    )
    (flags_dir / "mod.rs").write_text(
        "pub mod config;\npub mod parse;\n",
        encoding="utf-8",
    )
    (flags_dir / "parse.rs").write_text(
        "use crate::flags::config::args;\n\npub fn parse() {\n    let _ = args();\n}\n",
        encoding="utf-8",
    )
    (flags_dir / "config.rs").write_text(
        "pub fn args() -> Vec<String> {\n    Vec::new()\n}\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / ".cache"
    code = run_index(tmp_path, offline=True, cache_dir=cache_dir)
    assert code in (0, 2)

    db_path = next((cache_dir / "repos").glob("*/index.db"))
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        sym_fqnames = {row[0] for row in conn.execute("SELECT fqname FROM symbols")}
        assert "rg.main" in sym_fqnames
        assert "rg.flags.config.args" in sym_fqnames
        assert "ripgrep_demo.build.main" in sym_fqnames
        assert "ripgrep_demo.crates.core.main" not in sym_fqnames

        reach = query_reach(conn, "rg::flags::config::args", repo=tmp_path)
        assert reach["target"] == "rg.flags.config.args"
        assert any(
            (c.get("entrypoint") or {}).get("symbol_fqname") == "rg.main"
            for c in reach.get("chains", [])
        )
