# SPDX-License-Identifier: FSL-1.1-ALv2
"""Behavioural tests for Rust ``pub use`` / ``pub extern crate`` re-export resolution."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.indexer import run_index
from arch_indexer.query import SymbolNotFoundError, query_def, resolve_symbol
from arch_indexer.reach import query_reach


def _index_repo(repo_dir: Path, cache_dir: Path) -> Path:
    code = run_index(repo_dir, offline=True, cache_dir=cache_dir)
    assert code in (0, 2)
    return next((cache_dir / "repos").glob("*/index.db"))


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def test_nested_group_type_reexport_and_method_lookup(tmp_path: Path) -> None:
    """RC-03 / RC-04 shape: ``pub use crate::{decompress::{DecompressionReaderBuilder}};``."""
    crate_dir = tmp_path / "crates" / "cli"
    (crate_dir / "src").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/*"]\n', encoding="utf-8")
    (crate_dir / "Cargo.toml").write_text(
        '[package]\nname = "grep-cli"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (crate_dir / "src" / "lib.rs").write_text(
        "mod decompress;\npub use crate::{\n    decompress::{DecompressionReaderBuilder},\n};\n",
        encoding="utf-8",
    )
    (crate_dir / "src" / "decompress.rs").write_text(
        "pub struct DecompressionReaderBuilder;\n\n"
        "impl DecompressionReaderBuilder {\n"
        "    pub fn build(&self) {}\n"
        "}\n",
        encoding="utf-8",
    )

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        defs = query_def(conn, "grep_cli::DecompressionReaderBuilder::build")
        assert [d["fqname"] for d in defs] == [
            "grep_cli.decompress.DecompressionReaderBuilder.build"
        ]
        res = resolve_symbol(conn, "grep_cli::DecompressionReaderBuilder::build")
        assert res.match_kind == "reexport"
        reach = query_reach(conn, "grep_cli::DecompressionReaderBuilder::build")
        assert reach["query"] == "grep_cli::DecompressionReaderBuilder::build"
        assert "grep_cli.decompress.DecompressionReaderBuilder.build" in reach["targets"]


def test_function_reexport_colliding_with_mod_decl(tmp_path: Path) -> None:
    """RC-05 shape: ``mod hostname; pub use crate::{hostname::hostname};``."""
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "grep-cli"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src" / "lib.rs").write_text(
        "mod hostname;\npub use crate::{\n    hostname::hostname,\n};\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "hostname.rs").write_text(
        'pub fn hostname() -> String { String::from("host") }\n',
        encoding="utf-8",
    )

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        res = resolve_symbol(conn, "grep_cli::hostname")
        assert res.match_kind == "reexport"
        assert res.fqnames == ["grep_cli.hostname.hostname"]
        assert len(res.definitions) == 1
        defs = query_def(conn, "grep_cli::hostname")
        assert [d["fqname"] for d in defs] == ["grep_cli.hostname.hostname"]
        reach = query_reach(conn, "grep_cli::hostname")
        assert "grep_cli.hostname.hostname" in reach["targets"]


def test_pub_crate_as_rename_and_underscore_ignored(tmp_path: Path) -> None:
    """``pub(crate) use ... as alias;`` resolves; ``as _`` is ignored."""
    (tmp_path / "src" / "flags" / "doc").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "rg"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src" / "lib.rs").write_text("pub mod flags;\n", encoding="utf-8")
    (tmp_path / "src" / "flags" / "mod.rs").write_text(
        "pub mod doc;\n"
        "pub(crate) use crate::flags::{\n"
        "    doc::man::generate as generate_man_page,\n"
        "};\n"
        "pub use crate::flags::doc::man::Hidden as _;\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "flags" / "doc" / "mod.rs").write_text("pub mod man;\n", encoding="utf-8")
    (tmp_path / "src" / "flags" / "doc" / "man.rs").write_text(
        "pub trait Hidden {}\npub fn generate() {}\n",
        encoding="utf-8",
    )

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        defs = query_def(conn, "rg::flags::generate_man_page")
        assert [d["fqname"] for d in defs] == ["rg.flags.doc.man.generate"]
        rows = conn.execute(
            "SELECT source_fqname, target_fqname FROM symbol_relations WHERE kind = 'reexports'"
        ).fetchall()
        sources = {row["source_fqname"] for row in rows}
        assert "rg.flags._" not in sources


def test_chained_self_reexport(tmp_path: Path) -> None:
    """2-hop chain: ``pub use self::mmap::MmapChoice;`` -> ``pub use crate::searcher::...``."""
    (tmp_path / "src" / "searcher").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "grep-searcher"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src" / "lib.rs").write_text(
        "mod searcher;\npub use crate::searcher::MmapChoice;\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "searcher" / "mod.rs").write_text(
        "mod mmap;\npub use self::mmap::MmapChoice;\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "searcher" / "mmap.rs").write_text(
        "pub struct MmapChoice;\n",
        encoding="utf-8",
    )

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        defs = query_def(conn, "grep_searcher::MmapChoice")
        assert [d["fqname"] for d in defs] == ["grep_searcher.searcher.mmap.MmapChoice"]


def test_relative_submodule_reexport(tmp_path: Path) -> None:
    """axum-realworld shape: ``mod error; pub use error::{Error, ResultExt};``."""
    (tmp_path / "src" / "http").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src" / "lib.rs").write_text("pub mod http;\n", encoding="utf-8")
    (tmp_path / "src" / "http" / "mod.rs").write_text(
        "mod error;\npub use error::{Error, ResultExt};\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "http" / "error.rs").write_text(
        "pub struct Error;\npub trait ResultExt {}\n",
        encoding="utf-8",
    )

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        defs = query_def(conn, "app::http::Error")
        assert [d["fqname"] for d in defs] == ["app.http.error.Error"]
        defs_ext = query_def(conn, "app::http::ResultExt")
        assert [d["fqname"] for d in defs_ext] == ["app.http.error.ResultExt"]


def test_private_relative_use_keeps_import_classification(tmp_path: Path) -> None:
    """A non-``pub`` relative ``use`` next to ``mod`` is not turned into an internal import."""
    (tmp_path / "src" / "http").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src" / "lib.rs").write_text("pub mod http;\n", encoding="utf-8")
    (tmp_path / "src" / "http" / "mod.rs").write_text(
        "mod error;\nuse error::Error;\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "http" / "error.rs").write_text(
        "pub struct Error;\n",
        encoding="utf-8",
    )

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        import_targets = {
            row["symbol_fqname"]
            for row in conn.execute(
                "SELECT symbol_fqname FROM \"references\" WHERE ref_kind = 'import'"
            )
        }
        assert "app.http.error.Error" not in import_targets
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM symbol_relations WHERE kind = 'reexports'"
            ).fetchone()[0]
            == 0
        )
        with pytest.raises(SymbolNotFoundError):
            query_def(conn, "app::http::Error")


def test_cfg_gated_variants_return_every_target(tmp_path: Path) -> None:
    """``#[cfg(unix)] pub use unix::X; #[cfg(windows)] pub use windows::X;`` yields both defs."""
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "pager"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src" / "lib.rs").write_text(
        "mod unix;\nmod windows;\n"
        "#[cfg(unix)]\npub use crate::unix::Pager;\n"
        "#[cfg(windows)]\npub use crate::windows::Pager;\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "unix.rs").write_text("pub struct Pager;\n", encoding="utf-8")
    (tmp_path / "src" / "windows.rs").write_text("pub struct Pager;\n", encoding="utf-8")

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        resolution = resolve_symbol(conn, "pager::Pager")
        assert resolution.match_kind == "reexport"
        assert resolution.fqnames == ["pager.unix.Pager", "pager.windows.Pager"]
        defs = query_def(conn, "pager::Pager")
        assert sorted(d["fqname"] for d in defs) == ["pager.unix.Pager", "pager.windows.Pager"]


def test_external_ignored_cycle_safe_and_no_fuzzy_fallback(tmp_path: Path) -> None:
    """External re-exports are ignored; cycles terminate; missing members raise."""
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "grep-pcre2"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src" / "lib.rs").write_text(
        "pub use ext_crate::foo;\n"
        "mod real;\n"
        "pub use crate::real::Builder;\n"
        "pub use crate::b::Cycle;\n"
        "pub mod b { pub use crate::Cycle; }\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "real.rs").write_text(
        "pub struct Builder;\nimpl Builder {\n    pub fn build(&self) {}\n}\n",
        encoding="utf-8",
    )

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        rels = {
            (row["source_fqname"], row["target_fqname"])
            for row in conn.execute(
                "SELECT source_fqname, target_fqname FROM symbol_relations WHERE kind = 'reexports'"
            )
        }
        assert all(not tgt.startswith("ext_crate") for _, tgt in rels)

        with pytest.raises(SymbolNotFoundError):
            query_def(conn, "grep_pcre2::Cycle")

        with pytest.raises(SymbolNotFoundError):
            query_def(conn, "grep_pcre2::Builder::nonexistent")

        with pytest.raises(SymbolNotFoundError):
            query_def(conn, "grep_pcre2::NoSuchBuilder::build")


def test_pub_extern_crate_alias_reexport(tmp_path: Path) -> None:
    """Facade crate shape: ``pub extern crate grep_cli as cli;``."""
    (tmp_path / "crates" / "grep" / "src").mkdir(parents=True)
    (tmp_path / "crates" / "cli" / "src").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/*"]\n', encoding="utf-8")
    (tmp_path / "crates" / "grep" / "Cargo.toml").write_text(
        '[package]\nname = "grep"\nversion = "0.1.0"\n'
        '[dependencies]\ngrep-cli = { path = "../cli" }\n',
        encoding="utf-8",
    )
    (tmp_path / "crates" / "grep" / "src" / "lib.rs").write_text(
        "pub extern crate grep_cli as cli;\n",
        encoding="utf-8",
    )
    (tmp_path / "crates" / "cli" / "Cargo.toml").write_text(
        '[package]\nname = "grep-cli"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "crates" / "cli" / "src" / "lib.rs").write_text(
        "mod hostname;\npub use crate::hostname::hostname;\n",
        encoding="utf-8",
    )
    (tmp_path / "crates" / "cli" / "src" / "hostname.rs").write_text(
        'pub fn hostname() -> String { String::from("h") }\n',
        encoding="utf-8",
    )

    db_path = _index_repo(tmp_path, tmp_path / ".cache")
    with _connect(db_path) as conn:
        defs = query_def(conn, "grep::cli::hostname")
        assert [d["fqname"] for d in defs] == ["grep_cli.hostname.hostname"]


def test_incremental_edit_updates_reexports(tmp_path: Path) -> None:
    """Renaming a ``pub use`` and re-indexing drops the old alias and resolves the new one."""
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    lib_rs = tmp_path / "src" / "lib.rs"
    lib_rs.write_text(
        "mod inner;\npub use crate::inner::run as old_name;\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "inner.rs").write_text("pub fn run() {}\n", encoding="utf-8")
    cache_dir = tmp_path / ".cache"

    db_path = _index_repo(tmp_path, cache_dir)
    with _connect(db_path) as conn:
        assert [d["fqname"] for d in query_def(conn, "demo::old_name")] == ["demo.inner.run"]

    lib_rs.write_text(
        "mod inner;\npub use crate::inner::run as new_name;\n",
        encoding="utf-8",
    )
    db_path = _index_repo(tmp_path, cache_dir)
    with _connect(db_path) as conn:
        assert [d["fqname"] for d in query_def(conn, "demo::new_name")] == ["demo.inner.run"]
        with pytest.raises(SymbolNotFoundError):
            query_def(conn, "demo::old_name")
