# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for C# (scip-dotnet) and Rust (rust-analyzer) Tier-1 SCIP & Tier-2 capability."""

from __future__ import annotations

import shutil
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer import scip_pb2
from arch_indexer.core.doctor import format_doctor_report, run_doctor
from arch_indexer.core.plugin_types import IndexingTier, IndexUnit
from arch_indexer.core.toolchain import (
    ToolStatus,
    check_host_runtimes,
    check_tool_status,
    format_status_report,
    get_toolchain_status,
    load_toolchain_manifest,
)
from arch_indexer.plugins.base import FallbackSignal
from arch_indexer.plugins.csharp_plugin import CSharpPlugin
from arch_indexer.plugins.rust_plugin import RustPlugin
from arch_indexer.plugins.scip import _starts_import, parse_scip_symbol


def _write_scip(path: Path, rel_path: str, sym: str, call_sym: str, line: int) -> None:
    idx = scip_pb2.Index()
    idx.metadata.text_document_encoding = scip_pb2.UTF8
    doc = idx.documents.add(relative_path=rel_path)
    doc.symbols.add(symbol=sym, kind=scip_pb2.SymbolInformation.Kind.Method)
    doc.occurrences.add(
        range=[line - 1, 0, line - 1, 4], symbol=sym, symbol_roles=scip_pb2.Definition
    )
    doc.occurrences.add(range=[line, 4, line, 8], symbol=call_sym, symbol_roles=0)
    path.write_bytes(idx.SerializeToString())


def test_toolchain_manifest_and_tier2_capability_reporting(tmp_path: Path) -> None:
    manifest = load_toolchain_manifest()
    assert {"scip-dotnet", "rust-analyzer"} <= set(manifest["tools"])
    (tmp_path / "Program.cs").write_text("namespace App; class C { void M() {} }\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.rs").write_text("fn main() {}\n")
    with patch("arch_indexer.core.toolchain.shutil.which", return_value=None):
        runtimes = check_host_runtimes(tmp_path)
        assert runtimes["dotnet"].available is False and runtimes["cargo"].available is False
        assert check_tool_status("scip-dotnet", cache_dir=tmp_path / "cache").installed is False
        assert check_tool_status("rust-analyzer", cache_dir=tmp_path / "cache").installed is False
        status_txt = format_status_report(get_toolchain_status(tmp_path, cache_dir=tmp_path / "c"))
        assert "Tier-2 tree-sitter fallback" in status_txt
        doc = run_doctor(tmp_path, cache_dir=tmp_path / "c")
        assert doc["capabilities"]["csharp"] == "tier2"
        assert doc["capabilities"]["rust"] == "tier2"
        assert "tier2" in format_doctor_report(doc)


def test_scip_helpers_and_tier1_fallback_without_sdk(tmp_path: Path) -> None:
    assert _starts_import("using System;", "csharp")
    assert _starts_import("pub use crate::foo;", "rust")
    assert parse_scip_symbol("scip-dotnet nuget Pkg 1.0 App/Svc#Run().")[1] == "App.Svc.Run"
    assert parse_scip_symbol("rust-analyzer cargo crate 0.1 mod/Svc#run().")[1] == "mod.Svc.run"
    cs = tmp_path / "Svc.cs"
    rs = tmp_path / "main.rs"
    cs.write_text("namespace App; class Svc { void Run() {} }\n")
    rs.write_text("fn main() {}\n")
    with patch("arch_indexer.core.toolchain.shutil.which", return_value=None):
        cs_res = CSharpPlugin().index_unit_tier1(
            IndexUnit("csharp:root", "root", "csharp", tmp_path, [cs]), {}
        )
        rs_res = RustPlugin().index_unit_tier1(
            IndexUnit("rust:root", "root", "rust", tmp_path, [rs]), {}
        )
    assert isinstance(cs_res, FallbackSignal) and cs_res.reason == "tool_unavailable"
    assert isinstance(rs_res, FallbackSignal) and rs_res.reason == "tool_unavailable"


@pytest.mark.parametrize(
    ("lang", "rel", "src", "sym", "call_sym", "plugin_cls"),
    [
        (
            "csharp",
            "Svc.cs",
            (
                "namespace App;\nclass Svc {\n  void Run() {\n    Helper();\n  }\n"
                "  void Helper() {}\n}\n"
            ),
            "scip-dotnet nuget P 1 App/Svc#Run().",
            "scip-dotnet nuget P 1 App/Svc#Helper().",
            CSharpPlugin,
        ),
        (
            "rust",
            "main.rs",
            "fn run() {\n    helper();\n}\nfn helper() {}\n",
            "rust-analyzer cargo c 1 main/run().",
            "rust-analyzer cargo c 1 main/helper().",
            RustPlugin,
        ),
    ],
)
def test_mocked_tier1_scip_ingestion_matches_or_exceeds_tier2(
    tmp_path: Path, lang: str, rel: str, src: str, sym: str, call_sym: str, plugin_cls: type
) -> None:
    f = tmp_path / rel
    f.write_text(src)
    unit = IndexUnit(f"{lang}:root", "root", lang, tmp_path, [f])
    plugin = plugin_cls()
    tier2 = plugin.index_unit_tier2(unit)
    rt_name = "dotnet" if lang == "csharp" else "cargo"
    tool_name = "scip-dotnet" if lang == "csharp" else "rust-analyzer"

    def fake_run(cmd, cwd, **_kw):
        _write_scip(Path(cwd) / "index.scip", rel, sym, call_sym, 3 if lang == "csharp" else 1)
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={rt_name: type("R", (), {"available": True, "message": "OK"})()},
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=type("T", (), {"installed": True, "install_path": Path(tool_name)})(),
        ),
        patch("arch_indexer.plugins.scip.subprocess.run", side_effect=fake_run),
    ):
        t1 = plugin.index_unit_tier1(unit, {"cache_dir": str(tmp_path / "cache")})
    assert not isinstance(t1, FallbackSignal)
    assert t1.tier == IndexingTier.TIER1
    assert len(t1.references) >= len(tier2.references)


@pytest.mark.skipif(
    not (shutil.which("dotnet") and shutil.which("scip-dotnet")),
    reason="dotnet SDK / scip-dotnet not installed on host",
)
def test_live_scip_dotnet_smoke(tmp_path: Path) -> None:
    assert check_host_runtimes(tmp_path)["dotnet"].available


@pytest.mark.skipif(
    not (shutil.which("cargo") and shutil.which("rust-analyzer")),
    reason="cargo / rust-analyzer not installed on host",
)
def test_live_rust_analyzer_smoke(tmp_path: Path) -> None:
    assert check_host_runtimes(tmp_path)["cargo"].available


def test_csharp_subdir_csproj_sets_work_dir_for_tier1(tmp_path: Path) -> None:
    sub = tmp_path / "src" / "App"
    sub.mkdir(parents=True)
    (sub / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"></Project>\n')
    (sub / "Program.cs").write_text("namespace App; class C { void M() {} }\n")
    plugin = CSharpPlugin()
    units = plugin.detect(tmp_path)
    assert len(units) == 1
    seen_cwds: list[Path] = []

    def fake_run(cmd, cwd, **_kw):
        seen_cwds.append(Path(cwd))
        out_idx = cmd.index("--output") + 1
        _write_scip(
            Path(cmd[out_idx]),
            "Program.cs",
            "scip-dotnet nuget P 1 App/C#M().",
            "scip-dotnet nuget P 1 App/C#M().",
            1,
        )
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={"dotnet": type("R", (), {"available": True, "message": "OK"})()},
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=type("T", (), {"installed": True, "install_path": Path("scip-dotnet")})(),
        ),
        patch("arch_indexer.plugins.scip.subprocess.run", side_effect=fake_run),
    ):
        res = plugin.index_unit_tier1(units[0], {"cache_dir": str(tmp_path / "cache")})
    assert not isinstance(res, FallbackSignal)
    assert seen_cwds == [sub]


def test_scip_tier1_preserves_preexisting_index_and_handles_move_oserror(tmp_path: Path) -> None:
    rs = tmp_path / "main.rs"
    rs.write_text("fn main() {}\n")
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "app"\nversion = "0.1.0"\n')
    preexisting = tmp_path / "index.scip"
    preexisting.write_bytes(b"preexisting-user-data")
    unit = IndexUnit(
        "rust:root", "root", "rust", tmp_path, [rs], metadata={"cargo_toml": "Cargo.toml"}
    )
    plugin = RustPlugin()

    def fail_run(_cmd, cwd, **_kw):
        return type("P", (), {"returncode": 1, "stdout": "", "stderr": "ra failed"})()

    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={"cargo": type("R", (), {"available": True, "message": "OK"})()},
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=type(
                "T", (), {"installed": True, "install_path": Path("rust-analyzer")}
            )(),
        ),
        patch("arch_indexer.plugins.scip.subprocess.run", side_effect=fail_run),
    ):
        res = plugin.index_unit_tier1(unit, {"cache_dir": str(tmp_path / "cache")})
    assert isinstance(res, FallbackSignal) and res.reason == "build_failure"
    assert preexisting.read_bytes() == b"preexisting-user-data"

    preexisting.unlink()

    def ok_run(cmd, cwd, **_kw):
        _write_scip(
            Path(cwd) / "index.scip",
            "main.rs",
            "rust-analyzer cargo c 1 main/main().",
            "rust-analyzer cargo c 1 main/main().",
            1,
        )
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={"cargo": type("R", (), {"available": True, "message": "OK"})()},
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=type(
                "T", (), {"installed": True, "install_path": Path("rust-analyzer")}
            )(),
        ),
        patch("arch_indexer.plugins.scip.subprocess.run", side_effect=ok_run),
        patch("arch_indexer.plugins.scip.shutil.move", side_effect=OSError("EXDEV")),
    ):
        res2 = plugin.index_unit_tier1(unit, {"cache_dir": str(tmp_path / "cache")})
    assert isinstance(res2, FallbackSignal) and res2.reason == "build_failure"
    assert not preexisting.exists()


def test_doctor_does_not_suggest_toolchain_ensure_for_csharp_or_rust(tmp_path: Path) -> None:
    (tmp_path / "Program.cs").write_text("namespace App; class C {}\n")
    (tmp_path / "main.rs").write_text("fn main() {}\n")
    with patch("arch_indexer.core.toolchain.shutil.which", return_value=None):
        doc = run_doctor(tmp_path, cache_dir=tmp_path / "cache")
    assert not any("toolchain ensure" in cmd for cmd in doc["fix_commands"])


def test_check_cli_runtime_nonzero_exit_is_unavailable(tmp_path: Path) -> None:
    err_proc = type(
        "P",
        (),
        {"returncode": 1, "stdout": "", "stderr": "Requested SDK version: 9.0.100"},
    )()
    with (
        patch("arch_indexer.core.toolchain.shutil.which", side_effect=lambda n: f"/usr/bin/{n}"),
        patch("arch_indexer.core.toolchain.subprocess.run", return_value=err_proc),
    ):
        runtimes = check_host_runtimes(tmp_path)
    assert runtimes["dotnet"].available is False
    assert runtimes["cargo"].available is False


def test_rust_tier1_passes_output_and_preserves_preexisting_index(tmp_path: Path) -> None:
    rs = tmp_path / "main.rs"
    rs.write_text("fn main() {}\n")
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "app"\nversion = "0.1.0"\n')
    preexisting = tmp_path / "index.scip"
    preexisting.write_bytes(b"preexisting-user-data")
    unit = IndexUnit(
        "rust:root", "root", "rust", tmp_path, [rs], metadata={"cargo_toml": "Cargo.toml"}
    )
    plugin = RustPlugin()

    def ok_run(cmd, cwd, **_kw):
        assert "--output" in cmd
        out_path = Path(cmd[cmd.index("--output") + 1])
        _write_scip(
            out_path,
            "main.rs",
            "rust-analyzer cargo c 1 main/main().",
            "rust-analyzer cargo c 1 main/main().",
            1,
        )
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={"cargo": type("R", (), {"available": True, "message": "OK"})()},
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=type(
                "T", (), {"installed": True, "install_path": Path("rust-analyzer")}
            )(),
        ),
        patch("arch_indexer.plugins.scip.subprocess.run", side_effect=ok_run),
    ):
        res = plugin.index_unit_tier1(unit, {"cache_dir": str(tmp_path / "cache")})
    assert not isinstance(res, FallbackSignal)
    assert res.tier == IndexingTier.TIER1
    assert preexisting.read_bytes() == b"preexisting-user-data"


def test_csharp_using_statements_not_classified_as_imports() -> None:
    assert _starts_import("using System;", "csharp")
    assert _starts_import("global using static System.Math;", "csharp")
    assert _starts_import("using Alias = System.Text.StringBuilder;", "csharp")
    assert not _starts_import("using (var s = Open()) {", "csharp")
    assert not _starts_import("using(var s = Open()) {", "csharp")
    assert not _starts_import("using var s = Open();", "csharp")
    assert not _starts_import("using StreamReader sr = Open();", "csharp")
    assert not _starts_import("using System.IO.StreamReader sr = Open();", "csharp")


def test_doctor_reports_tier2_for_python_when_node_missing(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def main():\n    pass\n")
    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={
                "python": type(
                    "R",
                    (),
                    {
                        "available": True,
                        "version": "3.12",
                        "min_version": "3.10",
                        "required": True,
                        "pinned_version": None,
                        "message": "OK",
                    },
                )(),
                "node": type(
                    "R",
                    (),
                    {
                        "available": False,
                        "version": None,
                        "min_version": "18",
                        "required": True,
                        "pinned_version": None,
                        "message": "node missing",
                    },
                )(),
            },
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=ToolStatus(
                name="scip-python",
                package_or_tag="@sourcegraph/scip-python",
                pinned_version="0.6.0",
                installed=True,
                install_path=Path("/tmp/scip-python"),
                message="OK",
            ),
        ),
    ):
        doc = run_doctor(tmp_path, cache_dir=tmp_path / "cache")
    assert doc["capabilities"]["python"] == "tier2"


def test_rust_tier1_qualifies_crate_relative_symbols_with_crate_module(tmp_path: Path) -> None:
    # rust-analyzer emits crate-relative descriptors ("util/helper().", "run().");
    # the stored names must be crate-qualified like Rust paths demo::util::helper / demo::run.
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n')
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text("pub mod util;\n\npub fn run() {\n    util::helper();\n}\n")
    (src / "util.rs").write_text("pub fn helper() {}\n")
    plugin = RustPlugin()
    units = plugin.detect(tmp_path)
    assert len(units) == 1
    mod_sym = "rust-analyzer cargo demo 0.1.0 util/"
    run_sym = "rust-analyzer cargo demo 0.1.0 run()."
    helper_sym = "rust-analyzer cargo demo 0.1.0 util/helper()."

    def ok_run(cmd, cwd, **_kw):
        idx = scip_pb2.Index()
        idx.metadata.text_document_encoding = scip_pb2.UTF8
        lib = idx.documents.add(relative_path="src/lib.rs")
        lib.symbols.add(symbol=run_sym, kind=scip_pb2.SymbolInformation.Kind.Function)
        lib.occurrences.add(range=[0, 8, 0, 12], symbol=mod_sym, symbol_roles=scip_pb2.Definition)
        lib.occurrences.add(range=[2, 7, 2, 10], symbol=run_sym, symbol_roles=scip_pb2.Definition)
        lib.occurrences.add(range=[3, 4, 3, 8], symbol=mod_sym, symbol_roles=0)
        lib.occurrences.add(range=[3, 10, 3, 16], symbol=helper_sym, symbol_roles=0)
        util = idx.documents.add(relative_path="src/util.rs")
        util.symbols.add(symbol=helper_sym, kind=scip_pb2.SymbolInformation.Kind.Function)
        util.occurrences.add(
            range=[0, 7, 0, 13], symbol=helper_sym, symbol_roles=scip_pb2.Definition
        )
        Path(cmd[cmd.index("--output") + 1]).write_bytes(idx.SerializeToString())
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={"cargo": type("R", (), {"available": True, "message": "OK"})()},
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=type(
                "T", (), {"installed": True, "install_path": Path("rust-analyzer")}
            )(),
        ),
        patch("arch_indexer.plugins.scip.subprocess.run", side_effect=ok_run),
    ):
        res = plugin.index_unit_tier1(units[0], {"cache_dir": str(tmp_path / "cache")})
    assert not isinstance(res, FallbackSignal)
    assert res.tier == IndexingTier.TIER1
    defs = {(s["file_path"], s["name"]): s["fqname"] for s in res.symbols}
    assert defs[("src/util.rs", "helper")] == "demo.util.helper"
    assert defs[("src/lib.rs", "run")] == "demo.run"
    call_targets = {r["symbol_fqname"] for r in res.references if r["file_path"] == "src/lib.rs"}
    assert "demo.util.helper" in call_targets


# Real symbol strings captured from `rust-analyzer scip` for a crate with
# `net::client::{Client, fetch}`, `a::b::c::x` and inline `mod inl { mod deeper { fn z } }`.
# rust-analyzer 1.83.0 (the pin) through 1.85 emit the parent-module chain innermost-first;
# 1.86+ use the source order and spell methods as `impl#[Type][Trait]method().`.
_RA_NESTED_SYMBOLS = {
    "1.83.0 (90b35a6 2024-11-26)": {
        "x": "c/b/a/x().",
        "c_mod": "b/a/c/",
        "z": "deeper/inl/z().",
        "fetch": "client/net/fetch().",
        "Client": "client/net/Client#",
        "get": "client/net/Client#get().",
        "fmt": "client/net/Client#Display#fmt().",
    },
    "1.100.1 (20ddd01 2026-11-25)": {
        "x": "a/b/c/x().",
        "c_mod": "a/b/c/",
        "z": "inl/deeper/z().",
        "fetch": "net/client/fetch().",
        "Client": "net/client/Client#",
        "get": "net/client/impl#[Client]get().",
        "fmt": "net/client/impl#[Client][Display]fmt().",
    },
}


@pytest.mark.parametrize("ra_version", sorted(_RA_NESTED_SYMBOLS))
def test_rust_tier1_nested_module_names_match_rust_paths(tmp_path: Path, ra_version: str) -> None:
    # Oracle: the Rust paths in the fixture source (my_demo::a::b::c::x etc.), which is
    # also what Tier-2 stores. A reversed chain (my_demo.c.b.a.x) or an `impl`/trait
    # segment (my_demo.net.client.impl.Client.get) must be rejected.
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "my-demo"\nversion = "0.1.0"\n')
    src = tmp_path / "src"
    (src / "net").mkdir(parents=True)
    (src / "a" / "b").mkdir(parents=True)
    (src / "lib.rs").write_text(
        "pub mod net;\npub mod a;\npub mod inl {\n    pub mod deeper {\n        pub fn z() {}\n"
        "    }\n}\npub fn top() { net::client::fetch(); a::b::c::x(); }\n"
    )
    (src / "net" / "mod.rs").write_text("pub mod client;\n")
    (src / "net" / "client.rs").write_text(
        "pub struct Client;\nimpl Client { pub fn get(&self) {} }\n"
        "impl std::fmt::Display for Client { fn fmt(&self, f: &mut std::fmt::Formatter)"
        " -> std::fmt::Result { Ok(()) } }\npub fn fetch() { Client.get(); }\n"
    )
    (src / "a" / "mod.rs").write_text("pub mod b;\n")
    (src / "a" / "b" / "mod.rs").write_text("pub mod c;\n")
    (src / "a" / "b" / "c.rs").write_text("pub fn x() {}\n")
    plugin = RustPlugin()
    units = plugin.detect(tmp_path)
    assert len(units) == 1
    sym = {
        k: f"rust-analyzer cargo my-demo 0.1.0 {v}"
        for k, v in _RA_NESTED_SYMBOLS[ra_version].items()
    }
    kind = scip_pb2.SymbolInformation.Kind
    defs = scip_pb2.Definition

    def ok_run(cmd, cwd, **_kw):
        idx = scip_pb2.Index()
        idx.metadata.tool_info.name = "rust-analyzer"
        idx.metadata.tool_info.version = ra_version
        idx.metadata.text_document_encoding = scip_pb2.UTF8
        lib = idx.documents.add(relative_path="src/lib.rs")
        lib.occurrences.add(range=[4, 15, 4, 16], symbol=sym["z"], symbol_roles=defs)
        lib.occurrences.add(range=[7, 28, 7, 33], symbol=sym["fetch"], symbol_roles=0)
        lib.occurrences.add(range=[7, 43, 7, 44], symbol=sym["c_mod"], symbol_roles=0)
        lib.occurrences.add(range=[7, 46, 7, 47], symbol=sym["x"], symbol_roles=0)
        lib.symbols.add(symbol=sym["z"], kind=kind.Function)
        c = idx.documents.add(relative_path="src/a/b/c.rs")
        c.occurrences.add(range=[0, 7, 0, 8], symbol=sym["x"], symbol_roles=defs)
        c.symbols.add(symbol=sym["x"], kind=kind.Function)
        cl = idx.documents.add(relative_path="src/net/client.rs")
        cl.occurrences.add(range=[0, 11, 0, 17], symbol=sym["Client"], symbol_roles=defs)
        cl.occurrences.add(range=[1, 21, 1, 24], symbol=sym["get"], symbol_roles=defs)
        cl.occurrences.add(range=[2, 39, 2, 42], symbol=sym["fmt"], symbol_roles=defs)
        cl.occurrences.add(range=[3, 7, 3, 12], symbol=sym["fetch"], symbol_roles=defs)
        cl.occurrences.add(range=[3, 24, 3, 27], symbol=sym["get"], symbol_roles=0)
        cl.symbols.add(symbol=sym["Client"], kind=kind.Struct)
        cl.symbols.add(symbol=sym["get"], kind=kind.Method)
        cl.symbols.add(symbol=sym["fmt"], kind=kind.Method)
        cl.symbols.add(symbol=sym["fetch"], kind=kind.Function)
        Path(cmd[cmd.index("--output") + 1]).write_bytes(idx.SerializeToString())
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={"cargo": type("R", (), {"available": True, "message": "OK"})()},
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=type(
                "T", (), {"installed": True, "install_path": Path("rust-analyzer")}
            )(),
        ),
        patch("arch_indexer.plugins.scip.subprocess.run", side_effect=ok_run),
    ):
        res = plugin.index_unit_tier1(units[0], {"cache_dir": str(tmp_path / "cache")})
    assert not isinstance(res, FallbackSignal)
    assert res.tier == IndexingTier.TIER1
    names = {(s["file_path"], s["name"]): s["fqname"] for s in res.symbols}
    assert names[("src/a/b/c.rs", "x")] == "my_demo.a.b.c.x"
    assert names[("src/lib.rs", "z")] == "my_demo.inl.deeper.z"
    assert names[("src/net/client.rs", "fetch")] == "my_demo.net.client.fetch"
    assert names[("src/net/client.rs", "Client")] == "my_demo.net.client.Client"
    assert names[("src/net/client.rs", "get")] == "my_demo.net.client.Client.get"
    assert names[("src/net/client.rs", "fmt")] == "my_demo.net.client.Client.fmt"
    lib_refs = {r["symbol_fqname"] for r in res.references if r["file_path"] == "src/lib.rs"}
    assert {"my_demo.net.client.fetch", "my_demo.a.b.c.x"} <= lib_refs
    stored = {s["fqname"] for s in res.symbols} | {r["symbol_fqname"] for r in res.references}
    bad = ("my_demo.c.", "my_demo.b.", "my_demo.client.", "my_demo.deeper.", ".impl.", ".Display.")
    assert not [n for n in stored if any(frag in f"{n}." for frag in bad)]
