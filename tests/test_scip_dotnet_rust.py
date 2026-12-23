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
    check_host_runtimes,
    check_tool_status,
    format_status_report,
    get_toolchain_status,
    ToolStatus,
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
    (sub / "App.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n")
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
    (tmp_path / "Cargo.toml").write_text("[package]\nname = \"app\"\nversion = \"0.1.0\"\n")
    preexisting = tmp_path / "index.scip"
    preexisting.write_bytes(b"preexisting-user-data")
    unit = IndexUnit("rust:root", "root", "rust", tmp_path, [rs], metadata={"cargo_toml": "Cargo.toml"})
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
            return_value=type("T", (), {"installed": True, "install_path": Path("rust-analyzer")})(),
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
            return_value=type("T", (), {"installed": True, "install_path": Path("rust-analyzer")})(),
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
    unit = IndexUnit("rust:root", "root", "rust", tmp_path, [rs], metadata={"cargo_toml": "Cargo.toml"})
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
            return_value=type("T", (), {"installed": True, "install_path": Path("rust-analyzer")})(),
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
                "python": type("R", (), {"available": True, "version": "3.12", "min_version": "3.10", "required": True, "pinned_version": None, "message": "OK"})(),
                "node": type("R", (), {"available": False, "version": None, "min_version": "18", "required": True, "pinned_version": None, "message": "node missing"})(),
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
            return_value=type("T", (), {"installed": True, "install_path": Path("rust-analyzer")})(),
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
