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
