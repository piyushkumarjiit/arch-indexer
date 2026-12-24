"""Tests for --offline Rust/C# skip, --tier2-only, and benchmark 2-only enforcement."""

from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path
from unittest.mock import patch

from arch_indexer.bench.fetch import CorpusEntry
from arch_indexer.bench.run import benchmark_repo
from arch_indexer.cli import (
    EXIT_DELTA_DETECTED,
    EXIT_ERROR,
    EXIT_TOOLCHAIN_MISSING,
    main,
)
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.plugins.base import FallbackSignal, IndexingTier, IndexResult
from arch_indexer.plugins.java_plugin import JavaPlugin
from arch_indexer.plugins.python_plugin import PythonPlugin

FIXTURES = Path(__file__).parent / "fixtures"


def _write_fake_exe(bin_dir: Path, name: str, marker: Path) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    exe = bin_dir / name
    exe.write_text(
        f"#!/bin/sh\necho invoked >> '{marker}'\nexit 0\n",
        encoding="utf-8",
    )
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)


def _make_rust_repo(root: Path) -> Path:
    repo = root / "rust_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (repo / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    return repo


def _make_csharp_repo(root: Path) -> Path:
    repo = root / "csharp_repo"
    repo.mkdir(parents=True)
    (repo / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        "<TargetFramework>net8.0</TargetFramework>"
        "</PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    (repo / "Program.cs").write_text(
        "namespace App { public class Program { public static void Main() {} } }\n",
        encoding="utf-8",
    )
    return repo


def _unit_records(repo: Path, cache: Path) -> list[dict]:
    db_path = RepoCachePaths.from_repo(repo, cache).index_db
    with IndexStore(db_path, read_only=True) as store:
        return store.get_unit_records()


def test_offline_does_not_start_rust_tool_and_records_offline_unsupported(
    tmp_path: Path, monkeypatch
) -> None:
    repo = _make_rust_repo(tmp_path)
    cache = tmp_path / "cache"
    bin_dir = tmp_path / "bin"
    marker = tmp_path / "rust_invoked.txt"
    _write_fake_exe(bin_dir, "rust-analyzer", marker)
    _write_fake_exe(bin_dir, "cargo", marker)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH', '')}")

    rc = main(["index", str(repo), "--offline", "--cache-dir", str(cache)])
    assert rc == EXIT_DELTA_DETECTED
    assert not marker.exists()

    units = [u for u in _unit_records(repo, cache) if u["language"] == "rust"]
    assert units
    assert all(u["tier"] == "tree-sitter" for u in units)
    assert all(u["fallback_reason"] == "offline_unsupported" for u in units)


def test_offline_does_not_start_csharp_tool_and_records_offline_unsupported(
    tmp_path: Path, monkeypatch
) -> None:
    repo = _make_csharp_repo(tmp_path)
    cache = tmp_path / "cache"
    bin_dir = tmp_path / "bin"
    marker = tmp_path / "csharp_invoked.txt"
    _write_fake_exe(bin_dir, "scip-dotnet", marker)
    _write_fake_exe(bin_dir, "dotnet", marker)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH', '')}")

    rc = main(["index", str(repo), "--offline", "--cache-dir", str(cache)])
    assert rc == EXIT_DELTA_DETECTED
    assert not marker.exists()

    units = [u for u in _unit_records(repo, cache) if u["language"] == "csharp"]
    assert units
    assert all(u["tier"] == "tree-sitter" for u in units)
    assert all(u["fallback_reason"] == "offline_unsupported" for u in units)


def test_tier2_only_skips_prepare_tier1_and_ensure_toolchain(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "java_repo"
    shutil.copytree(FIXTURES / "java_maven", repo)
    cache = tmp_path / "cache"

    with (
        patch("arch_indexer.cli.ensure_toolchain") as mock_ensure,
        patch.object(JavaPlugin, "prepare_tier1") as mock_prepare,
        patch.object(JavaPlugin, "index_unit_tier1") as mock_tier1,
    ):
        rc = main(["index", str(repo), "--tier2-only", "--cache-dir", str(cache)])

    assert rc == EXIT_DELTA_DETECTED
    mock_ensure.assert_not_called()
    mock_prepare.assert_not_called()
    mock_tier1.assert_not_called()

    err = capsys.readouterr().err
    assert "--tier2-only skipped Tier 1" in err
    assert "Warning: all " not in err

    units = [
        u
        for u in _unit_records(repo, cache)
        if u["language"] == "python" or u["language"] == "java"
    ]
    assert units
    assert all(u["tier"] == "tree-sitter" for u in units)
    assert all(u["fallback_reason"] == "tier2_only" for u in units)


def test_scip_unit_becomes_tree_sitter_under_tier2_only_without_changes(tmp_path: Path) -> None:
    repo = tmp_path / "py_repo"
    shutil.copytree(FIXTURES / "python", repo)
    cache = tmp_path / "cache"

    def _fake_scip(unit, limits, *, symbol_context=None, definitions=None):
        files = [{**f, "tier": IndexingTier.TIER1.value} for f in definitions[0]]
        return IndexResult(
            unit_id=unit.unit_id,
            tier=IndexingTier.TIER1,
            success=True,
            files=files,
            symbols=list(definitions[1]),
            references=[],
        )

    with (
        patch("arch_indexer.cli.ensure_toolchain"),
        patch.object(PythonPlugin, "index_unit_tier1", side_effect=_fake_scip),
    ):
        rc1 = main(["index", str(repo), "--cache-dir", str(cache)])
    assert rc1 == EXIT_DELTA_DETECTED
    py_units_before = [u for u in _unit_records(repo, cache) if u["language"] == "python"]
    assert py_units_before and all(u["tier"] == "scip" for u in py_units_before)

    rc2 = main(["index", str(repo), "--tier2-only", "--cache-dir", str(cache)])
    assert rc2 in (0, EXIT_DELTA_DETECTED)
    py_units_after = [u for u in _unit_records(repo, cache) if u["language"] == "python"]
    assert py_units_after
    assert all(u["tier"] == "tree-sitter" for u in py_units_after)
    assert all(u["fallback_reason"] == "tier2_only" for u in py_units_after)


def test_offline_strict_tier1_rust_exits_4_on_first_and_unchanged_rerun(tmp_path: Path) -> None:
    repo = _make_rust_repo(tmp_path)
    cache = tmp_path / "cache"

    rc_first = main(["index", str(repo), "--offline", "--strict-tier1", "--cache-dir", str(cache)])
    assert rc_first == EXIT_TOOLCHAIN_MISSING

    rc_seed = main(["index", str(repo), "--offline", "--cache-dir", str(cache)])
    assert rc_seed == EXIT_DELTA_DETECTED

    rc_rerun = main(["index", str(repo), "--offline", "--strict-tier1", "--cache-dir", str(cache)])
    assert rc_rerun == EXIT_TOOLCHAIN_MISSING


def test_tier2_only_rejected_with_strict_flags(tmp_path: Path, capsys) -> None:
    repo = _make_rust_repo(tmp_path)
    for flag in ("--strict-tier1", "--strict-tier1-any"):
        rc = main(["index", str(repo), "--tier2-only", flag])
        assert rc == EXIT_ERROR
        assert "--tier2-only" in capsys.readouterr().err


def test_java_offline_alone_still_calls_compiler_indexer(tmp_path: Path) -> None:
    repo = tmp_path / "java_repo"
    shutil.copytree(FIXTURES / "java_maven", repo)
    cache = tmp_path / "cache"

    with (
        patch.object(JavaPlugin, "prepare_tier1") as mock_prepare,
        patch.object(
            JavaPlugin,
            "index_unit_tier1",
            return_value=FallbackSignal(reason="tool_unavailable", message="mocked"),
        ) as mock_tier1,
    ):
        rc = main(["index", str(repo), "--offline", "--cache-dir", str(cache)])

    assert rc == EXIT_DELTA_DETECTED
    assert mock_prepare.called
    assert mock_tier1.called


def test_benchmark_repo_2only_passes_tier2_only_and_fails_on_scip_unit(tmp_path: Path) -> None:
    work = tmp_path / "seed_work"
    bare = tmp_path / "seed.git"
    work.mkdir()
    import subprocess

    def _git(cwd: Path, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    _git(work, "init")
    _git(work, "config", "user.email", "bench@example.com")
    _git(work, "config", "user.name", "Bench")
    (work / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    _git(work, "add", "app.py")
    _git(work, "commit", "-m", "init")
    sha = _git(work, "rev-parse", "HEAD")
    subprocess.run(
        ["git", "clone", "--bare", str(work), str(bare)], check=True, capture_output=True
    )

    entry = CorpusEntry(
        slug="mini-py",
        repo=str(bare),
        sha=sha,
        track="core",
        size_class="small",
        languages=("python",),
        framework_versions={},
        license="MIT",
        key_path="benchmarks/keys/mini-py.json",
        key_sha256="",
    )
    scratch = tmp_path / "scratch"
    repo_dir = scratch / "repos" / "mini-py"
    cache_dir = scratch / "cache" / "mini-py"
    seen_index_cmds: list[list[str]] = []

    def fake_run_timed_cmd(cmd: list[str], timeout_sec: int, rss_file: Path | None = None):
        if "index" in cmd:
            seen_index_cmds.append(cmd)
            cmd_docs = Path(cmd[cmd.index("--docs-dir") + 1])
            cmd_docs.mkdir(parents=True, exist_ok=True)
            (cmd_docs / "graph.json").write_text(
                json.dumps({"files": [], "nodes": [], "edges": []}), encoding="utf-8"
            )
            paths = RepoCachePaths.from_repo(repo_dir, cache_dir)
            paths.index_delta_json.parent.mkdir(parents=True, exist_ok=True)
            paths.index_delta_json.write_text(
                json.dumps({"counts": {"added": 0, "modified": 0, "deleted": 0}}),
                encoding="utf-8",
            )
            with IndexStore(paths.index_db) as store:
                store.insert_unit_record(
                    unit_id="python:root",
                    language="python",
                    tier="scip",
                    files_count=1,
                    fallback_reason=None,
                    message="",
                    manifest_sha256="a" * 64,
                    files_sha256="b" * 64,
                    indexed_at_commit=sha,
                )
            return 0, 0.1, 10.0, "", "", False
        if "check-arch" in cmd:
            return 0, 0.1, None, "{}", "", False
        return 0, 0.1, None, "", "", False

    with patch("arch_indexer.bench.run.run_timed_cmd", side_effect=fake_run_timed_cmd):
        result = benchmark_repo(entry, scratch, timeout_sec=10, tier1=False)

    assert len(seen_index_cmds) == 5  # cold, noop, edit initial, edit inc, edit full
    for cmd in seen_index_cmds:
        assert "--offline" in cmd
        assert "--tier2-only" in cmd

    assert result["status"] == "FAIL"
    assert "non-tree-sitter units in 2-only run" in result["failure_reason"]
    assert result["unit_tiers"] == {"scip": 1}
