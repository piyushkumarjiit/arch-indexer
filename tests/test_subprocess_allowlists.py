# SPDX-License-Identifier: FSL-1.1-ALv2
"""Closed-allowlist guards in front of external subprocess calls."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.toolchain import _check_cli_runtime
from arch_indexer.plugins.base import FallbackSignal
from arch_indexer.plugins.scip import run_scip_tool_tier1


def test_cli_runtime_outside_allowlist_is_refused_without_spawning() -> None:
    with (
        patch("arch_indexer.core.toolchain.shutil.which") as which,
        patch("arch_indexer.core.toolchain.subprocess.run") as run,
    ):
        status = _check_cli_runtime("evil", ["--version"], r"(\d+)", "1", "Evil")
    assert status.available is False
    assert "not an allowlisted" in status.message
    which.assert_not_called()
    run.assert_not_called()


def _unit(tmp_path: Path) -> IndexUnit:
    return IndexUnit("rust:root", "root", "rust", tmp_path, [])


def test_scip_tool_outside_allowlist_is_refused_without_spawning(tmp_path: Path) -> None:
    with patch("arch_indexer.plugins.scip.subprocess.run") as run:
        res = run_scip_tool_tier1(
            _unit(tmp_path),
            tool_name="evil-tool",
            runtime_name="cargo",
            work_dir=tmp_path,
            cmd_builder=lambda exe, _out: [str(exe)],
            limits={"cache_dir": str(tmp_path / "cache")},
            tier2_fn=lambda: None,  # type: ignore[arg-type,return-value]
        )
    assert isinstance(res, FallbackSignal) and res.reason == "tool_unavailable"
    run.assert_not_called()


def test_scip_tool_with_mismatched_executable_is_refused(tmp_path: Path) -> None:
    with (
        patch(
            "arch_indexer.core.toolchain.check_host_runtimes",
            return_value={"cargo": type("R", (), {"available": True, "message": "OK"})()},
        ),
        patch(
            "arch_indexer.core.toolchain.check_tool_status",
            return_value=type("T", (), {"installed": True, "install_path": Path("/bin/sh")})(),
        ),
        patch("arch_indexer.plugins.scip.subprocess.run") as run,
    ):
        res = run_scip_tool_tier1(
            _unit(tmp_path),
            tool_name="rust-analyzer",
            runtime_name="cargo",
            work_dir=tmp_path,
            cmd_builder=lambda exe, _out: [str(exe), "scip", "."],
            limits={"cache_dir": str(tmp_path / "cache")},
            tier2_fn=lambda: None,  # type: ignore[arg-type,return-value]
        )
    assert isinstance(res, FallbackSignal) and res.reason == "tool_unavailable"
    run.assert_not_called()
