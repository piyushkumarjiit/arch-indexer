# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for scripts/format_files.py."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "format_files.py"
_SPEC = importlib.util.spec_from_file_location("format_files", _SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
format_files = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(format_files)


def test_no_paths_is_noop() -> None:
    with patch.object(format_files.subprocess, "run") as run:
        rc = format_files.main([])
    assert rc == 0
    run.assert_not_called()


def test_non_python_paths_are_ignored_without_running_ruff() -> None:
    with patch.object(format_files.subprocess, "run") as run:
        rc = format_files.main([".factory/gates.yaml", "README.md", "viewer-app/src/app.ts"])
    assert rc == 0
    run.assert_not_called()


def test_formats_only_python_paths_and_ignores_yaml(tmp_path: Path) -> None:
    py_file = tmp_path / "sample.py"
    py_file.write_text("x=1+2\n", encoding="utf-8")
    yaml_content = "components:\n  - name: app\n"
    yaml_file = tmp_path / "gates.yaml"
    yaml_file.write_text(yaml_content, encoding="utf-8")
    md_file = tmp_path / "README.md"
    md_file.write_text("unformatted   markdown\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(_SCRIPT_PATH), str(py_file), str(yaml_file), str(md_file)],
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    assert py_file.read_text(encoding="utf-8") == "x = 1 + 2\n"
    assert yaml_file.read_text(encoding="utf-8") == yaml_content
    assert md_file.read_text(encoding="utf-8") == "unformatted   markdown\n"


def test_cli_no_paths_exits_zero() -> None:
    proc = subprocess.run(
        [sys.executable, str(_SCRIPT_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_relative_dot_slash_and_dash_prefixed_python_paths(tmp_path: Path) -> None:
    rel_file = tmp_path / "rel.py"
    rel_file.write_text("y=3+4\n", encoding="utf-8")
    dash_file = tmp_path / "-weird.py"
    dash_file.write_text("z=5+6\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(_SCRIPT_PATH), "./rel.py", "-weird.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    assert rel_file.read_text(encoding="utf-8") == "y = 3 + 4\n"
    assert dash_file.read_text(encoding="utf-8") == "z = 5 + 6\n"


def test_propagates_ruff_nonzero_exit_code() -> None:
    fake_result = MagicMock(returncode=2)
    with patch.object(format_files.subprocess, "run", return_value=fake_result) as run:
        rc = format_files.main(["./src/a.py", "./README.md"])
    assert rc == 2
    run.assert_called_once_with(["ruff", "format", "--", "./src/a.py"], check=False)
