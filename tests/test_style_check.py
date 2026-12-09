# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for check-style core, percentage gating, min_units, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.checks.style import DEFAULT_STYLE_THRESHOLDS, check_style
from arch_indexer.cli import EXIT_ERROR, EXIT_OK, EXIT_VALIDATION_FAILED, main


def _sent(words: int) -> str:
    return "Word " + " ".join(f"w{i}" for i in range(words - 1)) + "."


def _write(path: Path, sentences: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n\n".join(sentences) + "\n", encoding="utf-8")


def test_default_thresholds_and_missing_docs(tmp_path: Path, capsys) -> None:
    assert DEFAULT_STYLE_THRESHOLDS["STYLE-01"] == 35
    assert DEFAULT_STYLE_THRESHOLDS["STYLE-01-outlier"] == 3
    assert DEFAULT_STYLE_THRESHOLDS["STYLE-02"] == 20
    assert DEFAULT_STYLE_THRESHOLDS["STYLE-02-outlier"] == 0
    assert DEFAULT_STYLE_THRESHOLDS["STYLE-11"] == 0
    assert DEFAULT_STYLE_THRESHOLDS["STYLE-12"] == "report"
    (tmp_path / "docs").mkdir()
    assert main(["check-style", str(tmp_path), "--format", "json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True and len(payload["notes"]) == 2


def test_percentage_threshold_pass_and_fail(tmp_path: Path, capsys) -> None:
    _write(tmp_path / "docs" / "DESIGN.md", [_sent(30)] * 8 + [_sent(10)] * 17)  # 32%
    assert main(["check-style", str(tmp_path), "--format", "json"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["valid"] is True

    _write(tmp_path / "docs" / "DESIGN.md", [_sent(30)] * 10 + [_sent(10)] * 15)  # 40%
    assert main(["check-style", str(tmp_path), "--format", "json"]) == EXIT_VALIDATION_FAILED
    data = json.loads(capsys.readouterr().out)
    assert data["valid"] is False
    r01 = next(r for r in data["rates"] if r["rule_id"] == "STYLE-01")
    assert (r01["hits"], r01["units"], r01["status"]) == (10, 25, "fail")


def test_min_units_guard_vs_absolute_rule(tmp_path: Path, capsys) -> None:
    _write(tmp_path / "docs" / "DESIGN.md", [_sent(30)] * 5 + [_sent(10)] * 5)  # 50% on n=10
    assert main(["check-style", str(tmp_path), "--format", "json"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["rates"][0]["status"] == "skipped_min_units"

    _write(tmp_path / "docs" / "USER_GUIDE.md", ["1. " + _sent(40)])  # STYLE-02-outlier max_pct=0
    assert main(["check-style", str(tmp_path), "--format", "json"]) == EXIT_VALIDATION_FAILED
    data = json.loads(capsys.readouterr().out)
    assert next(r for r in data["rates"] if r["rule_id"] == "STYLE-02-outlier")["status"] == "fail"


def test_cli_precedence_and_advisory(tmp_path: Path, capsys) -> None:
    (tmp_path / ".arch-indexer.toml").write_text(
        '[style.max_pct]\n"STYLE-01" = 20\n', encoding="utf-8"
    )
    _write(tmp_path / "docs" / "DESIGN.md", [_sent(30)] * 8 + [_sent(10)] * 17)  # 32%

    assert main(["check-style", str(tmp_path), "--advisory", "--format", "json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["advisory"] is True and data["valid"] is False

    assert (
        main(["check-style", str(tmp_path), "--max-pct", "STYLE-01=50", "--format", "text"])
        == EXIT_OK
    )
    out = capsys.readouterr().out
    assert "Compliance: docs/DESIGN.md" in out and "check-style: PASSED" in out


def test_descriptions_and_error_cases(tmp_path: Path, capsys) -> None:
    desc = tmp_path / "docs" / "arch" / "descriptions.json"
    desc.parent.mkdir(parents=True)
    desc.write_text(
        json.dumps({"entries": {"mod:a": {"summary": _sent(30), "details": ""}}}), encoding="utf-8"
    )
    rc = main(
        [
            "check-style",
            str(tmp_path),
            "--include-descriptions",
            "--min-units",
            "1",
            "--max-pct",
            "STYLE-01=10",
            "--format",
            "json",
        ]
    )
    assert rc == EXIT_VALIDATION_FAILED
    assert json.loads(capsys.readouterr().out)["summary"]["documents_checked"] == 1
    assert main(["check-style", str(tmp_path / "missing")]) == EXIT_ERROR
    assert main(["check-style", str(tmp_path), "--max-pct", "BAD"]) == EXIT_ERROR


def test_exact_boundary_percentage_passes(tmp_path: Path, capsys) -> None:
    _write(tmp_path / "docs" / "DESIGN.md", [_sent(30)] * 7 + [_sent(10)] * 43)  # 7/50 == 14%
    assert (
        main(["check-style", str(tmp_path), "--max-pct", "STYLE-01=14", "--format", "json"])
        == EXIT_OK
    )
    rates = json.loads(capsys.readouterr().out)["rates"]
    r01 = next(r for r in rates if r["rule_id"] == "STYLE-01")
    assert r01["status"] == "pass"


def test_invalid_cache_dir_and_mapping_overrides(tmp_path: Path) -> None:
    _write(tmp_path / "docs" / "DESIGN.md", [_sent(10)] * 5)
    bad_cache = tmp_path / "cache_file"
    bad_cache.write_text("not a dir", encoding="utf-8")
    assert main(["check-style", str(tmp_path), "--cache-dir", str(bad_cache)]) == EXIT_ERROR
    with pytest.raises(ValueError, match="not a directory"):
        check_style(tmp_path, cache_dir=bad_cache)

    rep = check_style(tmp_path, max_pct_overrides={"style-01": "report"})
    assert rep.valid is True
    for bad_map in (
        {"UNKNOWN-99": 10},
        {"STYLE-01": True},
        {"STYLE-01": -1},
        {"STYLE-01": 101},
        {"STYLE-01": "invalid"},
    ):
        with pytest.raises(ValueError):
            check_style(tmp_path, max_pct_overrides=bad_map)
