"""Tests for ``arch-indexer pr-check`` CLI subcommand and Markdown renderer."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.checks.pr_check_render import MAX_MARKDOWN_CHARS, format_pr_check_markdown
from arch_indexer.cli import main


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "app.py").write_text("def hello():\n    return 'hi'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    (repo / "README.md").write_text("# Readme\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "docs")
    return repo


def _sample_report(
    findings: list[dict[str, Any]],
    *,
    fail_on: str = "none",
    status: str = "ok",
    entrypoints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    active_in_diff = [f for f in findings if not f.get("suppressed") and f.get("in_diff")]
    if fail_on == "none":
        passed = True
    elif fail_on == "high":
        passed = not any(f["severity"] == "high" for f in active_in_diff)
    elif fail_on == "medium":
        passed = not any(f["severity"] in ("high", "medium") for f in active_in_diff)
    else:
        passed = not active_in_diff
    return {
        "schema_version": "1.0",
        "run_id": "20261209T061500Z-owner-repo-pr42-def5678",
        "timestamp_utc": "2026-12-09T06:15:00Z",
        "tool_version": "deadbeef1234567890abcdef1234567890abcdef",
        "repo": "owner/repo",
        "pr_number": 42,
        "base_sha": "1111111222222333333444444555555666666777",
        "head_sha": "def5678901234567890abcdef1234567890abcde",
        "status": status,
        "index_tier": "tier2-offline",
        "delta": {"changed_files": 1, "added_symbols": 1, "modified_symbols": 0},
        "blast_radius": {
            "seeds_count": 1,
            "truncated": False,
            "impacted_entrypoints": entrypoints or [],
            "impacted_modules": ["mod:app"],
            "impacted_boundaries": [],
        },
        "findings": findings,
        "summary": {
            "new_high": sum(1 for f in active_in_diff if f["severity"] == "high"),
            "new_medium": sum(1 for f in active_in_diff if f["severity"] == "medium"),
            "new_low": sum(1 for f in active_in_diff if f["severity"] == "low"),
            "untouched_count": sum(
                1 for f in findings if not f.get("suppressed") and not f.get("in_diff")
            ),
            "suppressed_count": sum(1 for f in findings if f.get("suppressed")),
            "preexisting_count": 2,
            "fail_on": fail_on,
            "passed": passed,
        },
        "limitations": [],
    }


def _finding(
    fid: str,
    *,
    severity: str = "high",
    in_diff: bool = True,
    suppressed: bool = False,
    category: str = "NEW_UNPROTECTED_MUTATING_ROUTE",
    file: str = "api.py",
    line: int = 10,
    message: str = "POST /items has no auth",
) -> dict[str, Any]:
    return {
        "finding_id": fid,
        "category": category,
        "severity": severity,
        "in_diff": in_diff,
        "file": file,
        "line": line,
        "symbol": "create_item",
        "message": message,
        "details": {},
        "suppressed": suppressed,
        "suppression_reason": "ignore_paths" if suppressed else None,
    }


def test_cli_report_only_default_exit_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    high_finding = _finding("aaa111222333", severity="high", in_diff=True)
    monkeypatch.setattr(
        "arch_indexer.cli.run_pr_check",
        lambda *a, **kw: _sample_report([high_finding], fail_on=kw.get("fail_on", "none")),
    )
    json_out = tmp_path / "out" / "pr-check-report.v1.json"
    md_out = tmp_path / "out" / "pr-check-comment.md"
    rc = main(
        [
            "pr-check",
            str(tmp_path),
            "--base",
            "HEAD^1",
            "--offline",
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
        ]
    )
    assert rc == 0
    assert json_out.is_file()
    assert md_out.is_file()
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["findings"][0]["finding_id"] == "aaa111222333"
    md = md_out.read_text(encoding="utf-8")
    assert "<!-- arch-indexer:pr-check:v1 -->" in md
    assert "aaa111222333" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("fail_on", "advisory", "findings", "expected_rc"),
    [
        ("high", False, [_finding("f1", severity="high", in_diff=False)], 0),
        ("high", False, [_finding("f2", severity="medium", in_diff=True)], 0),
        ("high", False, [_finding("f3", severity="high", in_diff=True)], 3),
        ("high", False, [_finding("f4", severity="high", in_diff=True, suppressed=True)], 0),
        ("medium", False, [_finding("f5", severity="medium", in_diff=True)], 3),
        ("medium", False, [_finding("f6", severity="low", in_diff=True)], 0),
        ("all", False, [_finding("f7", severity="low", in_diff=True)], 3),
        ("all", False, [_finding("f8", severity="high", in_diff=False)], 0),
        ("high", True, [_finding("f9", severity="high", in_diff=True)], 0),
    ],
)
def test_cli_fail_on_thresholds_and_untouched_exclusion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fail_on: str,
    advisory: bool,
    findings: list[dict[str, Any]],
    expected_rc: int,
) -> None:
    monkeypatch.setattr(
        "arch_indexer.cli.run_pr_check",
        lambda *a, **kw: _sample_report(findings, fail_on=kw["fail_on"]),
    )
    argv = ["pr-check", str(tmp_path), "--base", "HEAD^1", "--fail-on", fail_on]
    if advisory:
        argv.append("--advisory")
    assert main(argv) == expected_rc


def test_cli_invalid_base_and_mismatched_head_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_repo(tmp_path)
    rc_bad_base = main(["pr-check", str(repo), "--base", "nonexistent-ref-xyz", "--offline"])
    assert rc_bad_base == 1
    assert "Error running pr-check" in capsys.readouterr().err

    rc_bad_head = main(["pr-check", str(repo), "--base", "HEAD^1", "--head", "HEAD^1", "--offline"])
    assert rc_bad_head == 1
    assert "must match checked-out HEAD" in capsys.readouterr().err


def test_markdown_sticky_markers_untouched_section_and_no_reactions() -> None:
    in_diff_f = _finding("111111111111", severity="high", in_diff=True)
    untouched_f = _finding(
        "222222222222",
        severity="high",
        in_diff=False,
        message="Untouched sibling POST /legacy",
    )
    ep = {
        "id": "ep:POST:/items",
        "kind": "http",
        "method": "POST",
        "route_or_trigger": "/items",
        "file_path": "api.py",
        "line": 10,
        "min_depth": 1,
    }
    md = format_pr_check_markdown(_sample_report([in_diff_f, untouched_f], entrypoints=[ep]))
    lines = md.splitlines()
    assert lines[0] == "<!-- arch-indexer:pr-check:v1 -->"
    meta_match = re.match(r"^<!-- arch-indexer:meta (\{.*\}) -->$", lines[1])
    assert meta_match is not None
    meta = json.loads(meta_match.group(1))
    assert meta["tool_version"] == "deadbeef1234567890abcdef1234567890abcdef"
    assert meta["finding_ids"] == ["111111111111", "222222222222"]
    assert "<summary>Newly surfaced in unchanged code (1)</summary>" in md
    assert "👍" not in md
    assert "👎" not in md
    assert "/arch-fp" in md

    compact = format_pr_check_markdown(_sample_report([], status="no_code_changes"))
    assert len(compact.splitlines()) == 3
    assert "No new architectural findings or entrypoint impact detected" in compact


def test_markdown_truncation_cap_60k() -> None:
    findings = [
        _finding(
            f"{i:012x}",
            severity="high" if i % 2 == 0 else "medium",
            in_diff=(i < 150),
            message="X" * 400,
        )
        for i in range(250)
    ]
    md = format_pr_check_markdown(_sample_report(findings))
    assert len(md) <= MAX_MARKDOWN_CHARS
    assert "pr-check-report.v1.json" in md
    assert md.startswith("<!-- arch-indexer:pr-check:v1 -->")

    huge_findings = [
        _finding(f"{i:012x}", severity="high", in_diff=True, message="Y" * 3500) for i in range(25)
    ]
    md_huge = format_pr_check_markdown(_sample_report(huge_findings))
    assert len(md_huge) <= MAX_MARKDOWN_CHARS
    assert "Output truncated to stay within GitHub comment size limits" in md_huge
    assert "/arch-fp" in md_huge
