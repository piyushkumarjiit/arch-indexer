"""Tests for ``arch-indexer pr-check`` CLI subcommand and Markdown renderer."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.checks.pr_check_render import (
    MAX_MARKDOWN_CHARS,
    _enforce_char_cap,
    format_pr_check_markdown,
)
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


def _commit(repo: Path, files: dict[str, str], message: str) -> None:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", message)


def _sample_report(
    findings: list[dict[str, Any]],
    *,
    fail_on: str = "none",
    passed: bool = True,
    status: str = "ok",
    entrypoints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    active_in_diff = [f for f in findings if not f.get("suppressed") and f.get("in_diff")]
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


def test_cli_gate_tripped_still_writes_comment_markdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    high_finding = _finding("bbb444555666", severity="high", in_diff=True)
    monkeypatch.setattr(
        "arch_indexer.cli.run_pr_check",
        lambda *a, **kw: _sample_report([high_finding], fail_on="high", passed=False),
    )
    md_out = tmp_path / "out" / "pr-check-comment.md"
    rc = main(
        [
            "pr-check",
            str(tmp_path),
            "--base",
            "HEAD^1",
            "--offline",
            "--fail-on",
            "high",
            "--md-out",
            str(md_out),
        ]
    )
    assert rc == 3
    md = md_out.read_text(encoding="utf-8")
    assert "<!-- arch-indexer:pr-check:v1 -->" in md
    assert "bbb444555666" in md


@pytest.mark.parametrize(
    ("scenario", "fail_on", "advisory", "expected_rc"),
    [
        ("untouched_high", "high", False, 0),
        ("medium_in_diff", "high", False, 0),
        ("high_in_diff", "high", False, 3),
        ("suppressed_high", "high", False, 0),
        ("medium_in_diff", "medium", False, 3),
        ("low_in_diff", "medium", False, 0),
        ("low_in_diff", "all", False, 3),
        ("untouched_high", "all", False, 0),
        ("high_in_diff", "high", True, 0),
    ],
)
def test_cli_fail_on_thresholds_and_untouched_exclusion(
    tmp_path: Path,
    scenario: str,
    fail_on: str,
    advisory: bool,
    expected_rc: int,
) -> None:
    repo = _init_repo(tmp_path)
    if scenario == "high_in_diff":
        _commit(
            repo,
            {
                "app.py": (
                    "from fastapi import FastAPI, Security\n"
                    "app = FastAPI()\n"
                    "def auth():\n    return True\n"
                    "@app.get('/api/ok', dependencies=[Security(auth)])\n"
                    "def ok_ep():\n    return 1\n"
                    "@app.post('/api/unsafe')\n"
                    "def unsafe():\n    return 2\n"
                )
            },
            "add unprotected post with protected sibling",
        )
    elif scenario == "medium_in_diff":
        _commit(
            repo,
            {
                "app.py": (
                    "from fastapi import FastAPI\n"
                    "app = FastAPI()\n"
                    "@app.get('/api/ok')\n"
                    "def ok_ep():\n    return 1\n"
                )
            },
            "add baseline entrypoint",
        )
        _commit(
            repo,
            {
                "dead_mod/__init__.py": "",
                "dead_mod/unused.py": "def never_called():\n    return 42\n",
            },
            "add dead module",
        )
    elif scenario == "low_in_diff":
        _commit(
            repo,
            {
                "app.py": (
                    "from fastapi import FastAPI\n"
                    "app = FastAPI()\n"
                    "@app.get('/health')\n"
                    "def health():\n    pass\n"
                )
            },
            "add orphan get route",
        )
    elif scenario == "untouched_high":
        _commit(
            repo,
            {
                "app.py": (
                    "from fastapi import FastAPI, Security\n"
                    "app = FastAPI()\n"
                    "def auth():\n    return True\n"
                    "@app.post('/api/one')\n"
                    "def one():\n    return 1\n"
                    "@app.post('/api/two')\n"
                    "def two():\n    return 2\n"
                )
            },
            "two unprotected posts",
        )
        _commit(
            repo,
            {
                "app.py": (
                    "from fastapi import FastAPI, Security\n"
                    "app = FastAPI()\n"
                    "def auth():\n    return True\n"
                    "@app.post('/api/one', dependencies=[Security(auth)])\n"
                    "def one():\n    return 1\n"
                    "@app.post('/api/two')\n"
                    "def two():\n    return 2\n"
                )
            },
            "protect route one only",
        )
    elif scenario == "suppressed_high":
        _commit(
            repo,
            {".arch-indexer.toml": '[pr_check]\nignore_paths = ["ignored/**"]\n'},
            "add suppression config",
        )
        _commit(
            repo,
            {
                "ignored/routes.py": (
                    "from fastapi import FastAPI, Security\n"
                    "app = FastAPI()\n"
                    "def auth():\n    return True\n"
                    "@app.get('/api/ok', dependencies=[Security(auth)])\n"
                    "def ok_ep():\n    return 1\n"
                    "@app.post('/api/unsafe')\n"
                    "def unsafe():\n    return 2\n"
                )
            },
            "add suppressed route with protected sibling",
        )

    json_out = tmp_path / "report.json"
    argv = [
        "pr-check",
        str(repo),
        "--base",
        "HEAD^1",
        "--offline",
        "--fail-on",
        fail_on,
        "--json-out",
        str(json_out),
    ]
    if advisory:
        argv.append("--advisory")
    assert main(argv) == expected_rc

    summary = json.loads(json_out.read_text(encoding="utf-8"))["summary"]
    if scenario == "high_in_diff":
        assert summary["new_high"] >= 1
    elif scenario == "medium_in_diff":
        assert summary["new_medium"] >= 1
        assert summary["new_high"] == 0
    elif scenario == "low_in_diff":
        assert summary["new_low"] >= 1
        assert summary["new_high"] == 0
        assert summary["new_medium"] == 0
    elif scenario == "untouched_high":
        assert summary["untouched_count"] >= 1
        assert summary["new_high"] == 0
    elif scenario == "suppressed_high":
        assert summary["suppressed_count"] >= 1
        assert summary["new_high"] == 0


def test_cli_output_write_and_internal_errors_exit_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        "arch_indexer.cli.run_pr_check",
        lambda *a, **kw: _sample_report([]),
    )
    bad_out = tmp_path / "existing_dir"
    bad_out.mkdir()
    rc_out_err = main(["pr-check", str(tmp_path), "--base", "HEAD^1", "--json-out", str(bad_out)])
    assert rc_out_err == 1
    assert "Error running pr-check" in capsys.readouterr().err

    def _boom(*_a: Any, **_kw: Any) -> dict[str, Any]:
        raise KeyError("unexpected internal error")

    monkeypatch.setattr("arch_indexer.cli.run_pr_check", _boom)
    rc_boom = main(["pr-check", str(tmp_path), "--base", "HEAD^1"])
    assert rc_boom == 1
    assert "Error running pr-check" in capsys.readouterr().err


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

    mixed_findings = [
        _finding(f"{i:012x}", severity="high", in_diff=True, message="Z" * 3000) for i in range(18)
    ] + [
        _finding(f"u{i:011x}", severity="high", in_diff=False, message="U" * 800) for i in range(8)
    ]
    md_mixed = format_pr_check_markdown(_sample_report(mixed_findings))
    assert len(md_mixed) <= MAX_MARKDOWN_CHARS
    assert md_mixed.count("<details>") == md_mixed.count("</details>")
    last_close = md_mixed.rfind("</details>")
    notice_idx = md_mixed.find("Output truncated to stay within GitHub comment size limits")
    footer_idx = md_mixed.find("/arch-fp")
    assert last_close != -1
    assert last_close < notice_idx < footer_idx


def test_markdown_message_html_is_escaped_but_code_spans_stay_literal() -> None:
    # GFM passes raw HTML tags through in plain text, so `<int:id>` would be
    # dropped and `<!--` would hide the rest of the comment unless escaped.
    route_f = _finding(
        "333333333333",
        message="Backend handler POST /items/<int:id> has no frontend caller",
    )
    comment_f = _finding("444444444444", message="rule <!-- hides & more")
    ep = {
        "kind": "http",
        "method": "POST",
        "route_or_trigger": "/items/<int:id>",
        "file_path": "api.py",
        "line": 10,
        "min_depth": 1,
    }
    md = format_pr_check_markdown(_sample_report([route_f, comment_f], entrypoints=[ep]))
    assert "Backend handler POST /items/&lt;int:id&gt; has no frontend caller" in md
    assert "rule &lt;!-- hides &amp; more" in md
    assert md.count("<!--") == 2
    assert "`/items/<int:id>`" in md


def test_char_cap_reserves_room_when_shorter_cut_drops_a_closer() -> None:
    footer = "FOOTER /arch-miss <category> <description>."
    prefix_len = len("H\n")
    notice_len = len(
        "\n\n*Output truncated to stay within GitHub comment size limits. "
        "See `pr-check-report.v1.json` artifact for full details.*"
    )
    budget = MAX_MARKDOWN_CHARS - prefix_len - notice_len - 2 - len(footer)
    filler = budget - len("<details><details></details>") - 3
    body = "<details>" + "a" * filler + "<details></details>" + "c" * 200 + "</details>"
    md = _enforce_char_cap(["H"], body, footer)
    assert len(md) <= MAX_MARKDOWN_CHARS
    assert md.endswith(footer)
    assert md.count("<details>") == md.count("</details>")


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_cli_stdout_contains_only_rendered_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    """Indexer progress must go to stderr so stdout is a pipeable report.

    Oracle: SPEC §8.8 says ``--format`` selects what is written to stdout, so
    ``--format json`` stdout must parse as one JSON document and ``markdown``
    stdout must start with the sticky marker. A leaked ``Indexed N files``
    progress line (the pre-fix behaviour) breaks both.
    """
    repo = _init_repo(tmp_path)
    _commit(
        repo,
        {
            "app.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.post('/api/unsafe')\n"
                "def unsafe():\n    return 2\n"
            )
        },
        "add route",
    )
    capsys.readouterr()
    rc = main(["pr-check", str(repo), "--base", "HEAD^1", "--offline", "--format", fmt])
    assert rc == 0
    captured = capsys.readouterr()
    if fmt == "json":
        report = json.loads(captured.out)
        assert report["schema_version"] == "1.0"
    else:
        assert captured.out.startswith("<!-- arch-indexer:pr-check:v1 -->\n")
    assert "Indexed " not in captured.out
    assert "Indexed " in captured.err


def test_markdown_footer_feedback_placeholders_survive_rendering() -> None:
    """The feedback footer must show its ``<id>``-style placeholders to readers.

    Oracle: the ai-pr-check spec v2 footer text is
    ``... via /arch-fp <id> [reason], /arch-tp <id>, or /arch-miss <category>
    <description>.`` as *displayed* text. GitHub Markdown treats a bare
    ``<id>`` as an HTML tag and drops it, so the emitted comment must carry no
    raw ``<``/``>`` in the footer and must decode (HTML entities) to the
    spec text. The pre-fix renderer emitted bare tags and fails this.
    """
    import html as _html

    md = format_pr_check_markdown(_sample_report([_finding("aaa111222333")]))
    footer = md.rstrip("\n").splitlines()[-1]
    assert "<" not in footer and ">" not in footer
    assert _html.unescape(footer).endswith(
        "Maintainers/reviewers can label findings via /arch-fp <id> [reason], "
        "/arch-tp <id>, or /arch-miss <category> <description>."
    )


def test_pr_check_render_sensitive_areas_and_escaping() -> None:
    base_report = _sample_report([])
    md_plain = format_pr_check_markdown(base_report)
    assert "Sensitive areas touched" not in md_plain

    report_with_empty = {**base_report, "sensitive_areas": []}
    assert format_pr_check_markdown(report_with_empty) == md_plain

    report_with_areas = {
        **base_report,
        "sensitive_areas": ["auth/** (changed)", "billing|core (reached)"],
    }
    md_areas = format_pr_check_markdown(report_with_areas)
    assert "Sensitive areas touched: `auth/**` (changed), `billing\\|core` (reached)" in md_areas

    no_code_areas = {
        **base_report,
        "status": "no_code_changes",
        "sensitive_areas": ["certs/** (changed)"],
    }
    md_no_code = format_pr_check_markdown(no_code_areas)
    assert "Sensitive areas touched: `certs/**` (changed)" in md_no_code


def test_pr_check_cli_sensitive_areas_advisory_with_fail_on_all(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_repo(tmp_path)
    _commit(
        repo,
        {
            ".arch-indexer.toml": '[pr_check]\nsensitive_paths = ["auth/**"]\n',
            "auth/login.py": "def login():\n    return True\n",
        },
        "touch auth",
    )
    capsys.readouterr()
    rc = main(
        [
            "pr-check",
            str(repo),
            "--base",
            "HEAD^1",
            "--offline",
            "--format",
            "both",
            "--fail-on",
            "all",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Sensitive areas touched: `auth/**` (changed)" in out


def test_finding_history_push_transitions_and_same_sha() -> None:
    from arch_indexer.checks.pr_check_render import parse_prev_comment_meta

    f_a = _finding("aaa111222333", line=10, message="First finding")
    f_b = _finding("bbb111222333", line=20, message="Second finding")
    rep1 = _sample_report([f_a, f_b])
    rep1["head_sha"] = "1111111" * 5 + "11111"
    md1 = format_pr_check_markdown(rep1)
    assert "| Status |" not in md1

    # Push 2: f_a shifted to line 42 (same finding_id), f_b fixed, f_c added.
    f_a_shifted = _finding("aaa111222333", line=42, message="First finding")
    f_c = _finding("ccc111222333", line=30, message="Third finding")
    rep2 = _sample_report([f_a_shifted, f_c])
    rep2["head_sha"] = "2222222" * 5 + "22222"
    md2 = format_pr_check_markdown(rep2, prev_comment=md1)
    assert "| Status |" in md2
    assert "| `aaa111222333` | still there |" in md2
    assert "| `ccc111222333` | new |" in md2
    assert "<summary>Fixed since last push (1)</summary>" in md2
    assert "`bbb111222333`" in md2

    meta2 = parse_prev_comment_meta(md2)
    assert meta2 is not None
    assert len(meta2["resolved"]) == 1
    assert meta2["resolved"][0]["id"] == "bbb111222333"

    # Re-run on same head_sha must preserve statuses and fixed list.
    md2_rerun = format_pr_check_markdown(rep2, prev_comment=md2)
    assert "| `aaa111222333` | still there |" in md2_rerun
    assert "| `ccc111222333` | new |" in md2_rerun
    assert "<summary>Fixed since last push (1)</summary>" in md2_rerun
    assert "`bbb111222333`" in md2_rerun


def test_finding_history_legacy_meta_without_items() -> None:
    legacy_meta = {
        "run_id": "old",
        "tool_version": "0.1.0",
        "head_sha": "0000000" * 5 + "00000",
        "finding_ids": ["aaa111222333", "old999888777"],
    }
    prev = (
        "<!-- arch-indexer:pr-check:v1 -->\n"
        f"<!-- arch-indexer:meta {json.dumps(legacy_meta, separators=(',', ':'))} -->\n"
        "old body"
    )
    f_a = _finding("aaa111222333", message="Still present")
    f_new = _finding("ccc111222333", message="Brand new")
    rep = _sample_report([f_a, f_new])
    rep["head_sha"] = "1111111" * 5 + "11111"
    md = format_pr_check_markdown(rep, prev_comment=prev)
    assert "| `aaa111222333` | still there |" in md
    assert "| `ccc111222333` | new |" in md
    assert "<summary>Fixed since last push (1)</summary>" in md
    assert "`old999888777`" in md


def test_finding_history_not_compared_never_marked_fixed() -> None:
    f_suppressed = _finding("sup111222333", category="NEW_DEAD_MODULE", file="a.py")
    f_login = _finding("log111222333", category="ROUTE_LOST_AUTH", file="auth.py")
    f_skipped_file = _finding("skp111222333", category="NEW_POTENTIAL_SECRET", file="huge.py")
    f_fixed = _finding("fix111222333", category="NEW_DEAD_MODULE", file="ok.py")

    rep1 = _sample_report([f_suppressed, f_login, f_skipped_file, f_fixed])
    rep1["head_sha"] = "1111111" * 5 + "11111"
    md1 = format_pr_check_markdown(rep1)

    # Push 2: f_suppressed is suppressed by config, login was skipped, huge.py hit size limit,
    # and only f_fixed was actually compared and fixed.
    f_suppressed_now = {
        **_finding("sup111222333", category="NEW_DEAD_MODULE", file="a.py"),
        "suppressed": True,
    }
    rep2 = _sample_report([f_suppressed_now])
    rep2["head_sha"] = "2222222" * 5 + "22222"
    rep2["limitations"] = ["Base index lacks login facts; route login comparison was skipped."]
    rep2["coverage_diagnostics"] = [
        {"unit_id": "root", "reason": "file_scan_skipped", "file": "huge.py", "size_bytes": 999999}
    ]
    md2 = format_pr_check_markdown(rep2, prev_comment=md1)
    assert "<summary>Fixed since last push (1)</summary>" in md2
    assert "`fix111222333`" in md2
    assert "`sup111222333`" not in md2
    assert "`log111222333`" not in md2
    assert "`skp111222333`" not in md2
    assert "3 findings from the previous push were not compared" in md2


def test_finding_history_hostile_and_corrupt_prev_comment() -> None:
    hostile_msg = "--> <!-- | \n `c` [x](https://a.b) @alice <script>"
    hostile_file = "a|b\nc`d-->[e](f)@bob.py"
    f_hostile = _finding("hos111222333", file=hostile_file, message=hostile_msg)
    rep1 = _sample_report([f_hostile])
    rep1["head_sha"] = "1111111" * 5 + "11111"
    md1 = format_pr_check_markdown(rep1)

    # HTML comment must not be broken by hostile values in meta.
    meta_line1 = md1.splitlines()[1]
    assert meta_line1.count("<!--") == 1
    assert meta_line1.count("-->") == 1
    assert md1.count("<!--") == 2

    # Push 2 fixes f_hostile; escaped values in Fixed table must stay safe.
    rep2 = _sample_report([_finding("cur111222333")])
    rep2["head_sha"] = "2222222" * 5 + "22222"
    md2 = format_pr_check_markdown(rep2, prev_comment=md1)
    meta_line2 = md2.splitlines()[1]
    assert "<summary>Fixed since last push (1)</summary>" in md2
    assert meta_line2.count("<!--") == 1
    assert meta_line2.count("-->") == 1
    assert md2.count("<!--") == 2
    visible_md2 = "\n".join(md2.splitlines()[2:])
    assert "[x](https://a.b)" not in visible_md2
    assert "@alice" not in visible_md2
    assert "@bob" not in visible_md2
    assert "<script>" not in visible_md2

    # Corrupt, wrong-type, multi-meta, and oversized prev comments degrade cleanly.
    bad_comments = [
        "not a sticky comment",
        "<!-- arch-indexer:meta {not-json} -->",
        '<!-- arch-indexer:meta {"head_sha":123,"finding_ids":[]} -->',
        '<!-- arch-indexer:meta {"head_sha":"abc","finding_ids":"not-a-list"} -->',
        '<!-- arch-indexer:meta {"head_sha":"abc","finding_ids":["id1"],"items":[]} -->',
        (
            '<!-- arch-indexer:meta {"head_sha":"abc","finding_ids":["id1"]} -->\n'
            '<!-- arch-indexer:meta {"head_sha":"def","finding_ids":["id2"]} -->'
        ),
        (
            '<!-- arch-indexer:meta {"head_sha":"abc","finding_ids":'
            + json.dumps([f"id{i}" for i in range(500)])
            + "} -->"
        ),
    ]
    for bad in bad_comments:
        degraded = format_pr_check_markdown(rep2, prev_comment=bad)
        assert "| Status |" not in degraded
        assert "Fixed since last push" not in degraded


def test_finding_history_largest_allowed_stays_under_github_limit() -> None:
    prev_findings = [
        _finding(f"{i:012x}", file=f"src/pkg_{i}/module_{i}.py", message="M" * 80)
        for i in range(200)
    ]
    rep1 = _sample_report(prev_findings)
    rep1["head_sha"] = "1111111" * 5 + "11111"
    md1 = format_pr_check_markdown(rep1)

    curr_findings = [
        _finding(f"c{i:011x}", severity="high", in_diff=(i < 150), message="X" * 400)
        for i in range(200)
    ]
    rep2 = _sample_report(curr_findings)
    rep2["head_sha"] = "2222222" * 5 + "22222"
    md2 = format_pr_check_markdown(rep2, prev_comment=md1)
    assert len(md2) <= MAX_MARKDOWN_CHARS
    assert len(md2) < 65_536


def test_cli_prev_comment_flag(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    _commit(
        repo,
        {
            "app.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.post('/api/unsafe')\n"
                "def unsafe():\n    return 2\n"
            )
        },
        "add route",
    )
    prev_file = tmp_path / "prev-comment.md"
    json_no_hist = tmp_path / "no_hist.json"
    md_no_hist = tmp_path / "no_hist.md"
    rc1 = main(
        [
            "pr-check",
            str(repo),
            "--base",
            "HEAD^1",
            "--offline",
            "--json-out",
            str(json_no_hist),
            "--md-out",
            str(md_no_hist),
        ]
    )
    assert rc1 == 0
    prev_file.write_text(md_no_hist.read_text(encoding="utf-8"), encoding="utf-8")

    # Second commit shifts line numbers; finding_id stays identical -> still there.
    _commit(
        repo,
        {
            "app.py": (
                "# comment 1\n# comment 2\n"
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.post('/api/unsafe')\n"
                "def unsafe():\n    return 2\n"
            )
        },
        "shift lines",
    )
    json_with_hist = tmp_path / "with_hist.json"
    md_with_hist = tmp_path / "with_hist.md"
    rc2 = main(
        [
            "pr-check",
            str(repo),
            "--base",
            "HEAD~2",
            "--offline",
            "--prev-comment",
            str(prev_file),
            "--json-out",
            str(json_with_hist),
            "--md-out",
            str(md_with_hist),
        ]
    )
    assert rc2 == 0
    md2 = md_with_hist.read_text(encoding="utf-8")
    assert "| Status |" in md2
    assert "still there" in md2


def test_finding_history_meta_json_char_cap_enforced() -> None:
    from arch_indexer.checks.pr_check_render import MAX_META_JSON_CHARS, parse_prev_comment_meta

    long_path = "src/" + ("nested_dir/" * 13) + "module.py"
    prev_findings = [
        _finding(f"p{i:011x}", file=f"{long_path}_{i}", message="M" * 40) for i in range(200)
    ]
    rep1 = _sample_report(prev_findings)
    rep1["head_sha"] = "1111111" * 5 + "11111"
    md1 = format_pr_check_markdown(rep1)

    curr_findings = [
        _finding(f"p{i:011x}", file=f"{long_path}_{i}", message="M" * 40) for i in range(180)
    ] + [_finding(f"c{i:011x}", file=f"{long_path}_c_{i}", message="N" * 40) for i in range(20)]
    rep2 = _sample_report(curr_findings)
    rep2["head_sha"] = "2222222" * 5 + "22222"
    md2 = format_pr_check_markdown(rep2, prev_comment=md1)

    meta_line = md2.splitlines()[1]
    assert meta_line.startswith("<!-- arch-indexer:meta ")
    assert meta_line.endswith(" -->")
    raw_json = meta_line[len("<!-- arch-indexer:meta ") : -len(" -->")]
    assert len(raw_json) <= MAX_META_JSON_CHARS
    assert parse_prev_comment_meta(md2) is not None
    assert len(md2) <= MAX_MARKDOWN_CHARS

    # Next push still recognizes history from md2 instead of dropping it.
    rep3 = _sample_report([curr_findings[0]])
    rep3["head_sha"] = "3333333" * 5 + "33333"
    md3 = format_pr_check_markdown(rep3, prev_comment=md2)
    assert "| `p00000000000` | still there |" in md3


def test_finding_history_prioritizes_in_diff_high_and_unknown_item_not_compared() -> None:
    from arch_indexer.checks.pr_check_render import parse_prev_comment_meta

    low_untouched = [
        _finding(
            f"low{i:09x}",
            severity="low",
            in_diff=False,
            category="NEW_DEAD_MODULE",
            file=f"src/m{i:03d}.py",
        )
        for i in range(205)
    ]
    high_login = _finding(
        "highlogin001",
        severity="high",
        in_diff=True,
        category="ROUTE_LOST_AUTH",
        file="src/auth.py",
    )
    rep1 = _sample_report([*low_untouched, high_login])
    rep1["head_sha"] = "1111111" * 5 + "11111"
    md1 = format_pr_check_markdown(rep1)

    meta1 = parse_prev_comment_meta(md1)
    assert meta1 is not None
    assert "highlogin001" in meta1["finding_ids"]
    assert "highlogin001" in meta1["items"]

    # Finding in finding_ids beyond the 100-item items cap must not be marked fixed
    # when a partial-skip condition is active.
    uncapped_only_id = next(fid for fid in meta1["finding_ids"] if fid not in meta1["items"])
    remaining = [f for f in [*low_untouched, high_login] if f["finding_id"] != uncapped_only_id]
    rep2 = _sample_report(remaining)
    rep2["head_sha"] = "2222222" * 5 + "22222"
    rep2["limitations"] = ["Base index lacks login facts; route login comparison was skipped."]
    md2 = format_pr_check_markdown(rep2, prev_comment=md1)
    assert "Fixed since last push" not in md2
    assert "1 finding from the previous push was not compared in this run." in md2


def test_finding_history_fixed_count_preserved_over_cap() -> None:
    prev_findings = [_finding(f"fx{i:010x}", file=f"src/f{i}.py") for i in range(25)]
    rep1 = _sample_report(prev_findings)
    rep1["head_sha"] = "1111111" * 5 + "11111"
    md1 = format_pr_check_markdown(rep1)

    rep2 = _sample_report([_finding("cur000000001")])
    rep2["head_sha"] = "2222222" * 5 + "22222"
    md2 = format_pr_check_markdown(rep2, prev_comment=md1)
    assert "<summary>Fixed since last push (25)</summary>" in md2
    assert "*Showing 20 of 25 fixed findings.*" in md2

    # Same-SHA re-run preserves both true count and truncation note.
    md2_rerun = format_pr_check_markdown(rep2, prev_comment=md2)
    assert "<summary>Fixed since last push (25)</summary>" in md2_rerun
    assert "*Showing 20 of 25 fixed findings.*" in md2_rerun


def test_finding_history_same_sha_rerun_preserves_not_compared_count() -> None:
    from arch_indexer.checks.pr_check_render import parse_prev_comment_meta

    f_login = _finding("log111222333", category="ROUTE_LOST_AUTH", file="auth.py")
    f_fixed = _finding("fix111222333", category="NEW_DEAD_MODULE", file="ok.py")
    rep1 = _sample_report([f_login, f_fixed])
    rep1["head_sha"] = "1111111" * 5 + "11111"
    md1 = format_pr_check_markdown(rep1)

    rep2 = _sample_report([])
    rep2["head_sha"] = "2222222" * 5 + "22222"
    rep2["limitations"] = ["Base index lacks login facts; route login comparison was skipped."]
    md2 = format_pr_check_markdown(rep2, prev_comment=md1)
    assert "1 finding from the previous push was not compared in this run." in md2
    meta2 = parse_prev_comment_meta(md2)
    assert meta2 is not None
    assert meta2["not_compared_count"] == 1

    md2_rerun = format_pr_check_markdown(rep2, prev_comment=md2)
    assert "1 finding from the previous push was not compared in this run." in md2_rerun
    assert "<summary>Fixed since last push (1)</summary>" in md2_rerun
    meta2_rerun = parse_prev_comment_meta(md2_rerun)
    assert meta2_rerun is not None
    assert meta2_rerun["not_compared_count"] == 1


def test_finding_history_invalid_not_compared_count_defaults_to_zero() -> None:
    from arch_indexer.checks.pr_check_render import (
        MAX_HISTORY_FINDING_IDS,
        parse_prev_comment_meta,
    )

    sha = "2222222" * 5 + "22222"
    rep = _sample_report([_finding("cur000000001")])
    rep["head_sha"] = sha

    bad_values: list[object] = [-1, 1.5, "2", True, MAX_HISTORY_FINDING_IDS + 1]
    for bad in bad_values:
        meta = {"head_sha": sha, "finding_ids": ["cur000000001"], "not_compared_count": bad}
        prev = (
            "<!-- arch-indexer:pr-check:v1 -->\n"
            f"<!-- arch-indexer:meta {json.dumps(meta, separators=(',', ':'))} -->\n"
            "old body"
        )
        parsed = parse_prev_comment_meta(prev)
        assert parsed is not None
        assert parsed["not_compared_count"] == 0
        md_rerun = format_pr_check_markdown(rep, prev_comment=prev)
        assert "not compared in this run" not in md_rerun

    missing_meta = {"head_sha": sha, "finding_ids": ["cur000000001"]}
    prev_missing = (
        "<!-- arch-indexer:pr-check:v1 -->\n"
        f"<!-- arch-indexer:meta {json.dumps(missing_meta, separators=(',', ':'))} -->\n"
        "old body"
    )
    parsed_missing = parse_prev_comment_meta(prev_missing)
    assert parsed_missing is not None
    assert parsed_missing["not_compared_count"] == 0
