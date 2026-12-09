#!/usr/bin/env python3
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Scratch-clone historical PR replay harness for ``arch-indexer pr-check``."""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from arch_indexer.checks.pr_check import run_pr_check

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _neutralise_csv_cell(value: Any) -> str:
    """Neutralise spreadsheet formula injection and RFC-4180-encode one CSV cell."""
    text = str(value)
    if isinstance(value, str) and text.startswith(_CSV_FORMULA_PREFIXES):
        text = "'" + text
    if any(ch in text for ch in (",", '"', "\n", "\r")):
        text = '"' + text.replace('"', '""') + '"'
    return text


def _write_labels_csv(path: Path, header: list[str], rows: list[list[Any]]) -> None:
    lines = [",".join(_neutralise_csv_cell(cell) for cell in header)]
    for row in rows:
        lines.append(",".join(_neutralise_csv_cell(cell) for cell in row))
    with path.open("w", newline="", encoding="utf-8") as fh:
        fh.write("\r\n".join(lines) + "\r\n")


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git {' '.join(args)} failed")
    return proc.stdout.strip()


def _has_parent(repo: Path, commit: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{commit}^1"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def run_replay(
    repo_path: Path,
    *,
    last: int,
    out_dir: Path,
    offline: bool = True,
    include_tests: bool = False,
) -> dict[str, Any]:
    """Replay the last ``last`` first-parent commits in an isolated scratch clone."""
    out_dir.mkdir(parents=True, exist_ok=True)
    commits_out: list[dict[str, Any]] = []
    csv_rows: list[list[Any]] = []
    total_findings = 0
    total_in_diff = 0

    with tempfile.TemporaryDirectory(prefix="arch-pr-replay-") as tmp:
        scratch = Path(tmp) / "clone"
        subprocess.run(
            ["git", "clone", "--no-hardlinks", str(repo_path.resolve()), str(scratch)],
            check=True,
            capture_output=True,
            text=True,
        )
        raw_commits = _git(scratch, "rev-list", "--first-parent", "-n", str(last), "HEAD")
        commits = [c for c in raw_commits.splitlines() if c.strip()]

        for commit in commits:
            if not _has_parent(scratch, commit):
                continue
            _git(scratch, "checkout", "--detach", commit)
            report = run_pr_check(
                scratch,
                base=f"{commit}^1",
                head="HEAD",
                offline=offline,
                include_tests=include_tests,
            )
            active = [f for f in report["findings"] if not f["suppressed"]]
            total_findings += len(active)
            total_in_diff += sum(1 for f in active if f["in_diff"])
            commits_out.append(
                {
                    "commit": commit,
                    "status": report["status"],
                    "timing_sec": report["timing_sec"],
                    "delta": report["delta"],
                    "findings": [
                        {
                            "finding_id": f["finding_id"],
                            "category": f["category"],
                            "severity": f["severity"],
                            "in_diff": f["in_diff"],
                            "file": f["file"],
                            "line": f["line"],
                            "message": f["message"],
                        }
                        for f in active
                    ],
                }
            )
            for f in active:
                csv_rows.append(
                    [
                        commit,
                        f["finding_id"],
                        f["category"],
                        f["severity"],
                        str(f["in_diff"]).lower(),
                        f["file"],
                        f["line"],
                        "",
                        "",
                    ]
                )

    summary: dict[str, Any] = {
        "repo": str(repo_path),
        "commits_evaluated": len(commits_out),
        "total_findings": total_findings,
        "total_in_diff": total_in_diff,
        "commits": commits_out,
    }
    (out_dir / "replay-summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    _write_labels_csv(
        out_dir / "labels-template.csv",
        [
            "commit",
            "finding_id",
            "category",
            "severity",
            "in_diff",
            "file",
            "line",
            "label",
            "reason",
        ],
        csv_rows,
    )

    md_lines = [
        f"# PR Check Replay Summary (`{repo_path.name}`)",
        "",
        f"- Commits evaluated: **{len(commits_out)}**",
        f"- Total active findings: **{total_findings}** (`in_diff`: **{total_in_diff}**)",
        "",
        "| Commit | Status | Findings (`in_diff`) | Total sec |",
        "|---|---|---:|---:|",
    ]
    for c in commits_out:
        in_d = sum(1 for f in c["findings"] if f["in_diff"])
        tot_s = c["timing_sec"].get("total", 0)
        md_lines.append(
            f"| `{c['commit'][:7]}` | {c['status']} | {len(c['findings'])} ({in_d}) | {tot_s} |"
        )
    (out_dir / "replay-summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay arch-indexer pr-check over recent commits."
    )
    parser.add_argument("repo_path", type=Path, help="Path to source git repository")
    parser.add_argument("--last", type=int, default=20, help="Number of first-parent commits")
    parser.add_argument("--out", type=Path, required=True, help="Output directory")
    parser.add_argument("--offline", action="store_true", help="Force Tier-2 tree-sitter indexing")
    parser.add_argument("--include-tests", action="store_true", help="Include test files")
    args = parser.parse_args(argv)
    run_replay(
        args.repo_path,
        last=args.last,
        out_dir=args.out,
        offline=args.offline,
        include_tests=args.include_tests,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
