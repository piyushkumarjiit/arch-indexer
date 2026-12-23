# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for writer-agnostic claim extraction and judge calibration (G-2b)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.checks.claims import calibrate_judge, extract_markdown_claims, plan_claims
from arch_indexer.cli import main

SEEDED_GT: list[dict[str, str]] = [
    *[
        {"key": f"T{i}", "doc": f"d{i % 2}.md", "expected_verdict": "supported"}
        for i in range(1, 11)
    ],
    *[
        {"key": f"F{i}", "doc": f"d{i % 2}.md", "expected_verdict": "contradicted"}
        for i in range(1, 6)
    ],
    *[{"key": f"P{i}", "doc": f"d{i % 2}.md", "expected_verdict": "partial"} for i in range(1, 4)],
    *[
        {"key": f"B{i}", "doc": f"d{i % 2}.md", "expected_verdict": "bad-citation"}
        for i in range(1, 3)
    ],
]


def _verdicts(overrides: dict[str, str] | None = None) -> list[dict[str, str]]:
    ov = overrides or {}
    return [
        {
            "key": x["key"],
            "judge_model": "qwen-4",
            "verdict": ov.get(x["key"], x["expected_verdict"]),
        }
        for x in SEEDED_GT
    ]


def test_writer_agnostic_extraction_matches_arch_and_raw_llm_docs(tmp_path: Path) -> None:
    arch_md = (
        "# Architecture\n\n<!-- SECTION:arch:START -->\n"
        "The API server validates JWT tokens before dispatching handlers[^1].\n"
        "Background workers flush metrics every thirty seconds to SQLite.\n"
        "<!-- SECTION:arch:END -->\n\n## References\n[^1]: `src/auth.py:12` — `verify_jwt`\n"
    )
    raw_md = (
        "# Architecture\n\n"
        "The API server validates JWT tokens before dispatching handlers[^1].\n"
        "Background workers flush metrics every thirty seconds to SQLite.\n\n"
        "## References\n[^1]: `src/auth.py:12` — `verify_jwt`\n"
    )
    assert extract_markdown_claims(arch_md) == extract_markdown_claims(raw_md)
    assert [c["source_type"] for c in extract_markdown_claims(raw_md)] == [
        "doc_footnote",
        "uncited",
    ]

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "auth.py").write_text("def verify_jwt():\n    return True\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "RAW.md").write_text(raw_md, encoding="utf-8")
    planned = plan_claims(repo, writer_agnostic=True, doc_files=["RAW.md"])
    assert [c.source_type for c in planned] == ["doc_footnote", "uncited"]


def test_calibration_suite_validates_pr_and_density() -> None:
    res = calibrate_judge(SEEDED_GT, _verdicts({"F1": "supported"}))  # 1 FN => R=90%, P=100%
    assert res["passed"] is True
    assert (res["total_claims"], res["doc_count"], res["claims_per_doc"]) == (20, 2, 10.0)
    assert res["precision"] == pytest.approx(1.0)
    assert res["recall"] == pytest.approx(0.9)
    assert res["by_expected"]["bad-citation"]["detected"] == 2
    assert res["by_expected"]["partial"]["detected"] == 3


def test_calibration_suite_fails_below_90_precision_or_recall() -> None:
    assert (
        calibrate_judge(SEEDED_GT, _verdicts({"T1": "partial", "T2": "contradicted"}))["passed"]
        is False
    )
    assert (
        calibrate_judge(SEEDED_GT, _verdicts({"F1": "supported", "B1": "supported"}))["passed"]
        is False
    )


def test_calibration_cli_smoke(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gt_path = tmp_path / "gt.json"
    gt_path.write_text(json.dumps({"doc_count": 2, "claims": SEEDED_GT}), encoding="utf-8")
    v_pass = tmp_path / "pass.jsonl"
    v_pass.write_text("\n".join(json.dumps(r) for r in _verdicts()) + "\n", encoding="utf-8")
    assert (
        main(
            [
                "verify-claims",
                "calibrate",
                "--ground-truth",
                str(gt_path),
                "--verdicts",
                str(v_pass),
                "--format",
                "json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    assert payload["claims_per_doc"] == 10.0

    v_fail = tmp_path / "fail.jsonl"
    v_fail.write_text(
        "\n".join(
            json.dumps({"key": x["key"], "judge_model": "qwen-4", "verdict": "supported"})
            for x in SEEDED_GT
        )
        + "\n",
        encoding="utf-8",
    )
    assert (
        main(
            [
                "verify-claims",
                "calibrate",
                "--ground-truth",
                str(gt_path),
                "--verdicts",
                str(v_fail),
            ]
        )
        == 3
    )
