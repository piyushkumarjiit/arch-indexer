# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for the claims scorer self-test fixtures and the verify-claims gate."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from arch_indexer.checks.claims import run_verify_claims_gate, run_verify_claims_plan

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from score_fqd_claims_bench import main as bench_main  # noqa: E402
from score_fqd_claims_bench import score_verdicts  # noqa: E402

FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "fqd_claims_bench"
GROUND_TRUTH_PATH = FIXTURES_DIR / "ground_truth.json"
SELFTEST_VERDICTS_PATH = FIXTURES_DIR / "scorer_selftest_verdicts.jsonl"
SELFTEST_STARVED_VERDICTS_PATH = FIXTURES_DIR / "scorer_selftest_starved_verdicts.jsonl"


def test_ground_truth_counts_match_fqd_baseline() -> None:
    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    assert len(gt["consensus_defects"]) == 33
    assert len(gt["unanimously_supported"]) == 248
    assert len(gt["bad_citations"]) == 5
    assert [d["key"] for d in gt["uncited_defects"]] == ["DESIGN#L659"]
    assert set(gt["thresholds"]["must_catch"]) == {
        "DESIGN#148",
        "DESIGN#215",
        "GUIDE#4",
        "DESIGN#L659",
    }


def test_scorer_selftest_verdicts_pass_thresholds() -> None:
    score = score_verdicts(SELFTEST_VERDICTS_PATH, GROUND_TRUTH_PATH)
    assert score.passed is True
    assert score.consensus_total == 33
    assert score.consensus_recalled >= 28
    assert score.defect_recall >= 0.85
    assert "DESIGN#L659" in score.uncited_caught
    assert score.bad_citations_caught == 5
    assert score.supported_total == 248
    assert score.false_alarm_rate <= 0.05
    assert score.must_catch_missing == []


def test_scorer_selftest_rejects_span_starved_and_label_only_verdicts() -> None:
    score = score_verdicts(SELFTEST_STARVED_VERDICTS_PATH, GROUND_TRUTH_PATH)
    assert score.passed is False
    assert score.consensus_recalled == 0
    assert len(score.label_only_misses) == 32
    assert "GUIDE#4" in score.must_catch_missing
    assert "DESIGN#L659" in score.must_catch_missing
    assert score.false_alarms == 15
    assert score.false_alarm_rate > 0.05


def test_scorer_selftest_topic_only_note_earns_no_rationale_credit(tmp_path: Path) -> None:
    verdicts = tmp_path / "topic-only.jsonl"
    rows = [
        {"key": "DESIGN#148", "verdict": "contradicted", "note": "applyDualBarrier body."},
        {"key": "DESIGN#215", "verdict": "contradicted", "note": "PUT /api/alerts."},
        {"key": "GUIDE#4", "verdict": "contradicted", "note": "API_TOKEN."},
    ]
    verdicts.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n",
        encoding="utf-8",
    )

    score = score_verdicts(verdicts, GROUND_TRUTH_PATH)
    assert score.consensus_recalled == 0
    assert {"DESIGN#148", "DESIGN#215", "GUIDE#4"} <= set(score.label_only_misses)


def test_scorer_selftest_span_excuse_with_defect_still_recalls(tmp_path: Path) -> None:
    verdicts = tmp_path / "span-excuse-with-defect.jsonl"
    rows = [
        {
            "key": "DESIGN#148",
            "verdict": "contradicted",
            "note": "The applyDualBarrier body is not shown in the span; it performs no reads.",
        },
        {
            "key": "DESIGN#215",
            "verdict": "contradicted",
            "note": "The route handler is outside the span; app.ts:817 registers DELETE, not PUT.",
        },
    ]
    verdicts.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n",
        encoding="utf-8",
    )

    score = score_verdicts(verdicts, GROUND_TRUTH_PATH)
    assert score.consensus_recalled == 2
    assert "DESIGN#148" not in score.label_only_misses
    assert "DESIGN#215" not in score.label_only_misses


def test_scorer_selftest_requires_verdicts_for_every_ground_truth_key(tmp_path: Path) -> None:
    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    defect_keys = {
        item["key"] for group in ("consensus_defects", "uncited_defects") for item in gt[group]
    }
    rows = [
        json.loads(line)
        for line in SELFTEST_VERDICTS_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    defect_only = tmp_path / "defects-only.jsonl"
    defect_only.write_text(
        "\n".join(json.dumps(row) for row in rows if row["key"] in defect_keys) + "\n",
        encoding="utf-8",
    )

    score = score_verdicts(defect_only, GROUND_TRUTH_PATH)
    assert score.defect_recall >= 0.85
    assert score.false_alarm_rate <= 0.05
    assert score.must_catch_missing == []
    assert score.passed is False
    assert score.missing_keys
    assert any(reason.startswith("missing verdict rows") for reason in score.reasons)


def test_scorer_selftest_rejects_duplicate_keys_and_unknown_verdicts(tmp_path: Path) -> None:
    duplicate = tmp_path / "duplicate.jsonl"
    row = {"key": "DESIGN#10", "verdict": "partial", "note": "quotacache"}
    duplicate.write_text(
        f"{json.dumps(row)}\n{json.dumps(row)}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate key"):
        score_verdicts(duplicate, GROUND_TRUTH_PATH)

    invalid = tmp_path / "invalid.jsonl"
    invalid.write_text(
        json.dumps({"key": "DESIGN#10", "verdict": "likely", "note": "quotacache"}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid verdict"):
        score_verdicts(invalid, GROUND_TRUTH_PATH)


def test_scorer_selftest_cli_exit_codes(capsys) -> None:
    assert bench_main(["--verdicts", str(SELFTEST_VERDICTS_PATH), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["passed"] is True
    assert out["consensus_recalled"] == 30

    assert bench_main(["--verdicts", str(SELFTEST_STARVED_VERDICTS_PATH)]) == 3
    capsys.readouterr()

    assert bench_main(["--verdicts", str(FIXTURES_DIR / "missing.jsonl")]) == 1
    capsys.readouterr()


def test_verify_claims_gate_accepts_clean_doc(tmp_path: Path) -> None:
    repo = tmp_path / "repaired-fqd"
    (repo / "server" / "src").mkdir(parents=True)
    (repo / "docs" / "arch").mkdir(parents=True)

    (repo / "server" / "src" / "app.ts").write_text(
        "export function clearAlerts() {\n"
        "  // DELETE /api/alerts clears alerts\n"
        "  return 'DELETE';\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "server" / "src" / "auth.ts").write_text(
        "export function isAuthed(bearer: string, apiToken: string) {\n"
        "  // API_TOKEN authorizes all /api/* routes\n"
        "  return bearer === apiToken;\n"
        "}\n",
        encoding="utf-8",
    )

    (repo / "docs" / "DESIGN.md").write_text(
        "<!-- SECTION:alerts:START -->\n"
        "## Alerts\n"
        "Clearing alerts uses `DELETE /api/alerts`.[^1]\n"
        "<!-- SECTION:alerts:END -->\n\n"
        "## References\n"
        "[^1]: `server/src/app.ts:1` — `clearAlerts`\n",
        encoding="utf-8",
    )
    (repo / "docs" / "USER_GUIDE.md").write_text(
        "<!-- SECTION:auth:START -->\n"
        "## Authentication\n"
        "`API_TOKEN` bearer credentials authorize all `/api/*` routes.[^1]\n"
        "<!-- SECTION:auth:END -->\n\n"
        "## References\n"
        "[^1]: `server/src/auth.ts:1` — `isAuthed`\n",
        encoding="utf-8",
    )
    (repo / "docs" / "arch" / "descriptions.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "entries": {
                    "alerts_clear": {
                        "summary": "clearAlerts handles DELETE /api/alerts.",
                        "file": "server/src/app.ts",
                        "line": 1,
                        "verified_by": None,
                    }
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    plan_path = tmp_path / "claims-plan.json"
    out = io.StringIO()
    err = io.StringIO()
    rc_plan = run_verify_claims_plan(repo, out_path=plan_path, out=out, err=err)
    assert rc_plan == 0, err.getvalue()

    plan_payload = json.loads(plan_path.read_text(encoding="utf-8"))
    keys = [c["key"] for c in plan_payload["claims"]]
    assert "DESIGN#1" in keys
    assert "GUIDE#1" in keys
    assert "DESC#alerts_clear" in keys

    judge1 = tmp_path / "judge1.jsonl"
    judge2 = tmp_path / "judge2.jsonl"
    judge1.write_text(
        "\n".join(
            json.dumps(
                {
                    "key": k,
                    "verdict": "supported",
                    "judge_model": "gemini-4-hydrogen",
                    "evidence": "server/src/app.ts:1; server/src/auth.ts:1",
                    "note": "",
                }
            )
            for k in keys
        )
        + "\n",
        encoding="utf-8",
    )
    judge2.write_text(
        "\n".join(
            json.dumps(
                {
                    "key": k,
                    "verdict": "supported",
                    "judge_model": "gpt-5",
                    "evidence": "server/src/app.ts:1; server/src/auth.ts:1",
                    "note": "",
                }
            )
            for k in keys
        )
        + "\n",
        encoding="utf-8",
    )

    gate_out = io.StringIO()
    gate_err = io.StringIO()
    rc_gate = run_verify_claims_gate(
        repo,
        verdicts=[judge1, judge2],
        writer_model="claude-opus-5-5",
        judges=2,
        plan_path=plan_path,
        output_format="json",
        out=gate_out,
        err=gate_err,
    )
    assert rc_gate == 0, gate_err.getvalue()
    gate_result = json.loads(gate_out.getvalue())
    assert gate_result["passed"] is True
    assert gate_result["quorum"] == 2

    desc_after = json.loads(
        (repo / "docs" / "arch" / "descriptions.json").read_text(encoding="utf-8")
    )
    assert desc_after["entries"]["alerts_clear"]["verified_by"]["verdict"] == "supported"


def test_scorer_accepts_28_of_33_consensus_defects(tmp_path: Path) -> None:
    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    must_catch = set(gt["thresholds"]["must_catch"])
    rows = [
        json.loads(line)
        for line in SELFTEST_VERDICTS_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    base_score = score_verdicts(SELFTEST_VERDICTS_PATH, GROUND_TRUTH_PATH)
    drop_count = base_score.consensus_recalled - 28
    assert drop_count > 0

    recalled_consensus = {
        item["key"]
        for item in gt["consensus_defects"]
        if item["key"] not in base_score.missed_defects
    } - must_catch
    to_drop = set(sorted(recalled_consensus)[:drop_count])
    for row in rows:
        if row["key"] in to_drop:
            row["verdict"] = "supported"
            row["note"] = ""

    verdicts_28 = tmp_path / "verdicts-28-of-33.jsonl"
    verdicts_28.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n",
        encoding="utf-8",
    )

    score = score_verdicts(verdicts_28, GROUND_TRUTH_PATH)
    assert score.consensus_recalled == 28
    assert score.consensus_total == 33
    assert score.defect_recall < 0.85
    assert score.passed is True


def test_guide_45_accepts_bad_citation_verdict(tmp_path: Path) -> None:
    rows = [
        json.loads(line)
        for line in SELFTEST_VERDICTS_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    for row in rows:
        if row["key"] == "GUIDE#45":
            row["verdict"] = "bad-citation"
            row["note"] = "4 of 5 sub-claims are not in the cited line."

    verdicts = tmp_path / "guide45-bad-citation.jsonl"
    verdicts.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n",
        encoding="utf-8",
    )

    score = score_verdicts(verdicts, GROUND_TRUTH_PATH)
    assert "GUIDE#45" not in score.missed_defects
    assert score.passed is True


def test_checked_in_cross_family_fqd_verdicts_pass_gate() -> None:
    hydrogen_verdicts = REPO_ROOT / "tests" / "fixtures" / "claims" / "hydrogen_verdicts.jsonl"
    score = score_verdicts(hydrogen_verdicts, GROUND_TRUTH_PATH)
    assert score.passed is True
    assert score.consensus_recalled >= 28
    assert score.false_alarm_rate <= 0.05
    assert score.must_catch_missing == []
    assert score.missing_keys == []
