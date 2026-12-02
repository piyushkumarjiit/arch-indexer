# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for the M3(a) repo-reading judge skill and FQD c373aec accuracy bench."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from arch_indexer.checks.claims import run_verify_claims_gate, run_verify_claims_plan

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from score_fqd_claims_bench import main as bench_main  # noqa: E402
from score_fqd_claims_bench import score_verdicts  # noqa: E402

FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "fqd_claims_bench"
GROUND_TRUTH_PATH = FIXTURES_DIR / "ground_truth.json"
PASSING_VERDICTS_PATH = FIXTURES_DIR / "passing_verdicts.jsonl"
STARVED_VERDICTS_PATH = FIXTURES_DIR / "starved_verdicts.jsonl"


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


def test_bench_passing_fixture_meets_mb4_thresholds() -> None:
    score = score_verdicts(PASSING_VERDICTS_PATH, GROUND_TRUTH_PATH)
    assert score.passed is True
    assert score.consensus_total == 33
    assert score.consensus_recalled >= 28
    assert score.defect_recall >= 0.85
    assert "DESIGN#L659" in score.uncited_caught
    assert score.bad_citations_caught == 5
    assert score.supported_total == 248
    assert score.false_alarm_rate <= 0.05
    assert score.must_catch_missing == []


def test_bench_rejects_span_starved_and_label_only_verdicts() -> None:
    score = score_verdicts(STARVED_VERDICTS_PATH, GROUND_TRUTH_PATH)
    assert score.passed is False
    assert score.consensus_recalled == 0
    assert len(score.label_only_misses) == 32
    assert "GUIDE#4" in score.must_catch_missing
    assert "DESIGN#L659" in score.must_catch_missing
    assert score.false_alarms == 15
    assert score.false_alarm_rate > 0.05


def test_bench_cli_exit_codes(capsys) -> None:
    assert bench_main(["--verdicts", str(PASSING_VERDICTS_PATH), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["passed"] is True
    assert out["consensus_recalled"] == 30

    assert bench_main(["--verdicts", str(STARVED_VERDICTS_PATH)]) == 3
    capsys.readouterr()

    assert bench_main(["--verdicts", str(FIXTURES_DIR / "missing.jsonl")]) == 1
    capsys.readouterr()


def test_repaired_clean_doc_passes_two_judge_gate(tmp_path: Path) -> None:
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


def test_skill_and_rubric_codify_m3a_contract() -> None:
    skill_text = (REPO_ROOT / "skills" / "arch-indexer" / "SKILL.md").read_text(encoding="utf-8")
    rubric_path = REPO_ROOT / "skills" / "arch-indexer" / "judge-rubric.md"
    assert rubric_path.is_file()
    rubric_text = rubric_path.read_text(encoding="utf-8")

    assert "judge-rubric.md" in skill_text
    assert "M3(a)" in skill_text
    assert "citation_is_doc" in skill_text
    assert "Anti-starvation" in skill_text or "anti-starvation" in skill_text

    for required in (
        "Cross-family",
        "Anti-starvation",
        "citation_is_doc",
        "arch-indexer query",
        "supported",
        "partial",
        "contradicted",
        "bad-citation",
        "unprovable",
    ):
        assert required in rubric_text
