# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for cross-model verify-claims plan and gate (spec §8.5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.checks.claims import (
    JudgeWriterConflictError,
    gate_claims,
    plan_claims,
)
from arch_indexer.cli import EXIT_ERROR, EXIT_OK, EXIT_VALIDATION_FAILED, main
from arch_indexer.config import RepoCachePaths

CLAIMS_FIXTURES = Path(__file__).parent / "fixtures" / "claims"


def _read_keys(path: Path) -> list[str]:
    return [
        json.loads(line)["key"]
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _write_plan(path: Path, keys: list[str]) -> Path:
    path.write_text(
        json.dumps({"schema_version": "1.0", "claims": [{"key": key} for key in keys]}),
        encoding="utf-8",
    )
    return path


def _write_jsonl(path: Path, rows: list[dict[str, object]]) -> Path:
    path.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n",
        encoding="utf-8",
    )
    return path


def test_sonnet_verdicts_fixture_fails_gate_with_known_contradictions(tmp_path: Path) -> None:
    sonnet_path = CLAIMS_FIXTURES / "sonnet_verdicts.jsonl"
    planned_keys = sorted(
        set(_read_keys(sonnet_path))
        | set(_read_keys(CLAIMS_FIXTURES / "deepseek_verdicts.jsonl"))
        | set(_read_keys(CLAIMS_FIXTURES / "hydrogen_verdicts.jsonl"))
    )
    planned_keys = [key for key in planned_keys if key.split("#", 1)[1].isdigit()]
    plan_path = _write_plan(tmp_path / "claims-plan.json", planned_keys)
    result = gate_claims(
        sonnet_path,
        writer_model="gpt-5",
        judge_model="claude-sonnet-4-5",
        judges=1,
        planned_keys=planned_keys,
    )
    assert result.passed is False
    assert result.total_claims == len(planned_keys)
    assert "DESIGN#148" in result.contradicted_keys
    assert "DESIGN#215" in result.contradicted_keys

    # CLI exits 3 on failed gate and outputs failing keys
    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(sonnet_path),
            "--writer-model",
            "gpt-5",
            "--judge-model",
            "claude-sonnet-4-5",
            "--plan",
            str(plan_path),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_VALIDATION_FAILED


def test_three_judge_consensus_matches_33_footnotes_from_docverify_comparison(
    tmp_path: Path,
) -> None:
    paths: list[Path] = []
    for fixture in (
        "sonnet_verdicts.jsonl",
        "deepseek_verdicts.jsonl",
        "hydrogen_verdicts.jsonl",
    ):
        rows = [
            json.loads(line)
            for line in (CLAIMS_FIXTURES / fixture).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        footnote_rows = [row for row in rows if str(row["key"]).split("#", 1)[1].isdigit()]
        judge = {
            "sonnet": "claude-sonnet-4-5",
            "deepseek": "deepseek-chat",
            "hydrogen": "gemini-3-flash",
        }[Path(fixture).stem.replace("_verdicts", "")]
        for row in footnote_rows:
            row["judge_model"] = judge
        paths.append(_write_jsonl(tmp_path / fixture, footnote_rows))

    result = gate_claims(
        paths,
        writer_model="gpt-5",
        judges=3,
    )
    assert result.passed is False
    assert result.quorum == 2
    assert len(result.partial_or_contradicted_keys) == 33
    assert {"DESIGN#148", "DESIGN#215"} <= set(result.contradicted_keys)


def test_judge_equal_to_writer_is_refused_and_exits_1(tmp_path: Path) -> None:
    verdicts = tmp_path / "verdicts.jsonl"
    verdicts.write_text(
        json.dumps(
            {
                "key": "DESIGN#1",
                "judge_model": "claude-sonnet-4-5",
                "verdict": "supported",
                "evidence": "app.py:1",
                "note": "",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    plan_path = _write_plan(tmp_path / "claims-plan.json", ["DESIGN#1"])

    with pytest.raises(JudgeWriterConflictError):
        gate_claims(verdicts, writer_model="claude-sonnet-4-5", judges=1)

    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(verdicts),
            "--writer-model",
            "claude-sonnet-4-5",
            "--plan",
            str(plan_path),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_ERROR


def test_gate_requires_a_verdict_from_every_requested_judge(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": "DESIGN#1", "judge_model": "claude-sonnet-5-5", "verdict": "contradicted"}],
    )
    plan_path = _write_plan(tmp_path / "claims-plan.json", ["DESIGN#1"])

    with pytest.raises(ValueError, match="distinct judge"):
        gate_claims(
            verdicts,
            writer_model="gpt-5",
            judges=3,
            planned_keys=["DESIGN#1"],
        )

    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(verdicts),
            "--writer-model",
            "gpt-5",
            "--judges",
            "3",
            "--plan",
            str(plan_path),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_ERROR


def test_gate_rejects_verdicts_missing_a_planned_claim(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": "DESIGN#1", "judge_model": "claude-sonnet-5-5", "verdict": "supported"}],
    )
    plan_path = _write_plan(tmp_path / "claims-plan.json", ["DESIGN#1", "DESC#part:app"])

    with pytest.raises(ValueError, match="DESC#part:app"):
        gate_claims(
            verdicts,
            writer_model="gpt-5",
            judges=1,
            planned_keys=["DESIGN#1", "DESC#part:app"],
        )

    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(verdicts),
            "--writer-model",
            "gpt-5",
            "--plan",
            str(plan_path),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_ERROR


def test_gate_ignores_unplanned_verdicts_in_totals_and_rate(tmp_path: Path) -> None:
    planned = [f"DESIGN#{index}" for index in range(1, 21)]
    verdict_rows = [
        {
            "key": key,
            "judge_model": "claude-sonnet-5-5",
            "verdict": "partial" if index < 2 else "supported",
        }
        for index, key in enumerate(planned)
    ]
    verdict_rows += [
        {"key": f"DESIGN#stale{index}", "judge_model": "claude-sonnet-5-5", "verdict": "supported"}
        for index in range(20)
    ]
    verdicts = _write_jsonl(tmp_path / "verdicts.jsonl", verdict_rows)
    plan_path = _write_plan(tmp_path / "claims-plan.json", planned)

    result = gate_claims(
        verdicts,
        writer_model="gpt-5",
        judges=1,
        planned_keys=planned,
    )
    assert result.total_claims == 20
    assert result.partial_plus_bad_rate == pytest.approx(0.1)
    assert result.passed is False

    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(verdicts),
            "--writer-model",
            "gpt-5",
            "--plan",
            str(plan_path),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_VALIDATION_FAILED


def test_gate_requires_every_judge_to_vote_on_each_planned_claim(tmp_path: Path) -> None:
    judge_a = _write_jsonl(
        tmp_path / "judge-a.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "claude-sonnet-5-5", "verdict": "contradicted"},
            {"key": "DESIGN#2", "judge_model": "claude-sonnet-5-5", "verdict": "supported"},
        ],
    )
    judge_b = _write_jsonl(
        tmp_path / "judge-b.jsonl",
        [{"key": "DESIGN#2", "judge_model": "gemini-3-flash", "verdict": "supported"}],
    )

    with pytest.raises(ValueError, match="DESIGN#1"):
        gate_claims(
            [judge_a, judge_b],
            writer_model="gpt-5",
            judges=2,
            planned_keys=["DESIGN#1", "DESIGN#2"],
        )


def test_gate_fails_closed_when_the_claims_plan_is_missing(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": "DESIGN#1", "judge_model": "claude-sonnet-5-5", "verdict": "supported"}],
    )

    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(verdicts),
            "--writer-model",
            "gpt-5",
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_ERROR


def test_plan_claims_caps_spans_at_80_lines_and_includes_descriptions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "docs" / "arch").mkdir(parents=True)

    # 120-line source file
    body = "\n".join(f"    x_{i} = {i}" for i in range(1, 120))
    (repo / "src" / "big.py").write_text(f"def big_fn():\n{body}\n", encoding="utf-8")
    (repo / "docs" / "DESIGN.md").write_text(
        "# Design\n\n"
        "<!-- SECTION:design-sec2:START -->\n"
        "Big function initializes variables[^1].\n"
        "<!-- SECTION:design-sec2:END -->\n\n"
        "## References\n\n"
        "[^1]: `src/big.py:1` — `big_fn`\n",
        encoding="utf-8",
    )
    (repo / "docs" / "arch" / "descriptions.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "writer_model": "writer-a",
                "entries": {
                    "part:app": {
                        "summary": "Runs big function.",
                        "details": "Initializes state.",
                        "citations": ["src/big.py:1"],
                        "span_hash": "abc",
                        "verified_by": None,
                        "status": "fresh",
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    claims = plan_claims(repo)
    assert {c.key for c in claims} == {"DESIGN#1", "DESC#part:app"}
    for c in claims:
        assert len(c.span_text.splitlines()) <= 80

    out_plan = tmp_path / "claims-plan.json"
    assert main(["verify-claims", "plan", str(repo), "--out", str(out_plan)]) == EXIT_OK
    assert out_plan.is_file()


def test_plan_claims_masks_secrets_in_cited_spans(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    secret = "sk-abcdefghijklmnopqrstuvwx"
    (repo / "src" / "app.py").write_text(f'API_KEY = "{secret}"\nOTHER = 1\n', encoding="utf-8")
    (repo / "docs" / "DESIGN.md").write_text(
        "# Design\n\n<!-- SECTION:sec:START -->\n"
        "The app authenticates callers[^1].\n"
        "<!-- SECTION:sec:END -->\n\n## References\n\n"
        "[^1]: `src/app.py:1` — `API_KEY`\n",
        encoding="utf-8",
    )
    descriptions = {
        "schema_version": "1.0",
        "writer_model": "writer-a",
        "entries": {
            "part:app": {
                "summary": "Authenticates callers.",
                "details": "Uses an API key.",
                "citations": ["src/app.py:1"],
            }
        },
    }

    claims = plan_claims(repo, descriptions=descriptions)
    assert {c.key for c in claims} == {"DESIGN#1", "DESC#part:app"}
    for claim in claims:
        assert secret not in claim.span_text
        assert "[REDACTED]" in claim.span_text


def _write_descriptions_repo(repo: Path) -> Path:
    desc_path = repo / "docs" / "arch" / "descriptions.json"
    desc_path.parent.mkdir(parents=True)
    desc_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "writer_model": "writer-a",
                "entries": {
                    "part:app": {
                        "summary": "Runs the app.",
                        "details": "Starts the server.",
                        "citations": [],
                        "span_hash": "",
                        "verified_by": None,
                        "status": "fresh",
                    },
                    "flow:app": {
                        "summary": "Serves a request.",
                        "details": "Starts at the server.",
                        "citations": [],
                        "span_hash": "",
                        "verified_by": None,
                        "status": "fresh",
                        "steps": [
                            {
                                "node_id": "mod:app",
                                "narration": "Starts the server.",
                                "citation": "",
                            }
                        ],
                    },
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return desc_path


def _plan_keys(repo: Path, cache: Path) -> list[str]:
    assert main(["verify-claims", "plan", str(repo), "--cache-dir", str(cache)]) == EXIT_OK
    plan_file = (
        RepoCachePaths.from_repo(repo, cache_dir_override=cache).repo_cache_dir / "claims-plan.json"
    )
    payload = json.loads(plan_file.read_text(encoding="utf-8"))
    return [claim["key"] for claim in payload["claims"]]


def test_gate_writes_verified_by_for_passing_entry_and_clears_failing_entry(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    desc_path = _write_descriptions_repo(repo)
    cache = tmp_path / "cache"
    keys = _plan_keys(repo, cache)
    assert keys == ["DESC#flow:app", "DESC#flow:app#step0", "DESC#part:app"]
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": key, "judge_model": "claude-sonnet-5-5", "verdict": "supported"} for key in keys],
    )

    assert (
        main(
            [
                "verify-claims",
                "gate",
                str(repo),
                "--verdicts",
                str(verdicts),
                "--writer-model",
                "gpt-5",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_OK
    )

    data = json.loads(desc_path.read_text(encoding="utf-8"))
    for entry_id in ("part:app", "flow:app"):
        assert data["entries"][entry_id]["verified_by"] == {
            "judge_model": "claude-sonnet-5-5",
            "verdict": "supported",
            "at_commit": "",
        }

    contradicted = [
        {"key": key, "judge_model": "claude-sonnet-5-5", "verdict": "supported"} for key in keys
    ]
    contradicted[1]["verdict"] = "contradicted"
    _write_jsonl(tmp_path / "verdicts.jsonl", contradicted)
    assert (
        main(
            [
                "verify-claims",
                "gate",
                str(repo),
                "--verdicts",
                str(verdicts),
                "--writer-model",
                "gpt-5",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_VALIDATION_FAILED
    )

    data = json.loads(desc_path.read_text(encoding="utf-8"))
    assert data["entries"]["flow:app"]["verified_by"] is None
    assert data["entries"]["part:app"]["verified_by"]["verdict"] == "supported"


def test_gate_records_disputed_when_mixed_flags_reach_quorum(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    desc_path = _write_descriptions_repo(repo)
    cache = tmp_path / "cache"
    keys = _plan_keys(repo, cache)
    rows: list[dict[str, object]] = []
    for key in keys:
        if key == "DESC#part:app":
            rows.append({"key": key, "judge_model": "gpt-5", "verdict": "partial"})
            rows.append({"key": key, "judge_model": "gemini-3-flash", "verdict": "bad-citation"})
        else:
            for judge in ("gpt-5", "gemini-3-flash"):
                rows.append({"key": key, "judge_model": judge, "verdict": "supported"})
    verdicts = _write_jsonl(tmp_path / "verdicts.jsonl", rows)

    assert (
        main(
            [
                "verify-claims",
                "gate",
                str(repo),
                "--verdicts",
                str(verdicts),
                "--writer-model",
                "claude-opus-5-5",
                "--judges",
                "2",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_VALIDATION_FAILED
    )

    data = json.loads(desc_path.read_text(encoding="utf-8"))
    assert data["entries"]["part:app"]["verified_by"] == {
        "judge_model": "gemini-3-flash, gpt-5",
        "verdict": "disputed",
        "at_commit": "",
    }
    assert data["entries"]["flow:app"]["verified_by"]["verdict"] == "supported"


def test_gate_requires_explicit_judge_identity(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": "DESIGN#1", "verdict": "supported"}],
    )
    plan_path = _write_plan(tmp_path / "claims-plan.json", ["DESIGN#1"])

    with pytest.raises(ValueError, match="judge_model"):
        gate_claims(verdicts, writer_model="gpt-5", judges=1)

    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(verdicts),
            "--writer-model",
            "gpt-5",
            "--plan",
            str(plan_path),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_ERROR


def test_gate_rejects_duplicate_votes_from_one_judge(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "claude-sonnet-5-5", "verdict": "supported"},
            {"key": "DESIGN#1", "judge_model": "claude-sonnet-5-5", "verdict": "contradicted"},
        ],
    )

    with pytest.raises(ValueError, match="duplicate verdict"):
        gate_claims(
            verdicts,
            writer_model="gpt-5",
            judges=1,
            planned_keys=["DESIGN#1"],
        )


def test_gate_regenerates_descriptions_js_and_preserves_unjudged_verified_by(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    desc_path = repo / "docs" / "arch" / "descriptions.json"
    js_path = repo / "docs" / "arch" / "descriptions.js"
    desc_path.parent.mkdir(parents=True)
    prior_verified = {
        "judge_model": "earlier-judge",
        "verdict": "supported",
        "at_commit": "deadbeef",
    }
    desc_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "writer_model": "writer-a",
                "entries": {
                    "part:app": {
                        "summary": "Runs the app.",
                        "details": "Starts the server.",
                        "citations": [],
                        "span_hash": "",
                        "verified_by": None,
                        "status": "fresh",
                    },
                    "part:other": {
                        "summary": "Other part.",
                        "details": "Already verified earlier.",
                        "citations": [],
                        "span_hash": "",
                        "verified_by": prior_verified,
                        "status": "fresh",
                    },
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    js_path.write_text("window.__ARCH_DESCRIPTIONS__ = null;\n", encoding="utf-8")

    plan_path = _write_plan(tmp_path / "claims-plan.json", ["DESC#part:app"])
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": "DESC#part:app", "judge_model": "claude-sonnet-5-5", "verdict": "supported"}],
    )

    assert (
        main(
            [
                "verify-claims",
                "gate",
                str(repo),
                "--verdicts",
                str(verdicts),
                "--writer-model",
                "gpt-5",
                "--plan",
                str(plan_path),
                "--cache-dir",
                str(tmp_path / "cache"),
            ]
        )
        == EXIT_OK
    )

    updated = json.loads(desc_path.read_text(encoding="utf-8"))
    assert updated["entries"]["part:app"]["verified_by"] == {
        "judge_model": "claude-sonnet-5-5",
        "verdict": "supported",
        "at_commit": "",
    }
    # Unjudged entry keeps its previous verified_by metadata intact.
    assert updated["entries"]["part:other"]["verified_by"] == prior_verified

    js_text = js_path.read_text(encoding="utf-8")
    assert js_text.startswith("window.__ARCH_DESCRIPTIONS__ = ")
    js_payload = json.loads(
        js_text.removeprefix("window.__ARCH_DESCRIPTIONS__ = ").removesuffix(";\n")
    )
    assert js_payload == updated


def test_gate_rejects_same_model_family_and_allows_family_overrides(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": "DESIGN#1", "judge_model": "claude-sonnet-5-5", "verdict": "supported"}],
    )
    plan_path = _write_plan(tmp_path / "claims-plan.json", ["DESIGN#1"])

    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(verdicts, writer_model="claude-opus-5-5", judges=1)

    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(verdicts),
            "--writer-model",
            "claude-opus-5-5",
            "--plan",
            str(plan_path),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_ERROR

    # Custom names sharing an overridden family are rejected, distinct overrides pass.
    custom_verdicts = _write_jsonl(
        tmp_path / "custom.jsonl",
        [{"key": "DESIGN#1", "judge_model": "internal-v2", "verdict": "supported"}],
    )
    with pytest.raises(JudgeWriterConflictError):
        gate_claims(
            custom_verdicts,
            writer_model="internal-v1",
            writer_family="acme",
            judge_family="acme",
            judges=1,
        )
    res = gate_claims(
        custom_verdicts,
        writer_model="internal-v1",
        writer_family="acme",
        judge_family="other",
        judges=1,
    )
    assert res.passed is True


@pytest.mark.parametrize(
    "judge_model",
    [
        "openrouter/anthropic/claude-sonnet-x",
        "us.anthropic.claude-sonnet-4",
        "bedrock/anthropic.claude-v2",
        "openai/claude-sonnet-5-5",
    ],
)
def test_gate_rejects_provider_qualified_same_family_judge(
    tmp_path: Path, judge_model: str
) -> None:
    # SPEC §8.5 maps `claude-*` to the `anthropic` family; a provider-qualified
    # identifier is still that same family and must be rejected.
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": "DESIGN#1", "judge_model": judge_model, "verdict": "supported"}],
    )

    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(verdicts, writer_model="claude-opus-5-5", judges=1)

    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(
            verdicts,
            writer_model="openrouter/anthropic/claude-opus-5-5",
            judges=1,
        )

    cross_family = _write_jsonl(
        tmp_path / "cross.jsonl",
        [{"key": "DESIGN#1", "judge_model": "azure/openai/gpt-5", "verdict": "supported"}],
    )
    assert (
        gate_claims(
            cross_family,
            writer_model="openrouter/anthropic/claude-opus-5-5",
            judges=1,
        ).passed
        is True
    )


def test_family_overrides_use_canonical_family_names(tmp_path: Path) -> None:
    # SPEC §8.5 names families by model prefix (`claude-*` -> `anthropic`), so an
    # override value such as `claude` must resolve to the same `anthropic` family.
    claude_rows = _write_jsonl(
        tmp_path / "claude.jsonl",
        [{"key": "DESIGN#1", "judge_model": "claude-sonnet-5-5", "verdict": "supported"}],
    )
    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(
            claude_rows,
            writer_model="claude-opus-5-5",
            writer_family="claude",
            judges=1,
        )
    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(
            claude_rows,
            writer_model="claude-opus-5-5",
            judge_family="claude",
            judges=1,
        )

    gpt_rows = _write_jsonl(
        tmp_path / "gpt.jsonl",
        [{"key": "DESIGN#1", "judge_model": "gpt-5", "verdict": "supported"}],
    )
    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(
            gpt_rows,
            writer_model="claude-opus-5-5",
            judge_model="claude-sonnet-5-5",
            judge_family="claude",
            judges=1,
        )

    # A recognized name always keeps its detected family; the override is not
    # applied to it, so a claude judge is still rejected under a claude writer.
    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(
            claude_rows,
            writer_model="claude-opus-5-5",
            judge_family="openai",
            judges=1,
        )
    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(
            claude_rows,
            writer_model="claude-opus-5-5",
            writer_family="openai",
            judges=1,
        )


def test_gate_resolves_unmapped_vendor_models(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "glm.jsonl",
        [{"key": "DESIGN#1", "judge_model": "glm-5.3-air", "verdict": "supported"}],
    )

    with pytest.raises(JudgeWriterConflictError, match="zhipu"):
        gate_claims(verdicts, writer_model="glm-5.3", judges=1)


def test_gate_refuses_unrecognized_models_without_override(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "custom.jsonl",
        [{"key": "DESIGN#1", "judge_model": "acme-judge", "verdict": "supported"}],
    )

    with pytest.raises(ValueError, match="Unrecognized writer_model 'acme-writer'"):
        gate_claims(verdicts, writer_model="acme-writer", judges=1)
    with pytest.raises(ValueError, match="Unrecognized judge_model 'acme-judge'"):
        gate_claims(verdicts, writer_model="gpt-5", judges=1)
    with pytest.raises(ValueError, match="Unrecognized judge_model 'acme-judge'"):
        gate_claims(verdicts, writer_model="gpt-5", judge_model="acme-judge", judges=1)

    accepted = gate_claims(
        verdicts,
        writer_model="acme-writer",
        writer_family="acme",
        judge_family="other",
        judges=1,
    )
    assert accepted.passed is True


def test_family_override_applies_only_to_unrecognized_rows(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "panel.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "gemini-4-neon-medium", "verdict": "supported"},
            {"key": "DESIGN#1", "judge_model": "acme-judge", "verdict": "supported"},
        ],
    )

    result = gate_claims(
        verdicts,
        writer_model="claude-opus-5-5",
        judge_family="meta",
        judges=2,
        planned_keys=["DESIGN#1"],
    )
    assert result.passed is True


def test_quantization_suffixes_do_not_decide_family(tmp_path: Path) -> None:
    llama = _write_jsonl(
        tmp_path / "llama.jsonl",
        [{"key": "DESIGN#1", "judge_model": "Llama-3.1-8B", "verdict": "supported"}],
    )
    with pytest.raises(JudgeWriterConflictError, match="meta"):
        gate_claims(llama, writer_model="TheBloke/Llama-2-70B-GPTQ", judges=1)

    mistral = _write_jsonl(
        tmp_path / "mistral.jsonl",
        [{"key": "DESIGN#1", "judge_model": "mistral-large", "verdict": "supported"}],
    )
    with pytest.raises(JudgeWriterConflictError, match="mistral"):
        gate_claims(mistral, writer_model="Mistral-7B-Instruct-GPTQ", judges=1)


def test_gate_two_judge_strict_majority_quorum_and_bad_citation_isolation(
    tmp_path: Path,
) -> None:
    # 1 partial + 1 supported under --judges 2 (quorum=2) -> passes, no partial consensus.
    v_partial_supported = _write_jsonl(
        tmp_path / "ps.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "gpt-5", "verdict": "partial"},
            {"key": "DESIGN#1", "judge_model": "gemini-3-flash", "verdict": "supported"},
        ],
    )
    res_ps = gate_claims(
        v_partial_supported,
        writer_model="claude-opus-5-5",
        judges=2,
        planned_keys=["DESIGN#1"],
    )
    assert res_ps.quorum == 2
    assert res_ps.passed is True
    assert res_ps.partial_keys == []
    assert res_ps.bad_citation_keys == []

    # 1 partial + 1 bad-citation under --judges 2 -> mixed votes are disputed,
    # never emitted as bad-citation, and count as at least partial in the rate.
    v_mixed = _write_jsonl(
        tmp_path / "mixed.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "gpt-5", "verdict": "partial"},
            {"key": "DESIGN#1", "judge_model": "gemini-3-flash", "verdict": "bad-citation"},
        ],
    )
    res_mixed = gate_claims(
        v_mixed,
        writer_model="claude-opus-5-5",
        judges=2,
        planned_keys=["DESIGN#1"],
    )
    assert res_mixed.quorum == 2
    assert res_mixed.passed is False
    assert res_mixed.partial_keys == []
    assert res_mixed.bad_citation_keys == []
    assert res_mixed.disputed_keys == ["DESIGN#1"]
    assert res_mixed.partial_plus_bad_rate == 1.0

    v_mixed_contradicted = _write_jsonl(
        tmp_path / "mixed-contradicted.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "gpt-5", "verdict": "contradicted"},
            {"key": "DESIGN#1", "judge_model": "gemini-3-flash", "verdict": "bad-citation"},
        ],
    )
    res_mixed_contradicted = gate_claims(
        v_mixed_contradicted,
        writer_model="claude-opus-5-5",
        judges=2,
        planned_keys=["DESIGN#1"],
    )
    assert res_mixed_contradicted.contradicted_keys == []
    assert res_mixed_contradicted.bad_citation_keys == []
    assert res_mixed_contradicted.disputed_keys == ["DESIGN#1"]

    # 2 bad-citation under --judges 2 -> reaches b_votes >= quorum and emits bad-citation.
    v_both_bad = _write_jsonl(
        tmp_path / "bad.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "gpt-5", "verdict": "bad-citation"},
            {"key": "DESIGN#1", "judge_model": "gemini-3-flash", "verdict": "bad-citation"},
        ],
    )
    res_bad = gate_claims(
        v_both_bad,
        writer_model="claude-opus-5-5",
        judges=2,
        max_partial=0.05,
        planned_keys=["DESIGN#1"],
    )
    assert res_bad.passed is False
    assert res_bad.bad_citation_keys == ["DESIGN#1"]


def test_plan_claims_extracts_full_sentences_across_wrapped_lines_and_preserves_long_claims(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")

    long_detail = " ".join(f"token_{i}" for i in range(110))  # > 600 chars, < 2000 chars
    very_long_detail = " ".join(f"word_{i}" for i in range(360))  # > 2000 chars
    (repo / "docs" / "DESIGN.md").write_text(
        "# Design\n\n"
        "<!-- SECTION:design-sec2:START -->\n"
        "Lead sentence without citation is here for context.\n"
        "The `app.run` helper uses a 359.999 clamp and wraps\n"
        "across multiple physical lines before closing[^1].\n\n"
        f"Long claim {long_detail}[^2].\n\n"
        f"Very long claim {very_long_detail}[^3].\n"
        "<!-- SECTION:design-sec2:END -->\n\n"
        "## References\n\n"
        "[^1]: `src/app.py:1` — `run`\n"
        "[^2]: `src/app.py:1` — `run`\n"
        "[^3]: `src/app.py:1` — `run`\n",
        encoding="utf-8",
    )

    claims = plan_claims(repo)
    by_key = {c.key: c for c in claims}

    c1 = by_key["DESIGN#1"]
    assert c1.claim == (
        "The `app.run` helper uses a 359.999 clamp and wraps "
        "across multiple physical lines before closing[^1]."
    )
    assert c1.truncated is False
    assert c1.context_hints.get("query_hints")

    c2 = by_key["DESIGN#2"]
    assert len(c2.claim) > 600
    assert c2.claim.endswith("[^2].")
    assert c2.truncated is False

    c3 = by_key["DESIGN#3"]
    assert len(c3.claim) == 2000
    assert c3.truncated is True


def test_plan_claims_extracts_uncited_non_exempt_claims_and_flags_doc_citations(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def serve():\n    return 2\n", encoding="utf-8")
    (repo / "README.md").write_text("# App\n\nRun `serve` on port 8080.\n", encoding="utf-8")
    (repo / "docs" / "DESIGN.md").write_text(
        "# Design\n\n"
        "<!-- SECTION:design-sec1:START:exempt -->\n"
        "Exempt overview prose without citations is ignored.\n"
        "<!-- SECTION:design-sec1:END -->\n\n"
        "<!-- SECTION:design-sec5:START -->\n"
        "Configuration is environment-only and validated at startup; "
        "`.env.example` documents every variable.\n"
        "The server binds port 8080 when started[^1].\n"
        "<!-- SECTION:design-sec5:END -->\n\n"
        "## References\n\n"
        "[^1]: `src/app.py:1` — `serve`\n",
        encoding="utf-8",
    )
    (repo / "docs" / "USER_GUIDE.md").write_text(
        "# Guide\n\n"
        "<!-- SECTION:guide-sec1:START -->\n"
        "1. Call `GET /api/quota` with a bearer token\n"
        "   to inspect limits[^1].\n"
        "<!-- SECTION:guide-sec1:END -->\n\n"
        "## References\n\n"
        "[^1]: `README.md:3` — `serve`\n",
        encoding="utf-8",
    )

    claims = plan_claims(repo)
    by_key = {c.key: c for c in claims}

    # Exempt section uncited prose is not planned; non-exempt line 8 is planned.
    uncited_keys = [c.key for c in claims if c.source_type == "uncited"]
    assert uncited_keys == ["DESIGN#UNCITED:8:1"]
    assert "Configuration is environment-only" in by_key["DESIGN#UNCITED:8:1"].claim

    assert by_key["DESIGN#1"].citation_is_doc is False
    assert by_key["GUIDE#1"].citation_is_doc is True
    assert by_key["GUIDE#1"].claim == (
        "Call `GET /api/quota` with a bearer token to inspect limits[^1]."
    )


def test_plan_claims_keeps_uncited_sentences_on_one_line_distinct(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / "docs" / "DESIGN.md").write_text(
        "# Design\n\n"
        "<!-- SECTION:design-sec1:START -->\n"
        "The indexer parses Python files with tree-sitter. "
        "It stores every symbol in SQLite tables.\n"
        "<!-- SECTION:design-sec1:END -->\n\n"
        "## References\n",
        encoding="utf-8",
    )

    claims = plan_claims(repo)
    uncited = [c for c in claims if c.source_type == "uncited"]

    assert [c.claim for c in uncited] == [
        "The indexer parses Python files with tree-sitter.",
        "It stores every symbol in SQLite tables.",
    ]
    keys = [c.key for c in uncited]
    assert keys == ["DESIGN#UNCITED:4:1", "DESIGN#UNCITED:4:2"]

    # One verdict per planned claim must be accepted rather than colliding on a
    # shared key (SPEC §8.5: one claim per uncited technical sentence).
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": key, "judge_model": "gpt-5", "verdict": "supported"} for key in keys],
    )
    result = gate_claims(
        verdicts,
        writer_model="claude-opus-5-5",
        planned_keys=keys,
        judges=1,
    )
    assert result.passed is True
    assert result.total_claims == 2


def test_vendor_only_prefix_allows_family_override(tmp_path: Path) -> None:
    verdicts = _write_jsonl(
        tmp_path / "verdicts.jsonl",
        [{"key": "DESIGN#1", "judge_model": "openai/acme-local-judge", "verdict": "supported"}],
    )
    plan_path = _write_plan(tmp_path / "claims-plan.json", ["DESIGN#1"])

    # Vendor-only prefix (`openai/` on unrecognized `acme-local-judge`) yields to --judge-family.
    res = gate_claims(
        verdicts,
        writer_model="gpt-5",
        judge_family="acme",
        judges=1,
        planned_keys=["DESIGN#1"],
    )
    assert res.passed is True

    code = main(
        [
            "verify-claims",
            "gate",
            str(tmp_path),
            "--verdicts",
            str(verdicts),
            "--writer-model",
            "gpt-5",
            "--judge-family",
            "acme",
            "--plan",
            str(plan_path),
            "--cache-dir",
            str(tmp_path / "cache"),
        ]
    )
    assert code == EXIT_OK

    with pytest.raises(JudgeWriterConflictError, match="acme"):
        gate_claims(
            verdicts,
            writer_model="acme-writer",
            writer_family="acme",
            judge_family="acme",
            judges=1,
        )

    # Without an override, the vendor prefix still resolves to `openai`.
    with pytest.raises(JudgeWriterConflictError, match="openai"):
        gate_claims(verdicts, writer_model="gpt-5", judges=1)

    # Model-level matches still keep their detected family even when an override is passed.
    claude_via_openai = _write_jsonl(
        tmp_path / "claude.jsonl",
        [{"key": "DESIGN#1", "judge_model": "openai/claude-sonnet-5-5", "verdict": "supported"}],
    )
    with pytest.raises(JudgeWriterConflictError, match="anthropic"):
        gate_claims(
            claude_via_openai,
            writer_model="claude-opus-5-5",
            judge_family="acme",
            judges=1,
        )


def test_distill_identifier_uses_leading_source_model_family(tmp_path: Path) -> None:
    distill_llama = _write_jsonl(
        tmp_path / "distill_llama.jsonl",
        [
            {
                "key": "DESIGN#1",
                "judge_model": "DeepSeek-R1-Distill-Llama-70B",
                "verdict": "supported",
            }
        ],
    )
    with pytest.raises(JudgeWriterConflictError, match="deepseek"):
        gate_claims(distill_llama, writer_model="deepseek-chat", judges=1)

    assert (
        gate_claims(
            distill_llama,
            writer_model="llama-3.3-70b",
            judges=1,
            planned_keys=["DESIGN#1"],
        ).passed
        is True
    )

    distill_qwen = _write_jsonl(
        tmp_path / "distill_qwen.jsonl",
        [
            {
                "key": "DESIGN#1",
                "judge_model": "deepseek-ai/DeepSeek-R1-Distill-Qwen-32B",
                "verdict": "supported",
            }
        ],
    )
    with pytest.raises(JudgeWriterConflictError, match="deepseek"):
        gate_claims(distill_qwen, writer_model="deepseek-r1", judges=1)
    assert (
        gate_claims(
            distill_qwen,
            writer_model="qwen-2.5-72b",
            judges=1,
            planned_keys=["DESIGN#1"],
        ).passed
        is True
    )

    # If no model token precedes `distill`, fall back to the full token list.
    custom_distill = _write_jsonl(
        tmp_path / "custom_distill.jsonl",
        [
            {
                "key": "DESIGN#1",
                "judge_model": "acme/custom-distill-llama-8b",
                "verdict": "supported",
            }
        ],
    )
    with pytest.raises(JudgeWriterConflictError, match="meta"):
        gate_claims(custom_distill, writer_model="llama-3.1-8b", judges=1)


def test_judge_family_override_does_not_relabel_other_vendor_only_judges(tmp_path: Path) -> None:
    # SPEC §8.5: `google/gemma-*` is a vendor-only `google` match; an override scoped to
    # `--judge-model acme/local-judge` must not relabel it, so a Gemini writer is refused.
    verdicts = _write_jsonl(
        tmp_path / "panel.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "acme/local-judge", "verdict": "supported"},
            {"key": "DESIGN#1", "judge_model": "google/gemma-3-27b", "verdict": "supported"},
        ],
    )
    with pytest.raises(JudgeWriterConflictError, match="google/gemma-3-27b.*'google'"):
        gate_claims(
            verdicts,
            writer_model="gemini-2.5-pro",
            judge_model="acme/local-judge",
            judge_family="acme",
            judges=2,
        )


def test_judge_family_without_judge_model_refused_for_several_vendor_only_judges(
    tmp_path: Path,
) -> None:
    verdicts = _write_jsonl(
        tmp_path / "panel.jsonl",
        [
            {"key": "DESIGN#1", "judge_model": "openai/acme-local-judge", "verdict": "supported"},
            {"key": "DESIGN#1", "judge_model": "google/gemma-3-27b", "verdict": "supported"},
        ],
    )
    with pytest.raises(ValueError, match="--judge-model"):
        gate_claims(
            verdicts,
            writer_model="claude-opus-5-5",
            judge_family="acme",
            judges=2,
        )
