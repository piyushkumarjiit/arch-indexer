"""Contract tests for the reusable .github/workflows/pr-check.yml workflow."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
PR_CHECK_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "pr-check.yml"
_SHA_USES_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def _load_workflow() -> dict:
    data = yaml.safe_load(PR_CHECK_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_pr_check_workflow_valid_yaml_and_sha_pinned_actions() -> None:
    workflow = _load_workflow()
    jobs = workflow.get("jobs")
    assert isinstance(jobs, dict) and "pr-check" in jobs

    steps = jobs["pr-check"]["steps"]
    assert isinstance(steps, list) and steps

    uses_steps = [step for step in steps if "uses" in step]
    assert uses_steps, "Expected at least one step with uses:"
    for step in uses_steps:
        uses = step["uses"]
        assert isinstance(uses, str)
        assert _SHA_USES_RE.match(uses), f"Action {uses!r} must be pinned to a 40-char commit SHA"


def test_pr_check_workflow_passes_sarif_out_and_enforces_fail_on_after_comment() -> None:
    workflow = _load_workflow()
    on_block = workflow.get("on") if "on" in workflow else workflow.get(True)
    assert isinstance(on_block, dict)

    inputs = on_block["workflow_call"]["inputs"]
    assert inputs["fail_on"]["default"] == "none"
    assert inputs["sarif_upload"]["type"] == "boolean"
    assert inputs["sarif_upload"]["default"] is False

    permissions = workflow["jobs"]["pr-check"]["permissions"]
    assert "security-events" not in permissions

    steps = workflow["jobs"]["pr-check"]["steps"]
    step_names = [step.get("name") for step in steps]

    check_step = next(s for s in steps if s.get("id") == "check")
    assert check_step["continue-on-error"] is True
    assert "--sarif-out" in check_step["run"]
    assert "pr-check.sarif" in check_step["run"]

    artifact_step = next(s for s in steps if "upload-artifact@" in str(s.get("uses", "")))
    artifact_path = str(artifact_step["with"]["path"])
    assert "pr-check-report.v1.json" in artifact_path
    assert "pr-check.sarif" in artifact_path

    sarif_step = next(
        s for s in steps if "github/codeql-action/upload-sarif@" in str(s.get("uses", ""))
    )
    assert "inputs.sarif_upload" in str(sarif_step.get("if", ""))
    assert "pr-check.sarif" in str(sarif_step["with"]["sarif_file"])

    comment_idx = step_names.index("Upsert sticky PR comment")
    enforce_idx = step_names.index("Enforce PR check gate")
    assert enforce_idx > comment_idx

    enforce_step = steps[enforce_idx]
    enforce_if = str(enforce_step.get("if", ""))
    assert "steps.check.outcome == 'failure'" in enforce_if
    assert "inputs.fail_on != 'none'" in enforce_if
    assert "exit 1" in str(enforce_step.get("run", ""))
