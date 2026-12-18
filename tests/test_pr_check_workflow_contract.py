"""Contract tests for the reusable .github/workflows/pr-check.yml workflow."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
PR_CHECK_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "pr-check.yml"
_SHA_USES_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_GHA_TOKEN_RE = re.compile(
    r"\s*(?:(?P<op>&&|\|\||==|!=|[!()])|'(?P<str>[^']*)'|(?P<ident>[A-Za-z_][A-Za-z0-9_.-]*))"
)


def _load_workflow() -> dict:
    data = yaml.safe_load(PR_CHECK_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _eval_gha_if(expr: str, env: dict[str, object]) -> bool:
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        match = _GHA_TOKEN_RE.match(text, pos)
        if not match or match.end() == pos:
            raise ValueError(f"Unexpected token in GHA expression at {pos}: {text[pos:]!r}")
        if match.group("op") is not None:
            tokens.append(("OP", match.group("op")))
        elif match.group("str") is not None:
            tokens.append(("STR", match.group("str")))
        else:
            tokens.append(("IDENT", match.group("ident")))
        pos = match.end()

    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume(expected: tuple[str, str] | None = None) -> tuple[str, str]:
        nonlocal idx
        tok = peek()
        if tok is None or (expected is not None and tok != expected):
            raise ValueError(f"Expected {expected}, got {tok}")
        idx += 1
        return tok

    def parse_or() -> object:
        val = parse_and()
        while peek() == ("OP", "||"):
            consume()
            rhs = parse_and()
            val = bool(val) or bool(rhs)
        return val

    def parse_and() -> object:
        val = parse_not()
        while peek() == ("OP", "&&"):
            consume()
            rhs = parse_not()
            val = bool(val) and bool(rhs)
        return val

    def parse_not() -> object:
        if peek() == ("OP", "!"):
            consume()
            return not bool(parse_not())
        return parse_cmp()

    def parse_cmp() -> object:
        lhs = parse_primary()
        tok = peek()
        if tok in {("OP", "=="), ("OP", "!=")}:
            consume()
            rhs = parse_primary()
            return lhs == rhs if tok[1] == "==" else lhs != rhs
        return lhs

    def parse_primary() -> object:
        tok = consume()
        if tok == ("OP", "("):
            val = parse_or()
            consume(("OP", ")"))
            return val
        if tok[0] == "STR":
            return tok[1]
        if tok[0] == "IDENT":
            name = tok[1]
            if peek() == ("OP", "("):
                consume(("OP", "("))
                consume(("OP", ")"))
                key = f"{name}()"
                if key not in env:
                    raise KeyError(f"Unknown GHA function {key!r}")
                return env[key]
            if name not in env:
                raise KeyError(f"Unknown GHA identifier {name!r}")
            return env[name]
        raise ValueError(f"Unexpected token {tok}")

    result = parse_or()
    if idx != len(tokens):
        raise ValueError(f"Trailing tokens in GHA expression: {tokens[idx:]}")
    return bool(result)


def _flag_value(argv: list[str], flag: str) -> str:
    idx = argv.index(flag)
    return argv[idx + 1]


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


def test_pr_check_workflow_passes_sarif_out_and_enforces_fail_on_after_comment(
    tmp_path: Path,
) -> None:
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

    argv_out = tmp_path / "argv.json"
    stub_bin = tmp_path / "arch-indexer-venv" / "bin"
    stub_bin.mkdir(parents=True)
    stub_cli = stub_bin / "arch-indexer"
    stub_cli.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(argv_out)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
        encoding="utf-8",
    )
    stub_cli.chmod(0o755)

    check_env = {
        "PATH": os.environ.get("PATH", ""),
        "RUNNER_TEMP": str(tmp_path),
        "ARCH_INDEXER_REF": "",
        "INSTALL_LOCAL": "true",
        "PR_HEAD_SHA": "a" * 40,
        "DOCS_DIR": "docs",
        "OFFLINE": "true",
        "FAIL_ON": "high",
        "MAX_DEPTH": "4",
        "EXTRA_FORBID": "",
        "PR_NUMBER": "42",
        "REPO_SLUG": "owner/repo",
    }
    check_proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(check_step["run"])],
        env=check_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_proc.returncode == 0, check_proc.stderr
    argv = json.loads(argv_out.read_text(encoding="utf-8"))
    assert argv[0] == "pr-check"
    assert _flag_value(argv, "--sarif-out") == str(tmp_path / "pr-check.sarif")
    assert _flag_value(argv, "--json-out") == str(tmp_path / "pr-check-report.v1.json")
    assert _flag_value(argv, "--md-out") == str(tmp_path / "pr-check-comment.md")
    assert _flag_value(argv, "--fail-on") == "high"

    artifact_step = next(
        s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")
    )
    artifact_paths = [
        line.strip()
        for line in str(artifact_step["with"]["path"]).splitlines()
        if line.strip()
    ]
    assert "${{ runner.temp }}/pr-check-report.v1.json" in artifact_paths
    assert "${{ runner.temp }}/pr-check.sarif" in artifact_paths

    sarif_step = next(
        s for s in steps if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@")
    )
    sarif_if = str(sarif_step.get("if", ""))
    for sarif_upload, cancelled, outcome, expected in [
        (True, False, "success", True),
        (True, False, "failure", True),
        (False, False, "success", False),
        (True, True, "success", False),
        (True, False, "skipped", False),
    ]:
        assert (
            _eval_gha_if(
                sarif_if,
                {
                    "inputs.sarif_upload": sarif_upload,
                    "cancelled()": cancelled,
                    "steps.check.outcome": outcome,
                },
            )
            is expected
        )
    assert str(sarif_step["with"]["sarif_file"]).strip() == "${{ runner.temp }}/pr-check.sarif"

    comment_idx = step_names.index("Upsert sticky PR comment")
    enforce_idx = step_names.index("Enforce PR check gate")
    assert enforce_idx > comment_idx

    enforce_step = steps[enforce_idx]
    enforce_if = str(enforce_step.get("if", ""))
    for outcome, fail_on, expected in [
        ("failure", "high", True),
        ("failure", "medium", True),
        ("failure", "none", False),
        ("success", "high", False),
        ("skipped", "high", False),
    ]:
        assert (
            _eval_gha_if(
                enforce_if,
                {
                    "steps.check.outcome": outcome,
                    "inputs.fail_on": fail_on,
                },
            )
            is expected
        )

    enforce_proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(enforce_step["run"])],
        env={"PATH": os.environ.get("PATH", ""), "FAIL_ON": "high"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert enforce_proc.returncode == 1
    assert "fail_on=high" in enforce_proc.stderr
