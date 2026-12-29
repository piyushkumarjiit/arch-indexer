"""Contract tests for the reusable .github/workflows/pr-check.yml workflow."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
PR_CHECK_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "pr-check.yml"
PR_CHECK_ACTION = REPO_ROOT / "action.yml"
_SHA_USES_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_UNSAFE_INTERP_RE = re.compile(r"\$\{\{\s*(?:inputs\.|github\.event)")

_ACTIONS_BOT = {"type": "Bot", "login": "github-actions[bot]"}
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
    assert "sarif_upload" not in inputs

    permissions = workflow["jobs"]["pr-check"]["permissions"]
    assert permissions == {"contents": "read", "pull-requests": "write"}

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
    assert "--prev-comment" not in argv

    # When prev-comment.md exists in RUNNER_TEMP, check passes --prev-comment.
    prev_comment = tmp_path / "prev-comment.md"
    prev_comment.write_text("<!-- arch-indexer:pr-check:v1 -->\n", encoding="utf-8")
    check_proc_hist = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(check_step["run"])],
        env=check_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_proc_hist.returncode == 0, check_proc_hist.stderr
    argv_hist = json.loads(argv_out.read_text(encoding="utf-8"))
    assert _flag_value(argv_hist, "--prev-comment") == str(prev_comment)

    fetch_idx = step_names.index("Fetch previous sticky PR comment")
    check_idx = step_names.index("Run arch-indexer pr-check")
    assert fetch_idx < check_idx
    fetch_step = steps[fetch_idx]
    assert fetch_step["continue-on-error"] is True

    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to execute the github-script fetch step"
    fetch_script = str(fetch_step["with"]["script"])
    node_harness = (
        "const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;\n"
        "const script = process.env.TEST_FETCH_SCRIPT;\n"
        "const comments = JSON.parse(process.env.TEST_COMMENTS_JSON);\n"
        "const context = { repo: { owner: 'owner', repo: 'repo' }, issue: { number: 42 } };\n"
        "const github = {\n"
        "  rest: { issues: { listComments: function listComments() {} } },\n"
        "  paginate: async (fn, params) => {\n"
        "    if (fn !== github.rest.issues.listComments) throw new Error('unexpected fn');\n"
        "    if (params.owner !== 'owner' || params.repo !== 'repo'\n"
        "        || params.issue_number !== 42) {\n"
        "      throw new Error('unexpected params');\n"
        "    }\n"
        "    return comments;\n"
        "  },\n"
        "};\n"
        "(async () => {\n"
        "  const fn = new AsyncFunction('github', 'context', 'require', script);\n"
        "  await fn(github, context, require);\n"
        "})().catch((err) => { console.error(err); process.exit(1); });\n"
    )

    miss_dir = tmp_path / "fetch_miss"
    miss_dir.mkdir()
    miss_proc = subprocess.run(
        [node_bin, "-e", node_harness],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(miss_dir),
            "TEST_FETCH_SCRIPT": fetch_script,
            "TEST_COMMENTS_JSON": json.dumps([{"body": "unrelated comment"}]),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert miss_proc.returncode == 0, miss_proc.stderr
    assert not (miss_dir / "prev-comment.md").exists()

    hit_dir = tmp_path / "fetch_hit"
    hit_dir.mkdir()
    sticky_body = "<!-- arch-indexer:pr-check:v1 -->\n<!-- arch-indexer:meta {} -->\nold body"
    hit_proc = subprocess.run(
        [node_bin, "-e", node_harness],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(hit_dir),
            "TEST_FETCH_SCRIPT": fetch_script,
            "TEST_COMMENTS_JSON": json.dumps(
                [
                    {"body": "other comment"},
                    {"user": _ACTIONS_BOT, "body": sticky_body},
                ]
            ),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert hit_proc.returncode == 0, hit_proc.stderr
    assert (hit_dir / "prev-comment.md").read_text(encoding="utf-8") == sticky_body

    artifact_step = next(
        s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")
    )
    artifact_paths = [
        line.strip() for line in str(artifact_step["with"]["path"]).splitlines() if line.strip()
    ]
    assert "${{ runner.temp }}/pr-check-report.v1.json" in artifact_paths
    assert "${{ runner.temp }}/pr-check.sarif" in artifact_paths

    assert not any(
        str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@") for s in steps
    )

    comment_idx = step_names.index("Upsert sticky PR comment")
    enforce_idx = step_names.index("Enforce PR check gate")
    assert enforce_idx > comment_idx

    enforce_step = steps[enforce_idx]
    enforce_if = str(enforce_step.get("if", ""))
    for install_outcome, check_outcome, fail_on, expected in [
        ("success", "failure", "high", True),
        ("success", "failure", "medium", True),
        ("failure", "skipped", "high", True),
        ("failure", "skipped", "all", True),
        ("failure", "skipped", "none", False),
        ("success", "failure", "none", False),
        ("success", "success", "high", False),
        ("success", "skipped", "high", False),
    ]:
        assert (
            _eval_gha_if(
                enforce_if,
                {
                    "steps.install.outcome": install_outcome,
                    "steps.check.outcome": check_outcome,
                    "inputs.fail_on": fail_on,
                },
            )
            is expected
        )

    enforce_proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(enforce_step["run"])],
        env={
            "PATH": os.environ.get("PATH", ""),
            "FAIL_ON": "high",
            "INSTALL_OUTCOME": "failure",
            "CHECK_OUTCOME": "skipped",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert enforce_proc.returncode == 1
    assert "fail_on=high" in enforce_proc.stderr
    assert "install=failure" in enforce_proc.stderr


def _load_action() -> dict:
    assert PR_CHECK_ACTION.is_file(), f"Missing {PR_CHECK_ACTION}"
    data = yaml.safe_load(PR_CHECK_ACTION.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_pr_check_action_valid_composite_and_sha_pinned_actions() -> None:
    workflow = _load_workflow()
    wf_steps = workflow["jobs"]["pr-check"]["steps"]
    wf_pinned: dict[str, str] = {}
    for step in wf_steps:
        uses = step.get("uses")
        if isinstance(uses, str):
            repo_part = uses.split("@", 1)[0]
            wf_pinned[repo_part] = uses

    action = _load_action()
    inputs = action.get("inputs")
    assert isinstance(inputs, dict)
    assert "ref" not in inputs
    assert "arch_indexer_ref" not in inputs
    for secret_name in ("token", "github_token", "secret"):
        assert secret_name not in inputs
    assert inputs["fail_on"]["default"] == "none"

    runs = action.get("runs")
    assert isinstance(runs, dict)
    assert runs.get("using") == "composite"
    steps = runs.get("steps")
    assert isinstance(steps, list) and steps

    uses_steps = [step for step in steps if "uses" in step]
    assert uses_steps
    for step in uses_steps:
        uses = step["uses"]
        assert isinstance(uses, str)
        assert _SHA_USES_RE.match(uses), f"Action {uses!r} must be pinned to a 40-char commit SHA"
        repo_part = uses.split("@", 1)[0]
        assert repo_part in wf_pinned, f"Unexpected action {repo_part!r} not in pr-check.yml"
        assert uses == wf_pinned[repo_part], (
            f"Action {uses!r} must match pr-check.yml pinned SHA {wf_pinned[repo_part]!r}"
        )

    for step in steps:
        if "run" in step:
            assert step.get("shell") == "bash", (
                f"Composite run step {step.get('name')!r} must set shell: bash"
            )


def test_pr_check_action_and_workflow_no_direct_input_or_event_interpolation() -> None:
    workflow = _load_workflow()
    action = _load_action()

    step_lists = [
        (".github/workflows/pr-check.yml", workflow["jobs"]["pr-check"]["steps"]),
        ("action.yml", action["runs"]["steps"]),
    ]
    for label, steps in step_lists:
        for step in steps:
            name = step.get("name", "<unnamed>")
            run_body = step.get("run")
            if isinstance(run_body, str):
                assert not _UNSAFE_INTERP_RE.search(run_body), (
                    f"{label} step {name!r} run: directly interpolates inputs/github.event"
                )
            script_body = (step.get("with") or {}).get("script")
            if isinstance(script_body, str):
                assert not _UNSAFE_INTERP_RE.search(script_body), (
                    f"{label} step {name!r} script: directly interpolates inputs/github.event"
                )


def test_pr_check_action_installs_from_action_path_into_runner_temp_venv(tmp_path: Path) -> None:
    action = _load_action()
    steps = action["runs"]["steps"]
    install_step = next(s for s in steps if s.get("id") == "install")
    env_map = install_step.get("env") or {}
    assert env_map.get("ACTION_PATH") == "${{ github.action_path }}"
    run_body = str(install_step["run"])

    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    pip_log = tmp_path / "pip_args.json"
    py_log = tmp_path / "python_args.json"
    fake_python = fake_bin / "python"
    pip_script = (
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(pip_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
    )
    fake_python.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(py_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        "if sys.argv[1:4] == ['-I', '-m', 'venv']:\n"
        "    venv_bin = pathlib.Path(sys.argv[4]) / 'bin'\n"
        "    venv_bin.mkdir(parents=True, exist_ok=True)\n"
        "    pip_p = venv_bin / 'pip'\n"
        f"    pip_p.write_text({pip_script!r}, encoding='utf-8')\n"
        "    pip_p.chmod(0o755)\n",
        encoding="utf-8",
    )
    fake_python.chmod(0o755)

    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run_body],
        env={
            "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            "RUNNER_TEMP": str(tmp_path / "runner_temp"),
            "ACTION_PATH": "/opt/actions/arch-indexer",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    python_args = json.loads(py_log.read_text(encoding="utf-8"))
    assert python_args == ["-I", "-m", "venv", str(tmp_path / "runner_temp" / "arch-indexer-venv")]
    pip_args = json.loads(pip_log.read_text(encoding="utf-8"))
    assert pip_args == ["install", "--no-cache-dir", "/opt/actions/arch-indexer"]


def test_pr_check_action_missing_base_commit_fails_with_fetch_depth_0_and_no_fetch(
    tmp_path: Path,
) -> None:
    action = _load_action()
    steps = action["runs"]["steps"]
    verify_step = next(s for s in steps if s.get("id") == "verify-history")
    run_body = str(verify_step["run"])

    real_git = shutil.which("git")
    assert real_git is not None
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    git_log = tmp_path / "git_calls.jsonl"
    fake_git = fake_bin / "git"
    fake_git.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        f"with pathlib.Path({str(git_log)!r}).open('a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        f"os.execv({real_git!r}, [{real_git!r}, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)

    repo = tmp_path / "shallow-repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "a.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    for base_sha in ("deadbeef" * 5, ""):
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run_body],
            cwd=repo,
            env={
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
                "PR_BASE_SHA": base_sha,
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "fetch-depth: 0" in proc.stderr

    git_calls = [
        json.loads(line) for line in git_log.read_text(encoding="utf-8").splitlines() if line
    ]
    assert any("rev-parse" in args for args in git_calls)
    assert all("fetch" not in args for args in git_calls)


def test_pr_check_action_runs_pr_check_and_exits_with_check_code_after_comment(
    tmp_path: Path,
) -> None:
    action = _load_action()
    steps = action["runs"]["steps"]
    step_names = [s.get("name") for s in steps]
    check_step = next(s for s in steps if s.get("id") == "check")
    assert check_step.get("continue-on-error") is True

    comment_idx = step_names.index("Upsert sticky PR comment")
    enforce_idx = step_names.index("Enforce PR check gate")
    assert enforce_idx > comment_idx

    runner_temp = tmp_path / "runner_temp"
    stub_bin = runner_temp / "arch-indexer-venv" / "bin"
    stub_bin.mkdir(parents=True)
    argv_out = tmp_path / "argv.json"
    gh_out = tmp_path / "github_output.txt"
    stub_cli = stub_bin / "arch-indexer"
    stub_cli.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        f"pathlib.Path({str(argv_out)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        "sys.exit(int(os.environ.get('STUB_EXIT_CODE', '0')))\n",
        encoding="utf-8",
    )
    stub_cli.chmod(0o755)

    check_env = {
        "PATH": os.environ.get("PATH", ""),
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_OUTPUT": str(gh_out),
        "ACTION_REF": "v1.2.3",
        "PR_BASE_SHA": "b" * 40,
        "PR_HEAD_SHA": "a" * 40,
        "DOCS_DIR": "docs",
        "OFFLINE": "true",
        "FAIL_ON": "high",
        "MAX_DEPTH": "4",
        "EXTRA_FORBID": "",
        "PR_NUMBER": "42",
        "REPO_SLUG": "owner/repo",
        "STUB_EXIT_CODE": "3",
    }
    check_proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(check_step["run"])],
        env=check_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_proc.returncode == 3
    assert "exit_code=3" in gh_out.read_text(encoding="utf-8")

    argv = json.loads(argv_out.read_text(encoding="utf-8"))
    assert argv[0] == "pr-check"
    assert _flag_value(argv, "--base") == "b" * 40
    assert _flag_value(argv, "--head") == "HEAD"
    assert _flag_value(argv, "--sarif-out") == str(runner_temp / "pr-check.sarif")
    assert _flag_value(argv, "--json-out") == str(runner_temp / "pr-check-report.v1.json")
    assert _flag_value(argv, "--md-out") == str(runner_temp / "pr-check-comment.md")
    assert _flag_value(argv, "--fail-on") == "high"

    enforce_step = steps[enforce_idx]
    enforce_if = str(enforce_step.get("if", ""))
    assert _eval_gha_if(enforce_if, {"steps.check.outcome": "failure"}) is True
    assert _eval_gha_if(enforce_if, {"steps.check.outcome": "success"}) is False

    enforce_proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(enforce_step["run"])],
        env={"PATH": os.environ.get("PATH", ""), "CHECK_EXIT_CODE": "3"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert enforce_proc.returncode == 3


def test_pr_check_action_comment_step_falls_back_to_job_summary_on_fork_403(
    tmp_path: Path,
) -> None:
    action = _load_action()
    steps = action["runs"]["steps"]
    comment_step = next(s for s in steps if s.get("name") == "Upsert sticky PR comment")
    script = str(comment_step["with"]["script"])

    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()
    md_path = runner_temp / "pr-check-comment.md"
    md_path.write_text("## Arch-Indexer PR Check\n\nAll good.\n", encoding="utf-8")
    summary_path = tmp_path / "step_summary.md"

    harness = tmp_path / "run_comment.js"
    harness.write_text(
        "const fs = require('fs');\n"
        "const core = { info: () => {}, warning: () => {} };\n"
        "const context = { repo: { owner: 'o', repo: 'r' }, issue: { number: 7 } };\n"
        "const github = {\n"
        "  paginate: async () => [],\n"
        "  rest: {\n"
        "    issues: {\n"
        "      listComments: () => {},\n"
        "      createComment: async () => {\n"
        "        const err = new Error('Resource not accessible by integration');\n"
        "        err.status = 403;\n"
        "        throw err;\n"
        "      },\n"
        "    },\n"
        "  },\n"
        "};\n"
        "(async () => {\n"
        f"{script}\n"
        "})().catch((e) => { console.error(e); process.exit(1); });\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        ["node", str(harness)],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_STEP_SUMMARY": str(summary_path),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "All good." in summary_path.read_text(encoding="utf-8")


def _run_check_step(tmp_path: Path, action_ref: str) -> list[str]:
    action = _load_action()
    check_step = next(s for s in action["runs"]["steps"] if s.get("id") == "check")
    env_map = check_step.get("env") or {}
    assert "PR_HEAD_SHA" not in env_map

    runner_temp = tmp_path / "runner_temp"
    stub_bin = runner_temp / "arch-indexer-venv" / "bin"
    stub_bin.mkdir(parents=True)
    argv_out = tmp_path / "argv.json"
    stub_cli = stub_bin / "arch-indexer"
    stub_cli.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(argv_out)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
        encoding="utf-8",
    )
    stub_cli.chmod(0o755)

    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(check_step["run"])],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_OUTPUT": str(tmp_path / "github_output.txt"),
            "ACTION_REF": action_ref,
            "PR_BASE_SHA": "b" * 40,
            "PR_HEAD_SHA": "a" * 40,
            "DOCS_DIR": "docs",
            "OFFLINE": "true",
            "FAIL_ON": "none",
            "MAX_DEPTH": "4",
            "EXTRA_FORBID": "",
            "PR_NUMBER": "42",
            "REPO_SLUG": "owner/repo",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(argv_out.read_text(encoding="utf-8"))


def test_pr_check_action_passes_action_ref_as_tool_version(tmp_path: Path) -> None:
    argv = _run_check_step(tmp_path, "v1.2.3")
    assert _flag_value(argv, "--tool-version") == "v1.2.3"


def test_pr_check_action_omits_tool_version_when_action_ref_empty(tmp_path: Path) -> None:
    argv = _run_check_step(tmp_path, "")
    assert "--tool-version" not in argv
    assert "a" * 40 not in argv


def _run_comment_step(tmp_path: Path, comments: list[dict]) -> dict:
    action = _load_action()
    steps = action["runs"]["steps"]
    comment_step = next(s for s in steps if s.get("name") == "Upsert sticky PR comment")
    script = str(comment_step["with"]["script"])

    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()
    (runner_temp / "pr-check-comment.md").write_text(
        "<!-- arch-indexer:pr-check:v1 -->\nreport\n", encoding="utf-8"
    )
    calls_out = tmp_path / "calls.json"

    harness = tmp_path / "run_comment.js"
    harness.write_text(
        "const fs = require('fs');\n"
        "const calls = { update: [], create: [] };\n"
        "const core = { info: () => {}, warning: () => {} };\n"
        "const context = { repo: { owner: 'o', repo: 'r' }, issue: { number: 7 } };\n"
        "const github = {\n"
        f"  paginate: async () => {json.dumps(comments)},\n"
        "  rest: {\n"
        "    issues: {\n"
        "      listComments: () => {},\n"
        "      updateComment: async (args) => { calls.update.push(args.comment_id); },\n"
        "      createComment: async (args) => { calls.create.push(args.issue_number); },\n"
        "    },\n"
        "  },\n"
        "};\n"
        "(async () => {\n"
        f"{script}\n"
        f"}})().then(() => fs.writeFileSync({json.dumps(str(calls_out))}, JSON.stringify(calls)))\n"
        "  .catch((e) => { console.error(e); process.exit(1); });\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        ["node", str(harness)],
        env={"PATH": os.environ.get("PATH", ""), "RUNNER_TEMP": str(runner_temp)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(calls_out.read_text(encoding="utf-8"))


_MARKER_BODY = "<!-- arch-indexer:pr-check:v1 -->\nold report"


def test_pr_check_action_comment_step_updates_workflow_bot_marker_comment(
    tmp_path: Path,
) -> None:
    calls = _run_comment_step(
        tmp_path,
        [{"id": 11, "body": _MARKER_BODY, "user": {"type": "Bot", "login": "github-actions[bot]"}}],
    )
    assert calls == {"update": [11], "create": []}


def test_pr_check_action_comment_step_ignores_marker_comments_from_others(
    tmp_path: Path,
) -> None:
    calls = _run_comment_step(
        tmp_path,
        [
            {"id": 21, "body": _MARKER_BODY, "user": {"type": "User", "login": "outsider"}},
            {"id": 22, "body": _MARKER_BODY, "user": {"type": "Bot", "login": "other-bot[bot]"}},
            {
                "id": 23,
                "body": _MARKER_BODY,
                "user": {"type": "User", "login": "github-actions[bot]"},
            },
        ],
    )
    assert calls == {"update": [], "create": [7]}


_GITHUB_SCRIPT_HARNESS = (
    "const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;\n"
    "const fs = require('fs');\n"
    "const script = process.env.TEST_SCRIPT;\n"
    "const comments = JSON.parse(process.env.TEST_COMMENTS_JSON);\n"
    "const calls = [];\n"
    "const context = { repo: { owner: 'owner', repo: 'repo' }, issue: { number: 42 } };\n"
    "const core = { info: () => {} };\n"
    "const github = {\n"
    "  rest: { issues: {\n"
    "    listComments: function listComments() {},\n"
    "    updateComment: async (p) => { calls.push({ op: 'update', id: p.comment_id }); },\n"
    "    createComment: async (p) => { calls.push({ op: 'create' }); },\n"
    "  } },\n"
    "  paginate: async () => comments,\n"
    "};\n"
    "(async () => {\n"
    "  const fn = new AsyncFunction('github', 'context', 'core', 'require', script);\n"
    "  await fn(github, context, core, require);\n"
    "  fs.writeFileSync(`${process.env.RUNNER_TEMP}/calls.json`, JSON.stringify(calls));\n"
    "})().catch((err) => { console.error(err); process.exit(1); });\n"
)


def _run_github_script(script: str, comments: list[dict], runner_temp: Path) -> list[dict]:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to execute github-script steps"
    proc = subprocess.run(
        [node_bin, "-e", _GITHUB_SCRIPT_HARNESS],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(runner_temp),
            "TEST_SCRIPT": script,
            "TEST_COMMENTS_JSON": json.dumps(comments),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads((runner_temp / "calls.json").read_text(encoding="utf-8"))


def test_pr_check_workflow_sticky_comment_lookup_ignores_non_actions_bot_authors(
    tmp_path: Path,
) -> None:
    steps = _load_workflow()["jobs"]["pr-check"]["steps"]
    by_name = {s.get("name"): s for s in steps}
    fetch_script = str(by_name["Fetch previous sticky PR comment"]["with"]["script"])
    upsert_script = str(by_name["Upsert sticky PR comment"]["with"]["script"])
    marker_body = "<!-- arch-indexer:pr-check:v1 -->\nforged"
    impostors = [
        {"id": 1, "user": {"type": "User", "login": "mallory"}, "body": marker_body},
        {"id": 2, "user": {"type": "Bot", "login": "other-app[bot]"}, "body": marker_body},
    ]

    for idx, impostor in enumerate(impostors):
        fetch_dir = tmp_path / f"fetch_{idx}"
        fetch_dir.mkdir()
        _run_github_script(fetch_script, [impostor], fetch_dir)
        assert not (fetch_dir / "prev-comment.md").exists()

        upsert_dir = tmp_path / f"upsert_{idx}"
        upsert_dir.mkdir()
        (upsert_dir / "pr-check-comment.md").write_text("new body", encoding="utf-8")
        calls = _run_github_script(upsert_script, [impostor], upsert_dir)
        assert calls == [{"op": "create"}]

    upsert_dir = tmp_path / "upsert_bot"
    upsert_dir.mkdir()
    (upsert_dir / "pr-check-comment.md").write_text("new body", encoding="utf-8")
    own = {"id": 3, "user": _ACTIONS_BOT, "body": marker_body}
    calls = _run_github_script(upsert_script, [*impostors, own], upsert_dir)
    assert calls == [{"op": "update", "id": 3}]


def test_pr_check_action_fetch_step_prev_comment_and_flag(tmp_path: Path) -> None:
    wf_steps = _load_workflow()["jobs"]["pr-check"]["steps"]
    wf_fetch = next(s for s in wf_steps if s.get("name") == "Fetch previous sticky PR comment")

    action = _load_action()
    steps = action["runs"]["steps"]
    step_names = [s.get("name") for s in steps]
    fetch_idx = step_names.index("Fetch previous sticky PR comment")
    check_idx = step_names.index("Run arch-indexer pr-check")
    assert fetch_idx < check_idx

    fetch_step = steps[fetch_idx]
    assert fetch_step.get("continue-on-error") is True
    assert fetch_step.get("uses") == wf_fetch.get("uses")

    fetch_if = str(fetch_step.get("if", ""))
    assert fetch_if
    assert _eval_gha_if(fetch_if, {"github.event.pull_request": {"number": 42}}) is True
    assert _eval_gha_if(fetch_if, {"github.event.pull_request": None}) is False

    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to execute github-script steps"
    fetch_script = str(fetch_step["with"]["script"])
    harness = (
        "const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;\n"
        "const script = process.env.TEST_FETCH_SCRIPT;\n"
        "const comments = JSON.parse(process.env.TEST_COMMENTS_JSON);\n"
        "const issueNumber = process.env.TEST_ISSUE_NUMBER"
        " ? Number(process.env.TEST_ISSUE_NUMBER) : null;\n"
        "const failWith403 = process.env.TEST_FAIL_403 === '1';\n"
        "const context = { repo: { owner: 'owner', repo: 'repo' },"
        " issue: issueNumber ? { number: issueNumber } : {} };\n"
        "const github = {\n"
        "  rest: { issues: { listComments: function listComments() {} } },\n"
        "  paginate: async () => {\n"
        "    if (!issueNumber) throw new Error('listComments must not be called without PR');\n"
        "    if (failWith403) { const e = new Error('Forbidden'); e.status = 403; throw e; }\n"
        "    return comments;\n"
        "  },\n"
        "};\n"
        "(async () => {\n"
        "  const fn = new AsyncFunction('github', 'context', 'require', script);\n"
        "  await fn(github, context, require);\n"
        "})().catch((err) => { console.error(err); process.exit(1); });\n"
    )

    # 1. Leftover prev-comment.md is removed when no matching bot comment exists.
    miss_dir = tmp_path / "miss"
    miss_dir.mkdir()
    (miss_dir / "prev-comment.md").write_text("stale", encoding="utf-8")
    miss_proc = subprocess.run(
        [node_bin, "-e", harness],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(miss_dir),
            "TEST_FETCH_SCRIPT": fetch_script,
            "TEST_COMMENTS_JSON": json.dumps(
                [
                    {
                        "user": {"type": "User", "login": "github-actions[bot]"},
                        "body": _MARKER_BODY,
                    },
                    {"user": {"type": "Bot", "login": "other[bot]"}, "body": _MARKER_BODY},
                ]
            ),
            "TEST_ISSUE_NUMBER": "42",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert miss_proc.returncode == 0, miss_proc.stderr
    assert not (miss_dir / "prev-comment.md").exists()

    # 2. Without PR context, leftover prev-comment.md is removed and API is not called.
    no_pr_dir = tmp_path / "no_pr"
    no_pr_dir.mkdir()
    (no_pr_dir / "prev-comment.md").write_text("stale", encoding="utf-8")
    no_pr_proc = subprocess.run(
        [node_bin, "-e", harness],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(no_pr_dir),
            "TEST_FETCH_SCRIPT": fetch_script,
            "TEST_COMMENTS_JSON": "[]",
            "TEST_ISSUE_NUMBER": "",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_pr_proc.returncode == 0, no_pr_proc.stderr
    assert not (no_pr_dir / "prev-comment.md").exists()

    # 3. Without permission (403), leftover prev-comment.md is still removed before failure.
    err_dir = tmp_path / "err_403"
    err_dir.mkdir()
    (err_dir / "prev-comment.md").write_text("stale", encoding="utf-8")
    err_proc = subprocess.run(
        [node_bin, "-e", harness],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(err_dir),
            "TEST_FETCH_SCRIPT": fetch_script,
            "TEST_COMMENTS_JSON": "[]",
            "TEST_ISSUE_NUMBER": "42",
            "TEST_FAIL_403": "1",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert err_proc.returncode == 1
    assert not (err_dir / "prev-comment.md").exists()

    # 4. Matching github-actions[bot] comment is written to prev-comment.md.
    hit_dir = tmp_path / "hit"
    hit_dir.mkdir()
    sticky_body = "<!-- arch-indexer:pr-check:v1 -->\n<!-- arch-indexer:meta {} -->\nold body"
    hit_proc = subprocess.run(
        [node_bin, "-e", harness],
        env={
            "PATH": os.environ.get("PATH", ""),
            "RUNNER_TEMP": str(hit_dir),
            "TEST_FETCH_SCRIPT": fetch_script,
            "TEST_COMMENTS_JSON": json.dumps(
                [
                    {"user": {"type": "User", "login": "mallory"}, "body": _MARKER_BODY},
                    {"user": _ACTIONS_BOT, "body": sticky_body},
                ]
            ),
            "TEST_ISSUE_NUMBER": "42",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert hit_proc.returncode == 0, hit_proc.stderr
    assert (hit_dir / "prev-comment.md").read_text(encoding="utf-8") == sticky_body

    # 5. Check step passes --prev-comment iff prev-comment.md exists.
    check_step = steps[check_idx]
    runner_temp = tmp_path / "runner_temp"
    stub_bin = runner_temp / "arch-indexer-venv" / "bin"
    stub_bin.mkdir(parents=True)
    argv_out = tmp_path / "argv.json"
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
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_OUTPUT": str(tmp_path / "github_output.txt"),
        "ACTION_REF": "v1.2.3",
        "PR_BASE_SHA": "b" * 40,
        "DOCS_DIR": "docs",
        "OFFLINE": "true",
        "FAIL_ON": "none",
        "MAX_DEPTH": "4",
        "EXTRA_FORBID": "",
        "PR_NUMBER": "42",
        "REPO_SLUG": "owner/repo",
    }
    proc_no_prev = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(check_step["run"])],
        env=check_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_no_prev.returncode == 0, proc_no_prev.stderr
    assert "--prev-comment" not in json.loads(argv_out.read_text(encoding="utf-8"))

    prev_file = runner_temp / "prev-comment.md"
    prev_file.write_text(sticky_body, encoding="utf-8")
    proc_with_prev = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(check_step["run"])],
        env=check_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_with_prev.returncode == 0, proc_with_prev.stderr
    assert _flag_value(json.loads(argv_out.read_text(encoding="utf-8")), "--prev-comment") == str(
        prev_file
    )
