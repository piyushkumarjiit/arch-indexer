# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for ``arch-indexer agent-guide`` and ``skills/arch-indexer-coding/SKILL.md`` (WP-17)."""

from __future__ import annotations

import argparse
import re
import shlex
from pathlib import Path

import pytest
import yaml

from arch_indexer import __version__
from arch_indexer.agent_guide import active_recipes, render_agent_guide
from arch_indexer.cli import EXIT_OK, _preprocess_query_argv, build_parser, main
from arch_indexer.config import RepoCachePaths
from arch_indexer.store import IndexStore

REPO_ROOT = Path(__file__).resolve().parent.parent
CODING_SKILL_PATH = REPO_ROOT / "skills" / "arch-indexer-coding" / "SKILL.md"
_PLACEHOLDER_RE = re.compile(r"<[a-zA-Z0-9_-]+>")
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")


def _build_fixture_repo(tmp_path: Path, *, commit: str = "deadbeef12345678") -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    src_dir = repo / "src"
    src_dir.mkdir()
    (src_dir / "App.java").write_text(
        "package com.acme;\npublic class App {\n  public void run() { new Service().save(); }\n}\n",
        encoding="utf-8",
    )
    (src_dir / "Service.java").write_text(
        "package com.acme;\npublic class Service {\n  public void save() {}\n}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    paths.ensure_dirs()
    with IndexStore(paths.index_db) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "src/App.java",
                    "language": "java",
                    "sha256": "aaa",
                    "line_count": 4,
                    "module": "com.acme",
                    "tier": "scip",
                    "unit_id": "u1",
                    "ecosystem": "maven",
                },
                {
                    "path": "src/Service.java",
                    "language": "java",
                    "sha256": "bbb",
                    "line_count": 4,
                    "module": "com.acme",
                    "tier": "scip",
                    "unit_id": "u1",
                    "ecosystem": "maven",
                },
            ],
            symbols=[
                {
                    "fqname": "com.acme.App",
                    "name": "App",
                    "kind": "class",
                    "file_path": "src/App.java",
                    "start_line": 2,
                    "end_line": 4,
                    "body_sha256": "app",
                },
                {
                    "fqname": "com.acme.App.run",
                    "name": "run",
                    "kind": "method",
                    "file_path": "src/App.java",
                    "start_line": 3,
                    "end_line": 3,
                    "body_sha256": "run",
                },
                {
                    "fqname": "com.acme.Service",
                    "name": "Service",
                    "kind": "class",
                    "file_path": "src/Service.java",
                    "start_line": 2,
                    "end_line": 4,
                    "body_sha256": "svc",
                },
                {
                    "fqname": "com.acme.Service.save",
                    "name": "save",
                    "kind": "method",
                    "file_path": "src/Service.java",
                    "start_line": 3,
                    "end_line": 3,
                    "body_sha256": "save",
                },
            ],
            references=[
                {
                    "symbol_fqname": "com.acme.Service.save",
                    "file_path": "src/App.java",
                    "line": 3,
                    "col": 35,
                    "ref_kind": "call",
                },
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "run",
                    "method": "POST",
                    "route_or_trigger": "/items",
                    "file_path": "src/App.java",
                    "line": 3,
                    "symbol_fqname": "com.acme.App.run",
                },
            ],
        )
        store.set_meta("created_at_commit", commit)
    return repo, cache


def test_agent_guide_line_budget_exit_and_determinism(capsys) -> None:
    """Row 1: agent-guide prints <= 40 lines, exits 0, and is deterministic."""
    code1 = main(["agent-guide"])
    out1 = capsys.readouterr().out
    code2 = main(["agent-guide"])
    out2 = capsys.readouterr().out

    assert code1 == EXIT_OK
    assert code2 == EXIT_OK
    assert out1 == out2
    lines = out1.splitlines()
    assert 1 <= len(lines) <= 40
    assert lines[0] == f"arch-indexer {__version__}"
    for token in (
        "Owner.method",
        "Owner#method",
        "Owner::method",
        "Owner.method(Type)",
        "path/File.java:LINE",
        "dispatch dropped",
        "docs/graph.json",
        "docs/arch/**",
        "arch-indexer index",
    ):
        assert token in out1


def test_agent_guide_with_repo_indexed_and_missing(tmp_path: Path, capsys) -> None:
    repo, cache = _build_fixture_repo(tmp_path, commit="abc123456789")
    code = main(["agent-guide", "--repo", str(repo), "--cache-dir", str(cache)])
    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert len(out.splitlines()) <= 40
    assert "abc123456789" in out
    assert "2 files" in out

    # Subdirectory discovery also resolves the parent repo's index.
    sub_code = main(["agent-guide", "--repo", str(repo / "src"), "--cache-dir", str(cache)])
    sub_err = capsys.readouterr()
    assert sub_code == EXIT_OK
    assert "abc123456789" in sub_err.out
    assert "2 files" in sub_err.out

    # Unindexed directory exits 0 and explains how to build the index.
    unindexed = tmp_path / "unindexed"
    unindexed.mkdir()
    miss_code = main(["agent-guide", "--repo", str(unindexed), "--cache-dir", str(cache)])
    miss_out = capsys.readouterr().out
    assert miss_code == EXIT_OK
    assert len(miss_out.splitlines()) <= 40
    assert "no index found" in miss_out
    assert "arch-indexer index" in miss_out


def test_every_recipe_command_parses_with_real_parser() -> None:
    """Row 2: every emitted recipe and backticked CLI invocation parses with build_parser()."""
    parser = build_parser()
    recipes = active_recipes(parser)
    assert recipes

    for recipe in recipes:
        substituted = _PLACEHOLDER_RE.sub("placeholder", recipe.command)
        tokens = shlex.split(substituted)
        assert tokens[0] == "arch-indexer"
        argv = _preprocess_query_argv(tokens[1:], parser.query_actions)
        args = parser.parse_args(argv)
        assert args.command == "query"

    guide_text = render_agent_guide(parser=parser)
    for span in _INLINE_CODE_RE.findall(guide_text):
        candidate = span.strip()
        if not candidate.startswith("arch-indexer "):
            continue
        tokens = shlex.split(_PLACEHOLDER_RE.sub("placeholder", candidate))
        if len(tokens) > 2:
            argv = _preprocess_query_argv(tokens[1:], parser.query_actions)
            parser.parse_args(argv)


def test_missing_command_omitted_when_parser_monkeypatched() -> None:
    """Row 3: recipes for absent commands/flags are omitted; present ones appear."""
    parser = build_parser()
    # Remove 'reach' from query subparser choices and query_actions.
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            query_parser = action.choices["query"]
            for q_action in query_parser._actions:
                if isinstance(q_action, argparse._SubParsersAction):
                    q_action.choices.pop("reach", None)
    parser.query_actions = frozenset(a for a in parser.query_actions if a != "reach")

    out_without_reach = render_agent_guide(parser=parser)
    assert "query reach" not in out_without_reach
    assert "dispatch dropped" not in out_without_reach
    assert "query refs" in out_without_reach

    # Remove '--kind' from refs subparser to verify fallback recipe omits '--kind call'.
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            query_parser = action.choices["query"]
            for q_action in query_parser._actions:
                if isinstance(q_action, argparse._SubParsersAction):
                    refs_parser = q_action.choices["refs"]
                    refs_parser._actions = [
                        act for act in refs_parser._actions if "--kind" not in act.option_strings
                    ]
    out_without_kind = render_agent_guide(parser=parser)
    assert "query refs <symbol>`" in out_without_kind
    assert "--kind call" not in out_without_kind


def test_future_recipes_picked_up_when_parser_exposes_them() -> None:
    """Guide picks up WP-08/10/12/15/16 commands/flags when present and stays <= 40 lines."""
    parser = build_parser()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            query_parser = action.choices["query"]
            for q_action in query_parser._actions:
                if isinstance(q_action, argparse._SubParsersAction):
                    impls_p = q_action.add_parser("impls")
                    impls_p.add_argument("symbol")
                    http_p = q_action.add_parser("http-calls")
                    http_p.add_argument("--from", dest="from_target")
                    q_action.choices["entrypoints"].add_argument("--dead", action="store_true")
                    q_action.choices["flow-trace"].add_argument("--max-rows", type=int)
                    q_action.choices["refs"].add_argument("--no-footer", action="store_true")
                    parser.query_actions = frozenset(q_action.choices)

    out = render_agent_guide(parser=parser)
    assert len(out.splitlines()) <= 40
    assert "query impls <Port>" in out
    assert "query http-calls --from <file>" in out
    assert "query entrypoints --dead" in out
    assert "query flow-trace <id> --max-rows 80" in out
    assert "# exact" in out


def test_every_recipe_executes_against_fixture_index(tmp_path: Path, capsys) -> None:
    """Row 4: every recipe runs against a fixture index (exit 0 or documented not-found)."""
    repo, cache = _build_fixture_repo(tmp_path)
    parser = build_parser()
    recipes = active_recipes(parser)

    valid_subs = {
        "<symbol>": "Service.save",
        "<id>": "1",
        "<rel-path>": "src/App.java",
        "<module>": "com.acme",
        "<kind>": "http",
        "<text>": "items",
    }
    missing_subs = {
        "<symbol>": "NoSuch.method",
        "<id>": "999999",
        "<rel-path>": "src/Missing.java",
        "<module>": "no.such.module",
        "<kind>": "http",
        "<text>": "nonexistent",
    }

    for recipe in recipes:
        # Valid fixture arguments succeed with exit 0.
        cmd_ok = recipe.command
        for key, val in valid_subs.items():
            cmd_ok = cmd_ok.replace(key, val)
        tokens_ok = shlex.split(cmd_ok)[1:]
        tokens_ok = [tokens_ok[0], str(repo), *tokens_ok[1:], "--cache-dir", str(cache)]
        code_ok = main(tokens_ok)
        capsys.readouterr()
        assert code_ok == EXIT_OK, f"Recipe failed on valid fixture input: {cmd_ok}"

        # Missing targets exit 0 (entrypoints) or 1 with a documented not-found message.
        cmd_miss = recipe.command
        for key, val in missing_subs.items():
            cmd_miss = cmd_miss.replace(key, val)
        tokens_miss = shlex.split(cmd_miss)[1:]
        tokens_miss = [tokens_miss[0], str(repo), *tokens_miss[1:], "--cache-dir", str(cache)]
        code_miss = main(tokens_miss)
        captured = capsys.readouterr()
        if code_miss != EXIT_OK:
            assert code_miss == 1
            assert "not found" in captured.err or "not indexed" in captured.err


def test_coding_skill_exists_and_matches_agent_guide_body(capsys) -> None:
    """Row 5: coding skill frontmatter parses and body equals agent-guide without header."""
    assert CODING_SKILL_PATH.is_file()
    content = CODING_SKILL_PATH.read_text(encoding="utf-8")
    assert content.startswith("---")
    parts = content.split("---", 2)
    assert len(parts) >= 3

    front_matter = yaml.safe_load(parts[1])
    assert isinstance(front_matter, dict)
    assert front_matter.get("name") == "arch-indexer-coding"
    assert isinstance(front_matter.get("description"), str)
    assert front_matter["description"].strip()

    assert main(["agent-guide"]) == EXIT_OK
    cli_output = capsys.readouterr().out
    cli_lines = cli_output.splitlines()
    guide_without_header = "\n".join(cli_lines[1:]).strip()
    skill_body = parts[2].strip()
    assert skill_body == guide_without_header


@pytest.mark.parametrize("bad_flag", ["--unknown-flag"])
def test_agent_guide_rejects_unknown_flag(bad_flag: str, capsys) -> None:
    code = main(["agent-guide", bad_flag])
    capsys.readouterr()
    assert code == 1


def test_agent_guide_file_count_respects_index_scope(tmp_path: Path) -> None:
    """B9: agent-guide header reports file count in the scope recorded by the index."""
    repo, cache = _build_fixture_repo(tmp_path)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(paths.index_db) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "tests/AppTest.java",
                    "language": "java",
                    "sha256": "ccc",
                    "line_count": 3,
                    "module": "com.acme",
                    "tier": "scip",
                    "unit_id": "u1",
                    "ecosystem": "maven",
                }
            ],
            symbols=[],
            references=[],
            entrypoints=[],
        )

    output = render_agent_guide(repo=repo, cache_dir=cache)
    header = output.splitlines()[0]
    assert "2 files" in header
    assert "3 files" not in header

    with IndexStore(paths.index_db) as store:
        store.set_meta("include_tests", "true")

    output = render_agent_guide(repo=repo, cache_dir=cache)
    header = output.splitlines()[0]
    assert "3 files" in header
    assert "2 files" not in header
