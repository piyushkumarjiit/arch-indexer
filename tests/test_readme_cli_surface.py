# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests verifying that CLI commands documented in README.md exist in build_parser()."""

from __future__ import annotations

import argparse
import re
import shlex
from pathlib import Path

from arch_indexer.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parent.parent
README_PATH = REPO_ROOT / "README.md"
_FENCED_BASH_RE = re.compile(r"```bash\n(.*?)```", re.DOTALL)


def _subparser_choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def _extract_readme_cli_invocations(readme_text: str) -> list[list[str]]:
    invocations: list[list[str]] = []
    for block in _FENCED_BASH_RE.findall(readme_text):
        # Join backslash-continued lines before splitting into commands.
        joined = block.replace("\\\n", " ")
        for raw_line in joined.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # Strip inline comments outside quotes when preceded by whitespace.
            tokens = shlex.split(line, comments=True)
            if not tokens or tokens[0] != "arch-indexer":
                continue
            invocations.append(tokens[1:])
    return invocations


def test_readme_documented_commands_exist_in_parser() -> None:
    readme_text = README_PATH.read_text(encoding="utf-8")
    invocations = _extract_readme_cli_invocations(readme_text)
    assert invocations, "Expected at least one arch-indexer CLI example in README.md"

    parser = build_parser()
    top_choices = _subparser_choices(parser)
    seen_top: set[str] = set()

    for args in invocations:
        assert args, "Empty arch-indexer invocation in README.md"
        top_cmd = args[0]
        assert top_cmd in top_choices, f"README.md documents unknown command {top_cmd!r}"
        seen_top.add(top_cmd)

        nested_choices = _subparser_choices(top_choices[top_cmd])
        if nested_choices and len(args) > 1:
            # `query` allows an optional `[<repo>]` placeholder before the action.
            idx = 1
            if top_cmd == "query" and args[idx].startswith("[") and len(args) > 2:
                idx = 2
            sub_cmd = args[idx]
            assert sub_cmd in nested_choices, (
                f"README.md documents unknown subcommand {top_cmd} {sub_cmd!r}"
            )

    expected_core = {
        "toolchain",
        "index",
        "query",
        "export",
        "agent-guide",
        "mcp",
        "init",
        "dataflow",
        "trace",
        "serve",
        "check-citations",
        "check-mermaid",
        "check-arch",
        "check-style",
        "pr-check",
        "plan",
        "assemble",
        "describe",
        "verify-claims",
    }
    assert expected_core <= seen_top


def test_readme_d1_d2_d4_positioning_invariants() -> None:
    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "Architecture Truth Engine" in readme_text
    assert "pip install -e ." in readme_text
    assert "FSL-1.1-ALv2" in readme_text
    assert "pip install arch-indexer" not in readme_text
    assert "uvx arch-indexer" not in readme_text
