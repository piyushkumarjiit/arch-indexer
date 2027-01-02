# SPDX-License-Identifier: BUSL-1.1
"""Concise, parser-checked cheat sheet for coding agents (``arch-indexer agent-guide``)."""

from __future__ import annotations

import argparse
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from arch_indexer import __version__
from arch_indexer.query import QueryError, _resolve_repo_index
from arch_indexer.source_scope import in_scope


@dataclass(frozen=True)
class Recipe:
    """Task-to-command recipe gated by CLI parser capabilities."""

    label: str
    command: str
    requires_query: str | None = None
    requires_options: tuple[str, ...] = ()
    absent_options: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParserCapabilities:
    """Commands, query actions, and option flags exposed by an ``ArgumentParser``."""

    commands: frozenset[str]
    query_actions: frozenset[str]
    query_options: dict[str, frozenset[str]]
    command_options: dict[str, frozenset[str]] = field(default_factory=dict)

    def supports_command(
        self,
        command: str,
        requires_options: tuple[str, ...] = (),
    ) -> bool:
        if command not in self.commands:
            return False
        if not requires_options:
            return True
        opts = self.command_options.get(command, frozenset())
        return all(opt in opts for opt in requires_options)

    def supports_query(
        self,
        action: str,
        requires_options: tuple[str, ...] = (),
        absent_options: tuple[str, ...] = (),
    ) -> bool:
        if action not in self.query_actions:
            return False
        opts = self.query_options.get(action, frozenset())
        if any(opt not in opts for opt in requires_options):
            return False
        return all(opt not in opts for opt in absent_options)

    def supports_recipe(self, recipe: Recipe) -> bool:
        if recipe.requires_query is not None:
            return self.supports_query(
                recipe.requires_query,
                requires_options=recipe.requires_options,
                absent_options=recipe.absent_options,
            )
        return True


RECIPE_TABLE: tuple[Recipe, ...] = (
    Recipe(
        label="Find definition",
        command="arch-indexer query def <symbol>",
        requires_query="def",
    ),
    Recipe(
        label="Find code by keyword",
        command='arch-indexer query search "<words>"',
        requires_query="search",
    ),
    Recipe(
        label="Impact of changing a method",
        command="arch-indexer query refs <symbol> --kind call",
        requires_query="refs",
        requires_options=("--kind",),
    ),
    Recipe(
        label="Impact of changing a symbol",
        command="arch-indexer query refs <symbol>",
        requires_query="refs",
        absent_options=("--kind",),
    ),
    Recipe(
        label="Who reaches X from entrypoints",
        command="arch-indexer query reach <symbol>",
        requires_query="reach",
    ),
    Recipe(
        label="Is this path live (dead entrypoints)",
        command="arch-indexer query entrypoints --dead",
        requires_query="entrypoints",
        requires_options=("--dead",),
    ),
    Recipe(
        label="Implementations of a port",
        command="arch-indexer query impls <Port>",
        requires_query="impls",
    ),
    Recipe(
        label="Screen endpoints",
        command="arch-indexer query http-calls --from <file>",
        requires_query="http-calls",
        requires_options=("--from",),
    ),
    Recipe(
        label="List entrypoints (find <id>)",
        command="arch-indexer query entrypoints --kind <kind> --grep <text>",
        requires_query="entrypoints",
        requires_options=("--kind", "--grep"),
    ),
    Recipe(
        label="List entrypoints (find <id>)",
        command="arch-indexer query entrypoints",
        requires_query="entrypoints",
        absent_options=("--kind",),
    ),
    Recipe(
        label="Bounded forward trace",
        command="arch-indexer query flow-trace <id> --max-rows 80",
        requires_query="flow-trace",
        requires_options=("--max-rows",),
    ),
    Recipe(
        label="Bounded forward trace",
        command="arch-indexer query flow-trace <id> --depth 6",
        requires_query="flow-trace",
        absent_options=("--max-rows",),
    ),
    Recipe(
        label="Symbols in a file",
        command="arch-indexer query file-symbols <rel-path>",
        requires_query="file-symbols",
    ),
    Recipe(
        label="Module overview",
        command="arch-indexer query module-summary <module>",
        requires_query="module-summary",
    ),
    Recipe(
        label="Architecture map",
        command="arch-indexer query arch-map",
        requires_query="arch-map",
    ),
    Recipe(
        label="Unit tiers & fallbacks",
        command="arch-indexer query units",
        requires_query="units",
    ),
)


def _subparser_choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    choices: dict[str, argparse.ArgumentParser] = {}
    for action in getattr(parser, "_actions", ()):
        if isinstance(action, argparse._SubParsersAction):
            choices.update(action.choices)
    return choices


def _parser_options(parser: argparse.ArgumentParser) -> frozenset[str]:
    options: set[str] = set()
    for action in getattr(parser, "_actions", ()):
        options.update(getattr(action, "option_strings", ()))
    return frozenset(options)


def inspect_parser_capabilities(parser: argparse.ArgumentParser) -> ParserCapabilities:
    """Extract available top-level commands, query actions, and option flags."""
    top_choices = _subparser_choices(parser)
    query_parser = top_choices.get("query")
    query_choices = _subparser_choices(query_parser) if query_parser is not None else {}

    declared_query = getattr(parser, "query_actions", None)
    if declared_query:
        effective_query = {
            name: sub for name, sub in query_choices.items() if name in declared_query
        }
    else:
        effective_query = query_choices

    return ParserCapabilities(
        commands=frozenset(top_choices),
        query_actions=frozenset(effective_query),
        query_options={name: _parser_options(sub) for name, sub in effective_query.items()},
        command_options={name: _parser_options(sub) for name, sub in top_choices.items()},
    )


def active_recipes(parser: argparse.ArgumentParser | None = None) -> list[Recipe]:
    """Return recipes supported by ``parser`` in deterministic table order."""
    if parser is None:
        from arch_indexer.cli import build_parser

        parser = build_parser()
    caps = inspect_parser_capabilities(parser)
    return [recipe for recipe in RECIPE_TABLE if caps.supports_recipe(recipe)]


def _format_header(repo: str | Path | None, cache_dir: str | Path | None) -> str:
    base = f"arch-indexer {__version__}"
    if repo is None:
        return base
    try:
        resolved_root, db_path = _resolve_repo_index(repo, cache_dir)
    except QueryError as exc:
        return f"{base} | {exc}"

    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    unreadable_msg = (
        f"{base} | index unreadable for {resolved_root}; run: arch-indexer index {resolved_root}"
    )
    try:
        conn = sqlite3.connect(uri, uri=True)
    except sqlite3.DatabaseError:
        return unreadable_msg

    try:
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "meta" not in tables or "files" not in tables:
            return (
                f"{base} | index incomplete for {resolved_root}; "
                f"run: arch-indexer index {resolved_root}"
            )
        commit_row = conn.execute(
            "SELECT value FROM meta WHERE key = 'created_at_commit'"
        ).fetchone()
        commit = (commit_row[0] or "").strip() if commit_row is not None else ""
        include_tests_row = conn.execute(
            "SELECT value FROM meta WHERE key = 'include_tests'"
        ).fetchone()
        include_tests = (
            include_tests_row is not None and (include_tests_row[0] or "").strip() == "true"
        )
        file_rows = conn.execute("SELECT path FROM files").fetchall()
        file_count = sum(1 for (path,) in file_rows if in_scope(path, include_tests=include_tests))
    except sqlite3.DatabaseError:
        return unreadable_msg
    finally:
        conn.close()

    commit_label = commit if commit else "uncommitted"
    return f"{base} | index: commit {commit_label}, {file_count} files"


def render_agent_guide_body(parser: argparse.ArgumentParser | None = None) -> str:
    """Render the coding-agent guide body (shared with ``skills/arch-indexer-coding/SKILL.md``)."""
    if parser is None:
        from arch_indexer.cli import build_parser

        parser = build_parser()
    caps = inspect_parser_capabilities(parser)
    recipes = [recipe for recipe in RECIPE_TABLE if caps.supports_recipe(recipe)]

    lines: list[str] = [
        "Use `arch-indexer query` (`<repo>` is optional inside an indexed repo; "
        "add `--json` for structured output).",
        "",
        "## Recipes",
    ]
    for recipe in recipes:
        lines.append(f"- {recipe.label}: `{recipe.command}`")
    if not recipes:
        lines.append("- (no query commands registered in this build)")

    lines.extend(
        [
            "",
            "## Symbol forms",
            "- `Owner.method`, `Owner#method`, `Owner::method`, "
            "`Owner.method(Type)`, `path/File.java:LINE`",
            "",
            "## Trust & flags",
        ]
    )

    if caps.supports_query("refs", ("--via-dispatch",)):
        lines.append(
            "- Interface/supertype callers: pass `--via-dispatch` on `refs`; "
            "`# overrides ...` flags hidden supertype callers."
        )
    if caps.supports_query("refs"):
        lines.append(
            "- Tier-2 fallback: `# matched by name` on `refs` means receiver types were unresolved."
        )
    if caps.supports_query("reach"):
        lines.append(
            "- Completeness: `dispatch dropped` on `reach` means a high-fanout interface "
            "was capped, so callers through it may be incomplete."
        )
    if caps.supports_query("refs", ("--no-footer",)) or caps.supports_query(
        "reach", ("--no-footer",)
    ):
        lines.append(
            "- Provenance footer: `# exact` -> no need to grep; "
            "`# heuristic` / `stale:` -> verify listed files."
        )
    lines.append(
        "- Truncation: `Warning: showing N of M ...` on stderr means raise "
        "`--limit` / `--max-chains` or narrow filters."
    )

    lines.extend(
        [
            "",
            "## Don'ts",
            "- Do not read `docs/graph.json` or `docs/arch/**` "
            "(viewer/doc bundles, not query inputs).",
            "- Do not run `arch-indexer index` unless asked; "
            "`<repo>` is optional inside an indexed repo.",
        ]
    )

    has_mcp = caps.supports_command("mcp")
    has_init = caps.supports_command("init")
    has_ai_audit = caps.supports_command("check-arch", ("--ai-audit",))
    if has_mcp or has_init or has_ai_audit:
        lines.extend(["", "## MCP & audit"])
        if has_mcp:
            lines.append("- Local read-only stdio MCP server: `arch-indexer mcp --repo <path>`")
        if has_init:
            lines.append("- Wire MCP configs: `arch-indexer init <repo>`")
        if has_ai_audit:
            lines.append("- Advisory AI-code audit: `arch-indexer check-arch <repo> --ai-audit`")

    return "\n".join(lines) + "\n"


def render_agent_guide(
    repo: str | Path | None = None,
    *,
    cache_dir: str | Path | None = None,
    parser: argparse.ArgumentParser | None = None,
) -> str:
    """Render the full ``arch-indexer agent-guide`` output (header + body, <= 40 lines)."""
    header = _format_header(repo, cache_dir)
    body = render_agent_guide_body(parser=parser)
    return f"{header}\n\n{body}"
