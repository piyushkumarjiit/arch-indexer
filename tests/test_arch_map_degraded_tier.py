# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for S0-5 degraded-tier visibility in arch_map, agent-guide, and SKILL.md."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.agent_guide import render_agent_guide
from arch_indexer.arch_map import build_arch_map
from arch_indexer.cli import EXIT_OK, build_parser
from arch_indexer.cli import main as cli_main
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers

REPO_ROOT = Path(__file__).resolve().parent.parent
CODING_SKILL_PATH = REPO_ROOT / "skills" / "arch-indexer-coding" / "SKILL.md"


def _seed_repo(
    tmp_path: Path,
    *,
    units: list[dict[str, Any]],
    write_graph: bool = True,
    num_extra_modules: int = 0,
) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "src" / "jobs").mkdir(parents=True)
    (repo / "src" / "api" / "orders.py").write_text("# orders\n", encoding="utf-8")
    (repo / "src" / "jobs" / "sync.py").write_text("# sync\n", encoding="utf-8")

    files: list[dict[str, object]] = [
        {
            "path": "src/api/orders.py",
            "language": "python",
            "module": "api",
            "tier": "scip",
            "line_count": 20,
            "sha256": "f1",
        },
        {
            "path": "src/jobs/sync.py",
            "language": "python",
            "module": "jobs",
            "tier": "tree-sitter",
            "line_count": 20,
            "sha256": "f2",
        },
    ]
    symbols: list[dict[str, object]] = [
        {
            "fqname": "app.api.orders.create_order",
            "name": "create_order",
            "kind": "function",
            "file_path": "src/api/orders.py",
            "start_line": 5,
            "end_line": 12,
            "start_col": 0,
            "end_col": 1,
            "body_sha256": "s1",
        },
        {
            "fqname": "app.jobs.sync.run_sync",
            "name": "run_sync",
            "kind": "function",
            "file_path": "src/jobs/sync.py",
            "start_line": 3,
            "end_line": 10,
            "start_col": 0,
            "end_col": 1,
            "body_sha256": "s2",
        },
    ]
    entrypoints: list[dict[str, object]] = [
        {
            "kind": "http",
            "name": "create_order",
            "method": "POST",
            "route_or_trigger": "/api/orders",
            "symbol_fqname": "app.api.orders.create_order",
            "file_path": "src/api/orders.py",
            "line": 4,
            "auth_symbols_json": "[]",
            "confidence": "high",
            "rule_id": "builtin:fastapi",
        }
    ]

    for i in range(num_extra_modules):
        mod = f"svc_{i:02d}"
        fp = f"src/{mod}/handler.py"
        (repo / "src" / mod).mkdir(parents=True)
        (repo / fp).write_text("# handler\n", encoding="utf-8")
        files.append(
            {
                "path": fp,
                "language": "python",
                "module": mod,
                "tier": "scip",
                "line_count": 15,
                "sha256": f"fx_{i}",
            }
        )
        symbols.append(
            {
                "fqname": f"app.{mod}.handle",
                "name": "handle",
                "kind": "function",
                "file_path": fp,
                "start_line": 4,
                "end_line": 10,
                "start_col": 0,
                "end_col": 1,
                "body_sha256": f"sx_{i}",
            }
        )

    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"
    store = IndexStore(db_path)
    try:
        store.insert_files(files)
        store.insert_symbols(symbols)
        store.insert_entrypoints(entrypoints)
        for u in units:
            store.insert_unit_record(**u)
    finally:
        store.close()

    if write_graph:
        docs = repo / "docs"
        docs.mkdir(parents=True)
        graph = {
            "repo_name": "degraded-demo",
            "generated_at_commit": "abc123456789",
            "nodes": [],
            "edges": [],
            "coverage_diagnostics": [],
        }
        (docs / "graph.json").write_text(json.dumps(graph), encoding="utf-8")

    return repo, cache_dir


def _degraded_lines(map_text: str) -> list[str]:
    return [line for line in map_text.splitlines() if line.startswith("! degraded_units=")]


def test_arch_map_emits_degraded_units_line_for_single_scip_missing_unit(
    tmp_path: Path, capsys: Any
) -> None:
    """Fixture with 1 fallback_reason='scip_missing' unit emits '! degraded_units=1: ...'."""
    repo, cache_dir = _seed_repo(
        tmp_path,
        units=[
            {
                "unit_id": "py:api",
                "language": "python",
                "tier": "scip",
                "files_count": 1,
                "fallback_reason": None,
            },
            {
                "unit_id": "py:jobs",
                "language": "python",
                "tier": "tree-sitter",
                "files_count": 1,
                "fallback_reason": "scip_missing",
                "message": "scip-python not found",
            },
        ],
    )

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        mcp_res = handlers.dispatch("arch_map", {"max_tokens": 2000})
    finally:
        handlers.close()

    map_text = mcp_res["map_text"]
    degraded = _degraded_lines(map_text)
    assert len(degraded) == 1
    assert degraded[0].startswith("! degraded_units=1:")
    assert "py:jobs" in degraded[0]
    assert "scip_missing" in degraded[0]
    assert "py:api" not in degraded[0]
    assert map_text.index(degraded[0]) < map_text.index("## ")

    rc_text = cli_main(
        ["query", str(repo), "arch-map", "--max-tokens", "2000", "--cache-dir", str(cache_dir)]
    )
    assert rc_text == EXIT_OK
    cli_text = capsys.readouterr().out
    assert _degraded_lines(cli_text) == degraded

    rc_json = cli_main(
        [
            "query",
            str(repo),
            "arch-map",
            "--max-tokens",
            "2000",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc_json == EXIT_OK
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload == mcp_res


@pytest.mark.parametrize(
    ("unit_id", "language", "fallback_reason"),
    [
        ("ts:frontend", "typescript", "scip_timeout"),
        ("java:billing", "java", "build_failed"),
    ],
)
def test_arch_map_degraded_units_reflects_arbitrary_unit_ids_and_reasons(
    tmp_path: Path, unit_id: str, language: str, fallback_reason: str
) -> None:
    """Degraded line reads real unit_id and fallback_reason from the units table."""
    repo, cache_dir = _seed_repo(
        tmp_path,
        units=[
            {
                "unit_id": unit_id,
                "language": language,
                "tier": "tree-sitter",
                "files_count": 3,
                "fallback_reason": fallback_reason,
                "message": "degraded during indexing",
            }
        ],
    )

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("arch_map", {"max_tokens": 2000})
    finally:
        handlers.close()

    degraded = _degraded_lines(res["map_text"])
    assert len(degraded) == 1
    assert degraded[0].startswith("! degraded_units=1:")
    assert unit_id in degraded[0]
    assert fallback_reason in degraded[0]


def test_arch_map_degraded_units_counts_only_non_empty_fallbacks_in_single_line(
    tmp_path: Path,
) -> None:
    """Multiple degraded units emit exactly 1 summary line with accurate count and token budget."""
    degraded_units = [
        {
            "unit_id": f"go:svc_{i}",
            "language": "go",
            "tier": "tree-sitter",
            "files_count": 2,
            "fallback_reason": f"reason_{i}",
        }
        for i in range(5)
    ]
    healthy_units = [
        {
            "unit_id": "py:healthy_none",
            "language": "python",
            "tier": "scip",
            "files_count": 4,
            "fallback_reason": None,
        },
        {
            "unit_id": "py:healthy_empty",
            "language": "python",
            "tier": "tree-sitter",
            "files_count": 2,
            "fallback_reason": "",
        },
    ]
    repo, cache_dir = _seed_repo(
        tmp_path,
        units=[*healthy_units, *degraded_units],
        num_extra_modules=10,
    )

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        r1 = handlers.dispatch("arch_map", {"max_tokens": 250})
        r2 = handlers.dispatch("arch_map", {"max_tokens": 250})
    finally:
        handlers.close()

    assert r1 == r2
    assert r1["estimated_tokens"] <= 250
    degraded = _degraded_lines(r1["map_text"])
    assert len(degraded) == 1
    assert degraded[0].startswith("! degraded_units=5:")
    assert "py:healthy_none" not in degraded[0]
    assert "py:healthy_empty" not in degraded[0]
    assert any(f"go:svc_{i}" in degraded[0] for i in range(5))
    assert any(f"reason_{i}" in degraded[0] for i in range(5))


def test_arch_map_omits_degraded_units_when_no_fallbacks_or_missing_table(
    tmp_path: Path,
) -> None:
    """Guardrail: no degraded_units line when 0 fallbacks, empty units table, or legacy DB."""
    # Case 1: empty units table (even though files table includes a tree-sitter file).
    repo_empty, cache_empty = _seed_repo(tmp_path / "empty_units", units=[])
    handlers = ReadOnlyMcpHandlers(repo_empty, cache_dir=cache_empty)
    try:
        res_empty = handlers.dispatch("arch_map", {"max_tokens": 2000})
    finally:
        handlers.close()
    assert "degraded_units" not in res_empty["map_text"]

    # Case 2: units present, all with NULL or empty fallback_reason.
    repo_clean, cache_clean = _seed_repo(
        tmp_path / "clean_units",
        units=[
            {
                "unit_id": "py:api",
                "language": "python",
                "tier": "scip",
                "files_count": 1,
                "fallback_reason": None,
            },
            {
                "unit_id": "py:jobs",
                "language": "python",
                "tier": "tree-sitter",
                "files_count": 1,
                "fallback_reason": "",
            },
        ],
    )
    handlers = ReadOnlyMcpHandlers(repo_clean, cache_dir=cache_clean)
    try:
        res_clean = handlers.dispatch("arch_map", {"max_tokens": 2000})
    finally:
        handlers.close()
    assert "degraded_units" not in res_clean["map_text"]

    # Case 3: legacy index DB without a units table does not raise and omits degraded_units.
    db_path = cache_empty / "repos" / get_repo_cache_id(repo_empty) / "index.db"
    store = IndexStore(db_path)
    try:
        store.conn.execute("DROP TABLE units")
        store.conn.commit()
        res_legacy = build_arch_map(store.conn, repo_root=repo_empty, max_tokens=2000)
    finally:
        store.close()
    assert "degraded_units" not in res_legacy["map_text"]


def test_coverage_tool_unchanged_with_degraded_units_and_no_graph(tmp_path: Path) -> None:
    """Guardrail: coverage MCP tool remains untouched even when degraded units exist."""
    repo, cache_dir = _seed_repo(
        tmp_path,
        units=[
            {
                "unit_id": "py:jobs",
                "language": "python",
                "tier": "tree-sitter",
                "files_count": 1,
                "fallback_reason": "scip_missing",
            }
        ],
        write_graph=False,
    )
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        cov = handlers.dispatch("coverage", {})
    finally:
        handlers.close()

    assert cov == {"found": False, "total": 0, "diagnostics": []}


def test_agent_guide_and_skill_include_units_check_within_line_budget(capsys: Any) -> None:
    """agent-guide and SKILL.md include a parser-gated query units check within <=40 lines."""
    rc = cli_main(["agent-guide"])
    assert rc == EXIT_OK
    guide_out = capsys.readouterr().out
    guide_lines = guide_out.splitlines()
    assert len(guide_lines) <= 40
    assert "query units" in guide_out

    skill_text = CODING_SKILL_PATH.read_text(encoding="utf-8")
    assert len(skill_text.splitlines()) <= 40
    parts = skill_text.split("---", 2)
    assert len(parts) >= 3
    skill_body = parts[2].strip()
    assert "query units" in skill_body
    assert skill_body == "\n".join(guide_lines[1:]).strip()

    # Parser-gating contract: removing 'units' from the query subparser omits 'query units'.
    parser = build_parser()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            query_parser = action.choices["query"]
            for q_action in query_parser._actions:
                if isinstance(q_action, argparse._SubParsersAction):
                    q_action.choices.pop("units", None)
    parser.query_actions = frozenset(a for a in parser.query_actions if a != "units")

    gated_out = render_agent_guide(parser=parser)
    assert "query units" not in gated_out
