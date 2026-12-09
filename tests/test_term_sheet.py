# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for pre-LLM deterministic term-sheet builder (PR S5)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.core.term_sheet import (
    build_writing_context,
    extract_infra_env_vars,
    mine_readme_acronyms,
)
from arch_indexer.planner import run_plan


def _create_index_db(db_path: Path, *, num_symbols: int = 100, num_env: int = 30) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    IndexStore(db_path).close()
    conn = sqlite3.connect(db_path)
    conn.execute(
        "INSERT INTO files (path, language, sha256, line_count, module, tier) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("src/billing/core.py", "python", "abc", 100, "billing", "tier1"),
    )
    for i in range(num_symbols):
        fq = f"billing.sym_{i:03d}"
        conn.execute(
            "INSERT INTO symbols "
            "(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (fq, f"sym_{i:03d}", "function", "src/billing/core.py", i + 1, i + 2, "sha"),
        )
        # Higher-numbered symbols get more references to test ref_count DESC ranking.
        for j in range(i % 5):
            conn.execute(
                'INSERT INTO "references" (symbol_fqname, file_path, line, col, ref_kind) '
                "VALUES (?, ?, ?, ?, ?)",
                (fq, "src/billing/core.py", j + 1, 0, "call"),
            )
    for i in range(25):
        conn.execute(
            "INSERT INTO entrypoints (kind, name, method, route_or_trigger, file_path, line) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("http", f"ep_{i:02d}", "GET", f"/v1/items/{i:02d}", "src/billing/core.py", 1),
        )
    env_map = {f"ENV_VAR_{i:02d}": "1" for i in range(num_env)}
    conn.execute(
        "INSERT INTO infra_artifacts (kind, file_path, line, summary_json) VALUES (?, ?, ?, ?)",
        ("compose", "docker-compose.yml", 1, json.dumps({"environment": env_map})),
    )
    conn.commit()
    conn.close()


def test_term_sheet_caps_and_ranking(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _create_index_db(db_path, num_symbols=100, num_env=30)
    (tmp_path / "README.md").write_text(
        "Runs the Architecture Indexer Engine (AIE) and Command Line Interface (CLI).\n",
        encoding="utf-8",
    )
    acronyms = mine_readme_acronyms(tmp_path)
    assert acronyms == {"AIE": "Architecture Indexer Engine", "CLI": "Command Line Interface"}

    conn = sqlite3.connect(db_path)
    try:
        ctx = build_writing_context(
            conn,
            file_paths=["src/billing/core.py"],
            env_vars=sorted(extract_infra_env_vars(conn)),
            glossary={"work packet": "Bounded unit."},
            acronyms=acronyms,
        )
    finally:
        conn.close()

    assert len(ctx["symbols"]) == 40
    # Symbols with 4 refs (i % 5 == 4) must rank before those with fewer refs, sorted by fqname ASC.
    assert ctx["symbols"][0] == "billing.sym_004"
    assert len(ctx["entrypoints"]) == 20
    assert len(ctx["env_vars"]) == 20
    assert ctx["env_vars"][0] == "ENV_VAR_00"
    assert ctx["glossary"] == {"work packet": "Bounded unit."}


def test_plan_work_writing_context_deterministic(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_root = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_root)
    cache_dir = paths.repo_cache_dir
    cache_dir.mkdir(parents=True)
    _create_index_db(paths.index_db, num_symbols=50, num_env=5)
    (repo / "README.md").write_text("Built for the Rapid Index Builder (RIB).\n", encoding="utf-8")
    (repo / ".arch-indexer.toml").write_text(
        '[style]\nterm_sheet_max_symbols = 5\n\n[style.glossary]\n"billing" = "Invoice engine."\n',
        encoding="utf-8",
    )
    (cache_dir / "master-index.json").write_text(
        json.dumps(
            {
                "repo_name": "repo",
                "modules": [
                    {
                        "name": "billing",
                        "files": ["src/billing/core.py"],
                        "lines": 100,
                        "symbols": 50,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (cache_dir / "impacted-sections.json").write_text(
        json.dumps(
            {
                "docs_dir": "docs",
                "sections": [
                    {
                        "target_doc": "DESIGN.md",
                        "section_id": "design-sec1",
                        "heading": "System Overview",
                        "modules": ["billing"],
                        "diagram_ids": [],
                        "cited_files": ["src/billing/core.py"],
                        "lines": 100,
                        "symbols": 50,
                        "reasons": ["first_run"],
                    }
                ],
                "missing_sections": [],
            }
        ),
        encoding="utf-8",
    )
    (repo / "docs").mkdir()
    (repo / "docs" / "graph.json").write_text(
        json.dumps(
            {
                "modules": [{"id": "mod:billing", "name": "billing"}],
                "edges": [],
                "include_tests": False,
            }
        ),
        encoding="utf-8",
    )

    assert run_plan(repo, cache_dir=cache_root) == 0
    first = paths.work_plan_json.read_bytes()
    assert run_plan(repo, cache_dir=cache_root) == 0
    second = paths.work_plan_json.read_bytes()
    assert first == second

    plan = json.loads(first)
    wc = plan["packets"][0]["writing_context"]
    assert len(wc["symbols"]) == 5
    assert wc["acronyms"] == {"RIB": "Rapid Index Builder"}
    assert wc["glossary"] == {"billing": "Invoice engine."}


def test_plan_work_writing_context_resolves_canonical_module_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_root = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_root)
    paths.repo_cache_dir.mkdir(parents=True)

    IndexStore(paths.index_db).close()
    conn = sqlite3.connect(paths.index_db)
    conn.execute(
        "INSERT INTO files (path, language, sha256, line_count, module, tier) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("src/billing/core.py", "python", "abc", 100, "com.example.billing.core", "tier1"),
    )
    conn.execute(
        "INSERT INTO files (path, language, sha256, line_count, module, tier) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("tests/test_billing.py", "python", "def", 40, "billing", "tier1"),
    )
    conn.execute(
        "INSERT INTO symbols (fqname, name, kind, file_path, start_line, end_line, body_sha256) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "com.example.billing.core.charge",
            "charge",
            "function",
            "src/billing/core.py",
            1,
            10,
            "s1",
        ),
    )
    conn.execute(
        "INSERT INTO symbols (fqname, name, kind, file_path, start_line, end_line, body_sha256) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "tests.test_billing.test_charge",
            "test_charge",
            "function",
            "tests/test_billing.py",
            1,
            10,
            "s2",
        ),
    )
    conn.execute(
        "INSERT INTO entrypoints (kind, name, method, route_or_trigger, file_path, line) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("http", "post_charge", "POST", "/v1/charges", "src/billing/core.py", 1),
    )
    conn.execute(
        "INSERT INTO entrypoints (kind, name, method, route_or_trigger, file_path, line) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("http", "test_ep", "GET", "/v1/test", "tests/test_billing.py", 1),
    )
    conn.commit()
    conn.close()

    (paths.repo_cache_dir / "master-index.json").write_text(
        json.dumps(
            {
                "repo_name": "repo",
                "modules": [
                    {
                        "name": "billing",
                        "files": ["src/billing/core.py", "tests/test_billing.py"],
                        "lines": 100,
                        "symbols": 1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (paths.repo_cache_dir / "impacted-sections.json").write_text(
        json.dumps(
            {
                "docs_dir": "docs",
                "sections": [
                    {
                        "target_doc": "DESIGN.md",
                        "section_id": "design-sec1",
                        "heading": "Billing",
                        "modules": ["billing"],
                        "diagram_ids": [],
                        "cited_files": ["src/billing/core.py"],
                        "lines": 100,
                        "symbols": 1,
                        "reasons": ["first_run"],
                    }
                ],
                "missing_sections": [],
            }
        ),
        encoding="utf-8",
    )
    (repo / "docs").mkdir()
    (repo / "docs" / "graph.json").write_text(
        json.dumps(
            {
                "modules": [{"id": "mod:billing", "name": "billing"}],
                "edges": [],
                "include_tests": False,
            }
        ),
        encoding="utf-8",
    )

    assert run_plan(repo, cache_dir=cache_root) == 0
    plan = json.loads(paths.work_plan_json.read_text(encoding="utf-8"))
    wc = plan["packets"][0]["writing_context"]
    assert wc["symbols"] == ["com.example.billing.core.charge"]
    assert wc["entrypoints"] == [["POST", "/v1/charges", "post_charge"]]


def test_plan_work_omits_empty_writing_context(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_root = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_root)
    paths.repo_cache_dir.mkdir(parents=True, exist_ok=True)

    (paths.repo_cache_dir / "master-index.json").write_text(
        json.dumps(
            {
                "repo_name": "repo",
                "modules": [
                    {
                        "name": "billing",
                        "files": ["src/billing/core.py"],
                        "lines": 10,
                        "symbols": 0,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (paths.repo_cache_dir / "impacted-sections.json").write_text(
        json.dumps(
            {
                "docs_dir": "docs",
                "sections": [
                    {
                        "target_doc": "DESIGN.md",
                        "section_id": "design-sec1",
                        "heading": "Billing",
                        "modules": ["billing"],
                        "diagram_ids": [],
                        "cited_files": ["src/billing/core.py"],
                        "lines": 10,
                        "symbols": 0,
                        "reasons": ["first_run"],
                    }
                ],
                "missing_sections": [],
            }
        ),
        encoding="utf-8",
    )
    (repo / "docs").mkdir()
    (repo / "docs" / "graph.json").write_text(
        json.dumps({"modules": [{"id": "mod:billing", "name": "billing"}], "edges": []}),
        encoding="utf-8",
    )

    assert run_plan(repo, cache_dir=cache_root) == 0
    plan = json.loads(paths.work_plan_json.read_text(encoding="utf-8"))
    assert len(plan["packets"]) == 1
    assert "writing_context" not in plan["packets"][0]


def test_readme_acronyms_require_matching_initials(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(
        "The Model Context Protocol (MCP) server.\n"
        "Uses Amazon Web Services (AWS) and Hypertext Transfer Protocol (HTTP).\n"
        "Line One\nBroken Across (LBA) lines.\n",
        encoding="utf-8",
    )
    assert mine_readme_acronyms(tmp_path) == {
        "AWS": "Amazon Web Services",
        "MCP": "Model Context Protocol",
    }
