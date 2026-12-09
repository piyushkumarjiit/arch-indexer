# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for FACT-01 phantom-identifier check in check-style (PR S5)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.checks.style import _is_code_identifier, check_style, run_check_style
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore


def _seed_index_db(repo: Path) -> Path:
    cache_root = repo / ".cache_root"
    db_path = RepoCachePaths.from_repo(repo, cache_dir_override=cache_root).index_db
    db_path.parent.mkdir(parents=True, exist_ok=True)
    IndexStore(db_path).close()
    conn = sqlite3.connect(db_path)
    conn.execute(
        "INSERT INTO files (path, language, sha256, line_count, module, tier) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("src/handlers.py", "python", "abc", 50, "app", "tier1"),
    )
    conn.execute(
        "INSERT INTO symbols (fqname, name, kind, file_path, start_line, end_line, body_sha256) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("app.handlers.RealHandler", "RealHandler", "class", "src/handlers.py", 1, 20, "sha"),
    )
    conn.execute(
        "INSERT INTO entrypoints (kind, name, method, route_or_trigger, file_path, line) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("http", "create_order", "POST", "/orders", "src/handlers.py", 10),
    )
    conn.execute(
        "INSERT INTO infra_artifacts (kind, file_path, line, summary_json) VALUES (?, ?, ?, ?)",
        ("compose", "docker-compose.yml", 1, json.dumps({"environment": {"MAX_RETRIES": "3"}})),
    )
    conn.commit()
    conn.close()
    return cache_root


def test_fact01_flags_phantom_allows_real(tmp_path: Path) -> None:
    cache_dir = _seed_index_db(tmp_path)
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "DESIGN.md").write_text(
        "The `RealHandler` class in `src/handlers.py` handles `/orders` with `MAX_RETRIES`.\n"
        "The `GhostService` class is not indexed.\n",
        encoding="utf-8",
    )

    report = check_style(tmp_path, cache_dir=cache_dir)
    fact_findings = [f for f in report.findings if f.rule_id == "FACT-01"]
    assert len(fact_findings) == 1
    assert fact_findings[0].token == "GhostService"
    assert not report.valid
    assert run_check_style(tmp_path, cache_dir=cache_dir) == 3


def test_fact01_exempts_cli_commands_and_flags(tmp_path: Path) -> None:
    cache_dir = _seed_index_db(tmp_path)
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "DESIGN.md").write_text(
        "Run `arch-indexer plan .` with `--advisory` for `db` checks.\n",
        encoding="utf-8",
    )

    report = check_style(tmp_path, cache_dir=cache_dir)
    assert [f for f in report.findings if f.rule_id == "FACT-01"] == []
    assert report.valid
    assert run_check_style(tmp_path, cache_dir=cache_dir) == 0


def test_fact01_skips_gracefully_without_index_db(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "DESIGN.md").write_text("The `GhostService` class runs here.\n", encoding="utf-8")

    report = check_style(tmp_path)
    assert "Note: index.db not found; skipping FACT-01." in report.notes
    assert [f for f in report.findings if f.rule_id == "FACT-01"] == []
    assert report.valid
    assert run_check_style(tmp_path) == 0


def test_is_code_identifier_exempts_ws_urls() -> None:
    assert not _is_code_identifier("ws://localhost:8080/events")
    assert not _is_code_identifier("wss://stream.example.com/ws")
