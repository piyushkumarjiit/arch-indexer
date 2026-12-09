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
    assert not _is_code_identifier("postgres://db:5432/app")
    assert not _is_code_identifier("redis://cache:6379")


def test_is_code_identifier_matches_acronyms_and_underscores() -> None:
    assert _is_code_identifier("HTTPClient")
    assert _is_code_identifier("APIHandler")
    assert _is_code_identifier("_eval_doc_units")
    assert _is_code_identifier("__init__")
    assert _is_code_identifier("_MAX_RETRIES")


def test_fact01_flags_acronym_and_private_phantoms_exempts_urls(tmp_path: Path) -> None:
    cache_dir = _seed_index_db(tmp_path)
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "DESIGN.md").write_text(
        "Connect via `postgres://db:5432/app` using `HTTPClient` or `_eval_doc_units`.\n",
        encoding="utf-8",
    )

    report = check_style(tmp_path, cache_dir=cache_dir)
    tokens = {f.token for f in report.findings if f.rule_id == "FACT-01"}
    assert tokens == {"HTTPClient", "_eval_doc_units"}


def test_fact01_tolerates_missing_optional_table(tmp_path: Path) -> None:
    cache_dir = _seed_index_db(tmp_path)
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    conn = sqlite3.connect(db_path)
    conn.execute("DROP TABLE resources")
    conn.commit()
    conn.close()

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "DESIGN.md").write_text(
        "The `RealHandler` class is indexed; `GhostService` is not.\n",
        encoding="utf-8",
    )

    report = check_style(tmp_path, cache_dir=cache_dir)
    fact_findings = [f for f in report.findings if f.rule_id == "FACT-01"]
    assert [f.token for f in fact_findings] == ["GhostService"]
    assert all("FACT-01" not in note for note in report.notes)


def test_fact01_reports_unreadable_index_db(tmp_path: Path) -> None:
    cache_dir = tmp_path / ".cache_root"
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db_path.write_text("not a sqlite database", encoding="utf-8")

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "DESIGN.md").write_text("The `GhostService` class runs here.\n", encoding="utf-8")

    report = check_style(tmp_path, cache_dir=cache_dir)
    assert "Note: index.db unreadable; skipping FACT-01." in report.notes
    assert "Note: index.db not found; skipping FACT-01." not in report.notes
    assert [f for f in report.findings if f.rule_id == "FACT-01"] == []


def test_fact01_allows_partially_qualified_refs_and_line_citations(tmp_path: Path) -> None:
    cache_dir = _seed_index_db(tmp_path)
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "DESIGN.md").write_text(
        "The `handlers.RealHandler` class lives in `src/handlers.py:10`.\n"
        "See `handlers.py` and `handlers.GhostHandler` next.\n",
        encoding="utf-8",
    )

    report = check_style(tmp_path, cache_dir=cache_dir)
    tokens = {f.token for f in report.findings if f.rule_id == "FACT-01"}
    assert tokens == {"handlers.GhostHandler"}
