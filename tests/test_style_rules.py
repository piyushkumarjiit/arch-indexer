# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for lexical style rules (STYLE-04..12, 14), vocabulary.toml, and inline suppressions."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest

from arch_indexer.checks.style import check_style
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.vocabulary import load_builtin_vocabulary, validate_vocabulary_data


def _write_doc(repo: Path, rel: str, content: str) -> None:
    path = repo / "docs" / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_builtin_vocabulary_and_validation() -> None:
    vocab = load_builtin_vocabulary()
    assert vocab.schema_version == "1.0" and len(vocab.terms) >= 25
    assert "SVG" in vocab.starter_allow_acronyms
    assert all(t.source in {"authored", "plainlanguage.gov"} for t in vocab.terms)
    with pytest.raises(ValueError, match="schema_version"):
        validate_vocabulary_data({"schema_version": "2.0", "terms": [], "acronyms": {}})


def test_style_04_and_06_procedural_with_f10_regression(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "USER_GUIDE.md",
        "1. You should click Save, then restart.\n\n"
        "2. Edit `.env` if you need to change ports, then restart.\n\n"
        "3. Open settings. Check port. Save file.\n",
    )
    rep = check_style(tmp_path, min_units=1)
    assert [f.line for f in rep.findings if f.rule_id == "STYLE-06"] == [1]
    assert [f.line for f in rep.findings if f.rule_id == "STYLE-04"] == [1, 5]


def test_style_05_passive_and_f10_stative_allowlist(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "The graph is built by the indexer.\n\n"
        "Rows are ordered by timestamp.\n\nThe indexer builds the graph.\n",
    )
    r05 = [f for f in check_style(tmp_path, min_units=1).findings if f.rule_id == "STYLE-05"]
    assert len(r05) == 1 and r05[0].line == 1


def test_style_07_08_09_10_and_design_sec8_exemptions(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "This will simply perform validation of data since the queue is full.\n\n"
        "<!-- SECTION:design-sec8:START -->\n"
        "The service may retry if a node will fail.\n<!-- SECTION:design-sec8:END -->\n\n"
        "[HUMAN INTENT NEEDED] The module will clarify whether it may cache.\n\n"
        "The indexer validates input and writes the graph.\n",
    )
    rep = check_style(tmp_path, min_units=1)
    for rid in ("STYLE-07", "STYLE-08", "STYLE-09", "STYLE-10"):
        assert [f.line for f in rep.findings if f.rule_id == rid] == [1]


def test_style_11_and_14_vocabulary_allow_terms_and_descriptions(tmp_path: Path) -> None:
    (tmp_path / ".arch-indexer.toml").write_text(
        '[style]\nallow_terms = ["robust"]\n', encoding="utf-8"
    )
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "We utilize a robust end-point without boilerplate.\n\nWe use a reliable endpoint.\n",
    )
    desc = tmp_path / "docs" / "arch" / "descriptions.json"
    desc.parent.mkdir(parents=True, exist_ok=True)
    desc.write_text(
        json.dumps({"entries": {"mod:a": {"summary": "Contains boilerplate code."}}}),
        encoding="utf-8",
    )
    rep = check_style(tmp_path, include_descriptions=True, min_units=1)
    assert [(f.document, f.token.lower()) for f in rep.findings if f.rule_id == "STYLE-11"] == [
        ("docs/DESIGN.md", "utilize"),
        ("docs/arch/descriptions.json", "boilerplate"),
    ]
    assert [(f.document, f.token.lower()) for f in rep.findings if f.rule_id == "STYLE-14"] == [
        ("docs/DESIGN.md", "end-point")
    ]


def test_style_12_acronyms_and_exemptions(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# ACME Widget Engine\n", encoding="utf-8")
    (tmp_path / ".arch-indexer.toml").write_text(
        '[style]\nallow_acronyms = ["QPS"]\n', encoding="utf-8"
    )
    cache_dir = tmp_path / ".cache"
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    db_path.parent.mkdir(parents=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE symbols (name TEXT)")
        conn.execute("INSERT INTO symbols VALUES ('ZMQ')")
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "V35 renders SVG for ACME at high QPS over ZMQ.\n\n"
        "FOOBAR handles requests.\n\nFoo Bar (BAZQUX) handles BAZQUX retries.\n",
    )
    rep = check_style(tmp_path, min_units=1, cache_dir=cache_dir)
    assert [(f.line, f.token) for f in rep.findings if f.rule_id == "STYLE-12"] == [(3, "FOOBAR")]
    assert next(r for r in rep.rates if r.rule_id == "STYLE-12").status == "report"


def test_inline_suppressions(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "<!-- style-ignore-next-line: STYLE-05 -->\nThe graph is built by the indexer.\n\n"
        "<!-- style-ignore-start: STYLE-08 -->\nThis simply works.\n<!-- style-ignore-end -->\n\n"
        "<!-- style-ignore-next-line: * -->\nWe utilize this.\n\n"
        "<!-- style-ignore-next-line: * -- verbatim CLI quote -->\nWe utilize that.\n",
    )
    rep = check_style(tmp_path, min_units=1)
    assert rep.suppressed_inline == 3
    assert [(f.rule_id, f.line) for f in rep.findings] == [("STYLE-11", 9)]
    assert next(r for r in rep.rates if r.rule_id == "STYLE-05").hits == 0


def test_trademark_guard_across_repo() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    pat = re.compile(r"asd" + r"-?ste|ste" + r"-?100|simplified " + r"technical english", re.I)
    matches = [
        str(p.relative_to(repo_root))
        for p in [
            repo_root / "README.md",
            *(
                p
                for s in ("src", "skills", "docs", "tests")
                if (repo_root / s).is_dir()
                for p in (repo_root / s).rglob("*")
                if p.is_file()
            ),
        ]
        if p.suffix not in {".pyc", ".png", ".db", ".whl"}
        and pat.search(p.read_text(encoding="utf-8", errors="ignore"))
    ]
    assert matches == []


def test_style_06_word_boundary_and_style_07_apostrophes(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "USER_GUIDE.md",
        "1. Make sure tools are installed.\n\n2. You cannot skip this.\n",
    )
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "The user's config will update the server's cache.\n\nRun 'will fail' to test.\n",
    )
    rep = check_style(tmp_path, min_units=1)
    assert [f for f in rep.findings if f.rule_id == "STYLE-06"] == []
    r07 = [f for f in rep.findings if f.rule_id == "STYLE-07"]
    assert [(f.line, f.token) for f in r07] == [(1, "will update")]


def test_style_12_infra_summary_json_and_masked_code_blocks(tmp_path: Path) -> None:
    cache_dir = tmp_path / ".cache"
    db_path = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    db_path.parent.mkdir(parents=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE infra_artifacts ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, "
            "file_path TEXT NOT NULL, line INTEGER NOT NULL, summary_json TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO infra_artifacts (kind, file_path, line, summary_json) VALUES (?, ?, ?, ?)",
            ("compose", "docker-compose.yml", 1, json.dumps({"environment": {"APPENV": "prod"}})),
        )
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "```python\nprocess(FOOBAR)\nBAZQUX(1, 2, 3)\n```\n\n"
        "APPENV configures FOOBAR. Then BAZQUX runs.\n",
    )
    rep = check_style(tmp_path, min_units=1, cache_dir=cache_dir)
    assert [(f.line, f.token) for f in rep.findings if f.rule_id == "STYLE-12"] == [
        (6, "BAZQUX"),
        (6, "FOOBAR"),
    ]


def test_style_15_semicolons_and_exemptions(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "The worker reads the queue; the writer updates the index.\n\n"
        "```python\nx = 1; y = 2\n```\n\n"
        "Inline `a; b` and [link](https://example.com/?a=1;b=2) are fine.\n\n"
        "Quoted \"alpha; beta\" and 'gamma; delta' and &amp; are fine.\n\n"
        "| Col1 | Col2 |\n| --- | --- |\n| a; b | c |\n",
    )
    rep = check_style(tmp_path, min_units=1)
    r15 = [f for f in rep.findings if f.rule_id == "STYLE-15"]
    assert [(f.line, f.token, f.suggestion) for f in r15] == [
        (1, ";", "split into two sentences"),
    ]


def test_style_16_contractions_and_possessive_exemptions(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "It's clear we don't retry when the server isn't ready.\n\n"
        "You won't skip this if you can't connect, and they’re waiting.\n\n"
        "The user's token updates the server's cache.\n\n"
        "Quoted \"don't\" and inline `isn't` are exempt.\n",
    )
    rep = check_style(tmp_path, min_units=1)
    r16 = [f for f in rep.findings if f.rule_id == "STYLE-16"]
    assert [(f.line, f.token, f.suggestion) for f in r16] == [
        (1, "It's", "it is / it has"),
        (3, "won't", "will not"),
    ]

    _write_doc(
        tmp_path,
        "DESIGN.md",
        "We don't retry.\n\nThe service isn't ready.\n\nUsers can't skip.\n\nThey’re ready.\n",
    )
    rep2 = check_style(tmp_path, min_units=1)
    r16_2 = [f for f in rep2.findings if f.rule_id == "STYLE-16"]
    assert [(f.line, f.token, f.suggestion) for f in r16_2] == [
        (1, "don't", "do not"),
        (3, "isn't", "is not"),
        (5, "can't", "cannot"),
        (7, "They're", "they are"),
    ]


def test_style_08_latin_abbreviations(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "Use a queue, e.g. Redis, for jobs.\n\n"
        "The worker is stateless, i.e. it holds no cache.\n\n"
        "Inline `e.g.` and `i.e.` stay exempt.\n",
    )
    rep = check_style(tmp_path, min_units=1)
    r08 = [f for f in rep.findings if f.rule_id == "STYLE-08"]
    assert [(f.line, f.token, f.suggestion) for f in r08] == [
        (1, "e.g.", "for example"),
        (3, "i.e.", "that is"),
    ]


def test_style_11_authored_plain_swaps_and_per_exemptions(tmp_path: Path) -> None:
    _write_doc(
        tmp_path,
        "DESIGN.md",
        "Ensure the worker runs.\n\n"
        "However, the queue stays full.\n\n"
        "Therefore, the client retries.\n\n"
        "Obtain a token first.\n\n"
        "Ascertain the status.\n\n"
        "Store one key per user.\n\n"
        "Handle 100 requests per minute and 10 bytes per second.\n\n"
        "Set per-second limits as per policy, with one token per tenant.\n\n"
        "The service reads a file, handles a request, emits an event, opens a port, "
        "saves state, and runs a call.\n",
    )
    rep = check_style(tmp_path, min_units=1)
    r11 = [f for f in rep.findings if f.rule_id == "STYLE-11"]
    assert [(f.line, f.token.lower(), f.suggestion) for f in r11] == [
        (1, "ensure", "make sure"),
        (3, "however", "but"),
        (5, "therefore", "so"),
        (7, "obtain", "get"),
        (9, "ascertain", "check"),
        (11, "per", "for each"),
        (15, "per", "for each"),
    ]


def test_style_15_and_16_config_validation(tmp_path: Path) -> None:
    (tmp_path / ".arch-indexer.toml").write_text(
        '[style.max_pct]\n"STYLE-15" = 5\n"STYLE-16" = "report"\n',
        encoding="utf-8",
    )
    _write_doc(tmp_path, "DESIGN.md", "The worker runs; the writer stops.\n")
    rep = check_style(tmp_path, min_units=1)
    assert next(r for r in rep.rates if r.rule_id == "STYLE-15").max_pct == 5
    assert next(r for r in rep.rates if r.rule_id == "STYLE-16").max_pct == "report"
