# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shared Markdown prose parser, word counter, and splitter parity (PR S1)."""

from __future__ import annotations

import re
from pathlib import Path

from arch_indexer.checks.claims import _extract_doc_claims
from arch_indexer.core.markdown_utils import (
    ProseUnit,
    _split_markdown_sentences,
    count_prose_words,
    iter_prose_units,
    strip_inline_code_and_links,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "style" / "generated_like.md"


def test_exclusions_and_exact_line_numbers() -> None:
    text = FIXTURE_PATH.read_text(encoding="utf-8")
    units = list(iter_prose_units(text, "USER_GUIDE.md"))

    joined_all = "\n".join(u.text for u in units)
    assert "Blockquotes and alerts" not in joined_all
    assert "flowchart LR" not in joined_all
    assert "markdown_utils" not in joined_all
    assert "verify_claims_gate` |" not in joined_all
    assert "[^1]:" not in joined_all

    # Line 7 is the first overview paragraph; line 31 is the "Run ..." paragraph after Mermaid.
    assert units[0].line == 7
    assert units[0].section_id == "guide-sec1"
    assert units[0].kind == "paragraph"
    assert units[1].line == 31
    assert units[1].section_id == "guide-sec3"


def test_procedural_vs_descriptive_classification() -> None:
    text = FIXTURE_PATH.read_text(encoding="utf-8")
    units = list(iter_prose_units(text, "USER_GUIDE.md"))
    by_prefix = {u.text[:20]: u for u in units}

    # Imperative opener inside ### How to Deploy -> procedural
    assert by_prefix["Run `arch-indexer in"].mode == "procedural"
    # Numbered steps in USER_GUIDE.md -> procedural
    assert by_prefix["Configure `ARCH_INDE"].mode == "procedural"
    assert by_prefix["Start the local serv"].mode == "procedural"
    # Expected result:, bold lead-in non-imperative, and Common errors -> descriptive
    assert by_prefix["Expected result: The"].mode == "descriptive"
    assert by_prefix["**Decision.** Use re"].mode == "descriptive"
    assert by_prefix["The `index.db` file "].mode == "descriptive"

    # Numbered steps outside ### How to in DESIGN.md are descriptive.
    design_doc = "## Architecture\n\n1. The parser reads `DESIGN.md`.\n"
    design_units = list(iter_prose_units(design_doc, "DESIGN.md"))
    assert len(design_units) == 1
    assert design_units[0].kind == "step"
    assert design_units[0].mode == "descriptive"


def test_frontmatter_target_doc_and_line_numbers() -> None:
    draft = (
        "---\n"
        "packet_id: p-01\n"
        "target_doc: USER_GUIDE.md\n"
        "---\n"
        "### How to Run\n"
        "\n"
        "1. Run `make check` before committing.\n"
    )
    units = list(iter_prose_units(draft, "docs/.drafts/p-01.md"))
    assert units == [
        ProseUnit(
            line=7,
            section_id="",
            mode="procedural",
            kind="step",
            text="Run `make check` before committing.",
        )
    ]


def test_count_prose_words_reference_case_and_links() -> None:
    ref = "The `verify_claims_gate` helper validates `docs/DESIGN.md`[^1]."
    assert count_prose_words(ref) == 5

    with_link = (
        "See [the guide](https://example.com/docs) at ./src/app.py "
        "and `foo.bar` [HUMAN INTENT NEEDED]."
    )
    assert count_prose_words(with_link) == 7
    stripped = strip_inline_code_and_links(with_link)
    assert "https://example.com" not in stripped
    assert "`foo.bar`" not in stripped
    assert "[HUMAN INTENT NEEDED]" not in stripped
    assert "the guide" in stripped

    abs_path_sentence = "Edit /etc/hosts.conf now."
    assert count_prose_words(abs_path_sentence) == 3
    assert strip_inline_code_and_links(abs_path_sentence) == "Edit now."


def test_footnote_before_and_after_period_splitting() -> None:
    text = "Claim one[^1]. Claim two.[^2] Claim three."
    sents = _split_markdown_sentences(text)
    assert [s for _, _, s in sents] == [
        "Claim one[^1].",
        "Claim two.[^2]",
        "Claim three.",
    ]


def test_verify_claims_splitter_parity() -> None:
    text = FIXTURE_PATH.read_text(encoding="utf-8")
    actual_sentences = [
        sent
        for unit in iter_prose_units(text, "USER_GUIDE.md")
        for _, _, sent in _split_markdown_sentences(unit.text)
    ]
    expected_sentences = [
        "The `verify_claims_gate` helper validates `docs/DESIGN.md`[^1] before assembly completes.",
        (
            "It wraps long lines at roughly one hundred columns so that diffs stay readable across "
            "review passes.[^2]"
        ),
        "Run `arch-indexer index` to build the local index before generating documentation.",
        "Configure `ARCH_INDEXER_CACHE` in `.env` if you use a custom cache directory.",
        "Start the local server with `arch-indexer serve --port 8080`.",
        "Expected result: The server listens on port `8080` and serves the index.",
        "**Decision.** Use read-only mode when deploying to shared environments.",
        "The `index.db` file is missing when the cache directory is empty.",
        "Run the indexer first.",
    ]
    assert actual_sentences == expected_sentences

    contexts_by_fn, uncited_claims = _extract_doc_claims(text)
    assert contexts_by_fn == {
        "1": [expected_sentences[0]],
        "2": [expected_sentences[1]],
    }
    prose_uncited = [
        re.sub(r"^(?:\d+[.)]|[-*+])\s+", "", claim_text)
        for _, _, claim_text in uncited_claims
        if not claim_text.lstrip().startswith((">", "|"))
    ]
    assert prose_uncited
    for claim_text in prose_uncited:
        assert claim_text in actual_sentences
