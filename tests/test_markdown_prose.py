# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shared Markdown prose parser, word counter, and splitter parity (PR S1)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.checks.claims import (
    _mask_inline_spans as claims_mask_inline_spans,
)
from arch_indexer.checks.claims import (
    _split_markdown_sentences as claims_split_sentences,
)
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
    assert claims_mask_inline_spans is not None
    for unit in iter_prose_units(text, "USER_GUIDE.md"):
        shared_sents = _split_markdown_sentences(unit.text)
        claims_sents = claims_split_sentences(unit.text)
        assert len(shared_sents) == len(claims_sents)
        assert shared_sents == claims_sents
