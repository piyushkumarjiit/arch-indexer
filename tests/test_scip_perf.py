"""Unit tests for SCIP ingest performance fixes and edge cases."""

from __future__ import annotations

from arch_indexer.plugins.scip import (
    _align_fqname,
    _fallback_definition_span,
    parse_scip_symbol,
)


def test_fallback_definition_span_same_line_predecessor():
    """Same-line predecessor sets hash_start_col past terminator and stops at next sibling."""
    lines = [
        "const a = 1; const b = 2; const c = 3;",
        "const d = 4;",
    ]
    starts = [(1, 6), (1, 19), (1, 32), (2, 6)]

    # Middle declaration on line 1 has both a same-line predecessor and a same-line successor.
    hash_start_col, end_line, hash_end_col = _fallback_definition_span(
        lines, 1, 19, starts, "typescript"
    )
    assert hash_start_col == 13
    assert end_line == 1
    assert hash_end_col == 32
    assert lines[0][hash_start_col:hash_end_col] == "const b = 2; const "

    # Last declaration on line 1 has a same-line predecessor and a next-line successor.
    hash_start_col, end_line, hash_end_col = _fallback_definition_span(
        lines, 1, 32, starts, "typescript"
    )
    assert hash_start_col == 26
    assert end_line == 1
    assert hash_end_col is None
    assert lines[0][hash_start_col:] == "const c = 3;"


def test_fallback_definition_span_trims_trailing_trivia():
    """When no sibling follows, trailing blank and comment trivia are excluded."""
    lines = [
        "export function last() {",
        "  return 1;",
        "}",
        "// trailing comment",
        "",
    ]
    starts = [(1, 16)]

    hash_start_col, end_line, hash_end_col = _fallback_definition_span(
        lines, 1, 16, starts, "typescript"
    )
    assert hash_start_col == 0
    assert end_line == 3
    assert hash_end_col is None


def test_align_fqname_no_rename_match():
    """Unmatched fqnames and partial non-dot-boundary prefixes are returned unchanged."""
    renames = {"src.app": "app_mod", "src.app.utils": "utils_mod"}

    assert _align_fqname("other.pkg.Handler", renames) == "other.pkg.Handler"
    assert _align_fqname("src.apple.Handler", renames) == "src.apple.Handler"
    assert _align_fqname("src.app", {}) == "src.app"
    assert _align_fqname("", renames) == ""


def test_align_fqname_nested_dotted_names():
    """The longest dot-boundary prefix in renames wins over shorter prefixes."""
    renames = {
        "src": "root_pkg",
        "src.app": "app_pkg",
        "src.app.api.send.route.ts": "api_send_route",
    }

    assert _align_fqname("src.app.api.send.route.ts.POST", renames) == "api_send_route.POST"
    assert _align_fqname("src.app.api.send.route.ts", renames) == "api_send_route"
    assert _align_fqname("src.app.other.Helper", renames) == "app_pkg.other.Helper"


def test_parse_scip_symbol_caches_identical_results():
    """Repeated parse_scip_symbol calls return identical tuples and hit the LRU cache."""
    sym = "scip-typescript npm umami 1.0.0 src/app/`page.tsx`/Home()."
    parse_scip_symbol.cache_clear()

    first = parse_scip_symbol(sym)
    second = parse_scip_symbol(sym)

    assert first == second
    assert first == ("Home", "src.app.page.tsx.Home", "function", "().")
    info = parse_scip_symbol.cache_info()
    assert info.hits >= 1
