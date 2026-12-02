# SPDX-License-Identifier: FSL-1.1-ALv2
"""Shared enclosing-caller resolution across callgraph, query, and graph builders."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

CALLER_SYMBOL_KINDS: tuple[str, ...] = ("function", "method", "class", "variable")


def _caller_rank(kind: str) -> int:
    if kind in ("function", "method", "block"):
        return 0
    if kind in ("class", "variable"):
        return 1
    return 2


def is_local_symbol(symbol: Mapping[str, Any]) -> bool:
    """Whether ``symbol`` is a SCIP ``local ...`` binding rather than a named definition."""
    return str(symbol.get("fqname") or "").startswith("local ")


def build_caller_index(
    symbol_rows: Iterable[Mapping[str, Any]],
    synthetic_rows: Iterable[Mapping[str, Any]] | None = None,
    *,
    include_variables: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    """Index callable/class symbols and synthetic block/module symbols by file.

    ``include_variables`` admits named ``variable`` bindings (function-valued fields and
    package-level func vars); SCIP ``local ...`` bindings are never caller candidates.
    Ranking rule: ``rank=0`` for ``function``/``method``/``block``, ``rank=1`` for
    ``class``/``variable``, ``rank=2`` for ``module``; narrowest
    ``end_line - start_line`` wins; non-synthetic breaks exact-span ties.
    """
    index: dict[str, list[dict[str, Any]]] = {}
    for symbol in symbol_rows:
        kind = symbol["kind"]
        if kind not in CALLER_SYMBOL_KINDS or is_local_symbol(symbol):
            continue
        if kind == "variable" and not include_variables:
            continue
        index.setdefault(symbol["file_path"], []).append(
            {**symbol, "synthetic": False, "rank": _caller_rank(kind)}
        )
    for symbol in synthetic_rows or ():
        if is_local_symbol(symbol):
            continue
        index.setdefault(symbol["file_path"], []).append(
            {**symbol, "synthetic": True, "rank": _caller_rank(symbol["kind"])}
        )
    for symbols in index.values():
        symbols.sort(
            key=lambda symbol: (
                symbol.get("rank", _caller_rank(symbol["kind"])),
                symbol["start_line"],
                -symbol["end_line"],
                1 if symbol.get("synthetic") else 0,
            )
        )
    return index


def _contains(symbol: Mapping[str, Any], line: int, col: int | None) -> bool:
    """Whether ``(line, col)`` lies in the symbol's span; columns refine line-only spans."""
    if not symbol["start_line"] <= line <= symbol["end_line"]:
        return False
    if col is None:
        return True
    start_col, end_col = symbol.get("start_col"), symbol.get("end_col")
    if line == symbol["start_line"] and start_col is not None and col < start_col:
        return False
    return not (line == symbol["end_line"] and end_col is not None and col >= end_col)


def resolve_enclosing_symbol(
    callers_by_file: Mapping[str, list[dict[str, Any]]],
    file_path: str,
    line: int,
    col: int | None = None,
) -> dict[str, Any] | None:
    """Return the innermost enclosing caller symbol dict for ``(file_path, line, col)``."""
    enclosing: dict[str, Any] | None = None
    best_key: tuple[int, int, int, int, int, str] | None = None
    for symbol in callers_by_file.get(file_path, ()):
        if not _contains(symbol, line, col):
            continue
        rank = symbol.get("rank")
        if rank is None:
            rank = _caller_rank(symbol["kind"])
        span_lines = max(symbol["end_line"] - symbol["start_line"], 0)
        is_synth = 1 if symbol.get("synthetic") else 0
        key = (
            rank,
            span_lines,
            is_synth,
            -symbol["start_line"],
            -(symbol.get("start_col") or 0),
            symbol["fqname"],
        )
        if enclosing is None or key < best_key:  # type: ignore[operator]
            enclosing = symbol
            best_key = key
    return enclosing


def resolve_enclosing_caller(
    callers_by_file: Mapping[str, list[dict[str, Any]]],
    file_path: str,
    line: int,
    col: int | None = None,
) -> str | None:
    """Return the innermost enclosing caller fqname for ``(file_path, line, col)``."""
    symbol = resolve_enclosing_symbol(callers_by_file, file_path, line, col)
    return symbol["fqname"] if symbol is not None else None
