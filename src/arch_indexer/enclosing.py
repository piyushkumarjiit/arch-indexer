# SPDX-License-Identifier: FSL-1.1-ALv2
"""Shared enclosing-caller resolution across callgraph, query, and graph builders."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable, Mapping
from typing import Any

CALLER_SYMBOL_KINDS: tuple[str, ...] = ("function", "method", "class", "variable")

# Per-rank bucket: (symbols, start_lines, prefix_max_end_lines)
_RankBucket = tuple[list[dict[str, Any]], list[int], list[int]]


class CallerIndex(dict[str, list[dict[str, Any]]]):
    """Mapping ``file_path -> sorted caller symbols`` with O(log N) per-rank lookup."""

    __slots__ = ("_buckets",)

    def __init__(self) -> None:
        super().__init__()
        self._buckets: dict[str, dict[int, _RankBucket]] = {}

    def finalize_file(self, file_path: str) -> None:
        """Build per-rank binary-search + prefix-max-end buckets for ``file_path``."""
        symbols = self.get(file_path)
        if not symbols:
            self._buckets.pop(file_path, None)
            return
        by_rank: dict[int, list[dict[str, Any]]] = {}
        for sym in symbols:
            rank = sym.get("rank")
            if rank is None:
                rank = _caller_rank(sym["kind"])
            by_rank.setdefault(rank, []).append(sym)
        buckets: dict[int, _RankBucket] = {}
        for rank, syms in by_rank.items():
            starts: list[int] = []
            max_ends: list[int] = []
            cur_max = -1
            for s in syms:
                starts.append(s["start_line"])
                end_line = s["end_line"]
                if end_line > cur_max:
                    cur_max = end_line
                max_ends.append(cur_max)
            buckets[rank] = (syms, starts, max_ends)
        self._buckets[file_path] = buckets


def _caller_rank(kind: str) -> int:
    if kind in ("function", "method", "block"):
        return 0
    if kind in ("class", "variable"):
        return 1
    return 2


def build_caller_index(
    symbol_rows: Iterable[Mapping[str, Any]],
    synthetic_rows: Iterable[Mapping[str, Any]] | None = None,
    *,
    include_variables: bool = False,
) -> CallerIndex:
    """Index callable/class symbols and synthetic block/module symbols by file.

    ``include_variables`` admits named ``variable`` bindings (function-valued fields and
    package-level func vars).
    Ranking rule: ``rank=0`` for ``function``/``method``/``block``, ``rank=1`` for
    ``class``/``variable``, ``rank=2`` for ``module``; narrowest
    ``end_line - start_line`` wins; non-synthetic breaks exact-span ties.
    """
    index = CallerIndex()
    for symbol in symbol_rows:
        kind = symbol["kind"]
        if kind not in CALLER_SYMBOL_KINDS:
            continue
        if kind == "variable" and not include_variables:
            continue
        index.setdefault(symbol["file_path"], []).append(
            {**symbol, "synthetic": False, "rank": _caller_rank(kind)}
        )
    for symbol in synthetic_rows or ():
        index.setdefault(symbol["file_path"], []).append(
            {**symbol, "synthetic": True, "rank": _caller_rank(symbol["kind"])}
        )
    for file_path, symbols in index.items():
        symbols.sort(
            key=lambda symbol: (
                symbol.get("rank", _caller_rank(symbol["kind"])),
                symbol["start_line"],
                -symbol["end_line"],
                1 if symbol.get("synthetic") else 0,
            )
        )
        index.finalize_file(file_path)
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


def _symbol_tie_key(symbol: Mapping[str, Any], rank: int) -> tuple[int, int, int, int, int, str]:
    span_lines = max(symbol["end_line"] - symbol["start_line"], 0)
    is_synth = 1 if symbol.get("synthetic") else 0
    return (
        rank,
        span_lines,
        is_synth,
        -symbol["start_line"],
        -(symbol.get("start_col") or 0),
        symbol["fqname"],
    )


def resolve_enclosing_symbol(
    callers_by_file: Mapping[str, list[dict[str, Any]]],
    file_path: str,
    line: int,
    col: int | None = None,
) -> dict[str, Any] | None:
    """Return the innermost enclosing caller symbol dict for ``(file_path, line, col)``."""
    if isinstance(callers_by_file, CallerIndex):
        buckets = callers_by_file._buckets.get(file_path)
        if not buckets:
            return None
        for rank in sorted(buckets):
            syms, starts, max_ends = buckets[rank]
            hi = bisect_right(starts, line) - 1
            if hi < 0 or max_ends[hi] < line:
                continue
            enclosing: dict[str, Any] | None = None
            best_key: tuple[int, int, int, int, int, str] | None = None
            for i in range(hi, -1, -1):
                if max_ends[i] < line:
                    break
                sym = syms[i]
                if not _contains(sym, line, col):
                    continue
                key = _symbol_tie_key(sym, rank)
                if enclosing is None or key < best_key:  # type: ignore[operator]
                    enclosing = sym
                    best_key = key
            if enclosing is not None:
                return enclosing
        return None

    enclosing = None
    best_key = None
    for symbol in callers_by_file.get(file_path, ()):
        rank = symbol.get("rank")
        if rank is None:
            rank = _caller_rank(symbol["kind"])
        if best_key is not None and (rank > best_key[0] or symbol["start_line"] > line):
            break
        if not _contains(symbol, line, col):
            continue
        key = _symbol_tie_key(symbol, rank)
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
