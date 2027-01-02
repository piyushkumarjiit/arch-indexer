# SPDX-License-Identifier: FSL-1.1-ALv2
"""Local SQLite FTS5/BM25 code search over symbols, docstrings, comments, and file paths."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from tree_sitter import Node, Parser

from arch_indexer.core.masking import _PEM_BEGIN_RE, _PEM_END_RE, mask_secrets
from arch_indexer.core.source_scope import in_scope
from arch_indexer.facts.definitions import DOCSTRING_LIMIT
from arch_indexer.storage.state import _parser_for_suffix

DEFAULT_SEARCH_LIMIT = 20
_COMMENT_NODE_TYPES = frozenset({"comment", "line_comment", "block_comment"})
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_NOISE_COMMENT_RE = re.compile(r"^[\W_]+$")


def split_identifier(text: str) -> str:
    """Return ``text`` plus camelCase-split tokens when splitting adds new terms."""
    if not text:
        return ""
    expanded = _CAMEL_RE.sub(" ", text)
    if expanded == text:
        return text
    return f"{text} {expanded}"


def _clean_comment_text(raw: str) -> list[str]:
    """Strip comment delimiters from a raw tree-sitter comment node."""
    stripped = raw.strip()
    if stripped.startswith("/*"):
        body = re.sub(r"^/\*+|\*+/$", "", stripped)
        lines = [re.sub(r"^\s*\*\s?", "", line).strip() for line in body.splitlines()]
        return [line for line in lines if line and not _NOISE_COMMENT_RE.match(line)]
    lines = []
    for line in stripped.splitlines():
        s = line.strip()
        if s.startswith("///"):
            s = s[3:].strip()
        elif s.startswith("//"):
            s = s[2:].strip()
        elif s.startswith("#"):
            s = s.lstrip("#").strip()
        if s and not _NOISE_COMMENT_RE.match(s):
            lines.append(s)
    return lines


def _normalize_whitespace(text: str) -> str:
    """Collapse internal newlines, tabs, and runs of whitespace to single spaces."""
    return " ".join(text.split())


def _clip_text(text: str, limit: int = DOCSTRING_LIMIT) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _mask_merge_and_clip(
    lines: Sequence[str],
    *,
    file_path: str,
    limit: int = DOCSTRING_LIMIT,
    in_pem_block: bool = False,
) -> str:
    """Mask each line before merging whitespace and clipping, then run a final mask pass."""
    if not lines:
        return ""
    masked_multiline = mask_secrets(
        "\n".join(lines), file_path=file_path, in_pem_block=in_pem_block
    )
    merged = _normalize_whitespace(masked_multiline)
    if not merged:
        return ""
    clipped = _clip_text(merged, limit)
    return mask_secrets(clipped, file_path=file_path)


def extract_file_comments(
    rel_path: str, source_bytes: bytes, *, parser: Parser | None = None
) -> list[dict[str, Any]]:
    """Extract merged comment blocks with 1-based start lines using tree-sitter."""
    if not source_bytes:
        return []
    if parser is None:
        parser = _parser_for_suffix(Path(rel_path).suffix.lower())
    if parser is None:
        return []
    tree = parser.parse(source_bytes)
    raw_nodes: list[tuple[int, int, str]] = []
    stack: list[Node] = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in _COMMENT_NODE_TYPES:
            text = source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
            raw_nodes.append((node.start_point[0] + 1, node.end_point[0] + 1, text))
            continue
        stack.extend(reversed(node.children))

    if not raw_nodes:
        return []

    blocks: list[dict[str, Any]] = []
    cur_start: int | None = None
    cur_end: int = -1
    cur_lines: list[str] = []
    in_pem_block = False

    def _flush_block(start: int, lines: Sequence[str], pem_state: bool) -> bool:
        merged = _mask_merge_and_clip(lines, file_path=rel_path, in_pem_block=pem_state)
        if len(merged) >= 4:
            blocks.append({"file_path": rel_path, "line": start, "text": merged})
        for line in lines:
            if pem_state or _PEM_BEGIN_RE.search(line):
                pem_state = not bool(_PEM_END_RE.search(line))
        return pem_state

    for start_line, end_line, raw in raw_nodes:
        cleaned = _clean_comment_text(raw)
        if not cleaned:
            continue
        is_block = raw.lstrip().startswith("/*")
        if (
            not is_block
            and cur_start is not None
            and start_line <= cur_end + 1
            and len(" ".join(cur_lines)) < DOCSTRING_LIMIT
        ):
            cur_end = end_line
            cur_lines.extend(cleaned)
        else:
            if cur_start is not None and cur_lines:
                in_pem_block = _flush_block(cur_start, cur_lines, in_pem_block)
            cur_start = start_line
            cur_end = end_line
            cur_lines = list(cleaned)

    if cur_start is not None and cur_lines:
        _flush_block(cur_start, cur_lines, in_pem_block)

    return blocks


def build_fts_rows_for_unit(
    repo_root: Path,
    files: Sequence[dict[str, Any]],
    symbols: Sequence[dict[str, Any]],
) -> list[tuple[str, str, str, str, str, int]]:
    """Build deterministic FTS5 tuples ``(file_path, symbol, text, kind, fqname, line)``."""
    rows: list[tuple[str, str, str, str, str, int]] = []

    seen_files: set[str] = set()
    parsers: dict[str, Parser | None] = {}
    for f in sorted(files, key=lambda r: str(r.get("path") or "")):
        rel_path = str(f.get("path") or "")
        if not rel_path or rel_path in seen_files:
            continue
        seen_files.add(rel_path)
        fname = Path(rel_path).name
        rows.append((rel_path, split_identifier(fname), "", "file", "", 1))

        suffix = Path(rel_path).suffix.lower()
        if suffix not in parsers:
            parsers[suffix] = _parser_for_suffix(suffix)
        parser = parsers[suffix]
        if parser is None:
            continue
        abs_path = repo_root / rel_path
        try:
            source_bytes = abs_path.read_bytes()
        except OSError:
            continue
        for c in extract_file_comments(rel_path, source_bytes, parser=parser):
            masked_comment = mask_secrets(c["text"], file_path=rel_path)
            rows.append((rel_path, "", masked_comment, "comment", "", int(c["line"])))

    for sym in sorted(
        symbols,
        key=lambda s: (
            str(s.get("file_path") or ""),
            int(s.get("start_line") or 0),
            str(s.get("fqname") or ""),
            str(s.get("kind") or ""),
        ),
    ):
        rel_path = str(sym.get("file_path") or "")
        name = str(sym.get("name") or "")
        fqname = str(sym.get("fqname") or "")
        kind = str(sym.get("kind") or "symbol")
        line = int(sym.get("start_line") or 1)
        raw_docstring = str(sym.get("docstring") or "").strip()
        docstring = (
            _mask_merge_and_clip(raw_docstring.splitlines(), file_path=rel_path)
            if raw_docstring
            else ""
        )
        if not rel_path or not name:
            continue
        rows.append((rel_path, split_identifier(name), docstring, kind, fqname, line))

    return rows


def _tokenize_query(query: str) -> list[str]:
    """Extract deduplicated alphanumeric search tokens (preserving order) for FTS5."""
    tokens: list[str] = []
    seen: set[str] = set()
    for raw in _TOKEN_RE.findall(query):
        for part in split_identifier(raw).split():
            low = part.lower()
            if low and low not in seen:
                seen.add(low)
                tokens.append(low)
    return tokens


def _fts_expr(tokens: Sequence[str], *, joiner: str) -> str:
    parts = [f'"{tok}"*' if len(tok) >= 3 else f'"{tok}"' for tok in tokens]
    return f" {joiner} ".join(parts)


def _fts_table_exists(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='code_search_fts'"
    ).fetchone()
    return row is not None


def _run_fts_query(
    conn: sqlite3.Connection,
    match_expr: str,
    *,
    kinds: set[str] | None,
    include_tests: bool,
    limit: int,
) -> list[dict[str, Any]]:
    where_clauses = ["code_search_fts MATCH ?"]
    params: list[Any] = [match_expr]
    if kinds is not None:
        sorted_kinds = sorted(kinds)
        placeholders = ", ".join("?" for _ in sorted_kinds)
        where_clauses.append(f"LOWER(kind) IN ({placeholders})")
        params.extend(sorted_kinds)

    sql = (
        "SELECT file_path, symbol, text, kind, fqname, line, "
        "bm25(code_search_fts, 2.0, 5.0, 1.0) AS rank "
        "FROM code_search_fts "
        f"WHERE {' AND '.join(where_clauses)} "
        "ORDER BY rank ASC, file_path ASC, CAST(line AS INTEGER) ASC, kind ASC, fqname ASC"
    )
    cursor = conn.execute(sql, params)
    results: list[dict[str, Any]] = []
    try:
        for row in cursor:
            file_path = str(row["file_path"] or "")
            if not in_scope(file_path, include_tests):
                continue
            row_kind = str(row["kind"] or "")
            raw_symbol = str(row["symbol"] or "")
            clean_symbol = raw_symbol.split(" ", 1)[0] if raw_symbol else ""
            line = int(row["line"] or 1)
            fqname = str(row["fqname"] or "")
            text = str(row["text"] or "")
            snippet = (
                _mask_merge_and_clip(text.splitlines(), file_path=file_path, limit=160)
                if text
                else ""
            )
            rank = float(row["rank"] or 0.0)
            results.append(
                {
                    "file_path": file_path,
                    "line": line,
                    "location": f"{file_path}:{line}",
                    "kind": row_kind,
                    "symbol": clean_symbol,
                    "fqname": fqname,
                    "snippet": snippet,
                    "score": round(-rank, 6),
                }
            )
            if len(results) >= limit:
                break
    finally:
        cursor.close()
    return results


def search_code(
    conn: sqlite3.Connection,
    query: str,
    *,
    limit: int = DEFAULT_SEARCH_LIMIT,
    kind: str | Sequence[str] | None = None,
    include_tests: bool = False,
) -> dict[str, Any]:
    """Search indexed symbols, docstrings, comments, and file paths via FTS5/BM25."""
    if limit < 1:
        raise ValueError("limit must be a positive integer")
    if not _fts_table_exists(conn):
        raise RuntimeError(
            "code_search_fts table not found in index.db; re-run 'arch-indexer index <repo>'"
        )

    kinds: set[str] | None = None
    if kind is not None:
        raw_parts = kind.split(",") if isinstance(kind, str) else kind
        parsed = {str(p).strip().lower() for p in raw_parts if str(p).strip()}
        if not parsed:
            raise ValueError("kind requires at least one non-empty value")
        kinds = parsed

    tokens = _tokenize_query(query)
    if not tokens:
        return {
            "query": query,
            "count": 0,
            "limit": limit,
            "results": [],
        }

    and_expr = _fts_expr(tokens, joiner="AND")
    results = _run_fts_query(
        conn,
        and_expr,
        kinds=kinds,
        include_tests=include_tests,
        limit=limit,
    )

    if not results and len(tokens) > 1:
        or_expr = _fts_expr(tokens, joiner="OR")
        results = _run_fts_query(
            conn,
            or_expr,
            kinds=kinds,
            include_tests=include_tests,
            limit=limit,
        )

    return {
        "query": query,
        "count": len(results),
        "limit": limit,
        "results": results,
    }
