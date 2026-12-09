# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic pre-LLM term-sheet builder for ``arch-indexer plan``."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

DEFAULT_MAX_SYMBOLS = 40
DEFAULT_MAX_ENTRYPOINTS = 20
DEFAULT_MAX_ENV_VARS = 20
DEFAULT_MAX_ACRONYMS = 30

_README_ACRONYM_RE = re.compile(
    r"\b([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,7})[ \t]+\(([A-Z][A-Z0-9]{2,7})\)"
)


def extract_infra_env_vars(conn: sqlite3.Connection) -> set[str]:
    """Return distinct environment variable names from ``infra_artifacts.summary_json``."""
    env_vars: set[str] = set()
    try:
        rows = conn.execute("SELECT summary_json FROM infra_artifacts").fetchall()
    except sqlite3.Error:
        return env_vars
    for (raw_json,) in rows:
        if not isinstance(raw_json, str) or not raw_json:
            continue
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        for key in ("environment", "env"):
            val = data.get(key)
            if isinstance(val, dict):
                env_vars.update(str(k).strip() for k in val if str(k).strip())
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, str) and item.strip():
                        name = item.split("=", 1)[0].strip()
                        if name:
                            env_vars.add(name)
                    elif isinstance(item, dict) and item.get("name"):
                        env_vars.add(str(item["name"]).strip())
    return env_vars


def mine_readme_acronyms(
    repo_path: Path,
    *,
    max_acronyms: int = DEFAULT_MAX_ACRONYMS,
) -> dict[str, str]:
    """Extract ``Full Name (ACR)`` pairs from ``README.md`` deterministically."""
    readme = repo_path / "README.md"
    if not readme.is_file():
        return {}
    try:
        text = readme.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    pairs: dict[str, str] = {}
    for match in _README_ACRONYM_RE.finditer(text):
        words, acr = match.group(1).split(), match.group(2)
        tail = words[-len(acr) :]
        if len(tail) == len(acr) and "".join(w[0] for w in tail) == acr:
            pairs.setdefault(acr, " ".join(tail))
    return dict(sorted(pairs.items())[:max_acronyms])


def _query_top_symbols(
    conn: sqlite3.Connection,
    file_paths: Sequence[str],
    max_symbols: int,
) -> list[str]:
    paths = list(dict.fromkeys(p for p in file_paths if p))
    if max_symbols <= 0 or not paths:
        return []
    sql = (
        "SELECT s.fqname, COUNT(r.id) AS ref_count "
        "FROM symbols s "
        'LEFT JOIN "references" r ON r.symbol_fqname = s.fqname '
        "WHERE s.file_path IN (SELECT value FROM json_each(?)) "
        "GROUP BY s.fqname "
        "ORDER BY ref_count DESC, s.fqname ASC "
        "LIMIT ?"
    )
    try:
        rows = conn.execute(sql, [json.dumps(paths), max_symbols]).fetchall()
    except sqlite3.Error:
        return []
    return [str(r[0]) for r in rows if r[0]]


def _query_entrypoints(
    conn: sqlite3.Connection,
    file_paths: Sequence[str],
    max_entrypoints: int,
) -> list[list[str]]:
    paths = list(dict.fromkeys(p for p in file_paths if p))
    if max_entrypoints <= 0 or not paths:
        return []
    sql = (
        "SELECT DISTINCT COALESCE(e.method, ''), e.route_or_trigger, e.name "
        "FROM entrypoints e "
        "WHERE e.file_path IN (SELECT value FROM json_each(?)) "
        "ORDER BY COALESCE(e.method, '') ASC, e.route_or_trigger ASC, e.name ASC "
        "LIMIT ?"
    )
    try:
        rows = conn.execute(sql, [json.dumps(paths), max_entrypoints]).fetchall()
    except sqlite3.Error:
        return []
    return [[str(r[0]), str(r[1]), str(r[2])] for r in rows]


def build_writing_context(
    conn: sqlite3.Connection | None,
    *,
    file_paths: Sequence[str],
    env_vars: Sequence[str],
    glossary: Mapping[str, str] | None = None,
    acronyms: Mapping[str, str] | None = None,
    max_symbols: int = DEFAULT_MAX_SYMBOLS,
    max_entrypoints: int = DEFAULT_MAX_ENTRYPOINTS,
    max_env_vars: int = DEFAULT_MAX_ENV_VARS,
    max_acronyms: int = DEFAULT_MAX_ACRONYMS,
) -> dict[str, Any]:
    """Build a deterministic, capped ``writing_context`` term sheet for one packet."""
    symbols = _query_top_symbols(conn, file_paths, max_symbols) if conn is not None else []
    entrypoints = _query_entrypoints(conn, file_paths, max_entrypoints) if conn is not None else []
    resolved_env = sorted(set(env_vars))[:max_env_vars]
    resolved_glossary = dict(sorted((glossary or {}).items()))
    resolved_acronyms = dict(sorted((acronyms or {}).items())[:max_acronyms])
    return {
        "symbols": symbols,
        "entrypoints": entrypoints,
        "env_vars": resolved_env,
        "glossary": resolved_glossary,
        "acronyms": resolved_acronyms,
    }
