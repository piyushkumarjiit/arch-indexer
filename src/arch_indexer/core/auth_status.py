"""Canonical route login status values, combining rules, and row reader."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any

AUTH_STATUS_PROTECTED = "protected"
AUTH_STATUS_OPTIONAL = "optional"
AUTH_STATUS_PUBLIC = "public"
AUTH_STATUS_NOT_DETERMINED = "not_determined"

VALID_AUTH_STATUSES: frozenset[str] = frozenset(
    {
        AUTH_STATUS_PROTECTED,
        AUTH_STATUS_OPTIONAL,
        AUTH_STATUS_PUBLIC,
        AUTH_STATUS_NOT_DETERMINED,
    }
)

AUTH_REASON_FRAMEWORK_NOT_READ = "framework_not_read"
AUTH_REASON_UNRESOLVED_GUARD = "unresolved_guard"
AUTH_REASON_SETTING_DEPENDENT = "setting_dependent"
AUTH_REASON_NO_GUARD_DECORATOR = "no_guard_decorator_found"
AUTH_REASON_DRF_PERMISSION_OPEN = "drf_permission_open"

VALID_AUTH_STATUS_REASONS: frozenset[str] = frozenset(
    {
        AUTH_REASON_FRAMEWORK_NOT_READ,
        AUTH_REASON_UNRESOLVED_GUARD,
        AUTH_REASON_SETTING_DEPENDENT,
        AUTH_REASON_NO_GUARD_DECORATOR,
        AUTH_REASON_DRF_PERMISSION_OPEN,
    }
)

_STATUS_RANK: dict[str, int] = {
    AUTH_STATUS_PUBLIC: 0,
    AUTH_STATUS_OPTIONAL: 1,
    AUTH_STATUS_NOT_DETERMINED: 2,
    AUTH_STATUS_PROTECTED: 3,
}


def has_column(conn: sqlite3.Connection, table: str, column: str) -> bool:
    """Return whether ``column`` exists on ``table`` without modifying the database."""
    row = conn.execute(
        "SELECT 1 FROM pragma_table_info(?) WHERE name = ?", (table, column)
    ).fetchone()
    return row is not None


def parse_auth_symbols(raw: Any) -> list[str]:
    """Parse ``auth_symbols_json`` (or a sequence) into a list of non-empty strings."""
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(s) for s in raw if isinstance(s, str) and s.strip()]
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    return [str(s) for s in parsed if isinstance(s, str) and s.strip()]


def split_http_methods(method: str | None) -> list[str]:
    """Split a possibly combined HTTP method string (e.g. ``GET,POST``) into upper tokens."""
    raw = (method or "").strip().upper()
    if not raw or raw in {"*", "ALL", "ANY"}:
        return ["ANY"]
    parts = [
        "ANY" if part.strip() in {"*", "ALL", "ANY", ""} else part.strip()
        for part in raw.split(",")
        if part.strip()
    ]
    return list(dict.fromkeys(parts)) or ["ANY"]


def combine_auth_statuses(statuses: Iterable[str | None]) -> str:
    """Combine multiple guard statuses: protected > not_determined > optional > public."""
    best: str | None = None
    best_rank = -1
    for status in statuses:
        if status not in _STATUS_RANK:
            continue
        rank = _STATUS_RANK[status]
        if rank > best_rank:
            best = status
            best_rank = rank
    return best if best is not None else AUTH_STATUS_NOT_DETERMINED


def combine_auth_status_pairs(
    pairs: Iterable[tuple[str | None, str | None]],
) -> tuple[str, str | None]:
    """Combine ``(status, reason)`` pairs using the canonical status precedence."""
    pair_list = list(pairs)
    combined = combine_auth_statuses(status for status, _ in pair_list)
    if combined == AUTH_STATUS_NOT_DETERMINED:
        for status, reason in pair_list:
            if status == AUTH_STATUS_NOT_DETERMINED and reason in VALID_AUTH_STATUS_REASONS:
                return combined, reason
        return combined, None
    if combined == AUTH_STATUS_PUBLIC:
        for status, reason in pair_list:
            if status == AUTH_STATUS_PUBLIC and reason == AUTH_REASON_NO_GUARD_DECORATOR:
                return combined, reason
        return combined, None
    return combined, None


def resolve_route_auth_status(
    row: Mapping[str, Any],
    *,
    allow_anonymous_routes: set[tuple[str, str, str]] | None = None,
) -> str:
    """Return canonical login status for an entrypoint row or dict."""
    stored = row.get("auth_status")
    if isinstance(stored, str) and stored in VALID_AUTH_STATUSES:
        return stored

    if parse_auth_symbols(row.get("auth_symbols_json") or row.get("auth_symbols")):
        return AUTH_STATUS_PROTECTED

    if allow_anonymous_routes:
        fp = str(row.get("file_path") or "")
        route = str(row.get("route_or_trigger") or "")
        raw_method = str(row.get("method") or "").strip().upper()
        if (fp, raw_method, route) in allow_anonymous_routes:
            return AUTH_STATUS_PUBLIC
        if any((fp, m, route) in allow_anonymous_routes for m in split_http_methods(raw_method)):
            return AUTH_STATUS_PUBLIC

    return AUTH_STATUS_NOT_DETERMINED


def load_allow_anonymous_routes(conn: sqlite3.Connection | None) -> set[tuple[str, str, str]]:
    """Return ``{(file_path, method, route)}`` for routes explicitly marked allow-anonymous."""
    if conn is None:
        return set()
    has_table = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'infra_artifacts'"
    ).fetchone()
    if has_table is None:
        return set()
    rows = conn.execute(
        "SELECT file_path, summary_json FROM infra_artifacts WHERE kind = 'allow_anonymous_route'"
    ).fetchall()
    out: set[tuple[str, str, str]] = set()
    for fp, raw_json in rows:
        if not fp or not isinstance(raw_json, str):
            continue
        try:
            summary = json.loads(raw_json)
        except ValueError:
            continue
        if isinstance(summary, dict):
            method = str(summary.get("method") or "").strip().upper() or "ANY"
            route = str(summary.get("route") or "")
            if route:
                out.add((str(fp), method, route))
    return out
