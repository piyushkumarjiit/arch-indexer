"""Typed read boundary for the ``entrypoints`` SQLite table."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Sequence
from typing import Any

_DEFAULT_ORDER_BY = "file_path, line, kind, name"

# Every statement returned to a caller is a fixed string: filters are applied in
# Python so no SQL text is composed at runtime.
_ORDER_BY_SQL: dict[str, str] = {
    "file_path, line, kind, name": (
        "SELECT * FROM entrypoints ORDER BY file_path, line, kind, name"
    ),
    "file_path, line, kind, name, method, route_or_trigger": (
        "SELECT * FROM entrypoints ORDER BY file_path, line, kind, name, method, route_or_trigger"
    ),
    "file_path, line, kind, name, id": (
        "SELECT * FROM entrypoints ORDER BY file_path, line, kind, name, id"
    ),
    "file_path, line, name": "SELECT * FROM entrypoints ORDER BY file_path, line, name",
    "file_path, line": "SELECT * FROM entrypoints ORDER BY file_path, line",
    "id": "SELECT * FROM entrypoints ORDER BY id",
}

_SELECT_BY_ID = "SELECT * FROM entrypoints WHERE id = ?"
_COUNT_BY_FILE = "SELECT file_path, COUNT(*) FROM entrypoints GROUP BY file_path"


def _fetch_rows(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
    """Return all cursor rows as dicts keyed by the projected column names."""
    columns = tuple(str(desc[0]) for desc in cursor.description or ())
    return [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]


def list_entrypoints(
    conn: sqlite3.Connection,
    *,
    kind: str | None = None,
    file_paths: Iterable[str] | None = None,
    order_by: str = _DEFAULT_ORDER_BY,
) -> list[dict[str, Any]]:
    """Return entrypoint rows matching optional filters in deterministic order."""
    sql = _ORDER_BY_SQL.get(order_by)
    if sql is None:
        raise ValueError(f"Unsupported order_by clause: {order_by!r}")

    rows = _fetch_rows(conn.execute(sql))
    if kind is not None:
        rows = [row for row in rows if row["kind"] == kind]
    if file_paths is not None:
        allowed = set(file_paths)
        rows = [row for row in rows if row["file_path"] in allowed]
    return rows


def get_entrypoint(conn: sqlite3.Connection, entrypoint_id: int) -> dict[str, Any] | None:
    """Return a single entrypoint row by primary key, or ``None`` if absent."""
    rows = _fetch_rows(conn.execute(_SELECT_BY_ID, (entrypoint_id,)))
    return rows[0] if rows else None


def list_entrypoint_files(
    conn: sqlite3.Connection,
    *,
    kind: str | None = None,
) -> list[str]:
    """Return sorted distinct ``file_path`` values that contain entrypoints."""
    if kind is not None:
        rows = conn.execute(
            "SELECT DISTINCT file_path FROM entrypoints WHERE kind = ? ORDER BY file_path",
            (kind,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT DISTINCT file_path FROM entrypoints ORDER BY file_path"
        ).fetchall()
    return [str(row[0]) for row in rows]


def count_entrypoints_by_file(
    conn: sqlite3.Connection,
    file_paths: Iterable[str] | None = None,
) -> dict[str, int]:
    """Return ``{file_path: count}`` for files with at least one entrypoint."""
    wanted = None if file_paths is None else {str(path) for path in file_paths}
    counts: dict[str, int] = {}
    for file_path, count in conn.execute(_COUNT_BY_FILE).fetchall():
        key = str(file_path)
        if wanted is not None and key not in wanted:
            continue
        counts[key] = int(count)
    return counts


def count_entrypoints_in_files(
    conn: sqlite3.Connection,
    file_paths: Sequence[str],
) -> int:
    """Return total entrypoint count across ``file_paths``."""
    wanted = {str(path) for path in file_paths}
    if not wanted:
        return 0

    total = 0
    for file_path, count in conn.execute(_COUNT_BY_FILE).fetchall():
        if str(file_path) in wanted:
            total += int(count)
    return total
