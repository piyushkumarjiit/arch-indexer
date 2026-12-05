"""Typed read boundary for the ``entrypoints`` SQLite table."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Sequence
from typing import Any

_ENTRYPOINT_COLUMNS: tuple[str, ...] = (
    "id",
    "kind",
    "name",
    "method",
    "route_or_trigger",
    "file_path",
    "line",
    "symbol_fqname",
    "auth_symbols_json",
    "col",
    "block_end_line",
    "confidence",
    "rule_id",
)
_ENTRYPOINT_SELECT_COLS = ", ".join(_ENTRYPOINT_COLUMNS)

_ALLOWED_ORDER_BY: frozenset[str] = frozenset(
    {
        "file_path, line, kind, name",
        "file_path, line, kind, name, method, route_or_trigger",
        "file_path, line, kind, name, id",
        "file_path, line, name",
        "file_path, line",
        "id",
    }
)

_SQLITE_IN_BATCH = 500


def _select_columns(conn: sqlite3.Connection) -> tuple[str, ...]:
    """Return the subset of ``_ENTRYPOINT_COLUMNS`` present on ``entrypoints``."""
    info = conn.execute("PRAGMA table_info(entrypoints)").fetchall()
    if not info:
        # Table does not exist; let the caller's SELECT raise OperationalError.
        return _ENTRYPOINT_COLUMNS
    present = {str(row[1]) for row in info}
    selected = tuple(col for col in _ENTRYPOINT_COLUMNS if col in present)
    return selected or _ENTRYPOINT_COLUMNS


def _row_to_dict(row: Sequence[Any], columns: tuple[str, ...]) -> dict[str, Any]:
    return dict(zip(columns, row, strict=True))


def list_entrypoints(
    conn: sqlite3.Connection,
    *,
    kind: str | None = None,
    file_paths: Iterable[str] | None = None,
    order_by: str = "file_path, line, kind, name",
) -> list[dict[str, Any]]:
    """Return entrypoint rows matching optional filters in deterministic order."""
    if order_by not in _ALLOWED_ORDER_BY:
        raise ValueError(f"Unsupported order_by clause: {order_by!r}")

    path_list: list[str] | None = None
    if file_paths is not None:
        path_list = list(file_paths)
        if not path_list:
            return []

    clauses: list[str] = []
    params: list[Any] = []
    if kind is not None:
        clauses.append("kind = ?")
        params.append(kind)

    filter_in_python = False
    if path_list is not None:
        if len(path_list) <= _SQLITE_IN_BATCH:
            placeholders = ", ".join("?" for _ in path_list)
            clauses.append(f"file_path IN ({placeholders})")
            params.extend(path_list)
        else:
            filter_in_python = True

    cols = _select_columns(conn)
    select_cols = ", ".join(cols)
    where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
    sql = f"SELECT {select_cols} FROM entrypoints {where}ORDER BY {order_by}"
    rows = [_row_to_dict(row, cols) for row in conn.execute(sql, params).fetchall()]
    if filter_in_python and path_list is not None:
        allowed = set(path_list)
        rows = [row for row in rows if row["file_path"] in allowed]
    return rows


def get_entrypoint(conn: sqlite3.Connection, entrypoint_id: int) -> dict[str, Any] | None:
    """Return a single entrypoint row by primary key, or ``None`` if absent."""
    cols = _select_columns(conn)
    row = conn.execute(
        f"SELECT {', '.join(cols)} FROM entrypoints WHERE id = ?",
        (entrypoint_id,),
    ).fetchone()
    return _row_to_dict(row, cols) if row is not None else None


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
    if file_paths is None:
        rows = conn.execute(
            "SELECT file_path, COUNT(*) FROM entrypoints GROUP BY file_path"
        ).fetchall()
        return {str(row[0]): int(row[1]) for row in rows}

    path_list = list(dict.fromkeys(file_paths))
    if not path_list:
        return {}

    counts: dict[str, int] = {}
    for start in range(0, len(path_list), _SQLITE_IN_BATCH):
        batch = path_list[start : start + _SQLITE_IN_BATCH]
        placeholders = ", ".join("?" for _ in batch)
        rows = conn.execute(
            f"SELECT file_path, COUNT(*) FROM entrypoints "
            f"WHERE file_path IN ({placeholders}) GROUP BY file_path",
            batch,
        ).fetchall()
        for row in rows:
            counts[str(row[0])] = int(row[1])
    return counts


def count_entrypoints_in_files(
    conn: sqlite3.Connection,
    file_paths: Sequence[str],
) -> int:
    """Return total entrypoint count across ``file_paths``."""
    unique_paths = list(dict.fromkeys(file_paths))
    if not unique_paths:
        return 0

    total = 0
    for start in range(0, len(unique_paths), _SQLITE_IN_BATCH):
        batch = unique_paths[start : start + _SQLITE_IN_BATCH]
        placeholders = ", ".join("?" for _ in batch)
        row = conn.execute(
            f"SELECT COUNT(*) FROM entrypoints WHERE file_path IN ({placeholders})",
            batch,
        ).fetchone()
        if row is not None:
            total += int(row[0])
    return total
