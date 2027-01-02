# SPDX-License-Identifier: BUSL-1.1
"""Read-only MCP handlers for CLI query parity tools."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from arch_indexer.core.auth_status import VALID_AUTH_STATUSES
from arch_indexer.core.plugin_types import IndexingTier
from arch_indexer.mcp.compact_format import (
    DEFAULT_COMPACT_TOKENS,
    MAX_COMPACT_TOKENS,
    MIN_COMPACT_TOKENS,
    render_compact_entrypoints,
    render_compact_inventory,
)
from arch_indexer.query import (
    DEFAULT_QUERY_LIMIT,
    QueryError,
    _rebase_rel_path,
    query_entrypoints,
    query_file_symbols,
    query_module_summary,
    query_units,
    staleness_warning,
)

if TYPE_CHECKING:
    from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers

_MODULE_SECTIONS = ("summary", "files", "symbols", "entrypoints", "all")
_ENTRYPOINTS_UNBOUNDED_FETCH = 1_000_000
_SQLITE_IN_BATCH = 500

ENTRYPOINTS_SCHEMA: dict[str, Any] = {
    "name": "entrypoints",
    "description": (
        "List indexed entrypoints (HTTP, CLI, jobs) with method, route, file:line, "
        "confidence, rule_id. Use api_inventory for login_status and not_determined."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "module": {"type": "string"},
            "kind": {"type": ["string", "array"]},
            "grep": {"type": "string"},
            "include_tests": {"type": "boolean", "default": False},
            "limit": {
                "type": "integer",
                "default": DEFAULT_QUERY_LIMIT,
                "minimum": 1,
                "maximum": 2000,
            },
            "offset": {"type": "integer", "default": 0, "minimum": 0, "maximum": 100000},
            "format": {"type": "string", "enum": ["compact", "json"], "default": "json"},
            "max_tokens": {
                "type": "integer",
                "default": DEFAULT_COMPACT_TOKENS,
                "minimum": MIN_COMPACT_TOKENS,
                "maximum": MAX_COMPACT_TOKENS,
            },
        },
        "required": [],
    },
}

FILE_SYMBOLS_SCHEMA: dict[str, Any] = {
    "name": "file_symbols",
    "description": "List indexed file metadata and symbols for a repo-relative file path.",
    "inputSchema": {
        "type": "object",
        "properties": {"rel_path": {"type": "string"}},
        "required": ["rel_path"],
    },
}

MODULE_SUMMARY_SCHEMA: dict[str, Any] = {
    "name": "module_summary",
    "description": "Summarize files, symbols, and entrypoints for a module.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "module": {"type": "string"},
            "section": {
                "type": "string",
                "enum": list(_MODULE_SECTIONS),
                "default": "summary",
            },
            "limit": {"type": "integer", "default": DEFAULT_QUERY_LIMIT},
            "include_tests": {"type": "boolean", "default": False},
        },
        "required": ["module"],
    },
}

UNITS_SCHEMA: dict[str, Any] = {
    "name": "units",
    "description": "List per-unit indexing tiers and Tier-2 fallback reasons.",
    "inputSchema": {"type": "object", "properties": {}, "required": []},
}

COVERAGE_SCHEMA: dict[str, Any] = {
    "name": "coverage",
    "description": "Return framework coverage diagnostics from cached graph.json.",
    "inputSchema": {"type": "object", "properties": {}, "required": []},
}

ARCH_MAP_SCHEMA: dict[str, Any] = {
    "name": "arch_map",
    "description": (
        "Token-budgeted module map ranked by entrypoints, boundaries, and call degree, "
        "with staleness, degraded-unit, and coverage warnings."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "max_tokens": {"type": "integer", "default": 2000, "minimum": 200, "maximum": 16000},
            "focus": {"type": "string"},
            "include_tests": {"type": "boolean", "default": False},
            "format": {"type": "string", "enum": ["compact", "json"], "default": "compact"},
        },
        "required": [],
    },
}

API_INVENTORY_SCHEMA: dict[str, Any] = {
    "name": "api_inventory",
    "description": (
        "Pre-indexed HTTP routes with method, file:line, login_status "
        "('protected'|'optional'|'public'|'not_determined(<reason>)'), stores/sinks, taint. "
        "Compact default; inspect not_determined files."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "kind": {"type": ["string", "array"]},
            "unauthenticated_only": {
                "type": "boolean",
                "default": False,
                "description": "Include public/optional routes and not_determined unknowns.",
            },
            "mutating_only": {"type": "boolean", "default": False},
            "datastore": {"type": "string"},
            "path_prefix": {
                "type": "string",
                "description": "Route prefix filter (e.g. '/api/v1').",
            },
            "auth_status": {
                "type": ["string", "array"],
                "description": "Filter: protected, optional, public, not_determined.",
            },
            "max_depth": {"type": "integer", "default": 6},
            "limit": {
                "type": "integer",
                "default": DEFAULT_QUERY_LIMIT,
                "minimum": 1,
                "maximum": 2000,
            },
            "offset": {"type": "integer", "default": 0, "minimum": 0, "maximum": 100000},
            "include_tests": {"type": "boolean", "default": False},
            "format": {
                "type": "string",
                "enum": ["compact", "json"],
                "default": "json",
                "description": (
                    "Default 'compact' fits inline (~4x smaller). "
                    "Use 'json' only with narrow filters, never for full inventories."
                ),
            },
            "max_tokens": {
                "type": "integer",
                "default": DEFAULT_COMPACT_TOKENS,
                "minimum": MIN_COMPACT_TOKENS,
                "maximum": MAX_COMPACT_TOKENS,
            },
        },
        "required": [],
    },
}

SEARCH_CODE_SCHEMA: dict[str, Any] = {
    "name": "search_code",
    "description": "BM25 code search citing file:line.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "query": {"type": "string"},
            "limit": {"type": "integer", "default": 20, "minimum": 1, "maximum": 200},
            "kind": {"type": ["string", "array"]},
            "include_tests": {"type": "boolean", "default": False},
        },
        "required": ["query"],
    },
}


def _opt_str(args: Mapping[str, Any], key: str) -> str | None:
    from arch_indexer.mcp.handlers import McpToolError

    val = args.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise McpToolError(f"argument '{key}' must be a string")
    stripped = val.strip()
    return stripped or None


def _parse_kind_arg(raw: Any, arg_name: str = "kind") -> list[str] | None:
    from arch_indexer.mcp.handlers import McpToolError

    if raw is None:
        return None
    if isinstance(raw, str):
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        if not parts:
            raise McpToolError(f"argument '{arg_name}' must not be empty")
        return parts
    if isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        parts = [str(item).strip() for item in raw if isinstance(item, str) and item.strip()]
        if len(parts) != len(raw) or not parts:
            raise McpToolError(
                f"argument '{arg_name}' must be a non-empty string or list of strings"
            )
        return parts
    raise McpToolError(f"argument '{arg_name}' must be a string or list of strings")


_ENTRYPOINT_META_SQL_BOTH = (
    "SELECT id, confidence, rule_id FROM entrypoints WHERE id IN (SELECT value FROM json_each(?))"
)
_ENTRYPOINT_META_SQL_CONF = (
    "SELECT id, confidence, NULL AS rule_id FROM entrypoints"
    " WHERE id IN (SELECT value FROM json_each(?))"
)
_ENTRYPOINT_META_SQL_RULE = (
    "SELECT id, NULL AS confidence, rule_id FROM entrypoints"
    " WHERE id IN (SELECT value FROM json_each(?))"
)


def _fetch_entrypoint_meta(
    conn: sqlite3.Connection, ids: list[Any]
) -> dict[Any, tuple[str | None, str | None]]:
    from arch_indexer.mcp.handlers import _has_column

    if not ids:
        return {}
    has_conf = _has_column(conn, "entrypoints", "confidence")
    has_rule = _has_column(conn, "entrypoints", "rule_id")
    if not has_conf and not has_rule:
        return {}
    if has_conf and has_rule:
        sql = _ENTRYPOINT_META_SQL_BOTH
    elif has_conf:
        sql = _ENTRYPOINT_META_SQL_CONF
    else:
        sql = _ENTRYPOINT_META_SQL_RULE
    out: dict[Any, tuple[str | None, str | None]] = {}
    for start in range(0, len(ids), _SQLITE_IN_BATCH):
        chunk = ids[start : start + _SQLITE_IN_BATCH]
        rows = conn.execute(sql, (json.dumps(chunk),)).fetchall()
        for row in rows:
            out[row["id"]] = (row["confidence"], row["rule_id"])
    return out


def _parse_format_and_paging(
    arguments: Mapping[str, Any], default_format: str
) -> tuple[str, int, int, int]:
    from arch_indexer.mcp.handlers import McpToolError, _opt_int

    fmt = arguments.get("format", default_format)
    if not isinstance(fmt, str) or fmt not in ("compact", "json"):
        raise McpToolError("argument 'format' must be 'compact' or 'json'")
    max_tokens = _opt_int(
        arguments, "max_tokens", DEFAULT_COMPACT_TOKENS, MIN_COMPACT_TOKENS, MAX_COMPACT_TOKENS
    )
    offset = _opt_int(arguments, "offset", 0, 0, 100000)
    raw_limit = arguments.get("limit")
    if raw_limit is None:
        return fmt, max_tokens, offset, (2000 if fmt == "compact" else DEFAULT_QUERY_LIMIT)
    limit = _opt_int(arguments, "limit", DEFAULT_QUERY_LIMIT, 1, 2000)
    return fmt, max_tokens, offset, limit


def _parse_auth_status_arg(raw: Any) -> set[str] | None:
    from arch_indexer.mcp.handlers import McpToolError

    parts = _parse_kind_arg(raw, arg_name="auth_status")
    if parts is None:
        return None
    normalized = {p.lower() for p in parts}
    invalid = sorted(normalized - VALID_AUTH_STATUSES)
    if invalid:
        valid_str = ", ".join(sorted(VALID_AUTH_STATUSES))
        raise McpToolError(
            f"argument 'auth_status' contains invalid value(s) {', '.join(invalid)} "
            f"(expected {valid_str})"
        )
    return normalized


def handle_entrypoints(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Return filtered entrypoints enriched with confidence, rule_id, and file_line."""
    from arch_indexer.mcp.handlers import _opt_bool

    module = _opt_str(arguments, "module")
    kind = _parse_kind_arg(arguments.get("kind"))
    grep = _opt_str(arguments, "grep")
    include_tests = _opt_bool(arguments, "include_tests", False)
    fmt, max_tokens, offset, limit = _parse_format_and_paging(arguments, handlers.default_format)

    store, resolved_root = handlers.open_store()
    stale_warn = staleness_warning(store.conn, resolved_root)
    fetch_limit = _ENTRYPOINTS_UNBOUNDED_FETCH if fmt == "compact" else offset + limit
    rows, total = query_entrypoints(
        store.conn,
        module=module,
        include_tests=include_tests,
        limit=fetch_limit,
        kind=kind,
        grep=grep,
    )
    if fmt == "compact":
        graph = handlers.load_graph()
        return render_compact_entrypoints(
            store.conn,
            graph,
            matched_items=rows,
            total=total,
            offset=offset,
            limit=limit,
            max_tokens=max_tokens,
            include_tests=include_tests,
            stale_warn=stale_warn,
        )
    paged = rows[offset : offset + limit] if offset else rows
    meta = _fetch_entrypoint_meta(store.conn, [r["id"] for r in paged])
    enriched: list[dict[str, Any]] = []
    for row in paged:
        item = dict(row)
        confidence, rule_id = meta.get(row["id"], (None, None))
        item["confidence"] = confidence
        item["rule_id"] = rule_id
        item["file_line"] = f"{row['file_path']}:{row['line']}"
        enriched.append(item)
    out: dict[str, Any] = {
        "found": bool(enriched),
        "total": total,
        "returned": len(enriched),
        "entrypoints": enriched,
    }
    if stale_warn is not None:
        out["staleness_warning"] = stale_warn
    return out


def handle_file_symbols(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Return file metadata and symbols for ``rel_path``, or ``found=False`` if unindexed."""
    from arch_indexer.mcp.handlers import _req_str

    rel_path = _req_str(arguments, "rel_path")
    store, resolved_root = handlers.open_store()
    try:
        file_info, symbols = query_file_symbols(store.conn, rel_path)
    except QueryError:
        rebased = _rebase_rel_path(rel_path, resolved_root)
        if rebased is None:
            return {"found": False, "file": {"path": rel_path}, "count": 0, "symbols": []}
        try:
            file_info, symbols = query_file_symbols(store.conn, rebased)
        except QueryError:
            return {"found": False, "file": {"path": rel_path}, "count": 0, "symbols": []}

    out_symbols = [
        {**sym, "file_line": f"{sym['file_path']}:{sym['start_line']}"} for sym in symbols
    ]
    return {
        "found": True,
        "file": file_info,
        "count": len(out_symbols),
        "symbols": out_symbols,
    }


def handle_module_summary(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Return bounded module summary or a specific section (files, symbols, entrypoints, all)."""
    from arch_indexer.mcp.handlers import McpToolError, _opt_bool, _opt_int, _req_str

    module = _req_str(arguments, "module")
    raw_section = arguments.get("section", "summary")
    if not isinstance(raw_section, str) or raw_section not in _MODULE_SECTIONS:
        raise McpToolError(f"argument 'section' must be one of: {', '.join(_MODULE_SECTIONS)}")
    limit = _opt_int(arguments, "limit", DEFAULT_QUERY_LIMIT, 1, 500)
    include_tests = _opt_bool(arguments, "include_tests", False)

    store, _ = handlers.open_store()
    summary = query_module_summary(
        store.conn,
        module,
        include_tests=include_tests,
        section=None if raw_section == "summary" else raw_section,
        limit=limit,
    )
    return {"found": True, **summary}


def handle_units(handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Return per-unit indexing tiers and fallback counts."""
    _ = arguments
    store, _ = handlers.open_store()
    units = query_units(store.conn)
    tier1_units = sum(1 for u in units if u.get("tier") == IndexingTier.TIER1.value)
    tier2_units = sum(1 for u in units if u.get("tier") == IndexingTier.TIER2.value)
    return {
        "total": len(units),
        "tier1_units": tier1_units,
        "tier2_units": tier2_units,
        "units": units,
    }


def handle_coverage(handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Return mtime-cached ``coverage_diagnostics`` from ``graph.json``."""
    _ = arguments
    graph = handlers.load_graph()
    if not graph:
        return {"found": False, "total": 0, "diagnostics": []}
    raw = graph.get("coverage_diagnostics")
    diagnostics = [dict(d) for d in raw if isinstance(d, Mapping)] if isinstance(raw, list) else []
    return {
        "found": True,
        "total": len(diagnostics),
        "diagnostics": diagnostics,
    }


def _load_overview(handlers: ReadOnlyMcpHandlers, resolved_root: Any) -> dict[str, Any]:
    import json

    from arch_indexer.core.graph_io import load_graph

    ov_path = resolved_root / handlers.docs_dir / "arch" / "overview.json"
    if not ov_path.is_file():
        return {}
    try:
        return load_graph(ov_path)
    except (OSError, json.JSONDecodeError):
        return {}


def handle_arch_map(handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deterministic, token-budgeted architecture map."""
    from arch_indexer.arch_map import (
        DEFAULT_ARCH_MAP_TOKENS,
        MAX_ARCH_MAP_TOKENS,
        MIN_ARCH_MAP_TOKENS,
        build_arch_map,
    )
    from arch_indexer.mcp.handlers import McpToolError, _opt_bool, _opt_int

    max_tokens = _opt_int(
        arguments,
        "max_tokens",
        DEFAULT_ARCH_MAP_TOKENS,
        MIN_ARCH_MAP_TOKENS,
        MAX_ARCH_MAP_TOKENS,
    )
    focus = _opt_str(arguments, "focus")
    include_tests = _opt_bool(arguments, "include_tests", False)
    fmt = arguments.get("format", "compact")
    if not isinstance(fmt, str) or fmt not in ("compact", "json"):
        raise McpToolError("argument 'format' must be 'compact' or 'json'")

    store, resolved_root = handlers.open_store()
    graph = handlers.load_graph()
    overview = _load_overview(handlers, resolved_root)
    return build_arch_map(
        store.conn,
        repo_root=resolved_root,
        graph=graph,
        overview=overview,
        max_tokens=max_tokens,
        focus=focus,
        include_tests=include_tests,
        fmt=fmt,
    )


def handle_api_inventory(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Return deterministic AppSec route/auth/boundary inventory."""
    from arch_indexer.inventory import build_inventory
    from arch_indexer.mcp.handlers import _opt_bool, _opt_int

    kind = _parse_kind_arg(arguments.get("kind"))
    unauthenticated_only = _opt_bool(arguments, "unauthenticated_only", False)
    mutating_only = _opt_bool(arguments, "mutating_only", False)
    datastore = _opt_str(arguments, "datastore")
    path_prefix = _opt_str(arguments, "path_prefix")
    auth_status = _parse_auth_status_arg(arguments.get("auth_status"))
    max_depth = _opt_int(arguments, "max_depth", 6, 0, 12)
    fmt, max_tokens, offset, limit = _parse_format_and_paging(arguments, handlers.default_format)
    include_tests = _opt_bool(arguments, "include_tests", False)

    store, resolved_root = handlers.open_store()
    stale_warn = staleness_warning(store.conn, resolved_root)
    graph = handlers.load_graph()
    graph_index = handlers.get_graph_index()
    payload = build_inventory(
        store.conn,
        graph,
        kind=kind,
        unauthenticated_only=unauthenticated_only,
        mutating_only=mutating_only,
        datastore=datastore,
        path_prefix=path_prefix,
        auth_status=auth_status,
        max_depth=max_depth,
        limit=limit,
        offset=offset,
        include_tests=include_tests,
        graph_index=graph_index,
        honest_unknowns=True,
        return_unpaged=(fmt == "compact"),
    )
    if fmt == "compact":
        all_items = payload.pop("_all_items", payload["items"])
        return render_compact_inventory(
            store.conn,
            graph,
            matched_items=all_items,
            summary=payload["summary"],
            total=payload["total"],
            offset=offset,
            limit=limit,
            max_tokens=max_tokens,
            include_tests=include_tests,
            stale_warn=stale_warn,
        )
    out: dict[str, Any] = {"found": bool(payload["items"]), **payload}
    if stale_warn is not None:
        out["staleness_warning"] = stale_warn
    return out


def handle_search_code(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Run local BM25 FTS5 search over indexed symbols, docstrings, comments, and file paths."""
    from arch_indexer.mcp.handlers import McpToolError, _opt_bool, _opt_int, _req_str
    from arch_indexer.search import DEFAULT_SEARCH_LIMIT, search_code

    query = _req_str(arguments, "query")
    limit = _opt_int(arguments, "limit", DEFAULT_SEARCH_LIMIT, 1, 200)
    kind = _parse_kind_arg(arguments.get("kind"))
    include_tests = _opt_bool(arguments, "include_tests", False)

    store, resolved_root = handlers.open_store()
    stale_warn = staleness_warning(store.conn, resolved_root)
    try:
        payload = search_code(
            store.conn,
            query,
            limit=limit,
            kind=kind,
            include_tests=include_tests,
        )
    except ValueError as exc:
        raise McpToolError(str(exc)) from exc
    except RuntimeError as exc:
        raise QueryError(str(exc)) from exc

    out: dict[str, Any] = {"found": bool(payload["results"]), **payload}
    if stale_warn is not None:
        out["staleness_warning"] = stale_warn
    return out
