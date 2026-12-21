# SPDX-License-Identifier: FSL-1.1-ALv2
"""Read-only Runtime MCP handlers over locally recorded secret-masked OTLP spans."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from arch_indexer.runtime.collector import RuntimeSpanStore, runtime_db_path

if TYPE_CHECKING:
    from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers

RUNTIME_SPANS_SCHEMA: dict[str, Any] = {
    "name": "runtime_spans",
    "description": "Query locally recorded, secret-masked OTLP runtime spans (read-only).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "trace_id": {"type": "string"},
            "service": {"type": "string"},
            "name": {"type": "string"},
            "status": {"type": "string", "enum": ["UNSET", "OK", "ERROR"]},
            "has_exception": {"type": "boolean"},
            "limit": {"type": "integer", "default": 50},
        },
    },
}

RUNTIME_SUMMARY_SCHEMA: dict[str, Any] = {
    "name": "runtime_summary",
    "description": "Summarize locally recorded, secret-masked OTLP runtime traces (read-only).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "service": {"type": "string"},
            "limit": {"type": "integer", "default": 20},
        },
    },
}

RUNTIME_TOOL_SCHEMAS: tuple[dict[str, Any], ...] = (RUNTIME_SPANS_SCHEMA, RUNTIME_SUMMARY_SCHEMA)


def _opt_str(args: Mapping[str, Any], key: str) -> str | None:
    from arch_indexer.mcp.handlers import McpToolError

    val = args.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise McpToolError(f"argument '{key}' must be a string")
    return val.strip() or None


def _open_ro_store(handlers: ReadOnlyMcpHandlers) -> RuntimeSpanStore | None:
    from arch_indexer.mcp.handlers import McpToolError

    if not runtime_db_path(handlers.repo_path, handlers.cache_dir).is_file():
        return None
    try:
        return RuntimeSpanStore(handlers.repo_path, cache_dir=handlers.cache_dir, read_only=True)
    except sqlite3.DatabaseError as exc:
        raise McpToolError(f"runtime store unreadable: {exc}") from exc


def handle_runtime_spans(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Query recorded runtime spans in read-only mode."""
    from arch_indexer.mcp.handlers import McpToolError, _opt_int

    trace_id = _opt_str(arguments, "trace_id")
    service = _opt_str(arguments, "service")
    name = _opt_str(arguments, "name")
    status = _opt_str(arguments, "status")
    if status is not None and status not in ("UNSET", "OK", "ERROR"):
        raise McpToolError("argument 'status' must be one of: UNSET, OK, ERROR")
    has_exc = arguments.get("has_exception")
    if has_exc is not None and not isinstance(has_exc, bool):
        raise McpToolError("argument 'has_exception' must be a boolean")
    limit = _opt_int(arguments, "limit", 50, 1, 500)

    store = _open_ro_store(handlers)
    if store is None:
        return {"available": False, "total": 0, "returned": 0, "spans": []}
    try:
        total, spans = store.query_spans(
            trace_id=trace_id,
            service=service,
            name=name,
            status=status,
            has_exception=has_exc,
            limit=limit,
        )
        return {"available": True, "total": total, "returned": len(spans), "spans": spans}
    except sqlite3.DatabaseError as exc:
        raise McpToolError(f"runtime store unreadable: {exc}") from exc
    finally:
        store.close()


def handle_runtime_summary(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Summarize recorded runtime spans in read-only mode."""
    from arch_indexer.mcp.handlers import McpToolError, _opt_int

    service = _opt_str(arguments, "service")
    limit = _opt_int(arguments, "limit", 20, 1, 200)
    store = _open_ro_store(handlers)
    if store is None:
        return {
            "available": False,
            "span_count": 0,
            "trace_count": 0,
            "error_count": 0,
            "services": [],
            "top_spans": [],
            "recent_exceptions": [],
        }
    try:
        return store.summarize(service=service, limit=limit)
    except sqlite3.DatabaseError as exc:
        raise McpToolError(f"runtime store unreadable: {exc}") from exc
    finally:
        store.close()
