# SPDX-License-Identifier: FSL-1.1-ALv2
"""Minimal stdlib JSON-RPC 2.0 stdio MCP server over ReadOnlyMcpHandlers."""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import IO, Any

from arch_indexer.core.config import DEFAULT_DOCS_DIR
from arch_indexer.core.version import __version__
from arch_indexer.mcp.handlers import (
    McpToolError,
    ReadOnlyMcpHandlers,
    UnknownToolError,
)
from arch_indexer.query import QueryError

JSONRPC_VERSION = "2.0"
MCP_PROTOCOL_VERSION = "2024-11-05"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _result_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": req_id,
        "result": result,
    }


class McpStdioServer:
    """Stateless newline-delimited JSON-RPC 2.0 stdio MCP server."""

    def __init__(
        self,
        handlers: ReadOnlyMcpHandlers,
        *,
        server_name: str = "arch-indexer",
        server_version: str = __version__,
    ) -> None:
        self.handlers = handlers
        self.server_name = server_name
        self.server_version = server_version

    def handle_message(self, raw_line: str) -> dict[str, Any] | None:
        """Process one JSON-RPC line; return a response dict or None for notifications."""
        try:
            payload = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return _error_response(None, PARSE_ERROR, f"Parse error: {exc.msg}")

        if not isinstance(payload, dict):
            return _error_response(None, INVALID_REQUEST, "Invalid Request: expected object")

        has_id = "id" in payload
        req_id = payload.get("id")
        if payload.get("jsonrpc") != JSONRPC_VERSION:
            return (
                _error_response(req_id, INVALID_REQUEST, "Invalid Request: jsonrpc must be '2.0'")
                if has_id
                else None
            )

        method = payload.get("method")
        if not isinstance(method, str) or not method:
            return (
                _error_response(
                    req_id, INVALID_REQUEST, "Invalid Request: method must be a non-empty string"
                )
                if has_id
                else None
            )

        params = payload.get("params")
        if not has_id:
            # JSON-RPC 2.0 notifications (e.g. notifications/initialized) receive no response.
            return None

        if params is not None and not isinstance(params, Mapping):
            return _error_response(req_id, INVALID_PARAMS, "Invalid params: expected object")
        params_map: Mapping[str, Any] = params if params is not None else {}

        try:
            result = self._dispatch_method(method, params_map)
        except UnknownToolError as exc:
            return _error_response(req_id, METHOD_NOT_FOUND, str(exc))
        except McpToolError as exc:
            return _error_response(req_id, INVALID_PARAMS, str(exc))
        except QueryError as exc:
            return _result_response(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps({"error": str(exc)}, ensure_ascii=False),
                        }
                    ],
                    "isError": True,
                },
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            return _error_response(req_id, INTERNAL_ERROR, f"Internal error: {exc}")

        return _result_response(req_id, result)

    def _dispatch_method(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        if method == "initialize":
            return {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": self.server_name,
                    "version": self.server_version,
                },
                "instructions": (
                    "arch-indexer answers architecture questions from a static index. "
                    "For route/auth inventory tasks, start with api_inventory (compact, inline). "
                    "To find which HTTP endpoints reach a function, call "
                    'reach(target=<symbol>, direction="backward") before reading code.'
                ),
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": self.handlers.tool_schemas()}
        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name.strip():
                raise McpToolError("tools/call requires a non-empty string 'name'")
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, Mapping):
                raise McpToolError("tools/call 'arguments' must be an object")
            data = self.handlers.dispatch(tool_name.strip(), arguments)
            if (
                isinstance(data, Mapping)
                and data.get("format") == "compact"
                and isinstance(data.get("text"), str)
            ):
                text_out = data["text"]
            else:
                text_out = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
            return {
                "content": [
                    {
                        "type": "text",
                        "text": text_out,
                    }
                ],
                "isError": False,
            }
        raise UnknownToolError(f"unknown method: {method}")

    def serve(self, stdin: IO[str], stdout: IO[str]) -> int:
        """Read newline-delimited JSON-RPC messages until EOF, writing responses to stdout."""
        for line in stdin:
            stripped = line.strip()
            if not stripped:
                continue
            response = self.handle_message(stripped)
            if response is not None:
                stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                stdout.flush()
        return 0


def serve_stdio(
    repo_path: Path | str,
    *,
    cache_dir: Path | str | None = None,
    docs_dir: str = DEFAULT_DOCS_DIR,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
) -> int:
    """Serve ReadOnlyMcpHandlers over newline-delimited JSON-RPC 2.0 stdio."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    resolved_cache = Path(cache_dir) if cache_dir is not None else None
    handlers = ReadOnlyMcpHandlers(
        Path(repo_path),
        cache_dir=resolved_cache,
        docs_dir=docs_dir,
        default_format="compact",
    )
    server = McpStdioServer(handlers)
    try:
        return server.serve(in_stream, out_stream)
    finally:
        handlers.close()
