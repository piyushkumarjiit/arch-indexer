# SPDX-License-Identifier: BUSL-1.1
"""Tests for local stdio MCP server and CLI wiring (P3-07)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from arch_indexer.cli import build_parser
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import McpStdioServer, ReadOnlyMcpHandlers, serve_stdio


def _sym(fq: str, name: str, kind: str, fp: str, ln: int, sha: str) -> dict[str, object]:
    return {
        "fqname": fq,
        "name": name,
        "kind": kind,
        "file_path": fp,
        "start_line": ln,
        "end_line": ln + 8,
        "start_col": 0,
        "end_col": 1,
        "body_sha256": sha,
    }


def _file(fp: str, mod: str, sha: str) -> dict[str, object]:
    return {
        "path": fp,
        "language": "python",
        "module": mod,
        "tier": "scip",
        "line_count": 30,
        "sha256": sha,
    }


def _seed_repo(tmp_path: Path, *, docs_dir: str = "docs") -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                _file("src/api/orders.py", "api", "f1"),
                _file("src/svc/order_svc.py", "svc", "f2"),
                _file("src/repo/order_repo.py", "repo", "f3"),
            ]
        )
        store.insert_symbols(
            [
                _sym(
                    "app.api.orders.create_order",
                    "create_order",
                    "function",
                    "src/api/orders.py",
                    10,
                    "s1",
                ),
                _sym(
                    "app.svc.OrderService.process",
                    "process",
                    "method",
                    "src/svc/order_svc.py",
                    12,
                    "s2",
                ),
                _sym(
                    "app.repo.OrderRepo.save", "save", "method", "src/repo/order_repo.py", 8, "s3"
                ),
            ]
        )
        store.replace_call_edges(
            [
                {
                    "caller_fqname": "app.api.orders.create_order",
                    "callee_fqname": "app.svc.OrderService.process",
                    "file_path": "src/api/orders.py",
                    "line": 14,
                    "edge_kind": "call",
                },
                {
                    "caller_fqname": "app.svc.OrderService.process",
                    "callee_fqname": "app.repo.OrderRepo.save",
                    "file_path": "src/svc/order_svc.py",
                    "line": 16,
                    "edge_kind": "call",
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "id": "ep:POST:/api/orders",
                    "kind": "http",
                    "method": "POST",
                    "route_or_trigger": "/api/orders",
                    "symbol_fqname": "app.api.orders.create_order",
                    "file_path": "src/api/orders.py",
                    "line": 9,
                    "name": "create_order",
                }
            ]
        )
    finally:
        store.close()

    docs_path = repo / docs_dir
    docs_path.mkdir(parents=True, exist_ok=True)
    graph_payload = {
        "schema_version": 1,
        "modules": [
            {"id": "mod:api", "name": "api", "files": ["src/api/orders.py"]},
            {"id": "mod:svc", "name": "svc", "files": ["src/svc/order_svc.py"]},
            {"id": "mod:repo", "name": "repo", "files": ["src/repo/order_repo.py"]},
        ],
        "nodes": [
            {
                "id": "ep:POST:/api/orders",
                "type": "entrypoint",
                "label": "POST /api/orders",
                "module": "api",
                "metadata": {"kind": "http", "method": "POST", "path": "/api/orders"},
            },
            {"id": "ds:postgres", "type": "datastore", "label": "postgres", "module": "repo"},
        ],
        "edges": [
            {
                "source": "ep:POST:/api/orders",
                "target": "ds:postgres",
                "kind": "writes",
                "file": "src/repo/order_repo.py",
                "line": 8,
            }
        ],
    }
    (docs_path / "graph.json").write_text(json.dumps(graph_payload), encoding="utf-8")
    return repo, cache_dir


def _run_frames(
    repo: Path,
    frames: list[str | dict[str, Any]],
    *,
    cache_dir: Path | None = None,
    docs_dir: str = "docs",
) -> list[dict[str, Any]]:
    raw_lines = [f if isinstance(f, str) else json.dumps(f) for f in frames]
    stdin = io.StringIO("\n".join(raw_lines) + "\n")
    stdout = io.StringIO()
    rc = serve_stdio(
        repo,
        cache_dir=cache_dir,
        docs_dir=docs_dir,
        stdin=stdin,
        stdout=stdout,
    )
    assert rc == 0
    return [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]


def test_stdio_initialize_tools_list_and_calls(tmp_path: Path) -> None:
    repo, cache_dir = _seed_repo(tmp_path, docs_dir="custom_docs")
    responses = _run_frames(
        repo,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "reach",
                    "arguments": {"target": "app.repo.OrderRepo.save", "direction": "backward"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "flow_trace",
                    "arguments": {"route_or_symbol": "POST /api/orders"},
                },
            },
        ],
        cache_dir=cache_dir,
        docs_dir="custom_docs",
    )

    assert [r["id"] for r in responses] == [1, 2, 3, 4, 5]
    assert responses[0]["result"]["serverInfo"]["name"] == "arch-indexer"
    assert "tools" in responses[0]["result"]["capabilities"]
    assert responses[1]["result"] == {}

    tool_names = [t["name"] for t in responses[2]["result"]["tools"]]
    assert tool_names == [
        "def",
        "refs",
        "reach",
        "blast_radius",
        "flow_trace",
        "architecture_violations",
        "dead_routes",
        "entrypoints",
        "file_symbols",
        "module_summary",
        "units",
        "coverage",
        "arch_map",
        "api_inventory",
        "search_code",
    ]

    reach_res = responses[3]["result"]
    assert reach_res["isError"] is False
    reach_payload = json.loads(reach_res["content"][0]["text"])
    assert reach_payload["found"] is True
    assert any(n["fqname"] == "app.api.orders.create_order" for n in reach_payload["nodes"])

    flow_res = responses[4]["result"]
    assert flow_res["isError"] is False
    flow_payload = json.loads(flow_res["content"][0]["text"])
    assert flow_payload["found"] is True
    assert flow_payload["target"] == "POST /api/orders"


def test_stdio_jsonrpc_error_codes_and_query_error(tmp_path: Path) -> None:
    repo, cache_dir = _seed_repo(tmp_path)
    responses = _run_frames(
        repo,
        [
            "{not valid json",
            "[1, 2, 3]",
            {"jsonrpc": "1.0", "id": 10, "method": "ping"},
            {"jsonrpc": "2.0", "id": 11, "method": "unknown/method"},
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "no_such_tool", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "def", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {"arguments": {}},
            },
        ],
        cache_dir=cache_dir,
    )

    assert responses[0]["error"]["code"] == -32700
    assert responses[1]["error"]["code"] == -32600
    assert responses[2]["error"]["code"] == -32600
    assert responses[3]["error"]["code"] == -32601
    assert responses[4]["error"]["code"] == -32601
    assert responses[5]["error"]["code"] == -32602
    assert responses[6]["error"]["code"] == -32602

    # Missing index.db raises QueryError -> MCP tool result with isError=True.
    empty_repo = tmp_path / "empty_repo"
    empty_repo.mkdir()
    missing_res = _run_frames(
        empty_repo,
        [
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {"name": "def", "arguments": {"symbol": "anything"}},
            }
        ],
        cache_dir=tmp_path / "empty_cache",
    )
    assert missing_res[0]["result"]["isError"] is True
    err_payload = json.loads(missing_res[0]["result"]["content"][0]["text"])
    assert "error" in err_payload


def test_stdio_closes_handlers_and_cli_subprocess_smoke(tmp_path: Path) -> None:
    repo, cache_dir = _seed_repo(tmp_path)

    args = build_parser().parse_args(
        ["mcp", "--repo", str(repo), "--cache-dir", str(cache_dir), "--docs-dir", "docs"]
    )
    assert args.command == "mcp"
    assert args.repo == str(repo)
    assert args.cache_dir == str(cache_dir)
    assert args.docs_dir == "docs"

    # Verify McpStdioServer.serve handles blank lines cleanly.
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        out = io.StringIO()
        McpStdioServer(handlers).serve(io.StringIO("\n   \n"), out)
        assert out.getvalue() == ""
    finally:
        handlers.close()

    # Subprocess smoke test via python -m arch_indexer.cli mcp.
    frames = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "reach",
                        "arguments": {"target": "app.svc.OrderService.process"},
                    },
                }
            ),
        ]
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arch_indexer.cli",
            "mcp",
            "--repo",
            str(repo),
            "--cache-dir",
            str(cache_dir),
        ],
        input=frames + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert [r["id"] for r in lines] == [1, 2, 3]
    assert len(lines[1]["result"]["tools"]) == 15
    assert lines[2]["result"]["isError"] is False
