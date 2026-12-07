# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for filtering unresolved builtin/external callees in MCP flow_trace."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.mcp.flow_handler import handle_flow_trace
from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers
from arch_indexer.store import IndexStore


def _build_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    repo.mkdir()
    cache.mkdir()
    docs.mkdir()
    (repo / "app.py").write_text(
        "def entry():\n    return helper()\n\ndef helper():\n    return len([])\n"
    )

    store = IndexStore(cache / "repos" / get_repo_cache_id(repo) / "index.db")
    store.insert_files(
        [
            {
                "path": "app.py",
                "language": "python",
                "sha256": "a1",
                "line_count": 5,
                "module": "app",
                "tier": "tree-sitter",
            }
        ]
    )
    store.insert_symbols(
        [
            {
                "fqname": "app.entry",
                "name": "entry",
                "kind": "function",
                "file_path": "app.py",
                "start_line": 1,
                "end_line": 2,
                "body_sha256": "s1",
            },
            {
                "fqname": "app.helper",
                "name": "helper",
                "kind": "function",
                "file_path": "app.py",
                "start_line": 4,
                "end_line": 5,
                "body_sha256": "s2",
            },
        ]
    )
    store.insert_entrypoints(
        [
            {
                "kind": "cli",
                "name": "entry",
                "method": None,
                "route_or_trigger": "main",
                "file_path": "app.py",
                "line": 1,
                "symbol_fqname": "app.entry",
                "auth_symbols_json": "[]",
            }
        ]
    )
    store.replace_call_edges(
        [
            {
                "caller_fqname": c,
                "callee_fqname": t,
                "file_path": fp,
                "line": ln,
                "edge_kind": ek,
            }
            for c, t, fp, ln, ek in [
                ("app.entry", "app.helper", "app.py", 2, "call"),
                ("app.helper", "len", "app.py", 5, "call"),
                ("app.helper", "print", "app.py", 5, "call"),
                ("app.helper", "json.dumps", "app.py", 5, "call"),
                ("app.helper", "ds:orders", "app.py", 5, "call"),
            ]
        ]
    )
    store.close()
    (docs / "graph.json").write_text(json.dumps({"nodes": [], "edges": []}))
    return repo, cache, docs


def test_flow_trace_filters_unresolved_builtins_by_default(tmp_path: Path) -> None:
    repo, cache, docs = _build_fixture(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo_path=repo, cache_dir=cache, docs_dir=docs)

    filtered = handle_flow_trace(handlers, {"route_or_symbol": "app.entry"})
    svc_fqs = {s["fqname"] for s in filtered["services"]}
    assert svc_fqs == {"app.entry", "app.helper"}
    assert {b["id"] for b in filtered["boundaries"]} == {"ds:orders"}
    edge_callees = {e["callee"] for e in filtered["edges"] if "callee" in e}
    assert edge_callees == {"app.helper", "ds:orders"}

    unfiltered = handle_flow_trace(
        handlers, {"route_or_symbol": "app.entry", "include_external": True}
    )
    all_fqs = {s["fqname"] for s in unfiltered["services"]}
    assert {"len", "print", "json.dumps"} <= all_fqs
