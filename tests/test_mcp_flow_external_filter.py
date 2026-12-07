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


def test_flow_trace_bfs_limit_not_starved_by_externals(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    repo.mkdir()
    cache.mkdir()
    docs.mkdir()
    (repo / "app.py").write_text("def main():\n    return 1\n")
    (repo / "z_service.py").write_text(
        "def handle():\n    return leaf()\n\ndef leaf():\n    return 2\n"
    )

    store = IndexStore(cache / "repos" / get_repo_cache_id(repo) / "index.db")
    store.insert_files(
        [
            {
                "path": "app.py",
                "language": "python",
                "sha256": "a1",
                "line_count": 2,
                "module": "app",
                "tier": "tree-sitter",
            },
            {
                "path": "z_service.py",
                "language": "python",
                "sha256": "z1",
                "line_count": 5,
                "module": "z_service",
                "tier": "tree-sitter",
            },
        ]
    )
    store.insert_symbols(
        [
            {
                "fqname": "app.main",
                "name": "main",
                "kind": "function",
                "file_path": "app.py",
                "start_line": 1,
                "end_line": 2,
                "body_sha256": "s1",
            },
            {
                "fqname": "z_service.handle",
                "name": "handle",
                "kind": "function",
                "file_path": "z_service.py",
                "start_line": 1,
                "end_line": 2,
                "body_sha256": "s2",
            },
            {
                "fqname": "z_service.leaf",
                "name": "leaf",
                "kind": "function",
                "file_path": "z_service.py",
                "start_line": 4,
                "end_line": 5,
                "body_sha256": "s3",
            },
        ]
    )
    store.insert_entrypoints(
        [
            {
                "kind": "http",
                "name": "main",
                "method": "GET",
                "route_or_trigger": "/run",
                "file_path": "app.py",
                "line": 1,
                "symbol_fqname": "app.main",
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
                "line": 1,
                "edge_kind": "call",
            }
            for c, t, fp in [
                ("app.main", "abs", "app.py"),
                ("app.main", "all", "app.py"),
                ("app.main", "any", "app.py"),
                ("app.main", "bool", "app.py"),
                ("app.main", "z_service.handle", "app.py"),
                ("z_service.handle", "z_service.leaf", "z_service.py"),
            ]
        ]
    )
    store.close()
    (docs / "graph.json").write_text(json.dumps({"nodes": [], "edges": []}))

    handlers = ReadOnlyMcpHandlers(repo_path=repo, cache_dir=cache, docs_dir=docs)
    for target in ("GET /run", "app.main"):
        res = handle_flow_trace(handlers, {"route_or_symbol": target, "limit": 5})
        assert {s["fqname"] for s in res["services"]} == {
            "app.main",
            "z_service.handle",
            "z_service.leaf",
        }


def test_flow_trace_symbol_mode_keeps_synthetic_entrypoint_caller(tmp_path: Path) -> None:
    """A ``__main__`` block entrypoint has no ``symbols`` row but is in-repo.

    Oracle: the entrypoint is indexed in ``entrypoints`` and calls ``app.entry``, so a
    default (external-filtered) symbol trace of ``app.entry`` must still report it upstream,
    exactly as ``include_external=True`` does. Pruning it as an unresolved builtin is wrong.
    """
    repo, cache, docs = _build_fixture(tmp_path)
    store = IndexStore(cache / "repos" / get_repo_cache_id(repo) / "index.db")
    store.insert_entrypoints(
        [
            {
                "kind": "main",
                "name": "__main__",
                "method": None,
                "route_or_trigger": '__name__ == "__main__"',
                "file_path": "app.py",
                "line": 7,
                "symbol_fqname": "app.__main__",
                "auth_symbols_json": "[]",
            }
        ]
    )
    store.conn.execute(
        "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
        "VALUES (?, ?, ?, ?, ?)",
        ("app.__main__", "app.helper", "app.py", 8, "call"),
    )
    store.conn.commit()
    store.close()
    handlers = ReadOnlyMcpHandlers(repo_path=repo, cache_dir=cache, docs_dir=docs)

    res = handle_flow_trace(handlers, {"route_or_symbol": "app.helper"})
    ep_fqs = {ep["symbol_fqname"] for ep in res["entrypoints"]}
    assert "app.__main__" in ep_fqs
    assert any(
        e.get("caller") == "app.__main__" and e.get("callee") == "app.helper" for e in res["edges"]
    )
    svc_fqs = {s["fqname"] for s in res["services"]}
    assert not ({"len", "print", "json.dumps"} & svc_fqs)


def test_flow_trace_default_keeps_module_level_caller(tmp_path: Path) -> None:
    """Module-level code (``mod.<module>``) calling an in-repo symbol is an in-repo caller.

    Oracle: ``script.py`` contains a top-level ``helper()`` call site, so the indexed edge
    ``app.script.<module> -> app.helper`` describes real repository code. The builtin-noise
    filter only targets unresolved external callees; it must not drop this upstream caller
    (which has neither a ``symbols`` nor an ``entrypoints`` row) from the default trace.
    """
    repo, cache, docs = _build_fixture(tmp_path)
    (repo / "script.py").write_text("from app import helper\n\nhelper()\n")
    store = IndexStore(cache / "repos" / get_repo_cache_id(repo) / "index.db")
    store.conn.execute(
        "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line, edge_kind) "
        "VALUES (?, ?, ?, ?, ?)",
        ("app.script.<module>", "app.helper", "script.py", 3, "call"),
    )
    store.conn.commit()
    store.close()
    handlers = ReadOnlyMcpHandlers(repo_path=repo, cache_dir=cache, docs_dir=docs)

    res = handle_flow_trace(handlers, {"route_or_symbol": "app.helper"})
    svc = {s["fqname"]: s["depth"] for s in res["services"]}
    assert svc.get("app.script.<module>") == -1
    assert any(
        e.get("caller") == "app.script.<module>" and e.get("callee") == "app.helper"
        for e in res["edges"]
    )
    # Forward builtin callees of the seed are still filtered.
    assert not ({"len", "print", "json.dumps"} & set(svc))
