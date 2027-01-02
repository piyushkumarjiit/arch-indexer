# SPDX-License-Identifier: BUSL-1.1
"""Tests for MCP CLI query parity tools."""

from __future__ import annotations

import io
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import McpToolError, ReadOnlyMcpHandlers, serve_stdio


def _sym(fq: str, name: str, kind: str, fp: str, ln: int, sha: str) -> dict[str, object]:
    return {
        "fqname": fq,
        "name": name,
        "kind": kind,
        "file_path": fp,
        "start_line": ln,
        "end_line": ln + 10,
        "start_col": 0,
        "end_col": 1,
        "body_sha256": sha,
    }


def _file(fp: str, mod: str, sha: str, *, tier: str = "scip") -> dict[str, object]:
    return {
        "path": fp,
        "language": "python",
        "module": mod,
        "tier": tier,
        "line_count": 40,
        "sha256": sha,
    }


def _seed_parity_repo(
    tmp_path: Path, *, write_graph: bool = True, docs_dir: str = "docs"
) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "src" / "jobs").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "api" / "orders.py").write_text("# orders\n", encoding="utf-8")
    (repo / "src" / "jobs" / "sync.py").write_text("# sync\n", encoding="utf-8")
    (repo / "tests" / "test_orders.py").write_text("# test\n", encoding="utf-8")

    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                _file("src/api/orders.py", "api", "f1", tier="scip"),
                _file("src/jobs/sync.py", "jobs", "f2", tier="tree-sitter"),
                _file("tests/test_orders.py", "tests", "f3", tier="scip"),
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
                    "app.api.orders.list_orders",
                    "list_orders",
                    "function",
                    "src/api/orders.py",
                    30,
                    "s2",
                ),
                _sym("app.jobs.sync.run_sync", "run_sync", "function", "src/jobs/sync.py", 5, "s3"),
                _sym(
                    "tests.test_orders.test_create",
                    "test_create",
                    "function",
                    "tests/test_orders.py",
                    4,
                    "s4",
                ),
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "create_order",
                    "method": "POST",
                    "route_or_trigger": "/api/orders",
                    "symbol_fqname": "app.api.orders.create_order",
                    "file_path": "src/api/orders.py",
                    "line": 9,
                    "auth_symbols_json": '["require_auth"]',
                    "confidence": "high",
                    "rule_id": "builtin:fastapi",
                },
                {
                    "kind": "http",
                    "name": "list_orders",
                    "method": "GET",
                    "route_or_trigger": "/api/orders",
                    "symbol_fqname": "app.api.orders.list_orders",
                    "file_path": "src/api/orders.py",
                    "line": 29,
                    "auth_symbols_json": "[]",
                    "confidence": "high",
                    "rule_id": "builtin:fastapi",
                },
                {
                    "kind": "job",
                    "name": "run_sync",
                    "method": None,
                    "route_or_trigger": "cron:0 * * * *",
                    "symbol_fqname": "app.jobs.sync.run_sync",
                    "file_path": "src/jobs/sync.py",
                    "line": 5,
                    "auth_symbols_json": "[]",
                    "confidence": "medium",
                    "rule_id": "builtin:routes.apscheduler",
                },
                {
                    "kind": "http",
                    "name": "test_create",
                    "method": "GET",
                    "route_or_trigger": "/test/orders",
                    "symbol_fqname": "tests.test_orders.test_create",
                    "file_path": "tests/test_orders.py",
                    "line": 4,
                    "auth_symbols_json": "[]",
                    "confidence": "low",
                    "rule_id": None,
                },
            ]
        )
        store.insert_unit_record(
            unit_id="py:api",
            language="python",
            tier="scip",
            files_count=2,
        )
        store.insert_unit_record(
            unit_id="py:jobs",
            language="python",
            tier="tree-sitter",
            files_count=1,
            fallback_reason="scip_missing",
            message="scip-python not found",
        )
    finally:
        store.close()

    if write_graph:
        docs_root = repo / docs_dir
        docs_root.mkdir(parents=True, exist_ok=True)
        graph = {
            "nodes": [],
            "edges": [],
            "coverage_diagnostics": [
                {
                    "unit_id": "py:jobs",
                    "framework": "celery",
                    "reason": "framework_detected_no_routes",
                    "severity": "warning",
                }
            ],
        }
        (docs_root / "graph.json").write_text(json.dumps(graph), encoding="utf-8")

    return repo, cache_dir


def _stdio_roundtrip(
    repo: Path, messages: list[dict[str, Any]], *, cache_dir: Path, docs_dir: str = "docs"
) -> list[dict[str, Any]]:
    stdin = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
    stdout = io.StringIO()
    exit_code = serve_stdio(
        repo,
        cache_dir=cache_dir,
        docs_dir=docs_dir,
        stdin=stdin,
        stdout=stdout,
    )
    assert exit_code == 0
    return [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]


def test_tools_list_includes_all_parity_schemas(tmp_path: Path) -> None:
    repo, cache_dir = _seed_parity_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        schemas = {s["name"]: s for s in handlers.tool_schemas()}
        assert {
            "entrypoints",
            "file_symbols",
            "module_summary",
            "units",
            "coverage",
            "search_code",
        } <= set(schemas)
        assert len(schemas) == 15
        assert schemas["entrypoints"]["inputSchema"]["required"] == []
        assert schemas["file_symbols"]["inputSchema"]["required"] == ["rel_path"]
        assert schemas["module_summary"]["inputSchema"]["required"] == ["module"]
        assert schemas["units"]["inputSchema"]["required"] == []
        assert schemas["coverage"]["inputSchema"]["required"] == []
        assert schemas["module_summary"]["inputSchema"]["properties"]["section"]["enum"] == [
            "summary",
            "files",
            "symbols",
            "entrypoints",
            "all",
        ]
    finally:
        handlers.close()


def test_entrypoints_filters_and_auth(tmp_path: Path) -> None:
    repo, cache_dir = _seed_parity_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        all_eps = handlers.dispatch("entrypoints", {})
        assert all_eps["found"] is True
        assert all_eps["total"] == 3
        assert all_eps["returned"] == 3

        by_mod = handlers.dispatch("entrypoints", {"module": "api", "kind": "http"})
        assert by_mod["total"] == 2
        post_ep = next(e for e in by_mod["entrypoints"] if e["method"] == "POST")
        assert post_ep["auth_symbols"] == ["require_auth"]
        assert post_ep["confidence"] == "high"
        assert post_ep["rule_id"] == "builtin:fastapi"
        assert post_ep["file_line"] == "src/api/orders.py:9"

        grepped = handlers.dispatch("entrypoints", {"grep": "SYNC", "limit": 1})
        assert grepped["total"] == 1
        assert grepped["returned"] == 1
        assert grepped["entrypoints"][0]["kind"] == "job"

        with_tests = handlers.dispatch("entrypoints", {"include_tests": True})
        assert with_tests["total"] == 4

        comma_filtered = handlers.dispatch("entrypoints", {"kind": "http, job"})
        assert comma_filtered["total"] == 3

        for bad_kind in ("", "   ", ",", " , "):
            with pytest.raises(McpToolError, match="kind"):
                handlers.dispatch("entrypoints", {"kind": bad_kind})
    finally:
        handlers.close()

    stdio_err = _stdio_roundtrip(
        repo,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "entrypoints", "arguments": {"kind": " , "}},
            }
        ],
        cache_dir=cache_dir,
    )
    assert stdio_err[0]["error"]["code"] == -32602


def test_file_symbols_found_and_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, cache_dir = _seed_parity_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("file_symbols", {"rel_path": "src/api/orders.py"})
        assert res["found"] is True
        assert res["file"]["module"] == "api"
        assert res["count"] == 2
        assert [s["name"] for s in res["symbols"]] == ["create_order", "list_orders"]
        assert res["symbols"][0]["file_line"] == "src/api/orders.py:10"

        monkeypatch.chdir(repo / "src")
        rebased = handlers.dispatch("file_symbols", {"rel_path": "api/orders.py"})
        assert rebased["found"] is True
        assert rebased["count"] == 2

        missing = handlers.dispatch("file_symbols", {"rel_path": "src/does_not_exist.py"})
        assert missing == {
            "found": False,
            "file": {"path": "src/does_not_exist.py"},
            "count": 0,
            "symbols": [],
        }
    finally:
        handlers.close()


def test_module_summary_sections_and_invalid_section(tmp_path: Path) -> None:
    repo, cache_dir = _seed_parity_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        summary = handlers.dispatch("module_summary", {"module": "api"})
        assert summary["found"] is True
        assert summary["section"] == "summary"
        assert summary["counts"] == {"files": 1, "symbols": 2, "entrypoints": 2}
        assert summary["symbols_by_kind"] == {"function": 2}

        for sec, expected_key in (
            ("files", "files"),
            ("symbols", "symbols"),
            ("entrypoints", "entrypoints"),
            ("all", "entrypoints"),
        ):
            out = handlers.dispatch(
                "module_summary", {"module": "api", "section": sec, "limit": 10}
            )
            assert out["found"] is True
            assert out["section"] == sec
            assert expected_key in out

        with pytest.raises(McpToolError, match="section"):
            handlers.dispatch("module_summary", {"module": "api", "section": "bogus"})
    finally:
        handlers.close()


def test_units_and_coverage_over_stdio(tmp_path: Path) -> None:
    repo, cache_dir = _seed_parity_repo(tmp_path, write_graph=True)
    responses = _stdio_roundtrip(
        repo,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "units", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "coverage", "arguments": {}},
            },
        ],
        cache_dir=cache_dir,
    )
    units_payload = json.loads(responses[0]["result"]["content"][0]["text"])
    assert units_payload["total"] == 2
    assert units_payload["tier1_units"] == 1
    assert units_payload["tier2_units"] == 1
    assert any(u["fallback_reason"] == "scip_missing" for u in units_payload["units"])

    cov_payload = json.loads(responses[1]["result"]["content"][0]["text"])
    assert cov_payload["found"] is True
    assert cov_payload["total"] == 1
    assert cov_payload["diagnostics"][0]["reason"] == "framework_detected_no_routes"

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        store, _ = handlers.open_store()
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            store.conn.execute("DELETE FROM units")
    finally:
        handlers.close()

    repo_no_graph, cache_no_graph = _seed_parity_repo(tmp_path / "no_graph", write_graph=False)
    no_graph_resp = _stdio_roundtrip(
        repo_no_graph,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "coverage", "arguments": {}},
            }
        ],
        cache_dir=cache_no_graph,
    )
    assert json.loads(no_graph_resp[0]["result"]["content"][0]["text"]) == {
        "found": False,
        "total": 0,
        "diagnostics": [],
    }


def test_parity_handlers_under_50ms_warm(tmp_path: Path) -> None:
    repo, cache_dir = _seed_parity_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        calls = [
            ("entrypoints", {"module": "api"}),
            ("file_symbols", {"rel_path": "src/api/orders.py"}),
            ("module_summary", {"module": "api"}),
            ("units", {}),
            ("coverage", {}),
        ]
        for name, args in calls:
            first = handlers.dispatch(name, args)
            t0 = time.perf_counter()
            second = handlers.dispatch(name, args)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert first == second
            assert elapsed_ms < 50.0, f"{name} took {elapsed_ms:.2f}ms"
    finally:
        handlers.close()
