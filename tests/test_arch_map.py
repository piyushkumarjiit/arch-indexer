# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for deterministic token-budgeted arch_map (CLI and MCP)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from arch_indexer.cli import main as cli_main
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers


def _sym(fq: str, name: str, fp: str, ln: int, sha: str) -> dict[str, object]:
    return {
        "fqname": fq,
        "name": name,
        "kind": "function",
        "file_path": fp,
        "start_line": ln,
        "end_line": ln + 5,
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
        "line_count": 30,
        "sha256": sha,
    }


def _seed_arch_map_repo(
    tmp_path: Path,
    *,
    num_extra_modules: int = 8,
    stale_commit: str | None = None,
    with_coverage_warning: bool = False,
) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "src" / "util").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "api" / "orders.py").write_text("# orders\n", encoding="utf-8")
    (repo / "src" / "util" / "strings.py").write_text("# strings\n", encoding="utf-8")
    (repo / "tests" / "test_orders.py").write_text("# test\n", encoding="utf-8")

    files: list[dict[str, object]] = [
        _file("src/api/orders.py", "api", "f1", tier="scip"),
        _file("src/util/strings.py", "util", "f2", tier="tree-sitter"),
        _file("tests/test_orders.py", "tests", "f3", tier="scip"),
    ]
    symbols: list[dict[str, object]] = [
        _sym("app.api.orders.create_order", "create_order", "src/api/orders.py", 10, "s1"),
        _sym("app.api.orders.list_orders", "list_orders", "src/api/orders.py", 25, "s2"),
        _sym("app.util.strings.slugify", "slugify", "src/util/strings.py", 4, "s3"),
        _sym("tests.test_orders.test_create", "test_create", "tests/test_orders.py", 3, "s4"),
    ]
    entrypoints: list[dict[str, object]] = [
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
            "line": 24,
            "auth_symbols_json": "[]",
            "confidence": "high",
            "rule_id": "builtin:fastapi",
        },
    ]

    nodes: list[dict[str, Any]] = [
        {
            "id": "ep:POST:/api/orders",
            "kind": "entrypoint",
            "label": "POST /api/orders",
            "module_id": "mod:api",
            "file": "src/api/orders.py",
            "line": 9,
        },
        {
            "id": "sym:app.api.orders.create_order",
            "kind": "service",
            "label": "create_order",
            "module_id": "mod:api",
            "file": "src/api/orders.py",
            "line": 10,
        },
        {
            "id": "sym:app.util.strings.slugify",
            "kind": "service",
            "label": "slugify",
            "module_id": "mod:util",
            "file": "src/util/strings.py",
            "line": 4,
        },
        {
            "id": "sym:tests.test_orders.test_create",
            "kind": "service",
            "label": "test_create",
            "module_id": "mod:tests",
            "file": "tests/test_orders.py",
            "line": 3,
        },
    ]

    edges: list[dict[str, Any]] = [
        {
            "source": "ep:POST:/api/orders",
            "target": "ds:postgres",
            "kind": "writes",
            "file": "src/api/orders.py",
        },
        {
            "source": "ep:POST:/api/orders",
            "target": "ext:stripe",
            "kind": "calls",
            "file": "src/api/orders.py",
        },
        {
            "source": "sym:app.util.strings.slugify",
            "target": "sym:app.api.orders.create_order",
            "kind": "calls",
            "file": "src/util/strings.py",
        },
        {
            "source": "sym:tests.test_orders.test_create",
            "target": "sym:app.api.orders.create_order",
            "kind": "calls",
            "file": "tests/test_orders.py",
        },
    ]

    for i in range(num_extra_modules):
        mod = f"svc_{i:02d}"
        fp = f"src/{mod}/handler.py"
        (repo / "src" / mod).mkdir(parents=True)
        (repo / fp).write_text("# handler\n", encoding="utf-8")
        files.append(_file(fp, mod, f"fx_{i}", tier="scip"))
        for j in range(3):
            fq = f"app.{mod}.fn_{j}"
            symbols.append(_sym(fq, f"fn_{j}", fp, 10 + j * 10, f"sx_{i}_{j}"))
        entrypoints.append(
            {
                "kind": "http",
                "name": f"ep_{i}",
                "method": "GET",
                "route_or_trigger": f"/v1/{mod}/items/{i}",
                "symbol_fqname": f"app.{mod}.fn_0",
                "file_path": fp,
                "line": 9,
                "auth_symbols_json": "[]",
                "confidence": "high",
                "rule_id": "builtin:fastapi",
            }
        )

    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(files)
        store.insert_symbols(symbols)
        store.insert_entrypoints(entrypoints)
        store.replace_call_edges(
            [
                {
                    "caller_fqname": "app.api.orders.create_order",
                    "callee_fqname": "app.util.strings.slugify",
                    "file_path": "src/api/orders.py",
                    "line": 12,
                }
            ]
        )
        if stale_commit is not None:
            store.set_meta("created_at_commit", stale_commit)
    finally:
        store.close()

    docs = repo / "docs"
    docs.mkdir(parents=True)
    graph: dict[str, Any] = {
        "repo_name": "demo-repo",
        "generated_at_commit": stale_commit or "abc123456789",
        "nodes": nodes,
        "edges": edges,
        "coverage_diagnostics": (
            [
                {
                    "unit_id": "py:root",
                    "reason": "framework_detected_no_routes",
                    "framework": "fastapi",
                }
            ]
            if with_coverage_warning
            else []
        ),
    }
    (docs / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    return repo, cache_dir


def test_arch_map_respects_hard_token_budget(tmp_path: Path) -> None:
    repo, cache_dir = _seed_arch_map_repo(tmp_path, num_extra_modules=15)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        tight = handlers.dispatch("arch_map", {"max_tokens": 250})
        mid = handlers.dispatch("arch_map", {"max_tokens": 600})
        wide = handlers.dispatch("arch_map", {"max_tokens": 2000})
    finally:
        handlers.close()

    assert tight["estimated_tokens"] <= 250
    assert tight["truncated"] is True
    assert tight["omitted_modules"] > 0

    assert mid["estimated_tokens"] <= 600
    assert wide["estimated_tokens"] <= 2000
    assert wide["truncated"] is False
    assert wide["omitted_modules"] == 0
    assert wide["omitted_entrypoints"] == 0


def test_arch_map_ranking_prioritizes_entrypoint_and_boundary_modules(tmp_path: Path) -> None:
    repo, cache_dir = _seed_arch_map_repo(tmp_path, num_extra_modules=0)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("arch_map", {"max_tokens": 2000})
    finally:
        handlers.close()

    text = res["map_text"]
    assert text.index("## api ") < text.index("## util ")
    assert "POST /api/orders [auth:require_auth]" in text
    assert "BOUNDARIES ds:postgres, ext:stripe" in text
    assert "repo=demo-repo commit=abc123456789 " in text
    assert res["summary"]["repo"] == "demo-repo"
    assert res["summary"]["commit"] == "abc123456789"
    assert "## api [score=33 files=1 eps=2 boundaries=2 in=1]" in text


def test_arch_map_resolves_real_build_graph_in_degree_and_metadata(tmp_path: Path) -> None:
    from arch_indexer.arch_map import build_arch_map
    from arch_indexer.graph import build_graph

    repo, cache_dir = _seed_arch_map_repo(tmp_path, num_extra_modules=0)
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"
    store = IndexStore(db_path)
    try:
        real_graph = build_graph(store, repo, include_tests=False)
        res = build_arch_map(store.conn, repo_root=repo, graph=real_graph, max_tokens=2000)
    finally:
        store.close()

    assert res["summary"]["repo"] == repo.name
    assert "## util [score=3 files=1 eps=0 boundaries=0 in=1]" in res["map_text"]


def test_arch_map_respects_include_tests_for_graph_edges(tmp_path: Path) -> None:
    repo, cache_dir = _seed_arch_map_repo(tmp_path, num_extra_modules=0)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        without_tests = handlers.dispatch("arch_map", {"max_tokens": 2000, "include_tests": False})
        with_tests = handlers.dispatch("arch_map", {"max_tokens": 2000, "include_tests": True})
    finally:
        handlers.close()

    assert "## api [score=33 files=1 eps=2 boundaries=2 in=1]" in without_tests["map_text"]
    assert "## api [score=35 files=1 eps=2 boundaries=2 in=2]" in with_tests["map_text"]


def test_arch_map_focus_filter_and_byte_determinism(tmp_path: Path) -> None:
    repo, cache_dir = _seed_arch_map_repo(tmp_path, num_extra_modules=4)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        r1 = handlers.dispatch("arch_map", {"max_tokens": 2000, "focus": "api"})
        r2 = handlers.dispatch("arch_map", {"max_tokens": 2000, "focus": "api"})
    finally:
        handlers.close()

    assert r1 == r2
    assert r1["map_text"].encode("utf-8") == r2["map_text"].encode("utf-8")
    assert "## api " in r1["map_text"]
    assert "## util " not in r1["map_text"]
    assert "## svc_00 " not in r1["map_text"]


def test_arch_map_surfaces_staleness_and_coverage_warnings(tmp_path: Path) -> None:
    repo, cache_dir = _seed_arch_map_repo(
        tmp_path, num_extra_modules=10, stale_commit="deadbeef0000", with_coverage_warning=True
    )
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Tester"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("arch_map", {"max_tokens": 250})
    finally:
        handlers.close()

    assert res["estimated_tokens"] <= 250
    assert res["staleness_warning"] is not None
    assert len(res["coverage_warnings"]) == 1
    assert "stale:" in res["map_text"]
    assert "framework_detected_no_routes" in res["map_text"]


def test_arch_map_cli_and_mcp_parity(tmp_path: Path, capsys: Any) -> None:
    repo, cache_dir = _seed_arch_map_repo(tmp_path, num_extra_modules=2)
    rc = cli_main(
        [
            "query",
            str(repo),
            "arch-map",
            "--max-tokens",
            "1000",
            "--cache-dir",
            str(cache_dir),
            "--json",
        ]
    )
    assert rc == 0
    cli_payload = json.loads(capsys.readouterr().out)

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        mcp_payload = handlers.dispatch("arch_map", {"max_tokens": 1000})
    finally:
        handlers.close()

    assert cli_payload == mcp_payload


def test_arch_map_mcp_format_compact_vs_json_and_budget(tmp_path: Path) -> None:
    repo, cache_dir = _seed_arch_map_repo(tmp_path, num_extra_modules=10)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        compact_wide = handlers.dispatch("arch_map", {"max_tokens": 4000, "format": "compact"})
        json_wide = handlers.dispatch("arch_map", {"max_tokens": 4000, "format": "json"})
        compact_tight = handlers.dispatch("arch_map", {"max_tokens": 300, "format": "compact"})
        json_tight = handlers.dispatch("arch_map", {"max_tokens": 300, "format": "json"})
    finally:
        handlers.close()

    assert compact_wide != json_wide
    assert "map_text" in compact_wide and "map" not in compact_wide
    assert "map" in json_wide and "map_text" not in json_wide
    assert isinstance(json_wide["map"], dict)
    assert json_wide["map"]["repo"] == "demo-repo"
    assert json_wide["map"]["modules"][0]["module_id"] == "api"
    assert json_wide["map"]["modules"][0]["in_degree"] == 1
    assert json_wide["estimated_tokens"] <= 4000
    assert json_wide["truncated"] is False

    assert compact_tight["estimated_tokens"] <= 300
    assert json_tight["estimated_tokens"] <= 300
    assert json_tight["truncated"] is True
    assert json_tight["omitted_modules"] > 0
    assert len(json_tight["map"]["modules"]) == json_tight["summary"]["included_modules"]
