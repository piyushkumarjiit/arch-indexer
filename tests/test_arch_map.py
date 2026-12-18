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

    edges: list[dict[str, Any]] = [
        {
            "source": "mod:api",
            "target": "ds:postgres",
            "kind": "writes",
            "file": "src/api/orders.py",
        },
        {"source": "mod:api", "target": "ext:stripe", "kind": "calls", "file": "src/api/orders.py"},
        {"source": "mod:util", "target": "mod:api", "kind": "calls", "file": "src/util/strings.py"},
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
        "repo": "demo-repo",
        "commit": stale_commit or "abc123456789",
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
