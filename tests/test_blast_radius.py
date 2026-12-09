# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shared blast_radius extraction and multi-seed computation."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.blast_radius import (
    DEFAULT_MAX_SEEDS,
    compute_blast_radius,
    compute_single_target_blast_radius,
)
from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers


def _sym(fq: str, name: str, fp: str, ln: int) -> dict[str, object]:
    return {
        "fqname": fq,
        "name": name,
        "kind": "function",
        "file_path": fp,
        "start_line": ln,
        "end_line": ln + 5,
        "start_col": 0,
        "end_col": 1,
        "body_sha256": f"sha-{fq}",
    }


def _file(fp: str, mod: str) -> dict[str, object]:
    return {
        "path": fp,
        "language": "python",
        "module": mod,
        "tier": "tree_sitter",
        "line_count": 30,
        "sha256": f"fsha-{fp}",
    }


def _edge(caller: str, callee: str, fp: str, ln: int) -> dict[str, object]:
    return {
        "caller_fqname": caller,
        "callee_fqname": callee,
        "file_path": fp,
        "line": ln,
        "edge_kind": "call",
    }


def _seed_repo(tmp_path: Path) -> tuple[Path, Path, IndexStore, dict[str, object]]:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    (repo / "docs").mkdir(parents=True)
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    store.insert_files(
        [
            _file("src/api.py", "mod:api"),
            _file("src/svc.py", "mod:svc"),
            _file("src/repo.py", "mod:repo"),
        ]
    )
    store.insert_symbols(
        [
            _sym("app.api.create_order", "create_order", "src/api.py", 10),
            _sym("app.svc.process", "process", "src/svc.py", 10),
            _sym("app.repo.save", "save", "src/repo.py", 10),
            _sym("app.repo.audit", "audit", "src/repo.py", 30),
        ]
    )
    store.replace_call_edges(
        [
            _edge("app.api.create_order", "app.svc.process", "src/api.py", 12),
            _edge("app.svc.process", "app.repo.save", "src/svc.py", 15),
            _edge("app.api.create_order", "app.repo.audit", "src/api.py", 14),
        ]
    )
    store.insert_entrypoints(
        [
            {
                "kind": "http",
                "method": "POST",
                "route_or_trigger": "/orders",
                "symbol_fqname": "app.api.create_order",
                "file_path": "src/api.py",
                "line": 10,
                "name": "create_order",
            }
        ]
    )
    graph: dict[str, object] = {
        "schema_version": "1.2",
        "files": [
            {"path": "src/api.py", "module_id": "mod:api"},
            {"path": "src/svc.py", "module_id": "mod:svc"},
            {"path": "src/repo.py", "module_id": "mod:repo"},
        ],
        "data_stores": [{"id": "ds:postgres", "kind": "postgres", "name": "postgres"}],
        "external_sinks": [],
        "unlinked_external_sinks": [],
        "resources": [],
        "sidecars": [],
        "nodes": [
            {
                "id": "ep:POST:/orders",
                "symbol": "app.api.create_order",
                "file": "src/api.py",
                "line": 10,
            },
            {"id": "sym:repo.save", "symbol": "app.repo.save", "file": "src/repo.py", "line": 10},
            {"id": "sym:repo.audit", "symbol": "app.repo.audit", "file": "src/repo.py", "line": 30},
        ],
        "edges": [
            {
                "source": "sym:repo.save",
                "target": "ds:postgres",
                "kind": "db_write",
                "file": "src/repo.py",
            },
            {
                "source": "sym:repo.audit",
                "target": "ds:postgres",
                "kind": "db_write",
                "file": "src/repo.py",
            },
        ],
    }
    (repo / "docs" / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    return repo, cache_dir, store, graph


def test_blast_radius_mcp_parity(tmp_path: Path) -> None:
    repo, cache_dir, store, graph = _seed_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    expected = {
        "app.repo.save": {
            "found": True,
            "kind": "symbol",
            "seeds": ["app.repo.save"],
            "symbols": ["app.repo.save", "app.svc.process", "app.api.create_order"],
            "entrypoints": ["/orders"],
            "modules": ["mod:api", "mod:repo", "mod:svc"],
            "boundaries": ["ds:postgres"],
        },
        "src/repo.py": {
            "found": True,
            "kind": "file",
            "seeds": ["app.repo.save", "app.repo.audit"],
            "symbols": [
                "app.repo.audit",
                "app.repo.save",
                "app.api.create_order",
                "app.svc.process",
            ],
            "entrypoints": ["/orders"],
            "modules": ["mod:api", "mod:repo", "mod:svc"],
            "boundaries": ["ds:postgres"],
        },
        "app.missing.symbol": {
            "found": False,
            "kind": "unknown",
            "seeds": None,
            "symbols": [],
            "entrypoints": [],
            "modules": [],
            "boundaries": [],
        },
    }
    try:
        for target, exp in expected.items():
            mcp_res = handlers.dispatch("blast_radius", {"file_or_symbol": target})
            direct_res = compute_single_target_blast_radius(store.conn, graph, target)
            assert direct_res == mcp_res
            assert mcp_res["target"] == target
            assert mcp_res["found"] is exp["found"]
            assert mcp_res["kind"] == exp["kind"]
            assert mcp_res.get("seeds") == exp["seeds"]
            assert [s["fqname"] for s in mcp_res["impacted_symbols"]] == exp["symbols"]
            assert [e["route_or_trigger"] for e in mcp_res["impacted_entrypoints"]] == exp[
                "entrypoints"
            ]
            assert mcp_res["impacted_modules"] == exp["modules"]
            assert [b["id"] for b in mcp_res["impacted_boundaries"]] == exp["boundaries"]
    finally:
        handlers.close()
        store.close()


def test_blast_radius_multi_seed_union_and_min_depth(tmp_path: Path) -> None:
    _, _, store, graph = _seed_repo(tmp_path)
    try:
        # app.repo.save is depth 2 from app.api.create_order; app.repo.audit is depth 1.
        res = compute_blast_radius(
            store.conn,
            graph,
            seed_symbols=["app.repo.save", "app.repo.audit"],
            seed_files=["src/repo.py"],
        )
        assert res["truncated"] is False
        assert res["seeds"] == ["app.repo.save", "app.repo.audit"]
        assert [ep["route_or_trigger"] for ep in res["impacted_entrypoints"]] == ["/orders"]
        assert res["impacted_entrypoints"][0]["min_depth"] == 1
        assert res["impacted_modules"] == ["mod:api", "mod:repo", "mod:svc"]
        assert [b["id"] for b in res["impacted_boundaries"]] == ["ds:postgres"]
    finally:
        store.close()


def test_blast_radius_seed_cap_sets_truncated(tmp_path: Path) -> None:
    _, _, store, graph = _seed_repo(tmp_path)
    try:
        many_seeds = [f"app.sym_{i}" for i in range(DEFAULT_MAX_SEEDS + 5)]
        res = compute_blast_radius(store.conn, graph, seed_symbols=many_seeds, seed_files=[])
        assert res["truncated"] is True
        assert len(res["seeds"]) == DEFAULT_MAX_SEEDS
    finally:
        store.close()
