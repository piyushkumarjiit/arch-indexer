# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for read-only MCP core query handlers (P3-06a)."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from arch_indexer.core.config import get_repo_cache_id
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp import ReadOnlyMcpHandlers, UnknownToolError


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


def _f(fp: str, mod: str, sha: str) -> dict[str, object]:
    return {
        "path": fp,
        "language": "python",
        "module": mod,
        "tier": "scip",
        "line_count": 40,
        "sha256": sha,
    }


def _ref(fq: str, fp: str, ln: int, kind: str, role: str) -> dict[str, object]:
    return {
        "symbol_fqname": fq,
        "file_path": fp,
        "line": ln,
        "col": 4,
        "ref_kind": kind,
        "ref_role": role,
    }


def _edge(caller: str, callee: str, fp: str, ln: int) -> dict[str, object]:
    return {
        "caller_fqname": caller,
        "callee_fqname": callee,
        "file_path": fp,
        "line": ln,
        "edge_kind": "call",
    }


def _seed_synthetic_repo(tmp_path: Path, *, docs_dir: str = "docs") -> tuple[Path, Path]:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [
                _f("src/api/orders.py", "api", "a1"),
                _f("src/svc/order_svc.py", "svc", "a2"),
                _f("src/repo/order_repo.py", "repo", "a3"),
                _f("tests/test_orders.py", "tests", "a4"),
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
                    "b1",
                ),
                _sym(
                    "app.svc.OrderService.process",
                    "process",
                    "method",
                    "src/svc/order_svc.py",
                    12,
                    "b2",
                ),
                _sym(
                    "app.repo.OrderRepo.save", "save", "method", "src/repo/order_repo.py", 8, "b3"
                ),
            ]
        )
        store.insert_references(
            [
                _ref(
                    "app.svc.OrderService.process", "src/api/orders.py", 15, "call", "method_call"
                ),
                _ref("app.svc.OrderService.process", "src/api/orders.py", 3, "type", "type_ref"),
                _ref(
                    "app.svc.OrderService.process",
                    "tests/test_orders.py",
                    10,
                    "call",
                    "method_call",
                ),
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
                    "line": 10,
                    "name": "create_order",
                }
            ]
        )
        store.replace_symbol_roles(
            [
                {"fqname": "app.api.orders.create_order", "role": "controller", "reason": "route"},
                {"fqname": "app.svc.OrderService.process", "role": "service", "reason": "service"},
                {"fqname": "app.repo.OrderRepo.save", "role": "repository", "reason": "repo"},
            ]
        )
        store.replace_call_edges(
            [
                _edge(
                    "app.api.orders.create_order",
                    "app.svc.OrderService.process",
                    "src/api/orders.py",
                    15,
                ),
                _edge(
                    "app.svc.OrderService.process",
                    "app.repo.OrderRepo.save",
                    "src/svc/order_svc.py",
                    20,
                ),
                _edge(
                    "tests.test_orders.test_process",
                    "app.svc.OrderService.process",
                    "tests/test_orders.py",
                    10,
                ),
            ]
        )
    finally:
        store.close()

    graph_dir = repo / docs_dir
    graph_dir.mkdir(parents=True)
    graph_payload = {
        "schema_version": "1.2",
        "files": [
            {"path": "src/api/orders.py", "module_id": "mod:api"},
            {"path": "src/svc/order_svc.py", "module_id": "mod:svc"},
            {"path": "src/repo/order_repo.py", "module_id": "mod:repo"},
        ],
        "nodes": [
            {
                "id": "ep:POST:/api/orders",
                "kind": "entrypoint",
                "symbol": "create_order",
                "file": "src/api/orders.py",
                "module_id": "mod:api",
            },
            {
                "id": "svc:order",
                "kind": "service",
                "symbol": "app.svc.OrderService.process",
                "file": "src/svc/order_svc.py",
                "module_id": "mod:svc",
            },
            {
                "id": "repo:order",
                "kind": "service",
                "symbol": "app.repo.OrderRepo.save",
                "file": "src/repo/order_repo.py",
                "module_id": "mod:repo",
            },
        ],
        "edges": [
            {
                "source": "repo:order",
                "target": "ds:postgres",
                "kind": "reads_writes",
                "file": "src/repo/order_repo.py",
                "line": 12,
            }
        ],
        "data_stores": [
            {
                "id": "ds:postgres",
                "kind": "postgres",
                "label": "Postgres",
                "evidence": ["src/repo/order_repo.py:12"],
            }
        ],
        "resources": [],
        "sidecars": [],
    }
    (graph_dir / "graph.json").write_text(json.dumps(graph_payload), encoding="utf-8")
    return repo, cache_dir


def test_schemas_unknown_tool_and_read_only_db(tmp_path: Path) -> None:
    repo, cache_dir = _seed_synthetic_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        assert [s["name"] for s in handlers.tool_schemas()] == [
            "def",
            "refs",
            "reach",
            "blast_radius",
        ]
        with pytest.raises(UnknownToolError):
            handlers.dispatch("nonexistent_tool", {})
        store, _ = handlers.open_store()
        assert store.read_only is True
        with pytest.raises(sqlite3.OperationalError):
            store.conn.execute("DELETE FROM symbol_roles")
    finally:
        handlers.close()


def test_def_and_refs_with_ref_role_filtering(tmp_path: Path) -> None:
    repo, cache_dir = _seed_synthetic_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        def_res = handlers.dispatch("def", {"symbol": "OrderService.process"})
        assert (
            def_res["found"] is True
            and def_res["definitions"][0]["file_line"] == "src/svc/order_svc.py:12"
        )
        assert def_res["definitions"][0]["symbol_role"] == "service"
        assert handlers.dispatch("def", {"symbol": "NoSuchSymbol"})["found"] is False

        call_refs = handlers.dispatch(
            "refs", {"symbol": "OrderService.process", "ref_role": "method_call"}
        )
        assert (
            call_refs["total"] == 1
            and call_refs["references"][0]["file_path"] == "src/api/orders.py"
        )
        type_refs = handlers.dispatch(
            "refs", {"symbol": "OrderService.process", "ref_role": "type_ref"}
        )
        assert type_refs["total"] == 1 and type_refs["references"][0]["line"] == 3
        with_tests = handlers.dispatch(
            "refs",
            {"symbol": "OrderService.process", "ref_role": "method_call", "include_tests": True},
        )
        assert with_tests["total"] == 2
    finally:
        handlers.close()


def test_reach_bfs_and_determinism(tmp_path: Path) -> None:
    repo, cache_dir = _seed_synthetic_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res1 = handlers.dispatch(
            "reach", {"target": "OrderService.process", "direction": "both", "max_depth": 2}
        )
        res2 = handlers.dispatch(
            "reach", {"target": "OrderService.process", "direction": "both", "max_depth": 2}
        )
        assert res1 == res2 and res1["found"] is True
        node_fqs = {n["fqname"] for n in res1["nodes"]}
        assert node_fqs == {
            "app.api.orders.create_order",
            "app.svc.OrderService.process",
            "app.repo.OrderRepo.save",
        }
        assert "tests.test_orders.test_process" not in node_fqs
        fwd = handlers.dispatch(
            "reach", {"target": "create_order", "direction": "forward", "max_depth": 1}
        )
        assert {n["fqname"] for n in fwd["nodes"]} == {
            "app.api.orders.create_order",
            "app.svc.OrderService.process",
        }
    finally:
        handlers.close()


def test_blast_radius_symbol_and_file_with_custom_docs_dir(tmp_path: Path) -> None:
    repo, cache_dir = _seed_synthetic_repo(tmp_path, docs_dir="docs-acp")
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir, docs_dir="docs-acp")
    try:
        by_sym = handlers.dispatch("blast_radius", {"file_or_symbol": "app.repo.OrderRepo.save"})
        assert by_sym["found"] is True and by_sym["kind"] == "symbol"
        assert [e["route_or_trigger"] for e in by_sym["impacted_entrypoints"]] == ["/api/orders"]
        assert by_sym["impacted_modules"] == ["mod:api", "mod:repo", "mod:svc"]
        assert [b["id"] for b in by_sym["impacted_boundaries"]] == ["ds:postgres"]

        by_file = handlers.dispatch("blast_radius", {"file_or_symbol": "src/repo/order_repo.py"})
        assert by_file["found"] is True and by_file["kind"] == "file"
        assert [e["route_or_trigger"] for e in by_file["impacted_entrypoints"]] == ["/api/orders"]
    finally:
        handlers.close()


def test_graph_cache_invalidation_and_warm_latency(tmp_path: Path) -> None:
    repo, cache_dir = _seed_synthetic_repo(tmp_path)
    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        g1 = handlers.load_graph()
        assert handlers.load_graph() is g1
        (repo / "docs" / "graph.json").write_text(
            json.dumps(dict(g1, schema_version="1.3-updated")), encoding="utf-8"
        )
        g3 = handlers.load_graph()
        assert g3 is not g1 and g3["schema_version"] == "1.3-updated"

        handlers.dispatch("reach", {"target": "OrderService.process"})
        t0 = time.perf_counter()
        for tool, args in (
            ("def", {"symbol": "OrderService.process"}),
            ("refs", {"symbol": "OrderService.process", "ref_role": "method_call"}),
            ("reach", {"target": "OrderService.process"}),
            ("blast_radius", {"file_or_symbol": "app.repo.OrderRepo.save"}),
        ):
            handlers.dispatch(tool, args)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"4 warm calls took {elapsed_ms:.2f} ms"
    finally:
        handlers.close()


def test_reach_both_does_not_zigzag_or_duplicate(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files([_f("src/app.py", "app", "s1")])
        store.insert_symbols(
            [
                _sym("app.a", "a", "function", "src/app.py", 1, "h1"),
                _sym("app.b", "b", "function", "src/app.py", 10, "h2"),
                _sym("app.c", "c", "function", "src/app.py", 20, "h3"),
            ]
        )
        store.replace_call_edges(
            [
                _edge("app.a", "app.b", "src/app.py", 3),
                _edge("app.a", "app.c", "src/app.py", 4),
            ]
        )
    finally:
        store.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("reach", {"target": "app.b", "direction": "both", "max_depth": 2})
        assert {n["fqname"] for n in res["nodes"]} == {"app.a", "app.b"}
        assert len(res["edges"]) == 1
        assert res["edges"][0]["direction"] == "backward"
        assert (res["edges"][0]["caller"], res["edges"][0]["callee"]) == ("app.a", "app.b")
    finally:
        handlers.close()


def test_blast_radius_does_not_overattribute_shared_files_and_loads_sidecars(
    tmp_path: Path,
) -> None:
    repo, cache_dir = _seed_synthetic_repo(tmp_path)
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_symbols(
            [
                _sym("app.api.orders.health", "health", "function", "src/api/orders.py", 40, "b4"),
                _sym(
                    "app.repo.OrderRepo.helper",
                    "helper",
                    "method",
                    "src/repo/order_repo.py",
                    30,
                    "b5",
                ),
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "id": "ep:GET:/health",
                    "kind": "http",
                    "method": "GET",
                    "route_or_trigger": "/health",
                    "symbol_fqname": "app.api.orders.health",
                    "file_path": "src/api/orders.py",
                    "line": 40,
                    "name": "health",
                }
            ]
        )
    finally:
        store.close()

    graph_path = repo / "docs" / "graph.json"
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    graph["edges"].append(
        {
            "source": "svc:order",
            "target": "svc:redis",
            "kind": "depends_on",
            "file": "src/svc/order_svc.py",
            "line": 15,
        }
    )
    graph["sidecars"] = [{"id": "svc:redis", "name": "redis", "image": "redis:7"}]
    graph_path.write_text(json.dumps(graph), encoding="utf-8")

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        helper_res = handlers.dispatch(
            "blast_radius", {"file_or_symbol": "app.repo.OrderRepo.helper"}
        )
        assert helper_res["impacted_boundaries"] == []
        assert helper_res["impacted_entrypoints"] == []

        file_res = handlers.dispatch("blast_radius", {"file_or_symbol": "src/repo/order_repo.py"})
        assert [e["route_or_trigger"] for e in file_res["impacted_entrypoints"]] == ["/api/orders"]
        assert {b["id"]: b for b in file_res["impacted_boundaries"]}["svc:redis"][
            "image"
        ] == "redis:7"
    finally:
        handlers.close()


def test_refs_large_ref_role_and_colocated_ref_kind(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files([_f("src/a.py", "a", "s1"), _f("src/b.py", "b", "s2")])
        store.insert_symbols([_sym("app.a.Target", "Target", "class", "src/a.py", 1, "h1")])
        refs = [_ref("app.a.Target", "src/b.py", i + 1, "type", "type_ref") for i in range(510)]
        refs.append(_ref("app.a.Target", "src/b.py", 1, "call", "constructor_call"))
        store.insert_references(refs)
    finally:
        store.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        ctor = handlers.dispatch("refs", {"symbol": "app.a.Target", "ref_role": "constructor_call"})
        assert ctor["total"] == 1
        assert ctor["references"][0]["ref_kind"] == "call"

        typed = handlers.dispatch(
            "refs", {"symbol": "app.a.Target", "ref_role": "type_ref", "limit": 5}
        )
        assert typed["total"] == 510
        assert typed["returned"] == 5
    finally:
        handlers.close()


def test_v20_readonly_schema_compatibility(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    db_path = cache_dir / "repos" / get_repo_cache_id(repo) / "index.db"
    store = IndexStore(db_path)
    try:
        store.insert_files([_f("src/app.py", "app", "s1")])
        store.insert_symbols([_sym("app.fn", "fn", "function", "src/app.py", 1, "h1")])
        store.insert_references([_ref("app.fn", "src/app.py", 8, "call", "direct_call")])
        store.conn.executescript(
            """
            UPDATE meta SET value = '2.1' WHERE key = 'schema_version';
            DROP TABLE call_edges;
            DROP TABLE symbol_roles;
            CREATE TABLE references_v21 (
                id INTEGER PRIMARY KEY AUTOINCREMENT, symbol_fqname TEXT NOT NULL,
                file_path TEXT NOT NULL, line INTEGER NOT NULL, col INTEGER NOT NULL,
                ref_kind TEXT NOT NULL
            );
            INSERT INTO references_v21 (id, symbol_fqname, file_path, line, col, ref_kind)
            SELECT id, symbol_fqname, file_path, line, col, ref_kind FROM "references";
            DROP TABLE "references";
            ALTER TABLE references_v21 RENAME TO "references";
            """
        )
        store.conn.commit()
    finally:
        store.close()

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        assert (
            handlers.dispatch("def", {"symbol": "app.fn"})["definitions"][0]["symbol_role"]
            == "other"
        )
        refs_res = handlers.dispatch("refs", {"symbol": "app.fn"})
        assert refs_res["total"] == 1 and refs_res["references"][0]["ref_role"] is None
        assert handlers.dispatch("reach", {"target": "app.fn"})["edges"] == []
        assert handlers.dispatch("blast_radius", {"file_or_symbol": "app.fn"})["found"] is True
    finally:
        handlers.close()


def test_blast_radius_includes_entrypoint_sourced_boundaries(tmp_path: Path) -> None:
    repo, cache_dir = tmp_path / "repo", tmp_path / "cache"
    repo.mkdir()
    store = IndexStore(cache_dir / "repos" / get_repo_cache_id(repo) / "index.db")
    try:
        store.insert_files(
            [_f("src/api/orders.py", "api", "a1"), _f("src/svc/order_svc.py", "svc", "a2")]
        )
        store.insert_symbols(
            [
                _sym(
                    "app.api.orders.create_order",
                    "create_order",
                    "function",
                    "src/api/orders.py",
                    10,
                    "b1",
                ),
                _sym(
                    "app.svc.OrderService.process",
                    "process",
                    "method",
                    "src/svc/order_svc.py",
                    12,
                    "b2",
                ),
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "method": "POST",
                    "route_or_trigger": "/api/orders",
                    "symbol_fqname": "app.api.orders.create_order",
                    "file_path": "src/api/orders.py",
                    "line": 10,
                    "name": "create_order",
                }
            ]
        )
        store.replace_call_edges(
            [
                _edge(
                    "app.api.orders.create_order",
                    "app.svc.OrderService.process",
                    "src/api/orders.py",
                    15,
                )
            ]
        )
    finally:
        store.close()

    graph_dir = repo / "docs"
    graph_dir.mkdir(parents=True)
    graph_payload = {
        "schema_version": "1.2",
        "files": [
            {"path": "src/api/orders.py", "module_id": "mod:api"},
            {"path": "src/svc/order_svc.py", "module_id": "mod:svc"},
        ],
        "nodes": [
            {
                "id": "ep:POST:/api/orders",
                "kind": "entrypoint",
                "symbol": "create_order",
                "file": "src/api/orders.py",
                "line": 10,
                "module_id": "mod:api",
            },
            {
                "id": "svc:order",
                "kind": "service",
                "symbol": "app.svc.OrderService.process",
                "file": "src/svc/order_svc.py",
                "line": 12,
                "module_id": "mod:svc",
            },
        ],
        "edges": [
            {
                "source": "ep:POST:/api/orders",
                "target": "ext:stripe.com",
                "kind": "http_request",
                "file": "src/api/orders.py",
                "line": 18,
            }
        ],
        "external_sinks": [{"id": "ext:stripe.com", "kind": "external", "label": "stripe.com"}],
    }
    (graph_dir / "graph.json").write_text(json.dumps(graph_payload), encoding="utf-8")

    handlers = ReadOnlyMcpHandlers(repo, cache_dir=cache_dir)
    try:
        res = handlers.dispatch("blast_radius", {"file_or_symbol": "app.svc.OrderService.process"})
        assert [b["id"] for b in res["impacted_boundaries"]] == ["ext:stripe.com"]
    finally:
        handlers.close()
