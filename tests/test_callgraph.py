# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for the shared call-graph builder (WP-03)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.callgraph import (
    CallGraph,
    Edge,
    build_call_graph,
    build_caller_index,
    resolve_enclosing_caller,
)
from arch_indexer.cli import EXIT_OK
from arch_indexer.config import RepoCachePaths
from arch_indexer.query import _call_adjacency, run_query
from arch_indexer.store import IndexStore


def _file_row(path: str, language: str = "java", tier: str = "scip", unit_id: str = "u1") -> dict:
    return {
        "path": path,
        "language": language,
        "sha256": "abc",
        "line_count": 20,
        "module": "com.acme",
        "tier": tier,
        "unit_id": unit_id,
        "ecosystem": "maven" if language == "java" else "pypi",
    }


def _populate_dispatch_fixture(db_path: Path, impl_count: int) -> None:
    files = [_file_row("src/Caller.java"), _file_row("src/Iface.java")]
    symbols = [
        {
            "fqname": "com.acme.Caller",
            "name": "Caller",
            "kind": "class",
            "file_path": "src/Caller.java",
            "start_line": 1,
            "end_line": 10,
            "body_sha256": "1",
        },
        {
            "fqname": "com.acme.Caller.run",
            "name": "run",
            "kind": "method",
            "file_path": "src/Caller.java",
            "start_line": 3,
            "end_line": 8,
            "body_sha256": "2",
        },
        {
            "fqname": "com.acme.Iface",
            "name": "Iface",
            "kind": "interface",
            "file_path": "src/Iface.java",
            "start_line": 1,
            "end_line": 5,
            "body_sha256": "3",
        },
        {
            "fqname": "com.acme.Iface.m",
            "name": "m",
            "kind": "method",
            "file_path": "src/Iface.java",
            "start_line": 3,
            "end_line": 3,
            "body_sha256": "4",
        },
    ]
    relations: list[dict] = []
    for i in range(1, impl_count + 1):
        fpath = f"src/Impl{i}.java"
        files.append(_file_row(fpath))
        cls_fq = f"com.acme.Impl{i}"
        m_fq = f"{cls_fq}.m"
        symbols.extend(
            [
                {
                    "fqname": cls_fq,
                    "name": f"Impl{i}",
                    "kind": "class",
                    "file_path": fpath,
                    "start_line": 1,
                    "end_line": 10,
                    "body_sha256": f"c{i}",
                },
                {
                    "fqname": m_fq,
                    "name": "m",
                    "kind": "method",
                    "file_path": fpath,
                    "start_line": 3,
                    "end_line": 6,
                    "body_sha256": f"m{i}",
                },
            ]
        )
        relations.extend(
            [
                {
                    "source_fqname": cls_fq,
                    "target_fqname": "com.acme.Iface",
                    "kind": "implements",
                    "file_path": fpath,
                    "line": 1,
                    "tier": "scip",
                },
                {
                    "source_fqname": m_fq,
                    "target_fqname": "com.acme.Iface.m",
                    "kind": "overrides",
                    "file_path": fpath,
                    "line": 3,
                    "tier": "scip",
                },
            ]
        )

    references = [
        {
            "symbol_fqname": "com.acme.Iface.m",
            "file_path": "src/Caller.java",
            "line": 5,
            "col": 4,
            "ref_kind": "call",
        }
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "run",
            "method": "GET",
            "route_or_trigger": "/run",
            "file_path": "src/Caller.java",
            "line": 3,
            "symbol_fqname": "com.acme.Caller.run",
        }
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            symbol_relations=relations,
            entrypoints=entrypoints,
        )


def test_dispatch_over_default_cap_is_dropped_and_recorded(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _populate_dispatch_fixture(db_path, impl_count=6)

    with sqlite3.connect(db_path) as conn:
        cg = build_call_graph(conn)

    assert isinstance(cg, CallGraph)
    caller_edges = cg.forward["com.acme.Caller.run"]
    assert [e for e in caller_edges if e.kind == "dispatch"] == []
    assert [e for e in caller_edges if e.kind == "call"] == [
        Edge(
            caller="com.acme.Caller.run",
            callee="com.acme.Iface.m",
            file="src/Caller.java",
            line=5,
            kind="call",
            sink=None,
        )
    ]
    assert cg.dispatch_dropped == {"com.acme.Iface.m": 6}
    assert isinstance(cg.defined, frozenset)
    assert "com.acme.Iface.m" in cg.defined


def test_dispatch_honours_repo_config_fanout_cap(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".arch-indexer.toml").write_text(
        "[graph]\ndispatch_fanout_cap = 10\n", encoding="utf-8"
    )
    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    paths.ensure_dirs()
    db_path = paths.index_db
    _populate_dispatch_fixture(db_path, impl_count=6)

    with sqlite3.connect(db_path) as conn:
        cg = build_call_graph(conn, repo=repo)

    dispatch_edges = [e for e in cg.forward["com.acme.Caller.run"] if e.kind == "dispatch"]
    assert len(dispatch_edges) == 6
    assert {e.callee for e in dispatch_edges} == {f"com.acme.Impl{i}.m" for i in range(1, 7)}
    assert cg.dispatch_dropped == {}

    # run_query flow-trace passes repo root so it honours the same config cap.
    code = run_query(repo, "flow-trace", entrypoint_id="1", as_json=True, cache_dir=cache)
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    callees = {step["callee"] for step in payload["steps"] if step["depth"] == 1}
    assert callees == {"com.acme.Iface.m", *(f"com.acme.Impl{i}.m" for i in range(1, 7))}


def test_unreadable_repo_config_falls_back_to_default_cap(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".arch-indexer.toml").write_text("not = [valid toml", encoding="utf-8")
    db_path = tmp_path / "index.db"
    _populate_dispatch_fixture(db_path, impl_count=6)

    with sqlite3.connect(db_path) as conn:
        cg = build_call_graph(conn, repo=repo)

    assert cg.dispatch_dropped == {"com.acme.Iface.m": 6}
    assert [e for e in cg.forward["com.acme.Caller.run"] if e.kind == "dispatch"] == []


def test_reverse_index_mirrors_forward_edges(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _populate_dispatch_fixture(db_path, impl_count=3)

    with sqlite3.connect(db_path) as conn:
        cg = build_call_graph(conn)

    forward_edges = [edge for edges in cg.forward.values() for edge in edges]
    reverse_edges = [edge for edges in cg.reverse.values() for edge in edges]
    assert len(forward_edges) == 4  # 1 call + 3 dispatch
    assert len(reverse_edges) == len(forward_edges)
    for edge in forward_edges:
        assert edge in cg.reverse[edge.callee]


def test_build_call_graph_is_deterministic(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _populate_dispatch_fixture(db_path, impl_count=4)

    with sqlite3.connect(db_path) as conn:
        first = build_call_graph(conn)
        second = build_call_graph(conn)

    assert first.forward == second.forward
    assert first.reverse == second.reverse
    assert first.dispatch_dropped == second.dispatch_dropped
    assert first.defined == second.defined


def test_edge_kinds_for_registers_boots_http_and_legacy_wrapper(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    files = [
        _file_row("pkg/app.py", language="python", unit_id="py1"),
        _file_row("pkg/job.py", language="python", unit_id="py1"),
        _file_row("web/client.ts", language="typescript", unit_id="ts1"),
        _file_row("pkg/api.py", language="python", unit_id="py1"),
    ]
    symbols = [
        {
            "fqname": "pkg.app.main",
            "name": "main",
            "kind": "function",
            "file_path": "pkg/app.py",
            "start_line": 1,
            "end_line": 20,
            "body_sha256": "1",
        },
        {
            "fqname": "pkg.app.on_event",
            "name": "on_event",
            "kind": "function",
            "file_path": "pkg/app.py",
            "start_line": 22,
            "end_line": 25,
            "body_sha256": "2",
        },
        {
            "fqname": "pkg.job.nightly",
            "name": "nightly",
            "kind": "function",
            "file_path": "pkg/job.py",
            "start_line": 1,
            "end_line": 10,
            "body_sha256": "3",
        },
        {
            "fqname": "web.client.fetchItems",
            "name": "fetchItems",
            "kind": "function",
            "file_path": "web/client.ts",
            "start_line": 1,
            "end_line": 10,
            "body_sha256": "4",
        },
        {
            "fqname": "pkg.api.list_items",
            "name": "list_items",
            "kind": "function",
            "file_path": "pkg/api.py",
            "start_line": 1,
            "end_line": 10,
            "body_sha256": "5",
        },
    ]
    entrypoints = [
        {
            "kind": "scheduled",
            "name": "nightly",
            "method": None,
            "route_or_trigger": "cron",
            "file_path": "pkg/job.py",
            "line": 1,
            "symbol_fqname": "pkg.job.nightly",
        },
        {
            "kind": "api_call",
            "name": "fetch",
            "method": "GET",
            "route_or_trigger": "/api/items",
            "file_path": "web/client.ts",
            "line": 4,
            "symbol_fqname": "web.client.fetchItems",
        },
        {
            "kind": "http",
            "name": "list_items",
            "method": "GET",
            "route_or_trigger": "/api/items",
            "file_path": "pkg/api.py",
            "line": 1,
            "symbol_fqname": "pkg.api.list_items",
        },
    ]
    facts = [
        {
            "file_path": "pkg/app.py",
            "line": 5,
            "kind": "register",
            "name_text": "register",
            "name_fqname": "bus.register",
            "args_json": json.dumps([{"ref_fqname": "pkg.app.on_event"}]),
        },
        {
            "file_path": "pkg/app.py",
            "line": 8,
            "kind": "call",
            "name_text": "uvicorn.run",
            "name_fqname": "uvicorn.run",
            "args_json": "[]",
        },
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            entrypoints=entrypoints,
            facts=facts,
        )

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cg = build_call_graph(conn)
        legacy = _call_adjacency(conn)

    app_edges = {(e.callee, e.kind) for e in cg.forward["pkg.app.main"]}
    assert ("pkg.app.on_event", "registers") in app_edges
    assert ("pkg.job.nightly", "boots") in app_edges

    fe_edges = {(e.callee, e.kind) for e in cg.forward["web.client.fetchItems"]}
    assert ("pkg.api.list_items", "http_request") in fe_edges

    assert {row["callee"] for row in legacy["pkg.app.main"]} == {
        "pkg.app.on_event",
        "pkg.job.nightly",
    }
    assert all(
        set(row) == {"callee", "file", "line", "sink"} for rows in legacy.values() for row in rows
    )


def test_callgraph_route_block_beats_local_variable_and_outer_function(tmp_path: Path) -> None:
    """Route-literal block beats outer function and ignores local variable on the call line."""
    db_path = tmp_path / "index.db"
    files = [
        _file_row("server/src/app.ts", "typescript"),
        _file_row("server/src/store.ts", "typescript"),
    ]
    symbols = [
        {
            "fqname": "server.src.app.handleApi",
            "name": "handleApi",
            "kind": "function",
            "file_path": "server/src/app.ts",
            "start_line": 1,
            "end_line": 30,
            "body_sha256": "fn",
        },
        {
            "fqname": "server.src.app.account",
            "name": "account",
            "kind": "variable",
            "file_path": "server/src/app.ts",
            "start_line": 11,
            "end_line": 11,
            "body_sha256": "var",
        },
        {
            "fqname": "server.src.store.Store.deleteAccount",
            "name": "deleteAccount",
            "kind": "method",
            "file_path": "server/src/store.ts",
            "start_line": 1,
            "end_line": 5,
            "body_sha256": "del",
        },
    ]
    block_fq = "<block>:server/src/app.ts:10:15:DELETE:/api/accounts/:id"
    synthetic_symbols = [
        {
            "fqname": block_fq,
            "kind": "block",
            "file_path": "server/src/app.ts",
            "start_line": 10,
            "end_line": 15,
        },
        {
            "fqname": "server.src.app.<module>",
            "kind": "module",
            "file_path": "server/src/app.ts",
            "start_line": 1,
            "end_line": 40,
        },
    ]
    references = [
        {
            "symbol_fqname": "server.src.store.Store.deleteAccount",
            "file_path": "server/src/app.ts",
            "line": 11,
            "col": 6,
            "ref_kind": "call",
        }
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            synthetic_symbols=synthetic_symbols,
            references=references,
        )

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cg = build_call_graph(conn)

    edges = cg.reverse["server.src.store.Store.deleteAccount"]
    assert len(edges) == 1
    assert edges[0].caller == block_fq

    # Exact-span tie: non-synthetic function beats synthetic block.
    tied_index = build_caller_index(
        [
            {
                "fqname": "pkg.fn",
                "kind": "function",
                "file_path": "a.py",
                "start_line": 10,
                "end_line": 15,
            }
        ],
        [
            {
                "fqname": "<block>:a.py:10:15",
                "kind": "block",
                "file_path": "a.py",
                "start_line": 10,
                "end_line": 15,
            }
        ],
    )
    assert resolve_enclosing_caller(tied_index, "a.py", 12) == "pkg.fn"


def test_same_line_definitions_resolve_by_column_in_callgraph_and_refs(
    tmp_path: Path, capsys
) -> None:
    """A call column selects the definition it sits in when both share a line."""
    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    paths.ensure_dirs()
    with IndexStore(paths.index_db) as store:
        store.insert_unit_data(
            files=[
                _file_row("src/same.ts", language="typescript"),
                _file_row("src/target.ts", language="typescript"),
            ],
            symbols=[
                {
                    "fqname": "pkg.first",
                    "name": "first",
                    "kind": "function",
                    "file_path": "src/same.ts",
                    "start_line": 5,
                    "end_line": 5,
                    "start_col": 0,
                    "end_col": 15,
                    "body_sha256": "1",
                },
                {
                    "fqname": "pkg.second",
                    "name": "second",
                    "kind": "function",
                    "file_path": "src/same.ts",
                    "start_line": 5,
                    "end_line": 5,
                    "start_col": 17,
                    "end_col": 40,
                    "body_sha256": "2",
                },
                {
                    "fqname": "pkg.target",
                    "name": "target",
                    "kind": "function",
                    "file_path": "src/target.ts",
                    "start_line": 1,
                    "end_line": 3,
                    "body_sha256": "3",
                },
            ],
            references=[
                {
                    "symbol_fqname": "pkg.target",
                    "file_path": "src/same.ts",
                    "line": 5,
                    "col": 30,
                    "ref_kind": "call",
                }
            ],
        )

    with sqlite3.connect(paths.index_db) as conn:
        conn.row_factory = sqlite3.Row
        cg = build_call_graph(conn)

    assert [edge.caller for edge in cg.reverse["pkg.target"]] == ["pkg.second"]

    code = run_query(repo, "refs", symbol="pkg.target", as_json=True, cache_dir=cache)
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["references"][0]["caller"] == "pkg.second"


def test_local_scip_binding_is_not_an_enclosing_caller() -> None:
    """A SCIP ``local ...`` binding never becomes a caller or trace root."""
    index = build_caller_index(
        [
            {
                "fqname": "local 42",
                "kind": "variable",
                "file_path": "a.py",
                "start_line": 3,
                "end_line": 6,
            }
        ],
        [
            {
                "fqname": "a.<module>",
                "kind": "module",
                "file_path": "a.py",
                "start_line": 1,
                "end_line": 20,
            }
        ],
        include_variables=True,
    )
    assert resolve_enclosing_caller(index, "a.py", 4) == "a.<module>"
