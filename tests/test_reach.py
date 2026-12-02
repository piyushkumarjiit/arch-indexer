# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for ``arch-indexer query reach`` (WP-09)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from arch_indexer.cli import EXIT_ERROR, EXIT_OK, main
from arch_indexer.config import RepoCachePaths
from arch_indexer.query import QueryError, run_query
from arch_indexer.reach import query_reach
from arch_indexer.store import IndexStore


def _file_row(path: str, language: str = "java", unit_id: str = "u1") -> dict:
    return {
        "path": path,
        "language": language,
        "sha256": "abc",
        "line_count": 40,
        "module": "com.acme",
        "tier": "scip",
        "unit_id": unit_id,
        "ecosystem": "maven" if language == "java" else "pypi",
    }


def _sym(fqname: str, kind: str, file_path: str, start_line: int, end_line: int) -> dict:
    return {
        "fqname": fqname,
        "name": fqname.rsplit(".", 1)[-1],
        "kind": kind,
        "file_path": file_path,
        "start_line": start_line,
        "end_line": end_line,
        "body_sha256": fqname,
    }


def _ref(callee: str, file_path: str, line: int, col: int = 4) -> dict:
    return {
        "symbol_fqname": callee,
        "file_path": file_path,
        "line": line,
        "col": col,
        "ref_kind": "call",
    }


def _setup_repo(tmp_path: Path) -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    paths.ensure_dirs()
    return repo, cache, paths.index_db


def test_reach_returns_multiple_chains_shortest_first(tmp_path: Path, capsys) -> None:
    """Row 1: HTTP handler H.post -> S.a -> R.save and job J.execute -> R.save."""
    repo, cache, db_path = _setup_repo(tmp_path)
    files = [
        _file_row("src/H.java"),
        _file_row("src/J.java"),
        _file_row("src/S.java"),
        _file_row("src/R.java"),
    ]
    symbols = [
        _sym("com.acme.H", "class", "src/H.java", 1, 20),
        _sym("com.acme.H.post", "method", "src/H.java", 4, 12),
        _sym("com.acme.J", "class", "src/J.java", 1, 20),
        _sym("com.acme.J.execute", "method", "src/J.java", 4, 12),
        _sym("com.acme.S", "class", "src/S.java", 1, 20),
        _sym("com.acme.S.a", "method", "src/S.java", 4, 12),
        _sym("com.acme.R", "class", "src/R.java", 1, 20),
        _sym("com.acme.R.save", "method", "src/R.java", 4, 12),
    ]
    references = [
        _ref("com.acme.S.a", "src/H.java", 7),
        _ref("com.acme.R.save", "src/S.java", 8),
        _ref("com.acme.R.save", "src/J.java", 6),
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "post",
            "method": "POST",
            "route_or_trigger": "/items",
            "file_path": "src/H.java",
            "line": 3,
            "symbol_fqname": "com.acme.H.post",
        },
        {
            "kind": "job",
            "name": "execute",
            "method": None,
            "route_or_trigger": "ItemJob",
            "file_path": "src/J.java",
            "line": 3,
            "symbol_fqname": "com.acme.J.execute",
        },
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            entrypoints=entrypoints,
        )

    code = run_query(repo, "reach", symbol="R.save", as_json=True, cache_dir=cache)
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)

    assert payload["count"] == 2
    assert payload["returned"] == 2
    assert payload["truncated"] is False
    assert payload["dead_ends"] == []
    assert payload["dispatch_dropped"] == []

    chains = payload["chains"]
    assert len(chains) == 2
    # Job has depth 1, HTTP has depth 2 -> shortest first
    assert chains[0]["entrypoint"]["kind"] == "job"
    assert len(chains[0]["edges"]) == 1
    assert chains[0]["edges"][-1]["callee"] == "com.acme.R.save"
    assert chains[0]["liveness"] is None

    assert chains[1]["entrypoint"]["kind"] == "http"
    assert len(chains[1]["edges"]) == 2
    assert chains[1]["edges"][0]["caller"] == "com.acme.H.post"
    assert chains[1]["edges"][1]["callee"] == "com.acme.R.save"
    assert chains[1]["liveness"] is None

    code_text = run_query(repo, "reach", symbol="R.save", as_json=False, cache_dir=cache)
    assert code_text == EXIT_OK
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 3
    assert lines[0].startswith("[job ItemJob] id=2 com.acme.J.execute -> R.save (J.java:6)")
    assert lines[1].startswith(
        "[http POST /items] id=1 com.acme.H.post -> S.a (H.java:7) -> R.save (S.java:8)"
    )
    assert lines[2] == "# 2 entrypoints reach R.save (max depth 12); 0 dispatch expansions dropped"


def test_reach_interface_and_implementation_agree(tmp_path: Path) -> None:
    """Row 2: Interface P.m called by S.a; impl I.m -> reach I.m == reach P.m."""
    _, _, db_path = _setup_repo(tmp_path)
    files = [
        _file_row("src/H.java"),
        _file_row("src/S.java"),
        _file_row("src/P.java"),
        _file_row("src/I.java"),
    ]
    symbols = [
        _sym("com.acme.H", "class", "src/H.java", 1, 15),
        _sym("com.acme.H.get", "method", "src/H.java", 3, 10),
        _sym("com.acme.S", "class", "src/S.java", 1, 15),
        _sym("com.acme.S.a", "method", "src/S.java", 3, 10),
        _sym("com.acme.P", "interface", "src/P.java", 1, 10),
        _sym("com.acme.P.m", "method", "src/P.java", 3, 3),
        _sym("com.acme.I", "class", "src/I.java", 1, 15),
        _sym("com.acme.I.m", "method", "src/I.java", 3, 10),
    ]
    relations = [
        {
            "source_fqname": "com.acme.I",
            "target_fqname": "com.acme.P",
            "kind": "implements",
            "file_path": "src/I.java",
            "line": 1,
            "tier": "scip",
        },
        {
            "source_fqname": "com.acme.I.m",
            "target_fqname": "com.acme.P.m",
            "kind": "overrides",
            "file_path": "src/I.java",
            "line": 3,
            "tier": "scip",
        },
    ]
    references = [
        _ref("com.acme.S.a", "src/H.java", 5),
        _ref("com.acme.P.m", "src/S.java", 6),
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "get",
            "method": "GET",
            "route_or_trigger": "/p",
            "file_path": "src/H.java",
            "line": 2,
            "symbol_fqname": "com.acme.H.get",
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

    with sqlite3.connect(db_path) as conn:
        res_impl = query_reach(conn, "I.m")
        res_iface = query_reach(conn, "P.m")

    ids_impl = [c["entrypoint"]["id"] for c in res_impl["chains"]]
    ids_iface = [c["entrypoint"]["id"] for c in res_iface["chains"]]
    assert ids_impl == ids_iface == [1]


def test_reach_cycle_terminates_without_duplicates(tmp_path: Path) -> None:
    """Row 3: Cycle A <-> B above the target terminates with no duplicate chains."""
    _, _, db_path = _setup_repo(tmp_path)
    files = [_file_row("src/A.java"), _file_row("src/B.java"), _file_row("src/T.java")]
    symbols = [
        _sym("com.acme.A", "class", "src/A.java", 1, 20),
        _sym("com.acme.A.go", "method", "src/A.java", 3, 12),
        _sym("com.acme.B", "class", "src/B.java", 1, 20),
        _sym("com.acme.B.step", "method", "src/B.java", 3, 12),
        _sym("com.acme.T", "class", "src/T.java", 1, 15),
        _sym("com.acme.T.leaf", "method", "src/T.java", 3, 10),
    ]
    references = [
        _ref("com.acme.B.step", "src/A.java", 5),
        _ref("com.acme.A.go", "src/B.java", 5),
        _ref("com.acme.T.leaf", "src/B.java", 7),
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "go",
            "method": "GET",
            "route_or_trigger": "/cycle",
            "file_path": "src/A.java",
            "line": 2,
            "symbol_fqname": "com.acme.A.go",
        }
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            entrypoints=entrypoints,
        )

    with sqlite3.connect(db_path) as conn:
        res = query_reach(conn, "T.leaf")

    assert res["count"] == 1
    assert len(res["chains"]) == 1
    assert [(e["caller"], e["callee"]) for e in res["chains"][0]["edges"]] == [
        ("com.acme.A.go", "com.acme.B.step"),
        ("com.acme.B.step", "com.acme.T.leaf"),
    ]


def test_reach_reports_dispatch_dropped_on_reverse_frontier(tmp_path: Path, capsys) -> None:
    """Row 4: Interface with 6 impls (over cap) lists dispatch_dropped and summary count."""
    repo, cache, db_path = _setup_repo(tmp_path)
    files = [_file_row("src/Caller.java"), _file_row("src/Iface.java"), _file_row("src/Leaf.java")]
    symbols = [
        _sym("com.acme.Caller", "class", "src/Caller.java", 1, 15),
        _sym("com.acme.Caller.run", "method", "src/Caller.java", 3, 10),
        _sym("com.acme.Iface", "interface", "src/Iface.java", 1, 10),
        _sym("com.acme.Iface.m", "method", "src/Iface.java", 3, 3),
        _sym("com.acme.Leaf", "class", "src/Leaf.java", 1, 10),
        _sym("com.acme.Leaf.work", "method", "src/Leaf.java", 3, 6),
    ]
    relations: list[dict] = []
    for i in range(1, 7):
        fpath = f"src/Impl{i}.java"
        files.append(_file_row(fpath))
        symbols.extend(
            [
                _sym(f"com.acme.Impl{i}", "class", fpath, 1, 15),
                _sym(f"com.acme.Impl{i}.m", "method", fpath, 3, 10),
            ]
        )
        relations.extend(
            [
                {
                    "source_fqname": f"com.acme.Impl{i}",
                    "target_fqname": "com.acme.Iface",
                    "kind": "implements",
                    "file_path": fpath,
                    "line": 1,
                    "tier": "scip",
                },
                {
                    "source_fqname": f"com.acme.Impl{i}.m",
                    "target_fqname": "com.acme.Iface.m",
                    "kind": "overrides",
                    "file_path": fpath,
                    "line": 3,
                    "tier": "scip",
                },
            ]
        )
    references = [
        _ref("com.acme.Iface.m", "src/Caller.java", 5),
        _ref("com.acme.Leaf.work", "src/Impl1.java", 6),
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "run",
            "method": "GET",
            "route_or_trigger": "/run",
            "file_path": "src/Caller.java",
            "line": 2,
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

    # Querying Impl1.m sees Iface.m via override seed -> reaches Caller.run and reports drop.
    code = run_query(repo, "reach", symbol="Impl1.m", as_json=False, cache_dir=cache)
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert "1 dispatch expansions dropped" in out
    assert "com.acme.Iface.m (6 implementations)" in out

    # Querying Leaf.work called by Impl1.m stops at Impl1.m (non-entrypoint) and still warns!
    code_leaf = run_query(repo, "reach", symbol="Leaf.work", as_json=True, cache_dir=cache)
    assert code_leaf == EXIT_OK
    leaf_payload = json.loads(capsys.readouterr().out)
    assert leaf_payload["count"] == 0
    assert leaf_payload["dispatch_dropped"] == [
        {"symbol": "com.acme.Iface.m", "implementations": 6}
    ]

    # Raising repo cap in .arch-indexer.toml expands dispatch and eliminates the drop.
    (repo / ".arch-indexer.toml").write_text(
        "[graph]\ndispatch_fanout_cap = 10\n", encoding="utf-8"
    )
    code_expanded = run_query(repo, "reach", symbol="Leaf.work", as_json=True, cache_dir=cache)
    assert code_expanded == EXIT_OK
    exp_payload = json.loads(capsys.readouterr().out)
    assert exp_payload["count"] == 1
    assert exp_payload["dispatch_dropped"] == []


def test_reach_max_chains_truncation_contract(tmp_path: Path, capsys) -> None:
    """Row 5: --max-chains follows the shared truncation contract."""
    repo, cache, db_path = _setup_repo(tmp_path)
    files = [_file_row("src/Api.java"), _file_row("src/Target.java")]
    symbols = [
        _sym("com.acme.Api", "class", "src/Api.java", 1, 30),
        _sym("com.acme.Api.ep1", "method", "src/Api.java", 3, 10),
        _sym("com.acme.Api.ep2", "method", "src/Api.java", 12, 20),
        _sym("com.acme.Target", "class", "src/Target.java", 1, 10),
        _sym("com.acme.Target.run", "method", "src/Target.java", 3, 8),
    ]
    references = [
        _ref("com.acme.Target.run", "src/Api.java", 5),
        _ref("com.acme.Target.run", "src/Api.java", 15),
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "ep1",
            "method": "GET",
            "route_or_trigger": "/a",
            "file_path": "src/Api.java",
            "line": 2,
            "symbol_fqname": "com.acme.Api.ep1",
        },
        {
            "kind": "http",
            "name": "ep2",
            "method": "GET",
            "route_or_trigger": "/b",
            "file_path": "src/Api.java",
            "line": 11,
            "symbol_fqname": "com.acme.Api.ep2",
        },
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            entrypoints=entrypoints,
        )

    code = run_query(
        repo, "reach", symbol="Target.run", max_chains=1, as_json=True, cache_dir=cache
    )
    assert code == EXIT_OK
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["count"] == 2
    assert payload["returned"] == 1
    assert payload["limit"] == 1
    assert payload["truncated"] is True
    assert len(payload["chains"]) == 1
    assert payload["chains"][0]["entrypoint"]["route_or_trigger"] == "/a"
    assert "Warning: showing 1 of 2 chains; raise --max-chains to see more" in captured.err


def test_reach_class_target_expands_to_all_methods(tmp_path: Path) -> None:
    """Row 6: Class target S reaches entrypoints calling any method of S."""
    _, _, db_path = _setup_repo(tmp_path)
    files = [_file_row("src/H.java"), _file_row("src/S.java")]
    symbols = [
        _sym("com.acme.H", "class", "src/H.java", 1, 30),
        _sym("com.acme.H.epA", "method", "src/H.java", 3, 10),
        _sym("com.acme.H.epB", "method", "src/H.java", 12, 20),
        _sym("com.acme.S", "class", "src/S.java", 1, 30),
        _sym("com.acme.S.S", "method", "src/S.java", 3, 6),
        _sym("com.acme.S.first", "method", "src/S.java", 8, 14),
        _sym("com.acme.S.second", "method", "src/S.java", 16, 22),
    ]
    references = [
        _ref("com.acme.S.first", "src/H.java", 5),
        _ref("com.acme.S.second", "src/H.java", 15),
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "epA",
            "method": "POST",
            "route_or_trigger": "/first",
            "file_path": "src/H.java",
            "line": 2,
            "symbol_fqname": "com.acme.H.epA",
        },
        {
            "kind": "event",
            "name": "epB",
            "method": None,
            "route_or_trigger": "SomeEvent",
            "file_path": "src/H.java",
            "line": 11,
            "symbol_fqname": "com.acme.H.epB",
        },
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            entrypoints=entrypoints,
        )

    with sqlite3.connect(db_path) as conn:
        res = query_reach(conn, "S")

    assert res["count"] == 2
    assert {c["entrypoint"]["id"] for c in res["chains"]} == {1, 2}


def test_reach_walks_past_hits_and_filters_kinds_and_depth(tmp_path: Path) -> None:
    """BFS keeps walking past entrypoint hits; --kinds filters output; --max-depth bounds."""
    _, _, db_path = _setup_repo(tmp_path)
    files = [_file_row("src/Api.java"), _file_row("src/Evt.java"), _file_row("src/Svc.java")]
    symbols = [
        _sym("com.acme.Api", "class", "src/Api.java", 1, 15),
        _sym("com.acme.Api.trigger", "method", "src/Api.java", 3, 10),
        _sym("com.acme.Evt", "class", "src/Evt.java", 1, 15),
        _sym("com.acme.Evt.onEvent", "method", "src/Evt.java", 3, 10),
        _sym("com.acme.Svc", "class", "src/Svc.java", 1, 15),
        _sym("com.acme.Svc.work", "method", "src/Svc.java", 3, 10),
    ]
    references = [
        _ref("com.acme.Evt.onEvent", "src/Api.java", 5),
        _ref("com.acme.Svc.work", "src/Evt.java", 5),
    ]
    entrypoints = [
        {
            "kind": "http",
            "name": "trigger",
            "method": "POST",
            "route_or_trigger": "/trigger",
            "file_path": "src/Api.java",
            "line": 2,
            "symbol_fqname": "com.acme.Api.trigger",
        },
        {
            "kind": "event",
            "name": "onEvent",
            "method": None,
            "route_or_trigger": "ItemEvent",
            "file_path": "src/Evt.java",
            "line": 2,
            "symbol_fqname": "com.acme.Evt.onEvent",
        },
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            entrypoints=entrypoints,
        )

    with sqlite3.connect(db_path) as conn:
        full = query_reach(conn, "Svc.work")
        http_only = query_reach(conn, "Svc.work", kinds="http")
        depth_1 = query_reach(conn, "Svc.work", max_depth=1)
        depth_0_self = query_reach(conn, "Evt.onEvent", max_depth=0)

    assert [c["entrypoint"]["id"] for c in full["chains"]] == [2, 1]
    assert [c["entrypoint"]["id"] for c in http_only["chains"]] == [1]
    assert [c["entrypoint"]["id"] for c in depth_1["chains"]] == [2]
    assert [c["entrypoint"]["id"] for c in depth_0_self["chains"]] == [2]
    assert depth_0_self["chains"][0]["edges"] == []


def test_reach_respects_test_scope_and_cli_integration(tmp_path: Path, capsys) -> None:
    """Test files/entrypoints are excluded unless --include-tests; CLI handles misses/success."""
    repo, cache, db_path = _setup_repo(tmp_path)
    files = [_file_row("src/Svc.java"), _file_row("src/test/SvcTest.java")]
    symbols = [
        _sym("com.acme.Svc", "class", "src/Svc.java", 1, 15),
        _sym("com.acme.Svc.work", "method", "src/Svc.java", 3, 10),
        _sym("com.acme.SvcTest", "class", "src/test/SvcTest.java", 1, 15),
        _sym("com.acme.SvcTest.testWork", "method", "src/test/SvcTest.java", 3, 10),
    ]
    references = [_ref("com.acme.Svc.work", "src/test/SvcTest.java", 5)]
    entrypoints = [
        {
            "kind": "cli",
            "name": "testWork",
            "method": None,
            "route_or_trigger": "test",
            "file_path": "src/test/SvcTest.java",
            "line": 2,
            "symbol_fqname": "com.acme.SvcTest.testWork",
        }
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=references,
            entrypoints=entrypoints,
        )

    assert (
        main(
            [
                "query",
                str(repo),
                "reach",
                "Svc#work",
                "--json",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_OK
    )
    payload_no_tests = json.loads(capsys.readouterr().out)
    assert payload_no_tests["count"] == 0

    assert (
        main(
            [
                "query",
                str(repo),
                "reach",
                "Svc#work",
                "--include-tests",
                "--json",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_OK
    )
    payload_with_tests = json.loads(capsys.readouterr().out)
    assert payload_with_tests["count"] == 1

    # Missing symbol returns exit 1 with suggestions payload in --json mode.
    assert (
        main(
            [
                "query",
                str(repo),
                "reach",
                "Svc.wrok",
                "--json",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_ERROR
    )
    miss = json.loads(capsys.readouterr().out)
    assert miss["error"] == "symbol_not_found"
    assert miss["suggestions"][0]["fqname"] == "com.acme.Svc.work"


def test_reach_empty_kinds_reports_kinds_flag(tmp_path: Path, capsys) -> None:
    """Empty --kinds on query reach names --kinds (not --kind) in its error."""
    repo, cache, db_path = _setup_repo(tmp_path)
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=[_file_row("src/Svc.java")],
            symbols=[
                _sym("com.acme.Svc", "class", "src/Svc.java", 1, 15),
                _sym("com.acme.Svc.work", "method", "src/Svc.java", 3, 10),
            ],
            references=[],
            entrypoints=[],
        )

    with (
        sqlite3.connect(db_path) as conn,
        pytest.raises(QueryError, match=r"--kinds requires at least one entrypoint kind"),
    ):
        query_reach(conn, "Svc.work", kinds="")

    code = main(
        [
            "query",
            str(repo),
            "reach",
            "Svc.work",
            "--kinds",
            "",
            "--cache-dir",
            str(cache),
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ERROR
    assert captured.out == ""
    assert "--kinds requires at least one entrypoint kind" in captured.err


def test_reach_route_block_with_local_variable_returns_http_entrypoint(
    tmp_path: Path, capsys
) -> None:
    """Route-literal block reaches target even when a local variable sits on the call line."""
    repo, cache, db_path = _setup_repo(tmp_path)
    block_fq = "<block>:server/src/app.ts:10:15:DELETE:/api/accounts/:id"
    files = [
        _file_row("server/src/app.ts", language="typescript"),
        _file_row("server/src/store.ts", language="typescript"),
    ]
    symbols = [
        _sym("server.src.app.handleApi", "function", "server/src/app.ts", 1, 30),
        _sym("server.src.app.account", "variable", "server/src/app.ts", 11, 11),
        _sym("server.src.store.Store", "class", "server/src/store.ts", 1, 10),
        _sym("server.src.store.Store.deleteAccount", "method", "server/src/store.ts", 3, 7),
    ]
    synthetic_symbols = [
        {
            "fqname": block_fq,
            "kind": "block",
            "file_path": "server/src/app.ts",
            "start_line": 10,
            "end_line": 15,
        }
    ]
    references = [_ref("server.src.store.Store.deleteAccount", "server/src/app.ts", 11)]
    entrypoints = [
        {
            "kind": "http",
            "name": "DELETE /api/accounts/:id",
            "method": "DELETE",
            "route_or_trigger": "/api/accounts/:id",
            "file_path": "server/src/app.ts",
            "line": 10,
            "symbol_fqname": block_fq,
        }
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            synthetic_symbols=synthetic_symbols,
            references=references,
            entrypoints=entrypoints,
        )

    code = run_query(repo, "reach", symbol="Store.deleteAccount", as_json=True, cache_dir=cache)
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    ep = payload["chains"][0]["entrypoint"]
    assert ep["method"] == "DELETE"
    assert ep["route_or_trigger"] == "/api/accounts/:id"
    assert payload["chains"][0]["edges"][0]["caller"] == block_fq


def _function_valued_variable_fixture(
    db_path: Path,
    *,
    binding_file: str,
    binding_fq: str,
    store_file: str,
    store_fq: str,
    language: str,
) -> None:
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=[
                _file_row(binding_file, language=language),
                _file_row(store_file, language=language),
            ],
            symbols=[
                _sym("web.src.handler.Api", "class", binding_file, 1, 12),
                _sym(binding_fq, "variable", binding_file, 3, 6),
                _sym(store_fq, "class", store_file, 1, 10),
                _sym(f"{store_fq}.deleteAccount", "method", store_file, 2, 5),
            ],
            references=[_ref(f"{store_fq}.deleteAccount", binding_file, 4)],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "DELETE /api/accounts/:id",
                    "method": "DELETE",
                    "route_or_trigger": "/api/accounts/:id",
                    "file_path": binding_file,
                    "line": 3,
                    "symbol_fqname": binding_fq,
                }
            ],
        )


def test_reach_keeps_ts_class_field_arrow_handler_as_caller(tmp_path: Path, capsys) -> None:
    """A function-valued class field stays the caller of its body's calls."""
    repo, cache, db_path = _setup_repo(tmp_path)
    binding_fq = "web.src.handler.Api.handleDelete"
    _function_valued_variable_fixture(
        db_path,
        binding_file="web/src/handler.ts",
        binding_fq=binding_fq,
        store_file="web/src/store.ts",
        store_fq="web.src.store.Store",
        language="typescript",
    )

    code = run_query(repo, "reach", symbol="Store.deleteAccount", as_json=True, cache_dir=cache)
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["chains"][0]["edges"][0]["caller"] == binding_fq

    code = run_query(repo, "flow-trace", entrypoint_id="1", as_json=True, cache_dir=cache)
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["root_symbol"]["fqname"] == binding_fq
    assert [step["callee"] for step in payload["steps"]] == [
        binding_fq,
        "web.src.store.Store.deleteAccount",
    ]


def test_reach_keeps_go_package_func_var_as_caller(tmp_path: Path, capsys) -> None:
    """A package-level Go func var stays the caller of the call inside its body."""
    repo, cache, db_path = _setup_repo(tmp_path)
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=[
                _file_row("svc/main.go", language="go"),
                _file_row("svc/store.go", language="go"),
            ],
            symbols=[
                _sym("svc.handler", "variable", "svc/main.go", 2, 6),
                _sym("svc.Store", "class", "svc/store.go", 1, 10),
                _sym("svc.Store.deleteAccount", "method", "svc/store.go", 2, 5),
            ],
            references=[_ref("svc.Store.deleteAccount", "svc/main.go", 3)],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "GET /api/accounts/:id",
                    "method": "GET",
                    "route_or_trigger": "/api/accounts/:id",
                    "file_path": "svc/main.go",
                    "line": 2,
                    "symbol_fqname": "svc.handler",
                }
            ],
        )

    code = run_query(repo, "reach", symbol="Store.deleteAccount", as_json=True, cache_dir=cache)
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["chains"][0]["edges"][0]["caller"] == "svc.handler"

    code = run_query(repo, "flow-trace", entrypoint_id="1", as_json=True, cache_dir=cache)
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert [step["callee"] for step in payload["steps"]] == [
        "svc.handler",
        "svc.Store.deleteAccount",
    ]
