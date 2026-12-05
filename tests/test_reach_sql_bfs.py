# SPDX-License-Identifier: FSL-1.1-ALv2
"""Behavioral tests for SQL-backed backward BFS in ``query_reach``."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer import reach
from arch_indexer.core.store import IndexStore
from arch_indexer.reach import query_reach


def _build_synthetic_db(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    db_path = tmp_path / "index.db"
    paths = [
        "src/Api.java",
        "src/Job.java",
        "src/Service.java",
        "src/Iface.java",
        "src/ImplA.java",
        "src/ImplB.java",
        "src/Leaf.java",
        "tests/Spec.java",
    ]
    fcols = ("path", "language", "sha256", "line_count", "module", "tier", "unit_id")
    files = [
        dict(zip(fcols, (p, "java", "0" * 64, 30, "m", "scip", "u1"), strict=True)) for p in paths
    ]
    scols = (
        "fqname",
        "name",
        "kind",
        "file_path",
        "start_line",
        "end_line",
        "start_col",
        "end_col",
        "language",
        "visibility",
        "body_sha256",
    )
    sym_specs = [
        ("ex.Api", "class", "src/Api.java", 1, 25),
        ("ex.Api.post", "method", "src/Api.java", 3, 20),
        ("ex.Job", "class", "src/Job.java", 1, 20),
        ("ex.Job.run", "method", "src/Job.java", 3, 15),
        ("ex.Svc", "class", "src/Service.java", 1, 25),
        ("ex.Svc.step", "method", "src/Service.java", 3, 12),
        ("ex.Svc.cyc", "method", "src/Service.java", 14, 22),
        ("ex.If", "interface", "src/Iface.java", 1, 10),
        ("ex.If.exec", "method", "src/Iface.java", 3, 3),
        ("ex.ImplA", "class", "src/ImplA.java", 1, 20),
        ("ex.ImplA.exec", "method", "src/ImplA.java", 3, 12),
        ("ex.ImplB", "class", "src/ImplB.java", 1, 20),
        ("ex.ImplB.exec", "method", "src/ImplB.java", 3, 12),
        ("ex.Leaf", "class", "src/Leaf.java", 1, 20),
        ("ex.Leaf.save", "method", "src/Leaf.java", 3, 10),
        ("ex.Leaf.cb", "method", "src/Leaf.java", 12, 18),
        ("tests.Spec", "class", "tests/Spec.java", 1, 20),
        ("tests.Spec.t", "method", "tests/Spec.java", 3, 10),
    ]
    symbols = [
        dict(
            zip(
                scols,
                (fq, fq.rsplit(".", 1)[-1], k, fp, s, e, 0, 10, "java", "public", "0" * 64),
                strict=True,
            )
        )
        for fq, k, fp, s, e in sym_specs
    ]
    edges = [
        ("ex.Api.post", "ex.Svc.step", "src/Api.java", 6),
        ("ex.Svc.step", "ex.If.exec", "src/Service.java", 7),
        ("ex.Svc.step", "ex.Svc.cyc", "src/Service.java", 9),
        ("ex.Svc.cyc", "ex.Svc.step", "src/Service.java", 16),
        ("ex.ImplA.exec", "ex.Leaf.save", "src/ImplA.java", 8),
        ("ex.Job.run", "ex.Leaf.save", "src/Job.java", 5),
        ("tests.Spec.t", "ex.Leaf.save", "tests/Spec.java", 5),
    ]
    rcols = ("symbol_fqname", "file_path", "line", "col", "language", "ref_kind")
    refs = [dict(zip(rcols, (c, fp, ln, 4, "java", "call"), strict=True)) for _, c, fp, ln in edges]
    ecols = ("caller_fqname", "callee_fqname", "file_path", "line", "edge_kind")
    call_edges = [dict(zip(ecols, (a, b, fp, ln, "call"), strict=True)) for a, b, fp, ln in edges]
    rel_cols = ("source_fqname", "target_fqname", "kind", "file_path", "line", "tier")
    rels = [
        dict(zip(rel_cols, row, strict=True))
        for row in [
            ("ex.ImplA", "ex.If", "implements", "src/ImplA.java", 1, "scip"),
            ("ex.ImplB", "ex.If", "implements", "src/ImplB.java", 1, "scip"),
            ("ex.ImplA.exec", "ex.If.exec", "overrides", "src/ImplA.java", 3, "scip"),
            ("ex.ImplB.exec", "ex.If.exec", "overrides", "src/ImplB.java", 3, "scip"),
        ]
    ]
    ep_cols = ("kind", "name", "method", "route_or_trigger", "file_path", "line", "symbol_fqname")
    entrypoints = [
        dict(zip(ep_cols, row, strict=True))
        for row in [
            ("http", "post", "POST", "/items", "src/Api.java", 2, "ex.Api.post"),
            ("job", "run", None, "DailyJob", "src/Job.java", 2, "ex.Job.run"),
            ("job", "t", None, "TestJob", "tests/Spec.java", 2, "tests.Spec.t"),
        ]
    ]
    facts = [
        {
            "file_path": "src/Job.java",
            "line": 7,
            "kind": "register",
            "name_text": "s.reg",
            "name_fqname": None,
            "args_json": json.dumps([{"kind": "ref", "pos": 0, "ref_fqname": "ex.Leaf.cb"}]),
        }
    ]
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files,
            symbols=symbols,
            references=refs,
            symbol_relations=rels,
            entrypoints=entrypoints,
            facts=facts,
        )
        store.replace_call_edges(call_edges)
    return repo, db_path


def test_sql_reach_matches_callgraph_on_synthetic_graph(tmp_path: Path, monkeypatch) -> None:
    repo, db_path = _build_synthetic_db(tmp_path)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        for sym, kw in [
            ("Leaf.save", {"fanout_cap": 5}),
            ("Leaf.save", {"fanout_cap": 1}),
            ("Leaf.save", {"include_tests": True, "fanout_cap": 5}),
            ("Leaf.save", {"max_depth": 2, "max_chains": 1, "kinds": "http"}),
            ("ImplA.exec", {"fanout_cap": 1}),
            ("Leaf.cb", {}),
        ]:
            sql_res = query_reach(conn, sym, repo=repo, **kw)
            monkeypatch.setattr(reach, "_has_persisted_call_edges", lambda _c, _t: False)
            old_res = query_reach(conn, sym, repo=repo, **kw)
            monkeypatch.undo()
            assert sql_res == old_res, f"Mismatch for {sym} {kw}"
    finally:
        conn.close()


def test_query_reach_does_not_build_full_call_graph(tmp_path: Path, monkeypatch) -> None:
    repo, db_path = _build_synthetic_db(tmp_path)

    def _boom(*_a, **_kw):
        raise AssertionError("build_call_graph should not be called")

    monkeypatch.setattr(reach, "build_call_graph", _boom)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        res = query_reach(conn, "Leaf.save", repo=repo)
    finally:
        conn.close()
    assert res["count"] == 2
    assert [c["entrypoint"]["symbol_fqname"] for c in res["chains"]] == [
        "ex.Job.run",
        "ex.Api.post",
    ]
