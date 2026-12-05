# SPDX-License-Identifier: FSL-1.1-ALv2
"""Behavioral tests for SQL-backed backward BFS in ``query_reach``."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer import reach
from arch_indexer.core.store import IndexStore
from arch_indexer.reach import query_reach


def _build_synthetic_db(
    tmp_path: Path,
    *,
    extra_paths: tuple[str, ...] = (),
    extra_syms: tuple[tuple[str, str, str, int, int], ...] = (),
    extra_edges: tuple[tuple[str, str, str, int], ...] = (),
    extra_rels: tuple[tuple[str, str, str, str, int, str], ...] = (),
    extra_facts: tuple[dict[str, object], ...] = (),
    languages: dict[str, str] | None = None,
    units: dict[str, str] | None = None,
    extra_entrypoints: tuple[tuple[str, str, str | None, str, str, int, str | None], ...] = (),
) -> tuple[Path, Path]:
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
        *extra_paths,
    ]
    fcols = ("path", "language", "sha256", "line_count", "module", "tier", "unit_id")
    files = [
        dict(
            zip(
                fcols,
                (
                    p,
                    (languages or {}).get(p, "java"),
                    "0" * 64,
                    30,
                    "m",
                    "scip",
                    (units or {}).get(p, "u1"),
                ),
                strict=True,
            )
        )
        for p in paths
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
        *extra_syms,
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
        *extra_edges,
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
            *extra_rels,
        ]
    ]
    ep_cols = ("kind", "name", "method", "route_or_trigger", "file_path", "line", "symbol_fqname")
    entrypoints = [
        dict(zip(ep_cols, row, strict=True))
        for row in [
            ("http", "post", "POST", "/items", "src/Api.java", 2, "ex.Api.post"),
            ("job", "run", None, "DailyJob", "src/Job.java", 2, "ex.Job.run"),
            ("job", "t", None, "TestJob", "tests/Spec.java", 2, "tests.Spec.t"),
            *extra_entrypoints,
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
        },
        *extra_facts,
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


def _register_fact(
    line: int, ref_fqname: str, file_path: str = "src/Job.java"
) -> dict[str, object]:
    args = [{"kind": "ref", "pos": 0, "ref_fqname": ref_fqname}]
    return {
        "file_path": file_path,
        "line": line,
        "kind": "register",
        "name_text": "s.reg",
        "name_fqname": None,
        "args_json": json.dumps(args, sort_keys=True),
    }


def _sql_and_callgraph_reach(conn, sym: str, repo: Path, monkeypatch, **kw):
    sql_res = query_reach(conn, sym, repo=repo, **kw)
    monkeypatch.setattr(reach, "_has_persisted_call_edges", lambda _c, _t: False)
    old_res = query_reach(conn, sym, repo=repo, **kw)
    monkeypatch.undo()
    return sql_res, old_res


def test_sql_reach_follows_register_of_non_ascii_fqname(tmp_path: Path, monkeypatch) -> None:
    repo, db_path = _build_synthetic_db(
        tmp_path,
        extra_paths=("src/Cafe.java",),
        extra_syms=(
            ("ex.Caf\u00e9", "class", "src/Cafe.java", 1, 20),
            ("ex.Caf\u00e9.run", "method", "src/Cafe.java", 3, 10),
        ),
        extra_facts=(_register_fact(9, "ex.Caf\u00e9.run"),),
    )
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        sql_res, old_res = _sql_and_callgraph_reach(conn, "ex.Caf\u00e9.run", repo, monkeypatch)
    finally:
        conn.close()
    assert sql_res == old_res
    assert [c["entrypoint"]["symbol_fqname"] for c in sql_res["chains"]] == ["ex.Job.run"]


def test_sql_reach_dispatch_matches_callgraph_for_self_call_and_fact_only_callee(
    tmp_path: Path, monkeypatch
) -> None:
    repo, db_path = _build_synthetic_db(
        tmp_path,
        extra_paths=("src/H.java", "src/HA.java", "src/HB.java"),
        extra_syms=(
            ("ex.H", "interface", "src/H.java", 1, 20),
            ("ex.H.handle", "method", "src/H.java", 3, 10),
            ("ex.HA", "class", "src/HA.java", 1, 20),
            ("ex.HA.handle", "method", "src/HA.java", 3, 10),
            ("ex.HB", "class", "src/HB.java", 1, 20),
            ("ex.HB.handle", "method", "src/HB.java", 3, 10),
        ),
        extra_edges=(
            ("ex.H.handle", "ex.H.handle", "src/H.java", 5),
            ("ex.HA.handle", "ex.Leaf.save", "src/HA.java", 5),
        ),
        extra_rels=(
            ("ex.HA", "ex.H", "implements", "src/HA.java", 1, "scip"),
            ("ex.HB", "ex.H", "implements", "src/HB.java", 1, "scip"),
            ("ex.HA.handle", "ex.H.handle", "overrides", "src/HA.java", 3, "scip"),
            ("ex.HB.handle", "ex.H.handle", "overrides", "src/HB.java", 3, "scip"),
        ),
        extra_facts=(_register_fact(11, "ex.H.handle"),),
    )
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        for kw in ({"fanout_cap": 5}, {"fanout_cap": 1}):
            sql_res, old_res = _sql_and_callgraph_reach(
                conn, "ex.HA.handle", repo, monkeypatch, **kw
            )
            assert sql_res == old_res, f"Mismatch for {kw}"
    finally:
        conn.close()
    assert sql_res["dispatch_dropped"] == []


def test_sql_reach_register_tie_break_follows_fact_line_order(tmp_path: Path, monkeypatch) -> None:
    repo, db_path = _build_synthetic_db(
        tmp_path,
        extra_paths=("src/boot.py", "src/cb.py"),
        languages={"src/boot.py": "python", "src/cb.py": "python"},
        extra_syms=(
            ("ex.Boot", "class", "src/boot.py", 1, 30),
            ("ex.Boot.main", "method", "src/boot.py", 2, 20),
            ("ex.Cb", "class", "src/cb.py", 1, 20),
            ("ex.Cb.run", "method", "src/cb.py", 3, 10),
        ),
        extra_edges=(("ex.Job.run", "ex.Boot.main", "src/Job.java", 6),),
        extra_facts=(
            _register_fact(5, "ex.Cb", "src/boot.py"),
            _register_fact(8, "ex.Cb.run", "src/boot.py"),
        ),
    )
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        sql_res, old_res = _sql_and_callgraph_reach(conn, "ex.Cb.run", repo, monkeypatch)
    finally:
        conn.close()
    assert sql_res == old_res
    edges = sql_res["chains"][0]["edges"]
    assert [(e["kind"], e["line"]) for e in edges] == [("call", 6), ("registers", 5)]


def test_sql_reach_duplicate_fqname_uses_callgraph_symbol_row(tmp_path: Path, monkeypatch) -> None:
    repo, db_path = _build_synthetic_db(
        tmp_path,
        extra_paths=("src/z/H.java", "src/a/H.java", "src/HA.java", "src/HB.java"),
        units={"src/a/H.java": "u2"},
        extra_syms=(
            ("ex.H", "interface", "src/z/H.java", 1, 20),
            ("ex.H.handle", "method", "src/z/H.java", 3, 10),
            ("ex.HA", "class", "src/HA.java", 1, 20),
            ("ex.HA.handle", "method", "src/HA.java", 3, 10),
            ("ex.HB", "class", "src/HB.java", 1, 20),
            ("ex.HB.handle", "method", "src/HB.java", 3, 10),
        ),
        extra_edges=(
            ("ex.Svc.step", "ex.H.handle", "src/Service.java", 10),
            ("ex.HA.handle", "ex.Leaf.save", "src/HA.java", 5),
        ),
        extra_rels=(
            ("ex.HA", "ex.H", "implements", "src/HA.java", 1, "scip"),
            ("ex.HB", "ex.H", "implements", "src/HB.java", 1, "scip"),
            ("ex.HA.handle", "ex.H.handle", "overrides", "src/HA.java", 3, "scip"),
            ("ex.HB.handle", "ex.H.handle", "overrides", "src/HB.java", 3, "scip"),
        ),
    )
    conn = sqlite3.connect(db_path)
    conn.execute(
        "INSERT INTO symbols (fqname, name, kind, file_path, start_line, end_line, start_col, "
        "end_col, visibility, body_sha256) "
        "VALUES ('ex.H', 'H', 'interface', 'src/a/H.java', 1, 20, 0, 10, 'public', ?)",
        ("0" * 64,),
    )
    conn.commit()
    conn.row_factory = sqlite3.Row
    try:
        sql_res, old_res = _sql_and_callgraph_reach(
            conn, "ex.Leaf.save", repo, monkeypatch, fanout_cap=1
        )
    finally:
        conn.close()
    assert sql_res == old_res
    assert {"symbol": "ex.H.handle", "implementations": 2} in sql_res["dispatch_dropped"]


def test_sql_reach_matches_callgraph_for_boot_http_and_class_callbacks(
    tmp_path: Path, monkeypatch
) -> None:
    repo, db_path = _build_synthetic_db(
        tmp_path,
        extra_paths=("src/App.java", "src/Sched.java", "src/ui.ts", "src/cb.ts"),
        languages={"src/ui.ts": "typescript", "src/cb.ts": "typescript"},
        extra_syms=(
            ("ex.App", "class", "src/App.java", 1, 20),
            ("ex.App.main", "method", "src/App.java", 3, 10),
            ("ex.Sched", "class", "src/Sched.java", 1, 20),
            ("ex.Sched.tick", "method", "src/Sched.java", 3, 10),
            ("ex.Ui", "class", "src/ui.ts", 1, 20),
            ("ex.Ui.submit", "method", "src/ui.ts", 3, 10),
            ("ex.Cb", "class", "src/cb.ts", 1, 20),
            ("ex.Cb.handleEvent", "method", "src/cb.ts", 3, 10),
        ),
        extra_edges=(
            ("ex.Sched.tick", "ex.Leaf.save", "src/Sched.java", 5),
            ("ex.Cb.handleEvent", "ex.Leaf.save", "src/cb.ts", 5),
        ),
        extra_entrypoints=(
            ("main", "main", None, "main(String[])", "src/App.java", 3, "ex.App.main"),
            ("scheduled", "tick", None, "0 * * * *", "src/Sched.java", 3, "ex.Sched.tick"),
            ("api_call", "submit", "POST", "/items", "src/ui.ts", 4, None),
            ("job", "submit", None, "UiJob", "src/ui.ts", 3, "ex.Ui.submit"),
        ),
        extra_facts=(
            {
                "file_path": "src/App.java",
                "line": 5,
                "kind": "call",
                "name_text": "SpringApplication.run",
                "name_fqname": "org.springframework.boot.SpringApplication.run",
                "args_json": "[]",
            },
            _register_fact(6, "ex.Cb", "src/ui.ts"),
        ),
    )
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    kinds: set[str] = set()
    try:
        for sym in ("ex.Leaf.save", "ex.Api.post"):
            sql_res, old_res = _sql_and_callgraph_reach(conn, sym, repo, monkeypatch)
            assert sql_res == old_res, f"Mismatch for {sym}"
            kinds |= {e["kind"] for c in sql_res["chains"] for e in c["edges"]}
    finally:
        conn.close()
    assert {"boots", "http_request", "registers"} <= kinds
