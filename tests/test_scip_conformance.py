"""Tests for SCIP vs fast-reader call-edge conformance measurement."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from arch_indexer.bench.scip_conformance import compare_indexes, format_report
from arch_indexer.core.store import IndexStore


def _populate_store(
    db_path: Path,
    *,
    files: list[dict] | None = None,
    symbols: list[dict] | None = None,
    call_edges: list[dict] | None = None,
    unresolved_refs: list[dict] | None = None,
) -> Path:
    store = IndexStore(db_path)
    try:
        if files:
            store.insert_files(files)
        if symbols:
            store.insert_symbols(symbols)
        if call_edges:
            store.replace_call_edges(call_edges)
        if unresolved_refs:
            store.insert_unresolved_refs(unresolved_refs)
        store.conn.commit()
    finally:
        store.close()
    return db_path


def _file_rec(
    path: str,
    *,
    language: str = "python",
    sha256: str = "abc123",
    tier: str = "scip",
) -> dict:
    return {
        "path": path,
        "language": language,
        "sha256": sha256,
        "line_count": 50,
        "module": path.rsplit(".", 1)[0].replace("/", "."),
        "tier": tier,
    }


def _sym_rec(
    fqname: str,
    name: str,
    file_path: str,
    start_line: int,
    *,
    end_line: int | None = None,
    kind: str = "function",
) -> dict:
    return {
        "fqname": fqname,
        "name": name,
        "kind": kind,
        "file_path": file_path,
        "start_line": start_line,
        "end_line": end_line if end_line is not None else start_line + 3,
        "body_sha256": f"body-{fqname}-{start_line}",
    }


def _edge_rec(
    caller: str,
    callee: str,
    file_path: str,
    line: int,
    *,
    edge_kind: str = "call",
) -> dict:
    return {
        "caller_fqname": caller,
        "callee_fqname": callee,
        "file_path": file_path,
        "line": line,
        "edge_kind": edge_kind,
    }


def test_exact_match_ignores_fqname_differences(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("scip::app.handler", "handler", "app.py", 1),
            _sym_rec("scip::lib.helper", "helper", "lib.py", 12),
        ],
        call_edges=[_edge_rec("scip::app.handler", "scip::lib.helper", "app.py", 3)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.handler", "handler", "app.py", 1),
            _sym_rec("lib.helper", "helper", "lib.py", 12),
        ],
        call_edges=[_edge_rec("app.handler", "lib.helper", "app.py", 3)],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["coverage_too_low"] is False
    assert py["matched"] == 1
    assert py["judged"] == 1
    assert py["wrong"] == 0
    assert py["missed"] == 0
    assert py["not_judged"] == 0
    assert py["precision"] == 1.0
    assert py["recall"] == 1.0


def test_wrong_target_of_same_name(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.py", tier="scip"),
            _file_rec("a_lib.py", tier="scip"),
            _file_rec("b_lib.py", tier="scip"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("a_lib.save", "save", "a_lib.py", 5),
            _sym_rec("b_lib.save", "save", "b_lib.py", 8),
        ],
        call_edges=[_edge_rec("app.main", "a_lib.save", "app.py", 10)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("a_lib.py", tier="tree-sitter"),
            _file_rec("b_lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("a_lib.save", "save", "a_lib.py", 5),
            _sym_rec("b_lib.save", "save", "b_lib.py", 8),
        ],
        call_edges=[_edge_rec("app.main", "b_lib.save", "app.py", 10)],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["matched"] == 0
    assert py["judged"] == 1
    assert py["wrong"] == 1
    assert py["missed"] == 1
    assert py["not_judged"] == 0
    assert py["precision"] == 0.0
    assert py["recall"] == 0.0
    kinds = {m["kind"]: m for m in py["mismatches"]}
    assert "wrong_target_same_name" in kinds
    assert kinds["wrong_target_same_name"]["examples"] == ["app.py:10"]


def test_missed_link(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.compute", "compute", "lib.py", 7),
        ],
        call_edges=[_edge_rec("app.main", "lib.compute", "app.py", 4)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.compute", "compute", "lib.py", 7),
        ],
        unresolved_refs=[
            {
                "file_path": "app.py",
                "line": 4,
                "raw_symbol": "compute",
                "language": "python",
                "ref_kind": "call",
            }
        ],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["matched"] == 0
    assert py["missed"] == 1
    assert py["wrong"] == 0
    assert py["recall"] == 0.0
    kinds = {m["kind"]: m for m in py["mismatches"]}
    assert "missed_no_target_found" in kinds
    assert kinds["missed_no_target_found"]["examples"] == ["app.py:4"]


def test_two_calls_on_one_line(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.first", "first", "lib.py", 5),
            _sym_rec("lib.second", "second", "lib.py", 20),
        ],
        call_edges=[
            _edge_rec("app.main", "lib.first", "app.py", 10),
            _edge_rec("app.main", "lib.second", "app.py", 10),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.first", "first", "lib.py", 5),
            _sym_rec("lib.second", "second", "lib.py", 20),
        ],
        call_edges=[
            _edge_rec("app.main", "lib.first", "app.py", 10),
        ],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["matched"] == 1
    assert py["missed"] == 1
    assert py["wrong"] == 0
    assert py["judged"] == 1
    assert py["precision"] == 1.0
    assert py["recall"] == 0.5


def test_fast_reader_links_in_compiler_index_left_out(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.py", tier="scip"),
            _file_rec("fallback.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("app.real_callee", "real_callee", "app.py", 20),
            _sym_rec("app.poly", "poly", "app.py", 30),
            _sym_rec("fallback.fn", "fn", "fallback.py", 1),
        ],
        call_edges=[
            _edge_rec("app.main", "app.real_callee", "app.py", 5, edge_kind="call"),
            _edge_rec("app.main", "app.poly", "app.py", 5, edge_kind="dispatch"),
            _edge_rec("app.main", "app.real_callee", "app.py", 6, edge_kind="registers"),
            _edge_rec("<module>", "app.main", "app.py", 1, edge_kind="boot"),
            _edge_rec("fallback.fn", "app.real_callee", "fallback.py", 3, edge_kind="call"),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("fallback.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("app.real_callee", "real_callee", "app.py", 20),
        ],
        call_edges=[
            _edge_rec("app.main", "app.real_callee", "app.py", 5, edge_kind="call"),
        ],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["files_covered"] == 1
    assert py["files_total"] == 2
    assert py["matched"] == 1
    assert py["missed"] == 0
    assert py["excluded_non_call_edges"] == 3
    assert py["excluded_non_compiler_file_edges"] == 1


def test_file_with_different_sha256_left_out(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("same.py", sha256="aaa", tier="scip"),
            _file_rec("changed.py", sha256="old", tier="scip"),
        ],
        symbols=[
            _sym_rec("same.a", "a", "same.py", 1),
            _sym_rec("same.b", "b", "same.py", 10),
            _sym_rec("changed.x", "x", "changed.py", 1),
        ],
        call_edges=[
            _edge_rec("same.a", "same.b", "same.py", 2),
            _edge_rec("changed.x", "same.b", "changed.py", 3),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("same.py", sha256="aaa", tier="tree-sitter"),
            _file_rec("changed.py", sha256="new", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("same.a", "a", "same.py", 1),
            _sym_rec("same.b", "b", "same.py", 10),
        ],
        call_edges=[_edge_rec("same.a", "same.b", "same.py", 2)],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["files_covered"] == 1
    assert py["files_total"] == 2
    assert py["matched"] == 1
    assert py["missed"] == 0


def test_coverage_below_half_prints_coverage_too_low(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("f1.py", tier="scip"),
            _file_rec("f2.py", tier="tree-sitter"),
            _file_rec("f3.py", tier="tree-sitter"),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("f1.py", tier="tree-sitter"),
            _file_rec("f2.py", tier="tree-sitter"),
            _file_rec("f3.py", tier="tree-sitter"),
        ],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["files_covered"] == 1
    assert py["files_total"] == 3
    assert py["coverage_too_low"] is True
    assert py["precision"] is None
    assert py["recall"] is None
    text = format_report(report)
    assert "coverage too low" in text


def test_outside_target_counted_separately(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.ts", language="typescript", tier="scip")],
        symbols=[_sym_rec("app.run", "run", "app.ts", 1)],
        call_edges=[_edge_rec("app.run", "external.pkg.fetch", "app.ts", 4)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[_file_rec("app.ts", language="typescript", tier="tree-sitter")],
        symbols=[_sym_rec("app.run", "run", "app.ts", 1)],
        call_edges=[
            _edge_rec("app.run", "external.pkg.fetch", "app.ts", 4),
            _edge_rec("app.run", "other.ext.log", "app.ts", 5),
        ],
    )

    report = compare_indexes(a_db, b_db)
    ts = report["languages"]["typescript"]
    assert ts["outside_repo_compiler"] == 1
    assert ts["outside_repo_fast"] == 2
    assert ts["ambiguous_origin_edges"] == 1
    assert ts["matched"] == 0
    assert ts["judged"] == 0
    assert ts["wrong"] == 0
    assert ts["missed"] == 0
    text = format_report(report)
    assert "cannot be told apart" in text.lower() or "ambiguous" in text.lower()


def test_empty_database(tmp_path: Path) -> None:
    a_db = _populate_store(tmp_path / "a.db")
    b_db = _populate_store(tmp_path / "b.db")

    report = compare_indexes(a_db, b_db)
    assert report["languages"] == {}
    text = format_report(report)
    assert "No files" in text or "empty" in text.lower()


def test_not_judged_when_compiler_has_no_link_on_line(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.helper", "helper", "lib.py", 5),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.helper", "helper", "lib.py", 5),
        ],
        call_edges=[_edge_rec("app.main", "lib.helper", "app.py", 20)],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["not_judged"] == 1
    assert py["not_judged_no_compiler_link"] == 1
    assert py["not_judged_other_name"] == 0
    assert py["wrong"] == 0
    assert py["judged"] == 0
    assert py["matched"] == 0
    assert py["missed"] == 0
    text = format_report(report)
    assert "not_judged_no_compiler_link=1" in text
    assert "not_judged_other_name=0" in text


def test_cli_json_output_and_determinism(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.helper", "helper", "lib.py", 5),
        ],
        call_edges=[_edge_rec("app.main", "lib.helper", "app.py", 3)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.helper", "helper", "lib.py", 5),
        ],
        call_edges=[_edge_rec("app.main", "lib.helper", "app.py", 3)],
    )
    out_json = tmp_path / "out.json"
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}

    res1 = subprocess.run(
        [
            sys.executable,
            "-m",
            "arch_indexer.bench.scip_conformance",
            "--compiler-index",
            str(a_db),
            "--fast-index",
            str(b_db),
            "--json",
            str(out_json),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    res2 = subprocess.run(
        [
            sys.executable,
            "-m",
            "arch_indexer.bench.scip_conformance",
            "--compiler-index",
            str(a_db),
            "--fast-index",
            str(b_db),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert res1.stdout == res2.stdout
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["languages"]["python"]["precision"] == 1.0
    assert data["languages"]["python"]["recall"] == 1.0


def test_target_file_with_different_sha256_left_out(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.py", sha256="same", tier="scip"),
            _file_rec("lib.py", sha256="old", tier="scip"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.helper", "helper", "lib.py", 10),
        ],
        call_edges=[_edge_rec("app.main", "lib.helper", "app.py", 3)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", sha256="same", tier="tree-sitter"),
            _file_rec("lib.py", sha256="new", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.helper", "helper", "lib.py", 15),
        ],
        call_edges=[_edge_rec("app.main", "lib.helper", "app.py", 3)],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["files_covered"] == 1
    assert py["files_total"] == 2
    assert py["matched"] == 0
    assert py["wrong"] == 0
    assert py["missed"] == 0
    assert py["not_judged"] == 0


def test_same_line_multiple_mismatches_counted_per_edge(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.first", "first", "lib.py", 5),
            _sym_rec("lib.second", "second", "lib.py", 20),
        ],
        call_edges=[
            _edge_rec("app.main", "lib.first", "app.py", 10),
            _edge_rec("app.main", "lib.second", "app.py", 10),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.first", "first", "lib.py", 5),
            _sym_rec("lib.second", "second", "lib.py", 20),
        ],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["missed"] == 2
    kinds = {m["kind"]: m for m in py["mismatches"]}
    assert kinds["missed_cross_file_call"]["count"] == 2
    assert kinds["missed_cross_file_call"]["examples"] == ["app.py:10"]


def test_decorated_python_function_matches_by_span(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("scip::app.run", "run", "app.py", 1, end_line=8),
            _sym_rec("scip::lib.compute", "compute", "lib.py", 11, end_line=15),
        ],
        call_edges=[_edge_rec("scip::app.run", "scip::lib.compute", "app.py", 4)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.run", "run", "app.py", 1, end_line=8),
            _sym_rec("lib.compute", "compute", "lib.py", 10, end_line=15),
        ],
        call_edges=[_edge_rec("app.run", "lib.compute", "app.py", 4)],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["matched"] == 1
    assert py["wrong"] == 0
    assert py["missed"] == 0
    assert py["precision"] == 1.0
    assert py["recall"] == 1.0


def test_annotated_java_method_matches_by_span(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("App.java", language="java", tier="scip"),
            _file_rec("Service.java", language="java", tier="scip"),
        ],
        symbols=[
            _sym_rec("scip::App.main", "main", "App.java", 2, end_line=10, kind="method"),
            _sym_rec("scip::Service.save", "save", "Service.java", 11, end_line=16, kind="method"),
        ],
        call_edges=[_edge_rec("scip::App.main", "scip::Service.save", "App.java", 5)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("App.java", language="java", tier="tree-sitter"),
            _file_rec("Service.java", language="java", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("App.main", "main", "App.java", 1, end_line=10, kind="method"),
            _sym_rec("Service.save", "save", "Service.java", 10, end_line=16, kind="method"),
        ],
        call_edges=[_edge_rec("App.main", "Service.save", "App.java", 5)],
    )

    report = compare_indexes(a_db, b_db)
    java = report["languages"]["java"]
    assert java["matched"] == 1
    assert java["wrong"] == 0
    assert java["missed"] == 0
    assert java["precision"] == 1.0
    assert java["recall"] == 1.0


def test_nested_symbols_same_name_choose_smallest_enclosing_span(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=10),
            _sym_rec("lib.outer_helper", "helper", "lib.py", 1, end_line=50, kind="class"),
            _sym_rec("lib.inner_helper", "helper", "lib.py", 10, end_line=15),
        ],
        call_edges=[
            _edge_rec("app.main", "lib.outer_helper", "app.py", 5),
            _edge_rec("app.main", "lib.inner_helper", "app.py", 5),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=10),
            _sym_rec("lib.inner_helper", "helper", "lib.py", 11, end_line=14),
        ],
        call_edges=[_edge_rec("app.main", "lib.inner_helper", "app.py", 5)],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["matched"] == 1
    assert py["missed"] == 1
    assert py["wrong"] == 0
    kinds = {m["kind"]: m for m in py["mismatches"]}
    assert "missed_constructor_or_class" in kinds
    assert "missed_cross_file_call" not in kinds


def test_not_judged_other_name_reported_with_examples(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", tier="scip"), _file_rec("lib.py", tier="scip")],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.alpha", "alpha", "lib.py", 5),
            _sym_rec("lib.beta", "beta", "lib.py", 15),
        ],
        call_edges=[
            _edge_rec("app.main", "lib.alpha", "app.py", 10),
            _edge_rec("app.main", "lib.alpha", "app.py", 11),
            _edge_rec("app.main", "lib.alpha", "app.py", 12),
            _edge_rec("app.main", "lib.alpha", "app.py", 13),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("lib.alpha", "alpha", "lib.py", 5),
            _sym_rec("lib.beta", "beta", "lib.py", 15),
        ],
        call_edges=[
            _edge_rec("app.main", "lib.beta", "app.py", 10),
            _edge_rec("app.main", "lib.beta", "app.py", 11),
            _edge_rec("app.main", "lib.beta", "app.py", 12),
            _edge_rec("app.main", "lib.beta", "app.py", 13),
        ],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["not_judged"] == 4
    assert py["not_judged_other_name"] == 4
    assert py["not_judged_no_compiler_link"] == 0
    assert py["not_judged_other_name_examples"] == ["app.py:10", "app.py:11", "app.py:12"]
    text = format_report(report)
    assert "not_judged_no_compiler_link=0" in text
    assert "not_judged_other_name=4" in text
    assert "app.py:10, app.py:11, app.py:12" in text


def test_duplicate_fqname_symbols_match_any_row(tmp_path: Path) -> None:
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.py", tier="scip"),
            _file_rec("a_mod.py", tier="scip"),
            _file_rec("b_mod.py", tier="scip"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("shared.helper", "helper", "a_mod.py", 5, end_line=8),
            _sym_rec("shared.helper", "helper", "b_mod.py", 20, end_line=24),
        ],
        call_edges=[_edge_rec("app.main", "shared.helper", "app.py", 3)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", tier="tree-sitter"),
            _file_rec("a_mod.py", tier="tree-sitter"),
            _file_rec("b_mod.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1),
            _sym_rec("a_mod.helper", "helper", "a_mod.py", 5, end_line=8),
        ],
        call_edges=[_edge_rec("app.main", "a_mod.helper", "app.py", 3)],
    )

    report = compare_indexes(a_db, b_db)
    py = report["languages"]["python"]
    assert py["matched"] == 1
    assert py["wrong"] == 0
    assert py["missed"] == 0
    assert py["precision"] == 1.0
    assert py["recall"] == 1.0
