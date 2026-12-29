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
    references: list[dict] | None = None,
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
        if references:
            store.insert_references(references)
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


def _ref_rec(
    symbol_fqname: str,
    file_path: str,
    line: int,
    col: int,
    *,
    ref_kind: str = "call",
) -> dict:
    return {
        "symbol_fqname": symbol_fqname,
        "file_path": file_path,
        "line": line,
        "col": col,
        "ref_kind": ref_kind,
        "ref_role": None,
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


def _write_repo_file(repo: Path, rel_path: str, content: str) -> str:
    import hashlib

    full = repo / rel_path
    full.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8")
    full.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def test_function_passed_as_argument_is_mention_not_missed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "def main():\n    apply(helper)\n"
    lib_src = "def apply(fn):\n    return fn()\n\ndef helper():\n    return 1\n"
    app_sha = _write_repo_file(repo, "app.py", app_src)
    lib_sha = _write_repo_file(repo, "lib.py", lib_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", sha256=app_sha), _file_rec("lib.py", sha256=lib_sha)],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=2),
            _sym_rec("lib.apply", "apply", "lib.py", 1, end_line=2),
            _sym_rec("lib.helper", "helper", "lib.py", 4, end_line=5),
        ],
        call_edges=[
            _edge_rec("app.main", "lib.apply", "app.py", 2),
            _edge_rec("app.main", "lib.helper", "app.py", 2),
        ],
        references=[
            _ref_rec("lib.apply", "app.py", 2, 4),
            _ref_rec("lib.helper", "app.py", 2, 10),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", sha256=app_sha, tier="tree-sitter"),
            _file_rec("lib.py", sha256=lib_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=2),
            _sym_rec("lib.apply", "apply", "lib.py", 1, end_line=2),
            _sym_rec("lib.helper", "helper", "lib.py", 4, end_line=5),
        ],
        call_edges=[_edge_rec("app.main", "lib.apply", "app.py", 2)],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    py = report["languages"]["python"]
    assert py["matched"] == 1
    assert py["missed"] == 0
    assert py["mentions"] == 1
    assert py["recall"] == 1.0
    assert py["old_recall"] == 0.5
    text = format_report(report)
    assert "mentions=1" in text


def test_function_stored_in_list_is_mention_not_missed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "def main():\n    handlers = [helper]\n    return handlers\n"
    lib_src = "def helper():\n    return 1\n"
    app_sha = _write_repo_file(repo, "app.py", app_src)
    lib_sha = _write_repo_file(repo, "lib.py", lib_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", sha256=app_sha), _file_rec("lib.py", sha256=lib_sha)],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=3),
            _sym_rec("lib.helper", "helper", "lib.py", 1, end_line=2),
        ],
        call_edges=[_edge_rec("app.main", "lib.helper", "app.py", 2)],
        references=[_ref_rec("lib.helper", "app.py", 2, 16)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", sha256=app_sha, tier="tree-sitter"),
            _file_rec("lib.py", sha256=lib_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=3),
            _sym_rec("lib.helper", "helper", "lib.py", 1, end_line=2),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    py = report["languages"]["python"]
    assert py["missed"] == 0
    assert py["mentions"] == 1


def test_method_reference_without_call_is_mention(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "def main(svc):\n    cb = svc.save\n    return cb\n"
    svc_src = "class Svc:\n    def save(self):\n        pass\n"
    app_sha = _write_repo_file(repo, "app.py", app_src)
    svc_sha = _write_repo_file(repo, "svc.py", svc_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", sha256=app_sha), _file_rec("svc.py", sha256=svc_sha)],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=3),
            _sym_rec("svc.Svc.save", "save", "svc.py", 2, end_line=3, kind="method"),
        ],
        call_edges=[_edge_rec("app.main", "svc.Svc.save", "app.py", 2)],
        references=[_ref_rec("svc.Svc.save", "app.py", 2, 13)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", sha256=app_sha, tier="tree-sitter"),
            _file_rec("svc.py", sha256=svc_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=3),
            _sym_rec("svc.Svc.save", "save", "svc.py", 2, end_line=3, kind="method"),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    py = report["languages"]["python"]
    assert py["missed"] == 0
    assert py["mentions"] == 1


def test_new_foo_constructor_matches_class(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "export function main() {\n  return new Foo();\n}\n"
    foo_src = "export class Foo {\n  constructor() {}\n}\n"
    app_sha = _write_repo_file(repo, "app.ts", app_src)
    foo_sha = _write_repo_file(repo, "foo.ts", foo_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.ts", language="typescript", sha256=app_sha),
            _file_rec("foo.ts", language="typescript", sha256=foo_sha),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.ts", 1, end_line=3),
            _sym_rec("foo.Foo", "Foo", "foo.ts", 1, end_line=3, kind="class"),
            _sym_rec(
                "foo.Foo.<constructor>",
                "<constructor>",
                "foo.ts",
                2,
                end_line=2,
                kind="method",
            ),
        ],
        call_edges=[_edge_rec("app.main", "foo.Foo.<constructor>", "app.ts", 2)],
        references=[_ref_rec("foo.Foo.<constructor>", "app.ts", 2, 13)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.ts", language="typescript", sha256=app_sha, tier="tree-sitter"),
            _file_rec("foo.ts", language="typescript", sha256=foo_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.ts", 1, end_line=3),
            _sym_rec("foo.Foo", "Foo", "foo.ts", 1, end_line=3, kind="class"),
        ],
        call_edges=[_edge_rec("app.main", "foo.Foo", "app.ts", 2)],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    ts = report["languages"]["typescript"]
    assert ts["matched"] == 1
    assert ts["judged"] == 1
    assert ts["wrong"] == 0
    assert ts["missed"] == 0
    assert ts["not_judged"] == 0
    assert ts["mentions"] == 0
    assert ts["precision"] == 1.0
    assert ts["recall"] == 1.0
    assert ts["old_recall"] == 0.0


def test_new_foo_linked_to_wrong_class_same_name_is_wrong(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "export function main() {\n  return new Foo();\n}\n"
    a_foo_src = "export class Foo {\n  constructor() {}\n}\n"
    b_foo_src = "export class Foo {\n  constructor() {}\n}\n"
    app_sha = _write_repo_file(repo, "app.ts", app_src)
    a_sha = _write_repo_file(repo, "a_foo.ts", a_foo_src)
    b_sha = _write_repo_file(repo, "b_foo.ts", b_foo_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.ts", language="typescript", sha256=app_sha),
            _file_rec("a_foo.ts", language="typescript", sha256=a_sha),
            _file_rec("b_foo.ts", language="typescript", sha256=b_sha),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.ts", 1, end_line=3),
            _sym_rec("a_foo.Foo", "Foo", "a_foo.ts", 1, end_line=3, kind="class"),
            _sym_rec(
                "a_foo.Foo.<constructor>",
                "<constructor>",
                "a_foo.ts",
                2,
                end_line=2,
                kind="method",
            ),
            _sym_rec("b_foo.Foo", "Foo", "b_foo.ts", 1, end_line=3, kind="class"),
        ],
        call_edges=[_edge_rec("app.main", "a_foo.Foo.<constructor>", "app.ts", 2)],
        references=[_ref_rec("a_foo.Foo.<constructor>", "app.ts", 2, 13)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.ts", language="typescript", sha256=app_sha, tier="tree-sitter"),
            _file_rec("a_foo.ts", language="typescript", sha256=a_sha, tier="tree-sitter"),
            _file_rec("b_foo.ts", language="typescript", sha256=b_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.ts", 1, end_line=3),
            _sym_rec("a_foo.Foo", "Foo", "a_foo.ts", 1, end_line=3, kind="class"),
            _sym_rec("b_foo.Foo", "Foo", "b_foo.ts", 1, end_line=3, kind="class"),
        ],
        call_edges=[_edge_rec("app.main", "b_foo.Foo", "app.ts", 2)],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    ts = report["languages"]["typescript"]
    assert ts["matched"] == 0
    assert ts["judged"] == 1
    assert ts["wrong"] == 1
    assert ts["missed"] == 1
    assert ts["not_judged"] == 0
    assert ts["precision"] == 0.0
    assert ts["recall"] == 0.0


def test_bare_decorator_is_real_call_not_mention(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "@dec\ndef handler():\n    pass\n"
    lib_src = "def dec(fn):\n    return fn\n"
    app_sha = _write_repo_file(repo, "app.py", app_src)
    lib_sha = _write_repo_file(repo, "lib.py", lib_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", sha256=app_sha), _file_rec("lib.py", sha256=lib_sha)],
        symbols=[
            _sym_rec("app.handler", "handler", "app.py", 1, end_line=3),
            _sym_rec("lib.dec", "dec", "lib.py", 1, end_line=2),
        ],
        call_edges=[_edge_rec("app.handler", "lib.dec", "app.py", 1)],
        references=[_ref_rec("lib.dec", "app.py", 1, 1)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", sha256=app_sha, tier="tree-sitter"),
            _file_rec("lib.py", sha256=lib_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.handler", "handler", "app.py", 1, end_line=3),
            _sym_rec("lib.dec", "dec", "lib.py", 1, end_line=2),
        ],
        call_edges=[_edge_rec("app.handler", "lib.dec", "app.py", 1)],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    py = report["languages"]["python"]
    assert py["matched"] == 1
    assert py["missed"] == 0
    assert py["mentions"] == 0
    assert py["recall"] == 1.0


def test_call_broken_over_two_lines_is_real_call(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "def main(svc):\n    svc\n    .save(\n        1\n    )\n"
    svc_src = "class Svc:\n    def save(self, x):\n        pass\n"
    app_sha = _write_repo_file(repo, "app.py", app_src)
    svc_sha = _write_repo_file(repo, "svc.py", svc_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", sha256=app_sha), _file_rec("svc.py", sha256=svc_sha)],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=5),
            _sym_rec("svc.Svc.save", "save", "svc.py", 2, end_line=3, kind="method"),
        ],
        call_edges=[_edge_rec("app.main", "svc.Svc.save", "app.py", 3)],
        references=[_ref_rec("svc.Svc.save", "app.py", 3, 5)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", sha256=app_sha, tier="tree-sitter"),
            _file_rec("svc.py", sha256=svc_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 1, end_line=5),
            _sym_rec("svc.Svc.save", "save", "svc.py", 2, end_line=3, kind="method"),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    py = report["languages"]["python"]
    assert py["missed"] == 1
    assert py["mentions"] == 0
    assert py["recall"] == 0.0


def test_non_ascii_line_before_call_uses_codepoint_columns(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = '# café naïve résumé\ndef main():\n    s = "héllo"; helper()\n'
    lib_src = "def helper():\n    return 1\n"
    app_sha = _write_repo_file(repo, "app.py", app_src)
    lib_sha = _write_repo_file(repo, "lib.py", lib_src)
    helper_col = '    s = "héllo"; '.index("") + len('    s = "héllo"; ')

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("app.py", sha256=app_sha), _file_rec("lib.py", sha256=lib_sha)],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 2, end_line=3),
            _sym_rec("lib.helper", "helper", "lib.py", 1, end_line=2),
        ],
        call_edges=[_edge_rec("app.main", "lib.helper", "app.py", 3)],
        references=[_ref_rec("lib.helper", "app.py", 3, helper_col)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.py", sha256=app_sha, tier="tree-sitter"),
            _file_rec("lib.py", sha256=lib_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app.main", "main", "app.py", 2, end_line=3),
            _sym_rec("lib.helper", "helper", "lib.py", 1, end_line=2),
        ],
        call_edges=[_edge_rec("app.main", "lib.helper", "app.py", 3)],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    py = report["languages"]["python"]
    assert py["matched"] == 1
    assert py["missed"] == 0
    assert py["mentions"] == 0
    assert py["recall"] == 1.0


def test_jsx_element_is_real_call_not_mention(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "export function App() {\n  return <Widget />;\n}\n"
    widget_src = "export function Widget() {\n  return null;\n}\n"
    app_sha = _write_repo_file(repo, "App.tsx", app_src)
    widget_sha = _write_repo_file(repo, "Widget.tsx", widget_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("App.tsx", language="typescript", sha256=app_sha),
            _file_rec("Widget.tsx", language="typescript", sha256=widget_sha),
        ],
        symbols=[
            _sym_rec("App.App", "App", "App.tsx", 1, end_line=3),
            _sym_rec("Widget.Widget", "Widget", "Widget.tsx", 1, end_line=3),
        ],
        call_edges=[_edge_rec("App.App", "Widget.Widget", "App.tsx", 2)],
        references=[_ref_rec("Widget.Widget", "App.tsx", 2, 10)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("App.tsx", language="typescript", sha256=app_sha, tier="tree-sitter"),
            _file_rec("Widget.tsx", language="typescript", sha256=widget_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("App.App", "App", "App.tsx", 1, end_line=3),
            _sym_rec("Widget.Widget", "Widget", "Widget.tsx", 1, end_line=3),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    ts = report["languages"]["typescript"]
    assert ts["missed"] == 1
    assert ts["mentions"] == 0


def test_unreadable_file_is_reported_not_skipped(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    a_db = _populate_store(
        tmp_path / "a.db",
        files=[_file_rec("missing.py"), _file_rec("lib.py")],
        symbols=[
            _sym_rec("missing.main", "main", "missing.py", 1, end_line=3),
            _sym_rec("lib.helper", "helper", "lib.py", 1, end_line=2),
        ],
        call_edges=[_edge_rec("missing.main", "lib.helper", "missing.py", 2)],
        references=[_ref_rec("lib.helper", "missing.py", 2, 4)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("missing.py", tier="tree-sitter"),
            _file_rec("lib.py", tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("missing.main", "main", "missing.py", 1, end_line=3),
            _sym_rec("lib.helper", "helper", "lib.py", 1, end_line=2),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    py = report["languages"]["python"]
    assert py["unparsed_files"] == 1
    assert py["unparsed_file_examples"] == ["missing.py"]
    assert py["missed"] == 1
    text = format_report(report)
    assert "unparsed_files" in text
    assert "missing.py" in text


def test_go_selector_calls_are_real_calls_not_mentions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "package p\n\nfunc main(x Svc) {\n\tx.Bar()\n}\n"
    svc_src = "package p\n\ntype Svc struct{}\n\nfunc (Svc) Bar() {}\n"
    app_sha = _write_repo_file(repo, "app.go", app_src)
    svc_sha = _write_repo_file(repo, "svc.go", svc_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.go", language="go", sha256=app_sha),
            _file_rec("svc.go", language="go", sha256=svc_sha),
        ],
        symbols=[
            _sym_rec("p.main", "main", "app.go", 3, end_line=5),
            _sym_rec("p.Svc.Bar", "Bar", "svc.go", 5, end_line=5, kind="method"),
        ],
        call_edges=[_edge_rec("p.main", "p.Svc.Bar", "app.go", 4)],
        references=[_ref_rec("p.Svc.Bar", "app.go", 4, 3)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.go", language="go", sha256=app_sha, tier="tree-sitter"),
            _file_rec("svc.go", language="go", sha256=svc_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("p.main", "main", "app.go", 3, end_line=5),
            _sym_rec("p.Svc.Bar", "Bar", "svc.go", 5, end_line=5, kind="method"),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    go = report["languages"]["go"]
    assert go["missed"] == 1
    assert go["mentions"] == 0
    assert go["recall"] == 0.0


def test_rust_field_and_generic_calls_are_real_calls_not_mentions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "fn main(x: Svc) {\n    x.foo();\n    g::<u8>();\n}\n"
    lib_src = "pub struct Svc;\nimpl Svc { pub fn foo(&self) {} }\npub fn g<T>() {}\n"
    app_sha = _write_repo_file(repo, "app.rs", app_src)
    lib_sha = _write_repo_file(repo, "lib.rs", lib_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.rs", language="rust", sha256=app_sha),
            _file_rec("lib.rs", language="rust", sha256=lib_sha),
        ],
        symbols=[
            _sym_rec("app::main", "main", "app.rs", 1, end_line=4),
            _sym_rec("lib::Svc::foo", "foo", "lib.rs", 2, end_line=2, kind="method"),
            _sym_rec("lib::g", "g", "lib.rs", 3, end_line=3),
        ],
        call_edges=[
            _edge_rec("app::main", "lib::Svc::foo", "app.rs", 2),
            _edge_rec("app::main", "lib::g", "app.rs", 3),
        ],
        references=[
            _ref_rec("lib::Svc::foo", "app.rs", 2, 6),
            _ref_rec("lib::g", "app.rs", 3, 4),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.rs", language="rust", sha256=app_sha, tier="tree-sitter"),
            _file_rec("lib.rs", language="rust", sha256=lib_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app::main", "main", "app.rs", 1, end_line=4),
            _sym_rec("lib::Svc::foo", "foo", "lib.rs", 2, end_line=2, kind="method"),
            _sym_rec("lib::g", "g", "lib.rs", 3, end_line=3),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    rs = report["languages"]["rust"]
    assert rs["missed"] == 2
    assert rs["mentions"] == 0
    assert rs["recall"] == 0.0


def test_csharp_invocations_and_generics_are_real_calls_not_mentions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = (
        "class App {\n"
        "  void Main(Svc x) {\n"
        "    Foo();\n"
        "    x.Bar();\n"
        "    M<int>();\n"
        "    x.Gen<int>();\n"
        "  }\n"
        "}\n"
    )
    lib_src = (
        "class Svc {\n"
        "  public void Bar() {}\n"
        "  public void Gen<T>() {}\n"
        "}\n"
    )
    app_sha = _write_repo_file(repo, "App.cs", app_src)
    lib_sha = _write_repo_file(repo, "Svc.cs", lib_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("App.cs", language="csharp", sha256=app_sha),
            _file_rec("Svc.cs", language="csharp", sha256=lib_sha),
        ],
        symbols=[
            _sym_rec("App.Main", "Main", "App.cs", 2, end_line=7, kind="method"),
            _sym_rec("App.Foo", "Foo", "App.cs", 8, end_line=8, kind="method"),
            _sym_rec("App.M", "M", "App.cs", 8, end_line=8, kind="method"),
            _sym_rec("Svc.Bar", "Bar", "Svc.cs", 2, end_line=2, kind="method"),
            _sym_rec("Svc.Gen", "Gen", "Svc.cs", 3, end_line=3, kind="method"),
        ],
        call_edges=[
            _edge_rec("App.Main", "App.Foo", "App.cs", 3),
            _edge_rec("App.Main", "Svc.Bar", "App.cs", 4),
            _edge_rec("App.Main", "App.M", "App.cs", 5),
            _edge_rec("App.Main", "Svc.Gen", "App.cs", 6),
        ],
        references=[
            _ref_rec("App.Foo", "App.cs", 3, 4),
            _ref_rec("Svc.Bar", "App.cs", 4, 6),
            _ref_rec("App.M", "App.cs", 5, 4),
            _ref_rec("Svc.Gen", "App.cs", 6, 6),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("App.cs", language="csharp", sha256=app_sha, tier="tree-sitter"),
            _file_rec("Svc.cs", language="csharp", sha256=lib_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("App.Main", "Main", "App.cs", 2, end_line=7, kind="method"),
            _sym_rec("App.Foo", "Foo", "App.cs", 8, end_line=8, kind="method"),
            _sym_rec("App.M", "M", "App.cs", 8, end_line=8, kind="method"),
            _sym_rec("Svc.Bar", "Bar", "Svc.cs", 2, end_line=2, kind="method"),
            _sym_rec("Svc.Gen", "Gen", "Svc.cs", 3, end_line=3, kind="method"),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    cs = report["languages"]["csharp"]
    assert cs["missed"] == 4
    assert cs["mentions"] == 0
    assert cs["recall"] == 0.0


def test_jsx_closing_tag_is_not_counted_as_call(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "export function App() {\n  return (\n    <Widget>\n      <span />\n    </Widget>\n  );\n}\n"
    widget_src = "export function Widget() {\n  return null;\n}\n"
    app_sha = _write_repo_file(repo, "App.tsx", app_src)
    widget_sha = _write_repo_file(repo, "Widget.tsx", widget_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("App.tsx", language="typescript", sha256=app_sha),
            _file_rec("Widget.tsx", language="typescript", sha256=widget_sha),
        ],
        symbols=[
            _sym_rec("App.App", "App", "App.tsx", 1, end_line=7),
            _sym_rec("Widget.Widget", "Widget", "Widget.tsx", 1, end_line=3),
        ],
        call_edges=[
            _edge_rec("App.App", "Widget.Widget", "App.tsx", 3),
            _edge_rec("App.App", "Widget.Widget", "App.tsx", 5),
        ],
        references=[
            _ref_rec("Widget.Widget", "App.tsx", 3, 5),
            _ref_rec("Widget.Widget", "App.tsx", 5, 6),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("App.tsx", language="typescript", sha256=app_sha, tier="tree-sitter"),
            _file_rec("Widget.tsx", language="typescript", sha256=widget_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("App.App", "App", "App.tsx", 1, end_line=7),
            _sym_rec("Widget.Widget", "Widget", "Widget.tsx", 1, end_line=3),
        ],
        call_edges=[_edge_rec("App.App", "Widget.Widget", "App.tsx", 3)],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    ts = report["languages"]["typescript"]
    assert ts["matched"] == 1
    assert ts["missed"] == 0
    assert ts["mentions"] == 1
    assert ts["recall"] == 1.0


def test_rust_macro_argument_calls_kept_as_uncertain(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = (
        "fn main(x: Svc) {\n"
        "    assert_eq!(foo(), 1);\n"
        '    println!("{}", x.bar());\n'
        "    let _v = vec![baz()];\n"
        "}\n"
    )
    lib_src = (
        "pub struct Svc;\n"
        "impl Svc { pub fn bar(&self) -> i32 { 1 } }\n"
        "pub fn foo() -> i32 { 1 }\n"
        "pub fn baz() -> i32 { 1 }\n"
    )
    app_sha = _write_repo_file(repo, "app.rs", app_src)
    lib_sha = _write_repo_file(repo, "lib.rs", lib_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.rs", language="rust", sha256=app_sha),
            _file_rec("lib.rs", language="rust", sha256=lib_sha),
        ],
        symbols=[
            _sym_rec("app::main", "main", "app.rs", 1, end_line=5),
            _sym_rec("lib::foo", "foo", "lib.rs", 3, end_line=3),
            _sym_rec("lib::Svc::bar", "bar", "lib.rs", 2, end_line=2, kind="method"),
            _sym_rec("lib::baz", "baz", "lib.rs", 4, end_line=4),
        ],
        call_edges=[
            _edge_rec("app::main", "lib::foo", "app.rs", 2),
            _edge_rec("app::main", "lib::Svc::bar", "app.rs", 3),
            _edge_rec("app::main", "lib::baz", "app.rs", 4),
        ],
        references=[
            _ref_rec("lib::foo", "app.rs", 2, 15),
            _ref_rec("lib::Svc::bar", "app.rs", 3, 21),
            _ref_rec("lib::baz", "app.rs", 4, 18),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.rs", language="rust", sha256=app_sha, tier="tree-sitter"),
            _file_rec("lib.rs", language="rust", sha256=lib_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("app::main", "main", "app.rs", 1, end_line=5),
            _sym_rec("lib::foo", "foo", "lib.rs", 3, end_line=3),
            _sym_rec("lib::Svc::bar", "bar", "lib.rs", 2, end_line=2, kind="method"),
            _sym_rec("lib::baz", "baz", "lib.rs", 4, end_line=4),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    rs = report["languages"]["rust"]
    assert rs["missed"] == 3
    assert rs["mentions"] == 0
    assert rs["uncertain"] == 3
    assert rs["recall"] == 0.0
    assert "uncertain=3" in format_report(report)


def test_csharp_conditional_access_call_is_real_call(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "class App {\n  void Main(Svc? x) {\n    x?.Foo();\n  }\n}\n"
    svc_src = "class Svc {\n  public void Foo() {}\n}\n"
    app_sha = _write_repo_file(repo, "App.cs", app_src)
    svc_sha = _write_repo_file(repo, "Svc.cs", svc_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("App.cs", language="csharp", sha256=app_sha),
            _file_rec("Svc.cs", language="csharp", sha256=svc_sha),
        ],
        symbols=[
            _sym_rec("App.Main", "Main", "App.cs", 2, end_line=4, kind="method"),
            _sym_rec("Svc.Foo", "Foo", "Svc.cs", 2, end_line=2, kind="method"),
        ],
        call_edges=[_edge_rec("App.Main", "Svc.Foo", "App.cs", 3)],
        references=[_ref_rec("Svc.Foo", "App.cs", 3, 7)],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("App.cs", language="csharp", sha256=app_sha, tier="tree-sitter"),
            _file_rec("Svc.cs", language="csharp", sha256=svc_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("App.Main", "Main", "App.cs", 2, end_line=4, kind="method"),
            _sym_rec("Svc.Foo", "Foo", "Svc.cs", 2, end_line=2, kind="method"),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    cs = report["languages"]["csharp"]
    assert cs["missed"] == 1
    assert cs["mentions"] == 0
    assert cs["uncertain"] == 0
    assert cs["recall"] == 0.0


def test_go_explicit_generic_calls_are_real_calls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    app_src = "package p\n\nfunc main() {\n\tg[int](1)\n\tpkg.H[int](2)\n}\n"
    lib_src = "package p\n\nfunc g[T any](x T) {}\n"
    pkg_src = "package pkg\n\nfunc H[T any](x T) {}\n"
    app_sha = _write_repo_file(repo, "app.go", app_src)
    lib_sha = _write_repo_file(repo, "lib.go", lib_src)
    pkg_sha = _write_repo_file(repo, "pkg/pkg.go", pkg_src)

    a_db = _populate_store(
        tmp_path / "a.db",
        files=[
            _file_rec("app.go", language="go", sha256=app_sha),
            _file_rec("lib.go", language="go", sha256=lib_sha),
            _file_rec("pkg/pkg.go", language="go", sha256=pkg_sha),
        ],
        symbols=[
            _sym_rec("p.main", "main", "app.go", 3, end_line=6),
            _sym_rec("p.g", "g", "lib.go", 3, end_line=3),
            _sym_rec("pkg.H", "H", "pkg/pkg.go", 3, end_line=3),
        ],
        call_edges=[
            _edge_rec("p.main", "p.g", "app.go", 4),
            _edge_rec("p.main", "pkg.H", "app.go", 5),
        ],
        references=[
            _ref_rec("p.g", "app.go", 4, 1),
            _ref_rec("pkg.H", "app.go", 5, 5),
        ],
    )
    b_db = _populate_store(
        tmp_path / "b.db",
        files=[
            _file_rec("app.go", language="go", sha256=app_sha, tier="tree-sitter"),
            _file_rec("lib.go", language="go", sha256=lib_sha, tier="tree-sitter"),
            _file_rec("pkg/pkg.go", language="go", sha256=pkg_sha, tier="tree-sitter"),
        ],
        symbols=[
            _sym_rec("p.main", "main", "app.go", 3, end_line=6),
            _sym_rec("p.g", "g", "lib.go", 3, end_line=3),
            _sym_rec("pkg.H", "H", "pkg/pkg.go", 3, end_line=3),
        ],
    )

    report = compare_indexes(a_db, b_db, repo_root=repo)
    go = report["languages"]["go"]
    assert go["missed"] == 2
    assert go["mentions"] == 0
    assert go["uncertain"] == 0
    assert go["recall"] == 0.0
