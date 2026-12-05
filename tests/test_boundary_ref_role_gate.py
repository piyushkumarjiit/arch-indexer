# SPDX-License-Identifier: FSL-1.1-ALv2
"""Behavioral tests for cross-language ref_role boundary gating and DS exclusions."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.ast_roles import RefRole
from arch_indexer.core.boundaries import _collect_boundaries
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph


def _java_symbols() -> tuple[dict[str, list[dict]], dict[str, dict]]:
    sym = {
        "fqname": "com.example.OrderRepo.findOrder",
        "name": "findOrder",
        "kind": "method",
        "file_path": "src/main/java/com/example/OrderRepo.java",
        "start_line": 10,
        "end_line": 40,
    }
    return {sym["file_path"]: [sym]}, {sym["fqname"]: sym}


def _python_symbols() -> tuple[dict[str, list[dict]], dict[str, dict]]:
    sym = {
        "fqname": "app.repo.fetch_items",
        "name": "fetch_items",
        "kind": "function",
        "file_path": "src/app/repo.py",
        "start_line": 5,
        "end_line": 30,
    }
    return {sym["file_path"]: [sym]}, {sym["fqname"]: sym}


def _go_symbols() -> tuple[dict[str, list[dict]], dict[str, dict]]:
    sym = {
        "fqname": "pkg.store.Load",
        "name": "Load",
        "kind": "function",
        "file_path": "internal/store/store.go",
        "start_line": 5,
        "end_line": 25,
    }
    return {sym["file_path"]: [sym]}, {sym["fqname"]: sym}


def test_java_jdbctemplate_constructor_adds_evidence_only_method_call_emits_edge() -> None:
    symbols_by_file, symbols_by_fqname = _java_symbols()
    fpath = "src/main/java/com/example/OrderRepo.java"
    unresolved_rows = [
        {
            "raw_symbol": "org.springframework.jdbc.core.JdbcTemplate",
            "file_path": fpath,
            "line": 12,
            "ref_kind": "call",
            "ref_role": RefRole.CONSTRUCTOR_CALL,
        },
        {
            "raw_symbol": "org.springframework.jdbc.core.JdbcTemplate.queryForObject",
            "file_path": fpath,
            "line": 18,
            "ref_kind": "call",
            "ref_role": RefRole.METHOD_CALL,
        },
    ]
    boundaries, candidates = _collect_boundaries(
        [],
        unresolved_rows,
        symbols_by_file,
        symbols_by_fqname,
        eco_by_file={fpath: "maven"},
    )
    assert "ds:jdbc" in boundaries
    assert boundaries["ds:jdbc"]["evidence"] == {f"{fpath}:12", f"{fpath}:18"}
    assert [(c["target"], c["line"]) for c in candidates] == [("ds:jdbc", 18)]


def test_java_jpa_criteria_and_auditing_listener_excluded() -> None:
    symbols_by_file, symbols_by_fqname = _java_symbols()
    fpath = "src/main/java/com/example/OrderRepo.java"
    unresolved_rows = [
        {
            "raw_symbol": "jakarta.persistence.criteria.CriteriaBuilder.like",
            "file_path": fpath,
            "line": 14,
            "ref_kind": "call",
            "ref_role": RefRole.METHOD_CALL,
        },
        {
            "raw_symbol": "javax.persistence.criteria.CriteriaBuilder.equal",
            "file_path": fpath,
            "line": 15,
            "ref_kind": "call",
            "ref_role": RefRole.METHOD_CALL,
        },
        {
            "raw_symbol": (
                "org.springframework.data.jpa.domain.support"
                ".AuditingEntityListener.touchForUpdate"
            ),
            "file_path": fpath,
            "line": 16,
            "ref_kind": "call",
            "ref_role": RefRole.METHOD_CALL,
        },
    ]
    boundaries, candidates = _collect_boundaries(
        [],
        unresolved_rows,
        symbols_by_file,
        symbols_by_fqname,
        eco_by_file={fpath: "maven"},
    )
    assert "ds:jpa" not in boundaries
    assert candidates == []


def test_python_sqlalchemy_constructor_and_schema_excluded_query_emits_edge() -> None:
    symbols_by_file, symbols_by_fqname = _python_symbols()
    fpath = "src/app/repo.py"
    unresolved_rows = [
        {
            "raw_symbol": "sqlalchemy.orm.Session",
            "file_path": fpath,
            "line": 8,
            "ref_kind": "call",
            "ref_role": RefRole.CONSTRUCTOR_CALL,
        },
        {
            "raw_symbol": "sqlalchemy.schema.Column",
            "file_path": fpath,
            "line": 10,
            "ref_kind": "call",
            "ref_role": RefRole.CONSTRUCTOR_CALL,
        },
        {
            "raw_symbol": "sqlalchemy.sql.schema.Table",
            "file_path": fpath,
            "line": 11,
            "ref_kind": "call",
            "ref_role": RefRole.METHOD_CALL,
        },
        {
            "raw_symbol": "sqlalchemy.orm.Session.query",
            "file_path": fpath,
            "line": 15,
            "ref_kind": "call",
            "ref_role": RefRole.METHOD_CALL,
        },
    ]
    boundaries, candidates = _collect_boundaries(
        [],
        unresolved_rows,
        symbols_by_file,
        symbols_by_fqname,
        eco_by_file={fpath: "pypi"},
    )
    assert "ds:sqlalchemy" in boundaries
    assert boundaries["ds:sqlalchemy"]["evidence"] == {f"{fpath}:8", f"{fpath}:15"}
    assert [(c["target"], c["line"]) for c in candidates] == [("ds:sqlalchemy", 15)]


def test_go_package_qualifier_and_struct_literal_emit_no_edges() -> None:
    symbols_by_file, symbols_by_fqname = _go_symbols()
    fpath = "internal/store/store.go"
    unresolved_rows = [
        {
            "raw_symbol": "database/sql",
            "file_path": fpath,
            "line": 9,
            "ref_kind": "read",
            "ref_role": RefRole.PACKAGE_QUALIFIER,
        },
        {
            "raw_symbol": "net/http.Client",
            "file_path": fpath,
            "line": 12,
            "ref_kind": "read",
            "ref_role": RefRole.STRUCT_LITERAL,
        },
    ]
    boundaries, candidates = _collect_boundaries(
        [],
        unresolved_rows,
        symbols_by_file,
        symbols_by_fqname,
        eco_by_file={fpath: "go"},
    )
    assert candidates == []
    assert "ds:sql" in boundaries


def test_legacy_ref_role_none_rejects_init_and_non_call_go() -> None:
    java_by_file, java_by_fqname = _java_symbols()
    java_path = "src/main/java/com/example/OrderRepo.java"
    _, java_candidates = _collect_boundaries(
        [],
        [
            {
                "raw_symbol": "org.springframework.jdbc.core.JdbcTemplate.<init>",
                "file_path": java_path,
                "line": 12,
                "ref_kind": "call",
            }
        ],
        java_by_file,
        java_by_fqname,
        eco_by_file={java_path: "maven"},
    )
    assert java_candidates == []

    go_by_file, go_by_fqname = _go_symbols()
    go_path = "internal/store/store.go"
    _, go_candidates = _collect_boundaries(
        [],
        [
            {
                "raw_symbol": "database/sql.DB",
                "file_path": go_path,
                "line": 10,
                "ref_kind": "read",
            }
        ],
        go_by_file,
        go_by_fqname,
        eco_by_file={go_path: "go"},
    )
    assert go_candidates == []


def test_build_graph_selects_ref_role_and_handles_legacy_schema(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    db_path = tmp_path / "index.db"

    with IndexStore(db_path) as store:
        store.conn.execute(
            "INSERT INTO files(path, sha256, language, module, tier, line_count, unit_id, "
            "ecosystem) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "src/OrderRepo.java",
                "deadbeef",
                "java",
                "example",
                "service",
                30,
                "unit:root",
                "maven",
            ),
        )
        store.conn.execute(
            "INSERT INTO symbols(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "com.example.OrderRepo.load",
                "load",
                "method",
                "src/OrderRepo.java",
                5,
                25,
                "cafe1234",
            ),
        )
        store.conn.execute(
            "INSERT INTO unresolved_refs("
            "file_path, line, raw_symbol, language, ref_kind, ref_role) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "src/OrderRepo.java",
                10,
                "org.springframework.jdbc.core.JdbcTemplate",
                "java",
                "call",
                RefRole.CONSTRUCTOR_CALL,
            ),
        )
        store.conn.execute(
            "INSERT INTO unresolved_refs("
            "file_path, line, raw_symbol, language, ref_kind, ref_role) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "src/OrderRepo.java",
                15,
                "org.springframework.jdbc.core.JdbcTemplate.queryForObject",
                "java",
                "call",
                RefRole.METHOD_CALL,
            ),
        )
        store.conn.commit()
        graph = build_graph(store, repo)

    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:jdbc"]
    assert len(ds_edges) == 1
    assert ds_edges[0]["line"] == 15
    assert ds_edges[0]["kind"] == "reads"

    # Simulate an older fixture DB lacking the ref_role column.
    legacy_db = tmp_path / "legacy.db"
    with IndexStore(legacy_db) as legacy_store:
        legacy_store.conn.execute('ALTER TABLE "references" DROP COLUMN ref_role')
        legacy_store.conn.execute("ALTER TABLE unresolved_refs DROP COLUMN ref_role")
        legacy_store.conn.execute(
            "INSERT INTO files(path, sha256, language, module, tier, line_count, unit_id, "
            "ecosystem) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "src/OrderRepo.java",
                "deadbeef",
                "java",
                "example",
                "service",
                30,
                "unit:root",
                "maven",
            ),
        )
        legacy_store.conn.execute(
            "INSERT INTO symbols(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "com.example.OrderRepo.load",
                "load",
                "method",
                "src/OrderRepo.java",
                5,
                25,
                "cafe1234",
            ),
        )
        legacy_store.conn.execute(
            "INSERT INTO unresolved_refs(file_path, line, raw_symbol, language, ref_kind) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                "src/OrderRepo.java",
                15,
                "org.springframework.jdbc.core.JdbcTemplate.queryForObject",
                "java",
                "call",
            ),
        )
        legacy_store.conn.commit()
        legacy_graph = build_graph(legacy_store, repo)
    legacy_edges = [e for e in legacy_graph["edges"] if e["target"] == "ds:jdbc"]
    assert len(legacy_edges) == 1
    assert legacy_edges[0]["line"] == 15
