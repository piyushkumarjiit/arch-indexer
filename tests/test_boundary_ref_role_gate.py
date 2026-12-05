# SPDX-License-Identifier: FSL-1.1-ALv2
"""Behavioral tests for cross-language ref_role boundary gating and DS exclusions."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.ast_roles import RefRole
from arch_indexer.core.boundaries import _collect_boundaries
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph

_JAVA_FILE = "src/main/java/com/example/OrderRepo.java"
_PY_FILE = "src/app/repo.py"
_GO_FILE = "internal/store/store.go"


def _symbols(
    fqname: str, name: str, kind: str, fpath: str
) -> tuple[dict[str, list[dict]], dict[str, dict]]:
    sym = {
        "fqname": fqname,
        "name": name,
        "kind": kind,
        "file_path": fpath,
        "start_line": 5,
        "end_line": 40,
    }
    return {fpath: [sym]}, {fqname: sym}


def _ref(
    raw_symbol: str, fpath: str, line: int, ref_kind: str, ref_role: str | None = None
) -> dict:
    row = {"raw_symbol": raw_symbol, "file_path": fpath, "line": line, "ref_kind": ref_kind}
    if ref_role is not None:
        row["ref_role"] = ref_role
    return row


def _collect(
    fpath: str, eco: str, fqname: str, name: str, kind: str, rows: list[dict]
) -> tuple[dict, list[dict]]:
    by_file, by_fqname = _symbols(fqname, name, kind, fpath)
    return _collect_boundaries([], rows, by_file, by_fqname, eco_by_file={fpath: eco})


def test_java_jdbctemplate_constructor_adds_evidence_only_method_call_emits_edge() -> None:
    rows = [
        _ref(
            "org.springframework.jdbc.core.JdbcTemplate",
            _JAVA_FILE,
            12,
            "call",
            RefRole.CONSTRUCTOR_CALL,
        ),
        _ref(
            "org.springframework.jdbc.core.JdbcTemplate.queryForObject",
            _JAVA_FILE,
            18,
            "call",
            RefRole.METHOD_CALL,
        ),
    ]
    boundaries, candidates = _collect(
        _JAVA_FILE, "maven", "com.example.OrderRepo.findOrder", "findOrder", "method", rows
    )
    assert boundaries["ds:jdbc"]["evidence"] == {f"{_JAVA_FILE}:12", f"{_JAVA_FILE}:18"}
    assert [(c["target"], c["line"]) for c in candidates] == [("ds:jdbc", 18)]


def test_java_jpa_criteria_and_auditing_listener_excluded() -> None:
    rows = [
        _ref(
            "jakarta.persistence.criteria.CriteriaBuilder.like",
            _JAVA_FILE,
            14,
            "call",
            RefRole.METHOD_CALL,
        ),
        _ref(
            "javax.persistence.criteria.CriteriaBuilder.equal",
            _JAVA_FILE,
            15,
            "call",
            RefRole.METHOD_CALL,
        ),
        _ref(
            "org.springframework.data.jpa.domain.support.AuditingEntityListener.touchForUpdate",
            _JAVA_FILE,
            16,
            "call",
            RefRole.METHOD_CALL,
        ),
    ]
    boundaries, candidates = _collect(
        _JAVA_FILE, "maven", "com.example.OrderRepo.findOrder", "findOrder", "method", rows
    )
    assert "ds:jpa" not in boundaries
    assert candidates == []


def test_python_sqlalchemy_constructor_and_schema_excluded_query_emits_edge() -> None:
    rows = [
        _ref("sqlalchemy.orm.Session", _PY_FILE, 8, "call", RefRole.CONSTRUCTOR_CALL),
        _ref("sqlalchemy.schema.Column", _PY_FILE, 10, "call", RefRole.CONSTRUCTOR_CALL),
        _ref("sqlalchemy.sql.schema.ForeignKey", _PY_FILE, 11, "call", RefRole.CONSTRUCTOR_CALL),
        _ref("sqlalchemy.sql.schema.Table", _PY_FILE, 12, "call", RefRole.CONSTRUCTOR_CALL),
        _ref(
            "sqlalchemy.sql.schema.MetaData.create_all", _PY_FILE, 14, "call", RefRole.METHOD_CALL
        ),
        _ref("sqlalchemy.orm.Session.query", _PY_FILE, 15, "call", RefRole.METHOD_CALL),
    ]
    boundaries, candidates = _collect(
        _PY_FILE, "pypi", "app.repo.fetch_items", "fetch_items", "function", rows
    )
    assert boundaries["ds:sqlalchemy"]["evidence"] == {
        f"{_PY_FILE}:8",
        f"{_PY_FILE}:12",
        f"{_PY_FILE}:14",
        f"{_PY_FILE}:15",
    }
    assert [(c["target"], c["line"]) for c in candidates] == [
        ("ds:sqlalchemy", 14),
        ("ds:sqlalchemy", 15),
    ]


def test_go_package_qualifier_and_struct_literal_emit_no_edges() -> None:
    rows = [
        _ref("database/sql", _GO_FILE, 9, "read", RefRole.PACKAGE_QUALIFIER),
        _ref("net/http.Client", _GO_FILE, 12, "read", RefRole.STRUCT_LITERAL),
    ]
    boundaries, candidates = _collect(_GO_FILE, "go", "pkg.store.Load", "Load", "function", rows)
    assert candidates == []
    assert "ds:sql" in boundaries


def test_write_role_adds_evidence_only_for_go_and_java() -> None:
    go_b, go_c = _collect(
        _GO_FILE,
        "go",
        "pkg.store.Load",
        "Load",
        "function",
        [_ref("github.com/redis/go-redis/v9.Options.Addr", _GO_FILE, 14, "write", RefRole.WRITE)],
    )
    assert go_c == []
    assert go_b["ds:redis"]["evidence"] == {f"{_GO_FILE}:14"}

    java_b, java_c = _collect(
        _JAVA_FILE,
        "maven",
        "com.example.OrderRepo.findOrder",
        "findOrder",
        "method",
        [
            _ref(
                "org.springframework.jdbc.core.JdbcTemplate.fetchSize",
                _JAVA_FILE,
                15,
                "write",
                RefRole.WRITE,
            )
        ],
    )
    assert java_c == []
    assert java_b["ds:jdbc"]["evidence"] == {f"{_JAVA_FILE}:15"}


def test_legacy_ref_role_none_rejects_non_call_java_and_go() -> None:
    _, java_c = _collect(
        _JAVA_FILE,
        "maven",
        "com.example.OrderRepo.findOrder",
        "findOrder",
        "method",
        [_ref("org.springframework.jdbc.core.JdbcTemplate.fetchSize", _JAVA_FILE, 12, "read")],
    )
    assert java_c == []

    _, go_c = _collect(
        _GO_FILE,
        "go",
        "pkg.store.Load",
        "Load",
        "function",
        [_ref("database/sql.DB", _GO_FILE, 10, "read")],
    )
    assert go_c == []


def _seed_java_db(
    db_path: Path, repo: Path, unresolved_rows: list[tuple[int, str, str, str | None]]
) -> dict:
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
        for line, raw_symbol, ref_kind, ref_role in unresolved_rows:
            store.conn.execute(
                "INSERT INTO unresolved_refs(file_path, line, raw_symbol, language, ref_kind, "
                "ref_role) VALUES (?, ?, ?, ?, ?, ?)",
                ("src/OrderRepo.java", line, raw_symbol, "java", ref_kind, ref_role),
            )
        store.conn.commit()
        return build_graph(store, repo)


def test_build_graph_selects_ref_role_and_handles_legacy_schema(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    graph = _seed_java_db(
        tmp_path / "index.db",
        repo,
        [
            (10, "org.springframework.jdbc.core.JdbcTemplate", "call", RefRole.CONSTRUCTOR_CALL),
            (
                15,
                "org.springframework.jdbc.core.JdbcTemplate.queryForObject",
                "call",
                RefRole.METHOD_CALL,
            ),
        ],
    )
    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:jdbc"]
    assert len(ds_edges) == 1
    assert ds_edges[0]["line"] == 15
    assert ds_edges[0]["kind"] == "reads"

    legacy_graph = _seed_java_db(
        tmp_path / "legacy.db",
        repo,
        [(15, "org.springframework.jdbc.core.JdbcTemplate.queryForObject", "call", None)],
    )
    legacy_edges = [e for e in legacy_graph["edges"] if e["target"] == "ds:jdbc"]
    assert len(legacy_edges) == 1
    assert legacy_edges[0]["line"] == 15
