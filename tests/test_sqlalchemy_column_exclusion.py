# SPDX-License-Identifier: FSL-1.1-ALv2
"""Behavioral tests ensuring SQLAlchemy Column(...) schema declarations emit no datastore edge."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.ast_roles import RefRole
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph


def _seed_python_model_and_query(
    db_path: Path,
    repo: Path,
    ref_rows: list[tuple[str, int, str, str | None]],
) -> dict:
    fpath = "app/catalog.py"
    with IndexStore(db_path) as store:
        store.conn.execute(
            "INSERT INTO files(path, sha256, language, module, tier, line_count, unit_id, "
            "ecosystem) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (fpath, "deadbeef", "python", "app.catalog", "service", 35, "unit:app", "pypi"),
        )
        store.conn.executemany(
            "INSERT INTO symbols(fqname, name, kind, file_path, start_line, end_line, body_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                ("app.catalog.CatalogItem", "CatalogItem", "class", fpath, 8, 16, "a" * 8),
                ("app.catalog.load_item", "load_item", "function", fpath, 19, 24, "b" * 8),
                ("app.catalog.save_item", "save_item", "function", fpath, 27, 32, "c" * 8),
            ],
        )
        for symbol, line, ref_kind, ref_role in ref_rows:
            store.conn.execute(
                "INSERT INTO unresolved_refs(file_path, line, raw_symbol, language, ref_kind, "
                "ref_role) VALUES (?, ?, ?, ?, ?, ?)",
                (fpath, line, symbol, "python", ref_kind, ref_role),
            )
        store.conn.commit()
        return build_graph(store, repo)


def test_declarative_model_column_emits_no_edge_while_session_queries_still_do(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    graph = _seed_python_model_and_query(
        tmp_path / "tier1.db",
        repo,
        [
            # Declarative model class body: Column(...) and column type arguments
            ("sqlalchemy.Column", 11, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.Integer", 11, "read", RefRole.UNKNOWN),
            ("sqlalchemy.sql.schema.Column", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.String", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.ForeignKey", 13, "call", RefRole.CONSTRUCTOR_CALL),
            # SQLAlchemy 2.0 declarative: lowercase constructors classify as METHOD_CALL
            ("sqlalchemy.orm.mapped_column", 14, "call", RefRole.METHOD_CALL),
            ("sqlalchemy.orm._orm_constructors.mapped_column", 14, "call", RefRole.METHOD_CALL),
            ("sqlalchemy.orm.relationship", 15, "call", RefRole.METHOD_CALL),
            ("sqlalchemy.orm._orm_constructors.relationship", 15, "call", RefRole.METHOD_CALL),
            # Real queries in the same file
            ("sqlalchemy.orm.Session.execute", 21, "call", RefRole.METHOD_CALL),
            ("sqlalchemy.orm.Session.add", 29, "call", RefRole.METHOD_CALL),
        ],
    )

    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:sqlalchemy"]
    assert {(e["source"], e["kind"], e["line"]) for e in ds_edges} == {
        ("sym:app.catalog.load_item", "reads", 21),
        ("sym:app.catalog.save_item", "writes", 29),
    }


def test_declarative_model_column_without_ref_role_emits_no_edge(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    graph = _seed_python_model_and_query(
        tmp_path / "tier2.db",
        repo,
        [
            # Post-#137 ref_role classification on PascalCase/lowercase schema & ORM builders
            ("sqlalchemy.Column", 11, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.Integer", 11, "read", RefRole.TYPE_REF),
            ("sqlalchemy.sql.schema.Column", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.String", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.ForeignKey", 13, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.orm.mapped_column", 14, "call", RefRole.METHOD_CALL),
            ("sqlalchemy.types.Integer", 14, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.sql.sqltypes.String", 14, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.orm.relationship", 15, "call", RefRole.METHOD_CALL),
            ("sqlalchemy.TIMESTAMP", 15, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.VARCHAR", 15, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.Double", 15, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.PickleType", 15, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.ARRAY", 16, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.Sequence", 16, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.schema.Identity", 16, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.types.Text", 16, "call", RefRole.CONSTRUCTOR_CALL),
            # Legacy ref_role=None rows for real queries
            ("sqlalchemy.select", 21, "call", None),
            # Raw SQL via text() is a real query and must keep its edge
            ("sqlalchemy.text", 30, "call", None),
        ],
    )

    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:sqlalchemy"]
    assert {(e["source"], e["kind"], e["line"]) for e in ds_edges} == {
        ("sym:app.catalog.load_item", "reads", 21),
        ("sym:app.catalog.save_item", "reads", 30),
    }


def test_resolved_schema_and_type_forms_emit_no_edge_while_raw_sql_text_does(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    graph = _seed_python_model_and_query(
        tmp_path / "resolved.db",
        repo,
        [
            ("sqlalchemy.sql.schema.Sequence", 10, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.sql.schema.Identity", 10, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.sql.schema.Computed", 10, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.sql.sqltypes.Text", 11, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.sql.sqltypes.TEXT", 11, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.types.TIMESTAMP", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.types.ARRAY", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.types.Double", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.types.PickleType", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.types.VARCHAR", 12, "call", RefRole.CONSTRUCTOR_CALL),
            ("sqlalchemy.text", 21, "call", None),
            ("sqlalchemy.Sequence.create", 22, "call", RefRole.METHOD_CALL),
            ("sqlalchemy.sql.expression.text", 30, "call", None),
            ("sqlalchemy.MetaData.create_all", 31, "call", None),
        ],
    )

    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:sqlalchemy"]
    assert {(e["source"], e["kind"], e["line"]) for e in ds_edges} == {
        ("sym:app.catalog.load_item", "reads", 21),
        ("sym:app.catalog.load_item", "writes", 22),
        ("sym:app.catalog.save_item", "reads", 30),
        ("sym:app.catalog.save_item", "writes", 31),
    }
