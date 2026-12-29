# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Tier-2 ref_role population and SQLAlchemy boundary precision."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.ast_roles import RefRole
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.plugins.base import IndexResult
from arch_indexer.plugins.go_plugin import GoPlugin
from arch_indexer.plugins.python_plugin import PythonPlugin
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _persist_and_build_graph(
    tmp_path: Path,
    repo: Path,
    result: IndexResult,
) -> dict:
    db_path = tmp_path / "index.db"
    with IndexStore(db_path) as store:
        store.insert_files(result.files)
        store.insert_symbols(result.symbols)
        store.insert_references(result.references)
        store.insert_unresolved_refs(result.unresolved_refs)
        store.conn.commit()
        return build_graph(store, repo)


def test_python_tier2_ref_role_constructor_and_method_call(tmp_path: Path) -> None:
    repo = tmp_path / "py_repo"
    repo.mkdir()
    src_file = repo / "app.py"
    src_file.write_text(
        "import sqlalchemy\n"
        "from sqlalchemy import MetaData, Text, text\n\n"
        "def run(engine):\n"
        "    m = MetaData()\n"
        "    MetaData.create_all(m, engine)\n"
        "    t1 = Text()\n"
        "    t2 = sqlalchemy.Text()\n"
        '    q1 = text("SELECT 1")\n'
        '    q2 = sqlalchemy.text("SELECT 2")\n'
        "    return m, t1, t2, q1, q2\n"
    )
    plugin = PythonPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    roles_by_sym = {(r["symbol_fqname"], r["line"]): r["ref_role"] for r in res.references}
    unres_roles = {(r["raw_symbol"], r["line"]): r["ref_role"] for r in res.unresolved_refs}

    assert unres_roles[("sqlalchemy", 1)] == RefRole.IMPORT.value
    assert roles_by_sym[("MetaData", 5)] == RefRole.CONSTRUCTOR_CALL.value
    assert roles_by_sym[("MetaData.create_all", 6)] == RefRole.METHOD_CALL.value
    assert roles_by_sym[("Text", 7)] == RefRole.CONSTRUCTOR_CALL.value
    assert roles_by_sym[("sqlalchemy.Text", 8)] == RefRole.CONSTRUCTOR_CALL.value
    assert roles_by_sym[("text", 9)] == RefRole.METHOD_CALL.value
    assert roles_by_sym[("sqlalchemy.text", 10)] == RefRole.METHOD_CALL.value


def test_go_tier2_ref_role_calls_and_imports(tmp_path: Path) -> None:
    repo = tmp_path / "go_repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/app\n\ngo 1.22\n")
    src_file = repo / "main.go"
    src_file.write_text(
        "package main\n\n"
        'import "database/sql"\n\n'
        "type Repo struct { db *sql.DB }\n\n"
        "func NewRepo(db *sql.DB) *Repo { return &Repo{db: db} }\n\n"
        "func run(db *sql.DB) {\n"
        "    r := NewRepo(db)\n"
        '    _, _ = r.db.Query("SELECT 1")\n'
        "}\n"
    )
    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    roles_by_line = {r["line"]: (r["symbol_fqname"], r["ref_role"]) for r in res.references}
    unres_roles = {(r["raw_symbol"], r["line"]): r["ref_role"] for r in res.unresolved_refs}

    assert unres_roles[("database/sql", 3)] == RefRole.IMPORT.value
    assert roles_by_line[10][0].endswith("NewRepo")
    assert roles_by_line[10][1] == RefRole.METHOD_CALL.value
    assert roles_by_line[11][0].endswith("Query")
    assert roles_by_line[11][1] == RefRole.METHOD_CALL.value


def test_typescript_tier2_ref_role_constructor_and_method_call(tmp_path: Path) -> None:
    repo = tmp_path / "ts_repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"name": "app"}\n')
    helper = repo / "helper.ts"
    helper.write_text(
        "export class Client {\n"
        "  query<T = string>(sql: string): Promise<T> { return Promise.resolve(sql as T); }\n"
        "}\n"
        "export function fetchData<T>(sql: string): Promise<T> {"
        " return Promise.resolve(sql as T); }\n"
    )
    app = repo / "app.ts"
    app.write_text(
        'import { Client, fetchData } from "./helper";\n'
        'import * as h from "./helper";\n\n'
        "export async function run() {\n"
        "  const c1 = new Client();\n"
        "  const c2 = new h.Client();\n"
        '  c1.query("SELECT 1");\n'
        '  await c2.query("SELECT 2");\n'
        '  await c2.query<string>("SELECT 3");\n'
        '  return await fetchData<string>("SELECT 4");\n'
        "}\n"
    )
    plugin = TypeScriptPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    app_roles = {
        (r["symbol_fqname"], r["line"]): r["ref_role"]
        for r in res.references
        if r["file_path"] == "app.ts"
    }

    assert app_roles[("helper.Client", 1)] == RefRole.IMPORT.value
    assert app_roles[("helper.Client", 5)] == RefRole.CONSTRUCTOR_CALL.value
    assert app_roles[("helper.Client", 6)] == RefRole.CONSTRUCTOR_CALL.value
    # c1 is declared as `new Client()`, so the call links to the declared method.
    assert app_roles[("helper.Client.query", 7)] == RefRole.METHOD_CALL.value
    assert app_roles[("c2.query", 8)] == RefRole.METHOD_CALL.value
    assert app_roles[("c2.query", 9)] == RefRole.METHOD_CALL.value
    assert app_roles[("helper.fetchData", 10)] == RefRole.METHOD_CALL.value


def test_python_tier2_sqlalchemy_ddl_restored_and_no_false_model_edges(tmp_path: Path) -> None:
    repo = tmp_path / "sa_repo"
    repo.mkdir()
    models_py = repo / "models.py"
    models_py.write_text(
        "import sqlalchemy\n"
        "import sqlmodel\n\n"
        "metadata = sqlalchemy.MetaData()\n"
        "legacy_tbl = sqlalchemy.Table(\n"
        '    "items", metadata, sqlalchemy.Column("id", sqlalchemy.Integer)\n'
        ")\n\n"
        "class Item(sqlmodel.SQLModel, table=True):\n"
        "    id: int = sqlmodel.Field(primary_key=True)\n"
        "    body: str = sqlmodel.Field(sa_type=sqlalchemy.Text())\n"
        '    parent: object = sqlmodel.Relationship(back_populates="children")\n\n'
        "def run_index_ddl(engine):\n"
        "    sqlalchemy.Index.create(engine)\n\n"
        "def run_enum_ddl(engine):\n"
        "    sqlalchemy.Enum.create(engine)\n\n"
        "def run_query(session, engine):\n"
        "    sqlalchemy.MetaData.create_all(metadata, engine)\n"
        '    return session.execute(sqlalchemy.text("SELECT 1"))\n'
    )
    plugin = PythonPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    graph = _persist_and_build_graph(tmp_path, repo, res)

    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:sqlalchemy"]
    edge_sites = {(e["source"], e["line"]) for e in ds_edges}

    # Only DDL Index.create, Enum.create, MetaData.create_all and sqlalchemy.text()
    # emit ds:sqlalchemy
    # (class-body / schema declarations on lines 4-6 and 9-12 must NOT emit ds:sqlalchemy edges).
    expected_edge_sites = {
        ("sym:models.run_index_ddl", 15),
        ("sym:models.run_enum_ddl", 18),
        ("sym:models.run_query", 21),
        ("sym:models.run_query", 22),
    }
    assert edge_sites == expected_edge_sites
