"""Tests for Python DB-API conn.cursor() DI SQL store attribution."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import tree_sitter_python as tspython
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Parser

from arch_indexer.core.receiver_types import resolve_receiver_boundary_candidates
from arch_indexer.core.store import IndexStore
from arch_indexer.facts import extract_facts
from arch_indexer.graph import build_graph

_PY_LANG = Language(tspython.language())
_TS_LANG = Language(tstypescript.language_typescript())


def _extract(tmp_path: Path, rel: str, src: str, fqname: str, start: int, end: int):
    full = tmp_path / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    data = src.encode("utf-8")
    full.write_bytes(data)
    lang = "typescript" if rel.endswith(".ts") else "python"
    tree = Parser(_TS_LANG if lang == "typescript" else _PY_LANG).parse(data)
    facts = extract_facts(lang, rel, data, tree, "app")
    sym = {
        "fqname": fqname,
        "file_path": rel,
        "kind": "function",
        "start_line": start,
        "end_line": end,
    }
    return facts, {rel: [sym]}


def _postgres_boundaries() -> dict[str, dict[str, Any]]:
    return {
        "ds:postgres": {
            "boundary": "datastore",
            "kind": "sql",
            "canonical": "postgres",
            "label": "PostgreSQL",
            "evidence": {"db/pool.py:10"},
            "rule_ids": {"builtin:psycopg"},
        }
    }


def test_cursor_factory_kwarg_attributes_postgres(tmp_path: Path) -> None:
    src = (
        "def fetch(pool_handle, factory):\n"
        "    with pool_handle.cursor(cursor_factory=factory) as cur:\n"
        "        return cur\n"
    )
    facts, syms = _extract(tmp_path, "api/cameras.py", src, "app.cameras.fetch", 1, 3)
    boundaries: dict[str, dict[str, Any]] = {}
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"api/cameras.py": "pypi"}, boundaries=boundaries
    )
    assert [(c["line"], c["target"], c["token"]) for c in cands] == [
        (2, "ds:postgres", "psycopg2.extensions.connection.cursor")
    ]
    assert "api/cameras.py:2" in boundaries["ds:postgres"]["evidence"]


def test_same_file_single_driver_import_sqlite3_with_execute_evidence(tmp_path: Path) -> None:
    src = (
        "import sqlite3\n\n"
        "def load(handle):\n"
        "    cur = handle.cursor()\n"
        '    cur.execute("SELECT 1")\n'
    )
    facts, syms = _extract(tmp_path, "svc/loader.py", src, "app.loader.load", 3, 5)
    boundaries = _postgres_boundaries()
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"svc/loader.py": "pypi"}, boundaries=boundaries
    )
    assert [(c["line"], c["target"], c["token"]) for c in cands] == [
        (4, "ds:sqlite", "sqlite3.Connection.cursor")
    ]


def test_same_file_single_driver_import_pymysql(tmp_path: Path) -> None:
    src = "import pymysql\n\ndef load(conn):\n    return conn.cursor()\n"
    facts, syms = _extract(tmp_path, "svc/mysql_repo.py", src, "app.mysql_repo.load", 3, 4)
    boundaries: dict[str, dict[str, Any]] = {}
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"svc/mysql_repo.py": "pypi"}, boundaries=boundaries
    )
    assert [(c["line"], c["target"], c["token"]) for c in cands] == [
        (4, "ds:mysql", "pymysql.Connection.cursor")
    ]


def test_unique_repo_sql_store_fallback_postgres(tmp_path: Path) -> None:
    src = (
        "def query(request):\n    with request.state.db_conn.cursor() as cur:\n        return cur\n"
    )
    facts, syms = _extract(tmp_path, "api/audit.py", src, "app.audit.query", 1, 3)
    boundaries = _postgres_boundaries()
    boundaries["ds:sqlalchemy"] = {
        "boundary": "datastore",
        "kind": "sql",
        "canonical": "sqlalchemy",
        "label": "SQL database (SQLAlchemy)",
        "evidence": {"db/orm.py:1"},
        "rule_ids": {"builtin:sqlalchemy"},
    }
    boundaries["ds:redis"] = {
        "boundary": "datastore",
        "kind": "cache",
        "canonical": "redis",
        "label": "Redis",
        "evidence": {"cache/r.py:1"},
        "rule_ids": {"builtin:redis"},
    }
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"api/audit.py": "pypi"}, boundaries=boundaries
    )
    assert [(c["line"], c["target"], c["boundary"], c["canonical"]) for c in cands] == [
        (2, "ds:postgres", "datastore", "postgres")
    ]


def test_multi_sql_store_repo_returns_none_without_file_import(tmp_path: Path) -> None:
    src = "def query(conn):\n    cur = conn.cursor()\n    cur.execute('SELECT 1')\n"
    facts, syms = _extract(tmp_path, "svc/multi.py", src, "app.multi.query", 1, 3)
    boundaries = _postgres_boundaries()
    boundaries["ds:sqlite"] = {
        "boundary": "datastore",
        "kind": "sql",
        "canonical": "sqlite",
        "label": "SQLite",
        "evidence": {"db/local.py:1"},
        "rule_ids": {"builtin:sqlite"},
    }
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"svc/multi.py": "pypi"}, boundaries=boundaries
    )
    assert cands == []


def test_multi_driver_file_imports_returns_none(tmp_path: Path) -> None:
    src = "import psycopg2\nimport sqlite3\n\ndef query(conn):\n    return conn.cursor()\n"
    facts, syms = _extract(tmp_path, "svc/both.py", src, "app.both.query", 4, 5)
    boundaries = _postgres_boundaries()
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"svc/both.py": "pypi"}, boundaries=boundaries
    )
    assert cands == []


def test_non_db_cursor_rejected_by_confirmation_gate(tmp_path: Path) -> None:
    src = "def render(editor):\n    c = editor.cursor()\n    c.move(1, 2)\n"
    facts, syms = _extract(tmp_path, "ui/view.py", src, "app.view.render", 1, 3)
    boundaries = _postgres_boundaries()
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"ui/view.py": "pypi"}, boundaries=boundaries
    )
    assert cands == []


def test_typescript_cursor_ignored(tmp_path: Path) -> None:
    src = "export function read(conn: any) {\n  return conn.cursor();\n}\n"
    facts, syms = _extract(tmp_path, "web/read.ts", src, "app.read", 1, 3)
    boundaries = _postgres_boundaries()
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"web/read.ts": "npm"}, boundaries=boundaries
    )
    assert cands == []


def test_explicit_receiver_type_not_overridden(tmp_path: Path) -> None:
    src = "import sqlite3\n\ndef read(conn: sqlite3.Connection) -> None:\n    conn.cursor()\n"
    facts, syms = _extract(tmp_path, "svc/typed.py", src, "app.typed.read", 3, 4)
    boundaries = _postgres_boundaries()
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"svc/typed.py": "pypi"}, boundaries=boundaries
    )
    assert [(c["line"], c["target"], c["token"]) for c in cands] == [
        (4, "ds:sqlite", "sqlite3.Connection.cursor")
    ]


def test_dedup_against_existing_evidence(tmp_path: Path) -> None:
    src = "def query(conn):\n    return conn.cursor()\n"
    facts, syms = _extract(tmp_path, "svc/dup.py", src, "app.dup.query", 1, 2)
    boundaries = _postgres_boundaries()
    boundaries["ds:postgres"]["evidence"].add("svc/dup.py:2")
    cands = resolve_receiver_boundary_candidates(
        facts, syms, repo=tmp_path, eco_by_file={"svc/dup.py": "pypi"}, boundaries=boundaries
    )
    assert cands == []


def test_end_to_end_build_graph_di_cursor_postgres(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    pool_src = "import psycopg2\n\ndef get_conn():\n    return psycopg2.connect('dsn')\n"
    worker_src = (
        "def run_job(store):\n"
        "    with store.conn.cursor() as cur:\n"
        '        cur.execute("SELECT 1")\n'
    )
    pool_facts, _ = _extract(repo, "db/pool.py", pool_src, "app.pool.get_conn", 3, 4)
    worker_facts, _ = _extract(repo, "worker/job.py", worker_src, "app.worker.run_job", 1, 3)
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_files(
            [
                {
                    "path": "db/pool.py",
                    "language": "python",
                    "sha256": "0" * 64,
                    "line_count": 4,
                    "module": "db.pool",
                    "tier": "tree-sitter",
                },
                {
                    "path": "worker/job.py",
                    "language": "python",
                    "sha256": "1" * 64,
                    "line_count": 3,
                    "module": "worker.job",
                    "tier": "tree-sitter",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "app.pool.get_conn",
                    "name": "get_conn",
                    "kind": "function",
                    "file_path": "db/pool.py",
                    "start_line": 3,
                    "end_line": 4,
                    "body_sha256": "2" * 64,
                },
                {
                    "fqname": "app.worker.run_job",
                    "name": "run_job",
                    "kind": "function",
                    "file_path": "worker/job.py",
                    "start_line": 1,
                    "end_line": 3,
                    "body_sha256": "3" * 64,
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "db/pool.py",
                    "line": 4,
                    "raw_symbol": "psycopg2.connect",
                    "language": "python",
                    "ref_kind": "call",
                    "ref_role": "call",
                }
            ]
        )
        store.insert_facts([*pool_facts, *worker_facts])
        graph = build_graph(store, repo)
    pg_edges = [
        e
        for e in graph["edges"]
        if e["source"] == "sym:app.worker.run_job" and e["target"] == "ds:postgres"
    ]
    assert len(pg_edges) == 1
