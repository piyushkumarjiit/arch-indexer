# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shared res:<kind>:<value> resource discovery (spec §6.1)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.cli import main
from arch_indexer.graph import load_graph
from arch_indexer.resources import collect_resources


def test_shared_faiss_path_produces_resource_and_one_sided_does_not(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "indexer").mkdir(parents=True)
    (repo / "server").mkdir(parents=True)

    (repo / "indexer" / "indexer_service.py").write_text(
        "from langchain_community.vectorstores import FAISS\n"
        'FAISS_PATH = "faiss_index"\n'
        'ONE_SIDED = "only_written_path"\n'
        "def update_index():\n"
        "    vs = FAISS.from_documents([], None)\n"
        "    vs.save_local(FAISS_PATH)\n"
        "    vs.save_local(ONE_SIDED)\n",
        encoding="utf-8",
    )
    (repo / "server" / "rag_service.py").write_text(
        "from langchain_community.vectorstores import FAISS\n"
        'FAISS_PATH = "faiss_index"\n'
        "def load_vector_store(persist_directory=FAISS_PATH):\n"
        "    return FAISS.load_local(persist_directory, None)\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    resources = {r["id"]: r for r in graph["resources"]}
    assert "res:path:faiss_index" in resources
    res = resources["res:path:faiss_index"]
    assert res["kind"] == "path"
    assert res["value"] == "faiss_index"
    assert any(w["path"] == "indexer/indexer_service.py" for w in res["writers"])
    assert any(r["path"] == "server/rag_service.py" for r in res["readers"])
    assert "res:path:only_written_path" not in resources


def _sql_call(module: str, statement: str) -> dict[str, Any]:
    return {
        "kind": "call",
        "file_path": f"{module}/service.py",
        "line": 1,
        "col": 0,
        "name_text": "execute",
        "name_fqname": "connection.execute",
        "args_json": json.dumps([{"kind": "literal", "text": json.dumps(statement)}]),
        "enclosing_fqname": f"{module}.run",
    }


def _collect(facts: list[dict[str, Any]], modules: list[str]) -> dict[str, dict[str, Any]]:
    files = [{"path": f"{module}/service.py", "module": module} for module in modules]
    resources, _ = collect_resources(
        facts=facts,
        files=files,
        symbols=[],
        entrypoints=[],
        infra_artifacts=[],
    )
    return {resource["id"]: resource for resource in resources}


def test_sql_write_statements_do_not_record_their_target_as_read() -> None:
    resources = _collect(
        [
            _sql_call("delete_module", "DELETE FROM orders"),
            _sql_call("update_module", "UPDATE orders SET id = 1 FROM staging"),
            _sql_call("insert_module", "INSERT INTO orders SELECT * FROM inventory"),
            _sql_call("seed_module", "INSERT INTO staging VALUES (1)"),
        ],
        ["delete_module", "update_module", "insert_module", "seed_module"],
    )

    assert "res:table:orders" not in resources
    assert "res:table:inventory" not in resources
    staging = resources["res:table:staging"]
    assert [w["path"] for w in staging["writers"]] == ["seed_module/service.py"]
    assert [r["path"] for r in staging["readers"]] == ["update_module/service.py"]


def test_sql_select_still_records_readers() -> None:
    resources = _collect(
        [
            _sql_call("delete_module", "DELETE FROM orders"),
            _sql_call("reader_module", "SELECT * FROM orders"),
        ],
        ["delete_module", "reader_module"],
    )

    orders = resources["res:table:orders"]
    assert [w["path"] for w in orders["writers"]] == ["delete_module/service.py"]
    assert [r["path"] for r in orders["readers"]] == ["reader_module/service.py"]


def test_inline_sql_string_literals_share_table_resource_end_to_end(tmp_path: Path) -> None:
    """Inline SQL args survive extraction, so DELETE writes and SELECT reads share a table."""
    repo = tmp_path / "repo"
    (repo / "cleanup").mkdir(parents=True)
    (repo / "reader").mkdir(parents=True)
    (repo / "cleanup" / "purge.py").write_text(
        'def purge_orders(conn):\n    conn.execute("DELETE FROM orders")\n',
        encoding="utf-8",
    )
    (repo / "reader" / "report.py").write_text(
        "def count_orders(conn):\n"
        '    return conn.execute("SELECT count(*) FROM orders").fetchone()\n',
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    resources = {r["id"]: r for r in graph["resources"]}
    orders = resources.get("res:table:orders")
    assert orders is not None, f"missing table resource; got {sorted(resources)}"
    assert [w["path"] for w in orders["writers"]] == ["cleanup/purge.py"]
    assert [r["path"] for r in orders["readers"]] == ["reader/report.py"]


def test_non_sql_prose_and_encoding_strings_are_not_emitted_as_resources() -> None:
    prose_log = {
        "kind": "call",
        "file_path": "reader/service.py",
        "line": 10,
        "col": 0,
        "name_text": "logger.info",
        "name_fqname": "logger.info",
        "args_json": json.dumps(
            [
                {"kind": "literal", "text": '"Error reading from an upstream source"'},
                {"kind": "literal", "text": '"Select an item from an array"'},
                {"kind": "literal", "text": '"Insert into a list of tasks"'},
            ]
        ),
        "enclosing_fqname": "reader.log_err",
    }
    prose_text_write = {
        "kind": "call",
        "file_path": "ui/service.ts",
        "line": 4,
        "col": 0,
        "name_text": "c.text",
        "name_fqname": "c.text",
        "args_json": json.dumps(
            [
                {"kind": "literal", "text": '"Delete from the queue failed"'},
                {"kind": "literal", "text": "500"},
            ]
        ),
        "enclosing_fqname": "ui.run",
    }
    prose_text_read = {
        "kind": "call",
        "file_path": "ui/service.ts",
        "line": 5,
        "col": 0,
        "name_text": "st.text",
        "name_fqname": "st.text",
        "args_json": json.dumps([{"kind": "literal", "text": '"Select a file from the list"'}]),
        "enclosing_fqname": "ui.run",
    }
    prose_cache_get = {
        "kind": "call",
        "file_path": "cache/service.py",
        "line": 6,
        "col": 0,
        "name_text": "cache.get",
        "name_fqname": "cache.get",
        "args_json": json.dumps([{"kind": "literal", "text": '"Update the index"'}]),
        "enclosing_fqname": "cache.run",
    }
    fs_write = {
        "kind": "call",
        "file_path": "writer/fs.ts",
        "line": 2,
        "col": 0,
        "name_text": "fs.writeFile",
        "name_fqname": "fs.writeFile",
        "args_json": json.dumps(
            [{"kind": "ref", "text": "filePath"}, {"kind": "literal", "text": '"utf8"'}]
        ),
        "enclosing_fqname": "writer.save",
    }
    fs_read = {
        "kind": "call",
        "file_path": "reader/fs.ts",
        "line": 3,
        "col": 0,
        "name_text": "fs.readFile",
        "name_fqname": "fs.readFile",
        "args_json": json.dumps(
            [{"kind": "ref", "text": "filePath"}, {"kind": "literal", "text": '"utf8"'}]
        ),
        "enclosing_fqname": "reader.load",
    }
    resources = _collect(
        [
            prose_log,
            prose_text_write,
            prose_text_read,
            prose_cache_get,
            fs_write,
            fs_read,
        ],
        ["reader", "ui", "cache", "writer"],
    )
    assert "res:table:upstream" not in resources
    assert "res:table:array" not in resources
    assert "res:table:a" not in resources
    # Oracle: prose passed to generic non-SQL tails (``text``, ``get``) is not SQL,
    # so its stopword-shaped ``from ...`` targets stay out of res: nodes.
    assert "res:table:the" not in resources
    assert "res:path:utf8" not in resources


def test_non_sql_prose_writes_do_not_become_table_resources() -> None:
    prose_log = {
        "kind": "call",
        "file_path": "ui/service.ts",
        "line": 4,
        "col": 0,
        "name_text": "logger.error",
        "name_fqname": "logger.error",
        "args_json": json.dumps(
            [
                {"kind": "literal", "text": '"cpaRouting update failed"'},
                {"kind": "literal", "text": '"Failed to update trivy db"'},
                {"kind": "literal", "text": '"Delete from orders failed"'},
                {"kind": "literal", "text": '"Failed to delete from cache"'},
                {"kind": "literal", "text": '"Insert into tasks failed"'},
            ]
        ),
        "enclosing_fqname": "ui.run",
    }
    resources = _collect(
        [
            prose_log,
            _sql_call("failed_reader", "SELECT * FROM failed"),
            _sql_call("trivy_reader", "SELECT * FROM trivy"),
            _sql_call("orders_reader", "SELECT * FROM orders"),
            _sql_call("cache_reader", "SELECT * FROM cache"),
            _sql_call("tasks_reader", "SELECT * FROM tasks"),
        ],
        ["ui", "failed_reader", "trivy_reader", "orders_reader", "cache_reader", "tasks_reader"],
    )
    # Oracle: WP-MB-04 requires SQL context/keywords; log prose is not SQL, so the
    # matching genuine reads remain one-sided and must not promote a table resource.
    for table in ("failed", "trivy", "orders", "cache", "tasks"):
        assert f"res:table:{table}" not in resources


def test_prose_update_and_delete_messages_yield_no_table_resource() -> None:
    prose_log = {
        "kind": "call",
        "file_path": "ui/service.ts",
        "line": 4,
        "col": 0,
        "name_text": "logger.warn",
        "name_fqname": "logger.warn",
        "args_json": json.dumps(
            [
                {"kind": "literal", "text": '"cpaRouting update failed"'},
                {"kind": "literal", "text": '"Failed to update trivy db"'},
                {"kind": "literal", "text": '"Failed to delete from cache"'},
                {"kind": "literal", "text": '"could not delete from s3"'},
            ]
        ),
        "enclosing_fqname": "ui.run",
    }
    resources = _collect(
        [
            prose_log,
            _sql_call("failed_reader", "SELECT * FROM failed"),
            _sql_call("trivy_reader", "SELECT * FROM trivy"),
            _sql_call("cache_reader", "SELECT * FROM cache"),
            _sql_call("s3_reader", "SELECT * FROM s3"),
        ],
        ["ui", "failed_reader", "trivy_reader", "cache_reader", "s3_reader"],
    )
    # Oracle: none of these log messages has write-statement syntax (no SET, no
    # WHERE/RETURNING/USING/AS after DELETE FROM) and logger.warn is not a SQL exec
    # call, so the paired genuine reads stay one-sided and no resource appears.
    assert not any(rid.startswith("res:table:") for rid in resources)


def test_sql_exec_multi_statement_and_aliased_deletes_record_writes() -> None:
    script_call = _sql_call("cleanup_module", "DELETE FROM sessions; DELETE FROM tokens;")
    script_call["name_text"] = "executescript"
    script_call["name_fqname"] = "connection.executescript"
    resources = _collect(
        [
            script_call,
            _sql_call("alias_module", "DELETE FROM orders AS o WHERE o.id=?"),
            _sql_call("using_module", "DELETE FROM audit USING staging WHERE audit.id=staging.id"),
            _sql_call("sessions_reader", "SELECT * FROM sessions"),
            _sql_call("tokens_reader", "SELECT * FROM tokens"),
            _sql_call("orders_reader", "SELECT * FROM orders"),
            _sql_call("audit_reader", "SELECT * FROM audit"),
        ],
        [
            "cleanup_module",
            "alias_module",
            "using_module",
            "sessions_reader",
            "tokens_reader",
            "orders_reader",
            "audit_reader",
        ],
    )
    # Oracle: every statement is a real DELETE handed to a SQL exec call, so each
    # target table is written; the reader modules supply the other side.
    for table, writer in (
        ("sessions", "cleanup_module"),
        ("tokens", "cleanup_module"),
        ("orders", "alias_module"),
        ("audit", "using_module"),
    ):
        res = resources[f"res:table:{table}"]
        assert [w["path"] for w in res["writers"]] == [f"{writer}/service.py"]


def test_sql_wrapper_tails_emit_simple_select_reads() -> None:
    def select_call(module: str, name: str, fqname: str, statement: str) -> dict[str, Any]:
        return {
            "kind": "call",
            "file_path": f"{module}/service.py",
            "line": 1,
            "col": 0,
            "name_text": name,
            "name_fqname": fqname,
            "args_json": json.dumps([{"kind": "literal", "text": json.dumps(statement)}]),
            "enclosing_fqname": f"{module}.read",
        }

    resources = _collect(
        [
            _sql_call("users_writer", "INSERT INTO users VALUES (1)"),
            _sql_call("orders_writer", "INSERT INTO orders VALUES (1)"),
            select_call("text_reader", "text", "sqlalchemy.text", "SELECT name FROM users"),
            select_call(
                "pandas_reader", "read_sql_query", "pandas.read_sql_query", "SELECT id FROM orders"
            ),
        ],
        ["users_writer", "orders_writer", "text_reader", "pandas_reader"],
    )
    # Oracle: these wrappers execute/parse the SQL they are handed, so the simple
    # SELECT (no WHERE/JOIN/comma hint) still names a read table.
    assert [r["path"] for r in resources["res:table:users"]["readers"]] == [
        "text_reader/service.py"
    ]
    assert [r["path"] for r in resources["res:table:orders"]["readers"]] == [
        "pandas_reader/service.py"
    ]
