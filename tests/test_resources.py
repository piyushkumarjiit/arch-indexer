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


def test_sql_exec_aliased_update_merge_and_insert_set_record_writes() -> None:
    calls = [
        _sql_call("update_alias", "UPDATE orders AS o SET x=1 WHERE o.id=?"),
        _sql_call("update_from", "UPDATE ledger l SET total=1 FROM customers c WHERE c.id=l.id"),
        _sql_call("merge_alias", "MERGE INTO inventory AS t USING staging s ON t.id=s.id"),
        _sql_call("merge_plain", "MERGE INTO catalog t USING staging s ON t.id=s.id"),
        _sql_call("insert_set", "INSERT INTO audit SET actor=1"),
        _sql_call("orders_reader", "SELECT * FROM orders"),
        _sql_call("ledger_reader", "SELECT * FROM ledger"),
        _sql_call("inventory_reader", "SELECT * FROM inventory"),
        _sql_call("catalog_reader", "SELECT * FROM catalog"),
        _sql_call("audit_reader", "SELECT * FROM audit"),
        _sql_call("customers_writer", "INSERT INTO customers (id) VALUES (1)"),
        _sql_call("customers_reader", "SELECT * FROM customers"),
    ]
    resources = _collect(
        calls,
        [
            "update_alias",
            "update_from",
            "merge_alias",
            "merge_plain",
            "insert_set",
            "orders_reader",
            "ledger_reader",
            "inventory_reader",
            "catalog_reader",
            "audit_reader",
            "customers_writer",
            "customers_reader",
        ],
    )
    # Oracle: each literal is a real write statement handed to an exec tail; an alias
    # belongs to the statement, not the table, so the leading table name is written.
    for table, writer in (
        ("orders", "update_alias"),
        ("ledger", "update_from"),
        ("inventory", "merge_alias"),
        ("catalog", "merge_plain"),
        ("audit", "insert_set"),
    ):
        res = resources[f"res:table:{table}"]
        assert [w["path"] for w in res["writers"]] == [f"{writer}/service.py"]
    customers = resources["res:table:customers"]
    assert [w["path"] for w in customers["writers"]] == ["customers_writer/service.py"]
    assert {r["path"] for r in customers["readers"]} == {
        "customers_reader/service.py",
        "update_from/service.py",
    }


def test_sql_exec_multi_table_updates_record_the_leading_table_write() -> None:
    calls = [
        _sql_call(
            "join_update",
            "UPDATE orders o JOIN customers c ON c.id = o.cid SET o.status = 'shipped'",
        ),
        _sql_call(
            "inner_join_update",
            "UPDATE ledger l INNER JOIN customers c ON c.id = l.cid SET l.total = 1",
        ),
        _sql_call("comma_update", "UPDATE audit, customers SET audit.actor = customers.id"),
        _sql_call("orders_reader", "SELECT * FROM orders"),
        _sql_call("ledger_reader", "SELECT * FROM ledger"),
        _sql_call("audit_reader", "SELECT * FROM audit"),
        _sql_call("customers_writer", "INSERT INTO customers (id) VALUES (1)"),
        _sql_call("customers_reader", "SELECT * FROM customers"),
    ]
    resources = _collect(calls, [c["enclosing_fqname"].split(".")[0] for c in calls])
    # Oracle: MySQL/Doris multi-table UPDATE syntax puts the written table first and
    # the JOIN/extra tables after it, so only the leading table is a write target.
    for table, writer in (
        ("orders", "join_update"),
        ("ledger", "inner_join_update"),
        ("audit", "comma_update"),
    ):
        res = resources[f"res:table:{table}"]
        assert [w["path"] for w in res["writers"]] == [f"{writer}/service.py"]
    customers = resources["res:table:customers"]
    assert [w["path"] for w in customers["writers"]] == ["customers_writer/service.py"]
    assert {r["path"] for r in customers["readers"]} == {"customers_reader/service.py"}


def test_mysql_multi_table_update_shares_the_table_resource_end_to_end(tmp_path: Path) -> None:
    """A MySQL JOIN UPDATE survives extraction, so its target table joins the resource."""
    repo = tmp_path / "repo"
    (repo / "cleanup").mkdir(parents=True)
    (repo / "reader").mkdir(parents=True)
    (repo / "cleanup" / "purge.py").write_text(
        "def close_orders(conn):\n"
        '    conn.execute("UPDATE orders o JOIN customers c ON c.id = o.cid '
        "SET o.status = 'closed'\")\n",
        encoding="utf-8",
    )
    (repo / "reader" / "report.py").write_text(
        "def read_orders(conn):\n"
        '    return conn.execute("SELECT * FROM orders").fetchall()\n',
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


def test_sql_exec_upserts_row_locks_and_prose_do_not_add_false_writes() -> None:
    prose_run = _sql_call("prose_run", 'subprocess.run("npm update lodash")')
    prose_run["name_text"] = "subprocess.run"
    prose_run["name_fqname"] = "subprocess.run"
    prose_get = _sql_call("prose_get", 'messages.get("Failed to update profile")')
    prose_get["name_text"] = "messages.get"
    prose_get["name_fqname"] = "messages.get"
    calls = [
        _sql_call(
            "upsert",
            "INSERT INTO events (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET id=1",
        ),
        _sql_call(
            "merge",
            "MERGE INTO users AS u USING staging s ON u.id=s.id "
            "WHEN MATCHED THEN UPDATE SET u.name=s.name",
        ),
        _sql_call(
            "mysql_upsert",
            "INSERT INTO orders (id) VALUES (1) ON DUPLICATE KEY UPDATE status=2",
        ),
        _sql_call("row_lock", "SELECT * FROM jobs FOR UPDATE SKIP LOCKED"),
        _sql_call("row_lock_nowait", "SELECT * FROM tasks FOR UPDATE NOWAIT"),
        prose_run,
        prose_get,
        _sql_call("events_reader", "SELECT * FROM events"),
        _sql_call("users_reader", "SELECT * FROM users"),
        _sql_call("orders_reader", "SELECT * FROM orders"),
        _sql_call("set_reader", "SELECT * FROM set"),
        _sql_call("skip_reader", "SELECT * FROM skip"),
        _sql_call("nowait_reader", "SELECT * FROM nowait"),
        _sql_call("status_reader", "SELECT * FROM status"),
        _sql_call("lodash_reader", "SELECT * FROM lodash"),
        _sql_call("profile_reader", "SELECT * FROM profile"),
    ]
    resources = _collect(calls, [c["enclosing_fqname"].split(".")[0] for c in calls])
    # Oracle: an upsert or MERGE still writes its leading target table, while trailing
    # UPDATE clauses, FOR UPDATE locks and prose are not separate table writes.
    for table, writer in (
        ("events", "upsert"),
        ("users", "merge"),
        ("orders", "mysql_upsert"),
    ):
        res = resources[f"res:table:{table}"]
        assert [w["path"] for w in res["writers"]] == [f"{writer}/service.py"]
    for false_table in ("set", "skip", "nowait", "status", "lodash", "profile"):
        assert f"res:table:{false_table}" not in resources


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


def test_prose_only_ui_messages_do_not_promote_a_table_resource(tmp_path: Path) -> None:
    """A table name mentioned only in UI strings is not a shared table resource."""
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "reader").mkdir(parents=True)
    (repo / "writer").mkdir(parents=True)
    (repo / "sqlreader").mkdir(parents=True)
    (repo / "frontend" / "messages.py").write_text(
        "def note(messages):\n"
        '    return messages.get("Failed to update profile")\n',
        encoding="utf-8",
    )
    (repo / "reader" / "logs.py").write_text(
        "def read_note(messages):\n"
        '    return messages.get("Failed to load from profile")\n',
        encoding="utf-8",
    )
    (repo / "writer" / "purge.py").write_text(
        'def purge_orders(conn):\n    conn.execute("UPDATE orders SET status = \'void\'")\n',
        encoding="utf-8",
    )
    (repo / "sqlreader" / "report.py").write_text(
        "def count_orders(conn):\n"
        '    return conn.execute("SELECT count(*) FROM orders").fetchone()\n',
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    resources = {r["id"]: r for r in graph["resources"]}
    # Oracle: WP-MB-04 requires SQL context before promoting a table resource, so
    # prose strings that happen to contain a table word are not shared resources,
    # while the real UPDATE/SELECT pair still is.
    assert "res:table:profile" not in resources
    orders = resources["res:table:orders"]
    assert [w["path"] for w in orders["writers"]] == ["writer/purge.py"]
    assert [r["path"] for r in orders["readers"]] == ["sqlreader/report.py"]

