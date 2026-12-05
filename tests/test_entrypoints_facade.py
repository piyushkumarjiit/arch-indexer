"""Behavioral and hygiene tests for ``arch_indexer.core.entrypoints``."""

from __future__ import annotations

import pytest

from arch_indexer.core.entrypoints import (
    count_entrypoints_by_file,
    count_entrypoints_in_files,
    get_entrypoint,
    list_entrypoint_files,
    list_entrypoints,
)
from arch_indexer.core.store import IndexStore
from arch_indexer.query import _resolve_entrypoint, query_entrypoints, query_module_summary


def _make_populated_store() -> IndexStore:
    store = IndexStore(":memory:")
    store.insert_entrypoints(
        [
            {
                "kind": "http",
                "name": "list_orders",
                "method": "GET",
                "route_or_trigger": "/orders",
                "file_path": "src/api/orders.py",
                "line": 12,
                "symbol_fqname": "api.orders.list_orders",
            },
            {
                "kind": "http",
                "name": "create_order",
                "method": "POST",
                "route_or_trigger": "/orders",
                "file_path": "src/api/orders.py",
                "line": 28,
                "symbol_fqname": "api.orders.create_order",
            },
            {
                "kind": "cli",
                "name": "sync_cli",
                "method": None,
                "route_or_trigger": "sync",
                "file_path": "src/cli/main.py",
                "line": 10,
                "symbol_fqname": "cli.main.sync_cli",
            },
            {
                "kind": "event",
                "name": "on_order_paid",
                "method": None,
                "route_or_trigger": "order.paid",
                "file_path": "src/workers/events.py",
                "line": 7,
                "symbol_fqname": "workers.events.on_order_paid",
            },
            {
                "kind": "api_call",
                "name": "charge_card",
                "method": "POST",
                "route_or_trigger": "https://payments.example/charge",
                "file_path": "src/workers/events.py",
                "line": 19,
                "symbol_fqname": "workers.events.charge_card",
            },
        ]
    )
    return store


def test_list_entrypoints_filters_and_ordering() -> None:
    store = _make_populated_store()
    try:
        all_rows = list_entrypoints(store.conn)
        assert [r["name"] for r in all_rows] == [
            "list_orders",
            "create_order",
            "sync_cli",
            "on_order_paid",
            "charge_card",
        ]

        http_rows = list_entrypoints(store.conn, kind="http")
        assert [r["name"] for r in http_rows] == ["list_orders", "create_order"]

        scoped = list_entrypoints(
            store.conn,
            file_paths=["src/cli/main.py", "src/workers/events.py"],
            order_by="id",
        )
        assert [r["name"] for r in scoped] == ["sync_cli", "on_order_paid", "charge_card"]
        assert list_entrypoints(store.conn, file_paths=[]) == []

        first = get_entrypoint(store.conn, all_rows[0]["id"])
        assert first is not None
        assert first["name"] == "list_orders"
        assert get_entrypoint(store.conn, 999999) is None
    finally:
        store.close()


def test_list_entrypoints_rejects_invalid_order_by() -> None:
    store = _make_populated_store()
    try:
        with pytest.raises(ValueError, match="Unsupported order_by"):
            list_entrypoints(store.conn, order_by="line DESC; DROP TABLE entrypoints")
    finally:
        store.close()


def test_list_entrypoint_files_and_counts() -> None:
    store = _make_populated_store()
    try:
        assert list_entrypoint_files(store.conn) == [
            "src/api/orders.py",
            "src/cli/main.py",
            "src/workers/events.py",
        ]
        assert list_entrypoint_files(store.conn, kind="http") == ["src/api/orders.py"]

        assert count_entrypoints_by_file(store.conn) == {
            "src/api/orders.py": 2,
            "src/cli/main.py": 1,
            "src/workers/events.py": 2,
        }
        assert count_entrypoints_by_file(
            store.conn, ["src/api/orders.py", "src/missing.py"]
        ) == {"src/api/orders.py": 2}
        assert count_entrypoints_by_file(store.conn, []) == {}

        assert (
            count_entrypoints_in_files(
                store.conn, ["src/api/orders.py", "src/cli/main.py"]
            )
            == 3
        )
        assert count_entrypoints_in_files(store.conn, []) == 0
    finally:
        store.close()


def _make_enriched_store() -> IndexStore:
    store = IndexStore(":memory:")
    store.insert_files(
        [
            {
                "path": "src/api/orders.py",
                "language": "python",
                "sha256": "a" * 64,
                "line_count": 60,
                "module": "api.orders",
                "tier": "tree-sitter",
            },
            {
                "path": "src/cli/main.py",
                "language": "python",
                "sha256": "b" * 64,
                "line_count": 30,
                "module": "cli.main",
                "tier": "tree-sitter",
            },
            {
                "path": "src/workers/events.py",
                "language": "python",
                "sha256": "f" * 64,
                "line_count": 20,
                "module": "workers.events",
                "tier": "tree-sitter",
            },
        ]
    )
    store.insert_symbols(
        [
            {
                "fqname": "api.orders.list_orders",
                "name": "list_orders",
                "kind": "function",
                "file_path": "src/api/orders.py",
                "start_line": 40,
                "end_line": 45,
                "body_sha256": "c" * 64,
            },
            {
                "fqname": "api.orders.create_order",
                "name": "create_order",
                "kind": "function",
                "file_path": "src/api/orders.py",
                "start_line": 55,
                "end_line": 58,
                "body_sha256": "d" * 64,
            },
            {
                "fqname": "cli.main.sync_cli",
                "name": "sync_cli",
                "kind": "function",
                "file_path": "src/cli/main.py",
                "start_line": 25,
                "end_line": 29,
                "body_sha256": "e" * 64,
            },
            {
                "fqname": "workers.events.charge_card",
                "name": "charge_card",
                "kind": "function",
                "file_path": "src/handlers/payments.py",
                "start_line": 3,
                "end_line": 9,
                "body_sha256": "f" * 64,
            },
        ]
    )
    store.insert_entrypoints(
        [
            {
                "kind": "http",
                "name": "list_orders",
                "method": "GET",
                "route_or_trigger": "/orders",
                "file_path": "src/api/orders.py",
                "line": 12,
                "symbol_fqname": "api.orders.list_orders",
            },
            {
                "kind": "http",
                "name": "create_order",
                "method": "POST",
                "route_or_trigger": "/orders",
                "file_path": "src/api/orders.py",
                "line": 28,
                "symbol_fqname": "api.orders.create_order",
            },
            {
                "kind": "cli",
                "name": "sync_cli",
                "method": None,
                "route_or_trigger": "sync",
                "file_path": "src/cli/main.py",
                "line": 10,
                "symbol_fqname": "cli.main.sync_cli",
            },
            {
                "kind": "event",
                "name": "on_order_paid",
                "method": None,
                "route_or_trigger": "order.paid",
                "file_path": "src/workers/events.py",
                "line": 7,
                "symbol_fqname": "workers.events.on_order_paid",
            },
            {
                "kind": "api_call",
                "name": "charge_card",
                "method": "POST",
                "route_or_trigger": "https://payments.example/charge",
                "file_path": "src/workers/events.py",
                "line": 19,
                "symbol_fqname": "workers.events.charge_card",
            },
        ]
    )
    return store


# (module, symbol_line) come from the seeded files/symbols rows, not from query.py:
# a resolver must join files on path and symbols on (fqname, same file), and fall
# back to the entrypoint line when no same-file symbol definition exists.
_EXPECTED_ENRICHMENT = {
    "list_orders": ("api.orders", 40),
    "create_order": ("api.orders", 55),
    "sync_cli": ("cli.main", 25),
    "on_order_paid": ("workers.events", 7),
    "charge_card": ("workers.events", 19),
}


def _enrichment(rows: list[dict[str, object]]) -> dict[str, tuple[object, object]]:
    return {str(row["name"]): (row["module"], row["symbol_line"]) for row in rows}


def test_entrypoint_readers_resolve_module_and_symbol_line() -> None:
    store = _make_enriched_store()
    try:
        rows, total = query_entrypoints(store.conn)
        assert total == len(_EXPECTED_ENRICHMENT)
        assert _enrichment(rows) == _EXPECTED_ENRICHMENT

        module_rows, module_total = query_entrypoints(store.conn, module="api.orders")
        assert module_total == 2
        module_expected = {
            "list_orders": _EXPECTED_ENRICHMENT["list_orders"],
            "create_order": _EXPECTED_ENRICHMENT["create_order"],
        }
        assert _enrichment(module_rows) == module_expected

        section = query_module_summary(store.conn, "api.orders", section="entrypoints")
        assert section["counts"]["entrypoints"] == 2
        assert _enrichment(section["entrypoints"]) == module_expected

        summary = query_module_summary(store.conn, "api.orders")
        assert summary["counts"]["entrypoints"] == 2
        assert _enrichment(summary["entrypoints"]) == module_expected

        ids = {row["name"]: row["id"] for row in list_entrypoints(store.conn, order_by="id")}
        assert set(ids) == set(_EXPECTED_ENRICHMENT)
        for name, entrypoint_id in ids.items():
            resolved = _resolve_entrypoint(store.conn, str(entrypoint_id))
            assert (resolved["module"], resolved["symbol_line"]) == _EXPECTED_ENRICHMENT[name]
    finally:
        store.close()
