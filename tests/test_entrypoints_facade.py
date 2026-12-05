"""Behavioral and hygiene tests for ``arch_indexer.core.entrypoints``."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.core.entrypoints import (
    count_entrypoints_by_file,
    count_entrypoints_in_files,
    get_entrypoint,
    list_entrypoint_files,
    list_entrypoints,
)
from arch_indexer.core.store import IndexStore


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


def test_no_raw_from_entrypoints_outside_boundary() -> None:
    src_root = Path(__file__).resolve().parent.parent / "src" / "arch_indexer"
    allowed = {
        src_root / "core" / "entrypoints.py",
        src_root / "core" / "store.py",
    }
    offenders: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        if py_file in allowed:
            continue
        text = py_file.read_text(encoding="utf-8")
        if "FROM entrypoints" in text:
            offenders.append(str(py_file.relative_to(src_root)))
    assert offenders == [], f"Unexpected raw 'FROM entrypoints' readers: {offenders}"
