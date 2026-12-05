"""Tests for persisted call_edges and symbol_roles tables, fast callgraph, and signal tagging."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

import arch_indexer.indexer as indexer_mod
from arch_indexer.callgraph import build_call_graph
from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import SCHEMA_VERSION, IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index


def test_schema_has_call_edges_and_symbol_roles_tables_and_indexes() -> None:
    with IndexStore(":memory:") as store:
        assert store.get_meta("schema_version") == SCHEMA_VERSION == "2.2"
        tables = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "call_edges" in tables
        assert "symbol_roles" in tables

        indexes = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            ).fetchall()
        }
        assert "idx_call_edges_caller" in indexes
        assert "idx_call_edges_callee" in indexes
        assert "idx_symbol_roles_role" in indexes


def test_end_to_end_persisted_call_edges_roles_fast_path_and_graph_signal(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    pkg = repo / "app"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "errors.py").write_text(
        "class NotFoundException(Exception):\n"
        "    def __init__(self, msg: str) -> None:\n"
        "        super().__init__(msg)\n",
        encoding="utf-8",
    )
    (pkg / "dto.py").write_text(
        "from dataclasses import dataclass\n\n"
        "@dataclass\n"
        "class OrderDTO:\n"
        "    name: str\n\n"
        "    def getName(self) -> str:\n"
        "        return self.name\n",
        encoding="utf-8",
    )
    (pkg / "billing.py").write_text(
        "class BillingService:\n"
        "    def charge(self, amount: int) -> bool:\n"
        "        return amount > 0\n",
        encoding="utf-8",
    )
    (pkg / "orders.py").write_text(
        "from app.billing import BillingService\n"
        "from app.dto import OrderDTO\n"
        "from app.errors import NotFoundException\n\n"
        "class OrderService:\n"
        "    def create_order(self) -> bool:\n"
        "        dto = OrderDTO('ok')\n"
        "        if not OrderDTO.getName(dto):\n"
        "            raise NotFoundException('missing')\n"
        "        return BillingService.charge(BillingService(), 10)\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    rc = run_index(repo, offline=True, cache_dir=cache_dir)
    assert rc in (0, 2)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        persisted_edges = store.get_call_edge_records()
        assert persisted_edges, "expected call_edges table to be populated"

        role_rows = {row["fqname"]: row["role"] for row in store.get_symbol_role_records()}
        assert role_rows, "expected symbol_roles table to be populated"
        assert any(
            fq.endswith("NotFoundException") and role == "exception"
            for fq, role in role_rows.items()
        )
        assert any(
            fq.endswith("OrderDTO") and role == "dto_record" for fq, role in role_rows.items()
        )
        assert any(
            fq.endswith("BillingService") and role == "service" for fq, role in role_rows.items()
        )

        fast_cg = build_call_graph(store.conn)

        fallback_conn = sqlite3.connect(":memory:")
        fallback_conn.row_factory = sqlite3.Row
        store.conn.backup(fallback_conn)
        fallback_conn.execute("DELETE FROM call_edges")
        fallback_cg = build_call_graph(fallback_conn)
        fallback_conn.close()

        assert fast_cg.forward == fallback_cg.forward
        assert fast_cg.reverse == fallback_cg.reverse
        assert fast_cg.dispatch_dropped == fallback_cg.dispatch_dropped
        assert fast_cg.defined == fallback_cg.defined

        graph = build_graph(store, repo)
    call_edges = [e for e in graph["edges"] if e["kind"] == "calls"]
    assert call_edges

    noise_edges = [e for e in call_edges if e.get("metadata", {}).get("signal") == "noise"]
    arch_edges = [e for e in call_edges if e.get("metadata", {}).get("signal") == "arch"]
    assert any(
        "NotFoundException" in e["target"] and e["metadata"]["target_role"] == "exception"
        for e in noise_edges
    )
    assert any(
        "getName" in e["target"] and e["metadata"]["target_role"] == "dto_record"
        for e in noise_edges
    )
    assert any(
        "BillingService.charge" in e["target"] and e["metadata"]["target_role"] == "service"
        for e in arch_edges
    )


def test_interrupted_reindex_leaves_no_stale_call_edges_for_reach(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    pkg = repo / "app"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "billing.py").write_text(
        "def charge(amount: int) -> bool:\n"
        "    return amount > 0\n\n"
        "def refund(amount: int) -> bool:\n"
        "    return amount > 0\n",
        encoding="utf-8",
    )
    (pkg / "orders.py").write_text(
        "from app.billing import charge\n\ndef create_order() -> bool:\n    return charge(10)\n",
        encoding="utf-8",
    )
    (pkg / "payments.py").write_text(
        "from app.billing import charge\n\ndef pay() -> bool:\n    return charge(5)\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    assert run_index(repo, offline=True, cache_dir=cache_dir) in (0, 2)

    (pkg / "orders.py").write_text(
        "from app.billing import charge, refund\n\n"
        "def create_order() -> bool:\n"
        "    return charge(10)\n\n"
        "def cancel_order() -> bool:\n"
        "    return refund(10)\n",
        encoding="utf-8",
    )

    def _boom(*_args: object, **_kwargs: object) -> list[dict[str, object]]:
        raise RuntimeError("interrupted after unit indexing")

    monkeypatch.setattr(indexer_mod, "build_synthetic_symbols", _boom)
    with pytest.raises(RuntimeError, match="interrupted"):
        run_index(repo, offline=True, cache_dir=cache_dir)

    cache_paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    with IndexStore(cache_paths.index_db, read_only=True) as store:
        cg = build_call_graph(store.conn)
    assert any(caller.endswith("pay") for caller in cg.forward)
    cancel_callees = {
        edge.callee
        for caller, edges in cg.forward.items()
        if caller.endswith("cancel_order")
        for edge in edges
    }
    assert any(callee.endswith("refund") for callee in cancel_callees)


def test_graph_computes_roles_in_memory_when_symbol_roles_empty(tmp_path: Path) -> None:
    with IndexStore(":memory:") as store:
        store.insert_files(
            [
                {
                    "path": "src/service.py",
                    "language": "python",
                    "sha256": "a" * 64,
                    "line_count": 10,
                    "module": "src",
                    "tier": "tree-sitter",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "src.service.OrderService",
                    "name": "OrderService",
                    "kind": "class",
                    "file_path": "src/service.py",
                    "start_line": 1,
                    "end_line": 5,
                    "body_sha256": "b" * 64,
                },
                {
                    "fqname": "src.service.OrderService.run",
                    "name": "run",
                    "kind": "method",
                    "file_path": "src/service.py",
                    "start_line": 2,
                    "end_line": 5,
                    "body_sha256": "c" * 64,
                },
                {
                    "fqname": "src.service.PaymentService",
                    "name": "PaymentService",
                    "kind": "class",
                    "file_path": "src/service.py",
                    "start_line": 6,
                    "end_line": 8,
                    "body_sha256": "d" * 64,
                },
                {
                    "fqname": "src.service.PaymentService.pay",
                    "name": "pay",
                    "kind": "method",
                    "file_path": "src/service.py",
                    "start_line": 7,
                    "end_line": 8,
                    "body_sha256": "e" * 64,
                },
                {
                    "fqname": "src.service.NotFoundException",
                    "name": "NotFoundException",
                    "kind": "class",
                    "file_path": "src/service.py",
                    "start_line": 9,
                    "end_line": 10,
                    "body_sha256": "f" * 64,
                },
                {
                    "fqname": "src.service.NotFoundException.__init__",
                    "name": "__init__",
                    "kind": "method",
                    "file_path": "src/service.py",
                    "start_line": 10,
                    "end_line": 10,
                    "body_sha256": "g" * 64,
                },
            ]
        )
        store.insert_references(
            [
                {
                    "symbol_fqname": "src.service.PaymentService.pay",
                    "file_path": "src/service.py",
                    "line": 3,
                    "col": 8,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "src.service.NotFoundException.__init__",
                    "file_path": "src/service.py",
                    "line": 4,
                    "col": 8,
                    "ref_kind": "call",
                },
            ]
        )

        graph = build_graph(store, tmp_path)
        calls = [e for e in graph["edges"] if e["kind"] == "calls"]
        by_target = {e["target"]: e["metadata"] for e in calls}
        assert by_target["sym:src.service.PaymentService.pay"] == {
            "target_role": "service",
            "signal": "arch",
        }
        assert by_target["sym:src.service.NotFoundException.__init__"] == {
            "target_role": "exception",
            "signal": "noise",
        }
