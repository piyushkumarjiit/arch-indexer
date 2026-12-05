# SPDX-License-Identifier: FSL-1.1-ALv2
"""Golden unit tests for the ``arch_indexer.core.boundaries`` extraction."""

from __future__ import annotations

from pathlib import Path

import arch_indexer.core.boundaries as boundaries_mod
import arch_indexer.graph as graph_mod
from arch_indexer.core.boundaries import (
    _collect_boundaries,
    _dedup_boundary_edges,
    _extract_vector_tables_from_sql,
    _repository_stores,
)


def test_reexport_identity_from_graph() -> None:
    exported = (
        "_collect_boundaries",
        "_dedup_boundary_edges",
        "_java_send_wrapper_candidates",
        "_repository_stores",
        "_extract_vector_tables_from_sql",
        "_CALL_ONLY_BOUNDARY_SUFFIXES",
        "_boundary_id",
        "_external_root",
    )
    for name in exported:
        assert getattr(graph_mod, name) is getattr(boundaries_mod, name)


def test_collect_boundaries_golden_synthetic() -> None:
    symbols_by_file = {
        "src/app/service.py": [
            {
                "fqname": "app.service.fetch_orders",
                "name": "fetch_orders",
                "kind": "function",
                "file_path": "src/app/service.py",
                "start_line": 10,
                "end_line": 30,
            }
        ]
    }
    symbols_by_fqname = {"app.service.fetch_orders": symbols_by_file["src/app/service.py"][0]}
    ref_rows = [
        {
            "symbol_fqname": "psycopg2.connect",
            "file_path": "src/app/service.py",
            "line": 15,
            "ref_kind": "call",
        }
    ]
    unresolved_rows = [
        {
            "raw_symbol": "requests.get",
            "file_path": "src/app/service.py",
            "line": 20,
            "ref_kind": "call",
        },
        {
            "raw_symbol": "psycopg2.connect",
            "file_path": "src/app/service.py",
            "line": 15,
            "ref_kind": "call",
        },
    ]
    boundaries, candidates = _collect_boundaries(
        ref_rows,
        unresolved_rows,
        symbols_by_file,
        symbols_by_fqname,
        eco_by_file={"src/app/service.py": "python"},
    )
    assert set(boundaries) == {"ds:postgres", "ext:http"}
    assert boundaries["ds:postgres"]["evidence"] == {"src/app/service.py:15"}
    assert boundaries["ext:http"]["evidence"] == {"src/app/service.py:20"}
    assert {(c["source_fqname"], c["target"], c["line"]) for c in candidates} == {
        ("app.service.fetch_orders", "ds:postgres", 15),
        ("app.service.fetch_orders", "ext:http", 20),
    }


def test_dedup_boundary_edges_collapses_sites_and_preserves_non_boundary() -> None:
    raw = [
        {"source": "a", "target": "b", "kind": "calls", "file": "f.py", "line": 1},
        {"source": "a", "target": "ds:postgres", "kind": "uses", "file": "f.py", "line": 20},
        {"source": "a", "target": "ds:postgres", "kind": "uses", "file": "f.py", "line": 10},
        {"source": "a", "target": "ds:postgres", "kind": "uses", "file": "f.py", "line": 10},
    ]
    deduped = _dedup_boundary_edges(raw)
    assert len(deduped) == 2
    assert deduped[0] == raw[0]
    assert deduped[1]["line"] == 10
    assert deduped[1]["metadata"]["site_count"] == 3
    assert deduped[1]["metadata"]["sites"] == ["f.py:10", "f.py:20"]


def test_repository_stores_and_vector_sql_golden(tmp_path: Path) -> None:
    sql = "CREATE TABLE item_vectors (id uuid PRIMARY KEY, embedding vector(768) NOT NULL);"
    assert _extract_vector_tables_from_sql(sql) == {"item_vectors"}

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "ItemRepo.java").write_text(
        "public interface ItemRepo extends JpaRepository<ItemEntity, String> {}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "ItemService.java").write_text(
        "public class ItemService { void load() {} }\n", encoding="utf-8"
    )
    symbol_rows = [
        {
            "fqname": "com.example.ItemRepo",
            "name": "ItemRepo",
            "kind": "interface",
            "file_path": "src/ItemRepo.java",
            "start_line": 1,
            "end_line": 1,
        },
        {
            "fqname": "com.example.ItemService.load",
            "name": "load",
            "kind": "method",
            "file_path": "src/ItemService.java",
            "start_line": 1,
            "end_line": 1,
        },
    ]
    symbols_by_fqname = {s["fqname"]: s for s in symbol_rows}
    symbols_by_file = {
        "src/ItemRepo.java": [symbol_rows[0]],
        "src/ItemService.java": [symbol_rows[1]],
    }
    symbol_relations = [
        {
            "kind": "extends",
            "source_fqname": "com.example.ItemRepo",
            "target_fqname": "org.springframework.data.jpa.repository.JpaRepository",
        }
    ]
    ref_rows = [
        {
            "symbol_fqname": "com.example.ItemRepo.findById",
            "file_path": "src/ItemService.java",
            "line": 1,
            "col": 0,
            "ref_kind": "call",
        }
    ]
    boundaries: dict[str, dict[str, object]] = {}
    candidates = _repository_stores(
        symbol_rows,
        symbols_by_fqname,
        symbols_by_file,
        symbol_relations,
        ref_rows,
        [],
        repo=tmp_path,
        rules=None,
        eco_by_file={"src/ItemRepo.java": "maven", "src/ItemService.java": "maven"},
        boundaries=boundaries,
    )
    assert "ds:jpa" in boundaries
    assert len(candidates) == 1
    assert candidates[0]["source_fqname"] == "com.example.ItemService.load"
    assert candidates[0]["target"] == "ds:jpa"
