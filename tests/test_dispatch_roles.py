"""Interface-role fan-out policy: cross-unit extension points are never capped.

Cases are reduced from ACP: `ActionExecutor` (declared in `acp-jobs`, implemented across
solution modules; XM-31) and `DomainActionHandler` (XM-30) are extension points, while
`RepositoryAuthenticationStrategy` (six implementations inside `acp-environment`) is a
local family that keeps `[graph] dispatch_fanout_cap`.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from arch_indexer.callgraph import build_call_graph
from arch_indexer.graph import build_graph, dispatch_over_cap, dispatch_unit_by_file
from arch_indexer.store import IndexStore


def _populate(db_path: Path, base_unit: str, impl_units: list[str]) -> None:
    def file_row(path: str, unit: str) -> dict:
        return {
            "path": path,
            "language": "java",
            "sha256": "abc",
            "line_count": 20,
            "module": "com.acme",
            "unit_id": unit,
            "tier": "scip",
            "ecosystem": "maven",
        }

    files = [file_row("jobs/JobService.java", base_unit), file_row("jobs/Executor.java", base_unit)]
    symbols = [
        {"fqname": "com.acme.JobService", "name": "JobService", "kind": "class",
         "file_path": "jobs/JobService.java", "start_line": 1, "end_line": 10, "body_sha256": "1"},
        {"fqname": "com.acme.JobService.run", "name": "run", "kind": "method",
         "file_path": "jobs/JobService.java", "start_line": 3, "end_line": 8, "body_sha256": "2"},
        {"fqname": "com.acme.Executor", "name": "Executor", "kind": "interface",
         "file_path": "jobs/Executor.java", "start_line": 1, "end_line": 5, "body_sha256": "3"},
        {"fqname": "com.acme.Executor.execute", "name": "execute", "kind": "method",
         "file_path": "jobs/Executor.java", "start_line": 3, "end_line": 3, "body_sha256": "4"},
    ]  # fmt: skip
    relations = []
    for i, unit in enumerate(impl_units, start=1):
        path = f"impl{i}/Impl{i}.java"
        files.append(file_row(path, unit))
        cls_fq = f"com.acme.Impl{i}"
        symbols += [
            {"fqname": cls_fq, "name": f"Impl{i}", "kind": "class", "file_path": path,
             "start_line": 1, "end_line": 10, "body_sha256": f"c{i}"},
            {"fqname": f"{cls_fq}.execute", "name": "execute", "kind": "method",
             "file_path": path, "start_line": 3, "end_line": 6, "body_sha256": f"m{i}"},
        ]  # fmt: skip
        relations += [
            {"source_fqname": cls_fq, "target_fqname": "com.acme.Executor",
             "kind": "implements", "file_path": path, "line": 1, "tier": "scip"},
            {"source_fqname": f"{cls_fq}.execute", "target_fqname": "com.acme.Executor.execute",
             "kind": "overrides", "file_path": path, "line": 3, "tier": "scip"},
        ]  # fmt: skip
    references = [
        {"symbol_fqname": "com.acme.Executor.execute", "file_path": "jobs/JobService.java",
         "line": 5, "col": 4, "ref_kind": "call"}
    ]  # fmt: skip
    with IndexStore(db_path) as store:
        store.insert_unit_data(
            files=files, symbols=symbols, references=references, symbol_relations=relations
        )


def _poly_targets(graph: dict) -> set[str]:
    return {
        e["target"]
        for e in graph["edges"]
        if e["kind"] == "calls" and e.get("metadata", {}).get("dispatch") == "polymorphic"
    }


JOBS = "java:backend/acp-core/acp-jobs"


def test_cross_unit_extension_point_is_never_capped_acp_action_executor(tmp_path: Path) -> None:
    impl_units = [f"java:backend/acp-solutions/sol{i}" for i in range(1, 10)]
    _populate(tmp_path / "index.db", JOBS, impl_units)
    with IndexStore(tmp_path / "index.db") as store:
        graph = build_graph(store, tmp_path)
    assert _poly_targets(graph) == {f"sym:com.acme.Impl{i}.execute" for i in range(1, 10)}
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert "dispatch_truncated" not in nodes["sym:com.acme.Executor.execute"].get("metadata", {})


def test_one_foreign_implementer_makes_an_extension_point_acp_domain_action_handler(
    tmp_path: Path,
) -> None:
    impl_units = [JOBS] * 10 + ["java:backend/acp-solutions/acp-lsqm"]
    _populate(tmp_path / "index.db", JOBS, impl_units)
    with IndexStore(tmp_path / "index.db") as store:
        graph = build_graph(store, tmp_path)
    assert len(_poly_targets(graph)) == 11


def test_single_unit_family_keeps_cap_acp_repository_authentication_strategy(
    tmp_path: Path,
) -> None:
    _populate(tmp_path / "index.db", JOBS, [JOBS] * 6)
    with IndexStore(tmp_path / "index.db") as store:
        graph = build_graph(store, tmp_path)
    assert _poly_targets(graph) == set()
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert nodes["sym:com.acme.Executor.execute"]["metadata"]["dispatch_truncated"] == 6


def test_flow_trace_call_graph_applies_the_same_role_policy(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _populate(db_path, JOBS, [f"java:backend/acp-solutions/sol{i}" for i in range(1, 10)])
    with sqlite3.connect(db_path) as conn:
        cg = build_call_graph(conn)
    dispatch = {e.callee for e in cg.forward["com.acme.JobService.run"] if e.kind == "dispatch"}
    assert dispatch == {f"com.acme.Impl{i}.execute" for i in range(1, 10)}
    assert cg.dispatch_dropped == {}

    local = tmp_path / "local.db"
    _populate(local, JOBS, [JOBS] * 6)
    with sqlite3.connect(local) as conn:
        assert build_call_graph(conn).dispatch_dropped == {"com.acme.Executor.execute": 6}


def test_dispatch_over_cap_policy_and_unit_fallback() -> None:
    assert not dispatch_over_cap("a", ["a"] * 5, 5, 5)
    assert dispatch_over_cap("a", ["a"] * 6, 6, 5)
    assert not dispatch_over_cap("a", ["a"] * 5 + ["b"], 6, 5)
    units = dispatch_unit_by_file(
        [
            {"path": "x.java", "unit_id": "java:x", "module": "m"},
            {"path": "y.java", "unit_id": None, "module": "com.acme"},
        ]
    )
    assert units == {"x.java": "java:x", "y.java": "com.acme"}
