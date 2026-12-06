# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for check-arch SCC summaries, registers noise suppression, and --fail-on."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.checks.arch import CODE_DEPENDENCY_CYCLE, check_arch
from arch_indexer.cli import EXIT_OK, EXIT_VALIDATION_FAILED, main


def _write_graph(repo: Path, graph: dict[str, Any]) -> None:
    docs = repo / "docs"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "graph.json").write_text(json.dumps(graph), encoding="utf-8")


def _minimal_graph(
    *,
    modules: list[dict[str, Any]],
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    files: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "modules": modules,
        "files": files or [],
        "nodes": nodes,
        "edges": edges,
        "entrypoints": [],
    }


def test_five_node_dense_scc_reports_single_summary(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "dense_scc"
    repo.mkdir()
    mods = [
        {"id": f"mod:m{i}", "path": f"m{i}", "language": "python", "depends_on": []}
        for i in range(5)
    ]
    nodes = [
        {
            "id": f"fn:m{i}:f",
            "kind": "entrypoint" if i == 0 else "function",
            "name": f"f{i}",
            "module_id": f"mod:m{i}",
            "file": f"m{i}/f.py",
            "line": 1,
        }
        for i in range(5)
    ]
    edges = [
        {
            "source": nodes[i]["id"],
            "target": nodes[j]["id"],
            "kind": "calls",
            "file": f"m{i}/f.py",
            "line": 5,
        }
        for i in range(5)
        for j in range(5)
        if i != j
    ]
    _write_graph(repo, _minimal_graph(modules=mods, nodes=nodes, edges=edges))

    report = check_arch(repo)
    assert len(report.sccs) == 1
    scc = report.sccs[0]
    assert scc["modules"] == [f"mod:m{i}" for i in range(5)]
    assert scc["size"] == 5
    assert scc["edge_count"] == 20
    assert len(scc["sample_edges"]) == 5
    assert scc["sample_edges"][0]["source"] == "mod:m0"
    assert scc["sample_edges"][0]["target"] == "mod:m1"
    assert scc["sample_edges"][0]["kinds"] == ["calls"]

    payload = report.to_dict()
    assert "sccs" in payload
    assert "sccs" not in payload["summary"]
    assert payload["sccs"] == report.sccs

    rc = main(["check-arch", str(repo)])
    assert rc == EXIT_VALIDATION_FAILED
    out = capsys.readouterr().out
    assert "Cycle SCCs (1):" in out
    assert "SCC #1: 5 module(s), 20 edge(s)" in out
    assert CODE_DEPENDENCY_CYCLE in out


def test_registers_only_edge_does_not_trigger_false_cycle(tmp_path: Path) -> None:
    repo = tmp_path / "registers_noise"
    repo.mkdir()
    mods = [
        {"id": "mod:router", "path": "router", "language": "python", "depends_on": []},
        {"id": "mod:handler", "path": "handler", "language": "python", "depends_on": []},
    ]
    nodes = [
        {
            "id": "fn:router:setup",
            "kind": "entrypoint",
            "name": "setup",
            "module_id": "mod:router",
            "file": "router/app.py",
            "line": 1,
        },
        {
            "id": "fn:handler:handle",
            "kind": "function",
            "name": "handle",
            "module_id": "mod:handler",
            "file": "handler/views.py",
            "line": 1,
        },
    ]
    edges = [
        {
            "source": "fn:router:setup",
            "target": "fn:handler:handle",
            "kind": "calls",
            "file": "router/app.py",
            "line": 10,
        },
        {
            "source": "fn:handler:handle",
            "target": "fn:router:setup",
            "kind": "registers",
            "file": "handler/views.py",
            "line": 12,
        },
    ]
    _write_graph(repo, _minimal_graph(modules=mods, nodes=nodes, edges=edges))

    report = check_arch(repo)
    assert report.cycles == []
    assert report.sccs == []
    assert report.valid is True


def test_registers_plus_real_call_still_detects_cycle_without_registers_kind(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "registers_and_call"
    repo.mkdir()
    mods = [
        {"id": "mod:a", "path": "a", "language": "python", "depends_on": []},
        {"id": "mod:b", "path": "b", "language": "python", "depends_on": []},
    ]
    nodes = [
        {
            "id": "fn:a:fa",
            "kind": "entrypoint",
            "name": "fa",
            "module_id": "mod:a",
            "file": "a/fa.py",
            "line": 1,
        },
        {
            "id": "fn:b:fb",
            "kind": "function",
            "name": "fb",
            "module_id": "mod:b",
            "file": "b/fb.py",
            "line": 1,
        },
    ]
    edges = [
        {
            "source": "fn:a:fa",
            "target": "fn:b:fb",
            "kind": "calls",
            "file": "a/fa.py",
            "line": 5,
        },
        {
            "source": "fn:b:fb",
            "target": "fn:a:fa",
            "kind": "registers",
            "file": "b/fb.py",
            "line": 8,
        },
        {
            "source": "fn:b:fb",
            "target": "fn:a:fa",
            "kind": "calls",
            "file": "b/fb.py",
            "line": 9,
        },
    ]
    _write_graph(repo, _minimal_graph(modules=mods, nodes=nodes, edges=edges))

    report = check_arch(repo)
    assert len(report.sccs) == 1
    assert len(report.cycles) == 1
    for hop in report.cycles[0]["edges"]:
        assert "registers" not in hop["kinds"]


def test_fail_on_and_advisory_exit_codes(tmp_path: Path, capsys) -> None:
    # 1. Repo with only a cycle (no forbid rule violations)
    cycle_repo = tmp_path / "cycle_only"
    cycle_repo.mkdir()
    _write_graph(
        cycle_repo,
        _minimal_graph(
            modules=[
                {"id": "mod:a", "path": "a", "language": "python", "depends_on": []},
                {"id": "mod:b", "path": "b", "language": "python", "depends_on": []},
            ],
            nodes=[
                {
                    "id": "fn:a:fa",
                    "kind": "entrypoint",
                    "name": "fa",
                    "module_id": "mod:a",
                    "file": "a/fa.py",
                    "line": 1,
                },
                {
                    "id": "fn:b:fb",
                    "kind": "function",
                    "name": "fb",
                    "module_id": "mod:b",
                    "file": "b/fb.py",
                    "line": 1,
                },
            ],
            edges=[
                {
                    "source": "fn:a:fa",
                    "target": "fn:b:fb",
                    "kind": "calls",
                    "file": "a/fa.py",
                    "line": 3,
                },
                {
                    "source": "fn:b:fb",
                    "target": "fn:a:fa",
                    "kind": "calls",
                    "file": "b/fb.py",
                    "line": 4,
                },
            ],
        ),
    )

    assert main(["check-arch", str(cycle_repo)]) == EXIT_VALIDATION_FAILED
    assert main(["check-arch", str(cycle_repo), "--fail-on", "all"]) == EXIT_VALIDATION_FAILED
    assert main(["check-arch", str(cycle_repo), "--fail-on", "sccs"]) == EXIT_VALIDATION_FAILED
    assert main(["check-arch", str(cycle_repo), "--fail-on", "rules"]) == EXIT_OK
    assert main(["check-arch", str(cycle_repo), "--fail-on", "none"]) == EXIT_OK
    assert main(["check-arch", str(cycle_repo), "--advisory"]) == EXIT_OK
    capsys.readouterr()

    # 2. Repo with only a forbid rule violation (no cycles)
    rule_repo = tmp_path / "rule_only"
    rule_repo.mkdir()
    _write_graph(
        rule_repo,
        _minimal_graph(
            modules=[
                {"id": "mod:ui", "path": "ui", "language": "python", "depends_on": []},
                {"id": "mod:db", "path": "db", "language": "python", "depends_on": []},
            ],
            nodes=[
                {
                    "id": "fn:ui:view",
                    "kind": "entrypoint",
                    "name": "view",
                    "module_id": "mod:ui",
                    "file": "ui/view.py",
                    "line": 1,
                },
                {
                    "id": "fn:db:query",
                    "kind": "function",
                    "name": "query",
                    "module_id": "mod:db",
                    "file": "db/query.py",
                    "line": 1,
                },
            ],
            edges=[
                {
                    "source": "fn:ui:view",
                    "target": "fn:db:query",
                    "kind": "calls",
                    "file": "ui/view.py",
                    "line": 10,
                },
            ],
        ),
    )

    forbid_arg = "mod:ui -> mod:db"
    assert main(["check-arch", str(rule_repo), "--forbid", forbid_arg]) == EXIT_VALIDATION_FAILED
    assert (
        main(["check-arch", str(rule_repo), "--forbid", forbid_arg, "--fail-on", "rules"])
        == EXIT_VALIDATION_FAILED
    )
    assert (
        main(["check-arch", str(rule_repo), "--forbid", forbid_arg, "--fail-on", "sccs"]) == EXIT_OK
    )
    assert main(["check-arch", str(rule_repo), "--forbid", forbid_arg, "--advisory"]) == EXIT_OK
    capsys.readouterr()
