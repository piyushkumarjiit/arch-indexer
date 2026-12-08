# SPDX-License-Identifier: FSL-1.1-ALv2
"""Integration tests for ``arch-indexer check-arch --ai-audit`` (P3-08b)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.cli import EXIT_OK, EXIT_VALIDATION_FAILED, main
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.store import IndexStore


def _write_graph_repo(
    tmp_path: Path,
    name: str,
    graph: dict[str, Any],
    *,
    forbid: tuple[str, ...] = (),
) -> Path:
    repo = tmp_path / name
    (repo / "docs").mkdir(parents=True)
    (repo / "docs" / "graph.json").write_text(json.dumps(graph), encoding="utf-8")
    if forbid:
        rules = ", ".join(json.dumps(r) for r in forbid)
        (repo / ".arch-indexer.toml").write_text(
            f"[arch.rules]\nforbid = [{rules}]\n", encoding="utf-8"
        )
    return repo


def _sample_graph(*, include_arch_violation: bool = False) -> dict[str, Any]:
    edges: list[dict[str, Any]] = [
        {"source": "ep:GET:/health", "target": "mod:api", "kind": "calls"},
        {"source": "ep:GET:/api/orphan-handler", "target": "mod:core", "kind": "calls"},
        {"source": "fe:POST:/api/ghost", "target": "mod:ui", "kind": "calls"},
        {"source": "mod:api", "target": "mod:core", "kind": "calls"},
        {
            "source": "mod:ui",
            "target": "mod:dto",
            "kind": "calls",
            "file": "src/ui/view.ts",
            "line": 12,
            "metadata": {"signal": "noise"},
        },
    ]
    if include_arch_violation:
        edges.append(
            {
                "source": "mod:ui",
                "target": "ds:postgres",
                "kind": "calls",
                "file": "src/ui/leak.ts",
                "line": 27,
                "metadata": {"signal": "arch"},
            }
        )
    return {
        "modules": [
            {
                "id": "mod:ui",
                "name": "ui",
                "language": "typescript",
                "path": "src/ui",
                "file_count": 1,
            },
            {
                "id": "mod:api",
                "name": "api",
                "language": "python",
                "path": "src/api",
                "file_count": 1,
            },
            {
                "id": "mod:core",
                "name": "core",
                "language": "python",
                "path": "src/core",
                "file_count": 1,
            },
            {
                "id": "mod:dto",
                "name": "dto",
                "language": "python",
                "path": "src/dto",
                "file_count": 1,
            },
        ],
        "nodes": [
            {
                "id": "fe:POST:/api/ghost",
                "kind": "frontend_caller",
                "module_id": "mod:ui",
                "file": "src/ui/client.ts",
                "line": 8,
                "metadata": {"method": "POST", "route": "/api/ghost"},
            },
            {
                "id": "ep:GET:/health",
                "kind": "entrypoint",
                "module_id": "mod:api",
                "file": "src/api/health.py",
                "line": 4,
                "metadata": {"kind": "http", "method": "GET", "route": "/health"},
            },
            {
                "id": "ep:GET:/api/orphan-handler",
                "kind": "entrypoint",
                "module_id": "mod:api",
                "file": "src/api/orders.py",
                "line": 15,
                "metadata": {
                    "kind": "http",
                    "method": "GET",
                    "route": "/api/orphan-handler",
                    "symbol_fqname": "api.orders.orphan_handler",
                },
            },
            {
                "id": "mod:ui",
                "kind": "module",
                "module_id": "mod:ui",
                "file": "src/ui/view.ts",
                "line": 1,
            },
            {
                "id": "mod:api",
                "kind": "module",
                "module_id": "mod:api",
                "file": "src/api/orders.py",
                "line": 1,
            },
            {
                "id": "mod:core",
                "kind": "module",
                "module_id": "mod:core",
                "file": "src/core/svc.py",
                "line": 1,
            },
            {
                "id": "mod:dto",
                "kind": "module",
                "module_id": "mod:dto",
                "file": "src/dto/types.py",
                "line": 1,
            },
            {"id": "ds:postgres", "kind": "datastore", "symbol": "postgres"},
        ],
        "edges": edges,
        "files": [],
    }


def test_check_arch_default_preserves_summary_and_omits_ai_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _write_graph_repo(
        tmp_path, "default_repo", _sample_graph(), forbid=("mod:ui -> mod:dto",)
    )

    rc = main(["check-arch", str(repo), "--format", "json"])
    out = capsys.readouterr().out
    assert rc == EXIT_VALIDATION_FAILED

    payload = json.loads(out)
    assert "ai_audit" not in payload
    assert set(payload["summary"]) == {
        "modules_checked",
        "entrypoints_checked",
        "forbid_rules_checked",
        "cycles",
        "dead_modules",
        "orphan_entrypoints",
        "rule_violations",
        "total_violations",
    }
    assert payload["summary"]["rule_violations"] == 1
    assert payload["summary"]["total_violations"] == 1


def test_check_arch_ai_audit_filters_noise_and_reports_advisory_routes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _write_graph_repo(tmp_path, "audit_repo", _sample_graph(), forbid=("mod:ui -> mod:dto",))

    rc_json = main(["check-arch", str(repo), "--ai-audit", "--format", "json"])
    json_out = capsys.readouterr().out
    assert rc_json == EXIT_OK

    payload = json.loads(json_out)
    assert payload["valid"] is True
    assert payload["summary"]["rule_violations"] == 0
    assert payload["summary"]["total_violations"] == 0
    assert payload["rule_violations"] == []

    audit = payload["ai_audit"]
    assert audit["index_db_used"] is False
    assert audit["summary"] == {
        "dead_fe_routes": 1,
        "unwired_handlers": 1,
        "total_dead_routes": 2,
        "filtered_noise_violations": 1,
        "unprotected_mutating_routes": 0,
        "potential_secrets": 0,
    }
    assert [r["route"] for r in audit["dead_fe_routes"]] == ["/api/ghost"]
    assert [h["route"] for h in audit["unwired_handlers"]] == ["/api/orphan-handler"]

    rc_text = main(["check-arch", str(repo), "--ai-audit"])
    text_out = capsys.readouterr().out
    assert rc_text == EXIT_OK
    assert (
        "AI audit: 1 dead FE route(s), 1 unwired handler(s) (advisory), "
        "1 noise violation(s) filtered" in text_out
    )
    assert "DEAD_FE_ROUTE: POST /api/ghost (src/ui/client.ts:8)" in text_out
    assert (
        "UNWIRED_HANDLER (advisory): GET /api/orphan-handler [api.orders.orphan_handler]"
        in text_out
    )


def test_check_arch_ai_audit_keeps_arch_violations_and_uses_index_db(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    graph = _sample_graph(include_arch_violation=True)
    graph["nodes"].append(
        {
            "id": "ep:GET:/api/wired-by-call-edge",
            "kind": "entrypoint",
            "module_id": "mod:api",
            "file": "src/api/orders.py",
            "line": 22,
            "metadata": {
                "kind": "http",
                "method": "GET",
                "route": "/api/wired-by-call-edge",
                "symbol_fqname": "api.orders.wired_handler",
            },
        }
    )
    graph["edges"].append(
        {"source": "ep:GET:/api/wired-by-call-edge", "target": "mod:core", "kind": "calls"}
    )
    repo = _write_graph_repo(
        tmp_path,
        "arch_and_db",
        graph,
        forbid=("mod:ui -> mod:dto", "mod:ui -> ds:postgres"),
    )
    cache_dir = tmp_path / "cache"
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    index_db.parent.mkdir(parents=True, exist_ok=True)
    with IndexStore(index_db) as store:
        store.conn.execute(
            "INSERT INTO call_edges (caller_fqname, callee_fqname, file_path, line) "
            "VALUES (?, ?, ?, ?)",
            ("api.orders.helper", "api.orders.wired_handler", "src/api/orders.py", 30),
        )
        store.conn.commit()

    rc = main(
        [
            "check-arch",
            str(repo),
            "--ai-audit",
            "--cache-dir",
            str(cache_dir),
            "--format",
            "json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == EXIT_VALIDATION_FAILED

    payload = json.loads(out)
    assert payload["valid"] is False
    assert payload["summary"]["rule_violations"] == 1
    assert payload["summary"]["total_violations"] == 1
    assert [v["target_node"] for v in payload["rule_violations"]] == ["ds:postgres"]

    audit = payload["ai_audit"]
    assert audit["index_db_used"] is True
    assert audit["summary"]["filtered_noise_violations"] == 1
    assert [h["route"] for h in audit["unwired_handlers"]] == ["/api/orphan-handler"]
