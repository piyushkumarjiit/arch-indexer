# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for the deterministic ``arch-indexer check-arch`` architecture linter (spec §8.6)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.checks.arch import (
    CODE_DEAD_MODULE,
    CODE_DEPENDENCY_CYCLE,
    CODE_FORBIDDEN_DEPENDENCY,
    CODE_ORPHAN_ENTRYPOINT,
    check_arch,
)
from arch_indexer.cli import EXIT_ERROR, EXIT_OK, EXIT_VALIDATION_FAILED, main
from arch_indexer.graph import load_graph
from arch_indexer.rule_engine import load_rule_overrides

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "check_arch"


def _write_graph(repo: Path, graph: dict[str, Any], docs_dir: str = "docs") -> Path:
    target = Path(docs_dir) if Path(docs_dir).is_absolute() else repo / docs_dir
    target.mkdir(parents=True, exist_ok=True)
    path = target / "graph.json"
    path.write_text(json.dumps(graph, indent=2), encoding="utf-8")
    return path


def _minimal_graph(
    *,
    modules: list[dict[str, Any]] | None = None,
    files: list[dict[str, Any]] | None = None,
    nodes: list[dict[str, Any]] | None = None,
    edges: list[dict[str, Any]] | None = None,
    data_stores: list[dict[str, Any]] | None = None,
    external_sinks: list[dict[str, Any]] | None = None,
    resources: list[dict[str, Any]] | None = None,
    parts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.3",
        "repo_name": "synthetic",
        "generated_at_commit": None,
        "include_tests": False,
        "tier_summary": {"scip_files": 0, "treesitter_files": 0, "total_files": 0},
        "modules": modules or [],
        "files": files or [],
        "nodes": nodes or [],
        "edges": edges or [],
        "data_stores": data_stores or [],
        "external_sinks": external_sinks or [],
        "resources": resources or [],
        "sidecars": [],
        "unresolved_refs_count": 0,
    }
    if parts is not None:
        payload["parts"] = parts
    return payload


def test_check_arch_clean_fixture_e2e(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "clean"
    shutil.copytree(FIXTURES_DIR / "clean", repo)
    cache = tmp_path / "cache"

    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)
    capsys.readouterr()

    rc_text = main(["check-arch", str(repo)])
    assert rc_text == EXIT_OK
    text_out = capsys.readouterr().out
    assert "check-arch: OK" in text_out
    assert "0 violations" in text_out

    rc_json = main(["check-arch", str(repo), "--format", "json"])
    assert rc_json == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True
    assert payload["summary"] == {
        "modules_checked": 3,
        "entrypoints_checked": 2,
        "forbid_rules_checked": 1,
        "cycles": 0,
        "dead_modules": 0,
        "orphan_entrypoints": 0,
        "rule_violations": 0,
        "total_violations": 0,
    }
    assert payload["errors"] == []


def test_check_arch_violations_fixture_e2e(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "violations"
    shutil.copytree(FIXTURES_DIR / "violations", repo)
    cache = tmp_path / "cache"

    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)
    capsys.readouterr()

    rc_text = main(["check-arch", str(repo)])
    assert rc_text == EXIT_VALIDATION_FAILED
    text_out = capsys.readouterr().out
    assert CODE_DEPENDENCY_CYCLE in text_out
    assert CODE_DEAD_MODULE in text_out
    assert CODE_ORPHAN_ENTRYPOINT in text_out
    assert CODE_FORBIDDEN_DEPENDENCY in text_out
    assert "check-arch: FAILED" in text_out

    rc_json_1 = main(["check-arch", str(repo), "--format", "json"])
    out_1 = capsys.readouterr().out
    rc_json_2 = main(["check-arch", str(repo), "--format", "json"])
    out_2 = capsys.readouterr().out

    assert rc_json_1 == EXIT_VALIDATION_FAILED
    assert rc_json_2 == EXIT_VALIDATION_FAILED
    assert out_1 == out_2  # Strictly deterministic

    payload = json.loads(out_1)
    assert payload["valid"] is False
    assert payload["summary"] == {
        "modules_checked": 5,
        "entrypoints_checked": 3,
        "forbid_rules_checked": 1,
        "cycles": 1,
        "dead_modules": 1,
        "orphan_entrypoints": 1,
        "rule_violations": 1,
        "total_violations": 4,
    }
    assert payload["cycles"][0]["cycle"] == ["mod:billing", "mod:orders", "mod:billing"]
    assert [m["module_id"] for m in payload["dead_modules"]] == ["mod:legacy"]
    assert [ep["node_id"] for ep in payload["orphan_entrypoints"]] == ["ep:GET:/orphan"]
    assert payload["rule_violations"][0]["rule"] == "part:ui -> ds:postgres"
    assert payload["rule_violations"][0]["source_part"] == "part:ui"
    assert payload["rule_violations"][0]["target_node"] == "ds:postgres"
    assert {e["code"] for e in payload["errors"]} == {
        CODE_DEPENDENCY_CYCLE,
        CODE_DEAD_MODULE,
        CODE_ORPHAN_ENTRYPOINT,
        CODE_FORBIDDEN_DEPENDENCY,
    }


def test_check_arch_three_module_cycle_and_bounded_scc(tmp_path: Path) -> None:
    repo = tmp_path / "cyc"
    repo.mkdir()
    mods = [
        {"id": f"mod:{name}", "name": name, "language": "python", "path": name, "file_count": 1}
        for name in ("a", "b", "c")
    ]
    nodes = [
        {
            "id": "ep:main",
            "kind": "entrypoint",
            "label": "main",
            "module_id": "mod:a",
            "file": "a/main.py",
            "line": 1,
        },
        {
            "id": "sym:b.fn",
            "kind": "service",
            "label": "b.fn",
            "module_id": "mod:b",
            "file": "b/fn.py",
            "line": 1,
        },
        {
            "id": "sym:c.fn",
            "kind": "service",
            "label": "c.fn",
            "module_id": "mod:c",
            "file": "c/fn.py",
            "line": 1,
        },
    ]
    edges = [
        {
            "source": "ep:main",
            "target": "sym:b.fn",
            "kind": "calls",
            "file": "a/main.py",
            "line": 3,
        },
        {"source": "sym:b.fn", "target": "sym:c.fn", "kind": "calls", "file": "b/fn.py", "line": 3},
        {"source": "sym:c.fn", "target": "ep:main", "kind": "calls", "file": "c/fn.py", "line": 3},
    ]
    _write_graph(repo, _minimal_graph(modules=mods, nodes=nodes, edges=edges))
    report = check_arch(repo)
    assert not report.valid
    assert len(report.cycles) == 1
    assert report.cycles[0]["cycle"] == ["mod:a", "mod:b", "mod:c", "mod:a"]
    assert len(report.cycles[0]["edges"]) == 3

    # Dense 6-node clique SCC should terminate quickly and hit the per-SCC cap.
    clique_mods = [
        {"id": f"mod:m{i}", "name": f"m{i}", "language": "python", "path": f"m{i}", "file_count": 1}
        for i in range(6)
    ]
    clique_nodes = [
        {
            "id": "ep:root" if i == 0 else f"sym:m{i}",
            "kind": "entrypoint" if i == 0 else "service",
            "label": f"m{i}",
            "module_id": f"mod:m{i}",
            "file": f"m{i}/f.py",
            "line": 1,
        }
        for i in range(6)
    ]
    clique_edges = [
        {
            "source": clique_nodes[i]["id"],
            "target": clique_nodes[j]["id"],
            "kind": "calls",
            "file": f"m{i}/f.py",
            "line": 5,
        }
        for i in range(6)
        for j in range(6)
        if i != j
    ]
    _write_graph(repo, _minimal_graph(modules=clique_mods, nodes=clique_nodes, edges=clique_edges))
    clique_report = check_arch(repo)
    assert len(clique_report.cycles) == 25
    assert any("capped" in n.lower() for n in clique_report.notes)


def test_check_arch_dead_modules_library_skip_and_ignore(tmp_path: Path) -> None:
    # 1. Library repo (no entrypoints/frontend callers) skips reachability check cleanly.
    lib_repo = tmp_path / "lib"
    lib_repo.mkdir()
    _write_graph(
        lib_repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:core",
                    "name": "core",
                    "language": "python",
                    "path": "core",
                    "file_count": 1,
                },
                {
                    "id": "mod:utils",
                    "name": "utils",
                    "language": "python",
                    "path": "utils",
                    "file_count": 1,
                },
            ]
        ),
    )
    lib_report = check_arch(lib_repo)
    assert lib_report.valid
    assert lib_report.dead_modules == []
    assert any("skipping entrypoint-reachability" in n for n in lib_report.notes)

    # 2. Disconnected internal chain in mod:dead is caught; mod:infra and ignored modules are not.
    app_repo = tmp_path / "app"
    app_repo.mkdir()
    _write_graph(
        app_repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:api",
                    "name": "api",
                    "language": "python",
                    "path": "api",
                    "file_count": 1,
                },
                {
                    "id": "mod:dead",
                    "name": "dead",
                    "language": "python",
                    "path": "dead",
                    "file_count": 1,
                },
                {
                    "id": "mod:scripts",
                    "name": "scripts",
                    "language": "python",
                    "path": "scripts",
                    "file_count": 1,
                },
                {
                    "id": "mod:infra",
                    "name": "infra",
                    "language": "infra",
                    "path": ".",
                    "file_count": 1,
                },
            ],
            files=[
                {
                    "path": "Dockerfile",
                    "module_id": "mod:infra",
                    "language": "infra",
                    "is_infra": True,
                },
            ],
            nodes=[
                {
                    "id": "ep:GET:/ok",
                    "kind": "entrypoint",
                    "label": "GET /ok",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 1,
                },
                {
                    "id": "sym:api.ok",
                    "kind": "service",
                    "label": "ok",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 5,
                },
                {
                    "id": "sym:dead.a",
                    "kind": "service",
                    "label": "a",
                    "module_id": "mod:dead",
                    "file": "dead/a.py",
                    "line": 1,
                },
                {
                    "id": "sym:dead.b",
                    "kind": "service",
                    "label": "b",
                    "module_id": "mod:dead",
                    "file": "dead/a.py",
                    "line": 5,
                },
            ],
            edges=[
                {
                    "source": "ep:GET:/ok",
                    "target": "sym:api.ok",
                    "kind": "calls",
                    "file": "api/app.py",
                    "line": 2,
                },
                {
                    "source": "sym:dead.a",
                    "target": "sym:dead.b",
                    "kind": "calls",
                    "file": "dead/a.py",
                    "line": 2,
                },
            ],
        ),
    )
    (app_repo / ".arch-indexer.toml").write_text(
        '[arch]\nignore_dead_modules = ["mod:scripts"]\n', encoding="utf-8"
    )
    app_report = check_arch(app_repo)
    assert [m["module_id"] for m in app_report.dead_modules] == ["mod:dead"]


def test_check_arch_dead_modules_follow_module_dependencies(tmp_path: Path) -> None:
    # Oracle: a module imported by reachable code is live even without graph nodes or
    # edges, and liveness does not flow backwards from an unreachable module.
    repo = tmp_path / "deps"
    repo.mkdir()
    _write_graph(
        repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:api",
                    "name": "api",
                    "language": "python",
                    "path": "api",
                    "file_count": 1,
                    "depends_on": ["mod:config", "mod:types"],
                },
                {
                    "id": "mod:config",
                    "name": "config",
                    "language": "python",
                    "path": "config",
                    "file_count": 1,
                    "depends_on": ["mod:shared"],
                },
                {
                    "id": "mod:types",
                    "name": "types",
                    "language": "python",
                    "path": "types",
                    "file_count": 1,
                },
                {
                    "id": "mod:shared",
                    "name": "shared",
                    "language": "python",
                    "path": "shared",
                    "file_count": 1,
                },
                {
                    "id": "mod:stale",
                    "name": "stale",
                    "language": "python",
                    "path": "stale",
                    "file_count": 1,
                    "depends_on": ["mod:orphan"],
                },
                {
                    "id": "mod:orphan",
                    "name": "orphan",
                    "language": "python",
                    "path": "orphan",
                    "file_count": 1,
                },
            ],
            nodes=[
                {
                    "id": "ep:GET:/orders",
                    "kind": "entrypoint",
                    "label": "GET /orders",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 1,
                }
            ],
        ),
    )
    report = check_arch(repo)
    assert [m["module_id"] for m in report.dead_modules] == ["mod:orphan", "mod:stale"]


def test_check_arch_import_only_module_stays_live(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Oracle: a constants module imported by a route handler is reachable code even
    # though nothing calls into it; only the never-referenced module is dead.
    repo = tmp_path / "imports"
    (repo / "api").mkdir(parents=True)
    (repo / "config").mkdir()
    (repo / "legacy").mkdir()
    for package in ("api", "config", "legacy"):
        (repo / package / "__init__.py").write_text("", encoding="utf-8")
    (repo / "api" / "app.py").write_text(
        "from fastapi import FastAPI\n"
        "from config.constants import MAX_RETRIES\n\n"
        "app = FastAPI()\n\n\n"
        "@app.get('/ping')\n"
        "def ping():\n"
        "    return {'max': MAX_RETRIES, 'ok': build_response()}\n\n\n"
        "def build_response():\n"
        "    return True\n",
        encoding="utf-8",
    )
    (repo / "config" / "constants.py").write_text("MAX_RETRIES = 3\n", encoding="utf-8")
    (repo / "legacy" / "unused.py").write_text(
        "def helper() -> int:\n    return 1\n", encoding="utf-8"
    )

    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)
    capsys.readouterr()

    rc = main(["check-arch", str(repo), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == EXIT_VALIDATION_FAILED
    assert [m["module_id"] for m in payload["dead_modules"]] == ["mod:legacy"]


def test_check_arch_import_only_cycle_is_detected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Oracle: alpha/x.py and beta/y.py import from each other but never call across
    # the module boundary, so the module-level dependency is a two-module cycle.
    repo = tmp_path / "circular"
    (repo / "alpha").mkdir(parents=True)
    (repo / "beta").mkdir()
    for package in ("alpha", "beta"):
        (repo / package / "__init__.py").write_text("", encoding="utf-8")
    (repo / "alpha" / "x.py").write_text(
        "from beta.y import BETA_NAME\n\n"
        "ALPHA_NAME = 'alpha'\n\n\n"
        "def alpha_name() -> str:\n"
        "    return ALPHA_NAME + BETA_NAME\n",
        encoding="utf-8",
    )
    (repo / "beta" / "y.py").write_text(
        "from alpha.x import ALPHA_NAME\n\n"
        "BETA_NAME = 'beta'\n\n\n"
        "def beta_name() -> str:\n"
        "    return BETA_NAME + ALPHA_NAME\n",
        encoding="utf-8",
    )
    (repo / "main.py").write_text(
        "from fastapi import FastAPI\n\n"
        "from alpha.x import alpha_name\n\n"
        "app = FastAPI()\n\n\n"
        "@app.get('/names')\n"
        "def names():\n"
        "    return {'alpha': alpha_name()}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--cache-dir", str(cache)]) in (0, 2)
    capsys.readouterr()

    rc = main(["check-arch", str(repo), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == EXIT_VALIDATION_FAILED
    assert [c["cycle"] for c in payload["cycles"]] == [["mod:alpha", "mod:beta", "mod:alpha"]]
    assert {(hop["source"], hop["target"]) for hop in payload["cycles"][0]["edges"]} == {
        ("mod:alpha", "mod:beta"),
        ("mod:beta", "mod:alpha"),
    }


def test_check_arch_orphan_entrypoints_incoming_resource_and_ignore(tmp_path: Path) -> None:
    repo = tmp_path / "eps"
    repo.mkdir()
    _write_graph(
        repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:web",
                    "name": "web",
                    "language": "typescript",
                    "path": "web",
                    "file_count": 1,
                },
                {
                    "id": "mod:api",
                    "name": "api",
                    "language": "python",
                    "path": "api",
                    "file_count": 1,
                },
            ],
            files=[
                {
                    "path": "api/app.py",
                    "module_id": "mod:api",
                    "language": "python",
                    "is_infra": False,
                },
            ],
            nodes=[
                # Linked via incoming fe -> ep (not orphan despite out_degree=0)
                {
                    "id": "fe:GET:/ping",
                    "kind": "frontend_caller",
                    "label": "GET /ping",
                    "module_id": "mod:web",
                    "file": "web/c.ts",
                    "line": 1,
                },
                {
                    "id": "ep:GET:/ping",
                    "kind": "entrypoint",
                    "label": "GET /ping",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 2,
                },
                # Linked via synthesized resource edge (not orphan)
                {
                    "id": "ep:POST:/dump",
                    "kind": "entrypoint",
                    "label": "POST /dump",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 6,
                    "symbol": "api.app.dump",
                },
                # Truly orphan entrypoint + ignored orphan entrypoint
                {
                    "id": "ep:GET:/dead",
                    "kind": "entrypoint",
                    "label": "GET /dead",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 10,
                },
                {
                    "id": "ep:GET:/health",
                    "kind": "entrypoint",
                    "label": "GET /health",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 14,
                },
            ],
            edges=[
                {
                    "source": "fe:GET:/ping",
                    "target": "ep:GET:/ping",
                    "kind": "http_request",
                    "file": "web/c.ts",
                    "line": 1,
                },
            ],
            resources=[
                {
                    "id": "res:path:dump.json",
                    "kind": "path",
                    "value": "dump.json",
                    "writers": [{"path": "api/app.py", "line": 7, "symbol": "api.app.dump"}],
                    "readers": [],
                }
            ],
        ),
    )
    (repo / ".arch-indexer.toml").write_text(
        '[arch]\nignore_orphan_entrypoints = ["ep:GET:/health"]\n', encoding="utf-8"
    )
    report = check_arch(repo)
    assert [ep["node_id"] for ep in report.orphan_entrypoints] == ["ep:GET:/dead"]


def test_check_arch_forbid_rules_wildcards_cli_and_evidence_fallback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "rules"
    repo.mkdir()
    _write_graph(
        repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:ui.view",
                    "name": "ui.view",
                    "language": "typescript",
                    "path": "ui",
                    "file_count": 1,
                },
                {
                    "id": "mod:api",
                    "name": "api",
                    "language": "python",
                    "path": "api",
                    "file_count": 1,
                },
            ],
            files=[
                {
                    "path": "ui/view.ts",
                    "module_id": "mod:ui.view",
                    "language": "typescript",
                    "is_infra": False,
                },
                {
                    "path": "api/app.py",
                    "module_id": "mod:api",
                    "language": "python",
                    "is_infra": False,
                },
            ],
            nodes=[
                {
                    "id": "fe:GET:/items",
                    "kind": "frontend_caller",
                    "label": "GET /items",
                    "module_id": "mod:ui.view",
                    "file": "ui/view.ts",
                    "line": 1,
                },
                {
                    "id": "ep:GET:/items",
                    "kind": "entrypoint",
                    "label": "GET /items",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 1,
                },
                {
                    "id": "sym:api.db",
                    "kind": "service",
                    "label": "db",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 5,
                },
            ],
            edges=[
                {
                    "source": "fe:GET:/items",
                    "target": "ep:GET:/items",
                    "kind": "http_request",
                    "file": "ui/view.ts",
                    "line": 1,
                },
                {
                    "source": "ep:GET:/items",
                    "target": "sym:api.db",
                    "kind": "calls",
                    "file": "api/app.py",
                    "line": 2,
                },
                {
                    "source": "sym:api.db",
                    "target": "ds:redis",
                    "kind": "writes",
                    "file": "api/app.py",
                    "line": 6,
                },
                # Direct ep -> ds violation for wildcard rule `ep:* -> ds:*`
                {
                    "source": "ep:GET:/items",
                    "target": "ds:postgres",
                    "kind": "reads",
                    "file": "api/app.py",
                    "line": 3,
                },
            ],
            data_stores=[
                # Import-only / top-level evidence in ui/view.ts without a call edge
                {
                    "id": "ds:postgres",
                    "kind": "sql",
                    "label": "PostgreSQL",
                    "evidence": ["ui/view.ts:2", "api/app.py:3"],
                },
            ],
            parts=[
                {"id": "part:ui", "name": "ui", "kind": "ui", "group_ids": ["mod:ui.view"]},
                {"id": "part:api", "name": "api", "kind": "service", "group_ids": ["mod:api"]},
            ],
        ),
    )
    (repo / ".arch-indexer.toml").write_text(
        '[arch.rules]\nforbid = ["part:ui -> ds:postgres", "ep:* -> ds:*"]\n',
        encoding="utf-8",
    )

    rc = main(["check-arch", str(repo), "--forbid", "mod:api -> ds:redis", "--format", "json"])
    assert rc == EXIT_VALIDATION_FAILED
    payload = json.loads(capsys.readouterr().out)
    rules_hit = {(v["rule"], v["file"], v["edge_kind"]) for v in payload["rule_violations"]}
    assert ("part:ui -> ds:postgres", "ui/view.ts", "evidence") in rules_hit
    assert ("ep:* -> ds:*", "api/app.py", "reads") in rules_hit
    assert ("mod:api -> ds:redis", "api/app.py", "writes") in rules_hit
    # api/app.py:3 matched via edge for ep:* -> ds:*, and ui -> ds:postgres matched via evidence
    assert payload["summary"]["rule_violations"] == 3


def test_check_arch_custom_docs_dir(tmp_path: Path) -> None:
    repo = tmp_path / "custom_docs"
    repo.mkdir()
    _write_graph(
        repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:app",
                    "name": "app",
                    "language": "python",
                    "path": "app",
                    "file_count": 1,
                },
            ],
            nodes=[
                {
                    "id": "ep:main",
                    "kind": "entrypoint",
                    "label": "main",
                    "module_id": "mod:app",
                    "file": "app/main.py",
                    "line": 1,
                },
                {
                    "id": "sym:run",
                    "kind": "service",
                    "label": "run",
                    "module_id": "mod:app",
                    "file": "app/main.py",
                    "line": 4,
                },
            ],
            edges=[
                {
                    "source": "ep:main",
                    "target": "sym:run",
                    "kind": "calls",
                    "file": "app/main.py",
                    "line": 2,
                },
            ],
        ),
        docs_dir="arch-docs",
    )
    assert main(["check-arch", str(repo), "--docs-dir", "arch-docs"]) == EXIT_OK


def test_check_arch_error_handling_and_config_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Missing repo
    assert main(["check-arch", str(tmp_path / "missing")]) == EXIT_ERROR
    assert "does not exist" in capsys.readouterr().err

    # Missing graph.json
    repo = tmp_path / "empty_repo"
    repo.mkdir()
    assert main(["check-arch", str(repo)]) == EXIT_ERROR
    assert "Missing" in capsys.readouterr().err

    # Malformed graph.json
    (repo / "docs").mkdir()
    (repo / "docs" / "graph.json").write_text("{not json", encoding="utf-8")
    assert main(["check-arch", str(repo)]) == EXIT_ERROR
    capsys.readouterr()

    # Valid graph.json, malformed --forbid
    _write_graph(repo, _minimal_graph())
    assert main(["check-arch", str(repo), "--forbid", "invalid-no-arrow"]) == EXIT_ERROR
    assert "must have format" in capsys.readouterr().err

    # Malformed [arch.rules] in .arch-indexer.toml
    (repo / ".arch-indexer.toml").write_text(
        '[arch.rules]\nforbid = ["part:ui -> "]\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="must have format"):
        load_rule_overrides(repo)
    assert main(["check-arch", str(repo)]) == EXIT_ERROR
    capsys.readouterr()

    (repo / ".arch-indexer.toml").write_text(
        '[arch.rules]\nforbid = "not-a-list"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="must be a list"):
        load_rule_overrides(repo)
    assert main(["check-arch", str(repo)]) == EXIT_ERROR


def test_check_arch_ignores_spa_roots_tool_configs_data_packages_and_frontend_callers(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "spa_repo"
    repo.mkdir()
    (repo / "web").mkdir()
    (repo / "web" / "index.html").write_text(
        '<script type="module" src="/src/main.tsx"></script>\n', encoding="utf-8"
    )
    _write_graph(
        repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:web.entry",
                    "name": "web.entry",
                    "language": "typescript",
                    "path": "web/src",
                    "file_count": 2,
                    "depends_on": ["mod:web.ui"],
                },
                {
                    "id": "mod:web.ui",
                    "name": "web.ui",
                    "language": "typescript",
                    "path": "web/src/ui",
                    "file_count": 1,
                },
                {
                    "id": "mod:web.cfg",
                    "name": "web.cfg",
                    "language": "typescript",
                    "path": "web",
                    "file_count": 3,
                },
                {
                    "id": "mod:rules",
                    "name": "rules",
                    "language": "python",
                    "path": "src/rules",
                    "file_count": 2,
                },
                {
                    "id": "mod:api",
                    "name": "api",
                    "language": "python",
                    "path": "api",
                    "file_count": 1,
                },
            ],
            files=[
                {
                    "path": "web/index.html",
                    "module_id": "mod:web.entry",
                    "language": "infra",
                    "is_infra": False,
                },
                {
                    "path": "web/src/main.tsx",
                    "module_id": "mod:web.entry",
                    "language": "typescript",
                    "is_infra": False,
                },
                {
                    "path": "web/src/ui/App.tsx",
                    "module_id": "mod:web.ui",
                    "language": "typescript",
                    "is_infra": False,
                },
                {
                    "path": "web/vite.config.ts",
                    "module_id": "mod:web.cfg",
                    "language": "typescript",
                    "is_infra": False,
                },
                {
                    "path": "web/vitest.config.ts",
                    "module_id": "mod:web.cfg",
                    "language": "typescript",
                    "is_infra": False,
                },
                {
                    "path": "web/src/env.d.ts",
                    "module_id": "mod:web.cfg",
                    "language": "typescript",
                    "is_infra": False,
                },
                {
                    "path": "src/rules/__init__.py",
                    "module_id": "mod:rules",
                    "language": "python",
                    "is_infra": False,
                },
                {
                    "path": "src/rules/builtin.toml",
                    "module_id": "mod:rules",
                    "language": "infra",
                    "is_infra": False,
                },
                {
                    "path": "api/app.py",
                    "module_id": "mod:api",
                    "language": "python",
                    "is_infra": False,
                },
            ],
            nodes=[
                {
                    "id": "ep:GET:/health",
                    "kind": "entrypoint",
                    "label": "GET /health",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 1,
                },
                {
                    "id": "sym:api.app.health",
                    "kind": "service",
                    "label": "health",
                    "module_id": "mod:api",
                    "file": "api/app.py",
                    "line": 1,
                },
                {
                    "id": "fe:GET:/api/unmatched",
                    "kind": "frontend_caller",
                    "label": "GET /api/unmatched",
                    "module_id": "mod:web.ui",
                    "file": "web/src/ui/App.tsx",
                    "line": 5,
                },
            ],
            edges=[
                {
                    "source": "ep:GET:/health",
                    "target": "sym:api.app.health",
                    "kind": "calls",
                    "file": "api/app.py",
                    "line": 1,
                }
            ],
        ),
    )
    report = check_arch(repo)
    assert report.dead_modules == []
    assert report.orphan_entrypoints == []


def test_unreachable_react_barrel_is_reported_dead(tmp_path: Path) -> None:
    # Oracle: only a real Vite root is a reachability root; a barrel folder that
    # merely contains index.tsx is still dead when nothing imports it.
    repo = tmp_path / "barrel_repo"
    repo.mkdir()
    (repo / "web" / "src").mkdir(parents=True)
    (repo / "web" / "index.html").write_text(
        '<script type="module" src="/src/main.tsx"></script>\n', encoding="utf-8"
    )
    _write_graph(
        repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:web.entry",
                    "name": "web.entry",
                    "language": "typescript",
                    "path": "web",
                    "file_count": 2,
                },
                {
                    "id": "mod:widget",
                    "name": "widget",
                    "language": "typescript",
                    "path": "web/src/components/OldWidget",
                    "file_count": 1,
                },
            ],
            files=[
                {
                    "path": "web/index.html",
                    "module_id": "mod:web.entry",
                    "language": "infra",
                    "is_infra": False,
                },
                {
                    "path": "web/src/main.tsx",
                    "module_id": "mod:web.entry",
                    "language": "typescript",
                    "is_infra": False,
                },
                {
                    "path": "web/src/components/OldWidget/index.tsx",
                    "module_id": "mod:widget",
                    "language": "typescript",
                    "is_infra": False,
                },
            ],
            nodes=[
                {
                    "id": "ep:GET:/",
                    "kind": "entrypoint",
                    "label": "GET /",
                    "module_id": "mod:web.entry",
                    "file": "web/src/main.tsx",
                    "line": 1,
                }
            ],
        ),
    )

    report = check_arch(repo)
    assert [dead["module_id"] for dead in report.dead_modules] == ["mod:widget"]


def test_dead_module_check_skips_without_real_vite_root(tmp_path: Path) -> None:
    # Oracle: a stray main.js or an index.html with no entry script is not a Vite
    # root, so with no entrypoints the check must skip instead of flagging every
    # module as unreachable.
    repo = tmp_path / "static_repo"
    repo.mkdir()
    (repo / "static").mkdir()
    (repo / "static" / "main.js").write_text("console.log('static');\n", encoding="utf-8")
    (repo / "templates").mkdir()
    (repo / "templates" / "index.html").write_text("<html><body></body></html>\n", encoding="utf-8")
    _write_graph(
        repo,
        _minimal_graph(
            modules=[
                {
                    "id": "mod:static",
                    "name": "static",
                    "language": "typescript",
                    "path": "static",
                    "file_count": 1,
                },
                {
                    "id": "mod:templates",
                    "name": "templates",
                    "language": "infra",
                    "path": "templates",
                    "file_count": 1,
                },
                {
                    "id": "mod:legacy",
                    "name": "legacy",
                    "language": "typescript",
                    "path": "legacy",
                    "file_count": 1,
                },
            ],
            files=[
                {
                    "path": "static/main.js",
                    "module_id": "mod:static",
                    "language": "typescript",
                    "is_infra": False,
                },
                {
                    "path": "templates/index.html",
                    "module_id": "mod:templates",
                    "language": "infra",
                    "is_infra": False,
                },
                {
                    "path": "legacy/util.ts",
                    "module_id": "mod:legacy",
                    "language": "typescript",
                    "is_infra": False,
                },
            ],
        ),
    )

    report = check_arch(repo)
    assert report.dead_modules == []
    assert any("skipping entrypoint-reachability" in note for note in report.notes)


def test_vite_spa_root_detected_from_disk_end_to_end(tmp_path: Path) -> None:
    # Oracle: the indexer never stores index.html as a file row, so the Vite root
    # must be discovered on disk; the module of the referenced entry script stays
    # live while an unimported barrel is still reported dead.
    repo = tmp_path / "vite_app"
    (repo / "src" / "components" / "OldWidget").mkdir(parents=True)
    (repo / "index.html").write_text(
        "<!doctype html>\n<html><body>\n"
        '<script type="module" src="/src/main.tsx"></script>\n'
        "</body></html>\n",
        encoding="utf-8",
    )
    (repo / "src" / "main.tsx").write_text(
        'import { App } from "./App";\n\nexport const root = App();\n', encoding="utf-8"
    )
    (repo / "src" / "App.tsx").write_text(
        "export function App() {\n  return null;\n}\n", encoding="utf-8"
    )
    (repo / "src" / "components" / "OldWidget" / "index.tsx").write_text(
        "export function OldWidget() {\n  return null;\n}\n", encoding="utf-8"
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    mod_by_file = {f["path"]: f["module_id"] for f in graph["files"]}
    dead = {item["module_id"] for item in check_arch(repo).dead_modules}
    assert mod_by_file["src/main.tsx"] not in dead
    assert mod_by_file["src/App.tsx"] not in dead
    assert mod_by_file["src/components/OldWidget/index.tsx"] in dead


def test_nested_spa_root_without_vite_config_detected_from_ancestor_dir(tmp_path: Path) -> None:
    # Oracle: web/index.html sits two levels above the only indexed SPA file
    # (web/src/main.tsx) and there is no vite.config; the ancestor directory must
    # still be searched so the SPA entry is a root even though backend
    # entrypoints exist elsewhere, and no SPA module is reported dead.
    repo = tmp_path / "nested_spa"
    (repo / "web" / "src").mkdir(parents=True)
    (repo / "api").mkdir()
    (repo / "web" / "index.html").write_text(
        "<!doctype html>\n<html><body>\n"
        '<div id="root"></div>\n'
        '<script type="module" src="/src/main.tsx"></script>\n'
        "</body></html>\n",
        encoding="utf-8",
    )
    (repo / "web" / "package.json").write_text(
        '{"name": "web", "private": true, "type": "module"}\n', encoding="utf-8"
    )
    (repo / "web" / "src" / "main.tsx").write_text(
        "export const mounted = true;\n", encoding="utf-8"
    )
    (repo / "api" / "app.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
        '@app.get("/health")\ndef health():\n    return {"ok": True}\n',
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    assert any(node.get("kind") == "entrypoint" for node in graph["nodes"])
    mod_by_file = {f["path"]: f["module_id"] for f in graph["files"]}
    spa_mods = {mid for path, mid in mod_by_file.items() if path.startswith("web/")}
    assert mod_by_file["web/src/main.tsx"] in spa_mods
    dead = {item["module_id"] for item in check_arch(repo).dead_modules}
    assert mod_by_file["web/src/main.tsx"] not in dead
    assert not (spa_mods & dead)


def test_ts_symbol_node_ids_strip_extensions_and_preserve_server_prefix(tmp_path: Path) -> None:
    from arch_indexer.graph import build_graph
    from arch_indexer.store import IndexStore

    repo = tmp_path / "ts_norm"
    (repo / "server" / "src").mkdir(parents=True)
    (repo / "server" / "src" / "routes.ts").write_text(
        "export function helper() { return 1; }\nexport function handle() { return helper(); }\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "index.db"
    with IndexStore(db_path) as store:
        store.conn.execute(
            "INSERT INTO files (path, language, sha256, line_count, module, tier) "
            "VALUES (?, 'typescript', 'abc', 2, 'server.src.routes', 'scip')",
            ("server/src/routes.ts",),
        )
        store.conn.execute(
            "INSERT INTO symbols (fqname, name, kind, file_path, start_line, end_line, "
            "start_col, end_col, visibility, body_sha256) "
            "VALUES (?, 'helper', 'function', ?, 1, 1, 0, 35, 'public', 'h1')",
            ("src.routes.ts.helper", "server/src/routes.ts"),
        )
        store.conn.execute(
            "INSERT INTO symbols (fqname, name, kind, file_path, start_line, end_line, "
            "start_col, end_col, visibility, body_sha256) "
            "VALUES (?, 'handle', 'function', ?, 2, 2, 0, 45, 'public', 'h2')",
            ("src.routes.ts.handle", "server/src/routes.ts"),
        )
        store.conn.execute(
            'INSERT INTO "references" (symbol_fqname, file_path, line, col, ref_kind) '
            "VALUES (?, ?, 2, 27, 'call')",
            ("src.routes.ts.helper", "server/src/routes.ts"),
        )
        store.conn.commit()
        graph = build_graph(store, repo)

    sym_ids = sorted(n["id"] for n in graph["nodes"] if n["id"].startswith("sym:"))
    assert sym_ids == ["sym:server.src.routes.handle", "sym:server.src.routes.helper"]
    assert not any(".ts." in nid or ".tsx." in nid for nid in sym_ids)
