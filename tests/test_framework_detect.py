"""Tests for PR-W2-7: manifest-vs-route framework coverage diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.checks.ai_audit import run_ai_audit
from arch_indexer.cli import main
from arch_indexer.graph import SCHEMA_VERSION, build_graph
from arch_indexer.store import IndexStore


def _seed_store(
    tmp_path: Path,
    *,
    files: list[dict[str, str]],
    entrypoints: list[dict[str, object]] | None = None,
) -> IndexStore:
    db_path = tmp_path / "index.db"
    store = IndexStore(db_path)
    store.insert_files(
        [
            {
                "path": f["path"],
                "language": f["language"],
                "module": f.get("module", "app"),
                "tier": "tree-sitter",
                "sha256": "deadbeef",
                "line_count": 10,
                "unit_id": f.get("unit_id"),
                "ecosystem": f.get("ecosystem"),
            }
            for f in files
        ]
    )
    if entrypoints:
        store.insert_entrypoints(entrypoints)
    return store


def test_unsupported_framework_emits_structured_diagnostic(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = [\n  "falcon>=3.1.0",\n]\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "py" / "app").mkdir(parents=True)
    (tmp_path / "src" / "py" / "app" / "routes.py").write_text(
        "class HealthResource:\n    pass\n", encoding="utf-8"
    )
    (tmp_path / "src" / "py" / "app" / "helpers.py").write_text(
        "def helper():\n    return 1\n", encoding="utf-8"
    )

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "src/py/app/routes.py",
                "language": "python",
                "unit_id": "python:src.py",
                "ecosystem": "pypi",
            },
            {
                "path": "src/py/app/helpers.py",
                "language": "python",
                "unit_id": "python:src.py",
                "ecosystem": "pypi",
            },
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["schema_version"] == SCHEMA_VERSION
    diags = graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0] == {
        "unit_id": "python:src.py",
        "reason": "unsupported_framework",
        "framework": "falcon",
        "manifest_evidence": {"file": "pyproject.toml", "line": 4},
        "candidate_route_files": ["src/py/app/routes.py"],
    }


def test_supported_framework_with_routes_emits_zero_warnings(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110"]\n',
        encoding="utf-8",
    )
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("from fastapi import FastAPI\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "app/main.py",
                "language": "python",
                "unit_id": "python:app",
                "ecosystem": "pypi",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /health",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "app/main.py",
                "line": 1,
                "symbol_fqname": "app.main.health",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == []


def test_supported_framework_without_routes_emits_no_routes_diagnostic(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "api", "dependencies": {"express": "^4.18.0"}}, indent=2),
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "server.ts").write_text("export const app = {};\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "src/server.ts",
                "language": "typescript",
                "unit_id": "ts:api",
                "ecosystem": "npm",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == [
        {
            "unit_id": "ts:api",
            "reason": "framework_detected_no_routes",
            "framework": "express",
            "manifest_evidence": {"file": "package.json", "line": 4},
            "candidate_route_files": ["src/server.ts"],
        }
    ]


def test_go_mod_and_cargo_toml_detection_ignores_indirect_and_dev_deps(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/svc\n\nrequire (\n"
        "\tgithub.com/gofiber/fiber/v2 v2.52.0\n"
        "\tgithub.com/gin-gonic/gin v1.9.1 // indirect\n"
        ")\n",
        encoding="utf-8",
    )
    (tmp_path / "main.go").write_text("package main\n", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "svc"\nversion = "0.1.0"\n\n'
        '[dependencies]\nrocket = "0.5"\n\n'
        '[dev-dependencies]\naxum = "0.7"\n',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "routes.rs").write_text("fn index() {}\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {"path": "main.go", "language": "go", "unit_id": "go:root", "ecosystem": "go"},
            {
                "path": "src/routes.rs",
                "language": "rust",
                "unit_id": "rust:svc",
                "ecosystem": "cargo",
            },
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    by_unit = {d["unit_id"]: d for d in graph["coverage_diagnostics"]}
    assert set(by_unit) == {"go:root", "rust:svc"}
    assert by_unit["go:root"]["framework"] == "fiber"
    assert by_unit["go:root"]["reason"] == "unsupported_framework"
    assert by_unit["go:root"]["manifest_evidence"] == {"file": "go.mod", "line": 4}
    assert by_unit["rust:svc"]["framework"] == "rocket"
    assert by_unit["rust:svc"]["reason"] == "unsupported_framework"
    assert by_unit["rust:svc"]["manifest_evidence"] == {"file": "Cargo.toml", "line": 6}


def test_ai_audit_surfaces_coverage_diagnostics(tmp_path: Path) -> None:
    graph = {
        "schema_version": SCHEMA_VERSION,
        "nodes": [],
        "edges": [],
        "coverage_diagnostics": [
            {
                "unit_id": "python:src.py",
                "reason": "unsupported_framework",
                "framework": "falcon",
                "manifest_evidence": {"file": "pyproject.toml", "line": 4},
                "candidate_route_files": ["src/py/app/routes.py"],
            }
        ],
    }
    audit = run_ai_audit(graph, tmp_path)
    assert audit["coverage_diagnostics"] == graph["coverage_diagnostics"]
    assert any("unsupported_framework" in msg and "falcon" in msg for msg in audit["limitations"])


def test_cli_query_coverage_json(tmp_path: Path, capsys) -> None:
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir(parents=True)
    diag = [
        {
            "unit_id": "python:app",
            "reason": "unsupported_framework",
            "framework": "falcon",
            "manifest_evidence": {"file": "pyproject.toml", "line": 3},
            "candidate_route_files": ["app/routes.py"],
        }
    ]
    (docs_dir / "graph.json").write_text(
        json.dumps({"schema_version": SCHEMA_VERSION, "coverage_diagnostics": diag}),
        encoding="utf-8",
    )
    rc = main(["query", str(tmp_path), "coverage", "--json"])
    assert rc == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == diag


def test_java_pom_and_requirements_txt_detection(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        "<project>\n  <dependencies>\n"
        "    <dependency>\n      <groupId>io.quarkus</groupId>\n"
        "      <artifactId>quarkus-rest</artifactId>\n    </dependency>\n"
        "    <dependency>\n      <groupId>org.springframework</groupId>\n"
        "      <artifactId>spring-web</artifactId>\n"
        "      <scope>test</scope>\n    </dependency>\n"
        "  </dependencies>\n</project>\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "main" / "java").mkdir(parents=True)
    (tmp_path / "src" / "main" / "java" / "Resource.java").write_text(
        "class Resource {}\n", encoding="utf-8"
    )
    (tmp_path / "py").mkdir()
    (tmp_path / "py" / "requirements.txt").write_text("sanic==23.12.1\n", encoding="utf-8")
    (tmp_path / "py" / "requirements-dev.txt").write_text("flask==3.0.0\n", encoding="utf-8")
    (tmp_path / "py" / "server.py").write_text("pass\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "src/main/java/Resource.java",
                "language": "java",
                "unit_id": "java:root",
                "ecosystem": "maven",
            },
            {
                "path": "py/server.py",
                "language": "python",
                "unit_id": "python:py",
                "ecosystem": "pypi",
            },
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    by_unit = {d["unit_id"]: d for d in graph["coverage_diagnostics"]}
    assert set(by_unit) == {"java:root", "python:py"}
    assert by_unit["java:root"]["framework"] == "quarkus"
    assert by_unit["java:root"]["reason"] == "unsupported_framework"
    assert by_unit["java:root"]["manifest_evidence"] == {"file": "pom.xml", "line": 5}
    assert by_unit["python:py"]["framework"] == "sanic"
    assert by_unit["python:py"]["manifest_evidence"] == {"file": "py/requirements.txt", "line": 1}
