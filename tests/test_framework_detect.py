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
        "\tgithub.com/beego/beego/v2 v2.2.0\n"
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
    assert by_unit["go:root"]["framework"] == "beego"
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


def test_cli_query_coverage_from_subdirectory_uses_nearest_indexed_ancestor(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    repo = tmp_path / "repo"
    docs_dir = repo / "docs"
    docs_dir.mkdir(parents=True)
    sub = repo / "svc" / "app"
    sub.mkdir(parents=True)
    diag = [
        {
            "unit_id": "python:svc",
            "reason": "framework_detected_no_routes",
            "framework": "flask",
            "manifest_evidence": {"file": "svc/pyproject.toml", "line": 4},
            "candidate_route_files": [],
        }
    ]
    (docs_dir / "graph.json").write_text(
        json.dumps({"schema_version": SCHEMA_VERSION, "coverage_diagnostics": diag}),
        encoding="utf-8",
    )
    monkeypatch.chdir(sub)
    rc = main(["query", "coverage", "--json"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert json.loads(captured.out) == diag
    assert f"using index of {repo.resolve()}" in captured.err


def test_java_pom_and_requirements_txt_detection(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        "<project>\n  <dependencies>\n"
        "    <dependency>\n      <groupId>io.dropwizard</groupId>\n"
        "      <artifactId>dropwizard-core</artifactId>\n    </dependency>\n"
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
    assert by_unit["java:root"]["framework"] == "dropwizard"
    assert by_unit["java:root"]["reason"] == "unsupported_framework"
    assert by_unit["java:root"]["manifest_evidence"] == {"file": "pom.xml", "line": 5}
    assert by_unit["python:py"]["framework"] == "sanic"
    assert by_unit["python:py"]["manifest_evidence"] == {"file": "py/requirements.txt", "line": 1}


def test_shared_manifest_and_monorepo_suppress_false_positives(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\ndependencies = ["fastapi>=0.110"]\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "app").mkdir(parents=True)
    (tmp_path / "src" / "app" / "routes.py").write_text("def health(): pass\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "seed.py").write_text("def seed(): pass\n", encoding="utf-8")

    (tmp_path / "package.json").write_text(
        json.dumps({"name": "root", "dependencies": {"express": "^4.18.0"}}),
        encoding="utf-8",
    )
    (tmp_path / "packages" / "utils" / "src").mkdir(parents=True)
    (tmp_path / "packages" / "utils" / "package.json").write_text(
        json.dumps({"name": "utils", "dependencies": {"lodash": "^4.17.21"}}),
        encoding="utf-8",
    )
    (tmp_path / "packages" / "utils" / "src" / "index.ts").write_text(
        "export const x = 1;\n", encoding="utf-8"
    )

    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\naxum = "0.7"\n',
        encoding="utf-8",
    )
    (tmp_path / "crates" / "domain" / "src").mkdir(parents=True)
    (tmp_path / "crates" / "domain" / "Cargo.toml").write_text(
        '[package]\nname = "domain"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "crates" / "domain" / "src" / "lib.rs").write_text(
        "pub fn f() {}\n", encoding="utf-8"
    )

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "src/app/routes.py",
                "language": "python",
                "unit_id": "python:src.app",
                "ecosystem": "pypi",
            },
            {
                "path": "scripts/seed.py",
                "language": "python",
                "unit_id": "python:scripts",
                "ecosystem": "pypi",
            },
            {
                "path": "packages/utils/src/index.ts",
                "language": "typescript",
                "unit_id": "ts:packages.utils",
                "ecosystem": "npm",
            },
            {
                "path": "crates/domain/src/lib.rs",
                "language": "rust",
                "unit_id": "rust:crates.domain",
                "ecosystem": "cargo",
            },
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /health",
                "method": "GET",
                "route_or_trigger": "/health",
                "file_path": "src/app/routes.py",
                "line": 1,
                "symbol_fqname": "src.app.routes.health",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == []


def test_pom_xml_single_line_dependency_management_and_exclusions(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
        "  <dependencyManagement>\n    <dependencies>\n"
        "      <dependency><groupId>org.springframework</groupId>"
        "<artifactId>spring-web</artifactId></dependency>\n"
        "    </dependencies>\n  </dependencyManagement>\n"
        "  <dependencies>\n"
        "    <dependency><groupId>io.quarkus</groupId>"
        "<artifactId>quarkus-rest</artifactId></dependency>\n"
        "    <dependency>\n"
        "      <groupId>com.example</groupId>\n"
        "      <artifactId>wrapper</artifactId>\n"
        "      <exclusions><exclusion><groupId>org.springframework</groupId>"
        "<artifactId>spring-web</artifactId></exclusion></exclusions>\n"
        "    </dependency>\n"
        "  </dependencies>\n</project>\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "main" / "java").mkdir(parents=True)
    (tmp_path / "src" / "main" / "java" / "App.java").write_text("class App {}\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "src/main/java/App.java",
                "language": "java",
                "unit_id": "java:root",
                "ecosystem": "maven",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert [d["framework"] for d in graph["coverage_diagnostics"]] == ["quarkus"]


def test_spec_routes_resolved_via_symbol_fqname(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/svc\n\nrequire connectrpc.com/connect v1.16.0\n",
        encoding="utf-8",
    )
    (tmp_path / "internal" / "server").mkdir(parents=True)
    (tmp_path / "internal" / "server" / "user.go").write_text("package server\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "internal/server/user.go",
                "language": "go",
                "unit_id": "go:internal.server",
                "ecosystem": "go",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "UserService.GetUser",
                "method": "POST",
                "route_or_trigger": "/user.v1.UserService/GetUser",
                "file_path": "proto/user.proto",
                "line": 10,
                "symbol_fqname": "internal.server.GetUser",
            }
        ],
    )
    store.insert_symbols(
        [
            {
                "fqname": "internal.server.GetUser",
                "name": "GetUser",
                "kind": "function",
                "language": "go",
                "file_path": "internal/server/user.go",
                "start_line": 1,
                "end_line": 3,
                "body_sha256": "abc123",
                "signature": "func GetUser()",
            }
        ]
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == []


def test_null_and_corrupt_coverage_diagnostics_handled(tmp_path: Path, capsys) -> None:
    audit = run_ai_audit(
        {"schema_version": SCHEMA_VERSION, "nodes": [], "edges": [], "coverage_diagnostics": None},
        tmp_path,
    )
    assert audit["coverage_diagnostics"] == []

    docs_dir = tmp_path / "docs"
    docs_dir.mkdir(parents=True)
    (docs_dir / "graph.json").write_text(
        json.dumps({"schema_version": SCHEMA_VERSION, "coverage_diagnostics": None}),
        encoding="utf-8",
    )
    assert main(["query", str(tmp_path), "coverage", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []

    (docs_dir / "graph.json").write_text("{not-json", encoding="utf-8")
    assert main(["query", str(tmp_path), "coverage"]) != 0


def test_pom_dependencies_extractor_matches_manifest_values() -> None:
    from arch_indexer.core.framework_detect import _pom_dependencies

    pom = (
        '<?xml version="1.0"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
        "  <parent><artifactId>parent-pom</artifactId></parent>\n"
        "  <packaging>jar</packaging>\n"
        "  <dependencyManagement><dependencies><dependency>"
        "<artifactId>managed</artifactId></dependency></dependencies></dependencyManagement>\n"
        "  <dependencies>\n"
        "    <!-- <dependency><artifactId>commented</artifactId></dependency> -->\n"
        "    <dependency><groupId>io.quarkus</groupId>"
        "<artifactId> quarkus-rest </artifactId><scope>Test</scope>\n"
        "      <exclusions><exclusion><artifactId>excluded</artifactId></exclusion></exclusions>\n"
        "    </dependency>\n"
        "    <dependency><groupId>g</groupId><artifactId>spring-web</artifactId></dependency>\n"
        "  </dependencies>\n</project>\n"
    )
    assert _pom_dependencies(pom) == [
        {"groupId": "io.quarkus", "artifactId": "quarkus-rest", "scope": "Test"},
        {"groupId": "g", "artifactId": "spring-web"},
    ]


def test_pom_xml_entities_are_never_expanded_or_resolved(tmp_path: Path) -> None:
    import time

    from arch_indexer.core.framework_detect import _parse_pom_xml, _pom_dependencies

    secret = tmp_path / "secret.txt"
    secret.write_text("quarkus-rest", encoding="utf-8")
    entities = ['<!ENTITY lol0 "lol">'] + [
        f'<!ENTITY lol{i} "{f"&lol{i - 1};" * 10}">' for i in range(1, 10)
    ]
    pom = (
        '<?xml version="1.0"?>\n<!DOCTYPE project [\n  '
        + "\n  ".join(entities)
        + f'\n  <!ENTITY ext SYSTEM "file://{secret}">\n]>\n'
        "<project><dependencies>\n"
        "  <dependency><artifactId>&ext;</artifactId></dependency>\n"
        "  <dependency><artifactId>&lol9;</artifactId></dependency>\n"
        "  <dependency><artifactId>quarkus-rest</artifactId></dependency>\n"
        "</dependencies></project>\n"
    )
    start = time.monotonic()
    hits = _parse_pom_xml("pom.xml", "", pom)
    assert time.monotonic() - start < 1.0
    assert [(h.framework, h.line) for h in hits] == [("quarkus", 18)]
    assert [d["artifactId"] for d in _pom_dependencies(pom)] == ["&ext;", "&lol9;", "quarkus-rest"]


def test_multi_manifest_unit_does_not_shadow_shorter_sibling_dirs(tmp_path: Path) -> None:
    (tmp_path / "services" / "api").mkdir(parents=True)
    (tmp_path / "services" / "api" / "pyproject.toml").write_text(
        '[project]\nname = "api"\ndependencies = ["falcon>=3.1"]\n', encoding="utf-8"
    )
    (tmp_path / "services" / "api" / "routes.py").write_text("pass\n", encoding="utf-8")

    (tmp_path / "services" / "worker-service").mkdir(parents=True)
    (tmp_path / "services" / "worker-service" / "pyproject.toml").write_text(
        '[project]\nname = "worker"\ndependencies = ["celery"]\n', encoding="utf-8"
    )
    (tmp_path / "services" / "worker-service" / "tasks.py").write_text("pass\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "services/api/routes.py",
                "language": "python",
                "unit_id": "python:services",
                "ecosystem": "pypi",
            },
            {
                "path": "services/worker-service/tasks.py",
                "language": "python",
                "unit_id": "python:services",
                "ecosystem": "pypi",
            },
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    diags = graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0]["unit_id"] == "python:services"
    assert diags[0]["framework"] == "falcon"
    assert diags[0]["manifest_evidence"] == {"file": "services/api/pyproject.toml", "line": 3}


def test_gradle_dependency_with_trailing_quoted_exclusion_or_comment(tmp_path: Path) -> None:
    (tmp_path / "build.gradle.kts").write_text(
        "dependencies {\n"
        '    implementation("org.springframework.boot:spring-boot-starter-web") '
        '{ exclude(module = "spring-boot-starter-tomcat") }\n'
        '    api("io.javalin:javalin:5.6.0") // "other-lib"\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "main" / "kotlin").mkdir(parents=True)
    (tmp_path / "src" / "main" / "kotlin" / "App.kt").write_text(
        "fun main() {}\n", encoding="utf-8"
    )

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "src/main/kotlin/App.kt",
                "language": "kotlin",
                "unit_id": "kotlin:root",
                "ecosystem": "maven",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    frameworks = {d["framework"]: d for d in graph["coverage_diagnostics"]}
    assert set(frameworks) == {"spring-web", "javalin"}
    assert frameworks["spring-web"]["manifest_evidence"] == {"file": "build.gradle.kts", "line": 2}
    assert frameworks["javalin"]["manifest_evidence"] == {"file": "build.gradle.kts", "line": 3}


def test_pyproject_non_dict_tables_do_not_crash_build_graph(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        'project = "not-a-table"\ntool = ["also-not-a-table"]\n',
        encoding="utf-8",
    )
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "pyproject.toml").write_text(
        '[tool]\npoetry = "not-a-table"\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "sub" / "mod.py").write_text("pass\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {"path": "app.py", "language": "python", "unit_id": "python:root", "ecosystem": "pypi"},
            {
                "path": "sub/mod.py",
                "language": "python",
                "unit_id": "python:sub",
                "ecosystem": "pypi",
            },
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == []


def test_litestar_and_litestar_security_marked_supported(tmp_path: Path) -> None:
    (tmp_path / "svc_a").mkdir()
    (tmp_path / "svc_a" / "pyproject.toml").write_text(
        '[project]\nname = "a"\ndependencies = ["litestar>=2.0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "svc_a" / "routes.py").write_text("pass\n", encoding="utf-8")

    (tmp_path / "svc_b").mkdir()
    (tmp_path / "svc_b" / "pyproject.toml").write_text(
        '[project]\nname = "b"\ndependencies = ["litestar-security>=0.1"]\n',
        encoding="utf-8",
    )
    (tmp_path / "svc_b" / "routes.py").write_text("pass\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "svc_a/routes.py",
                "language": "python",
                "unit_id": "python:svc_a",
                "ecosystem": "pypi",
            },
            {
                "path": "svc_b/routes.py",
                "language": "python",
                "unit_id": "python:svc_b",
                "ecosystem": "pypi",
            },
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    by_unit = {d["unit_id"]: d for d in graph["coverage_diagnostics"]}
    assert set(by_unit) == {"python:svc_a", "python:svc_b"}
    for uid in ("python:svc_a", "python:svc_b"):
        assert by_unit[uid]["framework"] == "litestar"
        assert by_unit[uid]["reason"] == "framework_detected_no_routes"


def test_cli_index_emits_coverage_warnings_on_delta(tmp_path: Path, capsys) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["falcon>=3.1"]\n',
        encoding="utf-8",
    )
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "routes.py").write_text(
        "class HealthResource:\n    pass\n", encoding="utf-8"
    )

    rc = main(["index", str(tmp_path), "--offline", "--cache-dir", str(tmp_path / ".cache")])
    captured = capsys.readouterr()
    assert rc == 2
    assert "Warning:" in captured.err
    assert "unsupported_framework (falcon)" in captured.err


def test_aspnet_core_csproj_framework_detection(tmp_path: Path) -> None:
    (tmp_path / "Api").mkdir()
    (tmp_path / "Api" / "Api.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web">\n'
        "  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (tmp_path / "Api" / "Controllers").mkdir()
    (tmp_path / "Api" / "Controllers" / "UsersController.cs").write_text(
        "namespace Api.Controllers;\npublic class UsersController {}\n",
        encoding="utf-8",
    )

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "Api/Controllers/UsersController.cs",
                "language": "csharp",
                "unit_id": "csharp:Api",
                "ecosystem": "nuget",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == [
        {
            "unit_id": "csharp:Api",
            "reason": "framework_detected_no_routes",
            "framework": "aspnet-core",
            "manifest_evidence": {"file": "Api/Api.csproj", "line": 1},
            "candidate_route_files": ["Api/Controllers/UsersController.cs"],
        }
    ]

    (tmp_path / "Unsupported").mkdir()
    (tmp_path / "Unsupported" / "Svc.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <ItemGroup>\n"
        '    <PackageReference Include="FastEndpoints" Version="5.0.0" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (tmp_path / "Unsupported" / "Endpoints.cs").write_text(
        "namespace Unsupported;\npublic class PingEndpoint {}\n",
        encoding="utf-8",
    )
    store2 = _seed_store(
        tmp_path,
        files=[
            {
                "path": "Api/Controllers/UsersController.cs",
                "language": "csharp",
                "unit_id": "csharp:Api",
                "ecosystem": "nuget",
            },
            {
                "path": "Unsupported/Endpoints.cs",
                "language": "csharp",
                "unit_id": "csharp:Unsupported",
                "ecosystem": "nuget",
            },
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GetUsers",
                "method": "GET",
                "route_or_trigger": "/api/Users",
                "file_path": "Api/Controllers/UsersController.cs",
                "line": 2,
                "symbol_fqname": "Api.Controllers.UsersController.GetUsers",
            }
        ],
    )
    try:
        graph2 = build_graph(store2, tmp_path, evaluate_rules=False)
    finally:
        store2.close()

    assert graph2["coverage_diagnostics"] == [
        {
            "unit_id": "csharp:Unsupported",
            "reason": "unsupported_framework",
            "framework": "fastendpoints",
            "manifest_evidence": {"file": "Unsupported/Svc.csproj", "line": 3},
            "candidate_route_files": ["Unsupported/Endpoints.cs"],
        }
    ]


def test_aspnet_core_class_library_auxiliary_package_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "Data").mkdir()
    (tmp_path / "Data" / "Data.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <ItemGroup>\n"
        '    <PackageReference Include="Microsoft.AspNetCore.Identity.EntityFrameworkCore"'
        ' Version="8.0.0" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    (tmp_path / "Data" / "AppDbContext.cs").write_text(
        "namespace Data;\npublic class AppDbContext {}\n",
        encoding="utf-8",
    )

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "Data/AppDbContext.cs",
                "language": "csharp",
                "unit_id": "csharp:Data",
                "ecosystem": "nuget",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == []
