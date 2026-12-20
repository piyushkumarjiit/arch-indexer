"""Regression tests for Stage 0 silent-miss honesty and Go 1.22 ServeMux {$} fixes."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.graph import build_graph
from arch_indexer.plugins.go_plugin import GoPlugin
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


def test_pocketbase_ganigeorgiev_module_emits_unsupported_framework(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/beszel\n\ngo 1.23\n\n"
        "require (\n\tganigeorgiev.com/pocketbase/pocketbase v0.43.1\n)\n",
        encoding="utf-8",
    )
    (tmp_path / "main.go").write_text("package main\n", encoding="utf-8")

    store = _seed_store(
        tmp_path,
        files=[{"path": "main.go", "language": "go", "unit_id": "go:root", "ecosystem": "go"}],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /api/beszel/agent-connect",
                "method": "GET",
                "route_or_trigger": "/api/beszel/agent-connect",
                "file_path": "main.go",
                "line": 1,
                "symbol_fqname": "main.connect",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    diags = graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0]["framework"] == "pocketbase"
    assert diags[0]["reason"] == "unsupported_framework"


def test_spring_boot_starter_webmvc_emits_low_route_coverage(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-starter-webmvc</artifactId>"
        "</dependency></dependencies></project>\n",
        encoding="utf-8",
    )
    ctrl_dir = tmp_path / "src/main/java/com/example/controller"
    ctrl_dir.mkdir(parents=True)
    files = []
    for name in (
        "RootController.java",
        "OwnerController.java",
        "PetController.java",
        "VetController.java",
        "VisitController.java",
    ):
        rel = f"src/main/java/com/example/controller/{name}"
        (tmp_path / rel).write_text("public class C {}\n", encoding="utf-8")
        files.append(
            {"path": rel, "language": "java", "unit_id": "java:root", "ecosystem": "maven"}
        )

    store = _seed_store(
        tmp_path,
        files=files,
        entrypoints=[
            {
                "kind": "http",
                "name": "ALL /",
                "method": "ALL",
                "route_or_trigger": "/",
                "file_path": "src/main/java/com/example/controller/RootController.java",
                "line": 1,
                "symbol_fqname": "com.example.controller.RootController.root",
            },
            {
                "kind": "http",
                "name": "GET /api/owners",
                "method": "GET",
                "route_or_trigger": "/api/owners",
                "file_path": "src/main/resources/openapi.yml",
                "line": 10,
                "symbol_fqname": "com.example.controller.OwnerController.listOwners",
            },
        ],
    )
    store.insert_symbols(
        [
            {
                "fqname": "com.example.controller.OwnerController.listOwners",
                "name": "listOwners",
                "kind": "method",
                "language": "java",
                "file_path": "src/main/java/com/example/controller/OwnerController.java",
                "start_line": 1,
                "end_line": 2,
                "body_sha256": "abc123",
                "signature": "listOwners()",
            }
        ]
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    diags = graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0]["framework"] == "spring-web"
    assert diags[0]["reason"] == "low_route_coverage"


def test_single_file_aiohttp_under_extraction_emits_low_route_coverage(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "metube"\ndependencies = ["aiohttp>=3.9"]\n',
        encoding="utf-8",
    )
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text(
        "from aiohttp import web\n"
        "routes = web.RouteTableDef()\n"
        "@routes.get('/')\nasync def index(req): pass\n"
        "@routes.post(PREFIX + 'add')\nasync def add(req): pass\n"
        "@routes.get(PREFIX + 'formats')\nasync def formats(req): pass\n"
        "@routes.post(PREFIX + 'delete')\nasync def delete(req): pass\n"
        "@routes.post(PREFIX + 'start')\nasync def start(req): pass\n"
        "app = web.Application()\n"
        "app.router.add_route('OPTIONS', PREFIX + 'add', add)\n",
        encoding="utf-8",
    )

    store = _seed_store(
        tmp_path,
        files=[
            {
                "path": "app/main.py",
                "language": "python",
                "unit_id": "python:root",
                "ecosystem": "pypi",
            }
        ],
        entrypoints=[
            {
                "kind": "http",
                "name": "GET /",
                "method": "GET",
                "route_or_trigger": "/",
                "file_path": "app/main.py",
                "line": 3,
                "symbol_fqname": "app.main.index",
            }
        ],
    )
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    diags = graph["coverage_diagnostics"]
    assert len(diags) == 1
    assert diags[0]["framework"] == "aiohttp"
    assert diags[0]["reason"] == "low_route_coverage"


def test_go_122_exact_match_suffix_stripped_in_servemux_routes(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/glance\n\ngo 1.22\n", encoding="utf-8")
    (tmp_path / "internal" / "glance").mkdir(parents=True)
    (tmp_path / "internal" / "glance" / "glance.go").write_text(
        """package glance

import "net/http"

func register(mux *http.ServeMux) {
    mux.HandleFunc("GET /{$}", handleRoot)
    mux.HandleFunc("GET /api/pages/{page}/content/{$}", handlePageContent)
}

func handleRoot(w http.ResponseWriter, r *http.Request) {}
func handlePageContent(w http.ResponseWriter, r *http.Request) {}
""",
        encoding="utf-8",
    )
    plugin = GoPlugin()
    units = plugin.detect(tmp_path)
    res = plugin.index_unit_tier2(units[0])
    routes = {(e["method"], e["route_or_trigger"]) for e in res.entrypoints if e["kind"] == "http"}
    assert ("GET", "/") in routes
    assert ("GET", "/api/pages/{page}/content") in routes


def test_idl_connect_unit_with_symbol_resolved_proto_routes_no_false_low_coverage(
    tmp_path: Path,
) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/svc\n\ngo 1.23\n\n"
        "require (\n\tconnectrpc.com/connect v1.16.0\n)\n",
        encoding="utf-8",
    )
    handler_dir = tmp_path / "internal" / "handler"
    handler_dir.mkdir(parents=True)
    names = ("users", "orders", "items", "auth")
    files = []
    symbols = []
    entrypoints = []
    for idx, name in enumerate(names, start=1):
        rel = f"internal/handler/{name}.go"
        (tmp_path / rel).write_text("package handler\n", encoding="utf-8")
        files.append({"path": rel, "language": "go", "unit_id": "go:root", "ecosystem": "go"})
        fqname = f"example.com/svc/internal/handler.{name}Handler.Handle"
        symbols.append(
            {
                "fqname": fqname,
                "name": "Handle",
                "kind": "method",
                "language": "go",
                "file_path": rel,
                "start_line": 1,
                "end_line": 2,
                "body_sha256": f"sha-{idx}",
                "signature": "Handle()",
            }
        )
        entrypoints.append(
            {
                "kind": "http",
                "name": f"POST /svc.v1.{name.title()}Service/Handle",
                "method": "POST",
                "route_or_trigger": f"/svc.v1.{name.title()}Service/Handle",
                "file_path": f"proto/{name}/v1/{name}.proto",
                "line": 10,
                "symbol_fqname": fqname,
            }
        )

    store = _seed_store(tmp_path, files=files, entrypoints=entrypoints)
    store.insert_symbols(symbols)
    try:
        graph = build_graph(store, tmp_path, evaluate_rules=False)
    finally:
        store.close()

    assert graph["coverage_diagnostics"] == []
