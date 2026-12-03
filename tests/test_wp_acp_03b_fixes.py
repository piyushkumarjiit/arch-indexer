# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for WP-ACP-03b review fixes."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.graph import build_graph, load_graph
from arch_indexer.store import IndexStore


def test_compose_sidecar_config_binding_and_secret_redaction(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src" / "main" / "java" / "com" / "acme").mkdir(parents=True)
    (repo / "src" / "main" / "resources").mkdir(parents=True)
    (repo / "db" / "migrations").mkdir(parents=True)

    (repo / "compose.yaml").write_text(
        "services:\n"
        "  vault:\n"
        "    image: hashicorp/vault:1.15\n"
        "  embed:\n"
        "    image: ghcr.io/acme/embed:latest\n"
        "  app:\n"
        "    build: .\n",
        encoding="utf-8",
    )
    (repo / "src" / "main" / "resources" / "application.yml").write_text(
        "acp:\n"
        "  embed:\n"
        "    base-url: http://embed:80\n"
        "  auth:\n"
        "    api-key: TOPSECRETVALUE_SHOULD_NOT_BE_STORED\n"
        "    password: ANOTHERSECRET_NEVER_STORED\n",
        encoding="utf-8",
    )
    (repo / "db" / "migrations" / "V1__init.sql").write_text(
        "CREATE EXTENSION IF NOT EXISTS vector;\nCREATE TABLE docs (id uuid PRIMARY KEY);\n",
        encoding="utf-8",
    )
    (repo / "src" / "main" / "java" / "com" / "acme" / "EmbedClient.java").write_text(
        "package com.acme;\n"
        "public class EmbedClient {\n"
        '  @Value("${acp.embed.base-url}")\n'
        "  private String baseUrl;\n"
        "  public String embed(String text) { return baseUrl + text; }\n"
        "}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    sidecar_ids = {s["id"] for s in graph["sidecars"]}
    assert "svc:embed" in sidecar_ids
    assert "svc:vault" not in sidecar_ids
    assert "svc:app" not in sidecar_ids

    node_ids = {n["id"] for n in graph["nodes"]}
    assert "svc:app" not in node_ids
    assert "svc:vault" not in node_ids
    assert "svc:embed" in node_ids

    embed_edges = [
        (e["source"], e["file"], e["line"])
        for e in graph["edges"]
        if e["kind"] == "http_request" and e["target"] == "svc:embed"
    ]
    assert embed_edges == [
        ("sym:com.acme.EmbedClient.embed", "src/main/java/com/acme/EmbedClient.java", 3)
    ]
    embed_sidecar = next(s for s in graph["sidecars"] if s["id"] == "svc:embed")
    assert embed_sidecar["bound_by"] == [
        {"path": "src/main/java/com/acme/EmbedClient.java", "line": 3}
    ]
    assert any(ds["id"] == "ds:pgvector" for ds in graph["data_stores"])

    # Secret-like config values must never appear in index.db or graph.json.
    graph_text = (repo / "docs" / "graph.json").read_text(encoding="utf-8")
    assert "TOPSECRETVALUE_SHOULD_NOT_BE_STORED" not in graph_text
    assert "ANOTHERSECRET_NEVER_STORED" not in graph_text
    db_path = next((cache / "repos").glob("*/index.db"))
    with IndexStore(db_path) as store:
        infra_rows = store.conn.execute("SELECT summary_json FROM infra_artifacts").fetchall()
    all_infra = "\n".join(r[0] for r in infra_rows)
    assert "TOPSECRETVALUE_SHOULD_NOT_BE_STORED" not in all_infra
    assert "ANOTHERSECRET_NEVER_STORED" not in all_infra


def test_constant_held_sidecar_url_binds_to_callable_method(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "EmbedClient.java").write_text(
        "package com.acme;\n"
        "public class EmbedClient {\n"
        '    private static final String BASE = "http://embed:80";\n'
        "    public String embed() {\n"
        "        return BASE;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "compose.yaml").write_text(
        "services:\n  embed:\n    image: ghcr.io/acme/embed:1.0\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    embed_edges = [
        (e["source"], e["file"], e["line"])
        for e in graph["edges"]
        if e["kind"] == "http_request" and e["target"] == "svc:embed"
    ]
    assert embed_edges == [("sym:com.acme.EmbedClient.embed", "src/EmbedClient.java", 3)]


def test_frontend_fetch_placeholder_route_suppresses_ext_http(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "ui").mkdir(parents=True)
    ts_src = (
        "const GITHUB = 'https://api.github.com';\n"
        "export function loadExternal() {\n"
        "  return fetch(GITHUB);\n"
        "}\n"
        "export function loadRelative() {\n"
        "  return fetch('/api/x');\n"
        "}\n"
    )
    (repo / "ui" / "http.ts").write_text(ts_src, encoding="utf-8")

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "ui/http.ts",
                    "language": "typescript",
                    "sha256": "f" * 64,
                    "line_count": len(ts_src.splitlines()),
                    "module": "mod.ui",
                    "tier": "scip",
                    "ecosystem": "npm",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "ui/http.ts.loadExternal",
                    "name": "loadExternal",
                    "kind": "function",
                    "file_path": "ui/http.ts",
                    "start_line": 2,
                    "end_line": 4,
                    "body_sha256": "a" * 64,
                },
                {
                    "fqname": "ui/http.ts.loadRelative",
                    "name": "loadRelative",
                    "kind": "function",
                    "file_path": "ui/http.ts",
                    "start_line": 5,
                    "end_line": 7,
                    "body_sha256": "b" * 64,
                },
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "method": "GET",
                    "route_or_trigger": "fetch",
                    "file_path": "ui/http.ts",
                    "line": 3,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                },
                {
                    "kind": "api_call",
                    "name": "fetch",
                    "method": "GET",
                    "route_or_trigger": "/api/x",
                    "file_path": "ui/http.ts",
                    "line": 6,
                    "symbol_fqname": None,
                    "auth_symbols_json": "[]",
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "ui/http.ts",
                    "line": ln,
                    "raw_symbol": "lib.lib.dom.d.ts.fetch",
                    "language": "typescript",
                    "ref_kind": "call",
                }
                for ln in (3, 6)
            ]
        )
        graph = build_graph(store, repo)

    http_edges = [e for e in graph["edges"] if e["kind"] == "http_request"]
    assert http_edges == []
