# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Compose/K8s sidecars, SQL extensions, and secret-safe config (spec §4.5, §6.1)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from arch_indexer.cli import main
from arch_indexer.graph import _image_basename, build_graph, load_graph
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

    assert any(e["kind"] == "http_request" and e["target"] == "svc:embed" for e in graph["edges"])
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


def test_repo_owned_compose_services_excluded_from_sidecars(tmp_path: Path) -> None:
    # Oracle: WP-MB-04 T4.1 requires 0 own Compose sidecars, and the project name
    # must come from a stable source, not the checkout directory name.
    repo = tmp_path / "ai-limits-tracker"
    (repo / "web").mkdir(parents=True)
    (repo / "server").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "@acme/fqd"}\n', encoding="utf-8")
    (repo / "web" / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (repo / "server" / "main.ts").write_text(
        'export function ping() {\n    return fetch("http://embed:8080");\n}\n',
        encoding="utf-8",
    )
    (repo / "docker-compose.yml").write_text(
        "x-app-base: &app-base\n"
        "  image: ghcr.io/acme/app:latest\n"
        "services:\n"
        "  fqd:\n"
        "    <<: *app-base\n"
        "    environment:\n"
        "      WEB_URL: http://fqd-web:3000\n"
        "      EMBED_URL: http://embed:8080\n"
        "      API_URL: http://api:8000\n"
        "      WORKER_URL: http://worker:9000\n"
        "  fqd-web:\n"
        "    <<: *app-base\n"
        "  backend:\n"
        "    image: ghcr.io/acme/fqd:latest\n"
        "  api:\n"
        "    build:\n"
        "      dockerfile: Dockerfile.api\n"
        "  worker:\n"
        '    build: ""\n'
        "  embed:\n"
        "    image: ghcr.io/acme/embed:latest\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    sidecar_ids = {s["id"] for s in graph["sidecars"]}
    assert "svc:fqd" not in sidecar_ids
    assert "svc:fqd-web" not in sidecar_ids
    assert "svc:backend" not in sidecar_ids
    assert "svc:api" not in sidecar_ids
    assert "svc:worker" not in sidecar_ids
    assert "svc:embed" in sidecar_ids


def test_upstream_compose_service_named_after_config_directory_stays_external(
    tmp_path: Path,
) -> None:
    # Oracle: an upstream image service is not repo-owned just because a repository
    # directory or module carries the same name; its config-directory binding edge
    # must survive.
    repo = tmp_path / "svc_repo"
    (repo / "nginx").mkdir(parents=True)
    (repo / "nginx" / "application.yml").write_text(
        "proxy:\n  url: http://nginx:8080\n", encoding="utf-8"
    )
    (repo / "nginx" / "client.py").write_text(
        'import requests\n\n\ndef ping():\n    return requests.get("http://nginx:8080/health")\n',
        encoding="utf-8",
    )
    (repo / "docker-compose.yml").write_text(
        "services:\n  nginx:\n    image: nginx:1.27\n", encoding="utf-8"
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    sidecar_ids = {s["id"] for s in graph["sidecars"]}
    assert "svc:nginx" in sidecar_ids
    assert any(
        edge["kind"] == "http_request" and edge["target"] == "svc:nginx" for edge in graph["edges"]
    )


def test_image_basename_handles_unresolved_env_expressions() -> None:
    assert _image_basename("${ACP_IMAGE:?set ACP_IMAGE}") == ""
    assert _image_basename("ghcr.io/org/${SVC_IMAGE:-app}:1.2") == ""
    assert _image_basename("ghcr.io/org/svc:1.2") == "svc"
    assert _image_basename("${REGISTRY}/svc:${TAG}") == "svc"
    assert _image_basename("${IMG:-ghcr.io/org/app}") == ""
    assert _image_basename("nginx@sha256:deadbeef") == "nginx"
    assert _image_basename(None) == ""


def test_graph_json_is_independent_of_git_remote_origin_url(tmp_path: Path) -> None:
    repo = tmp_path / "checkout"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    (repo / "compose.yaml").write_text(
        "services:\n"
        "  acp:\n"
        "    image: ${ACP_IMAGE:?set ACP_IMAGE}\n"
        "  vault:\n"
        "    image: hashicorp/vault:1.15\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )

    cache1 = tmp_path / "cache1"
    subprocess.run(
        ["git", "-C", str(repo), "remote", "add", "origin", str(tmp_path / "acp")],
        check=True,
        capture_output=True,
    )
    rc1 = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache1)])
    assert rc1 in (0, 2)
    graph_bytes_local = (repo / "docs" / "graph.json").read_bytes()

    cache2 = tmp_path / "cache2"
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "remote",
            "set-url",
            "origin",
            "git@github.com:org/completely-different-name.git",
        ],
        check=True,
        capture_output=True,
    )
    rc2 = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache2)])
    assert rc2 in (0, 2)
    graph_bytes_ssh = (repo / "docs" / "graph.json").read_bytes()

    assert graph_bytes_local == graph_bytes_ssh
    graph = load_graph(repo / "docs" / "graph.json")
    assert graph["sidecars"] == []
    assert not any(n["kind"] == "sidecar" for n in graph["nodes"])


def test_unbound_zero_edge_sidecar_suppressed_while_bound_kept(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "client.py").write_text(
        'import requests\n\n\ndef ping():\n    return requests.get("http://embed:8080/v1")\n',
        encoding="utf-8",
    )
    (repo / "compose.yaml").write_text(
        "services:\n"
        "  embed:\n"
        "    image: ghcr.io/acme/embed:1.0\n"
        "  orphan-sidecar:\n"
        "    image: ghcr.io/acme/orphan:1.0\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    sidecar_ids = {s["id"] for s in graph["sidecars"]}
    node_ids = {n["id"] for n in graph["nodes"]}
    assert sidecar_ids == {"svc:embed"}
    assert "svc:embed" in node_ids
    assert "svc:orphan-sidecar" not in node_ids
    assert any(e["kind"] == "http_request" and e["target"] == "svc:embed" for e in graph["edges"])


def test_host_binding_skips_headers_loggers_predicates_and_comments(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    java_src = (
        "package com.example;\n"
        "import java.net.http.HttpClient;\n"
        "public class AiConnectivityChecker {\n"
        "    public void check(HttpClient client, String url) {\n"
        "        // docs: https://docs.example.org/help\n"
        '        log.info("Checking https://log.example.org/status");\n'
        '        if (url.startsWith("https://prefix.example.org/")) return;\n'
        '        var req = builder.header("HTTP-Referer", "https://opentext.com/acp");\n'
        "        client.send(req, null);\n"
        "    }\n"
        "}\n"
    )
    (repo / "src" / "AiConnectivityChecker.java").write_text(java_src, encoding="utf-8")

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/AiConnectivityChecker.java",
                    "language": "java",
                    "sha256": "a" * 64,
                    "line_count": len(java_src.splitlines()),
                    "module": "mod.checker",
                    "tier": "tree-sitter",
                    "ecosystem": "maven",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "com.example.AiConnectivityChecker",
                    "name": "AiConnectivityChecker",
                    "kind": "class",
                    "file_path": "src/AiConnectivityChecker.java",
                    "start_line": 3,
                    "end_line": 11,
                    "body_sha256": "b" * 64,
                },
                {
                    "fqname": "com.example.AiConnectivityChecker.check",
                    "name": "check",
                    "kind": "method",
                    "file_path": "src/AiConnectivityChecker.java",
                    "start_line": 4,
                    "end_line": 10,
                    "body_sha256": "c" * 64,
                },
            ]
        )
        store.insert_facts(
            [
                {
                    "file_path": "src/AiConnectivityChecker.java",
                    "line": 8,
                    "col": 18,
                    "kind": "call",
                    "name_text": "builder.header",
                    "receiver_text": "builder",
                    "args_json": json.dumps(
                        [
                            {"kind": "literal", "text": '"HTTP-Referer"'},
                            {"kind": "literal", "text": '"https://opentext.com/acp"'},
                        ]
                    ),
                }
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/AiConnectivityChecker.java",
                    "line": 9,
                    "raw_symbol": "java.net.http.HttpClient.send",
                    "language": "java",
                    "ref_kind": "call",
                }
            ]
        )
        graph = build_graph(store, repo)

    ext_ids = {s["id"] for s in graph["external_sinks"]}
    assert "ext:host:opentext.com" not in ext_ids
    assert "ext:host:docs.example.org" not in ext_ids
    assert "ext:host:log.example.org" not in ext_ids
    assert "ext:host:prefix.example.org" not in ext_ids
    assert "ext:http" in ext_ids
    http_edges = [e for e in graph["edges"] if e["kind"] == "http_request"]
    assert [(e["source"], e["target"]) for e in http_edges] == [
        ("sym:com.example.AiConnectivityChecker.check", "ext:http")
    ]


def test_url_literal_scoped_to_symbol_while_literal_const_is_file_wide(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    py_src = (
        "import requests\n\n"
        "def download_model(repo):\n"
        '    url = f"https://huggingface.co/{repo}"\n'
        "    return requests.get(url)\n\n"
        "def unrelated_call():\n"
        "    return requests.get(dynamic_url())\n"
    )
    java_src = (
        "package com.example;\n"
        "import java.net.http.HttpClient;\n"
        "public class OpenAiClient {\n"
        '    private static final String DEFAULT_BASE_URL = "https://openrouter.ai/api/v1";\n'
        "    public void summarize(HttpClient client) {\n"
        "        client.send(null, null);\n"
        "    }\n"
        "}\n"
    )
    (repo / "src" / "fetch_models.py").write_text(py_src, encoding="utf-8")
    (repo / "src" / "OpenAiClient.java").write_text(java_src, encoding="utf-8")

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/fetch_models.py",
                    "language": "python",
                    "sha256": "1" * 64,
                    "line_count": len(py_src.splitlines()),
                    "module": "mod.models",
                    "tier": "tree-sitter",
                    "ecosystem": "pypi",
                },
                {
                    "path": "src/OpenAiClient.java",
                    "language": "java",
                    "sha256": "2" * 64,
                    "line_count": len(java_src.splitlines()),
                    "module": "mod.ai",
                    "tier": "tree-sitter",
                    "ecosystem": "maven",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "src.fetch_models.download_model",
                    "name": "download_model",
                    "kind": "function",
                    "file_path": "src/fetch_models.py",
                    "start_line": 3,
                    "end_line": 5,
                    "body_sha256": "3" * 64,
                },
                {
                    "fqname": "src.fetch_models.unrelated_call",
                    "name": "unrelated_call",
                    "kind": "function",
                    "file_path": "src/fetch_models.py",
                    "start_line": 7,
                    "end_line": 8,
                    "body_sha256": "4" * 64,
                },
                {
                    "fqname": "com.example.OpenAiClient",
                    "name": "OpenAiClient",
                    "kind": "class",
                    "file_path": "src/OpenAiClient.java",
                    "start_line": 3,
                    "end_line": 8,
                    "body_sha256": "5" * 64,
                },
                {
                    "fqname": "com.example.OpenAiClient.summarize",
                    "name": "summarize",
                    "kind": "method",
                    "file_path": "src/OpenAiClient.java",
                    "start_line": 5,
                    "end_line": 7,
                    "body_sha256": "6" * 64,
                },
            ]
        )
        store.insert_facts(
            [
                {
                    "file_path": "src/OpenAiClient.java",
                    "line": 4,
                    "col": 1,
                    "kind": "literal_const",
                    "name_text": "DEFAULT_BASE_URL",
                    "args_json": json.dumps({"value": "https://openrouter.ai/api/v1"}),
                }
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/fetch_models.py",
                    "line": 5,
                    "raw_symbol": "requests.get",
                    "language": "python",
                    "ref_kind": "call",
                },
                {
                    "file_path": "src/fetch_models.py",
                    "line": 8,
                    "raw_symbol": "requests.get",
                    "language": "python",
                    "ref_kind": "call",
                },
                {
                    "file_path": "src/OpenAiClient.java",
                    "line": 6,
                    "raw_symbol": "java.net.http.HttpClient.send",
                    "language": "java",
                    "ref_kind": "call",
                },
            ]
        )
        graph = build_graph(store, repo)

    http_pairs = {(e["source"], e["target"]) for e in graph["edges"] if e["kind"] == "http_request"}
    assert ("sym:src.fetch_models.download_model", "ext:host:huggingface.co") in http_pairs
    assert ("sym:src.fetch_models.unrelated_call", "ext:http") in http_pairs
    assert ("sym:src.fetch_models.unrelated_call", "ext:host:huggingface.co") not in http_pairs
    assert ("sym:com.example.OpenAiClient.summarize", "ext:host:openrouter.ai") in http_pairs


def test_python_url_predicates_and_comparisons_do_not_bind_host(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    py_src = (
        "import requests\n\n"
        "def fetch_asset(url: str):\n"
        '    if url.startswith("https://assets.example.org/"):\n'
        "        return requests.get(url)\n"
        '    if url.endswith("https://suffix.example.org/health"):\n'
        "        return requests.get(url)\n"
        '    cleaned = url.removeprefix("https://prefix.example.org/")\n'
        '    cleaned = cleaned.removesuffix("https://trim.example.org/")\n'
        '    if cleaned == "https://eq.example.org/":\n'
        "        return requests.get(cleaned)\n"
        '    if "https://neq.example.org/" != cleaned:\n'
        "        return requests.get(cleaned)\n"
        '    if cleaned in ("https://in-rhs.example.org/", "https://in-rhs2.example.org/"):\n'
        "        return requests.get(cleaned)\n"
        '    if "https://in-lhs.example.org/" in cleaned:\n'
        "        return requests.get(cleaned)\n"
        "    return requests.get(cleaned)\n\n"
        "def fetch_real(flag: bool):\n"
        "    if flag == True:\n"
        '        return requests.get("https://real.example.org/api")\n'
        "    return None\n"
    )
    (repo / "src" / "fetcher.py").write_text(py_src, encoding="utf-8")

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/fetcher.py",
                    "language": "python",
                    "sha256": "1" * 64,
                    "line_count": len(py_src.splitlines()),
                    "module": "mod.fetcher",
                    "tier": "tree-sitter",
                    "ecosystem": "pypi",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "src.fetcher.fetch_asset",
                    "name": "fetch_asset",
                    "kind": "function",
                    "file_path": "src/fetcher.py",
                    "start_line": 3,
                    "end_line": 18,
                    "body_sha256": "2" * 64,
                },
                {
                    "fqname": "src.fetcher.fetch_real",
                    "name": "fetch_real",
                    "kind": "function",
                    "file_path": "src/fetcher.py",
                    "start_line": 20,
                    "end_line": 23,
                    "body_sha256": "3" * 64,
                },
            ]
        )
        store.insert_facts(
            [
                {
                    "file_path": "src/fetcher.py",
                    "line": 4,
                    "col": 8,
                    "kind": "call",
                    "name_text": "url.startswith",
                    "receiver_text": "url",
                    "args_json": json.dumps(
                        [{"kind": "literal", "text": '"https://assets.example.org/"'}]
                    ),
                },
                {
                    "file_path": "src/fetcher.py",
                    "line": 6,
                    "col": 8,
                    "kind": "call",
                    "name_text": "url.endswith",
                    "receiver_text": "url",
                    "args_json": json.dumps(
                        [{"kind": "literal", "text": '"https://suffix.example.org/health"'}]
                    ),
                },
                {
                    "file_path": "src/fetcher.py",
                    "line": 8,
                    "col": 15,
                    "kind": "call",
                    "name_text": "url.removeprefix",
                    "receiver_text": "url",
                    "args_json": json.dumps(
                        [{"kind": "literal", "text": '"https://prefix.example.org/"'}]
                    ),
                },
                {
                    "file_path": "src/fetcher.py",
                    "line": 9,
                    "col": 15,
                    "kind": "call",
                    "name_text": "cleaned.removesuffix",
                    "receiver_text": "cleaned",
                    "args_json": json.dumps(
                        [{"kind": "literal", "text": '"https://trim.example.org/"'}]
                    ),
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/fetcher.py",
                    "line": 5,
                    "raw_symbol": "requests.get",
                    "language": "python",
                    "ref_kind": "call",
                },
                {
                    "file_path": "src/fetcher.py",
                    "line": 22,
                    "raw_symbol": "requests.get",
                    "language": "python",
                    "ref_kind": "call",
                },
            ]
        )
        graph = build_graph(store, repo)

    ext_ids = {s["id"] for s in graph["external_sinks"]}
    for skipped_host in (
        "assets.example.org",
        "suffix.example.org",
        "prefix.example.org",
        "trim.example.org",
        "eq.example.org",
        "neq.example.org",
        "in-rhs.example.org",
        "in-rhs2.example.org",
        "in-lhs.example.org",
    ):
        assert f"ext:host:{skipped_host}" not in ext_ids
    assert "ext:http" in ext_ids
    assert "ext:host:real.example.org" in ext_ids
    http_pairs = {(e["source"], e["target"]) for e in graph["edges"] if e["kind"] == "http_request"}
    assert ("sym:src.fetcher.fetch_asset", "ext:http") in http_pairs
    assert ("sym:src.fetcher.fetch_real", "ext:host:real.example.org") in http_pairs


def test_python_for_loop_over_url_literals_still_binds_hosts(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    py_src = (
        "import requests\n\n"
        "def fetch_list():\n"
        '    for url in ["https://loop-a.example.org/v1", "https://loop-b.example.org/v2"]:\n'
        "        requests.get(url)\n\n"
        "def fetch_tuple():\n"
        '    for base in "https://bare-a.example.org/v1", "https://bare-b.example.org":\n'
        "        requests.get(base)\n\n"
        "def fetch_comprehension():\n"
        '    return [requests.get(u) for u in ["https://comp.example.org/v1"]]\n\n'
        "def fetch_filtered(urls):\n"
        '    return [requests.get(u) for u in urls if u in ["https://member.example.org/"]]\n\n'
        "def fetch_paren():\n"
        '    for url in ("https://paren.example.org/v1",):\n'
        "        requests.get(url)\n"
    )
    (repo / "src" / "loops.py").write_text(py_src, encoding="utf-8")

    def sym(name: str, start: int, end: int, digit: str) -> dict[str, Any]:
        return {
            "fqname": f"src.loops.{name}",
            "name": name,
            "kind": "function",
            "file_path": "src/loops.py",
            "start_line": start,
            "end_line": end,
            "body_sha256": digit * 64,
        }

    def ref(line: int) -> dict[str, Any]:
        return {
            "file_path": "src/loops.py",
            "line": line,
            "raw_symbol": "requests.get",
            "language": "python",
            "ref_kind": "call",
        }

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/loops.py",
                    "language": "python",
                    "sha256": "1" * 64,
                    "line_count": len(py_src.splitlines()),
                    "module": "mod.loops",
                    "tier": "tree-sitter",
                    "ecosystem": "pypi",
                }
            ]
        )
        store.insert_symbols(
            [
                sym("fetch_list", 3, 5, "2"),
                sym("fetch_tuple", 7, 9, "3"),
                sym("fetch_comprehension", 11, 12, "4"),
                sym("fetch_filtered", 14, 15, "5"),
                sym("fetch_paren", 17, 19, "6"),
            ]
        )
        store.insert_unresolved_refs([ref(5), ref(9), ref(12), ref(15), ref(19)])
        graph = build_graph(store, repo)

    http_pairs = {(e["source"], e["target"]) for e in graph["edges"] if e["kind"] == "http_request"}
    for source, host in (
        ("fetch_list", "loop-a.example.org"),
        ("fetch_tuple", "bare-a.example.org"),
        ("fetch_comprehension", "comp.example.org"),
        ("fetch_paren", "paren.example.org"),
    ):
        assert (f"sym:src.loops.{source}", f"ext:host:{host}") in http_pairs
    ext_ids = {s["id"] for s in graph["external_sinks"]}
    assert "ext:host:member.example.org" not in ext_ids
    assert ("sym:src.loops.fetch_filtered", "ext:http") in http_pairs


def test_non_call_url_strings_ignored_with_real_call_counterparts(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    # 1. Non-call URLs: User-Agent, OIDC claim/namespace, license, docs, multiline block comment
    parser_java = (
        "class Parser {\n"
        '    String UA = "MyApp/1.0 (+https://github.com/org/repo)";\n'
        '    String CLAIM = "http://schemas.openid.net/ws/2005/05/identity/claims/email";\n'
        '    String LICENSE = "https://opensource.org/licenses/MIT";\n'
        '    String DOCS_URL = "https://docs.example.org/guide";\n'
        "    /*\n"
        "     * See https://comment.example.org/spec for details\n"
        "     */\n"
        "    void run(RestTemplate rt) {\n"
        '        headers.put("User-Agent", "MyApp/1.0 (+https://ua-call.example.org/bot)");\n'
        '        rt.getForObject("https://api.ranobedb.org/v1", String.class);\n'
        "    }\n"
        "    void runDynamic(RestTemplate rt, String dynamicUrl) {\n"
        "        rt.getForObject(dynamicUrl, String.class);\n"
        "    }\n"
        "}\n"
    )
    # 2. Real counterparts: same hosts used in real HTTP calls or base-address settings
    real_java = (
        "class RealCalls {\n"
        '    static final String BASE_URL = "https://docs.example.org/api";\n'
        "    void callAll(RestTemplate rt) {\n"
        '        rt.getForObject("https://github.com/org/repo", String.class);\n'
        '        rt.getForObject("http://schemas.openid.net/metadata", String.class);\n'
        '        rt.getForObject("https://opensource.org/api/licenses", String.class);\n'
        '        rt.getForObject(BASE_URL + "/v1", String.class);\n'
        '        rt.getForObject("https://comment.example.org/spec", String.class);\n'
        "    }\n"
        "}\n"
    )
    (repo / "src" / "Parser.java").write_text(parser_java, encoding="utf-8")
    (repo / "src" / "RealCalls.java").write_text(real_java, encoding="utf-8")

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/Parser.java",
                    "language": "java",
                    "sha256": "p" * 64,
                    "line_count": len(parser_java.splitlines()),
                    "module": "src",
                    "tier": "tree-sitter",
                    "ecosystem": "maven",
                },
                {
                    "path": "src/RealCalls.java",
                    "language": "java",
                    "sha256": "r" * 64,
                    "line_count": len(real_java.splitlines()),
                    "module": "src",
                    "tier": "tree-sitter",
                    "ecosystem": "maven",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "Parser",
                    "name": "Parser",
                    "kind": "class",
                    "file_path": "src/Parser.java",
                    "start_line": 1,
                    "end_line": 15,
                    "body_sha256": "pc" * 32,
                },
                {
                    "fqname": "Parser.run",
                    "name": "run",
                    "kind": "method",
                    "file_path": "src/Parser.java",
                    "start_line": 9,
                    "end_line": 12,
                    "body_sha256": "pm" * 32,
                },
                {
                    "fqname": "Parser.runDynamic",
                    "name": "runDynamic",
                    "kind": "method",
                    "file_path": "src/Parser.java",
                    "start_line": 13,
                    "end_line": 15,
                    "body_sha256": "pd" * 32,
                },
                {
                    "fqname": "RealCalls",
                    "name": "RealCalls",
                    "kind": "class",
                    "file_path": "src/RealCalls.java",
                    "start_line": 1,
                    "end_line": 10,
                    "body_sha256": "rc" * 32,
                },
                {
                    "fqname": "RealCalls.callAll",
                    "name": "callAll",
                    "kind": "method",
                    "file_path": "src/RealCalls.java",
                    "start_line": 3,
                    "end_line": 9,
                    "body_sha256": "rm" * 32,
                },
            ]
        )
        store.insert_facts(
            [
                {
                    "file_path": "src/Parser.java",
                    "line": 2,
                    "col": 12,
                    "kind": "literal_const",
                    "name_text": "UA",
                    "args_json": json.dumps({"value": "MyApp/1.0 (+https://github.com/org/repo)"}),
                },
                {
                    "file_path": "src/Parser.java",
                    "line": 3,
                    "col": 12,
                    "kind": "literal_const",
                    "name_text": "CLAIM",
                    "args_json": json.dumps(
                        {"value": "http://schemas.openid.net/ws/2005/05/identity/claims/email"}
                    ),
                },
                {
                    "file_path": "src/Parser.java",
                    "line": 4,
                    "col": 12,
                    "kind": "literal_const",
                    "name_text": "LICENSE",
                    "args_json": json.dumps({"value": "https://opensource.org/licenses/MIT"}),
                },
                {
                    "file_path": "src/Parser.java",
                    "line": 5,
                    "col": 12,
                    "kind": "literal_const",
                    "name_text": "DOCS_URL",
                    "args_json": json.dumps({"value": "https://docs.example.org/guide"}),
                },
                {
                    "file_path": "src/RealCalls.java",
                    "line": 2,
                    "col": 25,
                    "kind": "literal_const",
                    "name_text": "BASE_URL",
                    "args_json": json.dumps({"value": "https://docs.example.org/api"}),
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/Parser.java",
                    "line": 11,
                    "raw_symbol": "org.springframework.web.client.RestTemplate.getForObject",
                    "language": "java",
                    "ref_kind": "call",
                },
                {
                    "file_path": "src/Parser.java",
                    "line": 14,
                    "raw_symbol": "org.springframework.web.client.RestTemplate.getForObject",
                    "language": "java",
                    "ref_kind": "call",
                },
                *[
                    {
                        "file_path": "src/RealCalls.java",
                        "line": ln,
                        "raw_symbol": "org.springframework.web.client.RestTemplate.getForObject",
                        "language": "java",
                        "ref_kind": "call",
                    }
                    for ln in (4, 5, 6, 7, 8)
                ],
            ]
        )
        graph = build_graph(store, repo)

    http_pairs = {(e["source"], e["target"]) for e in graph["edges"] if e["kind"] == "http_request"}
    # Parser.run must ONLY call api.ranobedb.org, and Parser.runDynamic must remain unresolved
    # ext:http — never github.com, schemas.openid.net, opensource.org, docs.example.org,
    # or ua-call.example.org.
    parser_targets = {t for s, t in http_pairs if s == "sym:Parser.run"}
    assert parser_targets == {"ext:host:api.ranobedb.org"}
    dynamic_targets = {t for s, t in http_pairs if s == "sym:Parser.runDynamic"}
    assert dynamic_targets == {"ext:http"}

    # RealCalls.callAll must report all 5 real call/base-address hosts
    real_targets = {t for s, t in http_pairs if s == "sym:RealCalls.callAll"}
    assert real_targets == {
        "ext:host:github.com",
        "ext:host:schemas.openid.net",
        "ext:host:opensource.org",
        "ext:host:docs.example.org",
        "ext:host:comment.example.org",
    }


def test_review_regressions_comment_ua_and_header_calls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    svc_java = (
        "class Svc {\n"
        '    String AGENT_URL = "Mozilla/5.0 (compatible; https://bot-const.example.org)";\n'
        "    // Match routes like /api/*\n"
        "    void call(RestTemplate rt, HttpClient client) {\n"
        "        /*\n"
        "         * https://before-close.example.org */ "
        'rt.getForObject("https://after-close.example.org/api", String.class);\n'
        '        headers.put(HttpHeaders.USER_AGENT, "https://header-const.example.org");\n'
        '        request.Headers.Add(HeaderNames.UserAgent, "https://csharp-header.example.org");\n'
        '        client.AddHeader("X-Custom", "https://pascal-header.example.org");\n'
        '        rt.getForObject("Mozilla/5.0 (compatible; https://bot-call.example.org)", '
        "String.class);\n"
        '        rt.getForObject("https://after-slash-star.example.org/v1", String.class);\n'
        "        rt.getForObject(AGENT_URL, String.class);\n"
        "    }\n"
        "}\n"
    )
    (repo / "src" / "Svc.java").write_text(svc_java, encoding="utf-8")

    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files(
            [
                {
                    "path": "src/Svc.java",
                    "language": "java",
                    "sha256": "s" * 64,
                    "line_count": len(svc_java.splitlines()),
                    "module": "src",
                    "tier": "tree-sitter",
                    "ecosystem": "maven",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "Svc",
                    "name": "Svc",
                    "kind": "class",
                    "file_path": "src/Svc.java",
                    "start_line": 1,
                    "end_line": 14,
                    "body_sha256": "sc" * 32,
                },
                {
                    "fqname": "Svc.call",
                    "name": "call",
                    "kind": "method",
                    "file_path": "src/Svc.java",
                    "start_line": 4,
                    "end_line": 13,
                    "body_sha256": "sm" * 32,
                },
            ]
        )
        store.insert_facts(
            [
                {
                    "file_path": "src/Svc.java",
                    "line": 2,
                    "col": 12,
                    "kind": "literal_const",
                    "name_text": "AGENT_URL",
                    "args_json": json.dumps(
                        {"value": "Mozilla/5.0 (compatible; https://bot-const.example.org)"}
                    ),
                },
                {
                    "file_path": "src/Svc.java",
                    "line": 10,
                    "col": 9,
                    "kind": "call",
                    "name_text": "rt.getForObject",
                    "receiver_text": "rt",
                    "args_json": json.dumps(
                        [
                            {
                                "kind": "literal",
                                "text": '"Mozilla/5.0 (compatible; https://bot-call.example.org)"',
                            }
                        ]
                    ),
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "src/Svc.java",
                    "line": ln,
                    "raw_symbol": "org.springframework.web.client.RestTemplate.getForObject",
                    "language": "java",
                    "ref_kind": "call",
                }
                for ln in (6, 10, 11, 12)
            ]
        )
        graph = build_graph(store, repo)

    http_targets = {
        e["target"]
        for e in graph["edges"]
        if e["kind"] == "http_request" and e["source"] == "sym:Svc.call"
    }
    assert http_targets == {
        "ext:host:after-slash-star.example.org",
        "ext:host:after-close.example.org",
    }
    all_targets = {e["target"] for e in graph["edges"] if e["kind"] == "http_request"}
    for forbidden in (
        "ext:host:before-close.example.org",
        "ext:host:bot-const.example.org",
        "ext:host:bot-call.example.org",
        "ext:host:header-const.example.org",
        "ext:host:csharp-header.example.org",
        "ext:host:pascal-header.example.org",
    ):
        assert forbidden not in all_targets


def test_backtick_glob_does_not_open_block_comment(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "bt-test"}\n', encoding="utf-8")
    (repo / "tsconfig.json").write_text("{}\n", encoding="utf-8")
    (repo / "src" / "client.ts").write_text(
        "export function fetchAfterBacktick() {\n"
        "    const glob = `/api/*`;\n"
        '    return fetch("https://after-backtick.example.org/v1");\n'
        "}\n",
        encoding="utf-8",
    )
    assert main(["index", str(repo)]) in (0, 2)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    http_targets = {e["target"] for e in graph["edges"] if e["kind"] == "http_request"}
    assert "ext:host:after-backtick.example.org" in http_targets
