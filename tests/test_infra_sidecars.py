# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Compose/K8s sidecars, SQL extensions, and secret-safe config (spec §4.5, §6.1)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.graph import _image_basename, load_graph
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
