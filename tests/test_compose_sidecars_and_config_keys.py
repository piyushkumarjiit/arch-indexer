# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for P2-04a: infra ${ENV_VAR:} URL config keys, _is_owned_name, and Compose topology."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.graph import load_graph
from arch_indexer.plugins.infra_scanner import InfraScanner


def test_infra_scanner_spring_env_default_and_empty_url_config_keys(tmp_path: Path) -> None:
    (tmp_path / "src" / "main" / "resources").mkdir(parents=True)
    (tmp_path / "src" / "main" / "resources" / "application.properties").write_text(
        "acme.vault.address=${ACME_VAULT_ADDR:http://localhost:8200}\n"
        "acme.voice.sidecar-url=${ACME_VOICE_URL:}\n"
        "acme.auth.api-key=${ACME_API_KEY:secret}\n",
        encoding="utf-8",
    )

    scanner = InfraScanner()
    units = scanner.detect(tmp_path)
    res = scanner.index_unit_tier2(units[0])

    by_key = {
        json.loads(a["summary_json"])["key"]: json.loads(a["summary_json"])
        for a in res.infra_artifacts
        if a["kind"] == "config"
    }

    assert by_key["acme.vault.address"]["env_var"] == "ACME_VAULT_ADDR"
    assert by_key["acme.vault.address"]["url_host"] == "localhost"
    assert by_key["acme.vault.address"]["value"] == "http://localhost:8200"

    assert by_key["acme.voice.sidecar-url"]["env_var"] == "ACME_VOICE_URL"
    assert by_key["acme.voice.sidecar-url"]["url_host"] is None

    assert by_key["acme.auth.api-key"]["value"] is None


def test_compose_container_name_prefix_does_not_drop_sidecars(tmp_path: Path) -> None:
    repo = tmp_path / "myapp"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "myapp"}\n', encoding="utf-8")
    (repo / "src" / "client.py").write_text(
        'import requests\n\ndef ping():\n    return requests.get("http://vault:8200/v1/sys")\n',
        encoding="utf-8",
    )
    (repo / "compose.yaml").write_text(
        "services:\n"
        "  vault:\n"
        "    image: hashicorp/vault:1.18\n"
        "    container_name: myapp-vault\n"
        "  myapp-api:\n"
        "    image: myapp-api:latest\n"
        "    container_name: myapp-api\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    sidecar_ids = {s["id"] for s in graph["sidecars"]}
    assert "svc:vault" in sidecar_ids
    assert "svc:myapp-api" not in sidecar_ids


def test_compose_depends_on_and_environment_url_topology_edges(tmp_path: Path) -> None:
    repo = tmp_path / "topo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    (repo / "compose.yaml").write_text(
        "services:\n"
        "  app:\n"
        "    build: .\n"
        "    depends_on:\n"
        "      - postgres\n"
        "      - vault\n"
        "    environment:\n"
        "      VAULT_ADDR: http://vault:8200\n"
        "  postgres:\n"
        "    image: postgres:16\n"
        "  vault:\n"
        "    image: hashicorp/vault:1.18\n"
        "  proxy:\n"
        "    image: nginx:alpine\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    sidecar_ids = {s["id"] for s in graph["sidecars"]}
    assert "svc:vault" in sidecar_ids

    config_edges = [e for e in graph["edges"] if e.get("confidence") == "config"]
    targets = {e["target"] for e in config_edges}
    assert "ds:postgres" in targets
    assert "svc:vault" in targets


def test_self_referential_env_binding_does_not_loop(tmp_path: Path) -> None:
    repo = tmp_path / "selfref"
    (repo / "src" / "main" / "resources").mkdir(parents=True)
    (repo / "src" / "main" / "resources" / "application.properties").write_text(
        "API_URL=${API_URL:-http://localhost:8080}\n",
        encoding="utf-8",
    )
    (repo / ".env.example").write_text(
        "API_URL=${API_URL:-http://localhost:8080}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)
    graph = load_graph(repo / "docs" / "graph.json")
    assert isinstance(graph["nodes"], list)


def test_compose_self_url_and_self_depends_on_do_not_promote_orphan_sidecar(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "selfurl"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    (repo / "compose.yaml").write_text(
        "services:\n"
        "  vault:\n"
        "    image: hashicorp/vault:1.18\n"
        "    depends_on:\n"
        "      - vault\n"
        "    environment:\n"
        "      VAULT_API_ADDR: http://vault:8200\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    assert {s["id"] for s in graph["sidecars"]} == set()
    assert not any(e["target"] == "svc:vault" for e in graph["edges"])


def test_configuration_properties_prefers_non_local_compose_host_over_localhost(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "cfgprops"
    java_dir = repo / "src" / "main" / "java" / "com" / "acme"
    java_dir.mkdir(parents=True)

    # Place properties at a path that sorts before docker-compose.yml so path-order fallback fails.
    (repo / "application.properties").write_text(
        "acme.vault.address=${ACME_VAULT_ADDR:http://localhost:8200}\n",
        encoding="utf-8",
    )
    (repo / "docker-compose.yml").write_text(
        "services:\n"
        "  app:\n"
        "    build: .\n"
        "    environment:\n"
        "      ACME_VAULT_ADDR: http://vault:8200\n"
        "  vault:\n"
        "    image: hashicorp/vault:1.18\n",
        encoding="utf-8",
    )
    (java_dir / "VaultClient.java").write_text(
        "package com.acme;\n"
        "import org.springframework.boot.context.properties.ConfigurationProperties;\n"
        "import java.net.http.HttpClient;\n"
        "@ConfigurationProperties(prefix = \"acme.vault\")\n"
        "public class VaultClient {\n"
        "    private String address;\n"
        "    public String fetch() {\n"
        "        return HttpClient.newHttpClient().toString() + address;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    vault_sidecars = [s for s in graph["sidecars"] if s["id"] == "svc:vault"]
    assert len(vault_sidecars) == 1
    bound_paths = {b["path"] for b in vault_sidecars[0]["bound_by"]}
    assert "src/main/java/com/acme/VaultClient.java" in bound_paths


def test_compose_topology_edges_do_not_prune_unlinked_ext_http(tmp_path: Path) -> None:
    repo = tmp_path / "unlinked_http"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("import requests\n", encoding="utf-8")
    (repo / "compose.yaml").write_text(
        "services:\n"
        "  app:\n"
        "    build: .\n"
        "    depends_on:\n"
        "      - postgres\n"
        "  postgres:\n"
        "    image: postgres:16\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)

    graph = load_graph(repo / "docs" / "graph.json")
    unlinked_ids = {b["id"] for b in graph.get("unlinked_external_sinks", [])}
    assert "ext:http" in unlinked_ids
