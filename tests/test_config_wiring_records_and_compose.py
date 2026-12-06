"""Tests for Java record @ConfigurationProperties, @Bean factories, and Compose topology."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.infra_scanner import InfraScanner


def _build(
    tmp_path: Path,
    name: str,
    files: dict[str, tuple[str, str]],
    syms: list[tuple[str, str, str, int, int, str | None]],
    urefs: list[tuple[str, int, str]],
    refs: list[dict] = (),
) -> dict:
    repo = tmp_path / name
    repo.mkdir()
    scanner = InfraScanner()
    frows, infra_paths = [], []
    for rel, (lang, text) in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        frows.append(
            {
                "path": rel,
                "language": lang,
                "sha256": rel,
                "tier": "tree-sitter",
                "line_count": len(text.splitlines()),
                "module": "app",
                "ecosystem": "maven" if lang == "java" else None,
            }
        )
        if lang == "infra":
            infra_paths.append(p)
    infra_rows = []
    if infra_paths:
        res = scanner.index_unit_tier2(
            IndexUnit(
                unit_id="infra:root",
                name="root",
                language="infra",
                root_dir=repo,
                files=infra_paths,
            )
        )
        infra_rows = [
            {
                "file_path": art["file_path"],
                "line": art["line"],
                "kind": art["kind"],
                "summary_json": art["summary_json"]
                if isinstance(art["summary_json"], str)
                else json.dumps(art["summary_json"]),
            }
            for art in res.infra_artifacts
        ]
    srows = [
        {
            "fqname": fq,
            "name": fq.rsplit(".", 1)[-1],
            "kind": k,
            "file_path": fp,
            "start_line": s,
            "end_line": e,
            "body_sha256": fq,
            "decorators_json": decs,
        }
        for fq, k, fp, s, e, decs in syms
    ]
    ur_rows = [
        {
            "file_path": fp,
            "line": ln,
            "raw_symbol": raw,
            "language": "java",
            "ref_kind": "call",
        }
        for fp, ln, raw in urefs
    ]
    with IndexStore(tmp_path / f"{name}.db") as store:
        store.insert_files(frows)
        store.insert_symbols(srows)
        if infra_rows:
            store.insert_infra_artifacts(infra_rows)
        if ur_rows:
            store.insert_unresolved_refs(ur_rows)
        if refs:
            store.insert_references(list(refs))
        return build_graph(store, repo)


def test_java_record_configuration_properties_retargets_to_sidecar(tmp_path: Path) -> None:
    compose = "services:\n  app:\n    build: .\n  vault:\n    image: hashicorp/vault:1.15\n"
    props = "acme.vault.address=http://vault:8200\n"
    record_src = (
        "package com.acme.cfg;\n"
        "import org.springframework.boot.context.properties.ConfigurationProperties;\n"
        '@ConfigurationProperties(prefix = "acme.vault")\n'
        "public record VaultProperties(String address) {}\n"
    )
    client_src = (
        "package com.acme.vault;\n"
        "import com.acme.cfg.VaultProperties;\n"
        "public class VaultClient {\n"
        "  private final VaultProperties props;\n"
        "  public VaultClient(VaultProperties props) { this.props = props; }\n"
        "  public String readSecret() {\n"
        "    return restClient.get().uri(props.address()).retrieve().body(String.class);\n"
        "  }\n"
        "}\n"
    )
    graph = _build(
        tmp_path,
        "record_cfg",
        {
            "compose.yaml": ("infra", compose),
            "src/main/resources/application.properties": ("infra", props),
            "src/main/java/com/acme/cfg/VaultProperties.java": ("java", record_src),
            "src/main/java/com/acme/vault/VaultClient.java": ("java", client_src),
        },
        [
            (
                "com.acme.cfg.VaultProperties",
                "record",
                "src/main/java/com/acme/cfg/VaultProperties.java",
                4,
                4,
                None,
            ),
            (
                "com.acme.vault.VaultClient",
                "class",
                "src/main/java/com/acme/vault/VaultClient.java",
                3,
                9,
                None,
            ),
            (
                "com.acme.vault.VaultClient.readSecret",
                "method",
                "src/main/java/com/acme/vault/VaultClient.java",
                6,
                8,
                None,
            ),
        ],
        [("src/main/java/com/acme/vault/VaultClient.java", 7, "java.net.http.HttpClient.send")],
    )
    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    assert any(
        e["source"] == "sym:com.acme.vault.VaultClient.readSecret"
        and e["target"] == "svc:vault"
        and e.get("confidence") == "config"
        for e in http_edges
    )
    assert not any(e["target"] == "ext:http" for e in graph["edges"])


def test_spring_bean_factory_propagates_value_to_returned_client(tmp_path: Path) -> None:
    compose = "services:\n  app:\n    build: .\n  vault:\n    image: hashicorp/vault:1.15\n"
    props = "acme.vault.address=http://vault:8200\n"
    config_src = (
        "package com.acme.cfg;\n"
        "import com.acme.vault.CustomVaultClient;\n"
        "import org.springframework.beans.factory.annotation.Value;\n"
        "import org.springframework.context.annotation.Bean;\n"
        "import org.springframework.context.annotation.Configuration;\n"
        "@Configuration\n"
        "public class VaultConfig {\n"
        "  @Bean\n"
        "  public CustomVaultClient customVaultClient(\n"
        "      RestClient.Builder builder,\n"
        '      @Value("${acme.vault.address:}") String vaultAddress) {\n'
        "    return new CustomVaultClient(builder, vaultAddress);\n"
        "  }\n"
        "}\n"
    )
    client_src = (
        "package com.acme.vault;\n"
        "public class CustomVaultClient {\n"
        "  public CustomVaultClient(RestClient.Builder b, String addr) {}\n"
        "  public String fetch() {\n"
        "    return restClient.get().retrieve().body(String.class);\n"
        "  }\n"
        "}\n"
    )
    graph = _build(
        tmp_path,
        "bean_factory",
        {
            "compose.yaml": ("infra", compose),
            "src/main/resources/application.properties": ("infra", props),
            "src/main/java/com/acme/cfg/VaultConfig.java": ("java", config_src),
            "src/main/java/com/acme/vault/CustomVaultClient.java": ("java", client_src),
        },
        [
            (
                "com.acme.cfg.VaultConfig",
                "class",
                "src/main/java/com/acme/cfg/VaultConfig.java",
                7,
                13,
                None,
            ),
            (
                "com.acme.cfg.VaultConfig.customVaultClient",
                "method",
                "src/main/java/com/acme/cfg/VaultConfig.java",
                9,
                12,
                json.dumps(["Bean"]),
            ),
            (
                "com.acme.vault.CustomVaultClient",
                "class",
                "src/main/java/com/acme/vault/CustomVaultClient.java",
                2,
                7,
                None,
            ),
            (
                "com.acme.vault.CustomVaultClient.fetch",
                "method",
                "src/main/java/com/acme/vault/CustomVaultClient.java",
                4,
                6,
                None,
            ),
        ],
        [
            (
                "src/main/java/com/acme/vault/CustomVaultClient.java",
                5,
                "java.net.http.HttpClient.send",
            )
        ],
    )
    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    assert any(
        e["source"] == "sym:com.acme.vault.CustomVaultClient.fetch"
        and e["target"] == "svc:vault"
        and e.get("confidence") == "config"
        for e in http_edges
    )
    assert not any(e["target"] == "ext:http" for e in graph["edges"])


def test_compose_jdbc_config_binding_and_reverse_proxy_topology(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  app:\n"
        "    build: .\n"
        "    environment:\n"
        '      DB_URL: "${DB_URL:-jdbc:postgresql://postgres:5432/app}"\n'
        '      VAULT_ADDR: "http://vault:8200"\n'
        "  vault:\n"
        "    image: hashicorp/vault:1.15\n"
        "  proxy:\n"
        "    image: nginx:alpine\n"
        "    depends_on:\n"
        "      - app\n"
    )
    props = "acme.vault.address=${VAULT_ADDR:http://localhost:8200}\n"
    graph = _build(
        tmp_path,
        "compose_topo",
        {
            "compose.yaml": ("infra", compose),
            "application.properties": ("infra", props),
        },
        [],
        [],
    )
    dep_edges = {
        (e["source"], e["target"], e.get("confidence"))
        for e in graph["edges"]
        if e["kind"] == "depends_on"
    }
    assert ("file:compose.yaml", "ds:postgres", "config") in dep_edges
    assert ("file:application.properties", "svc:vault", "config") in dep_edges
    assert ("file:compose.yaml", "svc:proxy", "config") in dep_edges
    sidecar_ids = {sc["id"] for sc in graph["sidecars"]}
    assert "svc:proxy" in sidecar_ids
    assert "svc:vault" in sidecar_ids


def test_bean_factory_negative_control_ignores_non_url_value(tmp_path: Path) -> None:
    config_src = (
        "package com.acme.cfg;\n"
        "import com.acme.client.FeatureClient;\n"
        "import org.springframework.beans.factory.annotation.Value;\n"
        "import org.springframework.context.annotation.Bean;\n"
        "import org.springframework.context.annotation.Configuration;\n"
        "@Configuration\n"
        "public class FeatureConfig {\n"
        "  @Bean\n"
        "  public FeatureClient featureClient(\n"
        '      @Value("${acme.feature.enabled:true}") boolean enabled) {\n'
        "    return new FeatureClient(enabled);\n"
        "  }\n"
        "}\n"
    )
    client_src = (
        "package com.acme.client;\n"
        "public class FeatureClient {\n"
        "  public FeatureClient(boolean enabled) {}\n"
        "  public String ping() {\n"
        "    return restClient.get().retrieve().body(String.class);\n"
        "  }\n"
        "}\n"
    )
    graph = _build(
        tmp_path,
        "bean_neg",
        {
            "src/main/java/com/acme/cfg/FeatureConfig.java": ("java", config_src),
            "src/main/java/com/acme/client/FeatureClient.java": ("java", client_src),
        },
        [
            (
                "com.acme.cfg.FeatureConfig",
                "class",
                "src/main/java/com/acme/cfg/FeatureConfig.java",
                7,
                12,
                None,
            ),
            (
                "com.acme.cfg.FeatureConfig.featureClient",
                "method",
                "src/main/java/com/acme/cfg/FeatureConfig.java",
                9,
                11,
                json.dumps(["Bean"]),
            ),
            (
                "com.acme.client.FeatureClient",
                "class",
                "src/main/java/com/acme/client/FeatureClient.java",
                2,
                7,
                None,
            ),
            (
                "com.acme.client.FeatureClient.ping",
                "method",
                "src/main/java/com/acme/client/FeatureClient.java",
                4,
                6,
                None,
            ),
        ],
        [("src/main/java/com/acme/client/FeatureClient.java", 5, "java.net.http.HttpClient.send")],
    )
    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    assert any(
        e["source"] == "sym:com.acme.client.FeatureClient.ping" and e["target"] == "ext:http"
        for e in http_edges
    )
    assert not any(str(e["target"]).startswith(("ext:cfg:", "svc:")) for e in http_edges)


def test_config_binding_sidecar_edges_do_not_bleed_across_profiles(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  app:\n"
        "    build: .\n"
        "    environment:\n"
        '      VAULT_ADDR: "http://vault:8200"\n'
        "  vault:\n"
        "    image: hashicorp/vault:1.15\n"
    )
    dev_props = "acme.vault.address=${VAULT_ADDR:http://localhost:8200}\n"
    prod_props = "acme.vault.address=https://vault.prod.example.com\n"
    graph = _build(
        tmp_path,
        "profile_bleed",
        {
            "compose.yaml": ("infra", compose),
            "application-dev.properties": ("infra", dev_props),
            "application-prod.properties": ("infra", prod_props),
        },
        [],
        [],
    )
    dep_edges = {
        (e["source"], e["target"], e.get("confidence"))
        for e in graph["edges"]
        if e["kind"] == "depends_on"
    }
    assert ("file:application-dev.properties", "svc:vault", "config") in dep_edges
    assert ("file:application-prod.properties", "svc:vault", "config") not in dep_edges


def test_bean_factory_resolves_wildcard_import_with_ambiguous_class_name(tmp_path: Path) -> None:
    compose = "services:\n  app:\n    build: .\n  vault:\n    image: hashicorp/vault:1.15\n"
    props = "acme.vault.address=http://vault:8200\n"
    config_src = (
        "package com.acme.cfg;\n"
        "import com.acme.vault.*;\n"
        "import org.springframework.beans.factory.annotation.Value;\n"
        "import org.springframework.context.annotation.Bean;\n"
        "import org.springframework.context.annotation.Configuration;\n"
        "@Configuration\n"
        "public class VaultConfig {\n"
        "  @Bean\n"
        "  public CustomVaultClient customVaultClient(\n"
        '      @Value("${acme.vault.address:}") String vaultAddress) {\n'
        "    return new CustomVaultClient(vaultAddress);\n"
        "  }\n"
        "}\n"
    )
    acme_client_src = (
        "package com.acme.vault;\n"
        "public class CustomVaultClient {\n"
        "  public CustomVaultClient(String addr) {}\n"
        "  public String fetch() {\n"
        "    return restClient.get().retrieve().body(String.class);\n"
        "  }\n"
        "}\n"
    )
    other_client_src = (
        "package com.other.vault;\n"
        "public class CustomVaultClient {\n"
        "  public CustomVaultClient(String addr) {}\n"
        "  public String fetch() {\n"
        "    return restClient.get().retrieve().body(String.class);\n"
        "  }\n"
        "}\n"
    )
    graph = _build(
        tmp_path,
        "wildcard_bean",
        {
            "compose.yaml": ("infra", compose),
            "src/main/resources/application.properties": ("infra", props),
            "src/main/java/com/acme/cfg/VaultConfig.java": ("java", config_src),
            "src/main/java/com/acme/vault/CustomVaultClient.java": ("java", acme_client_src),
            "src/main/java/com/other/vault/CustomVaultClient.java": ("java", other_client_src),
        },
        [
            (
                "com.acme.cfg.VaultConfig",
                "class",
                "src/main/java/com/acme/cfg/VaultConfig.java",
                7,
                13,
                None,
            ),
            (
                "com.acme.cfg.VaultConfig.customVaultClient",
                "method",
                "src/main/java/com/acme/cfg/VaultConfig.java",
                9,
                12,
                json.dumps(["Bean"]),
            ),
            (
                "com.acme.vault.CustomVaultClient",
                "class",
                "src/main/java/com/acme/vault/CustomVaultClient.java",
                2,
                7,
                None,
            ),
            (
                "com.acme.vault.CustomVaultClient.fetch",
                "method",
                "src/main/java/com/acme/vault/CustomVaultClient.java",
                4,
                6,
                None,
            ),
            (
                "com.other.vault.CustomVaultClient",
                "class",
                "src/main/java/com/other/vault/CustomVaultClient.java",
                2,
                7,
                None,
            ),
            (
                "com.other.vault.CustomVaultClient.fetch",
                "method",
                "src/main/java/com/other/vault/CustomVaultClient.java",
                4,
                6,
                None,
            ),
        ],
        [
            (
                "src/main/java/com/acme/vault/CustomVaultClient.java",
                5,
                "java.net.http.HttpClient.send",
            ),
            (
                "src/main/java/com/other/vault/CustomVaultClient.java",
                5,
                "java.net.http.HttpClient.send",
            ),
        ],
    )
    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    assert any(
        e["source"] == "sym:com.acme.vault.CustomVaultClient.fetch"
        and e["target"] == "svc:vault"
        and e.get("confidence") == "config"
        for e in http_edges
    )
    assert not any(
        e["source"] == "sym:com.other.vault.CustomVaultClient.fetch" and e["target"] == "svc:vault"
        for e in http_edges
    )


def test_conditional_on_bean_decorator_is_not_treated_as_bean_factory(tmp_path: Path) -> None:
    compose = "services:\n  app:\n    build: .\n  vault:\n    image: hashicorp/vault:1.15\n"
    props = "acme.vault.address=http://vault:8200\n"
    config_src = (
        "package com.acme.cfg;\n"
        "import com.acme.vault.NonFactoryClient;\n"
        "import org.springframework.beans.factory.annotation.Value;\n"
        "import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;\n"
        "public class HelperConfig {\n"
        "  @ConditionalOnBean\n"
        "  public NonFactoryClient buildHelper(\n"
        '      @Value("${acme.vault.address:}") String vaultAddress) {\n'
        "    return new NonFactoryClient(vaultAddress);\n"
        "  }\n"
        "}\n"
    )
    client_src = (
        "package com.acme.vault;\n"
        "public class NonFactoryClient {\n"
        "  public NonFactoryClient(String addr) {}\n"
        "  public String fetch() {\n"
        "    return restClient.get().retrieve().body(String.class);\n"
        "  }\n"
        "}\n"
    )
    graph = _build(
        tmp_path,
        "conditional_on_bean",
        {
            "compose.yaml": ("infra", compose),
            "src/main/resources/application.properties": ("infra", props),
            "src/main/java/com/acme/cfg/HelperConfig.java": ("java", config_src),
            "src/main/java/com/acme/vault/NonFactoryClient.java": ("java", client_src),
        },
        [
            (
                "com.acme.cfg.HelperConfig",
                "class",
                "src/main/java/com/acme/cfg/HelperConfig.java",
                5,
                11,
                None,
            ),
            (
                "com.acme.cfg.HelperConfig.buildHelper",
                "method",
                "src/main/java/com/acme/cfg/HelperConfig.java",
                7,
                10,
                json.dumps(["ConditionalOnBean"]),
            ),
            (
                "com.acme.vault.NonFactoryClient",
                "class",
                "src/main/java/com/acme/vault/NonFactoryClient.java",
                2,
                7,
                None,
            ),
            (
                "com.acme.vault.NonFactoryClient.fetch",
                "method",
                "src/main/java/com/acme/vault/NonFactoryClient.java",
                4,
                6,
                None,
            ),
        ],
        [
            (
                "src/main/java/com/acme/vault/NonFactoryClient.java",
                5,
                "java.net.http.HttpClient.send",
            )
        ],
    )
    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    assert any(
        e["source"] == "sym:com.acme.vault.NonFactoryClient.fetch" and e["target"] == "ext:http"
        for e in http_edges
    )
    assert not any(
        e["source"] == "sym:com.acme.vault.NonFactoryClient.fetch" and e["target"] == "svc:vault"
        for e in http_edges
    )
