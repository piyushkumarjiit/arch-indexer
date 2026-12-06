"""Behavioral tests for core.config_wiring 1-hop @ConfigurationProperties and @Value wiring."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.config_wiring import ConfigSinkBinding, resolve_config_wired_sinks
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.infra_scanner import InfraScanner


def _build(
    tmp_path: Path,
    name: str,
    files: dict[str, tuple[str, str]],
    syms: list[tuple[str, str, str, int, int]],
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
        }
        for fq, k, fp, s, e in syms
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


def test_direct_spring_value_retargets_to_ext_cfg(tmp_path: Path) -> None:
    fp = "src/main/java/com/acme/PartnerClient.java"
    src = (
        "package com.acme;\n"
        "public class PartnerClient {\n"
        '    @Value("${partner.api.url}")\n'
        "    private String partnerUrl;\n"
        "    public void fetch() { http.send(); }\n"
        "}\n"
    )
    graph = _build(
        tmp_path,
        "direct-value",
        {fp: ("java", src)},
        [
            ("com.acme.PartnerClient", "class", fp, 2, 6),
            ("com.acme.PartnerClient.fetch", "method", fp, 5, 5),
        ],
        [(fp, 5, "java.net.http.HttpClient.send")],
    )
    edges = [
        e
        for e in graph["edges"]
        if e["source"] == "sym:com.acme.PartnerClient.fetch" and e["kind"] == "http_request"
    ]
    assert any(
        e["target"] == "ext:cfg:partner.api.url" and e["confidence"] == "config" for e in edges
    )
    assert all(e["target"] != "ext:http" for e in edges)


def test_one_hop_config_properties_to_compose_sidecar(tmp_path: Path) -> None:
    vp = "src/main/java/com/acme/VaultProperties.java"
    vc = "src/main/java/com/acme/VaultClient.java"
    graph = _build(
        tmp_path,
        "vault-sidecar",
        {
            "compose.yaml": (
                "infra",
                "services:\n"
                "  app:\n"
                "    build: .\n"
                "    environment:\n"
                "      ACME_VAULT_ADDR: http://vault:8200\n"
                "  vault:\n"
                "    image: hashicorp/vault:1.18\n",
            ),
            "src/main/resources/application.properties": (
                "infra",
                "acme.vault.address=${ACME_VAULT_ADDR:http://localhost:8200}\n",
            ),
            vp: (
                "java",
                "package com.acme;\n"
                '@ConfigurationProperties(prefix = "acme.vault")\n'
                "public class VaultProperties {\n"
                "    private String address;\n"
                "    public String getAddress() { return address; }\n"
                "}\n",
            ),
            vc: (
                "java",
                "package com.acme;\n"
                "public class VaultClient {\n"
                "    private final VaultProperties props;\n"
                "    public VaultClient(VaultProperties props) { this.props = props; }\n"
                "    public void readSecret() { http.send(); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.VaultProperties", "class", vp, 3, 6),
            ("com.acme.VaultProperties.getAddress", "method", vp, 5, 5),
            ("com.acme.VaultClient", "class", vc, 2, 6),
            ("com.acme.VaultClient.readSecret", "method", vc, 5, 5),
        ],
        [(vc, 5, "java.net.http.HttpClient.send")],
        refs=[
            {
                "file_path": vc,
                "line": 4,
                "col": 24,
                "symbol_fqname": "com.acme.VaultProperties",
                "ref_kind": "type",
            }
        ],
    )
    edges = [
        e
        for e in graph["edges"]
        if e["source"] == "sym:com.acme.VaultClient.readSecret" and e["kind"] == "http_request"
    ]
    assert any(e["target"] == "svc:vault" and e["confidence"] == "config" for e in edges)
    assert all(e["target"] != "ext:http" for e in edges)


def test_one_hop_config_properties_non_sidecar_retargets_to_ext_cfg(tmp_path: Path) -> None:
    sc = "src/main/java/com/acme/ServiceUrlConfig.java"
    cc = "src/main/java/com/acme/CartClient.java"
    graph = _build(
        tmp_path,
        "cart-cfg",
        {
            "src/main/resources/application.properties": (
                "infra",
                "service.urls.cart=http://cart-api:8080\n",
            ),
            sc: (
                "java",
                "package com.acme;\n"
                '@ConfigurationProperties(prefix = "service.urls")\n'
                "public class ServiceUrlConfig {\n"
                "    private String cart;\n"
                "    public String getCart() { return cart; }\n"
                "}\n",
            ),
            cc: (
                "java",
                "package com.acme;\n"
                "public class CartClient {\n"
                "    private final ServiceUrlConfig urls;\n"
                "    public CartClient(ServiceUrlConfig urls) { this.urls = urls; }\n"
                "    public void fetchCart() { http.send(); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.ServiceUrlConfig", "class", sc, 3, 6),
            ("com.acme.ServiceUrlConfig.getCart", "method", sc, 5, 5),
            ("com.acme.CartClient", "class", cc, 2, 6),
            ("com.acme.CartClient.fetchCart", "method", cc, 5, 5),
        ],
        [(cc, 5, "java.net.http.HttpClient.send")],
    )
    edges = [
        e
        for e in graph["edges"]
        if e["source"] == "sym:com.acme.CartClient.fetchCart" and e["kind"] == "http_request"
    ]
    assert any(
        e["target"] == "ext:cfg:service.urls.cart" and e["confidence"] == "config" for e in edges
    )
    assert all(e["target"] != "ext:http" for e in edges)


def test_negative_control_unrelated_client_stays_ext_http(tmp_path: Path) -> None:
    sc = "src/main/java/com/acme/ServiceUrlConfig.java"
    uc = "src/main/java/com/acme/UnrelatedClient.java"
    graph = _build(
        tmp_path,
        "neg-control",
        {
            "src/main/resources/application.properties": (
                "infra",
                "service.urls.cart=http://cart-api:8080\n",
            ),
            sc: (
                "java",
                "package com.acme;\n"
                '@ConfigurationProperties(prefix = "service.urls")\n'
                "public class ServiceUrlConfig {\n"
                "    private String cart;\n"
                "    public String getCart() { return cart; }\n"
                "}\n",
            ),
            uc: (
                "java",
                "package com.acme;\n"
                "public class UnrelatedClient {\n"
                "    public void ping() { http.send(); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.ServiceUrlConfig", "class", sc, 3, 6),
            ("com.acme.UnrelatedClient", "class", uc, 2, 4),
            ("com.acme.UnrelatedClient.ping", "method", uc, 3, 3),
        ],
        [(uc, 3, "java.net.http.HttpClient.send")],
    )
    edges = [
        e
        for e in graph["edges"]
        if e["source"] == "sym:com.acme.UnrelatedClient.ping" and e["kind"] == "http_request"
    ]
    assert any(e["target"] == "ext:http" for e in edges)
    assert all(e["target"] != "ext:cfg:service.urls.cart" for e in edges)


def test_env_var_direct_retargets_to_ext_cfg_and_contract(tmp_path: Path) -> None:
    src = tmp_path / "client.py"
    src.write_text(
        "import os\nimport requests\n\n"
        'def pay():\n    url = os.getenv("PAYMENT_API_URL")\n    return requests.get(url)\n',
        encoding="utf-8",
    )
    remaining, sidecar_edges, new_boundaries = resolve_config_wired_sinks(
        [
            {
                "source_fqname": "client.pay",
                "target": "ext:http",
                "canonical": "http",
                "token": "requests.get",
                "boundary_kind": "http_api",
                "file": "client.py",
                "line": 6,
            }
        ],
        {
            "client.py": [
                {
                    "fqname": "client.pay",
                    "name": "pay",
                    "kind": "function",
                    "file_path": "client.py",
                    "start_line": 4,
                    "end_line": 6,
                }
            ]
        },
        [],
        repo=tmp_path,
        sidecars_by_host={},
    )
    assert isinstance(
        ConfigSinkBinding("PAYMENT_API_URL", None, None, "client.py", 5), ConfigSinkBinding
    )
    assert sidecar_edges == []
    assert remaining[0]["target"] == "ext:cfg:PAYMENT_API_URL"
    assert remaining[0]["confidence"] == "config"
    assert "ext:cfg:PAYMENT_API_URL" in new_boundaries
