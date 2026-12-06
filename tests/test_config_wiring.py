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


def test_secret_keys_are_excluded_from_config_sinks(tmp_path: Path) -> None:
    tp = "src/main/java/com/acme/TokenClient.java"
    vp = "src/main/java/com/acme/VaultLocalClient.java"
    graph = _build(
        tmp_path,
        "secret-keys",
        {
            "src/main/resources/application.properties": (
                "infra",
                "acme.api.token=supersecret\n"
                "acme.vault.api-key=vaultkey\n"
                "acme.vault.url=http://localhost:8200\n",
            ),
            tp: (
                "java",
                "package com.acme;\n"
                "public class TokenClient {\n"
                '    @Value("${acme.api.token}")\n'
                "    private String apiToken;\n"
                "    public void call() { http.send(); }\n"
                "}\n",
            ),
            vp: (
                "java",
                "package com.acme;\n"
                "public class VaultLocalClient {\n"
                '    @Value("${acme.vault.api-key}")\n'
                "    private String apiKey;\n"
                '    @Value("${acme.vault.url}")\n'
                "    private String vaultUrl;\n"
                "    public void read() { http.send(); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.TokenClient", "class", tp, 2, 6),
            ("com.acme.TokenClient.call", "method", tp, 5, 5),
            ("com.acme.VaultLocalClient", "class", vp, 2, 8),
            ("com.acme.VaultLocalClient.read", "method", vp, 7, 7),
        ],
        [
            (tp, 5, "java.net.http.HttpClient.send"),
            (vp, 7, "java.net.http.HttpClient.send"),
        ],
    )
    token_edges = [
        e for e in graph["edges"] if e["source"] == "sym:com.acme.TokenClient.call"
    ]
    vault_edges = [
        e for e in graph["edges"] if e["source"] == "sym:com.acme.VaultLocalClient.read"
    ]
    assert any(e["target"] == "ext:http" for e in token_edges)
    assert all(e["target"] != "ext:cfg:acme.api.token" for e in token_edges)
    assert any(e["target"] == "ext:cfg:acme.vault.url" for e in vault_edges)
    assert all(e["target"] != "ext:cfg:acme.vault.api-key" for e in vault_edges)


def test_config_properties_getter_disambiguates_multi_property_bean(tmp_path: Path) -> None:
    sc = "src/main/java/com/acme/ServiceUrlConfig.java"
    pc = "src/main/java/com/acme/PaymentClient.java"
    graph = _build(
        tmp_path,
        "bean-getter",
        {
            "src/main/resources/application.properties": (
                "infra",
                "service.urls.cart=http://cart-api:8080\n"
                "service.urls.payment=http://payment-api:8080\n",
            ),
            sc: (
                "java",
                "package com.acme;\n"
                '@ConfigurationProperties(prefix = "service.urls")\n'
                "public class ServiceUrlConfig {\n"
                "    private String cart;\n"
                "    private String payment;\n"
                "    public String getCart() { return cart; }\n"
                "    public String getPayment() { return payment; }\n"
                "}\n",
            ),
            pc: (
                "java",
                "package com.acme;\n"
                "public class PaymentClient {\n"
                "    private final ServiceUrlConfig urls;\n"
                "    public PaymentClient(ServiceUrlConfig urls) { this.urls = urls; }\n"
                "    public void pay() { http.send(urls.getPayment()); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.ServiceUrlConfig", "class", sc, 3, 8),
            ("com.acme.PaymentClient", "class", pc, 2, 6),
            ("com.acme.PaymentClient.pay", "method", pc, 5, 5),
        ],
        [(pc, 5, "java.net.http.HttpClient.send")],
    )
    edges = [e for e in graph["edges"] if e["source"] == "sym:com.acme.PaymentClient.pay"]
    assert any(e["target"] == "ext:cfg:service.urls.payment" for e in edges)
    assert all(e["target"] != "ext:cfg:service.urls.cart" for e in edges)


def test_env_hosts_prefers_sidecar_over_later_localhost_override(tmp_path: Path) -> None:
    # 1-hop bean so the P2-04b config table (not the P2-04a same-file @Value split) resolves it.
    vp = "src/main/java/com/acme/VaultProperties.java"
    vc = "src/main/java/com/acme/VaultClient.java"
    graph = _build(
        tmp_path,
        "env-override",
        {
            "compose.yaml": (
                "infra",
                "services:\n"
                "  app:\n"
                "    build: .\n"
                "    environment:\n"
                "      ACME_VAULT_ADDR: http://vault:8200\n"
                "  dev-worker:\n"
                "    build: .\n"
                "    environment:\n"
                "      ACME_VAULT_ADDR: http://localhost:8200\n"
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
                "    public void read() { http.send(); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.VaultProperties", "class", vp, 3, 6),
            ("com.acme.VaultProperties.getAddress", "method", vp, 5, 5),
            ("com.acme.VaultClient", "class", vc, 2, 6),
            ("com.acme.VaultClient.read", "method", vc, 5, 5),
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
    edges = [e for e in graph["edges"] if e["source"] == "sym:com.acme.VaultClient.read"]
    assert any(e["target"] == "svc:vault" and e["confidence"] == "config" for e in edges)


def test_module_level_env_var_wires_inside_class_method(tmp_path: Path) -> None:
    src = tmp_path / "client.py"
    src.write_text(
        "import os\nimport requests\n\n"
        'PAYMENT_API_URL = os.getenv("PAYMENT_API_URL")\n\n'
        "class PaymentClient:\n"
        "    def pay(self):\n"
        "        return requests.get(PAYMENT_API_URL)\n",
        encoding="utf-8",
    )
    remaining, sidecar_edges, new_boundaries = resolve_config_wired_sinks(
        [
            {
                "source_fqname": "client.PaymentClient.pay",
                "target": "ext:http",
                "canonical": "http",
                "token": "requests.get",
                "boundary_kind": "http_api",
                "file": "client.py",
                "line": 8,
            }
        ],
        {
            "client.py": [
                {
                    "fqname": "client.PaymentClient",
                    "name": "PaymentClient",
                    "kind": "class",
                    "file_path": "client.py",
                    "start_line": 6,
                    "end_line": 8,
                },
                {
                    "fqname": "client.PaymentClient.pay",
                    "name": "pay",
                    "kind": "method",
                    "file_path": "client.py",
                    "start_line": 7,
                    "end_line": 8,
                },
            ]
        },
        [],
        repo=tmp_path,
        sidecars_by_host={},
    )
    assert sidecar_edges == []
    assert remaining[0]["target"] == "ext:cfg:PAYMENT_API_URL"
    assert "ext:cfg:PAYMENT_API_URL" in new_boundaries


def test_single_client_prefers_directly_referenced_value_over_lexicographic_first(
    tmp_path: Path,
) -> None:
    oc = "src/main/java/com/acme/OrderClient.java"
    graph = _build(
        tmp_path,
        "single-client-multi-value",
        {
            oc: (
                "java",
                "package com.acme;\n"
                "public class OrderClient {\n"
                '    @Value("${billing.api.url}")\n'
                "    private String billingUrl;\n"
                '    @Value("${shipping.api.url}")\n'
                "    private String shippingUrl;\n"
                "    public void ship() { http.send(shippingUrl); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.OrderClient", "class", oc, 2, 8),
            ("com.acme.OrderClient.ship", "method", oc, 7, 7),
        ],
        [(oc, 7, "java.net.http.HttpClient.send")],
    )
    edges = [e for e in graph["edges"] if e["source"] == "sym:com.acme.OrderClient.ship"]
    assert any(e["target"] == "ext:cfg:shipping.api.url" for e in edges)
    assert all(e["target"] != "ext:cfg:billing.api.url" for e in edges)


def test_url_hinted_secret_key_value_does_not_bypass_filter(tmp_path: Path) -> None:
    tp = "src/main/java/com/acme/VaultAuthClient.java"
    graph = _build(
        tmp_path,
        "url-hint-secret",
        {
            "src/main/resources/application.properties": (
                "infra",
                "vault.host.password=supersecret\n",
            ),
            tp: (
                "java",
                "package com.acme;\n"
                "public class VaultAuthClient {\n"
                '    @Value("${vault.host.password}")\n'
                "    private String password;\n"
                "    public void login() { http.send(); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.VaultAuthClient", "class", tp, 2, 6),
            ("com.acme.VaultAuthClient.login", "method", tp, 5, 5),
        ],
        [(tp, 5, "java.net.http.HttpClient.send")],
    )
    edges = [e for e in graph["edges"] if e["source"] == "sym:com.acme.VaultAuthClient.login"]
    assert any(e["target"] == "ext:http" for e in edges)
    assert all(e["target"] != "ext:cfg:vault.host.password" for e in edges)


def test_config_properties_camelcase_key_discovers_bean(tmp_path: Path) -> None:
    vp = "src/main/java/com/acme/VaultProperties.java"
    vc = "src/main/java/com/acme/VaultClient.java"
    graph = _build(
        tmp_path,
        "camelcase-bean",
        {
            "src/main/resources/application.properties": (
                "infra",
                "acme.vault.baseUrl=http://vault-api:8200\n",
            ),
            vp: (
                "java",
                "package com.acme;\n"
                '@ConfigurationProperties(prefix = "acme.vault")\n'
                "public class VaultProperties {\n"
                "    private String baseUrl;\n"
                "    public String getBaseUrl() { return baseUrl; }\n"
                "}\n",
            ),
            vc: (
                "java",
                "package com.acme;\n"
                "public class VaultClient {\n"
                "    private final VaultProperties props;\n"
                "    public VaultClient(VaultProperties props) { this.props = props; }\n"
                "    public void read() { http.send(props.getBaseUrl()); }\n"
                "}\n",
            ),
        },
        [
            ("com.acme.VaultProperties", "class", vp, 3, 6),
            ("com.acme.VaultClient", "class", vc, 2, 6),
            ("com.acme.VaultClient.read", "method", vc, 5, 5),
        ],
        [(vc, 5, "java.net.http.HttpClient.send")],
    )
    edges = [e for e in graph["edges"] if e["source"] == "sym:com.acme.VaultClient.read"]
    assert any(e["target"] == "ext:cfg:acme.vault.baseUrl" for e in edges)
    assert all(e["target"] != "ext:http" for e in edges)
