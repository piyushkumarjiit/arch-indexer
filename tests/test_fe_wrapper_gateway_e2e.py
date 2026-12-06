# SPDX-License-Identifier: FSL-1.1-ALv2
"""End-to-end tests for const URLs, object-literal FE wrappers, and gateway prefixes in graph.py."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.graph import build_graph
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.infra_scanner import InfraScanner
from arch_indexer.plugins.java_plugin import JavaPlugin
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.store import IndexStore


def _build_fe_gw_be_graph(
    tmp_path: Path,
    *,
    fe_files: dict[str, str],
    infra_files: dict[str, str],
    java_unit_name: str,
    java_files: dict[str, str],
    extra_unresolved_refs: list[dict] | None = None,
) -> dict:
    repo = tmp_path / "repo"
    for rel, content in {**fe_files, **infra_files, **java_files}.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    ts_res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[repo / rel for rel in fe_files],
        )
    )
    java_res = JavaPlugin().index_unit_tier2(
        IndexUnit(
            unit_id=f"java:{java_unit_name}",
            name=java_unit_name,
            language="java",
            root_dir=repo,
            files=[repo / rel for rel in java_files],
        )
    )
    scanner = InfraScanner()
    infra_units = scanner.detect(repo)
    assert infra_units, "Expected InfraScanner to detect gateway/config files"

    with IndexStore(tmp_path / "index.db") as store:
        for uid, res in [("ts:frontend", ts_res), (f"java:{java_unit_name}", java_res)]:
            store.insert_unit_data(
                unit_id=uid,
                files=res.files,
                symbols=res.symbols,
                references=res.references,
                entrypoints=res.entrypoints,
                facts=res.facts,
            )
        for iu in infra_units:
            ires = scanner.index_unit_tier2(iu)
            store.insert_unit_data(
                unit_id=iu.unit_id,
                files=ires.files,
                infra_artifacts=ires.infra_artifacts,
            )
        if extra_unresolved_refs:
            store.insert_unresolved_refs(extra_unresolved_refs)
            store.conn.commit()
        return build_graph(store, repo)


def test_fe_wrapper_const_url_gateway_strip_prefix_2_e2e(tmp_path: Path) -> None:
    graph = _build_fe_gw_be_graph(
        tmp_path,
        fe_files={
            "frontend/package.json": '{"name": "fe"}\n',
            "frontend/ApiClientService.ts": (
                "const sendRequest = async (method: string, url: string, body?: unknown) => {\n"
                "  return await fetch(url, {\n"
                "    method,\n"
                "    body: body ? JSON.stringify(body) : undefined,\n"
                "  });\n"
                "};\n"
                "\n"
                "export const apiClient = {\n"
                "  get: (u: string) => sendRequest('GET', u),\n"
                "  post: (u: string, b: unknown) => sendRequest('POST', u, b),\n"
                "};\n"
            ),
            "frontend/CartService.ts": (
                "import { apiClient } from './ApiClientService';\n"
                "\n"
                "const CART_URL = '/api/cart/items';\n"
                "\n"
                "export class CartService {\n"
                "  async addItem(item: unknown) {\n"
                "    return apiClient.post(CART_URL, item);\n"
                "  }\n"
                "}\n"
            ),
        },
        infra_files={
            "gateway/src/main/resources/application.yml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: cart-route\n"
                "          uri: lb://cart-service\n"
                "          predicates:\n"
                "            - Path=/api/cart/**\n"
                "          filters:\n"
                "            - StripPrefix=2\n"
            ),
        },
        java_unit_name="cart-service",
        java_files={
            "cart-service/src/main/java/com/acme/CartController.java": (
                "package com.acme;\n"
                "\n"
                "import org.springframework.web.bind.annotation.PostMapping;\n"
                "import org.springframework.web.bind.annotation.RestController;\n"
                "\n"
                "@RestController\n"
                "public class CartController {\n"
                '    @PostMapping("/items")\n'
                "    public void addItem() {}\n"
                "}\n"
            ),
        },
        extra_unresolved_refs=[
            {
                "file_path": "frontend/ApiClientService.ts",
                "line": 2,
                "col": 16,
                "raw_symbol": "lib.lib.dom.d.ts.fetch",
                "language": "typescript",
                "reason": "scip",
            }
        ],
    )

    fe_nodes = [n for n in graph["nodes"] if n.get("kind") == "frontend_caller"]
    assert len(fe_nodes) == 1
    assert fe_nodes[0]["metadata"]["method"] == "POST"
    assert fe_nodes[0]["metadata"]["route"] == "/api/cart/items"

    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    assert any(
        e["source"] == fe_nodes[0]["id"]
        and e["target"] == "ep:POST:/items"
        and e.get("confidence") == "gateway"
        for e in http_edges
    )

    ext_http_nodes = [n for n in graph["nodes"] if n.get("id") == "ext:http"]
    ext_http_edges = [e for e in graph["edges"] if e.get("target") == "ext:http"]
    assert ext_http_nodes == []
    assert ext_http_edges == []


def test_fe_wrapper_bff_strip_prefix_1_and_context_path_e2e(tmp_path: Path) -> None:
    graph = _build_fe_gw_be_graph(
        tmp_path,
        fe_files={
            "frontend/package.json": '{"name": "fe"}\n',
            "frontend/ApiClientService.ts": (
                "const sendRequest = async (method: string, url: string, body?: unknown) => {\n"
                "  return await fetch(url, {\n"
                "    method,\n"
                "    body: body ? JSON.stringify(body) : undefined,\n"
                "  });\n"
                "};\n"
                "\n"
                "export const apiClient = {\n"
                "  post: (u: string, b: unknown) => sendRequest('POST', u, b),\n"
                "};\n"
            ),
            "frontend/CartService.ts": (
                "import { apiClient } from './ApiClientService';\n"
                "\n"
                "const CART_ITEMS_URL = '/api/cart/storefront/cart/items';\n"
                "\n"
                "export class CartService {\n"
                "  async addItem(item: unknown) {\n"
                "    return apiClient.post(CART_ITEMS_URL, item);\n"
                "  }\n"
                "}\n"
            ),
        },
        infra_files={
            "storefront-bff/src/main/resources/application.yaml": (
                "spring:\n"
                "  cloud:\n"
                "    gateway:\n"
                "      routes:\n"
                "        - id: cart-route\n"
                "          uri: lb://cart\n"
                "          predicates:\n"
                "            - Path=/api/**\n"
                "          filters:\n"
                "            - StripPrefix=1\n"
            ),
            "cart/src/main/resources/application.properties": (
                "server.servlet.context-path=/cart\n"
            ),
        },
        java_unit_name="cart",
        java_files={
            "cart/src/main/java/com/acme/CartController.java": (
                "package com.acme;\n"
                "\n"
                "import org.springframework.web.bind.annotation.PostMapping;\n"
                "import org.springframework.web.bind.annotation.RestController;\n"
                "\n"
                "@RestController\n"
                "public class CartController {\n"
                '    @PostMapping("/storefront/cart/items")\n'
                "    public void addItem() {}\n"
                "}\n"
            ),
        },
    )

    fe_nodes = [n for n in graph["nodes"] if n.get("kind") == "frontend_caller"]
    assert len(fe_nodes) == 1
    assert fe_nodes[0]["metadata"]["method"] == "POST"
    assert fe_nodes[0]["metadata"]["route"] == "/api/cart/storefront/cart/items"

    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    assert any(
        e["source"] == fe_nodes[0]["id"]
        and e["target"] == "ep:POST:/storefront/cart/items"
        and e.get("confidence") == "gateway"
        for e in http_edges
    )

    ext_http_nodes = [n for n in graph["nodes"] if n.get("id") == "ext:http"]
    ext_http_edges = [e for e in graph["edges"] if e.get("target") == "ext:http"]
    assert ext_http_nodes == []
    assert ext_http_edges == []


def test_external_absolute_url_wrapper_not_suppressed_e2e(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "ext.ts").write_text(
        "export function sendExternal(path: string) {\n"
        "  return fetch(`https://external.example.com${path}`);\n"
        "}\n"
        "export const extApi = {\n"
        "  getResource: (p: string) => sendExternal(p),\n"
        "};\n",
        encoding="utf-8",
    )

    ts_res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[repo / "frontend" / "ext.ts"],
        )
    )
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            unit_id="ts:frontend",
            files=ts_res.files,
            symbols=ts_res.symbols,
            references=ts_res.references,
            entrypoints=ts_res.entrypoints,
            facts=ts_res.facts,
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "frontend/ext.ts",
                    "line": 2,
                    "col": 10,
                    "raw_symbol": "lib.lib.dom.d.ts.fetch",
                    "language": "typescript",
                    "reason": "scip",
                }
            ]
        )
        store.conn.commit()
        graph = build_graph(store, repo)

    assert any(
        e.get("target") == "ext:host:external.example.com" and e.get("kind") == "http_request"
        for e in graph["edges"]
    ), "External absolute URL wrapper call must not be suppressed"


def test_include_tests_wrapper_suppresses_internal_fetch_site_e2e(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "ApiClient.test.ts").write_text(
        "const sendTestRequest = async (url: string) => {\n"
        "  return await fetch(url);\n"
        "};\n"
        "export function runTestCall() {\n"
        "  return sendTestRequest('/api/cart/items');\n"
        "}\n",
        encoding="utf-8",
    )

    ts_res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[repo / "frontend" / "ApiClient.test.ts"],
        )
    )
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            unit_id="ts:frontend",
            files=ts_res.files,
            symbols=ts_res.symbols,
            references=ts_res.references,
            entrypoints=ts_res.entrypoints,
            facts=ts_res.facts,
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "frontend/ApiClient.test.ts",
                    "line": 2,
                    "col": 16,
                    "raw_symbol": "lib.lib.dom.d.ts.fetch",
                    "language": "typescript",
                    "reason": "scip",
                }
            ]
        )
        store.conn.commit()
        graph = build_graph(store, repo, include_tests=True)

    fe_nodes = [n for n in graph["nodes"] if n.get("kind") == "frontend_caller"]
    assert len(fe_nodes) == 1
    assert fe_nodes[0]["metadata"]["route"] == "/api/cart/items"

    ext_http_nodes = [n for n in graph["nodes"] if n.get("id") == "ext:http"]
    ext_http_edges = [e for e in graph["edges"] if e.get("target") == "ext:http"]
    assert ext_http_nodes == []
    assert ext_http_edges == []


def test_custom_npm_http_api_boundary_rule_wrapper_suppresses_internal_site_e2e(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / ".arch-indexer.toml").write_text(
        '[boundaries."custom-http-lib"]\n'
        'boundary = "sink"\n'
        'kind = "http_api"\n'
        'canonical = "http"\n'
        'label = "Custom HTTP"\n'
        'ecosystems = ["npm"]\n',
        encoding="utf-8",
    )
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "ApiClient.ts").write_text(
        "import { customClient } from 'custom-http-lib';\n"
        "\n"
        "export const sendCustom = (url: string, body: unknown) => {\n"
        "  return customClient.post(url, body);\n"
        "};\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "CartService.ts").write_text(
        "import { sendCustom } from './ApiClient';\n"
        "\n"
        "export function addCartItem(item: unknown) {\n"
        "  return sendCustom('/api/cart/items', item);\n"
        "}\n",
        encoding="utf-8",
    )

    ts_res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[
                repo / "frontend" / "ApiClient.ts",
                repo / "frontend" / "CartService.ts",
            ],
        )
    )
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            unit_id="ts:frontend",
            files=ts_res.files,
            symbols=ts_res.symbols,
            references=ts_res.references,
            entrypoints=ts_res.entrypoints,
            facts=ts_res.facts,
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "frontend/ApiClient.ts",
                    "line": 4,
                    "col": 10,
                    "raw_symbol": "custom-http-lib.customClient.post",
                    "language": "typescript",
                    "reason": "scip",
                }
            ]
        )
        store.conn.commit()
        graph = build_graph(store, repo)

    fe_nodes = [n for n in graph["nodes"] if n.get("kind") == "frontend_caller"]
    assert len(fe_nodes) == 1
    assert fe_nodes[0]["metadata"]["route"] == "/api/cart/items"

    ext_http_nodes = [n for n in graph["nodes"] if n.get("id") == "ext:http"]
    ext_http_edges = [e for e in graph["edges"] if e.get("target") == "ext:http"]
    assert ext_http_nodes == []
    assert ext_http_edges == []
