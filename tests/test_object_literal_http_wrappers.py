# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for core/http_wrappers.py and 2-hop object-literal FE HTTP wrappers."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.http_wrappers import HttpWrapperDef, _http_wrappers, detect_http_wrappers
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def test_object_literal_two_hop_http_wrapper_and_internal_site(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")

    api_src = (
        "const send = async (method: string, url: string, body?: unknown) => {\n"
        "  return await fetch(url, { method, body: body ? JSON.stringify(body) : undefined });\n"
        "};\n"
        "\n"
        "export const api = {\n"
        "  get: (u: string) => send('GET', u),\n"
        "  post: (u: string, b: unknown) => send('POST', u, b),\n"
        "};\n"
    )
    cart_src = (
        "import { api } from './ApiClientService';\n"
        "\n"
        "export class CartService {\n"
        "  async loadCart() {\n"
        "    return api.get('/api/storefront/cart');\n"
        "  }\n"
        "  async addItem(item: unknown) {\n"
        "    return api.post('/api/storefront/cart/items', item);\n"
        "  }\n"
        "}\n"
    )
    (repo / "frontend" / "ApiClientService.ts").write_text(api_src, encoding="utf-8")
    (repo / "frontend" / "CartService.ts").write_text(cart_src, encoding="utf-8")

    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[
                repo / "frontend" / "ApiClientService.ts",
                repo / "frontend" / "CartService.ts",
            ],
        )
    )

    symbols_by_file: dict[str, list[dict]] = {}
    for sym in res.symbols:
        symbols_by_file.setdefault(sym["file_path"], []).append(sym)
    symbols_by_fq = {s["fqname"]: s for s in res.symbols}

    wrappers, internal_sites = detect_http_wrappers(res.facts, symbols_by_file, repo=repo)

    expected_fetch_site = ("frontend/ApiClientService.ts", 2)
    assert expected_fetch_site in internal_sites

    assert "api.get" in wrappers
    assert wrappers["api.get"] == HttpWrapperDef(
        wrapper_name="api.get",
        file_path="frontend/ApiClientService.ts",
        http_method="GET",
        url_param_index=0,
        hops=2,
        underlying_fetch_site=expected_fetch_site,
    )
    assert "api.post" in wrappers
    assert wrappers["api.post"] == HttpWrapperDef(
        wrapper_name="api.post",
        file_path="frontend/ApiClientService.ts",
        http_method="POST",
        url_param_index=0,
        hops=2,
        underlying_fetch_site=expected_fetch_site,
    )

    wcalls, wedges = _http_wrappers(
        res.facts,
        symbols_by_file,
        symbols_by_fq,
        res.entrypoints,
        None,
        reference_rows=res.references,
        repo=repo,
    )
    by_path = {c["path"]: c for c in wcalls}
    assert sorted(by_path) == ["/api/storefront/cart", "/api/storefront/cart/items"]
    assert by_path["/api/storefront/cart"]["method"] == "GET"
    assert by_path["/api/storefront/cart/items"]["method"] == "POST"
    assert len(wedges) == 2
    assert {e["caller_fqname"] for e in wedges} == {
        "frontend.CartService.CartService.loadCart",
        "frontend.CartService.CartService.addItem",
    }


def test_external_absolute_url_wrapper_not_suppressed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "ext.ts").write_text(
        "const sendExternal = (path: string) =>\n"
        "  fetch(`https://external.example.com${path}`);\n"
        "\n"
        "export const extApi = {\n"
        '  ping: () => fetch("https://external.example.com/health"),\n'
        "  getResource: (p: string) => sendExternal(p),\n"
        "};\n",
        encoding="utf-8",
    )

    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[repo / "frontend" / "ext.ts"],
        )
    )
    symbols_by_file = {"frontend/ext.ts": res.symbols}

    wrappers, internal_sites = detect_http_wrappers(res.facts, symbols_by_file, repo=repo)
    assert ("frontend/ext.ts", 2) not in internal_sites
    assert ("frontend/ext.ts", 5) not in internal_sites
    assert "extApi.ping" not in wrappers
    assert "extApi.getResource" not in wrappers
