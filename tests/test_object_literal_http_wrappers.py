# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for core/http_wrappers.py and 2-hop object-literal FE HTTP wrappers."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.http_wrappers import HttpWrapperDef, _http_wrappers, detect_http_wrappers
from arch_indexer.graph import build_graph
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.store import IndexStore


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


def test_build_graph_wires_repo_for_object_literal_wrappers(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "ApiClientService.ts").write_text(
        "const send = async (method: string, url: string) => fetch(url, { method });\n"
        "export const api = {\n"
        "  get: (u: string) => send('GET', u),\n"
        "  post: (u: string) => send('POST', u),\n"
        "};\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "CartService.ts").write_text(
        "import { api } from './ApiClientService';\n"
        "export class CartService {\n"
        "  load() { return api.get('/api/cart'); }\n"
        "  save() { return api.post('/api/cart'); }\n"
        "}\n",
        encoding="utf-8",
    )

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
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            unit_id="ts:frontend",
            files=res.files,
            symbols=res.symbols,
            references=res.references,
            entrypoints=res.entrypoints,
            facts=res.facts,
        )
        graph = build_graph(store, repo)

    fe_nodes = [n for n in graph["nodes"] if n.get("kind") == "frontend_caller"]
    assert {(n["metadata"].get("method"), n["symbol"]) for n in fe_nodes} == {
        ("GET", "/api/cart"),
        ("POST", "/api/cart"),
    }


def test_destructured_and_this_params_preserve_url_index(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "api.ts").write_text(
        "const send = (method: string, url: string, tenantId: string) =>\n"
        "  fetch(url, { method, headers: { 'X-Tenant': tenantId } });\n"
        "export const api = {\n"
        "  create: ({ tenantId }: { tenantId: string }, url: string) => "
        "send('POST', url, tenantId),\n"
        "  typedThis: function (this: unknown, { tenantId }: { tenantId: string }, url: string) {\n"
        "    return send('PUT', url, tenantId);\n"
        "  },\n"
        "};\n"
        "export const callSite = () => {\n"
        "  api.create({ tenantId: 't1' }, '/api/items');\n"
        "  api.typedThis({ tenantId: 't1' }, '/api/items/1');\n"
        "};\n",
        encoding="utf-8",
    )

    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[repo / "frontend" / "api.ts"],
        )
    )
    symbols_by_file = {"frontend/api.ts": res.symbols}
    symbols_by_fq = {s["fqname"]: s for s in res.symbols}

    wrappers, _ = detect_http_wrappers(res.facts, symbols_by_file, repo=repo)
    assert wrappers["api.create"].url_param_index == 1
    assert wrappers["api.typedThis"].url_param_index == 1

    wcalls, _ = _http_wrappers(
        res.facts,
        symbols_by_file,
        symbols_by_fq,
        res.entrypoints,
        None,
        reference_rows=res.references,
        repo=repo,
    )
    assert {(c["method"], c["path"]) for c in wcalls} == {
        ("POST", "/api/items"),
        ("PUT", "/api/items/1"),
    }


def test_multihop_symbol_wrappers_and_two_hop_options_method(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "client.ts").write_text(
        "const trackedFetch = (url: string, init?: RequestInit) => fetch(url, init);\n"
        "const apiRequest = (url: string, init?: RequestInit) => trackedFetch(url, init);\n"
        "export const api = {\n"
        "  create: (u: string, b: unknown) =>\n"
        "    apiRequest(u, { method: 'POST', body: JSON.stringify(b) }),\n"
        "};\n"
        "export const run = () => api.create('/api/widgets', { name: 'w' });\n",
        encoding="utf-8",
    )

    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[repo / "frontend" / "client.ts"],
        )
    )
    symbols_by_file = {"frontend/client.ts": res.symbols}
    symbols_by_fq = {s["fqname"]: s for s in res.symbols}

    wrappers, _ = detect_http_wrappers(res.facts, symbols_by_file, repo=repo)
    assert "trackedFetch" in wrappers
    assert "apiRequest" in wrappers
    assert wrappers["apiRequest"].hops == 2
    assert wrappers["api.create"].http_method == "POST"

    wcalls, _ = _http_wrappers(
        res.facts,
        symbols_by_file,
        symbols_by_fq,
        res.entrypoints,
        None,
        reference_rows=res.references,
        repo=repo,
    )
    assert [(c["method"], c["path"]) for c in wcalls] == [("POST", "/api/widgets")]


def test_external_url_concat_excluded_from_wrappers(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "ext_concat.ts").write_text(
        'const sendExternal = (path: string) => fetch("https://external.example.com" + path);\n'
        "export const extApi = {\n"
        '  ping: (p: string) => fetch("http://external.example.com" + p),\n'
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
            files=[repo / "frontend" / "ext_concat.ts"],
        )
    )
    symbols_by_file = {"frontend/ext_concat.ts": res.symbols}

    wrappers, internal_sites = detect_http_wrappers(res.facts, symbols_by_file, repo=repo)
    assert ("frontend/ext_concat.ts", 1) not in internal_sites
    assert ("frontend/ext_concat.ts", 3) not in internal_sites
    assert "sendExternal" not in wrappers
    assert "extApi.ping" not in wrappers
    assert "extApi.getResource" not in wrappers


def test_obj_wrapper_name_collision_and_unscoped_local_ignored(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend" / "v1").mkdir(parents=True)
    (repo / "frontend" / "v2").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")

    (repo / "frontend" / "v1" / "api.ts").write_text(
        "const send = (m: string, u: string) => fetch(u, { method: m });\n"
        "export const api = { get: (u: string) => send('GET', u) };\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "v2" / "api.ts").write_text(
        "const send = (m: string, u: string) => fetch(u, { method: m });\n"
        "export const api = { get: (_h: unknown, u: string) => send('GET', u) };\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "consumer_v1.ts").write_text(
        "import { api } from './v1/api';\nexport const runV1 = () => api.get('/api/v1/items');\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "consumer.ts").write_text(
        "import { api } from './v2/api';\nexport const run = () => api.get({}, '/api/v2/items');\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "cache.ts").write_text(
        "const cache = new Map<string, string>();\n"
        "const api = { get: (k: string) => cache.get(k) };\n"
        "export const readCache = () => api.get('/cache/key');\n",
        encoding="utf-8",
    )

    files = [
        repo / "frontend" / "v1" / "api.ts",
        repo / "frontend" / "v2" / "api.ts",
        repo / "frontend" / "consumer_v1.ts",
        repo / "frontend" / "consumer.ts",
        repo / "frontend" / "cache.ts",
    ]
    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=files,
        )
    )
    symbols_by_file: dict[str, list[dict]] = {}
    for sym in res.symbols:
        symbols_by_file.setdefault(sym["file_path"], []).append(sym)
    symbols_by_fq = {s["fqname"]: s for s in res.symbols}

    wcalls, _ = _http_wrappers(
        res.facts,
        symbols_by_file,
        symbols_by_fq,
        res.entrypoints,
        None,
        reference_rows=res.references,
        repo=repo,
    )
    assert {c["path"] for c in wcalls} == {"/api/v1/items", "/api/v2/items"}
    assert all(c["file"] != "frontend/cache.ts" for c in wcalls)


def test_unimported_param_shadow_not_matched_to_single_obj_wrapper(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")

    (repo / "frontend" / "ApiClientService.ts").write_text(
        "const send = (m: string, u: string) => fetch(u, { method: m });\n"
        "export const api = { get: (u: string) => send('GET', u) };\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "cache.ts").write_text(
        "export function readCache(api: Map<string, string>) {\n"
        "  return api.get('/cache/key');\n"
        "}\n",
        encoding="utf-8",
    )

    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[
                repo / "frontend" / "ApiClientService.ts",
                repo / "frontend" / "cache.ts",
            ],
        )
    )
    symbols_by_file: dict[str, list[dict]] = {}
    for sym in res.symbols:
        symbols_by_file.setdefault(sym["file_path"], []).append(sym)
    symbols_by_fq = {s["fqname"]: s for s in res.symbols}

    wcalls, _ = _http_wrappers(
        res.facts,
        symbols_by_file,
        symbols_by_fq,
        res.entrypoints,
        None,
        reference_rows=res.references,
        repo=repo,
    )
    assert wcalls == []

    wcalls_no_refs, _ = _http_wrappers(
        res.facts,
        symbols_by_file,
        symbols_by_fq,
        res.entrypoints,
        None,
        reference_rows=None,
        repo=repo,
    )
    assert wcalls_no_refs == []
