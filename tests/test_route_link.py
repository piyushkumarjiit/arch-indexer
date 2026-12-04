# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for frontend->backend route linking and HTTP wrapper expansion (spec §6.1)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.graph import _http_wrappers, build_graph, load_graph
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.route_link import link_calls, normalise_route, score
from arch_indexer.store import IndexStore


def test_normalise_route_handles_params_schemes_and_queries() -> None:
    assert normalise_route("https://api.example.com/api/v1/users/${id}?include=roles") == [
        "api",
        "v1",
        "users",
        "*",
    ]
    assert normalise_route("/api/orders/:orderId/items/{itemId}") == [
        "api",
        "orders",
        "*",
        "items",
        "*",
    ]
    assert normalise_route("/items/<int:id>") == ["items", "*"]


def test_score_ports_floorplan_semantics() -> None:
    s_exact = score(["api", "orders"], ["api", "orders"])
    s_prefixed = score(["orders"], ["api", "store", "orders"])
    assert s_exact is not None and s_prefixed is not None
    assert s_exact["s"] > s_prefixed["s"]
    assert s_prefixed["prefix"] == "api/store"
    assert score(["orders"], ["products"]) is None


def test_learned_base_prefix_resolves_short_calls_and_ties_emit_nothing() -> None:
    entries = [
        {
            "id": "ep:GET:/api/store/items",
            "file": "be/store.ts",
            "method": "GET",
            "path": "/api/store/items",
        },
        {
            "id": "ep:GET:/api/store/orders",
            "file": "be/store.ts",
            "method": "GET",
            "path": "/api/store/orders",
        },
        {
            "id": "ep:GET:/api/admin/orders",
            "file": "be/admin.ts",
            "method": "GET",
            "path": "/api/admin/orders",
        },
        {"id": "ep:GET:/api/v1/dup", "file": "be/a.ts", "method": "GET", "path": "/api/v1/dup"},
        {"id": "ep:GET:/api/v2/dup", "file": "be/b.ts", "method": "GET", "path": "/api/v2/dup"},
    ]
    calls = [
        # Calling /items matches only be/store.ts /api/store/items, teaching prefix "api/store".
        {
            "source_id": "fe:1",
            "file": "fe/storeClient.ts",
            "line": 5,
            "method": "GET",
            "path": "/items",
        },
        # Short call uses learned "api/store" prefix
        {
            "source_id": "fe:2",
            "file": "fe/storeClient.ts",
            "line": 9,
            "method": "GET",
            "path": "/orders",
        },
        # Separate file with an unresolvable tie must emit NO edge
        {"source_id": "fe:3", "file": "fe/other.ts", "line": 4, "method": "GET", "path": "/dup"},
    ]
    edges = link_calls(calls, entries)
    by_src = {e["source"]: e for e in edges}
    assert by_src["fe:1"]["target"] == "ep:GET:/api/store/items"
    assert by_src["fe:1"]["confidence"] == "heuristic"
    assert by_src["fe:2"]["target"] == "ep:GET:/api/store/orders"
    assert by_src["fe:2"]["confidence"] == "heuristic"
    assert "fe:3" not in by_src


def test_http_wrapper_links_to_backend_endpoint(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "backend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "http.ts").write_text(
        "export async function trackedFetch(input: string, init?: RequestInit) {\n"
        "  return fetch(input, init);\n"
        "}\n"
        "export async function apiRequest(path: string, init?: RequestInit) {\n"
        "  return trackedFetch(path, init);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "api.ts").write_text(
        'import { apiRequest } from "./http";\n'
        "export function getItem(id: string) {\n"
        "  return apiRequest(`/api/v1/x/${id}`);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "backend" / "routes.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        '@app.get("/api/v1/x/{id}")\n'
        "def get_item(id: str):\n"
        "    return {'id': id}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)
    graph = load_graph(repo / "docs" / "graph.json")
    http_edges = [
        e
        for e in graph["edges"]
        if e["kind"] == "http_request" and e["target"] == "ep:GET:/api/v1/x/{id}"
    ]
    assert http_edges
    assert any(e["source"].startswith("fe:") for e in http_edges)


def _fe_nodes(graph: dict, *, heuristic_only: bool = True) -> list[dict]:
    return [
        n
        for n in graph["nodes"]
        if n.get("kind") == "frontend_caller"
        and (not heuristic_only or n.get("confidence") == "heuristic")
    ]


def test_http_wrapper_cross_language_and_non_url_suppression(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "backend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "http.ts").write_text(
        "export function get(url: string) { return fetch(url); }\n"
        "export function put(url: string) { return fetch(url); }\n"
        "export function append(url: string) { return fetch(url); }\n"
        "export function of(url: string) { return fetch(url); }\n"
        "export function checkStrings() {\n"
        '  get("ACP / AGENTIC CONTENT PLATFORM");\n'
        '  get("<< /Type /Font >>");\n'
        '  get("application/json");\n'
        "  window.location.assign('/admin');\n"
        "  window.location.assign(`${window.location.origin}/`);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "vite.config.ts").write_text(
        "import { get } from './http';\nexport default { base: get('/vite/only') };\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "eslint.config.cjs").write_text(
        "const { get } = require('./http');\nmodule.exports = get('/eslint/only');\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "client.mjs").write_text(
        "export function mjsGet(url) { return fetch(url); }\n"
        "export function pingHealth() { return mjsGet('/api/v1/health'); }\n",
        encoding="utf-8",
    )
    (repo / "backend" / "Filter.java").write_text(
        "import java.util.List;\nimport java.util.Map;\n"
        "public class Filter {\n"
        "  public void run(StringBuilder sb, Map<String, String> m) {\n"
        '    sb.append("</td></tr>");\n'
        '    m.put("a/b", "v");\n'
        '    List.of("/api/v1/setup/reset");\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(tmp_path / "c")])
    assert rc in (0, 2)
    fe = _fe_nodes(load_graph(repo / "docs" / "graph.json"))
    assert [n["symbol"] for n in fe] == ["/api/v1/health"]
    assert fe[0]["file"] == "frontend/client.mjs"


def test_http_wrapper_same_line_chain_and_unrelated_receiver(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "http.ts").write_text(
        "import { get } from 'idb-keyval';\n"
        "export function apiRequest(url: string) { return fetch(url); }\n"
        "export class ApiClient {\n  get(url: string) { return fetch(url); }\n}\n"
        "export function readKey() { return get('/cache/key'); }\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "app.ts").write_text(
        "import { apiRequest, ApiClient } from './http';\n"
        "declare const cache: { get(k: string): void };\n"
        "declare function navigate(p: string): void;\n"
        "export function logout() {\n"
        "  return apiRequest('/api/logout').then(() => navigate('/login'));\n"
        "}\n"
        "export function readCache() {\n"
        "  const c = new ApiClient();\n"
        "  void c;\n"
        "  return cache.get('/api/users');\n"
        "}\n",
        encoding="utf-8",
    )
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(tmp_path / "c")])
    assert rc in (0, 2)
    fe_paths = [n["symbol"] for n in _fe_nodes(load_graph(repo / "docs" / "graph.json"))]
    assert fe_paths == ["/api/logout"]


def test_http_wrapper_scip_instance_alias_non_ascii_and_multiline(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    http_src = (
        "export class ApiClient {\n"
        "  request(url: string) { return fetch(url); }\n"
        "  get<T>(url: string) { return fetch(url); }\n"
        "}\n"
        "export function apiRequest(url: string) { return fetch(url); }\n"
    )
    app_src = (
        "import { ApiClient, apiRequest as req } from './http';\n"
        "declare const apiClient: ApiClient;\n"
        "declare const other: { get(p: string): void };\n"
        "declare function toast(msg: string): void;\n"
        "export function run() {\n"
        "  toast('✓'); req('/api/x');\n"
        "  apiClient\n"
        "    .get<string[]>('/api/users');\n"
        "  apiClient.get('/api/a')\n"
        "    .then(() => other.get('/b'));\n"
        "  return apiClient.request('/api/instance');\n"
        "}\n"
    )
    (repo / "frontend" / "http.ts").write_text(http_src, encoding="utf-8")
    (repo / "frontend" / "app.ts").write_text(app_src, encoding="utf-8")

    plugin = TypeScriptPlugin()
    res = plugin.index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[repo / "frontend" / "http.ts", repo / "frontend" / "app.ts"],
        ),
    )
    # Simulate SCIP-anchored call refs for `apiClient.get` (L8) and `apiClient.request` (L11).
    refs = list(res.references)
    line8 = app_src.splitlines()[7]
    line11 = app_src.splitlines()[10]
    refs.append(
        {
            "symbol_fqname": "frontend.http.ApiClient.get",
            "file_path": "frontend/app.ts",
            "line": 8,
            "col": line8.index("get"),
            "ref_kind": "call",
        }
    )
    refs.append(
        {
            "symbol_fqname": "frontend.http.ApiClient.request",
            "file_path": "frontend/app.ts",
            "line": 11,
            "col": line11.index("request"),
            "ref_kind": "call",
        }
    )
    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            unit_id="ts:frontend",
            files=res.files,
            symbols=res.symbols,
            references=refs,
            entrypoints=res.entrypoints,
            facts=res.facts,
        )
        graph = build_graph(store, repo)
    fe_paths = sorted(n["symbol"] for n in _fe_nodes(graph))
    assert fe_paths == ["/api/a", "/api/instance", "/api/users", "/api/x"]


def test_http_wrapper_config_object_url_scanner(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    src = (
        "declare const BASE_URL: string;\n"
        "declare function buildUrl(b: string, p: string): string;\n"
        "export function tplWrapper(path: string, method: string) {\n"
        "  return axios({ url: `${BASE_URL}${path}`, method });\n"
        "}\n"
        "export function callWrapper(path: string, headers: object) {\n"
        "  return axios.request({ url: buildUrl(BASE_URL, path), headers });\n"
        "}\n"
        "export function shorthandWrapper(url: string, method: string) {\n"
        "  return axios({ url, method });\n"
        "}\n"
        "export function nestedIgnored(notAUrl: string, body: object) {\n"
        "  return axios({ headers: { url: notAUrl }, data: body });\n"
        "}\n"
        "export function requestConfig(config: object) {\n"
        "  return axios(config);\n"
        "}\n"
        "export function saveSetting(value: string) {\n"
        "  return requestConfig({ url: '/api/settings', data: value });\n"
        "}\n"
        "export function useAll() {\n"
        "  tplWrapper('/api/tpl', 'GET');\n"
        "  callWrapper('/api/call', {});\n"
        "  shorthandWrapper('/api/short', 'POST');\n"
        "  nestedIgnored('/api/nested-ignored', {});\n"
        "  saveSetting('/home/user/report.csv');\n"
        "}\n"
    )
    (repo / "frontend" / "client.ts").write_text(src, encoding="utf-8")
    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id="ts:frontend",
            name="frontend",
            language="typescript",
            root_dir=repo,
            files=[repo / "frontend" / "client.ts"],
        ),
    )
    symbols_by_fq = {s["fqname"]: s for s in res.symbols}
    wcalls, _ = _http_wrappers(
        res.facts,
        {"frontend/client.ts": res.symbols},
        symbols_by_fq,
        [],
        None,
        reference_rows=res.references,
    )
    assert sorted(w["path"] for w in wcalls) == ["/api/call", "/api/short", "/api/tpl"]


def test_normalise_route_preserves_segment_with_query_ternary_suffix() -> None:
    assert normalise_route("/api/v1/jobs${status ? '?status=...' : ''}") == [
        "api",
        "v1",
        "jobs",
    ]
    assert normalise_route(
        "/api/v1/admin/capabilities/runtime${domain ? `?domain=${domain}` : ''}"
    ) == ["api", "v1", "admin", "capabilities", "runtime"]
    assert normalise_route("/api/v1/items/${id}?a=1&b=${cond ? 'x' : 'y'}") == [
        "api",
        "v1",
        "items",
        "*",
    ]


def test_normalise_route_keeps_optional_chaining_and_nullish_params() -> None:
    assert normalise_route("/api/items/${item?.id}") == ["api", "items", "*"]
    assert normalise_route("/api/users/${user?.id}/orders") == ["api", "users", "*", "orders"]
    assert normalise_route("/api/items/${id ?? 0}") == ["api", "items", "*"]
    assert normalise_route("/api/${admin ? 'a' : 'u'}/list") == ["api", "*", "list"]


def test_optional_chaining_path_param_links_parameterised_route() -> None:
    entries = [
        {"id": "ep:GET:/api/items", "file": "be/items.py", "method": "GET", "path": "/api/items"},
        {
            "id": "ep:GET:/api/items/{id}",
            "file": "be/items.py",
            "method": "GET",
            "path": "/api/items/{id}",
        },
    ]
    calls = [
        {
            "source_id": "fe:item",
            "file": "fe/items.ts",
            "line": 3,
            "method": "GET",
            "path": "/api/items/${item?.id}",
        }
    ]

    edges = link_calls(calls, entries)

    assert [(e["target"], e["confidence"]) for e in edges] == [
        ("ep:GET:/api/items/{id}", "heuristic")
    ]


def test_score_rejects_single_literal_suffix_for_multi_segment_call() -> None:
    assert score(["actuator", "health"], ["health"]) is None
    assert score(["orders"], ["api", "store", "orders"]) is not None


def test_duplicate_exact_routes_emit_ambiguous_edges_and_wildcard_tie_stays_empty() -> None:
    entries = [
        {
            "id": "ep:GET:/api/v1/auth/session",
            "file": "be/AuthController.java",
            "method": "GET",
            "path": "/api/v1/auth/session",
        },
        {
            "id": "ep:GET:/api/v1/auth/session@be/DisabledAuthController.java:12",
            "file": "be/DisabledAuthController.java",
            "method": "GET",
            "path": "/api/v1/auth/session",
        },
        {
            "id": "ep:GET:/api/v1/sources/a",
            "file": "be/SourcesController.java",
            "method": "GET",
            "path": "/api/v1/sources/a",
        },
        {
            "id": "ep:GET:/api/v1/sources/b",
            "file": "be/SourcesController.java",
            "method": "GET",
            "path": "/api/v1/sources/b",
        },
    ]
    calls = [
        {
            "source_id": "fe:session",
            "file": "fe/platformApi.ts",
            "line": 10,
            "method": "GET",
            "path": "/api/v1/auth/session",
        },
        {
            "source_id": "fe:sources",
            "file": "fe/platformApi.ts",
            "line": 20,
            "method": "GET",
            "path": "/api/v1/sources/${source}",
        },
    ]
    edges = link_calls(calls, entries)
    session_edges = [e for e in edges if e["source"] == "fe:session"]
    assert len(session_edges) == 2
    assert all(e["confidence"] == "ambiguous" for e in session_edges)
    assert all(e["metadata"]["tie"] == "duplicate_route" for e in session_edges)
    assert [e["source"] for e in edges if e["source"] == "fe:sources"] == []


def test_wrapped_fetch_links_without_ext_http_and_identifier_fetch_keeps_ext_http(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "backend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "platformApi.ts").write_text(
        "declare function apiUrl(p: string): string;\n"
        "declare function withCsrf(o: object): object;\n"
        "declare const GITHUB: string;\n"
        "export function streamConversation() {\n"
        "  return fetch(apiUrl('/api/v1/conversation/stream'), withCsrf({ method: 'POST' }));\n"
        "}\n"
        "export function fetchExternal() {\n"
        "  return fetch(GITHUB);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "backend" / "routes.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        '@app.post("/api/v1/conversation/stream")\n'
        "def stream():\n"
        "    return {}\n",
        encoding="utf-8",
    )
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(tmp_path / "c")])
    assert rc in (0, 2)
    graph = load_graph(repo / "docs" / "graph.json")
    fe_nodes = [n for n in graph["nodes"] if n["kind"] == "frontend_caller"]
    assert all(n["id"] != "fe:GET:fetch" for n in fe_nodes)
    assert any(n["id"] == "fe:POST:/api/v1/conversation/stream" for n in fe_nodes)
    assert any(
        e["kind"] == "http_request"
        and e["source"] == "fe:POST:/api/v1/conversation/stream"
        and e["target"] == "ep:POST:/api/v1/conversation/stream"
        for e in graph["edges"]
    )

    # Simulate Tier-1 SCIP unresolved refs for fetch() at lines 5 and 8:
    # line 5 (wrapped same-origin api_call) suppresses ext:http, while line 8
    # (fetch(GITHUB), which emitted no api_call) keeps its outbound ext:http edge.
    db_files = list((tmp_path / "c").rglob("index.db"))
    assert len(db_files) == 1
    with IndexStore(db_files[0]) as store:
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "frontend/platformApi.ts",
                    "line": ln,
                    "raw_symbol": "lib.lib.dom.d.ts.fetch",
                    "language": "typescript",
                    "ref_kind": "call",
                }
                for ln in (5, 8)
            ]
        )
        scip_graph = build_graph(store, repo)

    assert not any(
        e["target"] == "ext:http" and e["file"] == "frontend/platformApi.ts" and e["line"] == 5
        for e in scip_graph["edges"]
    )
    assert any(
        e["target"] == "ext:http"
        and e["kind"] == "http_request"
        and e["file"] == "frontend/platformApi.ts"
        and e["line"] == 8
        and e["source"].endswith("fetchExternal")
        for e in scip_graph["edges"]
    )


def test_awaited_generic_api_request_links_acp_pending_confirmation(tmp_path: Path) -> None:
    # ACP frontend/src/features/agentic/PendingConfirmationCard.tsx:142 shape (FE-34..40)
    repo = tmp_path / "repo"
    (repo / "frontend").mkdir(parents=True)
    (repo / "backend").mkdir(parents=True)
    (repo / "frontend" / "package.json").write_text('{"name": "fe"}\n', encoding="utf-8")
    (repo / "frontend" / "http.ts").write_text(
        "export async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {\n"
        "  const r = await fetch(path, init);\n"
        "  return (await r.json()) as T;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "card.ts").write_text(
        'import { apiRequest } from "./http";\n'
        "export async function confirm(id: string) {\n"
        "  const result = await apiRequest<ConfirmResult>(\n"
        "    `/api/v1/agentic/confirmations/${id}`,\n"
        "    {\n"
        "    method: 'POST',\n"
        "  });\n"
        "  return result;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "backend" / "routes.py").write_text(
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        '@app.post("/api/v1/agentic/confirmations/{id}")\n'
        "def confirm(id: str):\n"
        "    return {'id': id}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)
    graph = load_graph(repo / "docs" / "graph.json")
    edges = [
        e
        for e in graph["edges"]
        if e["kind"] == "http_request"
        and e["target"] == "ep:POST:/api/v1/agentic/confirmations/{id}"
    ]
    assert any(e["source"].startswith("fe:") for e in edges)
