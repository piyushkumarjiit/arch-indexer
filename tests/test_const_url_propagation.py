# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for intra-file and 1-hop imported const URL propagation (P2-01)."""

from __future__ import annotations

import json
from pathlib import Path

import tree_sitter_python as tspython
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Parser

from arch_indexer.cli import main
from arch_indexer.core.js_url import _is_valid_http_url_or_route, resolve_url_expr
from arch_indexer.core.route_link import normalise_route
from arch_indexer.facts import extract_facts
from arch_indexer.graph import _http_wrappers, load_graph

_TS_LANG = Language(tstypescript.language_typescript())
_PY_LANG = Language(tspython.language())


def _extract(lang: str, rel_path: str, code: str, module: str) -> list[dict]:
    parser = Parser(_TS_LANG if lang == "typescript" else _PY_LANG)
    src = code.encode("utf-8")
    tree = parser.parse(src)
    return extract_facts(lang, rel_path, src, tree.root_node, module)


def test_resolve_url_expr_templates_concat_and_helpers() -> None:
    local = {
        "BASE": "/api/v1/items",
        "BASE_URL": "/api/v1/solutions/lsqm/auto-metadata",
        "MODEL_URL": "https://models.example.com/v1",
    }
    imported = {"API_BASE": "/api/v1"}
    helpers: dict[str, str | tuple[str, str]] = {
        "endpoint": ("/api/", "/list"),
        "cfgEndpoint": "/api/v1/setup/managed-configurations/",
    }

    assert resolve_url_expr("`${BASE}/${id}`", local) == "/api/v1/items/{id}"
    assert resolve_url_expr('BASE + "/orders/" + id', local) == "/api/v1/items/orders/{id}"
    assert resolve_url_expr("`${API_BASE}/orders`", {}, imported) == "/api/v1/orders"
    assert resolve_url_expr('endpoint("users")', {}, {}, helper_env=helpers) == "/api/users/list"
    assert (
        resolve_url_expr("`${BASE_URL}/batches${query}`", local)
        == "/api/v1/solutions/lsqm/auto-metadata/batches{query}"
    )
    assert (
        resolve_url_expr("`${cfgEndpoint(domain)}/reveal`", {}, {}, helper_env=helpers)
        == "/api/v1/setup/managed-configurations/{domain}/reveal"
    )
    assert resolve_url_expr("MODEL_URL", local) == "https://models.example.com/v1"
    assert (
        resolve_url_expr('f"{MODEL_URL}/predict"', local) == "https://models.example.com/v1/predict"
    )
    assert resolve_url_expr("unknownVar", local) is None
    assert resolve_url_expr('"/api/v1/" + id + "/orders"', {}) == "/api/v1/{id}/orders"
    assert resolve_url_expr("`${BASE}` + `/orders`", {"BASE": "/api/v1"}) == "/api/v1/orders"
    assert resolve_url_expr('f"{BASE}" + "/orders"', {"BASE": "/api/v1"}) == "/api/v1/orders"
    assert resolve_url_expr('"/api/%s" % "v1"', {}) is None
    assert (
        resolve_url_expr(
            'API_ROOT + SEP + VERSION + SEP + "items"',
            {"API_ROOT": "https://api.example.com", "SEP": "/", "VERSION": "v1"},
        )
        == "https://api.example.com/v1/items"
    )
    assert _is_valid_http_url_or_route("{dynamicBase}/orders")
    jobs_url = resolve_url_expr("`/api/v1/jobs${status ? '?status=...' : ''}`", {})
    assert jobs_url is not None and _is_valid_http_url_or_route(jobs_url)
    assert normalise_route(jobs_url) == ["api", "v1", "jobs"]


def test_extract_facts_ts_and_python_url_consts_and_prefix_helper() -> None:
    ts_code = (
        'const BASE = "/api/v1";\n'
        "const ORDERS = `${BASE}/orders`;\n"
        'const ITEMS = BASE + "/items";\n'
        "const endpoint = (d: string) => `/api/${d}/list`;\n"
    )
    ts_facts = [
        f
        for f in _extract("typescript", "fe/api.ts", ts_code, "fe.api")
        if f["kind"] == "literal_const"
    ]
    by_name = {f["name_text"]: json.loads(f["args_json"]) for f in ts_facts}
    assert by_name["BASE"]["value"] == "/api/v1"
    assert by_name["ORDERS"]["value"] == "/api/v1/orders"
    assert by_name["ITEMS"]["value"] == "/api/v1/items"
    assert by_name["endpoint"] == {
        "prefix_fn": True,
        "scope": "module",
        "suffix": "/list",
        "value": "/api/",
    }

    py_code = (
        'BASE_URL = "https://models.example.com"\n'
        'MODEL_URL = f"{BASE_URL}/v1"\n'
        'ALT_URL = BASE_URL + "/v2"\n'
        'CONCAT_URL = "https://models.example.com" "/v3"\n'
        'FMT_URL = "/api/%s" % "v1"\n'
    )
    py_facts = [
        f
        for f in _extract("python", "app/client.py", py_code, "app.client")
        if f["kind"] == "literal_const"
    ]
    py_by_name = {f["name_text"]: json.loads(f["args_json"])["value"] for f in py_facts}
    assert py_by_name["BASE_URL"] == "https://models.example.com"
    assert py_by_name["MODEL_URL"] == "https://models.example.com/v1"
    assert py_by_name["ALT_URL"] == "https://models.example.com/v2"
    assert py_by_name["CONCAT_URL"] == "https://models.example.com/v3"
    assert "FMT_URL" not in py_by_name


def test_http_wrappers_resolve_1hop_import_and_template_prefix_helper() -> None:
    cfg_code = 'export const API_BASE = "/api/v1";\n'
    http_code = "export function apiRequest(url: string) { return fetch(url); }\n"
    orders_code = (
        'import { API_BASE } from "./config";\n'
        'import { apiRequest } from "./http";\n'
        "const ORDERS_URL = `${API_BASE}/orders`;\n"
        "const endpoint = (domain: string) => `/api/v1/setup/managed-configurations/${domain}`;\n"
        "export function loadOrders() {\n"
        "  return apiRequest(ORDERS_URL);\n"
        "}\n"
        "export function loadOrdersTpl() {\n"
        "  return apiRequest(`${API_BASE}/orders-tpl`);\n"
        "}\n"
        "export function revealConfig(domain: string) {\n"
        "  return apiRequest(`${endpoint(domain)}/reveal`);\n"
        "}\n"
    )
    all_facts = (
        _extract("typescript", "fe/config.ts", cfg_code, "fe.config")
        + _extract("typescript", "fe/http.ts", http_code, "fe.http")
        + _extract("typescript", "fe/orders.ts", orders_code, "fe.orders")
    )
    symbols_by_file = {
        "fe/http.ts": [
            {
                "fqname": "fe.http.apiRequest",
                "name": "apiRequest",
                "kind": "function",
                "file_path": "fe/http.ts",
                "start_line": 1,
                "end_line": 1,
            }
        ],
        "fe/orders.ts": [
            {
                "fqname": "fe.orders.loadOrders",
                "name": "loadOrders",
                "kind": "function",
                "file_path": "fe/orders.ts",
                "start_line": 4,
                "end_line": 7,
            },
            {
                "fqname": "fe.orders.loadOrdersTpl",
                "name": "loadOrdersTpl",
                "kind": "function",
                "file_path": "fe/orders.ts",
                "start_line": 8,
                "end_line": 10,
            },
            {
                "fqname": "fe.orders.revealConfig",
                "name": "revealConfig",
                "kind": "function",
                "file_path": "fe/orders.ts",
                "start_line": 11,
                "end_line": 13,
            },
        ],
    }
    symbols_by_fqname = {s["fqname"]: s for syms in symbols_by_file.values() for s in syms}
    refs = [
        {
            "file_path": "fe/orders.ts",
            "line": 1,
            "col": 0,
            "symbol_fqname": "fe.config.API_BASE",
            "ref_kind": "import",
        },
        {
            "file_path": "fe/orders.ts",
            "line": 6,
            "col": 9,
            "symbol_fqname": "fe.http.apiRequest",
            "ref_kind": "call",
        },
        {
            "file_path": "fe/orders.ts",
            "line": 9,
            "col": 9,
            "symbol_fqname": "fe.http.apiRequest",
            "ref_kind": "call",
        },
        {
            "file_path": "fe/orders.ts",
            "line": 12,
            "col": 9,
            "symbol_fqname": "fe.http.apiRequest",
            "ref_kind": "call",
        },
    ]
    wrapper_calls, _edges = _http_wrappers(
        all_facts,
        symbols_by_file,
        symbols_by_fqname,
        [],
        None,
        reference_rows=refs,
    )
    routes = {c["path"] for c in wrapper_calls}
    assert "/api/v1/orders" in routes
    assert "/api/v1/orders-tpl" in routes
    assert "/api/v1/setup/managed-configurations/{domain}/reveal" in routes


def test_python_url_const_urlopen_attributes_external_host(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "models.py").write_text(
        "import urllib.request\n"
        'MODEL_URL = "https://models.example.com/v1"\n'
        "def fetch_models():\n"
        "    return urllib.request.urlopen(MODEL_URL)\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
    assert rc in (0, 2)
    graph = load_graph(repo / "docs" / "graph.json")
    targets = {e["target"] for e in graph["edges"]}
    assert "ext:host:models.example.com" in targets
