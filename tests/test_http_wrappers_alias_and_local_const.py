# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for TS path-alias object-wrapper matching and function-local URL const/let resolution."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.http_wrappers import _http_wrappers
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def _index_ts_files(
    repo: Path, unit_name: str, files: list[Path]
) -> tuple[
    list[dict],
    dict[str, list[dict]],
    dict[str, dict],
    list[dict],
    list[dict],
]:
    res = TypeScriptPlugin().index_unit_tier2(
        IndexUnit(
            unit_id=f"ts:{unit_name}",
            name=unit_name,
            language="typescript",
            root_dir=repo,
            files=files,
        )
    )
    symbols_by_file: dict[str, list[dict]] = {}
    for sym in res.symbols:
        symbols_by_file.setdefault(sym["file_path"], []).append(sym)
    symbols_by_fq = {s["fqname"]: s for s in res.symbols}
    return res.facts, symbols_by_file, symbols_by_fq, res.entrypoints, res.references


def test_monorepo_path_alias_default_export_object_wrappers(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    for app in ("app-a", "app-b"):
        (repo / app / "common").mkdir(parents=True)
        (repo / app / "services").mkdir(parents=True)
        (repo / app / "package.json").write_text(f'{{"name": "{app}"}}\n', encoding="utf-8")

    client_src = (
        "const request = async (method: string, url: string, body?: unknown) => {\n"
        "  return await fetch(url, { method, body: body ? JSON.stringify(body) : undefined });\n"
        "};\n"
        "\n"
        "const apiClient = {\n"
        "  get: (url: string) => request('GET', url),\n"
        "  post: (url: string, body: unknown) => request('POST', url, body),\n"
        "};\n"
        "\n"
        "export default apiClient;\n"
    )
    (repo / "app-a" / "common" / "ApiClient.ts").write_text(client_src, encoding="utf-8")
    (repo / "app-b" / "common" / "ApiClient.ts").write_text(client_src, encoding="utf-8")

    (repo / "app-a" / "services" / "OrderService.ts").write_text(
        "import apiClient from '@/common/ApiClient';\n"
        "\n"
        "export async function createOrder(payload: unknown) {\n"
        "  return apiClient.post('/api/app-a/orders', payload);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "app-b" / "services" / "CatalogService.ts").write_text(
        "import apiClient from '@sharedServices/ApiClient';\n"
        "\n"
        "export async function listCatalog() {\n"
        "  return apiClient.get('/api/app-b/catalog');\n"
        "}\n",
        encoding="utf-8",
    )

    files = [
        repo / "app-a" / "common" / "ApiClient.ts",
        repo / "app-a" / "services" / "OrderService.ts",
        repo / "app-b" / "common" / "ApiClient.ts",
        repo / "app-b" / "services" / "CatalogService.ts",
    ]
    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "monorepo", files
    )

    wcalls, wedges = _http_wrappers(
        facts,
        symbols_by_file,
        symbols_by_fq,
        entrypoints,
        None,
        reference_rows=references,
        repo=repo,
    )
    by_path = {c["path"]: c for c in wcalls}
    assert sorted(by_path) == ["/api/app-a/orders", "/api/app-b/catalog"]
    assert by_path["/api/app-a/orders"]["method"] == "POST"
    assert by_path["/api/app-a/orders"]["file"] == "app-a/services/OrderService.ts"
    assert by_path["/api/app-b/catalog"]["method"] == "GET"
    assert by_path["/api/app-b/catalog"]["file"] == "app-b/services/CatalogService.ts"
    assert {e["caller_fqname"] for e in wedges} == {
        "app-a.services.OrderService.createOrder",
        "app-b.services.CatalogService.listCatalog",
    }


def test_function_local_const_url_without_collision(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "web").mkdir(parents=True)
    (repo / "web" / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")

    (repo / "web" / "ApiClient.ts").write_text(
        "const send = (method: string, url: string) => fetch(url, { method });\n"
        "export const apiClient = {\n"
        "  get: (url: string) => send('GET', url),\n"
        "};\n",
        encoding="utf-8",
    )
    (repo / "web" / "ProfileService.ts").write_text(
        "import { apiClient } from './ApiClient';\n"
        "\n"
        "export function loadFirst() {\n"
        "  const url = '/api/a';\n"
        "  return apiClient.get(url);\n"
        "}\n"
        "\n"
        "export function loadSecond() {\n"
        "  const url = '/api/b';\n"
        "  return apiClient.get(url);\n"
        "}\n",
        encoding="utf-8",
    )

    files = [repo / "web" / "ApiClient.ts", repo / "web" / "ProfileService.ts"]
    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "web", files
    )

    wcalls, wedges = _http_wrappers(
        facts,
        symbols_by_file,
        symbols_by_fq,
        entrypoints,
        None,
        reference_rows=references,
        repo=repo,
    )
    by_caller = {c["caller_fqname"]: c["path"] for c in wcalls}
    assert by_caller == {
        "web.ProfileService.loadFirst": "/api/a",
        "web.ProfileService.loadSecond": "/api/b",
    }
    assert len(wedges) == 2


def test_function_local_let_relative_api_template_normalized(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "web").mkdir(parents=True)
    (repo / "web" / "package.json").write_text('{"name": "web"}\n', encoding="utf-8")

    (repo / "web" / "ApiClient.ts").write_text(
        "const send = (method: string, url: string) => fetch(url, { method });\n"
        "export const apiClient = {\n"
        "  get: (url: string) => send('GET', url),\n"
        "};\n",
        encoding="utf-8",
    )
    (repo / "web" / "SearchService.ts").write_text(
        "import { apiClient } from './ApiClient';\n"
        "\n"
        "export function searchItems(q: string) {\n"
        "  let url = `api/items?q=${q}`;\n"
        "  url += '&p=1';\n"
        "  return apiClient.get(url);\n"
        "}\n"
        "\n"
        "export function nonApiCall() {\n"
        "  let url = 'not-an-api/items';\n"
        "  return apiClient.get(url);\n"
        "}\n",
        encoding="utf-8",
    )

    files = [repo / "web" / "ApiClient.ts", repo / "web" / "SearchService.ts"]
    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "web", files
    )

    wcalls, _ = _http_wrappers(
        facts,
        symbols_by_file,
        symbols_by_fq,
        entrypoints,
        None,
        reference_rows=references,
        repo=repo,
    )
    paths = [c["path"] for c in wcalls]
    assert len(paths) == 1
    assert paths[0].startswith("/api/items")


def test_unrelated_package_does_not_cross_link_wrapper(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    for app in ("app-a", "app-c"):
        (repo / app).mkdir(parents=True)
        (repo / app / "package.json").write_text(f'{{"name": "{app}"}}\n', encoding="utf-8")

    (repo / "app-a" / "ApiClient.ts").write_text(
        "const send = (method: string, url: string) => fetch(url, { method });\n"
        "const apiClient = {\n"
        "  post: (url: string) => send('POST', url),\n"
        "};\n"
        "export default apiClient;\n",
        encoding="utf-8",
    )
    (repo / "app-c" / "Unrelated.ts").write_text(
        "import apiClient from './LocalNonHttpClient';\n"
        "\n"
        "export function submitLocal() {\n"
        "  return apiClient.post('/api/should-not-match');\n"
        "}\n",
        encoding="utf-8",
    )

    files = [repo / "app-a" / "ApiClient.ts", repo / "app-c" / "Unrelated.ts"]
    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "isolated", files
    )

    wcalls, wedges = _http_wrappers(
        facts,
        symbols_by_file,
        symbols_by_fq,
        entrypoints,
        None,
        reference_rows=references,
        repo=repo,
    )
    assert wcalls == []
    assert wedges == []


def test_default_export_different_local_name_and_extension_import(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app-a" / "common").mkdir(parents=True)
    (repo / "app-a" / "services").mkdir(parents=True)
    (repo / "app-b" / "other").mkdir(parents=True)

    (repo / "app-a" / "common" / "ApiClient.ts").write_text(
        "const request = (method: string, url: string) => fetch(url, { method });\n"
        "const http = {\n"
        "  post: (url: string) => request('POST', url),\n"
        "};\n"
        "export default http;\n",
        encoding="utf-8",
    )
    (repo / "app-b" / "other" / "OtherClient.ts").write_text(
        "const send = (method: string, url: string) => fetch(url, { method });\n"
        "export const apiClient = {\n"
        "  post: (url: string) => send('PUT', url),\n"
        "};\n",
        encoding="utf-8",
    )
    (repo / "app-a" / "services" / "OrderService.ts").write_text(
        "import apiClient from '@/common/ApiClient.ts';\n"
        "\n"
        "export function createOrder() {\n"
        "  return apiClient.post('/api/orders');\n"
        "}\n",
        encoding="utf-8",
    )

    files = [
        repo / "app-a" / "common" / "ApiClient.ts",
        repo / "app-b" / "other" / "OtherClient.ts",
        repo / "app-a" / "services" / "OrderService.ts",
    ]
    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "default_name", files
    )

    wcalls, wedges = _http_wrappers(
        facts,
        symbols_by_file,
        symbols_by_fq,
        entrypoints,
        None,
        reference_rows=references,
        repo=repo,
    )
    assert len(wcalls) == 1
    assert wcalls[0]["path"] == "/api/orders"
    assert wcalls[0]["method"] == "POST"
    assert wcalls[0]["caller_fqname"] == "app-a.services.OrderService.createOrder"
    assert len(wedges) == 1


def test_local_const_shadows_module_const_ignores_comments_and_uses_route_or_trigger(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "web").mkdir(parents=True)

    (repo / "web" / "ApiClient.ts").write_text(
        "const send = (method: string, url: string) => fetch(url, { method });\n"
        "export const apiClient = {\n"
        "  get: (url: string) => send('GET', url),\n"
        "};\n",
        encoding="utf-8",
    )
    (repo / "web" / "Service.ts").write_text(
        "import { apiClient } from './ApiClient';\n"
        "\n"
        "const url = '/api/default';\n"
        "\n"
        "export function getShadowed() {\n"
        "  const url = '/api/local'; // trailing comment\n"
        "  // const url = '/api/commented-out';\n"
        "  /* const url = '/api/block-commented'; */\n"
        "  return apiClient.get(url);\n"
        "}\n"
        "\n"
        "export function getCustomPrefix() {\n"
        "  const ep = 'v1/orders';\n"
        "  return apiClient.get(ep);\n"
        "}\n",
        encoding="utf-8",
    )

    files = [repo / "web" / "ApiClient.ts", repo / "web" / "Service.ts"]
    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "shadow_comments", files
    )
    entrypoints.append(
        {
            "kind": "http_endpoint",
            "name": "listOrders",
            "method": "GET",
            "route_or_trigger": "/v1/orders",
            "file_path": "backend/orders.py",
            "line": 10,
        }
    )

    wcalls, _ = _http_wrappers(
        facts,
        symbols_by_file,
        symbols_by_fq,
        entrypoints,
        None,
        reference_rows=references,
        repo=repo,
    )
    by_caller = {c["caller_fqname"]: c["path"] for c in wcalls}
    assert by_caller == {
        "web.Service.getShadowed": "/api/local",
        "web.Service.getCustomPrefix": "/v1/orders",
    }
