# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for TypeScript as/satisfies/! URL cast unwrapping and hoisted query-string vars."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.http_wrappers import _http_wrappers
from arch_indexer.core.js_url import _strip_ts_type_assertion, resolve_url_expr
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


def test_strip_ts_type_assertion_and_resolve_url_expr() -> None:
    assert (
        _strip_ts_type_assertion("`/cases/${encodeURIComponent(caseId)}/qa` as any")
        == "`/cases/${encodeURIComponent(caseId)}/qa`"
    )
    assert _strip_ts_type_assertion("'/audit/verify' as any") == "'/audit/verify'"
    assert _strip_ts_type_assertion("'/items' satisfies RoutePath") == "'/items'"
    assert _strip_ts_type_assertion("('/items' as unknown as string)!") == "'/items'"
    assert _strip_ts_type_assertion("path as any") == "path"
    assert _strip_ts_type_assertion("'/alias' + '/as/satisfies'") == "'/alias' + '/as/satisfies'"
    assert _strip_ts_type_assertion("alias") == "alias"
    assert _strip_ts_type_assertion("!asyncMode") == "!asyncMode"
    assert _strip_ts_type_assertion("!asDefault") == "!asDefault"
    assert _strip_ts_type_assertion("!satisfiesFilter") == "!satisfiesFilter"
    assert _strip_ts_type_assertion("foo! as any") == "foo"

    assert (
        resolve_url_expr("`/cases/${encodeURIComponent(caseId)}/qa` as any", {})
        == "/cases/{param}/qa"
    )
    assert resolve_url_expr("'/audit/verify' as any", {}) == "/audit/verify"
    assert resolve_url_expr("'/items' satisfies RoutePath", {}) == "/items"
    assert resolve_url_expr("('/items' as unknown as string)!", {}) == "/items"
    assert resolve_url_expr("path as any", {"path": "'/review/submit'"}) == "/review/submit"
    assert resolve_url_expr("'/alias' + '/as/satisfies'", {}) == "/alias/as/satisfies"


def test_http_wrappers_unwrap_ts_casts_and_hoisted_query_vars(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "src" / "features").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")

    client_file = repo / "src" / "api" / "client.ts"
    client_file.write_text(
        "export const apiClient = {\n"
        "  get: (url: string) => fetch(url, { method: 'GET' }),\n"
        "  post: (url: string, body?: unknown) =>\n"
        "    fetch(url, { method: 'POST', body: JSON.stringify(body) }),\n"
        "};\n"
        "export async function call<T>(\n"
        "  path: string, method: string, body?: unknown,\n"
        "): Promise<T> {\n"
        "  const init = { method, body: body ? JSON.stringify(body) : undefined };\n"
        "  const res = await fetch(path, init);\n"
        "  return res.json() as Promise<T>;\n"
        "}\n",
        encoding="utf-8",
    )

    screen_file = repo / "src" / "features" / "Screens.ts"
    screen_file.write_text(
        "import { apiClient, call } from '../api/client';\n"
        "type RoutePath = '/items';\n"
        "\n"
        "export async function runQa(caseId: string, body: unknown) {\n"
        "  return apiClient.post(`/cases/${encodeURIComponent(caseId)}/qa` as any, body as any);\n"
        "}\n"
        "\n"
        "export async function verifyAudit() {\n"
        "  return apiClient.post('/audit/verify' as any, undefined as any);\n"
        "}\n"
        "\n"
        "export async function submitReview(payload: unknown) {\n"
        "  const path = '/review/submit';\n"
        "  return apiClient.post(path as any, payload as any);\n"
        "}\n"
        "\n"
        "export async function listItems() {\n"
        "  return apiClient.get('/items' satisfies RoutePath);\n"
        "}\n"
        "\n"
        "export async function listFlags(rule?: string) {\n"
        "  const params = new URLSearchParams();\n"
        "  if (rule) params.append('rule', rule);\n"
        "  const qs = params.toString() ? `?${params.toString()}` : '';\n"
        "  return call(`/oversight/flags${qs}`, 'GET');\n"
        "}\n"
        "\n"
        "export async function listCameras(within?: string) {\n"
        "  const q = within ? `?within=${encodeURIComponent(within)}&limit=200` : '?limit=200';\n"
        "  return call(`/cameras${q}`, 'GET');\n"
        "}\n"
        "\n"
        "export async function listEntities(caseId: string, filter: string) {\n"
        "  const typeParam =\n"
        "    filter !== 'ALL' ? `?entity_type=${encodeURIComponent(filter)}` : '';\n"
        "  const path = `/cases/${encodeURIComponent(caseId)}/entities${typeParam}`;\n"
        "  return apiClient.get(path as any);\n"
        "}\n"
        "\n"
        "export const alprApi = {\n"
        "  listAlerts: (status?: string) => {\n"
        "    const q = status ? `?status=${status}&limit=100` : '?limit=100';\n"
        "    return call(`/alerts${q}`, 'GET');\n"
        "  },\n"
        "};\n",
        encoding="utf-8",
    )

    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "app", [client_file, screen_file]
    )
    wrapper_calls, _ = _http_wrappers(
        facts, symbols_by_file, symbols_by_fq, entrypoints, (), reference_rows=references, repo=repo
    )
    routes = {(w["method"], w["path"]) for w in wrapper_calls}

    assert ("POST", "/cases/{param}/qa") in routes
    assert ("POST", "/audit/verify") in routes
    assert ("POST", "/review/submit") in routes
    assert ("GET", "/items") in routes
    assert ("GET", "/oversight/flags") in routes
    assert ("GET", "/cameras") in routes
    assert ("GET", "/alerts") in routes
    assert ("GET", "/cases/{param}/entities") in routes


def test_hoisted_query_guard_preserves_path_segments_and_non_query_vars(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")

    client_file = repo / "src" / "client.ts"
    client_file.write_text(
        "export const apiClient = {\n  get: (url: string) => fetch(url, { method: 'GET' }),\n};\n",
        encoding="utf-8",
    )

    screen_file = repo / "src" / "Cases.ts"
    screen_file.write_text(
        "import { apiClient } from './client';\n"
        "declare function getId(): string;\n"
        "\n"
        "export async function getCase() {\n"
        "  const id = getId();\n"
        "  return apiClient.get(`/cases/${id}`);\n"
        "}\n"
        "\n"
        "export async function getAction(flag: boolean) {\n"
        "  const suffix = flag ? ':approve' : ':reject';\n"
        "  return apiClient.get(`/cases/1${suffix}`);\n"
        "}\n",
        encoding="utf-8",
    )

    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "app", [client_file, screen_file]
    )
    wrapper_calls, _ = _http_wrappers(
        facts, symbols_by_file, symbols_by_fq, entrypoints, (), reference_rows=references, repo=repo
    )
    routes = {(w["method"], w["path"]) for w in wrapper_calls}

    assert ("GET", "/cases/{id}") in routes
    assert ("GET", "/cases/1{suffix}") in routes
    assert ("GET", "/cases/") not in routes
    assert ("GET", "/cases/1") not in routes


def test_ts_cast_forms_ast_unwrapped_and_rhs_cast_hoisted_query(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")

    client_file = repo / "src" / "client.ts"
    client_file.write_text(
        "export const apiClient = {\n"
        "  get: (url: string) => fetch(url, { method: 'GET' }),\n"
        "};\n"
        "export function call(url: string) {\n"
        "  return fetch(url, { method: 'GET' });\n"
        "}\n",
        encoding="utf-8",
    )

    screen_file = repo / "src" / "Views.ts"
    screen_file.write_text(
        "import { apiClient, call } from './client';\n"
        "type RoutePath = string;\n"
        "const PATH_CONST = '/const-route';\n"
        "\n"
        "export function getSatisfies() {\n"
        "  const path = '/sat-route';\n"
        "  return apiClient.get(path satisfies RoutePath);\n"
        "}\n"
        "\n"
        "export function getNamedType() {\n"
        "  const path = '/named-route';\n"
        "  return apiClient.get(path as RoutePath);\n"
        "}\n"
        "\n"
        "export function getChained() {\n"
        "  const path = '/chained-route';\n"
        "  return apiClient.get(path as unknown as string);\n"
        "}\n"
        "\n"
        "export function getConcatCast(id: string) {\n"
        "  return apiClient.get('/items/' + id as any);\n"
        "}\n"
        "\n"
        "export function getConstCast() {\n"
        "  return call(PATH_CONST as any);\n"
        "}\n"
        "\n"
        "export function getHoistedWithRhsCast(caseId: string, filter: string) {\n"
        "  const typeParam = filter !== 'ALL' ? `?type=${filter}` : '';\n"
        "  const path = `/cases/${encodeURIComponent(caseId)}/entities${typeParam}` as any;\n"
        "  return apiClient.get(path);\n"
        "}\n"
        "\n"
        "export function getHoistedUnaryNot(asyncMode: boolean) {\n"
        "  const q = !asyncMode ? `?sync=1` : '';\n"
        "  return apiClient.get(`/sync-items${q}`);\n"
        "}\n"
        "\n"
        "export function getHoistedCastInTernary(filter: unknown) {\n"
        "  const q = filter as string ? `?type=${filter}` : '';\n"
        "  return apiClient.get(`/filtered-items${q}`);\n"
        "}\n",
        encoding="utf-8",
    )

    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "app", [client_file, screen_file]
    )
    wrapper_calls, _ = _http_wrappers(
        facts, symbols_by_file, symbols_by_fq, entrypoints, (), reference_rows=references, repo=repo
    )
    routes = {(w["method"], w["path"]) for w in wrapper_calls}

    assert ("GET", "/sat-route") in routes
    assert ("GET", "/named-route") in routes
    assert ("GET", "/chained-route") in routes
    assert ("GET", "/items/{id}") in routes
    assert ("GET", "/const-route") in routes
    assert ("GET", "/cases/{param}/entities") in routes
    assert ("GET", "/sync-items") in routes
    assert ("GET", "/filtered-items") in routes

    wrapper_calls_no_repo, _ = _http_wrappers(
        facts, symbols_by_file, symbols_by_fq, entrypoints, (), reference_rows=references, repo=None
    )
    routes_no_repo = {(w["method"], w["path"]) for w in wrapper_calls_no_repo}
    assert ("GET", "/const-route") in routes_no_repo


def test_obj_method_span_prevents_cross_method_bleed_and_handles_long_methods(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")

    client_file = repo / "src" / "client.ts"
    client_file.write_text(
        "export function call(path: string, method: string) {\n"
        "  return fetch(path, { method });\n"
        "}\n",
        encoding="utf-8",
    )

    padding = "\n".join(f"    const pad{i} = {i};" for i in range(25))
    api_file = repo / "src" / "api.ts"
    api_file.write_text(
        "import { call } from './client';\n"
        "\n"
        "export const api = {\n"
        "  first: () => {\n"
        "    const path = '/alerts';\n"
        "    const q = '?limit=10';\n"
        "    return [path, q];\n"
        "  },\n"
        "  second: (path: string, q: string) => {\n"
        "    const a = call(path, 'GET');\n"
        "    const b = call(`/items${q}`, 'GET');\n"
        "    return [a, b];\n"
        "  },\n"
        "  longMethod: (status?: string) => {\n"
        "    const q = status ? `?status=${status}` : '?limit=50';\n"
        f"{padding}\n"
        "    return call(`/reports${q}`, 'GET');\n"
        "  },\n"
        "};\n",
        encoding="utf-8",
    )

    facts, symbols_by_file, symbols_by_fq, entrypoints, references = _index_ts_files(
        repo, "app", [client_file, api_file]
    )
    wrapper_calls, _ = _http_wrappers(
        facts, symbols_by_file, symbols_by_fq, entrypoints, (), reference_rows=references, repo=repo
    )
    routes = {(w["method"], w["path"]) for w in wrapper_calls}

    assert ("GET", "/reports") in routes
    assert ("GET", "/alerts") not in routes
    assert ("GET", "/items") not in routes
