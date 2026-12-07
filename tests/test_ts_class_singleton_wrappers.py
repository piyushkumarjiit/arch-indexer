# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for TS class-singleton HTTP wrappers, local-var fetch URLs, and static asset filter."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.checks.ai_audit import run_ai_audit
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_ts_class_singleton_local_var_and_bound_verb_wrappers(tmp_path: Path) -> None:
    _write(
        tmp_path / "api" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.get('/cameras')\n"
            "def list_cameras():\n"
            "    return []\n\n"
            "@app.post('/alpr/search')\n"
            "def alpr_search():\n"
            "    return {}\n\n"
            "@app.delete('/cameras/{camera_id}')\n"
            "def delete_camera(camera_id: str):\n"
            "    return {'id': camera_id}\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "api" / "client.ts",
        (
            "export class ApiClient {\n"
            "  private baseUrl = '/api';\n"
            "  public async request<T>(path: string, init: RequestInit = {}): Promise<T> {\n"
            "    const url = `${this.baseUrl.replace(/\\/+$/, '')}/${path.replace(/^\\/+/, '')}`;\n"
            "    const resp = await fetch(url, init);\n"
            "    return (await resp.json()) as T;\n"
            "  }\n"
            "  public get<T>(path: string, init?: RequestInit): Promise<T> {\n"
            "    return this.request<T>(path, { ...init, method: 'GET' });\n"
            "  }\n"
            "  public post<T>(path: string, body?: unknown): Promise<T> {\n"
            "    return this.request<T>(path, { method: 'POST', body: JSON.stringify(body) });\n"
            "  }\n"
            "  public delete<T>(path: string, init?: RequestInit): Promise<T> {\n"
            "    return this.request<T>(path, { ...init, method: 'DELETE' });\n"
            "  }\n"
            "}\n"
            "export const apiClient = new ApiClient();\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "features" / "alpr" / "api.ts",
        (
            "import { apiClient } from '../../api/client';\n\n"
            "async function call<T>(path: string, method: string, body?: unknown): Promise<T> {\n"
            "  return apiClient.request<T>(path, { method, body: JSON.stringify(body) });\n"
            "}\n\n"
            "export function searchPlate(plate: string) {\n"
            "  return call('/alpr/search', 'POST', { plate });\n"
            "}\n"
            "export function listCameras() {\n"
            "  return apiClient.get('/cameras');\n"
            "}\n"
            "export function removeCamera(id: string) {\n"
            "  return apiClient.delete(`/cameras/${id}`);\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        refs = store.conn.execute(
            'SELECT symbol_fqname, file_path, ref_kind FROM "references" '
            "WHERE file_path = 'web/src/features/alpr/api.ts' AND ref_kind = 'call'"
        ).fetchall()
        ref_targets = {r["symbol_fqname"] for r in refs}
        assert "web.src.api.client.ApiClient.request" in ref_targets
        assert "web.src.api.client.ApiClient.get" in ref_targets
        assert "web.src.api.client.ApiClient.delete" in ref_targets
        graph = build_graph(store, tmp_path)
    fe_nodes = [n for n in graph["nodes"] if n.get("kind") == "frontend_caller"]
    fe_pairs = {
        (n.get("metadata", {}).get("method"), n.get("metadata", {}).get("route")) for n in fe_nodes
    }
    assert ("POST", "/alpr/search") in fe_pairs
    assert ("GET", "/cameras") in fe_pairs
    assert ("DELETE", "/cameras/{id}") in fe_pairs

    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    linked_be = {e["target"] for e in http_edges}
    assert any("/alpr/search" in t for t in linked_be)
    assert any("/cameras" in t for t in linked_be)


def test_ts_same_file_singleton_instantiation(tmp_path: Path) -> None:
    _write(
        tmp_path / "api" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.post('/items')\n"
            "def create_item():\n"
            "    return {}\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "service.ts",
        (
            "class LocalClient {\n"
            "  async request(path: string, init: RequestInit = {}) {\n"
            "    const target = `/api/${path.replace(/^\\/+/, '')}`;\n"
            "    return fetch(target, init);\n"
            "  }\n"
            "  post(path: string, body: unknown) {\n"
            "    return this.request(path, { method: 'POST', body: JSON.stringify(body) });\n"
            "  }\n"
            "}\n"
            "const client = new LocalClient();\n"
            "export function submitItem() {\n"
            "  return client.post('/items', { ok: true });\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        refs = store.conn.execute(
            'SELECT symbol_fqname FROM "references" '
            "WHERE file_path = 'web/src/service.ts' AND ref_kind = 'call'"
        ).fetchall()
        assert "web.src.service.LocalClient.post" in {r["symbol_fqname"] for r in refs}
        graph = build_graph(store, tmp_path)
    fe_nodes = [n for n in graph["nodes"] if n.get("kind") == "frontend_caller"]
    assert any(
        n.get("metadata", {}).get("method") == "POST"
        and n.get("metadata", {}).get("route") == "/items"
        for n in fe_nodes
    )


def test_ai_audit_excludes_static_public_assets(tmp_path: Path) -> None:
    _write(tmp_path / "web" / "public" / "config.json", '{"env":"prod"}\n')
    _write(
        tmp_path / "web" / "src" / "auth" / "AuthProvider.tsx",
        (
            "export async function loadConfig() {\n"
            "  await fetch('/config.json');\n"
            "  await fetch('/missing-asset.json');\n"
            "}\n"
        ),
    )
    _write(
        tmp_path / "api" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.get('/health')\n"
            "def health():\n"
            "    return {'ok': True}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, tmp_path)
    audit = run_ai_audit(graph, tmp_path, cache_dir=cache_dir)

    dead_routes = {r["route"] for r in audit["dead_fe_routes"]}
    assert "/config.json" not in dead_routes
    assert "/missing-asset.json" in dead_routes


def test_ts_local_new_instantiation_does_not_shadow_or_leak_singleton(tmp_path: Path) -> None:
    _write(
        tmp_path / "api" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.get('/cameras')\n"
            "def list_cameras():\n"
            "    return []\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "api" / "client.ts",
        (
            "export class ApiClient {\n"
            "  public async get<T>(path: string): Promise<T> {\n"
            "    const resp = await fetch(`/api${path}`);\n"
            "    return (await resp.json()) as T;\n"
            "  }\n"
            "}\n"
            "class OtherClass {\n"
            "  get(k: string) { return k; }\n"
            "}\n"
            "export const apiClient = new ApiClient();\n"
            "export function helper() {\n"
            "  const apiClient = new OtherClass();\n"
            "  return apiClient.get('local-key');\n"
            "}\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "features" / "cameras.ts",
        (
            "import { apiClient } from '../api/client';\n\n"
            "export function loadCameras() {\n"
            "  return apiClient.get('/cameras');\n"
            "}\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "features" / "local_leak.ts",
        (
            "import { ApiClient } from '../api/client';\n\n"
            "export function useLocalClient() {\n"
            "  const client = new ApiClient();\n"
            "  return client;\n"
            "}\n"
            "export function readCache(client: Map<string, string>) {\n"
            "  return client.get('/not-an-http-route');\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, tmp_path)
    fe_routes = {
        (n.get("metadata", {}).get("method"), n.get("metadata", {}).get("route"))
        for n in graph["nodes"]
        if n.get("kind") == "frontend_caller"
    }
    assert ("GET", "/cameras") in fe_routes
    assert ("GET", "/not-an-http-route") not in fe_routes

    audit = run_ai_audit(graph, tmp_path, cache_dir=cache_dir)
    dead_routes = {r["route"] for r in audit["dead_fe_routes"]}
    assert "/not-an-http-route" not in dead_routes


def test_ts_singleton_preserved_on_incremental_partial_tier2(tmp_path: Path) -> None:
    _write(
        tmp_path / "api" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.get('/cameras')\n"
            "def list_cameras():\n"
            "    return []\n\n"
            "@app.get('/cameras/status')\n"
            "def camera_status():\n"
            "    return {'ok': True}\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "api" / "client.ts",
        (
            "export class ApiClient {\n"
            "  public async request<T>(path: string, init: RequestInit = {}): Promise<T> {\n"
            "    const resp = await fetch(`/api${path}`, init);\n"
            "    return (await resp.json()) as T;\n"
            "  }\n"
            "  public get<T>(path: string, init?: RequestInit): Promise<T> {\n"
            "    return this.request<T>(path, { ...init, method: 'GET' });\n"
            "  }\n"
            "}\n"
            "export const apiClient = new ApiClient();\n"
        ),
    )
    alpr_api = tmp_path / "web" / "src" / "features" / "alpr" / "api.ts"
    _write(
        alpr_api,
        (
            "import { apiClient } from '../../api/client';\n\n"
            "export function listCameras() {\n"
            "  return apiClient.get('/cameras');\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)

    _write(
        alpr_api,
        (
            "import { apiClient } from '../../api/client';\n\n"
            "export function listCameras() {\n"
            "  return apiClient.get('/cameras');\n"
            "}\n"
            "export function fetchCameraStatus() {\n"
            "  return apiClient.get('/cameras/status');\n"
            "}\n"
        ),
    )
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_dir)

    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        refs = store.conn.execute(
            'SELECT symbol_fqname FROM "references" '
            "WHERE file_path = 'web/src/features/alpr/api.ts' AND ref_kind = 'call'"
        ).fetchall()
        ref_targets = {r["symbol_fqname"] for r in refs}
        assert "web.src.api.client.ApiClient.get" in ref_targets
        assert "web.src.api.client.apiClient.get" not in ref_targets
        graph = build_graph(store, tmp_path)

    fe_pairs = {
        (n.get("metadata", {}).get("method"), n.get("metadata", {}).get("route"))
        for n in graph["nodes"]
        if n.get("kind") == "frontend_caller"
    }
    assert ("GET", "/cameras") in fe_pairs
    assert ("GET", "/cameras/status") in fe_pairs
    linked_be = {e["target"] for e in graph["edges"] if e.get("kind") == "http_request"}
    assert any("/cameras/status" in t for t in linked_be)


def test_ts_function_local_object_shadowing_imported_singleton_is_not_http(
    tmp_path: Path,
) -> None:
    """A function-local ``apiClient`` object literal must not resolve to the imported singleton."""
    _write(
        tmp_path / "api" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.get('/cameras')\n"
            "def list_cameras():\n"
            "    return []\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "api" / "client.ts",
        (
            "export class ApiClient {\n"
            "  public async get<T>(path: string): Promise<T> {\n"
            "    const resp = await fetch(`/api${path}`);\n"
            "    return (await resp.json()) as T;\n"
            "  }\n"
            "}\n"
            "export const apiClient = new ApiClient();\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "features" / "cams.ts",
        (
            "import { apiClient } from '../api/client';\n\n"
            "export function listCameras() {\n"
            "  return apiClient.get('/cameras');\n"
            "}\n"
            "export function shadow() {\n"
            "  const apiClient = { get: (p: string) => p };\n"
            "  return apiClient.get('/not-an-http-route');\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, tmp_path)
    fe_routes = {
        (n.get("metadata", {}).get("method"), n.get("metadata", {}).get("route"))
        for n in graph["nodes"]
        if n.get("kind") == "frontend_caller"
    }
    assert ("GET", "/cameras") in fe_routes
    assert ("GET", "/not-an-http-route") not in fe_routes

    audit = run_ai_audit(graph, tmp_path, cache_dir=cache_dir)
    assert "/not-an-http-route" not in {r["route"] for r in audit["dead_fe_routes"]}
