# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for closure-aware XMLHttpRequest.open and member-call URL helper unwrapping."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.js_url import resolve_url_expr
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_closure_xhr_open_and_member_url_unwrap(tmp_path: Path) -> None:
    """Closure-aware xhr.open + this.buildEndpoint(...) emits api_call and http_request."""
    _write(
        tmp_path / "backend" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.post('/project/file')\n"
            "def upload_file():\n"
            "    return {'id': '1'}\n"
        ),
    )
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "api.ts",
        (
            "export class API {\n"
            "  buildEndpoint(path: string) { return path; }\n"
            "  upload(id: string) {\n"
            "    const xhr = new XMLHttpRequest();\n"
            "    return new Promise((resolve) => {\n"
            "      xhr.open('POST', this.buildEndpoint(`/project/file?id=${id}`), true);\n"
            "      xhr.send();\n"
            "    });\n"
            "  }\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        api_calls = store.conn.execute(
            "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'api_call'"
        ).fetchall()
        assert any(row[0] == "POST" and row[1].startswith("/project/file") for row in api_calls), (
            f"expected POST /project/file api_call, got {api_calls}"
        )

        graph = build_graph(store, tmp_path)
        http_edges = [
            e
            for e in graph.get("edges", [])
            if e.get("kind") == "http_request" and e.get("target") == "ep:POST:/project/file"
        ]
        assert http_edges, "expected FE->BE http_request edge to ep:POST:/project/file"


def test_type_annotated_xhr_parameter(tmp_path: Path) -> None:
    """Parameter annotated with XMLHttpRequest emits api_call for req.open."""
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "upload.ts",
        ("export function send(req: XMLHttpRequest) {\n  req.open('PUT', '/upload');\n}\n"),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        api_calls = store.conn.execute(
            "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'api_call'"
        ).fetchall()
        assert ("PUT", "/upload") in [(r[0], r[1]) for r in api_calls]


def test_member_call_url_unwrap_fetch_and_js_url(tmp_path: Path) -> None:
    """fetch(this.buildEndpoint('/items/list')) and js_url both unwrap /items/list."""
    assert resolve_url_expr("this.buildEndpoint('/items/list')", {}) == "/items/list"
    assert (
        resolve_url_expr(
            "this.buildEndpoint('/items/list')",
            {},
            {},
            helper_env={"buildEndpoint": "/api"},
        )
        == "/api/items/list"
    )

    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "items.ts",
        (
            "export class ItemsAPI {\n"
            "  buildEndpoint(path: string) { return path; }\n"
            "  list() { return fetch(this.buildEndpoint('/items/list')); }\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        api_calls = store.conn.execute(
            "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'api_call'"
        ).fetchall()
        assert ("GET", "/items/list") in [(r[0], r[1]) for r in api_calls]


def test_xhr_open_negative_cases(tmp_path: Path) -> None:
    """Non-XHR open() calls and untyped xhr parameters produce zero api_call entrypoints."""
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "neg.ts",
        (
            "export function openPdf() {\n"
            "  window.open('https://example.com', '_blank');\n"
            "  fs.open('file.txt', 'r');\n"
            "  db.open('GET', '/not-xhr');\n"
            "}\n"
            "export function other() {\n"
            "  const xhr = new XMLHttpRequest();\n"
            "  return xhr;\n"
            "}\n"
            "export function f(xhr) {\n"
            "  xhr.open('POST', '/foo');\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        api_calls = store.conn.execute(
            "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'api_call'"
        ).fetchall()
        assert api_calls == []


def test_xhr_open_block_scoping_and_uninit_shadow(tmp_path: Path) -> None:
    """Sibling blocks do not leak/shadow XHR bindings, and uninit let shadows outer XHR."""
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "scoping.ts",
        (
            "declare const flag: boolean;\n"
            "declare function other(): any;\n"
            "declare function openDb(): any;\n"
            "export function siblingBlockLeak() {\n"
            "  if (flag) { const req = new XMLHttpRequest(); }\n"
            "  req.open('GET', '/not-xhr-sibling');\n"
            "}\n"
            "export function siblingBlockDoesNotShadowOuter() {\n"
            "  const xhr = new XMLHttpRequest();\n"
            "  return new Promise(() => {\n"
            "    if (flag) { const xhr = other(); }\n"
            "    xhr.open('POST', '/project/file');\n"
            "  });\n"
            "}\n"
            "export function uninitLetShadowsOuter() {\n"
            "  const xhr = new XMLHttpRequest();\n"
            "  function inner() {\n"
            "    let xhr;\n"
            "    xhr = openDb();\n"
            "    xhr.open('GET', '/not-xhr-uninit');\n"
            "  }\n"
            "  return inner;\n"
            "}\n"
            "export function uninitLetReassignedToXhr() {\n"
            "  let xhr;\n"
            "  xhr = new XMLHttpRequest();\n"
            "  xhr.open('GET', '/reassigned-ok');\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        api_calls = {
            (r[0], r[1])
            for r in store.conn.execute(
                "SELECT method, route_or_trigger FROM entrypoints WHERE kind = 'api_call'"
            ).fetchall()
        }
        assert ("POST", "/project/file") in api_calls
        assert ("GET", "/reassigned-ok") in api_calls
        assert ("GET", "/not-xhr-sibling") not in api_calls
        assert ("GET", "/not-xhr-uninit") not in api_calls
