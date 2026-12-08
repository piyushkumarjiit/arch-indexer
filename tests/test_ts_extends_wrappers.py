# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for JS/TS class inheritance (extends) resolution in HTTP wrappers and Tier-2 calls."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_same_file_extends_http_wrapper_tier2(tmp_path: Path) -> None:
    """ChildAPI extends APIBase resolves this.post/this.fetch to HTTP edges and call refs."""
    _write(
        tmp_path / "backend" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.post('/login')\n"
            "def login():\n"
            "    return {}\n\n"
            "@app.post('/auth/jwt')\n"
            "def auth_jwt():\n"
            "    return {}\n"
        ),
    )
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "api.ts",
        (
            "class APIBase {\n"
            "  buildEndpoint(path: string) { return path; }\n"
            "  fetch(method: string, path: string) {\n"
            "    return fetch(this.buildEndpoint(path), { method });\n"
            "  }\n"
            "  post(path: string, body: unknown) {\n"
            "    return this.fetch('POST', path);\n"
            "  }\n"
            "}\n\n"
            "export class ChildAPI extends APIBase {\n"
            "  login() { return this.post('/login', {}); }\n"
            "  jwt() { return this.fetch('POST', '/auth/jwt'); }\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        refs = store.conn.execute(
            'SELECT symbol_fqname FROM "references" '
            "WHERE file_path = 'web/src/api.ts' AND ref_kind = 'call'"
        ).fetchall()
        ref_targets = {r["symbol_fqname"] for r in refs}
        assert "web.src.api.APIBase.post" in ref_targets
        assert "web.src.api.APIBase.fetch" in ref_targets
        graph = build_graph(store, tmp_path)

    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    linked_be = {e["target"] for e in http_edges}
    assert any("/login" in t for t in linked_be)
    assert any("/auth/jwt" in t for t in linked_be)


def test_cross_file_multilevel_extends_tier2(tmp_path: Path) -> None:
    """GrandChild -> Child -> Base across files emits http_request and call graph edges."""
    _write(
        tmp_path / "backend" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.delete('/items/{item_id}')\n"
            "def delete_item(item_id: str):\n"
            "    return {'id': item_id}\n"
        ),
    )
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "base.ts",
        (
            "export class Base {\n"
            "  send(method: string, path: string) {\n"
            "    return fetch(path, { method });\n"
            "  }\n"
            "}\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "child.ts",
        (
            "import { Base } from './base';\n\n"
            "export class Child extends Base {\n"
            "  del(path: string) {\n"
            "    return this.send('DELETE', path);\n"
            "  }\n"
            "}\n"
        ),
    )
    _write(
        tmp_path / "web" / "src" / "grand.ts",
        (
            "import { Child } from './child';\n\n"
            "export class GrandChild extends Child {\n"
            "  removeItem(id: string) {\n"
            "    return this.del(`/items/${id}`);\n"
            "  }\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        refs = store.conn.execute(
            'SELECT symbol_fqname FROM "references" '
            "WHERE file_path = 'web/src/grand.ts' AND ref_kind = 'call'"
        ).fetchall()
        ref_targets = {r["symbol_fqname"] for r in refs}
        assert "web.src.child.Child.del" in ref_targets
        graph = build_graph(store, tmp_path)

    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    linked_be = {e["target"] for e in http_edges}
    assert any("/items/{item_id}" in t for t in linked_be)


def test_extends_cycle_safety(tmp_path: Path) -> None:
    """Cyclic A extends B / B extends A terminates cleanly without recursion error."""
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "cycle.ts",
        (
            "export class A extends B {\n"
            "  run() { return this.missing(); }\n"
            "}\n"
            "export class B extends A {\n"
            "  other() { return this.alsoMissing(); }\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, tmp_path)
    assert isinstance(graph["nodes"], list)


def test_override_shadows_ancestor_http_wrapper(tmp_path: Path) -> None:
    """Overriding an ancestor HTTP wrapper method stops inheritance at the override."""
    _write(
        tmp_path / "backend" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.post('/shadowed')\n"
            "def shadowed():\n"
            "    return {}\n"
        ),
    )
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "override.ts",
        (
            "class Base {\n"
            "  post(path: string, body: unknown) {\n"
            "    return fetch(path, { method: 'POST', body: JSON.stringify(body) });\n"
            "  }\n"
            "}\n\n"
            "export class Child extends Base {\n"
            "  post(path: string, _body: unknown) {\n"
            "    return { localOnly: path };\n"
            "  }\n"
            "  submit() {\n"
            "    return this.post('/shadowed', {});\n"
            "  }\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        refs = store.conn.execute(
            'SELECT symbol_fqname FROM "references" '
            "WHERE file_path = 'web/src/override.ts' AND ref_kind = 'call'"
        ).fetchall()
        ref_targets = {r["symbol_fqname"] for r in refs}
        assert "web.src.override.Child.post" in ref_targets
        assert "web.src.override.Base.post" not in ref_targets
        graph = build_graph(store, tmp_path)

    http_edges = [
        e
        for e in graph["edges"]
        if e.get("kind") == "http_request" and "/shadowed" in str(e.get("target", ""))
    ]
    assert http_edges == []


def test_abstract_base_class_extends_http_wrapper(tmp_path: Path) -> None:
    """An abstract base class and its methods are indexed and inherited by subclasses."""
    _write(
        tmp_path / "backend" / "app.py",
        (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.post('/abstract-ok')\n"
            "def abstract_ok():\n"
            "    return {}\n"
        ),
    )
    _write(tmp_path / "web" / "tsconfig.json", '{"compilerOptions": {"target": "ES2020"}}\n')
    _write(
        tmp_path / "web" / "src" / "abstract_api.ts",
        (
            "export abstract class APIBase {\n"
            "  post(path: string, body: unknown) {\n"
            "    return fetch(path, { method: 'POST', body: JSON.stringify(body) });\n"
            "  }\n"
            "}\n\n"
            "export class ChildAPI extends APIBase {\n"
            "  send() {\n"
            "    return this.post('/abstract-ok', {});\n"
            "  }\n"
            "}\n"
        ),
    )

    cache_dir = tmp_path / ".cache"
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db

    with IndexStore(index_db, read_only=True) as store:
        syms = store.conn.execute(
            "SELECT fqname FROM symbols WHERE file_path = 'web/src/abstract_api.ts'"
        ).fetchall()
        sym_fqnames = {s["fqname"] for s in syms}
        assert "web.src.abstract_api.APIBase" in sym_fqnames
        assert "web.src.abstract_api.APIBase.post" in sym_fqnames
        graph = build_graph(store, tmp_path)

    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    linked_be = {e["target"] for e in http_edges}
    assert any("/abstract-ok" in t for t in linked_be)
