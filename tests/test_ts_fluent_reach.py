# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for TS/JS fluent-builder inline handler spans and reachability."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.reach import query_reach


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _index_and_query(
    repo: Path, cache: Path, targets: list[str]
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    run_index(repo, offline=True, force_full=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    store = IndexStore(paths.index_db)
    try:
        eps = store.get_entrypoint_records()
    finally:
        store.close()
    conn = sqlite3.connect(paths.index_db)
    try:
        reach = {t: query_reach(conn, t) for t in targets}
    finally:
        conn.close()
    return eps, reach


def test_elysia_chained_inline_handlers_have_distinct_spans_and_reach(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-elysia", "dependencies": {"elysia": "^1.0.0"}}\n',
    )
    _write(
        repo / "src" / "handlers.ts",
        (
            "export function fetchStatus(): string { return 'ok'; }\n"
            "export function runConvert(id: string): string { return id; }\n"
        ),
    )
    _write(
        repo / "src" / "routes.ts",
        (
            "import { Elysia } from 'elysia';\n"
            "import { fetchStatus, runConvert } from './handlers';\n\n"
            "export const app = new Elysia()\n"
            "  .get(\n"
            "    '/status',\n"
            "    async () => {\n"
            "      return fetchStatus();\n"
            "    },\n"
            "  )\n"
            "  .post(\n"
            "    '/convert',\n"
            "    async ({ body }) => {\n"
            "      return runConvert(body.id);\n"
            "    },\n"
            "  );\n"
        ),
    )

    eps, reach = _index_and_query(
        repo,
        cache,
        ["src.handlers.fetchStatus", "src.handlers.runConvert"],
    )
    http_eps = {ep["route_or_trigger"]: ep for ep in eps if ep["kind"] == "http"}
    assert set(http_eps) == {"/status", "/convert"}

    status_ep = http_eps["/status"]
    convert_ep = http_eps["/convert"]
    assert status_ep["line"] == 7
    assert status_ep["block_end_line"] == 9
    assert status_ep["symbol_fqname"] == "src.routes.<module>#L7"

    assert convert_ep["line"] == 13
    assert convert_ep["block_end_line"] == 15
    assert convert_ep["symbol_fqname"] == "src.routes.<module>#L13"

    assert reach["src.handlers.fetchStatus"]["count"] >= 1
    assert any(
        c.get("entrypoint", {}).get("route_or_trigger") == "/status"
        for c in reach["src.handlers.fetchStatus"]["chains"]
    )
    assert reach["src.handlers.runConvert"]["count"] >= 1
    assert any(
        c.get("entrypoint", {}).get("route_or_trigger") == "/convert"
        for c in reach["src.handlers.runConvert"]["chains"]
    )


def test_hono_js_wrapped_and_method_arg_inline_handlers_reach(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-hono-js", "dependencies": {"hono": "^4.0.0"}}\n',
    )
    _write(
        repo / "src" / "service.js",
        (
            "export function updateItem(id) { return id; }\n"
            "export function healthCheck() { return 'ok'; }\n"
        ),
    )
    _write(
        repo / "src" / "app.js",
        (
            "import { Hono } from 'hono';\n"
            "import { updateItem, healthCheck } from './service';\n\n"
            "const wrap = (fn) => fn;\n"
            "function health(c) { return c.text(healthCheck()); }\n\n"
            "const app = new Hono()\n"
            "  .get('/health', health)\n"
            "  .on(['PUT', 'DELETE'], '/items/:id', wrap((c) => {\n"
            "    return updateItem(c.req.param('id'));\n"
            "  }));\n"
            "export default app;\n"
        ),
    )

    eps, reach = _index_and_query(
        repo,
        cache,
        ["src.service.updateItem", "src.service.healthCheck"],
    )
    http_eps = [ep for ep in eps if ep["kind"] == "http"]
    health_ep = next(ep for ep in http_eps if ep["route_or_trigger"] == "/health")
    assert health_ep["symbol_fqname"] == "src.app.health"

    put_ep = next(
        ep for ep in http_eps if ep["method"] == "PUT" and ep["route_or_trigger"] == "/items/:id"
    )
    assert put_ep["line"] == 9
    assert put_ep["block_end_line"] == 11
    assert put_ep["symbol_fqname"] == "src.app.<module>#L9"

    assert reach["src.service.healthCheck"]["count"] >= 1
    assert reach["src.service.updateItem"]["count"] >= 1
    assert any(
        c.get("entrypoint", {}).get("route_or_trigger") == "/items/:id"
        for c in reach["src.service.updateItem"]["chains"]
    )


def test_shared_module_inline_fluent_handlers_disambiguate_and_reach(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-shared-fluent", "dependencies": {"elysia": "^1.0.0"}}\n',
    )
    _write(
        repo / "src" / "handlers.ts",
        (
            "export function handleTs(): string { return 'ts'; }\n"
            "export function handleJs(): string { return 'js'; }\n"
        ),
    )
    _write(
        repo / "src" / "routes.ts",
        (
            "import { Elysia } from 'elysia';\n"
            "import { handleTs } from './handlers';\n\n"
            "export const tsApp = new Elysia().get('/ts-only', async () => {\n"
            "  return handleTs();\n"
            "});\n"
        ),
    )
    _write(
        repo / "src" / "routes.js",
        (
            "import { Elysia } from 'elysia';\n"
            "import { handleJs } from './handlers';\n\n"
            "export const jsApp = new Elysia().get('/js-only', async () => {\n"
            "  return handleJs();\n"
            "});\n"
        ),
    )

    eps, reach = _index_and_query(
        repo,
        cache,
        ["src.handlers.handleTs", "src.handlers.handleJs"],
    )
    http_eps = {ep["route_or_trigger"]: ep for ep in eps if ep["kind"] == "http"}
    assert set(http_eps) == {"/ts-only", "/js-only"}

    assert http_eps["/ts-only"]["symbol_fqname"] == "src.routes.<module>#L4@src/routes.ts"
    assert http_eps["/js-only"]["symbol_fqname"] == "src.routes.<module>#L4@src/routes.js"

    assert reach["src.handlers.handleTs"]["count"] >= 1
    assert any(
        c.get("entrypoint", {}).get("route_or_trigger") == "/ts-only"
        for c in reach["src.handlers.handleTs"]["chains"]
    )
    assert reach["src.handlers.handleJs"]["count"] >= 1
    assert any(
        c.get("entrypoint", {}).get("route_or_trigger") == "/js-only"
        for c in reach["src.handlers.handleJs"]["chains"]
    )


def test_ts_type_assertion_inline_fluent_handler_reaches(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "package.json",
        '{"name": "demo-ts-assertion", "dependencies": {"elysia": "^1.0.0"}}\n',
    )
    _write(
        repo / "src" / "handlers.ts",
        "export function runAsserted(): string { return 'ok'; }\n",
    )
    _write(
        repo / "src" / "routes.ts",
        (
            "import { Elysia } from 'elysia';\n"
            "import { runAsserted } from './handlers';\n\n"
            "type Handler = () => string;\n"
            "export const app = new Elysia().get(\n"
            "  '/asserted',\n"
            "  <Handler>(() => {\n"
            "    return runAsserted();\n"
            "  }),\n"
            ");\n"
        ),
    )

    eps, reach = _index_and_query(repo, cache, ["src.handlers.runAsserted"])
    http_eps = {ep["route_or_trigger"]: ep for ep in eps if ep["kind"] == "http"}
    assert set(http_eps) == {"/asserted"}
    ep = http_eps["/asserted"]
    assert ep["line"] == 7
    assert ep["block_end_line"] == 9
    assert ep["symbol_fqname"] == "src.routes.<module>#L7"

    assert reach["src.handlers.runAsserted"]["count"] >= 1
    assert any(
        c.get("entrypoint", {}).get("route_or_trigger") == "/asserted"
        for c in reach["src.handlers.runAsserted"]["chains"]
    )


@pytest.mark.parametrize(
    ("load", "make"),
    [
        ("import { Hono } from 'hono';", "new Hono()"),
        ("import { createFactory } from 'hono/factory';", "createFactory().createApp()"),
    ],
)
def test_hono_mounted_chained_inline_handlers_keep_their_own_symbols(
    tmp_path: Path, load: str, make: str
) -> None:
    repo = tmp_path / "repo"
    _write(repo / "package.json", '{"name": "demo", "dependencies": {"hono": "^4.0.0"}}\n')
    _write(
        repo / "src" / "service.js",
        "export function listItems() { return []; }\nexport function addItem(x) { return x; }\n",
    )
    _write(
        repo / "src" / "items.js",
        f"{load}\n"
        "import { listItems, addItem } from './service';\n"
        f"const items = {make}\n"
        "  .get('/list', (c) => c.json(listItems()))\n"
        "  .post('/add', (c) => c.json(addItem(1)));\n"
        "export default items;\n",
    )
    _write(
        repo / "src" / "app.js",
        "import { Hono } from 'hono';\n"
        "import items from './items';\n"
        "const app = new Hono();\n"
        "app.route('/api', items);\n"
        "export default app;\n",
    )
    eps, reach = _index_and_query(
        repo, tmp_path / "cache", ["src.service.listItems", "src.service.addItem"]
    )
    symbols = {
        ep["route_or_trigger"]: (ep["line"], ep["symbol_fqname"])
        for ep in eps
        if ep["kind"] == "http"
    }
    assert symbols == {
        "/api/list": (4, "src.items.<module>#L4"),
        "/api/add": (5, "src.items.<module>#L5"),
    }
    for fq, route in (("listItems", "/api/list"), ("addItem", "/api/add")):
        triggers = {
            c.get("entrypoint", {}).get("route_or_trigger")
            for c in reach[f"src.service.{fq}"]["chains"]
        }
        assert triggers == {route}
