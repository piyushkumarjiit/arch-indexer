# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for server-scoped route-literal-compare entrypoint rule (spec §4.5, §6.1)."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.graph import load_graph


def test_fqd_shaped_server_route_literals_yield_entries(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "server").mkdir(parents=True)
    (repo / "server" / "package.json").write_text('{"name": "srv"}\n', encoding="utf-8")
    (repo / "server" / "app.ts").write_text(
        'import { createServer } from "node:http";\n'
        "function handle(req: any, res: any, path: string, method: string) {\n"
        "  if (path === '/api/x' && method === 'GET') {\n"
        "    return res.end('ok');\n"
        "  }\n"
        "}\n"
        "export function start() {\n"
        "  return createServer((req, res) => handle(req, res, req.url, req.method));\n"
        "}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    eps = {n["id"]: n for n in graph["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:GET:/api/x" in eps
    assert eps["ep:GET:/api/x"]["confidence"] == "heuristic"


def test_tsx_test_and_fetch_wrapper_yield_no_route_literal_entry(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "web").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "web" / "Comp.tsx").write_text(
        "import React from 'react';\n"
        "import { createServer } from 'http';\n"
        "export function Comp(path: string) {\n"
        "  createServer(() => {});\n"
        "  if (path === '/ui/only') return null;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "tests" / "server.test.ts").write_text(
        "import { createServer } from 'http';\n"
        "export function helper(path: string) {\n"
        "  createServer(() => {});\n"
        "  if (path === '/test/only') return 1;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "web" / "client.ts").write_text(
        "export async function trackedFetch(path: string) {\n"
        "  if (path === '/client/only') return null;\n"
        "  return fetch(path);\n"
        "}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    eps = {n["id"] for n in graph["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:ANY:/ui/only" not in eps
    assert "ep:ANY:/test/only" not in eps
    assert "ep:ANY:/client/only" not in eps


def test_java_and_python_route_literal_inside_server_handler(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "java_srv").mkdir(parents=True)
    (repo / "py_srv").mkdir(parents=True)
    (repo / "java_srv" / "Router.java").write_text(
        "package com.acme;\n"
        "public class Router {\n"
        "  public void addRoute(Object handler) {}\n"
        '  public void setup() { addRoute(null); handle("/java/ping"); }\n'
        "  public void handle(String path) {\n"
        '    if ("/java/ping".equals(path)) { return; }\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "py_srv" / "server.py").write_text(
        "def make_server(fn):\n"
        "    return fn\n"
        "def dispatch(path):\n"
        '    if path == "/py/ping":\n'
        "        return 'pong'\n"
        "def main():\n"
        "    make_server(dispatch)\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    eps = {n["id"] for n in graph["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:ANY:/java/ping" in eps
    assert "ep:ANY:/py/ping" in eps


def test_url_parsing_helper_called_by_server_yields_no_route_literal_entry(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "server" / "src").mkdir(parents=True)
    (repo / "src" / "services").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "fqd-like"}\n', encoding="utf-8")
    (repo / "src" / "services" / "curlParser.ts").write_text(
        "export function parseCurlForProvider(url: string) {\n"
        "  const orgMatch = url.match(/\\/organizations\\/([^/]+)/);\n"
        "  if (orgMatch) {\n"
        "    return orgMatch[1];\n"
        "  }\n"
        "  const acctMatch = url.match(/\\/account_id=([^&/]+)/);\n"
        "  if (acctMatch) {\n"
        "    return acctMatch[1];\n"
        "  }\n"
        "  return null;\n"
        "}\n"
        "export function parseManualInput(raw: string) {\n"
        "  return parseCurlForProvider(raw);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "server" / "src" / "app.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { parseManualInput } from "../../src/services/curlParser";\n'
        "function handle(req: any, res: any, path: string, method: string) {\n"
        "  if (path === '/api/import' && method === 'POST') {\n"
        "    return res.end(String(parseManualInput(req.body || '')));\n"
        "  }\n"
        "}\n"
        "export function start() {\n"
        "  return createServer((req, res) => handle(req, res, req.url, req.method));\n"
        "}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    eps = {n["id"] for n in graph["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:POST:/api/import" in eps
    assert "ep:ANY:/organizations/:id" not in eps
    assert "ep:ANY:/account_id=:id" not in eps
    assert not any(
        n.get("file", "").endswith("curlParser.ts")
        for n in graph["nodes"]
        if n["kind"] == "entrypoint"
    )


def test_imported_route_handler_called_from_listener_yields_entry(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "server" / "routes").mkdir(parents=True)
    (repo / "server" / "package.json").write_text('{"name": "srv"}\n', encoding="utf-8")
    (repo / "server" / "index.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { handle } from "./routes/dispatch";\n'
        "export function start() {\n"
        "  return createServer((req: any, res: any) => handle(req, res, req.url, req.method));\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "server" / "routes" / "dispatch.ts").write_text(
        "export function handle(req: any, res: any, path: string, method: string) {\n"
        "  if (path === '/api/x') {\n"
        "    return res.end('ok');\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    eps = {n["id"]: n for n in graph["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:ANY:/api/x" in eps
    assert eps["ep:ANY:/api/x"]["file"] == "server/routes/dispatch.ts"


def test_route_handler_passed_to_listener_by_reference_yields_entry(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "server" / "routes").mkdir(parents=True)
    (repo / "server" / "package.json").write_text('{"name": "srv"}\n', encoding="utf-8")
    (repo / "server" / "index.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { handle } from "./routes/dispatch";\n'
        "export function start() {\n"
        "  return createServer(handle);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "server" / "routes" / "dispatch.ts").write_text(
        "export function handle(req: any, res: any, path: string) {\n"
        "  if (path === '/api/x') {\n"
        "    return res.end('ok');\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    eps = {n["id"]: n for n in graph["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:ANY:/api/x" in eps
    assert eps["ep:ANY:/api/x"]["file"] == "server/routes/dispatch.ts"


def test_layered_imported_route_handler_yields_entry(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "server" / "routes").mkdir(parents=True)
    (repo / "server" / "package.json").write_text('{"name": "srv"}\n', encoding="utf-8")
    (repo / "server" / "index.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { app } from "./app";\n'
        "export function start() {\n"
        "  return createServer(app);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "server" / "app.ts").write_text(
        'import { createRouter } from "./router";\n'
        "export function app(req: any, res: any, path: string) {\n"
        "  return createRouter(req, res, path);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "server" / "router.ts").write_text(
        'import { handle } from "./routes/dispatch";\n'
        "export function createRouter(req: any, res: any, path: string) {\n"
        "  return handle(req, res, path);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "server" / "routes" / "dispatch.ts").write_text(
        "export function handle(req: any, res: any, path: string) {\n"
        "  if (path === '/api/x') {\n"
        "    return res.end('ok');\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    eps = {n["id"]: n for n in graph["nodes"] if n["kind"] == "entrypoint"}
    assert "ep:ANY:/api/x" in eps
    assert eps["ep:ANY:/api/x"]["file"] == "server/routes/dispatch.ts"


def _index_entrypoints(tmp_path: Path, repo: Path) -> dict[str, dict]:
    cache = tmp_path / "cache"
    assert main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)]) in (
        0,
        2,
    )
    graph = load_graph(repo / "docs" / "graph.json")
    return {n["id"]: n for n in graph["nodes"] if n["kind"] == "entrypoint"}


_DISPATCH_TS = (
    "export function handle(req: any, res: any, path: string) {\n"
    "  if (path === '/api/x') {\n"
    "    return res.end('ok');\n"
    "  }\n"
    "}\n"
)


def test_root_level_server_with_handler_passed_by_reference_yields_entry(
    tmp_path: Path,
) -> None:
    # (a) root-level index.ts, handler imported and passed by reference.
    repo = tmp_path / "repo"
    (repo / "routes").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "root-srv"}\n', encoding="utf-8")
    (repo / "index.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { handle } from "./routes/dispatch";\n'
        "createServer(handle).listen(8080);\n",
        encoding="utf-8",
    )
    (repo / "routes" / "dispatch.ts").write_text(_DISPATCH_TS, encoding="utf-8")
    eps = _index_entrypoints(tmp_path, repo)
    assert "ep:ANY:/api/x" in eps
    assert eps["ep:ANY:/api/x"]["file"] == "routes/dispatch.ts"


def test_root_level_layered_server_yields_entry(tmp_path: Path) -> None:
    # (b) index.ts createServer(app) -> app.ts -> router.ts -> dispatch.ts, all at root level.
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "layered"}\n', encoding="utf-8")
    (repo / "index.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { app } from "./app";\n'
        "createServer(app).listen(8080);\n",
        encoding="utf-8",
    )
    (repo / "app.ts").write_text(
        'import { route } from "./router";\n'
        "export function app(req: any, res: any) {\n"
        "  return route(req, res, req.url);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "router.ts").write_text(
        'import { handle } from "./dispatch";\n'
        "export function route(req: any, res: any, path: string) {\n"
        "  return handle(req, res, path);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "dispatch.ts").write_text(_DISPATCH_TS, encoding="utf-8")
    eps = _index_entrypoints(tmp_path, repo)
    assert "ep:ANY:/api/x" in eps
    assert eps["ep:ANY:/api/x"]["file"] == "dispatch.ts"


def test_monorepo_server_importing_shared_routes_yields_entry(tmp_path: Path) -> None:
    # (c) server/index.ts imports ../shared/routes.ts across package roots.
    repo = tmp_path / "repo"
    (repo / "server").mkdir(parents=True)
    (repo / "shared").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "mono", "private": true}\n', encoding="utf-8")
    (repo / "server" / "package.json").write_text('{"name": "srv"}\n', encoding="utf-8")
    (repo / "shared" / "package.json").write_text('{"name": "shared"}\n', encoding="utf-8")
    (repo / "server" / "index.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { handle } from "../shared/routes";\n'
        "export function start() {\n"
        "  return createServer(handle);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "shared" / "routes.ts").write_text(_DISPATCH_TS, encoding="utf-8")
    eps = _index_entrypoints(tmp_path, repo)
    assert "ep:ANY:/api/x" in eps
    assert eps["ep:ANY:/api/x"]["file"] == "shared/routes.ts"


def test_inline_arrow_and_same_file_route_literals_yield_entries(tmp_path: Path) -> None:
    # (d) literal inside the inline listener arrow, and in a same-file helper.
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "inline"}\n', encoding="utf-8")
    (repo / "inline.ts").write_text(
        'import { createServer } from "node:http";\n'
        "createServer((req: any, res: any) => {\n"
        "  const path = req.url;\n"
        "  if (path === '/api/x') {\n"
        "    return res.end('ok');\n"
        "  }\n"
        "}).listen(8080);\n",
        encoding="utf-8",
    )
    (repo / "same.ts").write_text(
        'import { createServer } from "node:http";\n'
        "function handle(req: any, res: any, path: string) {\n"
        "  if (path === '/api/y') {\n"
        "    return res.end('ok');\n"
        "  }\n"
        "}\n"
        "export function start() {\n"
        "  return createServer((req: any, res: any) => handle(req, res, req.url));\n"
        "}\n",
        encoding="utf-8",
    )
    eps = _index_entrypoints(tmp_path, repo)
    assert "ep:ANY:/api/x" in eps
    assert eps["ep:ANY:/api/x"]["file"] == "inline.ts"
    assert "ep:ANY:/api/y" in eps
    assert eps["ep:ANY:/api/y"]["file"] == "same.ts"


_CURL_PARSER_TS = (
    "export function parseCurl(url: string) {\n"
    "  const orgMatch = /organizations\\/([^/]+)/.exec(url);\n"
    "  if (orgMatch) {\n"
    "    return orgMatch[1];\n"
    "  }\n"
    "  const acctMatch = /account_id=([^&'\"]+)/.exec(url);\n"
    "  if (acctMatch) {\n"
    "    return acctMatch[1];\n"
    "  }\n"
    "  if (url === '/organizations/default') {\n"
    "    return 'default';\n"
    "  }\n"
    "  return null;\n"
    "}\n"
)


def test_url_parser_not_imported_by_any_listener_yields_no_entry(tmp_path: Path) -> None:
    # (e) URL literals in a helper that no listener-bearing file imports.
    repo = tmp_path / "repo"
    (repo / "server").mkdir(parents=True)
    (repo / "lib").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "parser-only"}\n', encoding="utf-8")
    (repo / "server" / "index.ts").write_text(
        'import { createServer } from "node:http";\n'
        "createServer((req: any, res: any) => res.end('ok')).listen(8080);\n",
        encoding="utf-8",
    )
    (repo / "lib" / "curlParser.ts").write_text(_CURL_PARSER_TS, encoding="utf-8")
    eps = _index_entrypoints(tmp_path, repo)
    assert "ep:ANY:/organizations/default" not in eps
    assert "ep:ANY:/organizations/:id" not in eps
    assert not any(n.get("file", "").endswith("curlParser.ts") for n in eps.values())


def test_server_imported_url_parser_regex_is_not_a_route(tmp_path: Path) -> None:
    # (f) src/server/index.ts imports src/services/curlParser.ts (same module root).
    # The parser is admitted by the import graph, but its unanchored JS regexes are
    # substring extraction, not whole-path route matches, so they yield no entrypoint.
    # Anchored regex routes in the same server still do.
    repo = tmp_path / "repo"
    (repo / "src" / "server").mkdir(parents=True)
    (repo / "src" / "services").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "same-root"}\n', encoding="utf-8")
    (repo / "src" / "server" / "index.ts").write_text(
        'import { createServer } from "node:http";\n'
        'import { parseCurl } from "../services/curlParser";\n'
        "export function handle(req: any, res: any) {\n"
        "  const path = req.url;\n"
        "  const m = /^\\/api\\/accounts\\/([^/]+?)(\\/refresh)?$/.exec(path);\n"
        "  if (m) {\n"
        "    return res.end(String(parseCurl(path)));\n"
        "  }\n"
        "  if (path === '/api/x') {\n"
        "    return res.end('ok');\n"
        "  }\n"
        "}\n"
        "createServer(handle).listen(8080);\n",
        encoding="utf-8",
    )
    (repo / "src" / "services" / "curlParser.ts").write_text(
        _CURL_PARSER_TS.replace(
            "  if (url === '/organizations/default') {\n    return 'default';\n  }\n", ""
        ),
        encoding="utf-8",
    )
    eps = _index_entrypoints(tmp_path, repo)
    assert "ep:ANY:/api/x" in eps
    assert "ep:ANY:/api/accounts/:id" in eps
    assert "ep:ANY:/organizations/:id" not in eps
    assert "ep:ANY:/account_id=:id" not in eps
    assert not any(n.get("file", "").endswith("curlParser.ts") for n in eps.values())
