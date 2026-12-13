# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Fastify route extraction and @fastify/autoload directory prefixing."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.indexer import run_index
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.store import IndexStore


def _index_fastify_files(tmp_path: Path) -> list[dict]:
    files = sorted(
        p
        for p in tmp_path.rglob("*")
        if p.is_file() and p.suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
    )
    plugin = TypeScriptPlugin()
    unit = IndexUnit(
        unit_id="ts:fastify",
        name="fastify",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = plugin.index_unit_tier2(unit, {})
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def test_fastify_factory_and_shorthand_with_options_object(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "server.ts").write_text(
        "import Fastify from 'fastify';\n"
        "\n"
        "const server = Fastify({ logger: true });\n"
        "\n"
        "function listItems() {}\n"
        "\n"
        "server.get('/health', async () => ({ ok: true }));\n"
        "server.post('/items', { schema: { body: { type: 'object' } } }, listItems);\n"
        "server.put('/items/:id', { preHandler: [] }, async () => {});\n"
        "server.patch('/items/:id', async () => {});\n"
        "server.delete('/items/:id', async () => {});\n"
        "server.head('/items', async () => {});\n"
        "server.options('/items', async () => {});\n"
    )

    routes = _index_fastify_files(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]): r for r in routes}

    assert ("GET", "/health") in by_key
    assert ("POST", "/items") in by_key
    assert by_key[("POST", "/items")]["symbol_fqname"] == "src.server.listItems"
    assert ("PUT", "/items/:id") in by_key
    assert ("PATCH", "/items/:id") in by_key
    assert ("DELETE", "/items/:id") in by_key
    assert ("HEAD", "/items") in by_key
    assert ("OPTIONS", "/items") in by_key
    assert len(routes) == 7


def test_fastify_route_declaration_object(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "routes.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "const HEALTH_URL = '/healthz';\n"
        "\n"
        "async function handleCreate() {}\n"
        "\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.route({\n"
        "    method: 'POST',\n"
        "    url: '/orders',\n"
        "    handler: handleCreate,\n"
        "  });\n"
        "\n"
        "  fastify.route({\n"
        "    method: ['GET', 'HEAD'],\n"
        "    url: HEALTH_URL,\n"
        "    handler: async () => ({ status: 'ok' }),\n"
        "  });\n"
        "}\n"
    )

    routes = _index_fastify_files(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]): r for r in routes}

    assert ("POST", "/orders") in by_key
    assert by_key[("POST", "/orders")]["symbol_fqname"] == "src.routes.handleCreate"
    assert ("GET", "/healthz") in by_key
    assert by_key[("GET", "/healthz")]["symbol_fqname"] == "src.routes.plugin"
    assert ("HEAD", "/healthz") in by_key
    assert len(routes) == 3


def test_fastify_plugin_async_and_fp_wrapper(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "plugins.ts").write_text(
        "import { FastifyPluginAsync, FastifyPluginAsyncTypebox } from 'fastify';\n"
        "import fp from 'fastify-plugin';\n"
        "\n"
        "export const typedPlugin: FastifyPluginAsync = async (app) => {\n"
        "  app.get('/typed', async () => ({ ok: true }));\n"
        "};\n"
        "\n"
        "export const typeboxPlugin: FastifyPluginAsyncTypebox = async (server) => {\n"
        "  server.post('/typebox', async () => ({ ok: true }));\n"
        "};\n"
        "\n"
        "export const wrappedPlugin = fp(async (instance) => {\n"
        "  instance.get('/wrapped', async () => ({ ok: true }));\n"
        "});\n"
    )

    routes = _index_fastify_files(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]): r for r in routes}

    assert ("GET", "/typed") in by_key
    assert by_key[("GET", "/typed")]["symbol_fqname"] == "src.plugins.typedPlugin"
    assert ("POST", "/typebox") in by_key
    assert by_key[("POST", "/typebox")]["symbol_fqname"] == "src.plugins.typeboxPlugin"
    assert ("GET", "/wrapped") in by_key
    assert by_key[("GET", "/wrapped")]["symbol_fqname"] == "src.plugins.wrappedPlugin"
    assert len(routes) == 3


def test_fastify_autoload_nested_routes_and_auto_prefix(tmp_path: Path) -> None:
    (tmp_path / "src" / "routes" / "api" / "tasks").mkdir(parents=True)
    (tmp_path / "src" / "routes" / "legacy").mkdir(parents=True)

    (tmp_path / "src" / "app.ts").write_text(
        "import { join } from 'node:path';\n"
        "import AutoLoad from '@fastify/autoload';\n"
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function app(fastify: FastifyInstance, opts: object) {\n"
        "  fastify.register(AutoLoad, {\n"
        "    dir: join(__dirname, 'routes'),\n"
        "    options: Object.assign({}, opts),\n"
        "  });\n"
        "}\n"
    )
    (tmp_path / "src" / "routes" / "home.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/', async () => ({ hello: 'world' }));\n"
        "}\n"
    )
    (tmp_path / "src" / "routes" / "api" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function (fastify: FastifyInstance) {\n"
        "  fastify.get('/', async () => ({ api: true }));\n"
        "}\n"
    )
    (tmp_path / "src" / "routes" / "api" / "tasks" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/', async () => []);\n"
        "  fastify.post('/', { schema: {} }, async () => ({ id: 1 }));\n"
        "  fastify.get('/:id', async () => ({ id: 1 }));\n"
        "  fastify.get('/download/csv', async () => '');\n"
        "}\n"
    )
    (tmp_path / "src" / "routes" / "legacy" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export const autoPrefix = '/v2/custom';\n"
        "\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/ping', async () => 'pong');\n"
        "}\n"
    )

    routes = _index_fastify_files(tmp_path)
    by_key = {(r["method"], r["route_or_trigger"]): r for r in routes}

    assert ("GET", "/") in by_key
    assert by_key[("GET", "/")]["symbol_fqname"] == "src.routes.home.plugin"
    assert ("GET", "/api") in by_key
    assert by_key[("GET", "/api")]["symbol_fqname"] == "src.routes.api.default"
    assert ("GET", "/api/tasks") in by_key
    assert ("POST", "/api/tasks") in by_key
    assert ("GET", "/api/tasks/:id") in by_key
    assert ("GET", "/api/tasks/download/csv") in by_key
    assert ("GET", "/legacy/v2/custom/ping") in by_key
    assert len(routes) == 7


def test_fastify_autoload_prefix_override_and_exported_only(tmp_path: Path) -> None:
    """@fastify/autoload README: ``prefixOverride`` overrides all other autoload prefix
    options (``options.prefix`` and the folder prefix; '' drops them), ``autoPrefix`` is
    appended to the folder prefix, and only exported values are read by autoload."""
    routes_dir = tmp_path / "src" / "routes"
    for sub in ("override", "dropped", "private", "cjs"):
        (routes_dir / sub).mkdir(parents=True)
    (tmp_path / "src" / "app.ts").write_text(
        "import AutoLoad from '@fastify/autoload';\n"
        "import { join } from 'node:path';\n"
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function app(fastify: FastifyInstance) {\n"
        "  fastify.register(AutoLoad, {\n"
        "    dir: join(__dirname, 'routes'),\n"
        "    options: { prefix: '/api' },\n"
        "  });\n"
        "}\n"
    )
    (routes_dir / "override" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "export const prefixOverride = '/custom';\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/a', async () => 'a');\n"
        "}\n"
    )
    (routes_dir / "dropped" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "export const prefixOverride = '';\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/b', async () => 'b');\n"
        "}\n"
    )
    (routes_dir / "private" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "const autoPrefix = '/ignored';\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/c', async () => autoPrefix);\n"
        "}\n"
    )
    (routes_dir / "cjs" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "module.exports = async function (fastify: FastifyInstance) {\n"
        "  fastify.get('/d', async () => 'd');\n"
        "};\n"
        "module.exports.autoPrefix = '/v3';\n"
    )
    (tmp_path / "src" / "standalone.ts").write_text(
        "import Fastify from 'fastify';\n"
        "export const autoPrefix = '/not-autoloaded';\n"
        "const app = Fastify();\n"
        "app.get('/e', async () => 'e');\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_fastify_files(tmp_path)}

    assert ("GET", "/custom/a") in routes
    assert ("GET", "/b") in routes
    assert ("GET", "/api/private/c") in routes
    assert ("GET", "/api/cjs/v3/d") in routes
    assert ("GET", "/e") in routes
    assert not any("ignored" in r or "not-autoloaded" in r for _, r in routes)


def test_fastify_autoload_prefix_override_keeps_outer_register_prefix(tmp_path: Path) -> None:
    """Fastify docs: a top-level ``register(AutoLoad, { prefix })`` prefixes the encapsulation
    context autoload runs in, so it survives a plugin's ``prefixOverride``, while
    ``options.prefix`` (forwarded to each plugin) is replaced by it."""
    routes_dir = tmp_path / "src" / "routes"
    for sub in ("override", "plain"):
        (routes_dir / sub).mkdir(parents=True)
    (tmp_path / "src" / "app.ts").write_text(
        "import AutoLoad from '@fastify/autoload';\n"
        "import { join } from 'node:path';\n"
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function app(fastify: FastifyInstance) {\n"
        "  fastify.register(AutoLoad, {\n"
        "    dir: join(__dirname, 'routes'),\n"
        "    prefix: '/outer',\n"
        "    options: { prefix: '/api' },\n"
        "  });\n"
        "}\n"
    )
    (routes_dir / "override" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "export const prefixOverride = '/custom';\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/a', async () => 'a');\n"
        "}\n"
    )
    (routes_dir / "plain" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/b', async () => 'b');\n"
        "}\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_fastify_files(tmp_path)}

    assert routes == {("GET", "/outer/custom/a"), ("GET", "/outer/api/plain/b")}


def test_fastify_inline_register_prefix_composes(tmp_path: Path) -> None:
    """Fastify docs: ``register(plugin, { prefix })`` prefixes every route of ``plugin``
    and nested registers compose outer-to-inner."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "server.ts").write_text(
        "import Fastify, { FastifyInstance } from 'fastify';\n"
        "\n"
        "const V1 = '/v1';\n"
        "const app = Fastify();\n"
        "app.get('/health', async () => 'ok');\n"
        "app.register(async (api) => {\n"
        "  api.get('/users', async () => []);\n"
        "  api.register(async (admin: FastifyInstance) => {\n"
        "    admin.route({ method: 'DELETE', url: '/users/:id', handler: async () => null });\n"
        "  }, { prefix: '/admin' });\n"
        "}, { prefix: V1 });\n"
        "app.register(async (open) => {\n"
        "  open.get('/status', async () => 'up');\n"
        "});\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_fastify_files(tmp_path)}

    assert routes == {
        ("GET", "/health"),
        ("GET", "/v1/users"),
        ("DELETE", "/v1/admin/users/:id"),
        ("GET", "/status"),
    }


def test_fastify_inline_register_prefix_with_shadowed_instance_name(tmp_path: Path) -> None:
    """Fastify docs example: ``fastify.register(function (fastify, opts, done) {...},
    { prefix: '/v1' })`` serves routes under ``/v1`` even when the plugin parameter
    reuses the outer instance name."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "server.ts").write_text(
        "import Fastify from 'fastify';\n"
        "\n"
        "const fastify = Fastify();\n"
        "fastify.get('/health', async () => 'ok');\n"
        "fastify.register(function (fastify, opts, done) {\n"
        "  fastify.get('/users', async () => []);\n"
        "  fastify.register(async (fastify) => {\n"
        "    fastify.post('/users', async () => null);\n"
        "  }, { prefix: '/admin' });\n"
        "  done();\n"
        "}, { prefix: '/v1' });\n"
    )

    routes = {(r["method"], r["route_or_trigger"]) for r in _index_fastify_files(tmp_path)}

    assert routes == {
        ("GET", "/health"),
        ("GET", "/v1/users"),
        ("POST", "/v1/admin/users"),
    }


def test_fastify_autoload_esm_url_and_mount_prefix(tmp_path: Path) -> None:
    (tmp_path / "src" / "routes" / "users").mkdir(parents=True)
    (tmp_path / "src" / "app.ts").write_text(
        "import AutoLoad from '@fastify/autoload';\n"
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function app(fastify: FastifyInstance) {\n"
        "  fastify.register(AutoLoad, {\n"
        "    dir: new URL('./routes', import.meta.url),\n"
        "    options: { prefix: '/v1' },\n"
        "  });\n"
        "}\n"
    )
    (tmp_path / "src" / "routes" / "users" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/me', async () => ({ id: 1 }));\n"
        "}\n"
    )

    routes = _index_fastify_files(tmp_path)
    assert [(r["method"], r["route_or_trigger"]) for r in routes] == [("GET", "/v1/users/me")]


def test_fastify_ignores_non_fastify_get_and_test_files(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "tests").mkdir(parents=True)
    (tmp_path / "src" / "store.ts").write_text(
        "const cache = new Map<string, string>();\n"
        "export function getVal(k: string) {\n"
        "  cache.get('/not-a-route');\n"
        "  cache.delete('/not-a-route');\n"
        "}\n"
    )
    (tmp_path / "tests" / "routes.test.ts").write_text(
        "import Fastify from 'fastify';\n"
        "const app = Fastify();\n"
        "app.get('/test-only', async () => ({}));\n"
    )

    routes = _index_fastify_files(tmp_path)
    assert routes == []


def test_fastify_incremental_reindex_on_autoload_change(tmp_path: Path) -> None:
    (tmp_path / "src" / "routes" / "tasks").mkdir(parents=True)
    (tmp_path / "package.json").write_text('{"name": "fastify-inc", "version": "1.0.0"}\n')
    app_file = tmp_path / "src" / "app.ts"
    app_file.write_text(
        "import { join } from 'node:path';\n"
        "import AutoLoad from '@fastify/autoload';\n"
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function app(fastify: FastifyInstance) {\n"
        "  fastify.register(AutoLoad, {\n"
        "    dir: join(__dirname, 'routes'),\n"
        "    options: { prefix: '/v1' },\n"
        "  });\n"
        "}\n"
    )
    (tmp_path / "src" / "routes" / "tasks" / "index.ts").write_text(
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function plugin(fastify: FastifyInstance) {\n"
        "  fastify.get('/', async () => []);\n"
        "}\n"
    )

    cache_dir = tmp_path / ".cache"
    index_db = RepoCachePaths.from_repo(tmp_path, cache_dir_override=cache_dir).index_db
    run_index(tmp_path, offline=True, force_full=True, cache_dir=cache_dir)

    with IndexStore(index_db) as store:
        eps = [ep for ep in list_entrypoints(store.conn) if ep["kind"] == "http"]
    assert [(e["method"], e["route_or_trigger"]) for e in eps] == [("GET", "/v1/tasks")]

    app_file.write_text(
        "import { join } from 'node:path';\n"
        "import AutoLoad from '@fastify/autoload';\n"
        "import { FastifyInstance } from 'fastify';\n"
        "\n"
        "export default async function app(fastify: FastifyInstance) {\n"
        "  fastify.register(AutoLoad, {\n"
        "    dir: join(__dirname, 'routes'),\n"
        "    options: { prefix: '/v2' },\n"
        "  });\n"
        "}\n"
    )
    run_index(tmp_path, offline=True, force_full=False, cache_dir=cache_dir)

    with IndexStore(index_db) as store:
        eps = [ep for ep in list_entrypoints(store.conn) if ep["kind"] == "http"]
    assert [(e["method"], e["route_or_trigger"]) for e in eps] == [("GET", "/v2/tasks")]
