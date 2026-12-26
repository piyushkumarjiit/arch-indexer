# ruff: noqa: E501
"""Fastify routes in untyped plugins, renamed instance types and chained calls.

Each shape is taken from public Fastify projects.
"""

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index


def _write(repo: Path, files: dict[str, str]) -> None:
    for rel, text in {"package.json": '{"dependencies": {"fastify": "5"}}', **files}.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)


def _index(repo: Path, cache: str = "cache") -> list[tuple[str, str]]:
    where = repo.parent / f"{repo.name}-{cache}"
    run_index(repo, offline=True, tier2_only=True, cache_dir=where)
    con = sqlite3.connect(RepoCachePaths.from_repo(repo, cache_dir_override=where).index_db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    return sorted((r["route_or_trigger"], resolve_route_auth_status(r)) for r in rows)


SHAPES = {
    "function plugin": (
        {
            "p.js": "module.exports = function (fastify, opts, done) { fastify.get('/a', async () => 'ok'); done() }"
        }
    ),
    "arrow plugin": (
        {
            "p.js": "module.exports = async (instance) => { instance.get('/a', async () => 'ok') } // fastify"
        }
    ),
    "named then exported": (
        {
            "p.js": "async function routes (fastify) { fastify.get('/a', async () => 'ok') }\nmodule.exports = routes"
        }
    ),
    "default export": (
        {"p.js": "export default async function (fastify) { fastify.get('/a', async () => 'ok') }"}
    ),
    "route object": (
        {
            "p.js": "module.exports = async (fastify) => { fastify.route({ method: 'GET', url: '/a', handler: async () => 'ok' }) }"
        }
    ),
    "renamed instance type": (
        {
            "p.ts": "import type { FastifyZod } from './types'\nexport async function routes (server: FastifyZod) { server.get('/a', async () => 'ok') }"
        }
    ),
    "chained call": (
        {
            "p.ts": "import Fastify from 'fastify'\nconst app = Fastify()\napp.withTypeProvider<Z>().get('/a', async () => 'ok')"
        }
    ),
    "typed alias": (
        {
            "p.ts": "import type { FastifyInstance } from 'fastify'\nexport async function routes (app: FastifyInstance) { const server = app.withTypeProvider<Z>()\n server.get('/a', async () => 'ok') }"
        }
    ),
    "type-annotated alias": (
        {
            "p.ts": "import type { FastifyInstance, FastifyZod } from './types'\nexport async function routes (app: FastifyInstance) { const server: FastifyZod = app.withTypeProvider<Z>()\n server.get('/a', async () => 'ok') }"
        }
    ),
    "chained factory withTypeProvider": (
        {
            "p.ts": "import Fastify from 'fastify'\nconst server = Fastify().withTypeProvider<Z>()\nserver.get('/a', async () => 'ok')"
        }
    ),
}

# Not Fastify, although a method has the same name.
OTHER = {
    "express app": "const express = require('express') // not fastify\nconst app = express()\napp.get('/a', (q, s) => s.end())",
    "request helper": "// fastify\nfunction load (client) { return client.get('/a') }\nload(x)",
}


@pytest.mark.parametrize("name", SHAPES)
def test_route_is_listed(tmp_path: Path, name: str) -> None:
    _write(tmp_path / "app", SHAPES[name])
    assert [route for route, _ in _index(tmp_path / "app")] == ["/a"]


def test_other_get_call_is_not_a_fastify_route(tmp_path: Path) -> None:
    _write(tmp_path / "app", {"x.js": OTHER["request helper"]})
    assert _index(tmp_path / "app") == []


def test_express_route_is_listed_once(tmp_path: Path) -> None:
    _write(tmp_path / "app", {"x.js": OTHER["express app"]})
    assert len(_index(tmp_path / "app")) == 1


@pytest.mark.parametrize("type_name", ["FastifyRequest", "FastifyReply", "FastifyError"])
def test_non_instance_fastify_type_is_not_a_route(tmp_path: Path, type_name: str) -> None:
    _write(
        tmp_path / "app",
        {
            "p.ts": (
                f"import type {{ {type_name} }} from 'fastify'\n"
                f"export async function helper (x: {type_name}) {{ x.get('/a', async () => 'ok') }}"
            )
        },
    )
    assert _index(tmp_path / "app") == []


def test_chained_register_preserves_prefix(tmp_path: Path) -> None:
    _write(
        tmp_path / "app",
        {
            "p.ts": (
                "import Fastify from 'fastify'\n"
                "const app = Fastify()\n"
                "app.withTypeProvider<Z>().register(async (instance) => { instance.get('/a', async () => 'ok') }, { prefix: '/v1' })\n"
                "app.register(async () => {}).register(async (instance) => { instance.get('/b', async () => 'ok') }, { prefix: '/v2' })"
            )
        },
    )
    assert [route for route, _ in _index(tmp_path / "app")] == ["/v1/a", "/v2/b"]


def test_with_type_provider_alias_is_scoped_to_enclosing_function(tmp_path: Path) -> None:
    _write(
        tmp_path / "app",
        {
            "p.ts": (
                "import type { FastifyInstance } from 'fastify'\n"
                "export async function a (app: FastifyInstance) {\n"
                "  const server = app.withTypeProvider<Z>()\n"
                "  server.get('/a', async () => 'ok')\n"
                "}\n"
                "export async function b (app: FastifyInstance, httpClient: any) {\n"
                "  const server = httpClient\n"
                "  server.get('/external', { timeout: 1000 })\n"
                "}\n"
            )
        },
    )
    assert [route for route, _ in _index(tmp_path / "app")] == ["/a"]


def test_incremental_autoload_widens_to_renamed_instance_type(tmp_path: Path) -> None:
    _write(
        tmp_path / "app",
        {
            "src/app.ts": (
                "import { join } from 'node:path'\n"
                "import AutoLoad from '@fastify/autoload'\n"
                "import type { FastifyInstance } from 'fastify'\n"
                "export default async function app(fastify: FastifyInstance) {\n"
                "  fastify.register(AutoLoad, { dir: join(__dirname, 'routes'), options: { prefix: '/v1' } })\n"
                "}\n"
            ),
            "src/routes/items/index.ts": (
                "import type { FastifyZod } from '../../types'\n"
                "export default async function routes(server: FastifyZod) {\n"
                "  server.get('/', async () => [])\n"
                "}\n"
            ),
        },
    )
    assert [route for route, _ in _index(tmp_path / "app")] == ["/v1/items"]

    (tmp_path / "app" / "src" / "app.ts").write_text(
        "import { join } from 'node:path'\n"
        "import AutoLoad from '@fastify/autoload'\n"
        "import type { FastifyInstance } from 'fastify'\n"
        "export default async function app(fastify: FastifyInstance) {\n"
        "  fastify.register(AutoLoad, { dir: join(__dirname, 'routes'), options: { prefix: '/v2' } })\n"
        "}\n"
    )
    assert [route for route, _ in _index(tmp_path / "app")] == ["/v2/items"]

    (tmp_path / "app" / "src" / "routes" / "items" / "index.ts").write_text(
        "import type { FastifyZod } from '../../types'\n"
        "export default async function routes(server: FastifyZod) {\n"
        "  server.get('/list', async () => [])\n"
        "}\n"
    )
    assert [route for route, _ in _index(tmp_path / "app")] == ["/v2/items/list"]
