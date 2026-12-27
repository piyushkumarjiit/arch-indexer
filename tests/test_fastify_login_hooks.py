# ruff: noqa: E501
"""Login rules behind Fastify hooks written where the instance is made."""

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index


def _statuses(repo: Path, files: dict[str, str], path: str, cache: str = "cache") -> set[str]:
    for rel, text in {"package.json": '{"dependencies": {"fastify": "5"}}', **files}.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    where = repo.parent / f"{repo.name}-{cache}"
    run_index(repo, offline=True, tier2_only=True, cache_dir=where)
    con = sqlite3.connect(RepoCachePaths.from_repo(repo, cache_dir_override=where).index_db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    return {resolve_route_auth_status(r) for r in rows if path.endswith(r["route_or_trigger"])}


PROTECTED: dict[str, tuple[dict[str, str], str]] = {
    "jwt await /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own schema controller /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addSchema({ $id: 'h', type: 'object', properties: { authorization: { default: 'Bearer x' } } })
app.addHook('preValidation', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own hook after a throw in a try /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
try { app.get('/a', async () => { return 'ok' }); JSON.parse('x') } catch (err) {}
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
module.exports = app
""",
        },
        "/a",
    ),
    "own hook after done /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register((fastify, opts, done) => { fastify.get('/a', async () => { return 'ok' }); done(); fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) })
module.exports = app
""",
        },
        "/a",
    ),
    "plugin with object options /v1/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (sub) => {
  sub.get('/a', { onRequest: async (req) => { await req.jwtVerify() } }, async () => 'secret')
}, { prefix: '/v1' })
module.exports = app
""",
        },
        "/v1/a",
    ),
}


@pytest.mark.parametrize("name", PROTECTED)
def test_route_behind_a_recognised_hook_is_protected(tmp_path: Path, name: str):
    files, path = PROTECTED[name]
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", files, path) == {"protected"}


APP = """\
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 's' })
%s
"""
GUARD = "async (request) => { await request.jwtVerify() }"


def _rows(where: Path, repo: Path) -> list[tuple[str, str]]:
    con = sqlite3.connect(RepoCachePaths.from_repo(repo, cache_dir_override=where).index_db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    return sorted((r["route_or_trigger"], resolve_route_auth_status(r)) for r in rows)


def test_a_change_in_another_file_updates_the_rule(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    files = {
        "app.js": APP % f"app.addHook('onRequest', {GUARD})\napp.get('/a', async () => 'ok')",
        "other.js": "module.exports = 1\n",
    }
    assert _statuses(repo, files, "/a") == {"protected"}
    assert _statuses(
        repo, {"other.js": "module.exports = (x) => x.addHook('onRequest', guest)\n"}, "/a"
    ) == {"not_determined"}
    assert _statuses(
        repo, {"other.js": "module.exports = (x) => x.addHook('onRequest', guest)\n"}, "/a", "full"
    ) == {"not_determined"}
    assert _rows(tmp_path / "repo-cache", repo) == _rows(tmp_path / "repo-full", repo)
    assert _statuses(repo, files, "/a") == {"protected"}
