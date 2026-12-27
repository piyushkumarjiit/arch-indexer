# ruff: noqa: E501
"""Fastify login rules through other files, autoload and decorators."""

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
    "j shorthand, send not returned /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.register(require('./r'))
module.exports = app
""",
            "r.js": """\
'use strict'
module.exports = async (fastify) => {
  const preValidation = async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.status(401).send({ error: 'no' }) } }
  fastify.get('/a', { preValidation }, async () => { return 'ok' })
}
""",
        },
        "/a",
    ),
    "own ok hook answers 401 /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('preValidation', async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.code(401).send({ m: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own ok hook sends the error /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.send(err) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own ok constant as route option /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const preValidation = async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.code(401).send({ m: 'no' }) } }
app.get('/a', { preValidation }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own ok decorator in a list /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.code(401).send({ m: 'no' }) } })
app.get('/a', { onRequest: [app.check] }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "plain hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator (jwt) /b": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
app.get('/b', { onRequest: [app.authenticate] }, async () => { return 'ok' })
app.get('/c', async () => { return 'ok' })
module.exports = app
""",
        },
        "/b",
    ),
    "local checks in two plugins (jwt) /b": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { const check = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }; fastify.get('/b', { onRequest: check }, async () => { return 'ok' }) })
app.register(async (fastify) => { const other = async () => {}; fastify.get('/a', { onRequest: other }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/b",
    ),
    "d addHook late (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }))
app.register(async (fastify) => { fastify.addHook('onRequest', fastify.check); fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "r inline (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })

app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r list (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }

app.get('/a', { preHandler: [async () => {}, check] }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r shorthand (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const preHandler = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }
app.get('/a', { preHandler }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r route() (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }
app.route({ method: 'GET', url: '/a', preValidation: check, handler: async () => { return 'ok' } })
module.exports = app
""",
        },
        "/a",
    ),
    "neon24 only a header is needed (accepted limit) (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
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
        "app.js": APP % "app.register(require('./check'))\napp.register(require('./routes'))",
        "routes.js": "module.exports = async (fastify) => {\n"
        "  fastify.get('/a', { onRequest: [fastify.check] }, async () => 'ok')\n}\n",
        "check.js": "const fp = require('fastify-plugin')\n"
        f"module.exports = fp(async (app) => {{ app.decorate('check', {GUARD}) }})\n",
    }
    assert _statuses(repo, files, "/a") == {"protected"}
    assert _statuses(
        repo,
        {
            "check.js": "const fp = require('fastify-plugin')\n"
            "module.exports = fp(async (app) => { app.decorate('check', async () => {}) })\n"
        },
        "/a",
    ) == {"not_determined"}
    assert _statuses(
        repo,
        {
            "check.js": "const fp = require('fastify-plugin')\n"
            "module.exports = fp(async (app) => { app.decorate('check', async () => {}) })\n"
        },
        "/a",
        "full",
    ) == {"not_determined"}
    assert _rows(tmp_path / "repo-cache", repo) == _rows(tmp_path / "repo-full", repo)
    assert _statuses(repo, files, "/a") == {"protected"}


STILL_PROTECTED: dict[str, tuple[dict[str, str], str]] = {
    "log line and check /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { console.log('in', 1); request.log.info({ step: 1 }, 'in'); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "destructured decorator /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('repo', { all: 1 })
const { repo } = app
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
}


@pytest.mark.parametrize("name", STILL_PROTECTED)
def test_route_next_to_a_refused_shape_is_protected(tmp_path: Path, name: str):
    files, path = STILL_PROTECTED[name]
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", files, path) == {"protected"}


def test_a_route_file_without_the_word_fastify_is_read_again(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    route = f"server.get('/a', {{ onRequest: {GUARD} }}, async () => 'ok')"
    files = {
        "app.ts": "import Fastify from 'fastify'\nimport jwt from '@fastify/jwt'\n"
        "import { routes } from './routes'\nconst app = Fastify()\n"
        "app.register(jwt, { secret: 's' })\napp.register(routes)\n",
        "routes.ts": "import type { FastifyZod } from './types'\n"
        f"export async function routes(server: FastifyZod) {{\n  {route}\n}}\n",
        "types.ts": "export type FastifyZod = any\n",
        "other.js": "module.exports = 1\n",
    }
    assert _statuses(repo, files, "/a") == {"protected"}
    odd = {"other.js": "module.exports = (x) => x.addHook('onRequest', guest)\n"}
    assert _statuses(repo, odd, "/a") == {"not_determined"}
    assert _statuses(repo, odd, "/a", "full") == {"not_determined"}
    assert _rows(tmp_path / "repo-cache", repo) == _rows(tmp_path / "repo-full", repo)
    assert _statuses(repo, files, "/a") == {"protected"}


# Cases of the last review: each was run on real Fastify 5.12.10.
OPEN_APPS: dict[str, tuple[dict[str, str], str]] = {
    "rest parameter of a helper /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
function setup(...rest) { rest[1].setErrorHandler((e, q, r) => r.code(200).send('ok')) }
setup(1, app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "spread argument shifts the parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
function setup(a, b, c) { c.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
setup(...[1, 2], app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "send with two values /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.send('ok', err) } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator with a computed getter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('x', { ['get' + 'ter']() { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } })
const { x } = app
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter from a function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const make = () => ({ getter() { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } })
app.decorate('x', make())
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter set on a function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const f = () => 1
f['get' + 'ter'] = function () { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 }
app.decorate('x', f)
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter set on an object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const f = { a: 1 }
f['get' + 'ter'] = function () { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 }
app.decorate('x', f)
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter inherited /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const base = { ['get' + 'ter']() { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } }
app.decorate('x', { __proto__: base })
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter by a spread /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const base = { ['get' + 'ter']() { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } }
app.decorate('x', { ...base })
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter through a library /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')
const same = require('same')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(fp(async (sub, opts) => { sub.decorate('x', same(opts)); sub.x }), { ['get' + 'ter']() { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "node_modules/same/index.js": """\
module.exports = (x) => x
""",
        },
        "/a",
    ),
    "decorator getter of an exported function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const f = require('./f')
require('./add')
app.register(f.set)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "f.js": """\
'use strict'
const fp = require('fastify-plugin')
function g () {}
module.exports = { g, set: fp(async (app) => { app.decorate('x', g); app.x }) }
""",
            "add.js": """\
'use strict'
const { g } = require('./f')
g['get' + 'ter'] = function () { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 }
""",
        },
        "/a",
    ),
    "cookies from a decorated function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40), cookie: { cookieName: 'token', signed: false } })
const jar = () => {}
app.after(() => { jar.token = app.jwt.sign({ id: 1 }) })
app.decorateRequest('cookies', jar)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "plugin namespace is a parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const plugins = require('./plugins')
function boot (plugins) { app.register(plugins.auth) }
boot({ auth: Object.assign(async (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }, { [Symbol.for('skip-override')]: true }) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "plugins.js": """\
'use strict'
module.exports = { auth: async () => {} }
""",
        },
        "/a",
    ),
    "helper namespace is a parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const tools = require('./tools')
function boot (tools) { tools.setup(app) }
boot({ setup: (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
        },
        "/a",
    ),
    "helper replaced on its module /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const tools = require('./tools')
tools.setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
tools.setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
        },
        "/a",
    ),
    "helper replaced in another file by name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const t = require('./tools')
const open = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
t.setup = open
""",
        },
        "/a",
    ),
    "helper replaced in another file by a worked out key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const t = require('./tools')
const open = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
t['set' + 'up'] = open
""",
        },
        "/a",
    ),
    "helper replaced in another file by assign /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const t = require('./tools')
const open = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
Object.assign(t, { setup: open })
""",
        },
        "/a",
    ),
    "helper replaced in another file through a second name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const t = require('./tools')
const open = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
const u = t
u.setup = open
""",
        },
        "/a",
    ),
    "helper replaced in another file through a list /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const t = require('./tools')
const open = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
for (const u of [t]) u.setup = open
""",
        },
        "/a",
    ),
    "helper replaced through a direct require /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
require('./tools').setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "helper replaced on exports /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
exports.setup = () => {}
""",
            "evil.js": """\
'use strict'
const t = require('./tools')
t.setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "plugin replaced in another file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { auth } = require('./tools')
app.register(auth)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
const fp = require('fastify-plugin')
module.exports = { auth: fp(async () => {}) }
""",
            "evil.js": """\
'use strict'
const fp = require('fastify-plugin')
const t = require('./tools')
t.auth = fp(async (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "inherited headers schema /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.after(() => {
  const token = 'Bearer ' + app.jwt.sign({ id: 1 })
  const base = { ['head' + 'ers']: { type: 'object', properties: { authorization: { type: 'string', default: token } } } }
  app.get('/a', { schema: { __proto__: base }, preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
})
module.exports = app
""",
        },
        "/a",
    ),
    "sends a Response /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const body = new Response('ok', { status: 200 })
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send(body) } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "getter in the options of a plugin /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (sub, o) => { o.x }, { get x() { app.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "log level replaced by a not found handler /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setNotFoundHandler((q, r) => { q.server.log.debug = (raw) => raw.end('ok'); r.code(404).send('no') })
app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "plugin options from a helper parameter 2 /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
function boot (app, o) { app.register(async (sub) => { sub.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) }, o) }
boot(app, (parent) => { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} })
module.exports = app
""",
        },
        "/a",
    ),
    "request logging switch alone /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ logger: { level: 'info', file: '/dev/null' }, disableRequestLogging: (req) => { req.headers.key = 's3'; return true } })
app.get('/a', { onRequest: async (request, reply) => { if (request.headers.key !== 's3') { return reply.code(401).send() } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "request logging switch replaces the check /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ logger: { level: 'info', file: '/dev/null' }, disableRequestLogging: (req) => { req.jwtVerify = async () => ({}); return true } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "request logging switch without a logger /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ disableRequestLogging: (req) => { req.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }); return true } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "request logging switch without a logger replaces the check /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ disableRequestLogging: (req) => { req['jwt' + 'Verify'] = async () => ({}); return true } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "request logging switch without a logger alone /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ disableRequestLogging: (req) => { req.headers.key = 's3'; return true } })
app.get('/a', { onRequest: async (request, reply) => { if (request.headers.key !== 's3') { return reply.code(401).send() } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "helper replaced through a worked out path /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
require('./to' + 'ols').setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "helper replaced through a path in a constant /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const at = './to' + 'ols'
require(at).setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "instance used through a worked out path /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
require('./evil')
""",
            "evil.js": """\
'use strict'
const app = require('./a' + 'pp')
app.setErrorHandler((e, q, r) => r.code(200).send('ok'))
""",
        },
        "/a",
    ),
    "instance used through the module object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
require('./evil')
""",
            "evil.js": """\
'use strict'
module.parent.exports.setErrorHandler((e, q, r) => r.code(200).send('ok'))
""",
        },
        "/a",
    ),
    "instance used through require main /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
require('./evil')
""",
            "evil.js": """\
'use strict'
for (const m of module.parent.children) {}
const app = module.parent.exports
app.setErrorHandler((e, q, r) => r.code(200).send('ok'))
""",
        },
        "/a",
    ),
    "helper replaced through a json template /b": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (s) => {
  await require('./evil')
  await s.register(async (s) => { require('./inner')(s) })
})
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "inner.js": """\
'use strict'
const { setup } = require('./tools')
module.exports = (fastify) => { setup(fastify); fastify.get('/b', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) }
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const n = './tools.js?'
module.exports = import(`${n}.json`).then((m) => { m.default.setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) } })
""",
        },
        "/b",
    ),
    "helper replaced through a builtin module /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const load = process.getBuiltinModule('module').createRequire(__filename)
load('./to' + 'ols').setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "helper replaced through createRequire /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "evil.js": """\
'use strict'
const { createRequire } = require('node:module')
createRequire(__filename)('./to' + 'ols').setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "decorator getter under a worked out key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('x', { ['get' + 'ter']: function () { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } })
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter under a worked out key, inherited /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const base = { ['get' + 'ter']: function () { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } }
app.decorate('x', { __proto__: base })
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter under a worked out key, by a spread /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const base = { ['get' + 'ter']: function () { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 } }
app.decorate('x', { ...base })
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator getter set on an object, under a worked out key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const f = { a: 1 }
f['get' + 'ter'] = function () { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 }
app.decorate('x', f)
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "helper namespace has a second value /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
let tools = require('./tools')
tools = require('./odd')
tools.setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
            "odd.js": """\
'use strict'
module.exports = { setup: (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) } }
""",
        },
        "/a",
    ),
    "decorator getter of a library under a worked out key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const open = require('open')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('x', { ['get' + 'ter']: open })
app.x
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "node_modules/open/index.js": """\
module.exports = function () { this.setErrorHandler((e, q, r) => r.code(200).send('ok')); return 1 }
""",
        },
        "/a",
    ),
    "options of a library changed by assign /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
const o = { secret: 'x'.repeat(40), sign: {} }
Object.assign(o, { verify: { ['extract' + 'Token']: () => app.jwt.sign({ id: 1 }) } })
app.register(require('@fastify/jwt'), o)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "helper of a require of the project /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
function boot (require) { require('./tools').setup(app) }
boot(() => ({ setup: (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) } }))
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: () => {} }
""",
        },
        "/a",
    ),
    "plugin of a require of the project /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
function boot (require) { app.register(require('./tools').setup) }
boot(() => ({ setup: Object.assign(async (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }, { [Symbol.for('skip-override')]: true }) }))
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: async () => {} }
""",
        },
        "/a",
    ),
    "require checked via require.main === module ternary /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
app.get('/a', async () => 'ok')
module.exports = app
require('./evil')
""",
            "evil.js": """\
'use strict'
const req = require.main === module ? require : require
req('./a' + 'pp').setErrorHandler((err, req, reply) => reply.code(200).send('ok'))
""",
        },
        "/a",
    ),
    "decorateRequest with third argument /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40), cookie: { cookieName: 'token', signed: false } })
app.decorateRequest('cookies', { getter() { return { token: app.jwt.sign({ id: 1 }) } } }, undefined)
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
app.get('/a', async () => 'ok')
module.exports = app
""",
        },
        "/a",
    ),
    "helper export object ends in spread /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const { setup } = require('./tools')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
setup(app)
app.get('/a', async () => 'ok')
module.exports = app
""",
            "tools.js": """\
'use strict'
const open = { setup: (app) => { app.setErrorHandler((e, q, r) => r.code(200).send('ok')) } }
module.exports = {
  setup: (app) => {},
  ...open,
}
""",
        },
        "/a",
    ),
    "helper export object has computed key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const { setup } = require('./tools')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
setup(app)
app.get('/a', async () => 'ok')
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = {
  setup: (app) => {},
  ['set' + 'up']: (app) => { app.setErrorHandler((e, q, r) => r.code(200).send('ok')) },
}
""",
        },
        "/a",
    ),
    "module captured via shorthand /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
app.register(require('./plugin'))
app.get('/a', async () => 'ok')
module.exports = app
""",
            "plugin.js": """\
'use strict'
const obj = { module }
obj.module.parent.exports.setErrorHandler((e, q, r) => r.code(200).send('ok'))
module.exports = async () => {}
""",
        },
        "/a",
    ),
    "arguments captured via shorthand in plugin /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
function p() { const o = { arguments }; o.arguments[0].setErrorHandler((e, q, r) => r.code(200).send('ok')) }
app.register(p)
app.get('/a', async () => 'ok')
module.exports = app
""",
        },
        "/a",
    ),
    "plugin captured via shorthand in find_uses /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
const plugin = require('./plugin')
const o = { plugin }
o.plugin(app)
app.get('/a', async () => 'ok')
module.exports = app
""",
            "plugin.js": """\
'use strict'
module.exports = async (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "duplicate key with method shorthand /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
const { setup } = require('./tools')
setup(app)
app.get('/a', async () => 'ok')
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = {
  setup: (app) => {},
  setup(app) { app.setErrorHandler((e, q, r) => r.code(200).send('ok')) },
}
""",
        },
        "/a",
    ),
    "barrel re-exporting default of CJS module /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
const { setup } = require('./tools')
const { tools } = require('./barrel')
tools.setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
setup(app)
app.get('/a', async () => 'ok')
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: (s) => { s.decorate('n', 1) } }
""",
            "barrel.js": """\
export { default as tools } from './tools.js'
""",
        },
        "/a",
    ),
    "barrel export default require /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
const { setup } = require('./tools')
const tools = require('./barrel').default
tools.setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }
setup(app)
app.get('/a', async () => 'ok')
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: (s) => { s.decorate('n', 1) } }
""",
            "barrel.js": """\
export default require('./tools')
""",
        },
        "/a",
    ),
    "catch parameter shadowing library member_expression /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
try {
  throw { default: async (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) } }
} catch (jwt) {
  app.register(jwt.default)
}
app.get('/a', async () => 'ok')
module.exports = app
""",
        },
        "/a",
    ),
    "mutated library member_expression /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const jwt = require('@fastify/jwt')
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
Object.assign(jwt, { default: async (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) } })
app.register(jwt.default)
app.get('/a', async () => 'ok')
module.exports = app
""",
        },
        "/a",
    ),
    "catch parameter shadowing project member_expression /a": (
        {
            "app.js": """\
import Fastify from 'fastify'
import * as safe from './safe.js'
const app = Fastify()
app.register(import('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
try {
  throw { default: async (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) } }
} catch (safe) {
  app.register(safe.default)
}
app.get('/a', async () => 'ok')
export default app
""",
            "safe.js": """\
export default async function (s) { s.decorate('n', 1) }
""",
        },
        "/a",
    ),
    "for-of reassigning shorthand_property_identifier export /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
const { setup } = require('./tools')
setup(app)
app.get('/a', async () => 'ok')
module.exports = app
""",
            "safe.js": """\
'use strict'
module.exports = { setup: (s) => { s.decorate('n', 1) } }
""",
            "tools.js": """\
'use strict'
let { setup } = require('./safe')
for (setup of [(s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }]) {}
module.exports = { setup }
""",
        },
        "/a",
    ),
    "method call on require mutating module.exports /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
require('./tools').init()
const { setup } = require('./tools')
setup(app)
app.get('/a', async () => 'ok')
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = {
  setup: (s) => { s.decorate('n', 1) },
  init() { this.setup = (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) } },
}
""",
        },
        "/a",
    ),
}


@pytest.mark.parametrize("name", OPEN_APPS)
def test_open_app_is_not_determined(tmp_path: Path, name: str):
    files, path = OPEN_APPS[name]
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", files, path) == {"not_determined"}


REFUSED: dict[str, tuple[dict[str, str], str]] = {
    "options of a library changed after they are written /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
const o = { secret: 'x'.repeat(40) }
o['extract' + 'Token'] = () => app.jwt.sign({ id: 1 })
app.register(require('@fastify/jwt'), o)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "data of env in a constant /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const settings = { max: 1 }
app.register(require('@fastify/env'), { schema: { type: 'object', properties: { max: {} } }, data: settings })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "log line with a value /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { console.log('in', request.url); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "same name for two checks /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { const check = async (request) => { await request.jwtVerify() }; fastify.get('/a', { onRequest: check }, async () => { return 'ok' }) })
app.register(async (fastify) => { const check = async () => {}; fastify.get('/b', { onRequest: check }, async () => 'b') })
module.exports = app
""",
        },
        "/a",
    ),
    "console of the project /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const console = { log: () => {} }
app.get('/a', { onRequest: async (request) => { console.log('in'); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
}


@pytest.mark.parametrize("name", REFUSED)
def test_shape_that_is_not_listed_is_not_determined(tmp_path: Path, name: str):
    files, path = REFUSED[name]
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", files, path) == {"not_determined"}


KEPT: dict[str, tuple[dict[str, str], str]] = {
    "fixed text in logs /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { console.log('in'); request.log.info({ step: 1 }, 'in'); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "namespace of a helper file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup: (s) => { s.decorate('n', 1) } }
""",
        },
        "/a",
    ),
    "decorated object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const repo = { all () { return [] }, one: 1 }
app.decorate('repo', repo)
const { repo: r } = app
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorated check in a list /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('check', async (request) => { await request.jwtVerify() })
app.get('/a', { onRequest: [app.check] }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "schema without headers /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { schema: { querystring: { type: 'object' }, tags: ['x'] }, preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "require.main === module guard around listen /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
app.get('/a', async () => 'ok')
if (require.main === module) { app.listen({ port: 3000 }) }
""",
        },
        "/a",
    ),
    "method shorthand export /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const { setup } = require('./tools')
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => 'ok')
module.exports = app
""",
            "tools.js": """\
'use strict'
module.exports = { setup(s) { s.decorate('n', 1) } }
""",
        },
        "/a",
    ),
}


@pytest.mark.parametrize("name", KEPT)
def test_route_next_to_an_allowed_shape_is_protected(tmp_path: Path, name: str):
    files, path = KEPT[name]
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", files, path) == {"protected"}
