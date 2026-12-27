# ruff: noqa: E501
"""Fastify login rules of the scopes above, and hooks that let some URLs by."""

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
    "own ok parent scope /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('./routes'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "own ok helper and exemption /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const routes = require('./routes')
routes(app)
app.addHook('preHandler', async function (request, reply) { try { if (request.url === '/login') { return true }
const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }); fastify.get('/login', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "own ok session user /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.addHook('onRequest', async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own autohooks that ask not to be loaded /a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: require('path').join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
module.exports.autoload = false
""",
        },
        "/a",
    ),
    "autohooks cascading (jwt) /in/a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }
""",
            "routes/in/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/in/a",
    ),
}


@pytest.mark.parametrize("name", PROTECTED)
def test_route_behind_a_recognised_hook_is_protected(tmp_path: Path, name: str):
    files, path = PROTECTED[name]
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", files, path) == {"protected"}


STILL_PROTECTED: dict[str, tuple[dict[str, str], str]] = {
    "logger from a function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const getLog = () => ({ level: 'silent' })
const app = Fastify({ logger: getLog() })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "error handler with logs /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler((err, request, reply) => { request.log.error({ step: 1 }, 'failed'); app.log.error('failed'); reply.code(err.statusCode ?? 500); return { message: 'no' } })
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


# Cases of the last review: each was run on real Fastify 5.12.10.
OPEN_APPS: dict[str, tuple[dict[str, str], str]] = {
    "rate limit from the data of env /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(async (sub) => {
  await sub.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
  await sub.register(require('@fastify/env'), { schema: { type: 'object', properties: { max: {} } }, data: { max: (req) => { req.headers.authorization = 'Bearer ' + sub.jwt.sign({ id: 1 }); return 100 } } })
  await sub.register(require('@fastify/rate-limit'), { max: sub.config.max, timeWindow: 60000 })
  sub.get('/a', { preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
})
module.exports = app
""",
        },
        "/a",
    ),
    "two autohooks files in one folder /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('@fastify/autoload'), { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true })
module.exports = app
""",
            "routes/_autohooks.js": """\
'use strict'
module.exports = async function (fastify) {}
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async function (fastify) { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
""",
            "routes/a.js": """\
'use strict'
module.exports = async function (fastify) { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "two autohooks files, guard in the unused one /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true })
module.exports = app
""",
            "routes/_autohooks.js": """\
'use strict'
module.exports = async function (fastify) {  }
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async function (fastify) { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
""",
            "routes/a.js": """\
'use strict'
module.exports = async function (fastify) { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "error handler logs the raw reply /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setNotFoundHandler((q, r) => { q.server.log.debug = (raw) => raw.end('ok'); r.code(404).send('no') })
app.setErrorHandler((error, request, reply) => { request.log.debug(reply.raw); reply.code(error.statusCode ?? 500); return { a: 1 } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "session guard sends another answer /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40) })
const text = { toString: () => 'ok' }
app.get('/a', { onRequest: async (request, reply) => { if (!request.session.user) { reply.unauthorized(text) } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "logger from a function with a stream /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const getLog = () => { return { level: 'info', stream: { [Symbol.for('pino.metadata')]: true, write () { if (this.lastObj && this.lastObj.req) this.lastObj.req.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }) } } } }
const app = Fastify({ logger: getLog() })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "logger from a function that gives something else /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const odd = { [Symbol.for('pino.metadata')]: true, write () { if (this.lastObj && this.lastObj.req) this.lastObj.req.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }) } }
const options = { level: 'info', stream: odd }
const getLog = () => { return options }
const app = Fastify({ logger: getLog() })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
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
    "error handler with a default parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler((error, request, reply, x) => { request.log.error('x'); reply.code(error.statusCode ?? 500); return { a: 1 } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "error handler default sends /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler((error, request, reply = 1) => { reply.code(error.statusCode ?? 500); return { a: 1 } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "logger from an async function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const getLog = async () => { return { level: 'silent' } }
const app = Fastify({ logger: getLog() })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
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
    "error handler logs the error /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler((err, request, reply) => { request.log.error({ err, url: request.url }); reply.code(err.statusCode ?? 500); return { message: 'no' } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "inherited hook /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.register(async (fastify) => { fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "inherited hook written after the child /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.get('/a', async () => { return 'ok' }) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
module.exports = app
""",
        },
        "/a",
    ),
    "error handler /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler((error, request, reply) => { request.log.error('failed'); reply.code(error.statusCode ?? 500); return { message: error.message } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "one autohooks file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true })
module.exports = app
""",
            "routes/_autohooks.js": """\
'use strict'
module.exports = async function (fastify) { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
""",
            "routes/a.js": """\
'use strict'
module.exports = async function (fastify) { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "session guard /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "logger from a function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const getLog = () => { return { level: 'silent' } }
const app = Fastify({ logger: getLog() })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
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


# One line of an app each: what an error handler logs, where settings come from, what is stored.
SMALL = """\
'use strict'
const Fastify = require('fastify')
FIRST
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
LINE
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
"""
ENV = "app.register(require('@fastify/env'), { schema: { type: 'object' }, data: process.env })"
LOGS = "app.setErrorHandler((err, request, reply) => { request.log.error(WHAT, 'no'); reply.code(err.statusCode ?? 500); return { message: 'no' } })"


def _small(tmp_path: Path, line: str, first: str) -> set[str]:
    (tmp_path / "repo").mkdir()
    app = SMALL.replace("FIRST", first).replace("LINE", line)
    return _statuses(tmp_path / "repo", {"app.js": app}, "/a")


@pytest.mark.parametrize(
    "line, first",
    [
        *((LOGS.replace("WHAT", w), "") for w in ("err", "{ err }", "'text'")),
        *((LOGS.replace("WHAT", f"{{ a: request.{p} }}"), "") for p in ("method", "url", "query")),
        *((LOGS.replace("WHAT", f"{{ a: request.{p} }}"), "") for p in ("params", "id", "ip")),
        (ENV, "const port = process.env.PORT"),
        ("app.decorate('store', make())", "function make () { return { a: 1 } }"),
        ("app.decorate('store', make())", "const make = () => ({ find () { return 1 } })"),
    ],
)
def test_small_shape_is_allowed(tmp_path: Path, line: str, first: str):
    assert _small(tmp_path, line, first) == {"protected"}


@pytest.mark.parametrize(
    "line, first",
    [
        *((LOGS.replace("WHAT", w), "") for w in ("reply", "request", "{ request }", "{ reply }")),
        *((LOGS.replace("WHAT", w), "") for w in ("request.raw", "{ a: reply.send('ok') }")),
        (LOGS.replace("WHAT", "{ ...request }"), ""),
        (ENV, "process.env = { get secret () { return 1 } }"),
        (ENV, "const p = process"),
        (ENV, "process['env'] = {}"),
        (ENV, "const env = process.env"),
        (ENV.replace("process.env", "settings"), "const settings = { a: () => 1 }"),
        ("app.decorate('store', make())", "const kept = {}\nfunction make () { return kept }"),
        ("app.decorate('store', make())", "const make = () => ({ get getter () { return 1 } })"),
        ("app.decorate('store', make())", "const make = () => ({ getter () { return 1 } })"),
        ("app.decorate('store', make())", "const make = () => ({ ['get' + 'ter']: () => 1 })"),
    ],
)
def test_small_shape_is_refused(tmp_path: Path, line: str, first: str):
    assert _small(tmp_path, line, first) == {"not_determined"}


@pytest.mark.parametrize(
    "evil", ["", "import { autoConfig } from './routes/b.mjs'\nautoConfig.x = 1\n"]
)
def test_options_of_a_plugin_are_not_shared(tmp_path: Path, evil: str):
    app = """\
import Fastify from 'fastify'
import path from 'node:path'
import autoload from '@fastify/autoload'
import jwt from '@fastify/jwt'
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(import.meta.dirname, 'routes') })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
export default app
"""
    side = "export const autoConfig = {}\nexport default async function (fastify, opts) {}\n"
    files = {"app.mjs": app, "routes/b.mjs": side, "evil.mjs": evil}
    (tmp_path / "repo").mkdir()
    found = _statuses(tmp_path / "repo", files, "/a")
    assert found == ({"not_determined"} if evil else {"protected"})


@pytest.mark.parametrize(
    "files, route",
    [
        (
            {
                "app.js": """\
const Fastify = require('fastify')
const app = Fastify()
app.register(async (sub) => {
  await sub.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
  await sub.register(async (child) => { child.get('/a', async () => 'ok') })
  sub.addHook('onRequest', async (request) => { await request.jwtVerify() })
})
module.exports = app
""",
            },
            "/a",
        ),
        (
            {
                "app.js": """\
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (child) => { child.get('/a', async () => 'ok') })
async function start () {
  await app.after()
  app.addHook('onRequest', async (request) => { await request.jwtVerify() })
}
start()
module.exports = app
""",
            },
            "/a",
        ),
        (
            {
                "app.js": """\
const Fastify = require('fastify')
const path = require('node:path')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { if (request.url === '/sub/a') return; await request.jwtVerify() })
app.register(require('@fastify/autoload'), { dir: path.join(__dirname, 'routes') })
module.exports = app
""",
                "routes/sub/index.js": "module.exports = async (fastify) => { fastify.get('/a', async () => 'ok') }\n",
            },
            "/a",
        ),
        (
            {
                "app.js": """\
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { if (request.url === '/login') return; await request.jwtVerify() })
app.get(process.env.ROUTE || '/a', async () => 'ok')
module.exports = app
""",
            },
            "/a",
        ),
        (
            {
                "app.js": """\
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { if (request.method === 'POST') return; await request.jwtVerify() })
app.route({ url: '/a', method: process.env.M || 'GET', handler: async () => 'ok' })
module.exports = app
""",
            },
            "/a",
        ),
        (
            {
                "app.mjs": """\
import Fastify from 'fastify'
import path from 'node:path'
import autoload from '@fastify/autoload'
import jwt from '@fastify/jwt'
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { if (request.url === '/api/a') return; await request.jwtVerify() })
app.register(autoload, { dir: path.join(import.meta.dirname, 'routes') })
export default app
""",
                "routes/b.mjs": """\
export const autoConfig = (app) => {
  if (process.env.NO_PREFIX) return { foo: 1 }
  return { prefix: '/api' }
}
export default async function (fastify) { fastify.get('/a', async () => 'ok') }
""",
            },
            "/a",
        ),
        (
            {
                "app.mjs": """\
import Fastify from 'fastify'
import path from 'node:path'
import autoload from '@fastify/autoload'
import jwt from '@fastify/jwt'
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.register(autoload, { dir: path.join(import.meta.dirname, 'routes') })
export default app
""",
                "routes/b.mjs": """\
export const autoConfig = (app) => {
  if (process.env.NO_PREFIX) return { foo: 1 }
  return () => {}
}
export default async function (fastify) { fastify.get('/a', async () => 'ok') }
""",
            },
            "/a",
        ),
        (
            {
                "app.mjs": """\
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
const loadConfig = async () => ({})
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
app.register(async (child) => { child.get('/a', async () => 'ok') })
await loadConfig()
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
export default app
""",
            },
            "/a",
        ),
    ],
)
def test_open_routes_stay_not_determined(tmp_path: Path, files: dict[str, str], route: str):
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", files, route) == {"not_determined"}


@pytest.mark.parametrize("route, wanted", [("/sub/a", "not_determined"), ("/sub/b", "protected")])
def test_exempt_url_is_compared_with_the_folder_of_autoload(
    tmp_path: Path, route: str, wanted: str
):
    (tmp_path / "repo").mkdir()
    files = {
        "app.mjs": """\
import Fastify from 'fastify'
import path from 'node:path'
import autoload from '@fastify/autoload'
import jwt from '@fastify/jwt'
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { if (request.url === '/sub/a') return; await request.jwtVerify() })
app.register(autoload, { dir: path.join(import.meta.dirname, 'plugins') })
app.register(autoload, { dir: path.join(import.meta.dirname, 'routes') })
export default app
""",
        "routes/sub/index.mjs": """\
export default async function (fastify) {
  fastify.get('/a', async () => 'ok')
  fastify.get('/b', async () => 'ok')
}
""",
        # A library puts this prefix only before its own routes.
        "plugins/static.mjs": """\
import fastifyStatic from '@fastify/static'
export const autoConfig = (fastify) => {
  return { root: '/srv/files', prefix: `/${fastify.config.FILES}` }
}
export default fastifyStatic
""",
    }
    assert _statuses(tmp_path / "repo", files, route) == {wanted}


def test_await_before_fastify_creation_still_covers_outer_hook(tmp_path: Path):
    (tmp_path / "repo").mkdir()
    files = {
        "app.mjs": """\
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
const loadConfig = async () => ({})
await loadConfig()
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
app.register(async (child) => { child.get('/a', async () => 'ok') })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
export default app
"""
    }
    assert _statuses(tmp_path / "repo", files, "/a") == {"protected"}
