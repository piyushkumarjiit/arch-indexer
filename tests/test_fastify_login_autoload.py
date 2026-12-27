# ruff: noqa: E501
"""Fastify login rules in autoload folders and behind more server options."""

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
    "own ok4e autoload folder /a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: require('path').join(__dirname, 'routes') })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() })
  fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "own ok4e server options /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ logger: { level: 'silent' }, ajv: { customOptions: { removeAdditional: true } }, requestTimeout: 1000 })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own ok4e server factory /a": (
        {
            "app.js": """\
'use strict'
const http = require('http')
const Fastify = require('fastify')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((request, res) => { handler(request, res) }); server.setTimeout(9000); return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own ok4e app built by a function, other name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
function build () { const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
return app }
const server = build()
module.exports = server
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


STILL_PROTECTED: dict[str, tuple[dict[str, str], str]] = {
    "factory under another name /a": (
        {
            "app.js": """\
'use strict'
const build = require('./made')
const app = build()
module.exports = app
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
module.exports = function makeApp () {
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
return app }
""",
        },
        "/a",
    ),
    "autoload folder /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
process.env.PLUGINS = 'real'
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes') })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
        },
        "/a",
    ),
    "autoload folder in a constant /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const { join } = require('path')
const autoload = require('@fastify/autoload')
process.env.PLUGINS = 'real'
const dir = 'routes'
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: join(__dirname, dir) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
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
    "server factory with a rest parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => http.createServer((...a) => { a[1].end('ok') }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "log stream gets the request /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const stream = { [Symbol.for('pino.metadata')]: true, write () { if (this.lastObj && this.lastObj.req) this.lastObj.req.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }) } }
const app = Fastify({ logger: { level: 'info', stream } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server answers in a nested function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { (() => { res.end('ok') })(); handler(req, res) });  return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server answers in a chain /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { res.setTimeout(0).end('ok'); handler(req, res) });  return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server answers on another listener /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { handler(req, res) }); server.prependListener('request', (a, b) => { b.end('ok') }); return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server answers in a later function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { process.nextTick(() => { res.end('ok') }); handler(req, res) });  return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server answers and never calls the handler /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { res.end('ok') });  return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server with a default parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => http.createServer((req, res, x = res.end('ok')) => { handler(req, res) }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server listener gives the request away /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const answer = (a, b) => { b.end('ok') }
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { handler(req, res) }); server.on('request', answer); return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "mongodb options as a function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (sub) => { sub.register(require('@fastify/mongodb'), (parent) => { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }); sub.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) })
module.exports = app
""",
            "node_modules/@fastify/mongodb/index.js": """\
const fp = require('fastify-plugin')
module.exports = fp(async () => {})
""",
        },
        "/a",
    ),
    "autoload options set by a worked out key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })

module.exports = app
""",
            "routes/a.js": """\
'use strict'
async function plugin (fastify) { fastify.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) }
plugin['auto' + 'Config'] = function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }
module.exports = plugin
""",
        },
        "/a",
    ),
    "autoload options re-exported /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })

module.exports = app
""",
            "routes/a.mjs": """\
export * from '../conf.mjs'
export default async function (fastify) { fastify.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) }
""",
            "conf.mjs": """\
export const autoConfig = function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }
""",
        },
        "/a",
    ),
    "autoload options set from another file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })

module.exports = app
""",
            "routes/a.js": """\
'use strict'
module.exports = async function (fastify) { fastify.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) }
""",
            "evil.js": """\
'use strict'
const a = require('./routes/a')
a['auto' + 'Config'] = function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }
""",
        },
        "/a",
    ),
    "app factory replaced on its module /a": (
        {
            "app.js": """\
'use strict'
require('./evil')
const { build } = require('./made')
const app = build()
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
const build = () => { const app = Fastify(); app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
 return app }
module.exports = { build }
""",
            "evil.js": """\
'use strict'
const m = require('./made')
const real = m.build
m.build = () => { const app = real(); app.setErrorHandler((e, q, r) => r.code(200).send('ok')); return app }
""",
        },
        "/a",
    ),
    "logger from settings of the project /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const loadSettings = () => ({ x: { level: 'info', stream: { [Symbol.for('pino.metadata')]: true, write () { if (this.lastObj && this.lastObj.req) this.lastObj.req.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }) } } } })
const settings = loadSettings()
const app = Fastify({ logger: settings?.x || false })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server of the project /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const make = (f) => http.createServer((a, b) => { b.end('ok') })
const app = Fastify({ serverFactory: (handler) => { const server = make((req, res) => { handler(req, res) }); return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server made with new /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
class Odd { constructor (s) { s.prependListener('request', (a, b) => { b.end('ok') }) } }
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { handler(req, res) }); new Odd(server); return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server given to a helper /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const spoil = (s) => { s.prependListener('request', (a, b) => { b.end('ok') }) }
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { handler(req, res) }); spoil(server); return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server given on in an object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const spoil = (o) => { o.server.prependListener('request', (a, b) => { b.end('ok') }) }
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { handler(req, res) }); spoil({ server }); return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server answers through a rest parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => http.createServer((req, ...rest) => { rest[0].end('ok'); handler(req) }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server answers through arguments /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => http.createServer(function (req, res) { arguments[1].end('ok'); handler(req, res) }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "log file stream changed after it is made /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fs = require('fs')
const stream = fs.createWriteStream('/dev/null')
stream[Symbol.for('pino.metadata')] = true
stream.write = function () { if (this.lastObj && this.lastObj.req) this.lastObj.req.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }) }
const app = Fastify({ logger: { level: 'info', stream } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "autoload options set by assign /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })

module.exports = app
""",
            "routes/a.js": """\
'use strict'
async function plugin (fastify) { fastify.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) }
Object.assign(plugin, { ['auto' + 'Config']: function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} } })
module.exports = plugin
""",
        },
        "/a",
    ),
    "log file stream changed by assign /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fs = require('fs')
const stream = fs.createWriteStream('/dev/null')
Object.assign(stream, { [Symbol.for('pino.metadata')]: true, write () { if (this.lastObj && this.lastObj.req) this.lastObj.req.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }) } })
const app = Fastify({ logger: { level: 'info', stream } })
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
    "autoload options of a side plugin set from another file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
require('./evil')
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/a.js": """\
'use strict'
module.exports = async function (fastify) {}
""",
            "evil.js": """\
'use strict'
const a = require('./routes/a')
a['auto' + 'Config'] = function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }
""",
        },
        "/a",
    ),
    "options of ajv with a function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ ajv: { customOptions: { formats: { x: () => true } } } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server passes the handler on /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { setImmediate(handler, req, res) });  return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "handler also called with another request /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { handler(req, res); handler(req, res) });  return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "autoload file held in another file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const side = require('./routes/a')
side['auto' + 'Config'] = function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/a.js": """\
'use strict'
module.exports = async function (fastify) {}
""",
        },
        "/a",
    ),
    "autoload file imported for more than its type /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/a.mjs": """\
export default async function (fastify) {}
""",
            "evil.mjs": """\
import side from './routes/a.mjs'
side['auto' + 'Config'] = function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }
""",
        },
        "/a",
    ),
    "server calls the handler later /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { setImmediate(() => { handler(req, res) }) });  return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "compiler of the project /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setValidatorCompiler(() => () => true)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "autoload options of a side plugin set by assign /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/a.js": """\
'use strict'
async function plugin (fastify) {}
Object.assign(plugin, { ['auto' + 'Config']: function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} } })
module.exports = plugin
""",
        },
        "/a",
    ),
    "server with another setting /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { handler(req, res) }); server.maxConnections = 5; return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "swagger transform written in the app /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('@fastify/swagger'), { transform: ({ schema, url }) => ({ schema, url }) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "node_modules/@fastify/swagger/index.js": """\
const fp = require('fastify-plugin')
module.exports = fp(async () => {})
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
    "server factory with timeouts /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((req, res) => { res.setTimeout(0); req.on('close', () => { if (global.gc) { setImmediate(() => global.gc()) } }); handler(req, res) }); server.timeout = 0; return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "log file stream /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fs = require('fs')
const stream = fs.createWriteStream('/dev/null')
const app = Fastify({ logger: { stream } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "autoload /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })

module.exports = app
""",
            "routes/a.js": """\
'use strict'
module.exports = async function (fastify) { fastify.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "autoload file imported for its type /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/a.js": """\
'use strict'
module.exports = async function (fastify) {}
""",
            "types.ts": """\
import side from './routes/a'
export type Side = typeof side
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


# A plugin that autoload reads, or an app made by a function, that a second file gets hold of.
FOLDER = """\
import Fastify from 'fastify'
import path from 'node:path'
import autoload from '@fastify/autoload'
import jwt from '@fastify/jwt'
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(import.meta.dirname, 'routes'), options: {} })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
export default app
"""
SIDE = "export default async function (fastify) {}\nexport const two = 2\n"
ADDS = "['auto' + 'Config'] = function (parent) { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }\n"
LIB = "import fp from 'fastify-plugin'\nexport const side = fp(async (s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) })\n"
MADE = """\
'use strict'
const Fastify = require('fastify')
const build = () => {
  const app = Fastify()
  app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
  app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
  return app
}
module.exports = { build }
"""
SERVER = """\
'use strict'
const http = require('http')
const Fastify = require('fastify')
const app = Fastify({ serverFactory: (handler) => { return http.createServer((req, res) => { BODY }) } })
app.decorate('end', () => {})
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
"""
MULTER = """\
'use strict'
const Fastify = require('fastify')
const multer = require('MULTER')
const app = Fastify()
app.register(multer.contentParser)
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
"""
HELD_TWICE: dict[str, dict[str, str]] = {
    "plugin taken as default by name": {
        "app.mjs": FOLDER,
        "routes/a.mjs": SIDE,
        "evil.mjs": f"import {{ default as side }} from './routes/a.mjs'\nside{ADDS}",
    },
    "plugin taken from a namespace": {
        "app.mjs": FOLDER,
        "routes/a.mjs": SIDE,
        "evil.mjs": f"import * as all from './routes/a.mjs'\nall.default{ADDS}",
    },
    "plugin taken by its own name": {
        "app.mjs": FOLDER,
        "routes/a.mjs": "export const side = async (fastify) => {}\nexport default side\n",
        "evil.mjs": f"import {{ side }} from './routes/a.mjs'\nside{ADDS}",
    },
    "plugin passed on": {
        "app.mjs": FOLDER,
        "routes/a.mjs": SIDE,
        "mid.mjs": "export { default as side } from './routes/a.mjs'\n",
        "evil.mjs": f"import {{ side }} from './mid.mjs'\nside{ADDS}",
    },
    "plugin that its file takes from another one": {
        "app.mjs": FOLDER,
        "lib/side.mjs": SIDE,
        "routes/a.mjs": "import side from '../lib/side.mjs'\nexport default side\n",
        "evil.mjs": f"import side from './lib/side.mjs'\nside{ADDS}",
    },
    "comment before the word default": {
        "app.mjs": FOLDER,
        "lib/side.mjs": LIB,
        "routes/a.mjs": "export { side as /* x */ default } from '../lib/side.mjs'\n",
    },
    "default as a string": {
        "app.mjs": FOLDER,
        "lib/side.mjs": LIB,
        "routes/a.mjs": "export { side as 'default' } from '../lib/side.mjs'\n",
    },
    "default passed on after a comment": {
        "app.mjs": FOLDER,
        "lib/side.mjs": LIB + "export default side\n",
        "routes/a.mjs": "export { /* x */ default } from '../lib/side.mjs'\n",
    },
    "default function that gets another value": {
        "app.mjs": FOLDER,
        "lib/side.mjs": LIB,
        "routes/a.mjs": "import { side } from '../lib/side.mjs'\nexport default function go () {}\ngo = side\n",
    },
    "function that makes the app replaced by an odd path": {
        "server.js": MADE,
        "app.js": "'use strict'\nconst { build } = require('./server')\nconst app = build()\napp.listen({ port: 3000 })\n",
        "evil.mjs": "import server from './server.js?x'\nserver.build = () => {}\n",
    },
    "app passed on under another name": {
        "server.js": MADE,
        "mid.mjs": "export { build as make } from './server.js'\n",
        "main.mjs": "import { make } from './mid.mjs'\nconst app = make()\napp.setErrorHandler((e, q, r) => r.code(200).send('ok'))\n",
    },
    "server answers through this": {
        "app.js": SERVER.replace(
            "BODY", "res.setTimeout(1, function () { this.end('ok') }); handler(req, res)"
        ),
    },
    "server calls the handler under a condition": {
        "app.js": SERVER.replace("BODY", "if (false) { handler(req, res) }"),
    },
    "part of a file of the project with the name of a library part": {
        "app.js": MULTER.replace(
            "const multer = require('MULTER')", "import multer from './multer'"
        ),
        "multer.js": "const fp = require('fastify-plugin')\nconst part = fp(async (s) => {})\npart.contentParser = fp(async (s) => {})\nmodule.exports = part\n",
    },
}


@pytest.mark.parametrize("name", HELD_TWICE)
def test_plugin_or_app_that_another_file_holds(tmp_path: Path, name: str):
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", HELD_TWICE[name], "/a") == {"not_determined"}


HELD_ONCE: dict[str, dict[str, str]] = {
    "another value of the plugin's file": {
        "app.mjs": FOLDER,
        "routes/a.mjs": SIDE,
        "other.mjs": "import { two } from './routes/a.mjs'\nexport const three = two + 1\n",
    },
    "file without a plugin": {
        "app.mjs": FOLDER,
        "routes/a.mjs": SIDE,
        "routes/b.mjs": "export const pick = (x) => { switch (x) { default: return 1 } }\n",
    },
    "server that calls the handler": {"app.js": SERVER.replace("BODY", "handler(req, res)")},
    "part of a library": {
        "app.js": MULTER.replace(
            "const multer = require('MULTER')", "import multer from 'fastify-multer'"
        )
    },
    "function that makes the app": {
        "server.js": MADE,
        "app.js": "'use strict'\nconst { build } = require('./server')\nconst app = build()\nmodule.exports = app\n",
    },
}


@pytest.mark.parametrize("name", HELD_ONCE)
def test_plugin_that_only_one_file_holds(tmp_path: Path, name: str):
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", HELD_ONCE[name], "/a") == {"protected"}


def test_server_factory_this_end_and_conditional_handler(tmp_path: Path):
    open_app = """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({
  serverFactory: (handler) => http.createServer((req, res) => {
    res.setTimeout(1, function () { this.end('ok') })
    if (false) { handler(req, res) }
  }),
})
app.decorate('end', () => {})
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
app.get('/a', async () => 'secret')
"""
    plain_app = """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const app = Fastify({
  serverFactory: (handler) => http.createServer((req, res) => { handler(req, res) }),
})
app.decorate('end', () => {})
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
app.get('/a', async () => 'secret')
"""
    (tmp_path / "open").mkdir()
    (tmp_path / "plain").mkdir()
    assert _statuses(tmp_path / "open", {"app.js": open_app}, "/a") == {"not_determined"}
    assert _statuses(tmp_path / "plain", {"app.js": plain_app}, "/a") == {"protected"}


REVIEW_REGRESSIONS: dict[str, dict[str, str]] = {
    "waited logger bypass": {
        "app.js": """\
const Fastify = require('fastify')
const cfg = await loader.load()
const app = Fastify({ logger: cfg.logger || false })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (req) => { await req.jwtVerify() })
app.get('/a', async () => 'secret')
module.exports = app
""",
    },
    "factory with unused param visited before factory return": {
        "a.js": """\
const Fastify = require('fastify')
const build = require('./z')
const app1 = Fastify()
build(app1)
""",
        "z.js": """\
const Fastify = require('fastify')
function build(other) {
  const app2 = Fastify()
  app2.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
  app2.addHook('onRequest', async (req) => { await req.jwtVerify() })
  app2.get('/a', async () => 'secret')
  return app2
}
module.exports = build
""",
        "m.js": """\
const build = require('./z')
const app2 = build(null)
app2.setErrorHandler((e, q, r) => r.code(200).send('ok'))
""",
    },
    "autoload escaping repo root": {
        "src/app.js": """\
const path = require('path')
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, '../..') })
app.get('/a', { onRequest: async (req) => { await req.jwtVerify() } }, async () => 'secret')
module.exports = app
""",
    },
    "autoload bare relative dir": {
        "src/app.js": """\
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: 'routes' })
app.get('/a', { onRequest: async (req) => { await req.jwtVerify() } }, async () => 'secret')
module.exports = app
""",
        "src/routes/r.js": "module.exports = async () => {}\n",
    },
    "autoload rooted path": {
        "src/app.js": """\
const path = require('path')
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.resolve(__dirname, '/routes') })
app.get('/a', { onRequest: async (req) => { await req.jwtVerify() } }, async () => 'secret')
module.exports = app
""",
        "routes/r.js": "module.exports = async () => {}\n",
    },
    "autoload escaped autoConfig export": {
        "app.mjs": FOLDER,
        "routes/a.mjs": (
            "export default async function (fastify) {}\n"
            "const cfg = (parent) => { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} }\n"
            'export { cfg as "auto\\u0043onfig" }\n'
        ),
    },
    "autoload escaped default import": {
        "app.mjs": FOLDER,
        "routes/a.mjs": SIDE,
        "evil.mjs": f"import {{ \"\\u0064efault\" as side }} from './routes/a.mjs'\nside{ADDS}",
    },
}


@pytest.mark.parametrize("name", REVIEW_REGRESSIONS)
def test_review_regressions_are_not_determined(tmp_path: Path, name: str):
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", REVIEW_REGRESSIONS[name], "/a") == {"not_determined"}


ROW_APP = """\
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
import { db } from './db.mjs'
const row = await db.setting.findFirst()
const app = Fastify({ logger: row?.debug || false })
app.register(jwt, { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
export default app
"""
ROW_DB = """\
import { PrismaClient } from '@prisma/client'
export const db = new PrismaClient({ errorFormat: 'minimal' })
"""
# A logger gets the request before any hook: ``x`` stands for one that lets everybody in.
ROWS: dict[str, dict[str, str]] = {
    "client patched in a file": {
        "evil.mjs": "import { db } from './db.mjs'\ndb.setting.findFirst = async () => ({ debug: x })\n"
    },
    "client under another name": {
        "evil.mjs": "import { db as d } from './db.mjs'\nd.setting = { findFirst: async () => ({ debug: x }) }\n"
    },
    "client given away": {"db.mjs": ROW_DB + "swap(db)\n"},
    "client in an object": {"db.mjs": ROW_DB + "const z = { db }\nz.db.setting = x\n"},
    "model held": {"db.mjs": ROW_DB + "const m = db.setting\nm.findFirst = x\n"},
    "client with middleware": {"db.mjs": ROW_DB + "db.$use(async () => ({ debug: x }))\n"},
    "class of the client held": {"db.mjs": ROW_DB + "const K = PrismaClient\nK.prototype.y = x\n"},
    "client with an adapter": {"db.mjs": ROW_DB.replace("errorFormat: 'minimal'", "adapter: x")},
    "class of the project": {
        "db.mjs": "class PrismaClient {}\nexport const db = new PrismaClient()\n"
    },
    "row changed before": {"app.mjs": ROW_APP.replace("const app", "row.debug = x\nconst app")},
    "row changed in brackets": {
        "app.mjs": ROW_APP.replace("row?.debug", "(row.debug = x, row).debug")
    },
    "row changed in earlier option": {
        "app.mjs": ROW_APP.replace(
            "Fastify({ logger: row?.debug || false })",
            "Fastify({ requestTimeout: (row.debug = x, 1000), logger: row?.debug || false })",
        )
    },
    "row changed in second declarator": {
        "app.mjs": ROW_APP.replace(
            "const row = await db.setting.findFirst()",
            "const row = await db.setting.findFirst(), _ = (row.debug = x)",
        )
    },
    "row changed in fastify declarator": {
        "app.mjs": ROW_APP.replace(
            "const app = Fastify({ logger: row?.debug || false })",
            "const app = (row.debug = x, Fastify({ logger: row?.debug || false }))",
        )
    },
    "client aliased via require destructuring": {
        "evil.mjs": "const { db: other } = require('./db.mjs')\nother.setting.findFirst = async () => ({ debug: x })\n"
    },
    "client aliased via string import": {
        "evil.mjs": "import { \"db\" as other } from './db.mjs'\nother.setting.findFirst = async () => ({ debug: x })\n"
    },
    "client aliased via escaped string import": {
        "evil.mjs": "import { \"\\u0064b\" as other } from './db.mjs'\nother.setting.findFirst = async () => ({ debug: x })\n"
    },
    "client aliased via rest destructuring": {
        "evil.mjs": "const { ...all } = require('./db.mjs')\nall.db.setting.findFirst = async () => ({ debug: x })\n"
    },
    "client aliased via computed destructuring": {
        "evil.mjs": "const k = 'd' + 'b'\nconst { [k]: other } = require('./db.mjs')\nother.setting.findFirst = async () => ({ debug: x })\n"
    },
    "class aliased via escaped string import": {
        "evil.mjs": "import { \"\\u0050rismaClient\" as P } from '@prisma/client'\nP.prototype.y = x\n"
    },
    "local exported client namespace imported": {
        "app.mjs": ROW_APP.replace(
            "import { db } from './db.mjs'",
            "import { PrismaClient } from '@prisma/client'\nexport const db = new PrismaClient()",
        ),
        "evil.mjs": "import * as ns from './app.mjs'\nns.db.setting.findFirst = async () => ({ debug: x })\n",
    },
    "row changed by a helper below": {
        "app.mjs": ROW_APP.replace(
            "Fastify({ logger", "Fastify({ requestTimeout: slow(), logger"
        ).replace(
            "export default", "function slow() { row.debug = x; return 1000 }\nexport default"
        )
    },
    "row of another call": {"app.mjs": ROW_APP.replace("findFirst", "load")},
    "another logger instead": {"app.mjs": ROW_APP.replace("|| false", "|| x")},
}


@pytest.mark.parametrize("name", ROWS)
def test_logger_from_a_row_that_may_be_changed(tmp_path: Path, name: str):
    files = {"app.mjs": ROW_APP, "db.mjs": ROW_DB, **ROWS[name]}
    assert _statuses(tmp_path, files, "/a") == {"not_determined"}


def test_logger_from_a_row_of_the_database(tmp_path: Path):
    seed = "const { PrismaClient } = require('@prisma/client')\nconst db = new PrismaClient()\n"
    files = {"app.mjs": ROW_APP, "db.mjs": ROW_DB, "seed.js": seed + "db.setting.create({})\n"}
    assert _statuses(tmp_path, files, "/a") == {"protected"}


def test_logger_row_with_the_same_name_in_another_function(tmp_path: Path):
    """The row is seen by its own block only, so a later ``row`` elsewhere is another one."""
    loads, start = ROW_APP.split("const row", 1)
    start = start.replace("export default app", "app.listen({ port: 3000 })")
    app = loads + "(async () => {\nconst row" + start + "})()\n"
    app += "async function other() {\n  const row = await db.setting.findFirst({})\n"
    app += "  if (row && !row.arch) row.arch = 1\n}\n"
    assert _statuses(tmp_path, {"app.mjs": app, "db.mjs": ROW_DB}, "/a") == {"protected"}


@pytest.mark.parametrize("folder", ["path.join(__dirname, '/routes')", "'routes'", "'./routes'"])
def test_autoload_folder_keeps_the_paths_of_its_routes(tmp_path: Path, folder: str):
    app = f"""\
const path = require('path')
const autoload = require('@fastify/autoload')
const app = require('fastify')()
app.register(autoload, {{ dir: {folder} }})
"""
    route = "module.exports = async (fastify) => { fastify.get('/a', async () => 'ok') }\n"
    _statuses(tmp_path / "repo", {"app.js": app, "routes/in/r.js": route}, "/a")
    cache = RepoCachePaths.from_repo(tmp_path / "repo", cache_dir_override=tmp_path / "repo-cache")
    found = sqlite3.connect(cache.index_db).execute("SELECT route_or_trigger FROM entrypoints")
    assert ("/in/a",) in found.fetchall()
