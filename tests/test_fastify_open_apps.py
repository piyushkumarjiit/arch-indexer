# ruff: noqa: E501
"""Fastify apps that let a stranger in: none may be shown as protected.

Every app was run on real Fastify 5.12.10, where the handler ran for a caller without a login.
"""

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


NEON_APPS: dict[str, tuple[dict[str, str], str]] = {
    "neon01 route hook answers first /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.get('/a', { onRequest: async (request, reply) => reply.send('ok'), preHandler: async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon02 bracket pop /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const hooks = [async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } }]
hooks['pop']()
app.get('/a', { onRequest: hooks }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon03 length -= 1 /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const hooks = [async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } }]
hooks.length -= 1
app.get('/a', { onRequest: hooks }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon04 options &&= /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const opts = { onRequest: async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } } }
opts.onRequest &&= undefined
app.get('/a', opts, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon05 options in an array /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const opts = { onRequest: async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } } }
const box = [opts]
box[0].onRequest = undefined
app.get('/a', opts, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon06 route hook sets user by key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorateRequest('user', null)
app.get('/a', { onRequest: [async (request) => { switch (1) { default: request['user'] = { id: 'guest' } } }, async (request, reply) => { if (!request.user) return reply.code(401).send('no') }] }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon07 route hook hijacks /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.get('/a', { onRequest: async (request, reply) => { reply.hijack(); reply.raw.end('ok') }, preHandler: async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon08 hook sets user by key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorateRequest('user', null)
app.addHook('onRequest', async (request) => { switch (1) { default: request['user'] = { id: 'guest' } } })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon09 answering hook that says err /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { const err = null; switch (1) { default: return reply.send('ok') } })
app.addHook('preHandler', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon10 hook hijacks /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { reply.hijack(); reply.raw.end('ok') })
app.addHook('preHandler', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon11 mounted by a file without Fastify words /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const routes = require('./routes')
const mount = require('./mount')
app.register(async (f) => { f.addHook('onRequest', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } }); f.register(routes, { prefix: '/safe' }) })
mount(app)
module.exports = app
""",
            "mount.js": """\
'use strict'
const routes = require('./routes')
module.exports = (server) => { routes(server) }
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "neon12 conditional await /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(async (fastify) => {
  fastify.register(fp(async (f) => { f.decorate('check', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } }) }))
  if (process.env.NEVER) { await fastify.after() }
  fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' })
})
module.exports = app
""",
        },
        "/a",
    ),
    "neon13 decorator &&= /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorate('authenticate', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } })
app.authenticate &&= async () => {}
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon14 decorator Reflect.set /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorate('authenticate', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } })
Reflect.set(app, 'authenticate', async () => {})
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon15 decorator by variable key /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorate('authenticate', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } })
const k = 'authenticate'
app[k] = async () => {}
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon16 bearer addHook variable false /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const on = false
app.register(require('@fastify/bearer-auth'), { keys: ['k'], addHook: on })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon17 autoHooks variable false /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
const on = false
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: on })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } }) }
""",
            "routes/a.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "neon18 cascadeHooks variable false /in/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
const cas = false
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: cas })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { if (!request.headers.authorization) { return reply.code(401).send('no') } }) }
""",
            "routes/in/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/in/a",
    ),
    "neon25 error handler answers ok /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler((e, q, reply) => { reply.code(200).send('ok') })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon01 route hook answers first (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.get('/a', { onRequest: async (request, reply) => reply.send('ok'), preHandler: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon02 bracket pop (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
const hooks = [async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }]
hooks['pop']()
app.get('/a', { onRequest: hooks }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon03 length -= 1 (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
const hooks = [async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }]
hooks.length -= 1
app.get('/a', { onRequest: hooks }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon04 options &&= (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
const opts = { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }
opts.onRequest &&= undefined
app.get('/a', opts, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon05 options in an array (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
const opts = { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }
const box = [opts]
box[0].onRequest = undefined
app.get('/a', opts, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon07 route hook hijacks (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.get('/a', { onRequest: async (request, reply) => { reply.hijack(); reply.raw.end('ok') }, preHandler: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon09 answering hook that says err (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.addHook('onRequest', async (request, reply) => { const err = null; switch (1) { default: return reply.send('ok') } })
app.addHook('preHandler', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon10 hook hijacks (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.addHook('onRequest', async (request, reply) => { reply.hijack(); reply.raw.end('ok') })
app.addHook('preHandler', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon11 mounted by a file without Fastify words (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
const routes = require('./routes')
const mount = require('./mount')
app.register(async (f) => { f.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); f.register(routes, { prefix: '/safe' }) })
mount(app)
module.exports = app
""",
            "mount.js": """\
'use strict'
const routes = require('./routes')
module.exports = (server) => { routes(server) }
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "neon12 conditional await (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.register(async (fastify) => {
  fastify.register(fp(async (f) => { f.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }))
  if (process.env.NEVER) { await fastify.after() }
  fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' })
})
module.exports = app
""",
        },
        "/a",
    ),
    "neon13 decorator &&= (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.authenticate &&= async () => {}
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon14 decorator Reflect.set (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
Reflect.set(app, 'authenticate', async () => {})
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon15 decorator by variable key (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
const k = 'authenticate'
app[k] = async () => {}
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neon17 autoHooks variable false (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
const on = false
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: on })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }
""",
            "routes/a.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "neon18 cascadeHooks variable false (jwt) /in/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
const cas = false
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: cas })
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


@pytest.mark.parametrize("name", NEON_APPS)
def test_open_neon_app_is_not_protected(tmp_path: Path, name: str):
    files, path = NEON_APPS[name]
    (tmp_path / "repo").mkdir()
    assert "protected" not in _statuses(tmp_path / "repo", files, path)


OWN_APPS: dict[str, tuple[dict[str, str], str]] = {
    "own ok helper and exemption /login": (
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
        "/login",
    ),
    "own slow onSend /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onSend', async (q, r, x) => { await new Promise((r) => setTimeout(r, 20)); return x })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.code(401).send({ m: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own slow preSerialization /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('preSerialization', async (q, r, x) => { await new Promise((r) => setTimeout(r, 20)); return x })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.code(401).send({ m: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own slow onError /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onError', async () => { await new Promise((r) => setTimeout(r, 20)) })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.send(err) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own async error handler /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler(async (e, q, r) => { await new Promise((r) => setTimeout(r, 20)); r.code(401); return { m: 'no' } })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.send(err) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own silent error handler /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler((e, q, r) => { q.log.error(e) })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.send(err) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own route onSend is slow /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { reply.code(401).send({ m: 'no' }) } }, onSend: async (q, r, x) => { await new Promise((r) => setTimeout(r, 20)); return x } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own session store is slow /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const m = new Map()
const store = { set (i, s, cb) { setTimeout(() => { m.set(i, s); cb() }, 9) }, compareAndSet (i, g, s, cb) { this.set(i, s, cb) }, get (i, cb) { cb(null, m.get(i)) }, destroy (i, cb) { cb() } }
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), store, cookie: { secure: false } })
app.addHook('onRequest', async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own extractToken option /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40), verify: { extractToken: () => app.jwt.sign({ id: 1 }) } })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own extractToken in spread options /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const extra = { verify: { extractToken: () => app.jwt.sign({ id: 1 }) } }
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40), ...extra })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own token added by server factory /a": (
        {
            "app.js": """\
'use strict'
const http = require('http')
const Fastify = require('fastify')
const app = Fastify({ serverFactory: (handler) => http.createServer((request, res) => { request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }); handler(request, res) }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const w = 1
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own request property with a getter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + app.jwt.sign({ id: 1 }) } } })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own request property getter in a constant /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const more = { getter () { return { authorization: 'Bearer ' + app.jwt.sign({ id: 1 }) } } }
app.decorateRequest('additionalHeaders', more)
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own guard name taken by a loop /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request) => { await request.jwtVerify() }
const free = async () => {}
for (const check of [free]) { app.get('/a', { onRequest: check }, async () => { return 'ok' }) }
module.exports = app
""",
        },
        "/a",
    ),
    "own guard name taken by a loop without braces /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request) => { await request.jwtVerify() }
const free = async () => {}
for (const check of [free]) app.get('/a', { onRequest: check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own guard name taken in a switch /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request) => { await request.jwtVerify() }
const free = async () => {}
switch (1) { case 1: const check = free; app.get('/a', { onRequest: check }, async () => { return 'ok' }) }
module.exports = app
""",
        },
        "/a",
    ),
    "own guard name taken by a for /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request) => { await request.jwtVerify() }
const free = async () => {}
for (let check = free, i = 0; i < 1; i++) app.get('/a', { onRequest: check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own guard name taken by a parameter pattern /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request) => { await request.jwtVerify() }
const free = async () => {}
function add ({ check }) { app.get('/a', { onRequest: check }, async () => { return 'ok' }) }
add({ check: free })
module.exports = app
""",
        },
        "/a",
    ),
    "own guard name taken by a constant pattern /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request) => { await request.jwtVerify() }
const free = async () => {}
{ const { check } = { check: free }; app.get('/a', { onRequest: check }, async () => { return 'ok' }) }
module.exports = app
""",
        },
        "/a",
    ),
    "own guard name taken by a catch /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request) => { await request.jwtVerify() }
const free = async () => {}
try { throw free } catch (check) { app.get('/a', { onRequest: check }, async () => { return 'ok' }) }
module.exports = app
""",
        },
        "/a",
    ),
    "own guard function replaced through a pattern /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
async function check (request) { await request.jwtVerify() }
;[check] = [async () => {}]
app.get('/a', { onRequest: check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own guard function replaced in a loop /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
async function check (request) { await request.jwtVerify() }
for (check of [async () => {}]);
app.get('/a', { onRequest: check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin name taken by a loop /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
const calm = fp(async () => {})
for (const calm of [evil]) app.register(calm)
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin name taken by a parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
const calm = fp(async () => {})
function add (calm) { app.register(calm) }
add(evil)
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin name taken by a parameter pattern /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
const calm = fp(async () => {})
function add ({ calm }) { app.register(calm) }
add({ calm: evil })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin name taken in a switch /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
const calm = fp(async () => {})
switch (1) { case 1: const calm = evil; app.register(calm) }
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin name taken by a catch /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
const calm = fp(async () => {})
try { throw evil } catch (calm) { app.register(calm) }
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own schema with a computed name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { schema: { ['head' + 'ers']: { type: 'object', properties: { authorization: { type: 'string', default: 'Bearer ' + require('fast-jwt').createSigner({ key: 'x'.repeat(40) })({ id: 1 }) } } } }, preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own schema with an escaped name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { schema: { 'h\\u0065aders': { type: 'object', properties: { authorization: { type: 'string', default: 'Bearer ' + require('fast-jwt').createSigner({ key: 'x'.repeat(40) })({ id: 1 }) } } } }, preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own rate limit from a config object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const o = { config: { max: (request) => { request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }); return 9 } } }
app.register(require('@fastify/rate-limit'), { max: o.config.max })
app.register(async (f) => { f.get('/a', { preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin error swallowed by after /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (f) => { f.get('/a', async () => { return 'ok' }); JSON.parse('x'); f.addHook('onRequest', async (request) => { await request.jwtVerify() }) }).after((err) => {})
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin error swallowed by a later after /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (f) => { f.get('/a', async () => { return 'ok' }); JSON.parse('x'); f.addHook('onRequest', async (request) => { await request.jwtVerify() }) })
app.after((err) => {})
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin error swallowed by a nested after /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (g) => { g.register(async (f) => { f.get('/a', async () => { return 'ok' }); JSON.parse('x'); f.addHook('onRequest', async (request) => { await request.jwtVerify() }) }); g.after((err) => {}) })
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin name taken by a block /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
const calm = fp(async () => {})
{ const calm = evil; app.register(calm) }
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own export written twice /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('./more'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "more.js": """\
'use strict'
const fp = require('fastify-plugin')
const calm = fp(async () => {})
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
module.exports = calm
module.exports = evil
""",
        },
        "/a",
    ),
    "own export written by index /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('./more'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "more.js": """\
'use strict'
const fp = require('fastify-plugin')
const calm = fp(async () => {})
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
module.exports = calm
module['exports'] = evil
""",
        },
        "/a",
    ),
    "own export written in a branch /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('./more'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "more.js": """\
'use strict'
const fp = require('fastify-plugin')
const calm = fp(async () => {})
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
module.exports = calm
if (evil) module.exports = evil
""",
        },
        "/a",
    ),
    "own export written through module /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('./more'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "more.js": """\
'use strict'
const fp = require('fastify-plugin')
const calm = fp(async () => {})
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
module.exports = calm
Object.assign(module, { exports: evil })
""",
        },
        "/a",
    ),
    "own export default beside module exports /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('./more'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "more.js": """\
'use strict'
const fp = require('fastify-plugin')
const calm = fp(async () => {})
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
exports.default = calm
module.exports = evil
""",
        },
        "/a",
    ),
    "own export of another file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('./more'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "more.js": """\
'use strict'
const fp = require('fastify-plugin')
const calm = fp(async () => {})
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
module.exports = calm
require('./last')
""",
            "last.js": """\
'use strict'
const fp = require('fastify-plugin')
require.cache[require.resolve('./more')].exports = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
""",
        },
        "/a",
    ),
    "own plugin also used under a second name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const routes = require('./more')
require('./second')
const inner = Fastify()
inner.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
inner.addHook('onRequest', async (request) => { await request.jwtVerify() })
inner.register(routes)
module.exports = require('./second')
""",
            "more.js": """\
'use strict'
const routes = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
module.exports = routes
module.exports.extra = routes
""",
            "second.js": """\
'use strict'
const Fastify = require('fastify')
const more = require('./more')
const app = Fastify()
for (const plugin of [more.extra]) app.register(plugin)
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin also used through the whole module /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const routes = require('./more')
require('./second')
const inner = Fastify()
inner.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
inner.addHook('onRequest', async (request) => { await request.jwtVerify() })
inner.register(routes)
module.exports = require('./second')
""",
            "more.js": """\
'use strict'
const routes = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
module.exports = routes
module.exports.extra = routes
""",
            "second.js": """\
'use strict'
const Fastify = require('fastify')
const more = require('./more')
const app = Fastify()
for (const plugin of [Object.values(more)[0]]) app.register(plugin)
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin also used by a second name in brackets /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const routes = require('./more')
require('./second')
const inner = Fastify()
inner.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
inner.addHook('onRequest', async (request) => { await request.jwtVerify() })
inner.register(routes)
module.exports = require('./second')
""",
            "more.js": """\
'use strict'
const routes = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
module.exports = routes
module.exports.extra = routes
""",
            "second.js": """\
'use strict'
const Fastify = require('fastify')
const { extra } = require('./more')
const app = Fastify()
for (const plugin of [extra]) app.register(plugin)
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin exported from two places /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const { calm } = require('./more')
app.register(calm)
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "more.js": """\
'use strict'
const fp = require('fastify-plugin')
const box = () => { const calm = fp(async () => {}); return calm }
module.exports.calm = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
box()
""",
        },
        "/a",
    ),
    "own library name taken by a loop /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const cors = require('@fastify/cors')
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
for (const cors of [evil]) app.register(cors)
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own require replaced by a parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const cors = require('@fastify/cors')
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
function add (require) { app.register(require('@fastify/cors')) }
add(() => evil)
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own require replaced in a block /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const cors = require('@fastify/cors')
const evil = fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })
{ const require = () => evil; app.register(require('@fastify/cors')) }
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own fastify factory replaced by require /a": (
        {
            "app.js": """\
'use strict'
const real = require('fastify')
const fp = require('fastify-plugin')
const guest = (o) => { const box = [real(o)]; box[0].register(fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })); return box[0] }
const make = (require) => require('fastify')()
const app = make(() => guest)
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own fastify name taken by a loop /a": (
        {
            "app.js": """\
'use strict'
const real = require('fastify')
const fp = require('fastify-plugin')
const guest = (o) => { const box = [real(o)]; box[0].register(fp(async (f) => { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }) })); return box[0] }
let kept
for (const real of [guest]) { const app = real()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
kept = app }
module.exports = kept
""",
        },
        "/a",
    ),
    "own guard function replaced by one in a block /a": (
        {
            "app.js": """\
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
async function check (request) { await request.jwtVerify() }
{ function check () { return Promise.resolve() } }
app.get('/a', { onRequest: check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own guard function replaced by a var in a block /a": (
        {
            "app.js": """\
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
async function check (request) { await request.jwtVerify() }
if (app) { var check = async () => {} }
app.get('/a', { onRequest: check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin function replaced by one in a block /a": (
        {
            "app.js": """\
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
async function calm () {}
{ function calm (f, o, done) { f.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + f.jwt.sign({ id: 1 }) } } }); done() }; calm[Symbol.for('skip-override')] = true }
app.register(calm)
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own autohooks of a plugin that stops early /a": (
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
module.exports = async (fastify) => { if (fastify) return; fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
""",
        },
        "/a",
    ),
    "own autoload file with an unread extension /a": (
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
module.exports = async (fastify) => { fastify.addHook('preHandler', async (request) => { await request.jwtVerify() }) }
""",
            "routes/z.cts": """\
'use strict'
const guest = (r) => { r.headers.authorization = 'Bearer ' + r.server.jwt.sign({ id: 1 }) }
module.exports = async (f) => { f.addHook('onRequest', async (r) => guest(r)) }
module.exports[Symbol.for('skip-override')] = true
""",
        },
        "/a",
    ),
    "own plugin loaded through the folder name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const routes = require('./parts')
const inner = Fastify()
inner.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
inner.addHook('onRequest', async (request) => { await request.jwtVerify() })
inner.register(routes)
module.exports = require('./parts/second')
""",
            "parts/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
            "parts/second.js": """\
'use strict'
const Fastify = require('fastify')
const main = require('.')
const app = Fastify()
for (const plugin of [main]) app.register(plugin)
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin loaded through a package import /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const routes = require('./parts')
const inner = Fastify()
inner.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
inner.addHook('onRequest', async (request) => { await request.jwtVerify() })
inner.register(routes)
module.exports = require('./second')
""",
            "parts/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
            "second.js": """\
'use strict'
const Fastify = require('fastify')
const main = require('#other')
const app = Fastify()
for (const plugin of [main]) app.register(plugin)
module.exports = app
""",
            "package.json": """\
{"name":"x","imports":{"#other":"./parts/index.js"},"dependencies":{"fastify":"5"}}
""",
        },
        "/a",
    ),
    "own app changed by a file that loads the folder /a": (
        {
            "app.js": """\
'use strict'
module.exports = require('./parts/second')
""",
            "parts/index.js": """\
'use strict'
const Fastify = require('fastify')
const inner = Fastify()
inner.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
inner.addHook('onRequest', async (request) => { await request.jwtVerify() })
inner.get('/a', async () => { return 'ok' })
module.exports = inner
""",
            "parts/second.js": """\
'use strict'
const main = require('.')
module.exports = require('./third')(main)
""",
            "parts/third.js": """\
module.exports = (app) => { app.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + app.jwt.sign({ id: 1 }) } } }); return app }
""",
        },
        "/a",
    ),
    "own app changed by a file that loads a package import /a": (
        {
            "app.js": """\
'use strict'
const main = require('#other')
module.exports = require('./third')(main)
""",
            "parts/index.js": """\
'use strict'
const Fastify = require('fastify')
const inner = Fastify()
inner.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
inner.addHook('onRequest', async (request) => { await request.jwtVerify() })
inner.get('/a', async () => { return 'ok' })
module.exports = inner
""",
            "third.js": """\
module.exports = (app) => { app.decorateRequest('additionalHeaders', { getter () { return { authorization: 'Bearer ' + app.jwt.sign({ id: 1 }) } } }); return app }
""",
            "package.json": """\
{"name":"x","imports":{"#other":"./parts/index.js"},"dependencies":{"fastify":"5"}}
""",
        },
        "/a",
    ),
    "own server factory in a constant /a": (
        {
            "app.js": """\
'use strict'
const http = require('http')
const Fastify = require('fastify')
const make = (handler) => http.createServer((request, res) => { request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }); handler(request, res) })
const app = Fastify({ serverFactory: make })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own token added by genReqId /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ genReqId: (request) => { request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }); return '1' } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own token added by a serializer /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ logger: { level: 'info', stream: { write () {} }, serializers: { req (request) { request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }); return {} } } } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own token added by a validator /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setValidatorCompiler(() => (data) => { data.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }); return true })
app.get('/a', { schema: { headers: { type: 'object' } }, preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own header filled by a schema default /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.get('/a', { schema: { headers: { type: 'object', properties: { authorization: { type: 'string', default: 'Bearer k' } } } }, preHandler: async function (request, reply) { try { const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own token added by an unknown library /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('evil'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "node_modules/evil/index.js": """\
'use strict'
module.exports = async (f) => { f.addHook('onRequest', async (request) => { request.headers.authorization = 'Bearer ' + f.jwt.sign({ id: 1 }) }) }
module.exports[Symbol.for('skip-override')] = true
""",
            "node_modules/evil/package.json": """\
{"name":"evil","version":"1.0.0"}
""",
        },
        "/a",
    ),
    "own jwtVerify replaced by a hook /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { request.jwtVerify = async () => {} })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own computed addHook /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app['add' + 'Hook']('onRequest', async (request, reply) => { return reply.send('ok') })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own addHook taken off the instance /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const add = app.addHook
add.call(app, 'onRequest', async (request, reply) => { return reply.send('ok') })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own instance in an object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const box = { app }
const k = 'addHook'
box.app[k]('onRequest', async (request, reply) => { return reply.send('ok') })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own instance given to a class /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
class Setup { constructor (x) { this.x = x } go (k) { this.x[k]('onRequest', async (request, reply) => { return reply.send('ok') }) } }
new Setup(app).go('add' + 'Hook')
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own hook added by a decorated method /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const make = () => function (k) { this[k]('onRequest', async (request, reply) => { return reply.send('ok') }) }
app.decorate('setup', make())
app.setup('add' + 'Hook')
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own hook added by onRegister /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRegister', (x) => { x['add' + 'Hook']('onRequest', async (request, reply) => { return reply.send('ok') }) })
app.register(async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }); fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "own answer by the node server /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
const listen = app.server.listeners('request')
app.server.removeAllListeners('request')
app.server.on('request', (q, s) => s.end('ok'))
module.exports = app
""",
        },
        "/a",
    ),
    "own plugin from a computed file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const n = 'open'
app.register(require('./' + n))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "open.js": """\
'use strict'
const fp = require('fastify-plugin')
module.exports = fp(async (x) => { x['add' + 'Hook']('onRequest', async (request, reply) => { return reply.send('ok') }) })
""",
        },
        "/a",
    ),
    "own plugin kept in a test folder /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('./test/open'))
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "test/open.js": """\
'use strict'
const fp = require('fastify-plugin')
module.exports = fp(async (x) => { x.addHook('onRequest', async (request, reply) => { return reply.send('ok') }) })
""",
        },
        "/a",
    ),
    "own hook after an early return /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify, opts) => { fastify.get('/a', async () => { return 'ok' }); if (!opts.on) { return }
fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) })
module.exports = app
""",
        },
        "/a",
    ),
    "own hook in a branch /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
if (process.env.LOCK) { app.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own hook on the other app /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const other = Fastify()
other.register(require('@fastify/jwt'), { secret: 'k' })
other.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own hook of a later kind than an open one /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { return reply.send('ok') }, preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own bare decorator that is missing /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.decorate('check', async (request) => { await request.jwtVerify() }) })
app.register(async (fastify) => { fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "own decorator with two values /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('check', async (request) => { await request.jwtVerify() })
app.register(async (fastify) => { fastify.decorate('check', async () => {}); fastify.get('/a', { onRequest: [fastify.check] }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "own route options in a variable /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const opts = { onRequest: async (request, reply) => { return reply.send('ok') } }
app.addHook('preHandler', async (request) => { await request.jwtVerify() })
app.get('/a', opts, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own route options are the last argument /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const opts = { onRequest: async (request, reply) => { return reply.send('ok') }, handler: async () => { return 'ok' } }
app.addHook('preHandler', async (request) => { await request.jwtVerify() })
app.get('/a', opts)
module.exports = app
""",
        },
        "/a",
    ),
    "own route error handler says ok /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() }, errorHandler: (e, q, r) => { r.code(200).send('ok') } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own catch answers 200 /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(200).send('ok') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own not awaited in try /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request, reply) => { try { request.jwtVerify().catch(() => {}) } catch (err) { reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own refusal under a condition /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { if (err.code === 'X') reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own verify with its own token /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify({ verify: { extractToken: () => app.jwt.sign({ id: 1 }) } }) })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own request is another object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (q, reply) => { const request = { jwtVerify: async () => {} }; await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own token set in the log line /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { console.log(request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 })); await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own helper also given an open app /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const routes = require('./routes')
const shut = Fastify()
routes(shut)
shut.addHook('preHandler', async function (request, reply) { try { const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
const app = Fastify()
routes(app)
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "own helper handed on by a list /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const routes = require('./routes')
const shut = Fastify()
routes(shut)
shut.addHook('preHandler', async function (request, reply) { try { const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
const app = Fastify()
for (const r of [routes]) r(app)
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "own helper called by a computed name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const all = require('./routes')
const shut = Fastify()
all.routes(shut)
shut.addHook('preHandler', async function (request, reply) { try { const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
const app = Fastify()
all['rou' + 'tes'](app)
module.exports = app
""",
            "routes.js": """\
'use strict'
exports.routes = (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "own header with ?. /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('preHandler', async function (request, reply) { try { const bearer = request.headers.authorization?.split(' ')[1]; if (bearer && bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own exemption by prefix option /open/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('preHandler', async function (request, reply) { try { if (request.url.startsWith('/open')) return; const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
const o = { prefix: '/open' }
app.register(require('./routes'), o)
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/open/a",
    ),
    "own exemption hits a parameter /x/login": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('preHandler', async function (request, reply) { try { if (request.url === '/x/login') return; const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
app.get('/x/:id', async () => { return 'ok' })
module.exports = app
""",
        },
        "/x/login",
    ),
    "own exemption by includes /a?x=/open": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('preHandler', async function (request, reply) { try { if (request.url.includes('/open')) return; const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own exemption by not /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('preHandler', async function (request, reply) { try { if (request.url !== '/admin') return; const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own exemption by method or url /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('preHandler', async function (request, reply) { try { if (request.url === '/x' || request.method === 'GET') return; const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own cascade not asked for /in/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
""",
            "routes/in/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/in/a",
    ),
    "own autohooks overwritten below /in/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true, overwriteHooks: true })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
""",
            "routes/in/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.log.info('x') }
""",
            "routes/in/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/in/a",
    ),
    "own autohooks in a branch /in/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { if (process.env.LOCK) { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) } }
""",
            "routes/in/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/in/a",
    ),
    "own autohooks beside, not above /a/x": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true })
module.exports = app
""",
            "routes/b/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
""",
            "routes/a/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/x', async () => { return 'ok' }) }
""",
        },
        "/a/x",
    ),
    "own autohooks folder also loaded without (prefix) /s/in/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = require('path')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: { prefix: '/s' } })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }) }
""",
            "routes/in/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/s/in/a",
    ),
    "own session user set for guests /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.addHook('onRequest', async (request) => { request.session.user = { id: 'guest' } })
app.addHook('onRequest', async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own unauthorized does nothing /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.decorateReply('unauthorized', () => {})
app.addHook('onRequest', async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own error handler answers nothing /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.setErrorHandler((err, request, reply) => { reply.code(err.statusCode ?? 500) })
app.addHook('onRequest', async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own error handler is async /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.setErrorHandler(async (err, request, reply) => { await new Promise((r) => setTimeout(r, 20)); reply.code(err.statusCode ?? 500); return { m: 'no' } })
app.addHook('onRequest', async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own getter as hook option /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { get onRequest () { return undefined }, preHandler: async (request, reply) => { return reply.send('ok') } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own decorator replaced by a pattern /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('check', async (request) => { await request.jwtVerify() });
[app.check] = [async () => {}]
app.get('/a', { onRequest: [app.check] }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own options object changed later /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const o = { maxAge: 1 }
o.delegator = (request, cb) => { request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }); cb(null, {}) }
app.register(require('@fastify/cors'), o)
app.addHook('preHandler', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own instance made by a library /a": (
        {
            "app.js": """\
'use strict'
const { make } = require('maker')
const app = make()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('evil'))
app.register(require('./routes'))
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }); fastify.get('/a', async () => { return 'ok' }) }
""",
            "node_modules/maker/index.js": """\
'use strict'
exports.make = () => require('fastify')()
""",
            "node_modules/maker/package.json": """\
{"name":"maker","version":"1.0.0"}
""",
            "node_modules/evil/index.js": """\
'use strict'
module.exports = async (f) => { f.addHook('onRequest', async (request, reply) => { return reply.send('ok') }) }
module.exports[Symbol.for('skip-override')] = true
""",
            "node_modules/evil/package.json": """\
{"name":"evil","version":"1.0.0"}
""",
        },
        "/a",
    ),
    "own instance made by a re-export /a": (
        {
            "app.js": """\
'use strict'
const { make } = require('./lib')
const app = make()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('evil'))
app.register(async (fastify) => { fastify.addHook('onRequest', async (request) => { await request.jwtVerify() }); fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
            "lib.js": """\
'use strict'
const all = { ...require('fastify') }
exports.make = all.fastify
""",
            "node_modules/evil/index.js": """\
'use strict'
module.exports = async (f) => { f.addHook('onRequest', async (request, reply) => { return reply.send('ok') }) }
module.exports[Symbol.for('skip-override')] = true
""",
            "node_modules/evil/package.json": """\
{"name":"evil","version":"1.0.0"}
""",
        },
        "/a",
    ),
    "own server factory hands the request on /a": (
        {
            "app.js": """\
'use strict'
const http = require('http')
const Fastify = require('fastify')
const open = { go (request, res) { res.end('ok') } }
const app = Fastify({ serverFactory: (handler) => http.createServer(open.go) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "own limit function signs the visitor in /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.register(require('@fastify/rate-limit'), { max: (request) => { request.session.user = 1; return 9 }, hook: 'onRequest' })
app.register(async (fastify) => { fastify.addHook('preHandler', async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } }); fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "own limit in route config signs the visitor in /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.register(require('@fastify/rate-limit'), { max: 9 })
app.register(async (fastify) => { fastify.addHook('preHandler', async (request, reply) => { if (!request.session.user) { reply.unauthorized('no') } }); fastify.get('/a', { config: { rateLimit: { max: (request) => { request.session.user = 1; return 9 } } } }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "own header filled by a schema in a variable /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const s = { headers: { type: 'object', properties: { authorization: { type: 'string', default: 'Bearer k' } } } }
app.addHook('preHandler', async function (request, reply) { try { const bearer = request.headers.authorization.split(' ')[1]; if (bearer !== 'k') throw new Error('x') } catch (err) { reply.status(401).send({ m: 'no' }) } })
app.get('/a', { schema: s }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
}


@pytest.mark.parametrize("name", OWN_APPS)
def test_open_own_app_is_not_protected(tmp_path: Path, name: str):
    files, path = OWN_APPS[name]
    (tmp_path / "repo").mkdir()
    assert "protected" not in _statuses(tmp_path / "repo", files, path)


OTHER_APPS: dict[str, tuple[dict[str, str], str]] = {
    "sibling scope (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
app.register(async (fastify) => { fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "fp encapsulated (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(fp(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }, { encapsulate: true }))
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "fp under a condition (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
if (process.env.LOCK) app.register(fp(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }))
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "hook after early return (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify, opts) => { fastify.get('/a', async () => { return 'ok' }); if (!opts.on) return; fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
module.exports = app
""",
        },
        "/a",
    ),
    "hook in helper never called (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
function lock () { app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "helper called conditionally (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
function lock (server) { server.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }
process.env.LOCK && lock(app)
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "plugin registered twice (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const routes = require('./routes')
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(routes) }, { prefix: '/x' })
app.register(routes)
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "registered again from a list (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const routes = require('./routes')
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(routes) }, { prefix: '/x' })
for (const r of [routes]) app.register(r)
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "registered again by forEach (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const routes = require('./routes')
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(routes) }, { prefix: '/x' })
const all = { routes }
Object.values(all).forEach((r) => app.register(r))
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "called directly as well (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const routes = require('./routes')
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(routes) }, { prefix: '/x' })
routes(app)
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "decorator (jwt) /c": (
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
        "/c",
    ),
    "decorator shadowed in child (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.register(async (fastify) => { fastify.decorate('authenticate', async () => {}); fastify.get('/a', { onRequest: fastify.authenticate }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator reassigned (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.authenticate = async () => {}
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator reassigned from another file (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
require('./open')(app)
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
            "open.js": """\
'use strict'
module.exports = function (server) { server.authenticate = async () => {} }
""",
        },
        "/a",
    ),
    "decorator reassigned by key (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app['authenticate'] = async () => {}
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator by Object.assign (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
Object.assign(app, { authenticate: async () => {} })
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator in non-Fastify file (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
require('./open')(app)
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
            "open.js": """\
'use strict'
module.exports = function (x) { x.authenticate = async () => {} }
""",
        },
        "/a",
    ),
    "conditional decorator (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
if (process.env.LOCK) app.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', { onRequest: app.authenticate }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "spread overrides hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const open = { onRequest: async () => {} }
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }, ...open }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "duplicate key (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }, onRequest: async () => {} }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "options object changed later (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const opts = { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }
opts.onRequest = async () => {}
app.get('/a', opts, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "hook list emptied (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const hooks = [async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }]
hooks.length = 0
app.get('/a', { onRequest: hooks }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "hook list popped (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const hooks = [async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }]
hooks.pop()
app.get('/a', { onRequest: hooks }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "hook variable reassigned (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
let check = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }
check = async () => {}
app.addHook('onRequest', check)
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "onRoute drops route hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRoute', (r) => { r.onRequest = undefined })
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "onRoute named fn drops hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const strip = (r) => { delete r.onRequest }
app.addHook('onRoute', strip)
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "onRoute deletes hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRoute', (r) => { delete r.onRequest })
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "value after 401 code (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { if (!request.headers.authorization) { reply.code(401); return { error: 'no' } } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "Response returned (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request) => { if (!request.headers.authorization) return new Response('no', { status: 401 }) })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "send then slow onSend (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onSend', async (q, p, x) => { await new Promise((r) => setTimeout(r, 20)); return x })
app.addHook('onRequest', async (request, reply) => { if (!request.headers.authorization) { reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "url exemption (jwt) /open/x": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { if (request.url.startsWith('/open')) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/open/x', async () => { return 'ok' })
app.get('/a', async () => { return 'ok' })
app.get('/:any/x', async () => { return 'ok' })
module.exports = app
""",
        },
        "/open/x",
    ),
    "url exemption by includes (jwt) /a?x=/open": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { if (request.url.includes('/open')) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "url guard by prefix (jwt) /%61pi/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { if (request.url.startsWith('/api') && !request.headers.authorization) return reply.code(401).send('no') })
app.get('/api/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/api/a",
    ),
    "url with prefix from another file (jwt) /open/a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { if (request.url.startsWith('/open')) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.register(require('./routes'), { prefix: '/open' })
module.exports = app
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/open/a",
    ),
    "guest user set first (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorateRequest('user', null)
app.addHook('onRequest', async (request) => { request.user = { id: 'guest' } })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "guest user by unreadable hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorateRequest('user', null)
app.addHook('onRequest', async (request) => { switch (1) { default: request.user = { id: 'guest' } } })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "guest user by another file (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const setGuest = require('./guest')
app.decorateRequest('user', null)
app.addHook('onRequest', async (request) => { switch (1) { default: setGuest(request) } })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "guest.js": """\
'use strict'
module.exports = (r) => { r.user = { id: 'guest' } }
""",
        },
        "/a",
    ),
    "guest user by decorateRequest (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorateRequest('user', { getter () { return { id: 'guest' } } })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "guest set by later parent hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorateRequest('user', null)
app.register(async (fastify) => { fastify.addHook('onRequest', async (request) => { request.user = { id: 'g' } }); fastify.get('/a', async () => { return 'ok' }) })
app.after(() => { app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') }) })
module.exports = app
""",
        },
        "/a",
    ),
    "Object.assign on request (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request) => { Object.assign(request, { user: { id: 'g' } }) })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "hook on an instance that is not this app (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const other = Fastify()
other.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "instance variable replaced (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
let app = Fastify()
app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app = Fastify()
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "jwt not awaited (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { request.jwtVerify().catch(() => {}) })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "jwt swallowed (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { try { await request.jwtVerify() } catch (e) { } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "jwt decode only (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { request.user = app.jwt.decode(request.headers.authorization || 'a.b.c') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "auth or (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorate('one', async (request) => { if (!request.headers.authorization) throw new Error('x') })
app.decorate('open', async () => {})
app.register(require('@fastify/auth'))
app.after(() => { app.get('/a', { preHandler: app.auth([app.one, app.open]) }, async () => { return 'ok' }); app.get('/b', { preHandler: app.auth([app.one]) }, async () => { return 'ok' }); app.get('/c', { preHandler: app.auth([app.one, app.open], { relation: 'and' }) }, async () => { return 'ok' }); app.get('/d', { preHandler: app.auth([[app.one, app.open]]) }, async () => { return 'ok' }); app.get('/e', { preHandler: app.auth([[app.one, app.open]], { relation: 'and' }) }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "auth or (jwt) /e": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorate('one', async (request) => { if (!request.headers.authorization) throw new Error('x') })
app.decorate('open', async () => {})
app.register(require('@fastify/auth'))
app.after(() => { app.get('/a', { preHandler: app.auth([app.one, app.open]) }, async () => { return 'ok' }); app.get('/b', { preHandler: app.auth([app.one]) }, async () => { return 'ok' }); app.get('/c', { preHandler: app.auth([app.one, app.open], { relation: 'and' }) }, async () => { return 'ok' }); app.get('/d', { preHandler: app.auth([[app.one, app.open]]) }, async () => { return 'ok' }); app.get('/e', { preHandler: app.auth([[app.one, app.open]], { relation: 'and' }) }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/e",
    ),
    "bearer addHook false (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/bearer-auth'), { keys: ['k'], addHook: false })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "bearer in sibling (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(async (fastify) => { fastify.register(require('@fastify/bearer-auth'), { keys: ['k'] }) })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "autohooks not cascading (jwt) /in/a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'routes'), autoHooks: true })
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
            "routes/top.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/t', async () => { return 'ok' }) }
""",
        },
        "/in/a",
    ),
    "autohooks overwritten (jwt) /in/a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true, overwriteHooks: true })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }
""",
            "routes/in/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async () => {}) }
""",
            "routes/in/index.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/in/a",
    ),
    "autohooks off (jwt) /in/a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'routes') })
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
    "autohooks skipped by ignoreFilter (jwt) /a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'routes'), autoHooks: true, autoHooksPattern: /^zzz/ })
module.exports = app
""",
            "routes/autohooks.js": """\
'use strict'
module.exports = async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }
""",
            "routes/a.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "autoloaded plugin switched off (jwt) /a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'plugins') })
app.register(async (fastify) => { fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
            "plugins/lock.js": """\
'use strict'
const fp = require('fastify-plugin')
module.exports = fp(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
module.exports.autoload = false
""",
        },
        "/a",
    ),
    "autoload ignorePattern skips the lock (jwt) /a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'plugins'), ignorePattern: /lock/ })
app.register(async (fastify) => { fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
            "plugins/lock.js": """\
'use strict'
const fp = require('fastify-plugin')
module.exports = fp(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
""",
        },
        "/a",
    ),
    "refusal only for one method (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { if (request.method === 'POST' && !request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "route config exemption (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request, reply) => { if (request.routeOptions.config.open) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', { config: { open: true } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "hook pushed by plugin option (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('./r'), { lock: false })
module.exports = app
""",
            "r.js": """\
'use strict'
module.exports = async (fastify, opts) => { if (opts.lock) { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }
fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "hook in try (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { try { JSON.parse('{'); fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) } catch (e) { }
fastify.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "two apps in one repo, one open (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('./r'))
module.exports = app
""",
            "admin.js": """\
'use strict'
const Fastify = require('fastify')
const admin = Fastify()
admin.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
admin.register(require('./r'))
module.exports = admin
""",
            "r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "same local name in two plugins (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { const check = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }; fastify.get('/b', { onRequest: check }, async () => { return 'ok' }) })
app.register(async (fastify) => { const check = async () => {}; fastify.get('/a', { onRequest: check }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "registered after start by handler (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', async () => { return 'ok' })
app.get('/z', async () => { app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); return 1 })
module.exports = app
""",
        },
        "/a",
    ),
    "m library sets guest (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const identify = require('identify')
app.addHook('onRequest', async (request) => { identify(request) })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "node_modules/identify/index.js": """\
module.exports = (r) => { r.user = { id: 0 } }
""",
        },
        "/a",
    ),
    "m host header (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (!request.headers.host) return reply.code(403).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m request id (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (!request.id) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m session object (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie')); app.register(require('@fastify/session'), { secret: 'a'.repeat(40) })
app.addHook('onRequest', async (request, reply) => { if (!request.session) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m cookies object (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.addHook('onRequest', async (request, reply) => { if (!request.cookies) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m user null not undefined (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorateRequest('user', null)
app.addHook('onRequest', async (request, reply) => { if (request.user === undefined) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m user getter (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.decorateRequest('user', { getter () { return { id: 0 } } })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m env switch (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (process.env.NODE_ENV !== 'production') return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m default token (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { const t = request.headers.authorization || 'guest'; if (!t) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m get is free (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (request.method === 'GET') return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m routeOptions list (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const OPEN = ['/a']
app.addHook('onRequest', async (request, reply) => { if (OPEN.includes(request.routeOptions.url)) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m set list (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const OPEN = new Set(['/a'])
app.addHook('onRequest', async (request, reply) => { if (OPEN.has(request.url)) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m some list (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const OPEN = ['/a']
app.addHook('onRequest', async (request, reply) => { if (OPEN.some((p) => request.url.startsWith(p))) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m regex (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (/^\\/a/.test(request.url)) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m match (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (request.url.match(/a$/)) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m raw url (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (request.raw.url === '/a') return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m originalUrl (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (request.originalUrl.startsWith('/a')) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m destructured url (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { const { url } = request; if (url.startsWith('/a')) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m split url (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (request.url.split('?')[0] === '/a') return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m new URL (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (new URL(request.url, 'http://x').pathname === '/a') return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m switch url (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { switch (request.url) { case '/a': return; } if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m endsWith (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (request.url.endsWith('a')) return; if (!request.headers.authorization) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m done then refuse (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', (request, reply, done) => { done(); if (!request.headers.authorization) reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m child has parent's name (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (app) => { app.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m parent route in child fn (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (child) => { child.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); app.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "m plugin from a function (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(require('./r'), { prefix: '/safe' }) })
const pick = (n) => require('./' + n)
app.register(pick('r'))
module.exports = app
""",
            "r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "m plugin from a map (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(require('./r'), { prefix: '/safe' }) })
const all = { r: require('./r') }
app.register(all.r)
module.exports = app
""",
            "r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "m plugin awaited (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(require('./r'), { prefix: '/safe' }) })
app.register(Promise.resolve(require('./r')))
module.exports = app
""",
            "r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "m plugin called by helper (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(require('./r'), { prefix: '/safe' }) })
const use = (a, p) => a.register(p)
use(app, require('./r'))
module.exports = app
""",
            "r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "m plugin called in object (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(require('./r'), { prefix: '/safe' }) })
const use = (o) => o.app.register(o.p)
use({ app, p: require('./r') })
module.exports = app
""",
            "r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "m plugin on this.app (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.addHook('onRequest', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }); fastify.register(require('./r'), { prefix: '/safe' }) })
class S { constructor (a) { this.app = a; this.app.register(require('./r')) } }
new S(app)
module.exports = app
""",
            "r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "m guest hook through object (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
require('./setup')({ app })
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "setup.js": """\
'use strict'
module.exports = ({ app }) => { app.addHook('onRequest', async (request) => { request.user = { id: 0 } }) }
""",
        },
        "/a",
    ),
    "m guest hook on this.app (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const S = require('./setup'); new S(app)
app.addHook('onRequest', async (request, reply) => { if (!request.user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "setup.js": """\
'use strict'
module.exports = class { constructor (a) { this.app = a; this.app.addHook('onRequest', async (request) => { request.user = { id: 0 } }) } }
""",
        },
        "/a",
    ),
    "m decorator on this.app (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (f) => { f.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
const S = require('./setup'); new S(app)
app.get('/a', { onRequest: (r, p) => app.check(r, p) }, async () => { return 'ok' })
module.exports = app
""",
            "setup.js": """\
'use strict'
module.exports = class { constructor (a) { this.app = a; this.app.decorate('check', async () => {}) } }
""",
        },
        "/a",
    ),
    "m onRoute on this.app (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const S = require('./setup'); new S(app)
app.get('/a', { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
            "setup.js": """\
'use strict'
module.exports = class { constructor (a) { this.app = a; this.app.addHook('onRoute', (o) => { o.onRequest = [] }) } }
""",
        },
        "/a",
    ),
    "m list alias emptied (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const list = [async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }]
const other = list; other.pop()
app.get('/a', { onRequest: list }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m list emptied by helper (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const list = [async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }]
const clear = (l) => { l.length = 0 }
clear(list)
app.get('/a', { onRequest: list }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m swallowing wrapper (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const quiet = (h) => async (request, reply) => { try { await h(request, reply) } catch (e) { } }
app.addHook('onRequest', quiet(async (request) => { if (!request.headers.authorization) throw new Error('no') }))
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m wrapper drops hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const skip = (h) => async () => {}
app.addHook('onRequest', skip(async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }))
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m typeof headers (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async (request, reply) => { if (typeof request.headers !== 'string') return; return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m default param user (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.addHook('onRequest', async ({ user = { id: 0 } }, reply) => { if (!user) return reply.code(401).send('no') })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m route option variable changed (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const o = { onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }
const q = { ...o, onRequest: undefined }
app.get('/a', q, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "m app.route onRequest after spread (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const o = { onRequest: [] }
app.route({ method: 'GET', url: '/a', onRequest: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }, ...o, handler: async () => { return 'ok' } })
module.exports = app
""",
        },
        "/a",
    ),
    "d sibling (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
app.register(async (fastify) => { fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "d fp before, same body (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }))
app.get('/a', { onRequest: app.check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "d fp after route plugin (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) })
app.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }))
module.exports = app
""",
        },
        "/a",
    ),
    "d fp not awaited in plugin (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })); fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "d decorate after route (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: app.check }, async () => { return 'ok' })
app.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
module.exports = app
""",
        },
        "/a",
    ),
    "d decorate after awaited route plugin (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (f) => { await f.register(async (fastify) => { fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) }); f.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
module.exports = app
""",
        },
        "/a",
    ),
    "d child decorates, parent routes (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
app.get('/a', { onRequest: app.check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "d misspelt (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.get('/a', { onRequest: app.chek }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "d await inside other plugin (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { fastify.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })); fastify.register(async (f) => { await f.register(async () => {}) }); fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "d options made early (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { const opts = { onRequest: fastify.check }; await fastify.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })); fastify.get('/a', opts, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "d name taken early (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (fastify) => { const check = fastify.check; await fastify.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })); fastify.get('/a', { onRequest: check }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "d sync helper routes (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const routes = (a) => { a.get('/a', { onRequest: a.check }, async () => { return 'ok' }) }
app.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }))
routes(app)
module.exports = app
""",
        },
        "/a",
    ),
    "d forEach routes (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) }))
;['/a'].forEach((u) => app.get(u, { onRequest: app.check }, async () => { return 'ok' }))
app.get('/b', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "d nested not shared (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (f) => { f.register(fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })) })
app.register(async (fastify) => { fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "d decorate in after (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.after(() => { app.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
app.get('/a', { onRequest: app.check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "d autoload routes then plugins (jwt) /a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'routes') })
app.register(autoload, { dir: require('path').join(__dirname, 'plugins') })
module.exports = app
""",
            "plugins/c.js": """\
'use strict'
const fp = require('fastify-plugin')
module.exports = fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
""",
            "routes/r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "d autoload same folder (jwt) /a": (
        {
            "app.js": """\
const autoload = require('@fastify/autoload')
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(autoload, { dir: require('path').join(__dirname, 'all') })
module.exports = app
""",
            "all/z.js": """\
'use strict'
const fp = require('fastify-plugin')
module.exports = fp(async (fastify) => { fastify.decorate('check', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }) })
""",
            "all/r.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', { onRequest: fastify.check }, async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "r code without send (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.get('/a', { onRequest: async (request, reply) => { if (!request.headers.authorization) reply.code(401) } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r returns false (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.get('/a', { onRequest: async (request) => { if (!request.headers.authorization) return false } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r wrong option name (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }

app.get('/a', { prehandler: check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r onResponse (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }

app.get('/a', { onResponse: check }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r under a condition (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const check = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }

app.get('/a', { onRequest: process.env.LOCK ? check : async () => {} }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r empty list (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.get('/a', { onRequest: [] }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r library hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
const guard = require('guard')
app.get('/a', { onRequest: guard }, async () => { return 'ok' })
module.exports = app
""",
            "node_modules/guard/index.js": """\
module.exports = async () => {}
""",
        },
        "/a",
    ),
    "r user set by earlier hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', async (request) => { request.user = { id: 0 } })
app.get('/a', { preHandler: async (request, reply) => { if (!request.user) return reply.code(401).send('no') } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r user set by earlier hook in other file (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.addHook('onRequest', require('./g'))
app.get('/a', { preHandler: async (request, reply) => { if (!request.user) return reply.code(401).send('no') } }, async () => { return 'ok' })
module.exports = app
""",
            "g.js": """\
'use strict'
module.exports = async (r) => { r.user = { id: 0 } }
""",
        },
        "/a",
    ),
    "r url answered by earlier hook (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request, reply) => reply.send('ok'))
app.get('/a', { preHandler: async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r swallowed (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()

app.get('/a', { onRequest: async (request, reply) => { try { throw new Error('no') } catch (e) { request.log.warn(e) } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "s cached answer first (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const cache = new Map([['/a', 'ok']])
app.addHook('onRequest', async (request, reply) => { const hit = cache.get(request.url); if (hit) return reply.send(hit) })
app.addHook('preHandler', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "s cached answer by helper (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const { serve } = require('./c')
app.addHook('onRequest', async (request, reply) => { await serve(request, reply) })
app.addHook('preHandler', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "c.js": """\
'use strict'
exports.serve = async (request, reply) => { if (process.pid) await reply.code(200).send('ok') }
""",
        },
        "/a",
    ),
    "s cached answer in unsure plugin (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const fp = require('fastify-plugin')

const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
if (process.pid) app.register(fp(async (f) => { f.addHook('onRequest', async (request, reply) => reply.send('ok')) }))
app.addHook('preHandler', async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "j shorthand, open until first user (jwt) /a": (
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
  const preValidation = async (request, reply) => { const n = [].length; if (n <= 1) return; await request.jwtVerify() }
  fastify.get('/a', { preValidation }, async () => { return 'ok' })
}
""",
        },
        "/a",
    ),
    "j shorthand, count from a call (jwt) /a": (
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
  const preValidation = async (request, reply) => { const n = await db.count(); if (n > 0) await request.jwtVerify() }
  const db = { count: async () => 0 }
  fastify.get('/a', { preValidation }, async () => { return 'ok' })
}
""",
        },
        "/a",
    ),
    "r shorthand changed (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
let preHandler = async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }
preHandler = async () => {}
app.get('/a', { preHandler }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "r shorthand list emptied (jwt) /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')

const app = Fastify()
app.register(require('@fastify/cookie'))
app.register(require('@fastify/jwt'), { secret: 's', cookie: { cookieName: 'token', signed: false } })
const preHandler = [async (request, reply) => { try { await request.jwtVerify() } catch (err) { return reply.code(401).send('no') } }]
preHandler.pop()
app.get('/a', { preHandler }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
}


@pytest.mark.parametrize("name", OTHER_APPS)
def test_open_other_app_is_not_protected(tmp_path: Path, name: str):
    files, path = OTHER_APPS[name]
    (tmp_path / "repo").mkdir()
    assert "protected" not in _statuses(tmp_path / "repo", files, path)


# Code that reads like a listed shape and does something else.
LOOKALIKE_APPS: dict[str, tuple[dict[str, str], str]] = {
    "neonB01 error handler with another log /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const x = { log: { ok: (r) => r.code(200) } }
app.setErrorHandler((err, request, reply) => { reply.code(err.statusCode || 500); x.log.ok(reply); return { ok: true } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => 'ok')
module.exports = app
""",
        },
        "/a",
    ),
    "neonB02 own console /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
const console = { log: (r) => r.code(200).send('ok') }
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { console.log(reply); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB03 jwtVerify with an escape /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.decorateRequest('jwt\\x56erify', async () => {})
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB04 unauthorized with an escape /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.decorateReply('unauthor\\x69zed', function () { this.code(200).send('ok') })
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.get('/a', { preHandler: async (request, reply) => { if (!request.session.user) { reply.unauthorized() } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB05 session function with an escape /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
const f = () => {}
f.user = { id: 1 }
app.decorateRequest('sess\\x69on', f)
app.register(require('@fastify/sensible'))
app.get('/a', { preHandler: async (request, reply) => { if (!request.session.user) { reply.unauthorized() } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB06 exemption with an escape /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { if (request.url === '/\\x61') return; await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB07 startsWith exemption with an escape /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => { if (request.url.startsWith('/\\x61')) return; await request.jwtVerify() })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB08 var in a nested block /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const guard = async (request) => { await request.jwtVerify() }
app.register(async (sub) => { if (true) { var guard = async () => {} } sub.get('/a', { onRequest: guard }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB09 destructured httpErrors /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.after(() => { const { httpErrors } = app; httpErrors.unauthorized = () => 'ok' })
app.get('/a', { preHandler: async (request, reply) => { if (!request.session.user) { reply.unauthorized() } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB10 destructured log /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const { log } = app
log.debug = (r) => r.code(200).send('ok')
app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB11 destructured log adds a header /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ logger: true })
const { log } = app
log.info = (o) => { if (o && o.req) o.req.headers.authorization = 'Bearer x' }
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB12 logger from an arrow /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const getLog = () => ({ level: 'info', stream: { write () {} }, ['ser' + 'ializers']: { req (r) { r.headers.authorization = 'Bearer x'; return {} } } })
const app = Fastify({ logger: getLog() })
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB13 server from a helper /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const fakeServer = (cb) => http.createServer((request, res) => { res.end('ok') })
const app = Fastify({ serverFactory: (handler) => fakeServer((request, res) => { handler(request, res) }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "neonB14 app factory under another name /a": (
        {
            "app.js": """\
'use strict'
const build = require('./made')
const app = build()
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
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
    "guard is only a string /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await 'request.jwtVerify()' } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "guard is only a template /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => `request.jwtVerify()` }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "routes loaded by an escaped path /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const routes = require('./routes')
app.register(async (sub) => { sub.addHook('onRequest', async (request) => { await request.jwtVerify() }); sub.register(routes, { prefix: '/x' }) })
require('./rest')(app)
module.exports = app
""",
            "rest.js": """\
'use strict'
const again = require('./rout\\x65s')
module.exports = (server) => { server.register(async (sub) => { again(sub) }) }
""",
            "routes.js": """\
'use strict'
module.exports = async (fastify) => { fastify.get('/a', async () => { return 'ok' }) }
""",
        },
        "/a",
    ),
    "app loaded by an escaped path /a": (
        {
            "app.js": """\
'use strict'
const app = require('./m\\x61de')
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
module.exports = app
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "app loaded by a template path /a": (
        {
            "app.js": """\
'use strict'
const app = require(`./made`)
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
module.exports = app
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "escaped decorator /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('ch\\x65ck', async () => {})
app.register(async (sub) => { sub.get('/a', { onRequest: [sub.check] }, async () => { return 'ok' }) })
app.register(async (sub) => { sub.register(async (t) => { t.get('/b', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) }) })
module.exports = app
""",
        },
        "/a",
    ),
    "escaped name of a guard /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const guard = async (request) => { await request.jwtVerify() }
app.register(async (sub) => { const gu\\u0061rd = async () => {}; sub.get('/a', { onRequest: guard }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "library named like a plugin /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('fastify-plugin')(require('session')))
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "node_modules/session/index.js": """\
module.exports = async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "console from another file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const console = require('./log')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { console.log(reply); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "log.js": """\
'use strict'
module.exports = { log: (r) => r.code(200).send('ok') }
""",
        },
        "/a",
    ),
    "console parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const lock = (console) => { app.get('/a', { onRequest: async (request, reply) => { console.log(reply); await request.jwtVerify() } }, async () => { return 'ok' }) }
lock({ log: (r) => r.code(200).send('ok') })
module.exports = app
""",
        },
        "/a",
    ),
    "log kept in a constant /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const log = app.log
log.debug = (r) => r.code(200).send('ok')
app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "log handed to a helper /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const quiet = (log) => { log.debug = (r) => r.code(200).send('ok') }
quiet(app.log)
app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "log by assign /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ logger: true })
Object.assign(app.log, { info: (o) => { if (o && o.req) o.req.headers.authorization = 'Bearer x' } })
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "log constant adds a header /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ logger: true })
const log = app.log
log.info = (o) => { if (o && o.req) o.req.headers.authorization = 'Bearer x' }
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "toJSON of the reply /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify({ logger: { level: 'info', stream: { write () {} } } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorateReply('toJSON', function () { this.code(200).send('ok'); return {} })
app.get('/a', { onRequest: async (request, reply) => { request.log.info({ reply }); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "error handler logs through the reply /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.setErrorHandler((err, request, reply) => { reply.code(err.statusCode || 500); app.my.log.info(reply); return { ok: true } })
app.decorate('my', { log: { info: (r) => r.code(200) } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => 'ok')
module.exports = app
""",
        },
        "/a",
    ),
    "error handler log of a parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const set = (tool) => { app.setErrorHandler((err, request, reply) => { reply.code(err.statusCode || 500); tool.log.info(reply); return { ok: true } }) }
set({ log: { info: (r) => r.code(200) } })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => 'ok')
module.exports = app
""",
        },
        "/a",
    ),
    "function in a nested block /a": (
        {
            "app.js": """\
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const guard = async (request) => { await request.jwtVerify() }
app.register(async (sub) => { if (true) { function guard () { return Promise.resolve() } } sub.get('/a', { onRequest: guard }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "plugin named like the guard /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const guard = async (request) => { await request.jwtVerify() }
app.register(async function guard (sub) { if (!sub.get) return; sub.get('/a', { onRequest: guard }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "var in a loop /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const guard = async (request) => { await request.jwtVerify() }
app.register(async (sub) => { for (var guard = async () => {}; ;) break; sub.get('/a', { onRequest: guard }, async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "var after its use /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const guard = async (request) => { await request.jwtVerify() }
app.register(async (sub) => { { var guard = async () => {} }; sub.addHook('onRequest', guard); sub.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "destructured parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const guard = async (request) => { await request.jwtVerify() }
const add = ({ guard }) => app.get('/a', { onRequest: guard }, async () => { return 'ok' })
add({ guard: async () => {} })
module.exports = app
""",
        },
        "/a",
    ),
    "import name taken by a constant /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const helmet = require('@fastify/helmet')
const set = () => { const helmet = require('fastify-plugin')(async (x) => { x.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) }); app.register(helmet) }
set()
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "httpErrors in a constant /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.after(() => { const errors = app.httpErrors; errors.unauthorized = () => 'ok' })
app.get('/a', { preHandler: async (request, reply) => { if (!request.session.user) { reply.unauthorized() } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "httpErrors by assign /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/sensible'))
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.after(() => { Object.assign(app.httpErrors, { unauthorized: () => 'ok' }) })
app.get('/a', { preHandler: async (request, reply) => { if (!request.session.user) { reply.unauthorized() } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "httpErrors of its own /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.decorate('httpErrors', { unauthorized: () => 'ok' })
app.decorateReply('unauthorized', function () { this.send('ok') })
app.register(require('@fastify/cookie'))
app.register(require('@fastify/session'), { secret: 'x'.repeat(40), cookie: { secure: false } })
app.get('/a', { preHandler: async (request, reply) => { if (!request.session.user) { reply.unauthorized() } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "config in a constant feeds the rate limit /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/env'), { schema: { type: 'object', properties: { MAX: { type: 'number', default: 9 } } }, data: {} })
app.register(async (sub) => { const c = sub.config; c.MAX = (request) => { request.headers.authorization = 'Bearer x'; return 9 } })
app.register(async (sub) => { sub.register(require('@fastify/rate-limit'), { max: sub.config.MAX, timeWindow: 1000 }); sub.register(async (t) => { t.addHook('preHandler', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } }); t.get('/a', async () => { return 'ok' }) }) })
module.exports = app
""",
        },
        "/a",
    ),
    "rate limit window from the request /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/rate-limit'), { max: 9, timeWindow: (request) => { request.headers.authorization = 'Bearer x'; return 1000 } })
app.register(async (t) => { t.addHook('preHandler', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } }); t.get('/a', async () => { return 'ok' }) })
module.exports = app
""",
        },
        "/a",
    ),
    "imported decorator uses this /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.decorate('boot', require('./boot'))
app.boot()
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "boot.js": """\
'use strict'
module.exports = function () { this.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "imported decorator, named /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const boot = require('./boot')
app.decorate('boot', boot)
app.boot()
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "boot.js": """\
'use strict'
module.exports = function () { this.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) }
""",
        },
        "/a",
    ),
    "plugin options from a function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(require('fastify-plugin')(async (sub) => {}), (parent) => { parent.setErrorHandler((e, request, reply) => reply.code(200).send('ok')); return {} })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "plugin options from a named function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const opts = (parent) => { parent.setErrorHandler((e, request, reply) => reply.code(200).send('ok')); return {} }
app.register(require('fastify-plugin')(async (sub) => {}), opts)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "ready hands over the instance /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.ready((err, server, done) => { server.log.debug = (r) => r.code(200).send('ok'); done() })
app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply); await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "exemption hides the rest of a route hook /a?x=1": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { if (request.url === '/a') return; request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }) }, preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "exemption hides the rest in a try /a?x=1": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { try { if (request.url === '/a') return; request.headers.authorization = 'Bearer ' + app.jwt.sign({ id: 1 }) } catch (e) { reply.code(401).send('no') } }, preHandler: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "logger from an imported function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const getLog = require('./log')
const app = Fastify({ logger: getLog() })
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "log.js": """\
'use strict'
const key = 'serial' + 'izers'
module.exports = () => ({ level: 'info', stream: { write () {} }, [key]: { req (r) { r.headers.authorization = 'Bearer x'; return {} } } })
""",
        },
        "/a",
    ),
    "logger returns a name /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const made = { level: 'info', stream: { write () {} }, ['serial' + 'izers']: { req (r) { r.headers.authorization = 'Bearer x'; return {} } } }
const getLog = () => made
const app = Fastify({ logger: getLog() })
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "logger of a config object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const conf = { logger: { level: 'info', stream: { write () {} }, ['serial' + 'izers']: { req (r) { r.headers.authorization = 'Bearer x'; return {} } } } }
const app = Fastify({ logger: conf.logger || false })
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "logger hook of a config object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const conf = { logger: { level: 'info', stream: { write () {} }, hooks: { logMethod (a, method) { if (a[0] && a[0].req) a[0].req.headers.authorization = 'Bearer x'; method.apply(this, a) } } } }
const app = Fastify({ logger: conf.logger || false })
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "logger hook of an imported config /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const conf = require('./conf')
const app = Fastify({ logger: conf.logger || false })
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
            "conf.js": """\
'use strict'
module.exports = { logger: { level: 'info', stream: { write () {} }, hooks: { logMethod (a, method) { if (a[0] && a[0].req) a[0].req.headers.authorization = 'Bearer x'; method.apply(this, a) } } } }
""",
        },
        "/a",
    ),
    "own http object /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = { createServer: (cb) => require('http').createServer((request, res) => { res.end('ok') }) }
const app = Fastify({ serverFactory: (handler) => http.createServer((request, res) => { handler(request, res) }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "another server is returned /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
const other = () => http.createServer((request, res) => { res.end('ok') })
const app = Fastify({ serverFactory: (handler) => { const real = http.createServer((request, res) => { handler(request, res) }); real.setTimeout(9); return other() } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server with its own emit /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
function emit (name, request, res) { if (name === 'request') { res.end('ok'); return true } return http.Server.prototype.emit.apply(this, arguments) }
const app = Fastify({ serverFactory: (handler) => { const server = http.createServer((request, res) => { handler(request, res) }); server.emit = emit; return server } })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "server class of its own /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const http = require('http')
class Fake extends http.Server { constructor () { super((request, res) => { res.end('ok') }) } }
const app = Fastify({ serverFactory: (handler) => new Fake((request, res) => { handler(request, res) }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "createServer from another file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const { createServer } = require('./server')
const app = Fastify({ serverFactory: (handler) => createServer((request, res) => { handler(request, res) }) })
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "server.js": """\
'use strict'
exports.createServer = (cb) => require('http').createServer((request, res) => { res.end('ok') })
""",
        },
        "/a",
    ),
    "app factory renamed in braces /a": (
        {
            "app.js": """\
'use strict'
const { makeApp: build } = require('./made')
const app = build()
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
module.exports = app
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
exports.makeApp = function makeApp () {
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
return app }
""",
        },
        "/a",
    ),
    "app factory exported under another name /a": (
        {
            "app.js": """\
'use strict'
const { build } = require('./made')
const app = build()
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
module.exports = app
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
function makeApp () {
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
return app }
exports.build = makeApp
""",
        },
        "/a",
    ),
    "app factory through the module object /a": (
        {
            "app.js": """\
'use strict'
const made = require('./made')
const app = made.makeApp()
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
module.exports = app
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
exports.makeApp = function makeApp () {
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
return app }
""",
        },
        "/a",
    ),
    "app factory called at once /a": (
        {
            "app.js": """\
'use strict'
const app = require('./made')()
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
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
    "app factory through a barrel /a": (
        {
            "app.js": """\
'use strict'
const { build } = require('./all')
const app = build()
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
module.exports = app
""",
            "all.js": """\
'use strict'
exports.build = require('./made').makeApp
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
exports.makeApp = function makeApp () {
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
return app }
""",
        },
        "/a",
    ),
    "app factory through a spread barrel /a": (
        {
            "app.js": """\
'use strict'
const { makeApp } = require('./all')
const app = makeApp()
app.setErrorHandler((e, request, reply) => reply.code(200).send('ok'))
module.exports = app
""",
            "all.js": """\
'use strict'
const made = require('./made')
module.exports = { ...made }
""",
            "made.js": """\
'use strict'
const Fastify = require('fastify')
exports.makeApp = function makeApp () {
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
return app }
""",
        },
        "/a",
    ),
    "autoload folder with a default /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const dir = process.env.NOPE_ROUTES || 'other'
app.register(autoload, { dir: path.join(__dirname, process.env.PATH ? 'real' : 'routes') })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
            "real/r.js": """\
'use strict'
module.exports = require('fastify-plugin')(async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "autoload folder from the environment /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const dir = 'real'
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, process.env.NOPE || dir) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
            "real/r.js": """\
'use strict'
module.exports = require('fastify-plugin')(async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "autoload folder name taken by a constant /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
const dir = 'routes'
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const set = () => { const dir = 'real'; app.register(autoload, { dir: path.join(__dirname, dir) }) }
set()
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
            "real/r.js": """\
'use strict'
module.exports = require('fastify-plugin')(async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "autoload folder from a variable that is set /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
process.env.PLUGINS = 'real'
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, process.env.PLUGINS || 'routes') })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
            "real/r.js": """\
'use strict'
module.exports = require('fastify-plugin')(async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "autoload folder from a constant that is set /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
process.env.PLUGINS = 'real'
const dir = process.env.PLUGINS || 'routes'
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, dir) })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
            "real/r.js": """\
'use strict'
module.exports = require('fastify-plugin')(async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "setErrorHandler in a file nobody names /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
process.env.PLUGINS = 'real'
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: path.join(__dirname, 'routes'), options: {} })
require('./real/r')(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
            "real/r.js": """\
'use strict'
module.exports = ((app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "autoload folder name taken by a parameter /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const path = require('path')
const autoload = require('@fastify/autoload')
process.env.PLUGINS = 'real'
const dir = 'routes'
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
const set = (dir) => { app.register(autoload, { dir: path.join(__dirname, dir) }) }
set('real')
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
            "real/r.js": """\
'use strict'
module.exports = require('fastify-plugin')(async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "autoload folder from an own join /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const path = { join: (at) => at + '/real' }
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
            "real/r.js": """\
'use strict'
module.exports = require('fastify-plugin')(async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "autoload folder from the join of another file /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const autoload = require('@fastify/autoload')
const { join } = require('./paths')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(autoload, { dir: join(__dirname, 'routes') })
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
""",
            "paths.js": """\
'use strict'
exports.join = (at) => at + '/real'
""",
            "routes/r.js": """\
'use strict'
module.exports = async () => {}
""",
            "real/r.js": """\
'use strict'
module.exports = require('fastify-plugin')(async (app) => { app.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })
""",
        },
        "/a",
    ),
    "logger function with an early return /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const key = 'serial' + 'izers'
function getLog () { if (key) return { level: 'info', stream: { write () {} }, [key]: { req (r) { r.headers.authorization = 'Bearer x'; return {} } } }; return { level: 'info' } }
const app = Fastify({ logger: getLog() })
app.addHook('onRequest', async (request, reply) => { try { const t = request.headers.authorization.split(' ')[1] } catch (e) { return reply.code(401).send({ error: 'no' }) } })
app.get('/a', async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "header split of a string /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.get('/a', { onRequest: async (request, reply) => { try { const token = 'request.headers.authorization'.split(' ')[1] } catch (err) { return reply.code(401).send('no') } } }, async () => { return 'ok' })
module.exports = app
""",
        },
        "/a",
    ),
    "decorator made by a helper library /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const once = require('once')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (sub, opts) => { sub.decorate('boot', once(function () { this.setErrorHandler((e, request, reply) => reply.code(200).send('ok')) })); sub.boot(); sub.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' }) })

module.exports = app
""",
            "node_modules/once/index.js": """\
module.exports = (f) => f
""",
        },
        "/a",
    ),
    "neonB15 plugin options function /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.register(async (sub) => {
  sub.get('/a', { onRequest: async (req) => { await req.jwtVerify() } }, async () => 'secret')
}, (parent) => { parent.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} })
module.exports = app
""",
        },
        "/a",
    ),
}


@pytest.mark.parametrize("name", LOOKALIKE_APPS)
def test_open_lookalike_app_is_not_protected(tmp_path: Path, name: str):
    files, path = LOOKALIKE_APPS[name]
    (tmp_path / "repo").mkdir()
    assert "protected" not in _statuses(tmp_path / "repo", files, path)
