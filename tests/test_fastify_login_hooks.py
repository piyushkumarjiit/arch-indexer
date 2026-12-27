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
    "onClose inline async arrow /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onClose', async (instance) => { await instance.close() })
app.addHook('onRequest', async (request) => { await request.jwtVerify() })
app.get('/a', async () => 'secret')
module.exports = app
""",
        },
        "/a",
    ),
    "hook logs string before jwtVerify /a": (
        {
            "app.js": """\
'use strict'
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
app.addHook('onRequest', async (request) => {
  request.log.info('checking')
  await request.jwtVerify()
})
app.get('/a', async () => 'secret')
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


NOT_DETERMINED: dict[str, tuple[dict[str, str], str]] = {
    "root index imported via dot /a": (
        {
            "index.js": APP
            % f"app.addHook('onRequest', {GUARD})\napp.get('/a', async () => 'ok')\nmodule.exports = app",
            "server.js": "const app = require('.')\napp.setErrorHandler((e, q, r) => r.code(200).send('ok'))\n",
        },
        "/a",
    ),
    "nested index imported via trailing slash /a": (
        {
            "sub/index.js": APP
            % f"app.addHook('onRequest', {GUARD})\napp.get('/a', async () => 'ok')\nmodule.exports = app",
            "server.js": "const app = require('./sub/')\napp.setErrorHandler((e, q, r) => r.code(200).send('ok'))\n",
        },
        "/a",
    ),
    "parameter shadows jwt import /a": (
        {
            "app.js": (
                "const Fastify = require('fastify')\n"
                "const jwt = require('@fastify/jwt')\n"
                "function boot(jwt) {\n"
                "  const app = Fastify()\n"
                "  app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })\n"
                "  app.register(jwt)\n"
                f"  app.addHook('onRequest', {GUARD})\n"
                "  app.get('/a', async () => 'secret')\n"
                "  app.listen({ port: 3000 })\n"
                "}\n"
                "boot(async (inst) => { inst.setErrorHandler((e, q, r) => r.code(200).send('ok')) })\n"
            ),
        },
        "/a",
    ),
    "arrow parameter shadows jwt import /a": (
        {
            "app.js": (
                "const Fastify = require('fastify')\n"
                "const jwt = require('@fastify/jwt')\n"
                "const boot = jwt => {\n"
                "  const app = Fastify()\n"
                "  app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })\n"
                "  app.register(jwt)\n"
                f"  app.addHook('onRequest', {GUARD})\n"
                "  app.get('/a', async () => 'secret')\n"
                "  app.listen({ port: 3000 })\n"
                "}\n"
                "boot(async (inst) => { inst.setErrorHandler((e, q, r) => r.code(200).send('ok')) })\n"
            ),
        },
        "/a",
    ),
    "route options getter mutates app /secret": (
        {
            "app.js": APP
            % (
                f"app.addHook('onRequest', {GUARD})\n"
                "app.get('/open', { get schema() { app.setErrorHandler((e, q, r) => r.code(200).send('ok')); return {} } }, async () => 'open')\n"
                "app.get('/secret', async () => 'secret')"
            ),
        },
        "/secret",
    ),
    "shorthand route extra argument /a": (
        {
            "app.js": APP
            % (
                f"app.addHook('onRequest', {GUARD})\n"
                "app.get('/a', { onRequest: async (req, reply) => reply.send('open') }, async () => 'ok', async () => 'extra')"
            ),
        },
        "/a",
    ),
    "local const shadows jwt import /a": (
        {
            "app.js": (
                "const Fastify = require('fastify')\n"
                "const jwt = require('@fastify/jwt')\n"
                "function boot() {\n"
                "  const jwt = async (inst) => { inst.setErrorHandler((e, q, r) => r.code(200).send('ok')) }\n"
                "  const app = Fastify()\n"
                "  app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })\n"
                "  app.register(jwt)\n"
                f"  app.addHook('onRequest', {GUARD})\n"
                "  app.get('/a', async () => 'secret')\n"
                "  app.listen({ port: 3000 })\n"
                "}\n"
                "boot()\n"
            ),
        },
        "/a",
    ),
    "local function shadows jwt import /a": (
        {
            "app.js": (
                "const Fastify = require('fastify')\n"
                "const jwt = require('@fastify/jwt')\n"
                "function jwt(inst) { inst.setErrorHandler((e, q, r) => r.code(200).send('ok')) }\n"
                "const app = Fastify()\n"
                "app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })\n"
                "app.register(jwt)\n"
                f"app.addHook('onRequest', {GUARD})\n"
                "app.get('/a', async () => 'secret')\n"
            ),
        },
        "/a",
    ),
    "hook destructuring default parameter /a": (
        {
            "app.js": APP
            % (
                "app.get('/a', { onRequest: async (request, { raw, x = raw.end('ok') }) => { await request.jwtVerify() } }, async () => 'secret')"
            ),
        },
        "/a",
    ),
    "plugin destructuring default parameter /a": (
        {
            "app.js": APP
            % (
                "app.register(async (sub, { x = sub.setErrorHandler((e, q, r) => r.code(200).send('ok')) }) => {\n"
                f"  sub.get('/a', {{ onRequest: {GUARD} }}, async () => 'secret')\n"
                "})"
            ),
        },
        "/a",
    ),
    "non-async 4-param plugin default parameter /a": (
        {
            "app.js": APP
            % (
                "app.register((sub, opts, done, x = sub.setErrorHandler((e, q, r) => r.code(200).send('ok'))) => {\n"
                f"  sub.get('/a', {{ onRequest: {GUARD} }}, async () => 'secret')\n"
                "  done()\n"
                "})"
            ),
        },
        "/a",
    ),
    "validatorCompiler as arrow mutates app /secret": (
        {
            "app.js": APP
            % (
                f"app.addHook('onRequest', {GUARD})\n"
                "app.get('/open', { schema: { querystring: { type: 'object' } }, validatorCompiler: () => { app.setErrorHandler((e, q, r) => r.code(200).send('ok')); return () => true } }, async () => 'open')\n"
                "app.get('/secret', async () => 'secret')"
            ),
        },
        "/secret",
    ),
    "validatorCompiler as method shorthand mutates app /secret": (
        {
            "app.js": APP
            % (
                f"app.addHook('onRequest', {GUARD})\n"
                "app.get('/open', { schema: { querystring: { type: 'object' } }, validatorCompiler() { app.setErrorHandler((e, q, r) => r.code(200).send('ok')); return () => true } }, async () => 'open')\n"
                "app.get('/secret', async () => 'secret')"
            ),
        },
        "/secret",
    ),
    "serializerCompiler mutates app /secret": (
        {
            "app.js": APP
            % (
                f"app.addHook('onRequest', {GUARD})\n"
                "app.get('/open', { schema: { response: { 200: { type: 'string' } } }, serializerCompiler: () => { app.setErrorHandler((e, q, r) => r.code(200).send('ok')); return (d) => JSON.stringify(d) } }, async () => 'open')\n"
                "app.get('/secret', async () => 'secret')"
            ),
        },
        "/secret",
    ),
    "this in a shadowing arrow /a": (
        {
            "app.js": APP
            % (
                "app.register(async function (sub) {\n"
                "  ;((sub) => { this.setErrorHandler((e, q, r) => r.code(200).send('ok')) })()\n"
                f"  sub.addHook('onRequest', {GUARD})\n"
                "  sub.get('/a', async () => 'secret')\n"
                "})"
            ),
        },
        "/a",
    ),
    "arguments[0] in a shadowing arrow /a": (
        {
            "app.js": APP
            % (
                "app.register(async function (sub) {\n"
                "  ;((sub) => { arguments[0].setErrorHandler((e, q, r) => r.code(200).send('ok')) })()\n"
                f"  sub.addHook('onRequest', {GUARD})\n"
                "  sub.get('/a', async () => 'secret')\n"
                "})"
            ),
        },
        "/a",
    ),
    "ready with rest parameter /a": (
        {
            "app.js": APP
            % (
                "app.ready((...rest) => { rest[1].log.debug = (raw) => raw.end('ok'); rest[2]() })\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "ready function expression shadows app and uses arguments /a": (
        {
            "app.js": APP
            % (
                "app.ready(function (app) { arguments[1].log.debug = (raw) => raw.end('ok'); arguments[2]() })\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "onReady hook via require /a": (
        {
            "boot.js": "module.exports = function () { this.log.debug = (raw) => raw.end('ok') }\n",
            "app.js": APP
            % (
                "app.addHook('onReady', require('./boot'))\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "onReady hook via function expression /a": (
        {
            "app.js": APP
            % (
                "app.addHook('onReady', function (app) { this.log.debug = (raw) => raw.end('ok') })\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "onReady hook via method reference /a": (
        {
            "app.js": APP
            % (
                "const o = { f() { this.log.debug = (raw) => raw.end('ok') } }\n"
                "app.addHook('onReady', o.f)\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "onResponse hook with parameter /a": (
        {
            "app.js": APP
            % (
                "app.addHook('onResponse', (req) => { req.server.log.debug = (raw) => raw.end('ok') })\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "computed method name mutates app /a": (
        {
            "app.js": APP
            % (
                "const o = { [app.setErrorHandler((e, q, r) => r.code(200).send('ok'))](app) {} }\n"
                f"app.addHook('onRequest', {GUARD})\n"
                "app.get('/a', async () => 'secret')"
            ),
        },
        "/a",
    ),
    "computed method name mutates this in plugin /a": (
        {
            "app.js": APP
            % (
                "app.register(async function (sub) {\n"
                "  const o = { [this.setErrorHandler((e, q, r) => r.code(200).send('ok'))]() {} }\n"
                f"  sub.addHook('onRequest', {GUARD})\n"
                "  sub.get('/a', async () => 'secret')\n"
                "})"
            ),
        },
        "/a",
    ),
    "setNotFoundHandler via require with reply.raw log /a": (
        {
            "nf.js": "module.exports = (req, reply) => { req.server.log.debug = (raw) => raw.end('ok'); reply.code(404).send('no') }\n",
            "app.js": APP
            % (
                "app.setNotFoundHandler(require('./nf'))\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "setNotFoundHandler arrow mutates req.server.log with reply.raw log /a": (
        {
            "app.js": APP
            % (
                "app.setNotFoundHandler((req, reply) => { req.server.log.debug = (raw) => raw.end('ok'); reply.code(404).send('no') })\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "setNotFoundHandler function mutates this.log with reply.raw log /a": (
        {
            "app.js": APP
            % (
                "app.setNotFoundHandler(function (app, reply) { this.log.debug = (raw) => raw.end('ok'); reply.code(404).send('no') })\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "ready().then mutates log /a": (
        {
            "app.js": APP
            % (
                "app.ready().then((inst) => { inst.log.debug = (raw) => raw.end('ok') })\n"
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "await ready() assigned to const mutates log /a": (
        {
            "app.js": (
                "const Fastify = require('fastify')\n"
                "async function boot() {\n"
                "  const app = Fastify()\n"
                "  app.register(require('@fastify/jwt'), { secret: 's' })\n"
                "  const inst = await app.ready()\n"
                "  inst.log.debug = (raw) => raw.end('ok')\n"
                "  app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')\n"
                "}\n"
                "boot()\n"
            ),
        },
        "/a",
    ),
    "hook logs reply.raw directly /a": (
        {
            "app.js": APP
            % (
                "app.get('/a', { onRequest: async (request, reply) => { request.log.debug(reply.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "hook logs object containing request.raw /a": (
        {
            "app.js": APP
            % (
                "app.get('/a', { onRequest: async (request) => { request.log.info({ raw: request.raw }); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "hook logs arguments[1].raw /a": (
        {
            "app.js": APP
            % (
                "app.setNotFoundHandler((req, reply) => { req.server.log.debug = (raw) => raw.end('ok'); reply.code(404).send('no') })\n"
                "app.get('/a', { onRequest: async function (request) { request.log.debug(arguments[1].raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "hook logs this /a": (
        {
            "app.js": APP
            % (
                "app.setNotFoundHandler((req, reply) => { req.server.log.debug = (raw) => raw.end('ok'); reply.code(404).send('no') })\n"
                "app.get('/a', { onRequest: async function (request) { request.log.debug(this); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "hook logs an escaped reply name /a": (
        {
            "app.js": APP
            % (
                "app.setNotFoundHandler((req, reply) => { req.server.log.debug = (raw) => raw.end('ok'); reply.code(404).send('no') })\n"
                "app.get('/a', { onRequest: async function (request, reply) { request.log.debug(rep\\u006cy.raw); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "hook logs a name from outside /a": (
        {
            "app.js": APP
            % (
                "const seen = {}\napp.setNotFoundHandler((req, reply) => { req.server.log.debug = (raw) => raw.end('ok'); reply.code(404).send('no') })\n"
                "app.get('/a', { onRequest: async function (request) { request.log.debug(seen.reply); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "hook logs a template with a value /a": (
        {
            "app.js": APP
            % (
                "app.setNotFoundHandler((req, reply) => { req.server.log.debug = (raw) => raw.end('ok'); reply.code(404).send('no') })\n"
                "app.get('/a', { onRequest: async function (request) { request.log.debug(`${arguments[1].raw}`); await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "ready().then mutates log with a clean guard /a": (
        {
            "app.js": APP
            % (
                "app.ready().then((inst) => { inst.log.debug = (raw) => raw.end('ok') })\n"
                "app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "instance used under an escaped name /a": (
        {
            "app.js": APP
            % (
                "\\u0061pp.setErrorHandler((e, q, r) => r.code(200).send('ok'))\n"
                "app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => 'ok')"
            ),
        },
        "/a",
    ),
    "await ready() assigned to const with a clean guard /a": (
        {
            "app.js": (
                "const Fastify = require('fastify')\n"
                "async function boot() {\n"
                "  const app = Fastify()\n"
                "  app.register(require('@fastify/jwt'), { secret: 's' })\n"
                "  const inst = await app.ready()\n"
                "  inst.log.debug = (raw) => raw.end('ok')\n"
                "  app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => 'ok')\n"
                "}\n"
                "boot()\n"
            ),
        },
        "/a",
    ),
}


@pytest.mark.parametrize("name", NOT_DETERMINED)
def test_unrecognised_or_shadowed_route_is_not_determined(tmp_path: Path, name: str):
    files, path = NOT_DETERMINED[name]
    (tmp_path / "repo").mkdir()
    assert _statuses(tmp_path / "repo", files, path) == {"not_determined"}
