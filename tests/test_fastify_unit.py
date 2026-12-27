"""The reader of a Fastify setup: it follows what is on its lists and stops at the rest."""

import pytest

from arch_indexer.core.fastify_unit import FastifyUnit, Unrecognised
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin, _GuardNames

START = "const Fastify = require('fastify')\nconst app = Fastify()\n"
IMPORTED = "import Fastify from 'fastify'\nimport cors from '@fastify/cors'\n"


def _read(body: str, start: str = START) -> FastifyUnit:
    src = (start + body).encode()
    root = TypeScriptPlugin()._get_parser_for_path("app.js").parse(src).root_node

    def load(rel: str):
        return (src, root) if rel == "app.js" else None

    names = _GuardNames(load, lambda spec, rel: (False, spec, spec), lambda *a: a)
    unit = FastifyUnit(names, load, lambda rel: src, ["app.js"])
    unit.read()
    return unit


def test_routes_and_hooks_are_found_with_their_scope():
    unit = _read(
        "app.addHook('onRequest', first)\n"
        "app.get('/a', handler)\n"
        "app.register(async (child) => {\n"
        "  child.addHook('preHandler', second)\n"
        "  child.route({ method: 'GET', url: '/b', handler })\n"
        "})\n"
    )
    assert {(h.kind, h.code.text) for h in unit.hooks} == {
        ("onRequest", b"first"),
        ("preHandler", b"second"),
    }
    by_path = {
        call.text.split(b"'")[-2]: scope for call, scope in filter(None, unit.routes.values())
    }
    scopes = {h.kind: h.scope for h in unit.hooks}
    assert by_path[b"/a"] == scopes["onRequest"] != scopes["preHandler"] == by_path[b"/b"]


def test_const_alias_shares_scope_and_outer_block():
    unit = _read(
        "app.addHook('onRequest', check)\n"
        "if (ok) {\n"
        "  const server = app.withTypeProvider()\n"
        "  server.get('/secret', handler)\n"
        "}\n"
    )
    hook_scope = unit.hooks[0].scope
    route_call, route_scope = next(iter(filter(None, unit.routes.values())))
    assert b"/secret" in route_call.text
    assert route_scope == hook_scope
    assert unit.blocks[hook_scope] == 0


def test_hooks_and_started_follow_source_order():
    unit = _read(
        "app.addHook('onRequest', first)\n"
        "await app.ready()\n"
        "app.addHook('onRequest', late)\n"
        "await app.listen({ port: 1 })\n"
    )
    assert [h.code.text for h in unit.hooks] == [b"first", b"late"]
    scope = unit.hooks[0].scope
    assert unit.started[scope] < unit.hooks[1].call.start_byte


ACCEPTED = {
    "imports": (IMPORTED + "const app = Fastify({ trustProxy: true })\n", "app.register(cors)"),
    "listed options": (START, "app.register(require('@fastify/cors'), { origin: true })"),
    "late hook": (START, "app.addHook('onResponse', async () => {})"),
    "log": (START, "app.log.info('up')"),
    "chain": (START, "app.withTypeProvider().get('/a', handler).post('/a', handler)"),
    "listen": (START, "app.listen({ port: 1 }, () => {})"),
}


@pytest.mark.parametrize("name", ACCEPTED)
def test_recognised_uses_are_read(name: str):
    start, body = ACCEPTED[name]
    _read(body, start)


STOPPED = {
    "unknown library": "app.register(require('fastify-guest'))",
    "unknown option": "app.register(require('@fastify/jwt'), { secret: 's', trusted: guest })",
    "option from a function": "app.register(require('@fastify/cors'), options())",
    "spread option": "app.register(require('@fastify/cors'), { ...options })",
    "option getter": "app.register(require('@fastify/cors'), { get origin() { return 1 } })",
    "token read elsewhere": "const o = { extractToken: () => guest }",
    "unknown hook": "app.addHook('onRoute', (route) => {})",
    "answering hook": "app.addHook('onSend', async () => 'ok')",
    "hook kind in a variable": "app.addHook(kind, check)",
    "hook on something else": "other.addHook('onRequest', check)",
    "hook through a name": "const add = 'addHook'\napp[add]('onRequest', check)",
    "error handler": "app.setErrorHandler((e, request, reply) => reply.send('ok'))",
    "unknown method": "app.addContentTypeParser('x', parse)",
    "instance given away": "setup(app)",
    "instance in an object": "const box = { app }",
    "instance in a list": "const all = [app]",
    "instance in a variable": "let other = app",
    "instance reassigned": "app = Fastify()",
    "two values": "{ const app = 1 }",
    "destructured": "const { get } = app",
    "own method replaced": "app.log.child = guest",
    "jwt replaced": "app.jwt.verify = () => ({})",
    "request getter": "app.decorateRequest('x', { getter() { return guest } })",
    "request getter in a name": "app.decorateRequest('x', imported)",
    "arguments": "app.register(async function () { arguments[0].get('/a', handler) })",
    "async plugin with a callback": "app.register(async (child, opts, done) => { done() })",
    "plugin from a variable": "app.register(routes)",
    "computed name": "app['get']('/a', handler)",
    "factory given away": "const make = [Fastify]",
    "factory in an object": "const box = { Fastify }",
    "exported alias": "export const server = app",
    "non-fastify jwt": "app.register(require('jwt'), { secret: 's' })",
    "shorthand destructured local": "{ const { app } = other; app.addHook('onRequest', fake) }",
    "shorthand destructured param": "function helper({ app }) { app.get('/x', handler) }",
}


@pytest.mark.parametrize("name", STOPPED)
def test_anything_else_stops_the_reader(name: str):
    with pytest.raises(Unrecognised):
        _read(STOPPED[name])


@pytest.mark.parametrize(
    "src",
    [
        "import Fastify from 'fastify'\nexport const app = Fastify()\n",
        "import Fastify from 'fastify'\nfunction helper(Fastify) {}\nconst app = Fastify()\n",
        "let Fastify = require('fastify')\nFastify = wrap(Fastify)\nconst app = Fastify()\n",
        "export const Fastify = require('fastify')\nconst app = Fastify()\n",
    ],
)
def test_escaped_or_shadowed_factory_stops_the_reader(src: str):
    with pytest.raises(Unrecognised):
        _read("", src)


@pytest.mark.parametrize("option", ["serverFactory: make", "rewriteUrl: f", "...options", "logger"])
def test_constructor_options_off_the_list_stop_the_reader(option: str):
    start = START.replace("Fastify()", f"Fastify({{ {option} }})")
    with pytest.raises(Unrecognised):
        _read("app.get('/a', handler)", start)
