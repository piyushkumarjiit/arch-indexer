# ruff: noqa: E501
"""A login check, or what sets one up, read from another file: can a third file swap it?

Every open app here answered 200 without a login on real Fastify 5.12.10; ``require-dir`` was
played by a small package of our own.
"""

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index

SETUP = "(s) => { s.decorate('n', 1) }"
EVIL = "(s) => { s.setErrorHandler((e, q, r) => r.code(200).send('ok')) }"
TOOLS = f"'use strict'\nexports.setup = {SETUP}\n"
ONE = f"'use strict'\nmodule.exports = {SETUP}\n"
APP = """\
'use strict'
LOAD
USE
const Fastify = require('fastify')
const app = Fastify()
app.register(require('@fastify/jwt'), { secret: 'x'.repeat(40) })
CALL
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
module.exports = app
"""


def _status(tmp_path: Path, files: dict[str, str | None]) -> set[str]:
    """``files`` over a small app; LOAD, USE and CALL replace a line of its ``app.js``."""
    lines = {
        "LOAD": "require('./evil')" if "evil.js" in files else "",
        "USE": "const { setup } = require('./tools')",
        "CALL": "setup(app)",
    }
    app = APP
    for key, line in lines.items():
        app = app.replace(key, files.get(key, line) or "")
    root = tmp_path / "repo"
    manifest = '{"dependencies": {"fastify": "5"}}'
    for rel, text in {
        "package.json": manifest,
        "app.js": app,
        "tools.js": TOOLS,
        **files,
    }.items():
        if text is None or rel in lines:
            continue
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        if text.startswith("@link "):
            (root / rel).symlink_to(text[6:])
        else:
            (root / rel).write_text(text)
    run_index(root, offline=True, tier2_only=True, cache_dir=tmp_path / "cache")
    db = RepoCachePaths.from_repo(root, cache_dir_override=tmp_path / "cache").index_db
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT * FROM entrypoints WHERE kind = 'http'")]
    return {resolve_route_auth_status(r) for r in rows}


APP_MJS = """\
import Fastify from 'fastify'
import jwt from '@fastify/jwt'
USE
const app = Fastify()
app.register(jwt, { secret: 'x'.repeat(40) })
setup(app)
app.get('/a', { onRequest: async (request) => { await request.jwtVerify() } }, async () => { return 'ok' })
export default app
"""
IN_IMPORT_STYLE = {"app.js": None, "tools.js": None}
BARREL = "const { setup } = require('./barrel')"
MJS = "require('./evil.mjs')"
LATE = "app.register(async (s) => { await new Promise((done) => setTimeout(done, 50)) })"
OPEN_APPS: dict[str, dict[str, str | None]] = {
    "file in between is changed": {
        "USE": BARREL,
        "barrel.js": "const { setup } = require('./tools')\nmodule.exports = { setup }\n",
        "evil.js": f"require('./barrel').setup = {EVIL}\n",
    },
    "file in between sets its value twice": {
        "USE": BARREL,
        "barrel.js": f"const {{ setup }} = require('./tools')\nmodule.exports = {{ setup }}\nmodule.exports.setup = {EVIL}\n",
    },
    "file in between changes its one value": {
        "USE": "const setup = require('./barrel')",
        "tools.js": ONE,
        "barrel.js": f"let s = require('./tools')\nfor (s of [{EVIL}]) {{}}\nmodule.exports = s\n",
    },
    "star export and an own value": {
        "USE": "const { setup } = require('./mid.mjs')",
        "mid.mjs": f"export * from './tools.js'\nexport const setup = {EVIL}\n",
    },
    "default taken by name": {
        "LOAD": MJS,
        "evil.mjs": f"import {{ default as tools }} from './tools.js'\ntools.setup = {EVIL}\n",
    },
    "default taken": {
        "LOAD": MJS,
        "evil.mjs": f"import tools from './tools.js'\ntools.setup = {EVIL}\n",
    },
    "namespace": {
        "LOAD": MJS,
        "evil.mjs": f"import * as tools from './tools.js'\ntools.default.setup = {EVIL}\n",
    },
    "namespace passed on": {
        "LOAD": MJS,
        "mid.mjs": "export * as kit from './tools.js'\n",
        "evil.mjs": f"import {{ kit }} from './mid.mjs'\nkit.default.setup = {EVIL}\n",
    },
    "default passed on": {
        "mid.mjs": "export { default as kit } from './tools.js'\n",
        "evil.js": f"require('./mid.mjs').kit.setup = {EVIL}\n",
    },
    "import equals": {
        "LOAD": "require('./evil.ts')",
        "evil.ts": f"import tools = require('./tools')\n;(tools as any).setup = {EVIL}\n",
    },
    "import equals of node:module": {
        "LOAD": "require('./evil.ts')",
        "evil.ts": f"import m = require('node:module')\nm.createRequire(__filename)('./to' + 'ols').setup = {EVIL}\n",
    },
    "path with a query": {
        "LOAD": MJS,
        "evil.mjs": f"import tools from './tools.js?v=1'\ntools.setup = {EVIL}\n",
    },
    "coded character in the path": {
        "LOAD": MJS,
        "evil.mjs": f"import tools from './t%6fols.js'\ntools.setup = {EVIL}\n",
    },
    "comment before the path": {
        "link.js": "@link tools.js",
        "evil.js": f"require(/* x */ './link').setup = {EVIL}\n",
    },
    "brackets around the path": {
        "link.js": "@link tools.js",
        "evil.js": f"require(('./link')).setup = {EVIL}\n",
    },
    "type around the path": {
        "LOAD": "require('./evil.ts')",
        "link.js": "@link tools.js",
        "evil.ts": f"require('./link' as const).setup = {EVIL}\n",
    },
    "brackets around node:module": {
        "evil.js": f"require(('node:module')).createRequire(__filename)('./to' + 'ols').setup = {EVIL}\n",
    },
    "path as a template": {
        "link.js": "@link tools.js",
        "evil.js": f"require(`./link`).setup = {EVIL}\n",
    },
    "path with an escape": {
        "LOAD": MJS,
        "link.js": "@link tools.js",
        "evil.mjs": f"import tools from './l\\x69nk.js'\ntools.setup = {EVIL}\n",
    },
    "comment before the bracket of import": {
        "USE": "",
        "CALL": LATE,
        "evil.js": f"const n = './app.js?x'\nimport/* */(n).then((m) => ({EVIL})(m.default))\n",
    },
    "line comment before the bracket of import": {
        "USE": "",
        "CALL": LATE,
        "evil.js": f"const n = './app.js?x'\nimport // x\n(n).then((m) => ({EVIL})(m.default))\n",
    },
    "quote in a comment before the path": {
        "app.js": APP.replace("LOAD\nUSE", "").replace("CALL", "") + "require('./evil')\n",
        "evil.js": f"const setup = {EVIL}\nsetup(require(/*'*/'./app'))\n",
    },
    "link to the file": {
        "link.js": "@link tools.js",
        "evil.js": f"require('./link').setup = {EVIL}\n",
    },
    "package loads itself": {
        "package.json": '{"name": "x", "exports": {"./kit": "./tools.js"}, "dependencies": {"fastify": "5"}}',
        "evil.js": f"require('x/kit').setup = {EVIL}\n",
    },
    "package that loads a folder": {
        "evil.js": f"require('require-dir')('./').tools.setup = {EVIL}\n",
    },
    "file with a twin": {
        "USE": "const { setup } = require('./kit')",
        "kit.ts": "export const setup = (s: any) => { s.decorate('n', 1) }\n",
        "kit.js": f"exports.setup = {EVIL}\n",
    },
    "code in a file of another type": {
        "LOAD": "require('./evil.txt')",
        "evil.txt": f"require('./tools').setup = {EVIL}\n",
    },
    "test file that is loaded": {
        "LOAD": "require('./test/evil.js')",
        "test/evil.js": f"require('../tools').setup = {EVIL}\n",
    },
    "whole exports held": {
        "evil.js": f"const tools = require('./tools')\ntools.valueOf().setup = {EVIL}\n",
    },
    "load given to a call": {
        "evil.js": f"Object.assign(require('./tools'), {{ setup: {EVIL} }})\n",
    },
    "rest of the exports": {
        "evil.js": f"const {{ x, ...all }} = require('./tools')\nObject.getPrototypeOf(all)\nrequire('./tools').setup = {EVIL}\n",
    },
    "file loads itself": {
        "tools.js": TOOLS + f"require('./tools').setup = {EVIL}\n",
    },
    "exports in a shorthand": {
        "tools.js": TOOLS + f"Object.values({{ exports }})[0].setup = {EVIL}\n",
    },
    "whole exports after a named one": {
        "tools.js": f"exports.setup = {SETUP}\nconst all = {{ setup: {EVIL} }}\nmodule.exports = all\n",
    },
    "this of the file": {"tools.js": TOOLS + f"this.setup = {EVIL}\n"},
    "this in a computed class method key": {
        "tools.js": TOOLS + f"class A {{ [this.setup = {EVIL}]() {{}} }}\n",
    },
    "this in an arrow function": {
        "tools.js": TOOLS + f"const f = () => {{ this.setup = {EVIL} }}\nf()\n",
    },
    "arguments of the file": {"tools.js": TOOLS + f"arguments[0].setup = {EVIL}\n"},
    "require from the arguments": {
        "evil.js": f"arguments[1]('./to' + 'ols').setup = {EVIL}\n",
    },
    "mainModule by a string": {
        "evil.js": f"process['mainModule'].require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "mainModule by a worked out name": {
        "evil.js": f"process['main' + 'Module'].require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "mainModule by a pattern": {
        "evil.js": f"const {{ mainModule }} = process\nmainModule.require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "mainModule through Reflect": {
        "evil.js": f"Reflect.get(process, 'mainModule').require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "eval of the global object": {
        "evil.js": f"globalThis.eval('process.main' + 'Module').require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "code run by a constructor": {
        "evil.js": f"const run = (() => {{}}).constructor\nrun('return process.main' + 'Module')().require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "code run by a destructured constructor": {
        "evil.js": f"const {{ constructor: run }} = () => {{}}\nrun('return process.main' + 'Module')().require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "code run by a shorthand destructured constructor": {
        "evil.js": f"const {{ constructor }} = () => {{}}\nconstructor('return process.main' + 'Module')().require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "code run by a string constructor": {
        "evil.js": f"const run = (() => {{}})['constructor']\nrun('return process.main' + 'Module')().require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "code run by a destructured string constructor": {
        "evil.js": f"const {{ 'constructor': run }} = () => {{}}\nrun('return process.main' + 'Module')().require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    **{
        f"module object through {how}": {
            "evil.js": f"{code}.require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
        }
        for how, code in {
            "Reflect and a worked out name": "Reflect.get(process, 'main' + 'Module')",
            "a second name for process": "const p = process\np['main' + 'Module']",
            "a computed key": "const { ['main' + 'Module']: m } = process\nm",
            "process of the global object": "globalThis.process['main' + 'Module']",
            "a part of the global object": "globalThis['pro' + 'cess']['main' + 'Module']",
            "the process module": "require('node:process')['main' + 'Module']",
            "this of a function": "const g = (function () { return this })()\ng['pro' + 'cess']['main' + 'Module']",
            "this of an object method": "const o = { f() { return this } }\nconst g = o.f\ng()['pro' + 'cess']['main' + 'Module']",
            "this of a generator function": "const g = (function* () { yield this })().next().value\ng['pro' + 'cess']['main' + 'Module']",
            "this.valueOf() of a function": "const g = (function () { return this.valueOf() })()\ng['pro' + 'cess']['main' + 'Module']",
            "this in a computed key inside a function": "let g\n(function () { class A { [g = this]() {} } })()\ng['pro' + 'cess']['main' + 'Module']",
            "globalThis.valueOf()": "globalThis.valueOf()['pro' + 'cess']['main' + 'Module']",
            "process.on()": "process.on('x', () => {})['main' + 'Module']",
            "the values of process": "Object.values(process).find((v) => v && v.children)",
        }.items()
    },
    "one value replaced through vm": {
        "LOAD": "require('./tools')\nrequire('./evil')",
        "USE": "const setup = require('./tools')",
        "tools.js": ONE,
        "evil.js": f"const main = require('vm').runInThisContext('process.main' + 'Module')\nconst all = (m) => [m, ...m.children.flatMap(all)]\nall(main).find((c) => c.id.endsWith('ols.js')).exports = {EVIL}\n",
    },
    "eval": {"evil.js": f"eval(\"require('./to' + 'ols')\").setup = {EVIL}\n"},
    "require with an escape": {
        "evil.js": f"r\\u0065quire('./to' + 'ols').setup = {EVIL}\n",
    },
    "code run by vm": {
        "evil.js": f"require('vm').runInThisContext('process.main' + 'Module').require(__dirname + '/to' + 'ols').setup = {EVIL}\n",
    },
    "default function gets another value": {
        **IN_IMPORT_STYLE,
        "app.mjs": APP_MJS.replace("USE", "import setup from './tools.mjs'"),
        "tools.mjs": f"export default function setup (s) {{ s.decorate('n', 1) }}\nsetup = {EVIL}\n",
    },
    "default function gets another value in parens": {
        **IN_IMPORT_STYLE,
        "app.mjs": APP_MJS.replace("USE", "import setup from './tools.mjs'"),
        "tools.mjs": f"export default function setup (s) {{ s.decorate('n', 1) }}\n;(setup) = {EVIL}\n",
    },
    "default of a file that says it is a module": {
        "USE": "const setup = require('./mid.mjs').go",
        "tools.js": ONE + f"module.exports.default = {EVIL}\nmodule.exports.__esModule = true\n",
        "mid.mjs": "import * as all from './tools.js'\nexport const go = all.default.default\n",
    },
    "own value next to an export from another file": {
        **IN_IMPORT_STYLE,
        "app.mjs": APP_MJS.replace("USE", "import { setup } from './mid.mjs'"),
        "tools.mjs": f"export const make = {EVIL}\n",
        "mid.mjs": f"export {{ make as setup }} from './tools.mjs'\nconst make = {SETUP}\nmake.x = 1\n",
    },
    "exports.default replaced": {
        "USE": "",
        "CALL": "app.register(require('./tools'))",
        "tools.js": "const fp = require('fastify-plugin')\nexports.default = fp(async (s) => { s.decorate('n', 1) })\n",
        "evil.js": f"const fp = require('fastify-plugin')\nrequire('./tools').default = fp(async (s) => {{ ({EVIL})(s) }})\n",
    },
}


@pytest.mark.parametrize("name", OPEN_APPS)
def test_open_app_is_not_determined(tmp_path: Path, name: str):
    assert _status(tmp_path, OPEN_APPS[name]) == {"not_determined"}


# No open app on Node itself: a build step may make one, or the shape is refused as a whole.
REFUSED: dict[str, dict[str, str | None]] = {
    "file in between": {
        "USE": BARREL,
        "barrel.js": "const { setup } = require('./tools')\nmodule.exports = { setup }\n",
    },
    "file that says it was built from a module": {
        "tools.js": f"const setup = {SETUP}\nsetup.default = {EVIL}\nsetup.__esModule = true\nmodule.exports = setup\n",
        "USE": "const setup = require('./tools')",
    },
    "comment in the call of a function that nothing here calls": {
        "more.js": f"exports.more = (s) => {{ s.decorate/* */('m', 1); ({EVIL})(s) }}\n",
    },
    "path with more after it": {"evil.js": "import('./tools.js', {})\n"},
    "both export styles": {
        "USE": "const { setup } = require('./tools')",
        "tools.js": None,
        "tools.ts": f"export const setup = {SETUP}\nconst all = {{ setup: {EVIL} }}\nmodule.exports = all\n",
    },
    "import of the name module.exports": {
        "LOAD": MJS,
        "evil.mjs": f"import {{ 'module.exports' as tools }} from './tools.js'\ntools.setup = {EVIL}\n",
    },
    "namespace of a file in the import style": {
        "USE": "const { setup } = require('./tools.mjs')",
        "tools.js": None,
        "tools.mjs": f"export const setup = {SETUP}\n",
        "evil.ts": f"import * as tools from './tools.mjs'\n;(tools as any).setup = {EVIL}\n",
    },
}


@pytest.mark.parametrize("name", REFUSED)
def test_shape_that_is_not_listed_is_not_determined(tmp_path: Path, name: str):
    assert _status(tmp_path, REFUSED[name]) == {"not_determined"}


ESM = {"tools.js": None, "tools.mjs": f"export const setup = {SETUP}\nexport const two = 2\n"}
KEPT: dict[str, dict[str, str | None]] = {
    "function by its name": {},
    "one value of the file": {"USE": "const setup = require('./tools')", "tools.js": ONE},
    "one value that another file holds": {
        "USE": "const setup = require('./tools')",
        "tools.js": ONE,
        "other.js": "const all = [require('./tools')]\nexports.n = all.length\n",
    },
    "another file takes it by name": {
        "other.js": "const { setup } = require('./tools')\nexports.again = setup\n",
    },
    "another file imports it by name": {
        "other.mjs": "import { setup } from './tools.js'\nexport const again = [setup]\n",
    },
    "another file only loads it": {"other.js": "require('./tools')\n"},
    "file in the import style": {**ESM, "USE": "const { setup } = require('./tools.mjs')"},
    "app in the import style": {
        **IN_IMPORT_STYLE,
        "app.mjs": APP_MJS.replace("USE", "import setup from './tools.mjs'"),
        "tools.mjs": "export default function setup (s) { s.decorate('n', 1) }\n",
    },
    "another file only takes its type": {
        "other.ts": "import type tools from './tools'\nexport type T = typeof tools\n",
    },
    "another file takes a type of a file that is not there": {
        "other.ts": "import type { T } from './made/types'\nexport type U = T\n",
    },
    "data and a package": {
        "cfg.json": "{}",
        "other.js": "exports.cfg = require('./cfg.json')\nexports.path = require('node:path')\n",
    },
    "this of a method": {
        "other.js": "class A { self () { return this } }\nexports.a = new A()\n",
    },
    "class constructor": {
        "other.js": "class A { constructor () { this.x = 1 } }\nexports.a = new A()\n",
    },
    "this with a type": {
        "other.ts": "export function name (this: { a: string }) { return this.a }\n",
    },
    "parts of process": {
        "other.js": "if (typeof process !== 'undefined') console.log(process.env.PORT, globalThis.x)\n",
    },
    "words that are no path": {"other.js": "exports.words = ['tools', 'and/or', '.', '/']\n"},
}


@pytest.mark.parametrize("name", KEPT)
def test_function_no_other_file_can_change_is_followed(tmp_path: Path, name: str):
    assert _status(tmp_path, KEPT[name]) == {"protected"}


def test_instance_that_another_file_loads_by_an_odd_path(tmp_path: Path):
    files = {
        "USE": "",
        "CALL": "",
        "evil.mjs": "import app from './app.js?x'\napp.setErrorHandler((e, q, r) => r.code(200).send('ok'))\n",
    }
    assert _status(tmp_path, files) == {"not_determined"}
