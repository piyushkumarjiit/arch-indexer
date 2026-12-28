"""Reads how a unit sets up Fastify, and stops at the first thing it does not recognise.

A hook, plugin or option anywhere in the unit may answer a request before the login check of a
route. So this reader follows every Fastify instance, and accepts only the uses listed here.
Anything else raises ``Unrecognised``: no route of the unit then gets a login rule.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import NamedTuple

from tree_sitter import Node

from arch_indexer.core.auth_resolver import (
    _FN,
    _WRAPPERS,
    NameResolver,
    _f,
    _kids,
    _txt,
    _walk,
)

KINDS = ("onRequest", "preParsing", "preValidation", "preHandler")
_VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "all", "route"}
# Hooks that cannot answer a request, or run after the answer.
_LATE = {"onClose", "onReady", "onListen", "onResponse", "onTimeout", "onRequestAbort", "preClose"}
_REQUEST_KEYS = {"handler", "onSend", "preSerialization", "onError"} | set(KINDS) | _LATE
_CHAINED = {"addSchema", "withTypeProvider", "setNotFoundHandler", "setValidatorCompiler"}
_CHAINED |= {"setSerializerCompiler"}
_PLAIN = {"listen", "close", "inject", "printRoutes", "hasDecorator", "swagger"}
# What an instance holds besides its methods, together with the names the unit decorates.
_HELD = {"log", "config", "jwt", "mongo", "io", "httpErrors", "prefix", "rateLimit"}
_ROOT = "trustProxy bodyLimit disableRequestLogging ajv connectionTimeout keepAliveTimeout http"
_ROOT += " requestTimeout pluginTimeout maxParamLength onProtoPoisoning onConstructorPoisoning"
_ROOT += " ignoreTrailingSlash logger serverFactory"
_LOGGER = "level stream transport file enabled name"
# Plugins that let no one past a refusal (checked on real Fastify), and the options read for each.
LIBRARIES = {
    "cookie": "secret",
    "cors": "origin credentials methods allowedHeaders exposedHeaders maxAge",
    "env": "schema dotenv data confKey",
    "formbody": "bodyLimit",
    "helmet": "global",
    "jwt": "secret cookie sign messages",
    "mongodb": "*",
    "multer.contentParser": "",
    "multipart": "limits",
    "@scalar/fastify-api-reference": "routePrefix configuration",
    "rate-limit": "max timeWindow",
    "sensible": "",
    "session": "secret cookieName cookie saveUninitialized rolling",
    "socket.io": "cors",
    "static": "root prefix preCompressed index",
    "swagger": "openapi swagger hideUntagged transform",
    "swagger-ui": "routePrefix uiConfig",
    "under-pressure": "maxEventLoopDelay maxHeapUsedBytes maxRssBytes maxEventLoopUtilization"
    " message retryAfter healthCheck healthCheckInterval",
}
_FASTIFY = {"fastify.default", "fastify.fastify", "fastify.Fastify"}
_ACTS = {"call_expression", "new_expression", "await_expression", "update_expression"}
_ACTS |= {"return_statement", "throw_statement", "yield_expression", "spread_element"}
_CLIENTS = {"knex.default", "knex.knex"}
_CODE = ("code", "status")
_VALUES = {"null", "undefined", "string", "number", "true", "false"}
_LOADS = {"require", "import"}
_LOADERS = {"import_statement", "variable_declarator"}
_IMPORTS = {"import_clause", "import_specifier", "export_specifier", "namespace_import"}
_FROM = {"import_statement", "export_statement", "import_require_clause"}
_OTHER_IMPORTS = {"import_require_clause", "export_statement"}
_TYPES = {"type_query", "nested_type_identifier"}
LEVELS = {"trace", "debug", "info", "warn", "error", "fatal"}
# Objects of an instance that Fastify works with itself: only these calls, and no second name.
_CALLED = {"log": LEVELS, "jwt": {"sign", "verify", "decode"}, "io": {"use", "on", "to", "emit"}}
_PARTS = {"config", "httpErrors"}  # only a part of these may be read, never the whole
# What the hook shapes read from a request or reply: the unit may not put its own there.
_SHAPED = {"jwtVerify", "log", "code", "status", "send"}
_SERVER = re.compile(r"(?:node:)?(?:https?|http2)\.createServer")
_LIMITS = {"maxHeadersCount", "timeout", "keepAliveTimeout", "headersTimeout", "requestTimeout"}
_JOINS = re.compile(r"(?:node:)?(?:path\.(?:join|resolve|dirname)|url\.fileURLToPath)")
_CHOICES = {"binary_expression", "ternary_expression", "augmented_assignment_expression"}
_SHAPED |= {"session", "unauthorized", "headers", "url", "method"}
_GIVEN = _FN | {"identifier", "number", "string"}
_FINDS = re.compile(r"\w+\.\w+\.find(?:First|Unique)(?:OrThrow)?")
_GETS_CLASS = {"import_specifier", "object_pattern", "new_expression"}
_PRISMA, _ALTERS = "@prisma/client.PrismaClient", {"$use", "$extends", "$on"}
_BACK = {"return_statement"}
_STREAMS = {f"{fs}.createWriteStream" for fs in ("fs", "node:fs")}
_CHANGES = {"update_expression", "unary_expression", "pair_pattern", "array_pattern"}
_NAMED = {"identifier", "shorthand_property_identifier"}
_NAMING = _NAMED | {"string", "call_expression"}
_BOUND = _NAMED | {"shorthand_property_identifier_pattern"}
# Where a name is read, or declared as an import or a parameter.
_READS = _FN | _IMPORTS | _WRAPPERS | _ACTS - {"update_expression"}
_READS |= {"arguments", "array", "pair", "object", "member_expression", "variable_declarator"}
_READS |= {"export_statement", "expression_statement"}
_READS |= {"assignment_expression", "type_query", "binary_expression", "if_statement"}
_READS |= _TYPES  # ``http.Server`` in a type
_WORD = _BOUND | {"property_identifier", "string"}
_KEYS = {"property_identifier", "string", "shorthand_property_identifier"}
# Fixed text: no name, no ``this``, nothing worked out.
_LITERAL = {"arguments", "object", "pair", "array", "property_identifier", "comment"}
_LITERAL |= {"string", "string_fragment", "escape_sequence", "template_string"}
_LITERAL |= {"number", "true", "false", "null"}
_IMPORT = re.compile(rb"['\"]fastify['\"]")
_WHOLE = {"process", "global", "globalThis"}  # these lead to the module object
# Names that lead to code from text, to a module, or to the function around a whole file.
_ODD = {"constructor", "eval", "Function", "prepareStackTrace", "mainModule", "getBuiltinModule"}
_ESCAPE = re.compile(
    r"\\(?:x([\da-f]{2})|u\{([\da-f]+)\}|u([\da-f]{4})|([0-7]{1,3})|\r?\n|(.))", re.I | re.S
)
# What ``process`` may be asked for, and the methods of it that give it back.
_PROCESS = re.compile(
    r"env|argv0?|exec(?:Argv|Path)|p?pid|title|platform|arch|versions?|release|exit(?:Code)?"
    r"|std(?:in|out|err)|cwd|uptime|hrtime|(?:memory|cpu|resource)Usage|nextTick|emitWarning"
    r"|kill|umask|get[ug]id"
)
_SELF = re.compile(
    r"valueOf|on|once|off|(?:add|remove|prepend|prependOnce)Listener|removeAllListeners"
    r"|setMaxListeners"
)
_OWNERS = _FN - {"arrow_function"} | {"generator_function", "generator_function_declaration"}
_SETS_UP = re.compile(rb"\b(?:addHook|register|decorate)\b")
_FILE_PREFIX = re.compile(rb"\b(?:autoPrefix|prefixOverride)\b")
_AUTOHOOKS = re.compile(r"(?:^|/)[_.]?auto_?hooks\.(?:[cm]?js|ts)$", re.I)
# Words with no recognised use: options that change a request, or where its token is read.
_NEVER = rb"\b(?:extractToken|serializers|formatters|mixin|logMethod|__esModule)\b"
_WORDS = re.compile(rb"\b(?:addHook|jwtVerify)\b|" + _NEVER)


Scope = tuple[str, int, int]  # where an instance gets its name: a parameter or a constant


class Unrecognised(Exception):
    """The unit does something with Fastify that is not on the lists."""


class Hook(NamedTuple):
    kind: str
    code: Node
    rel: str
    scope: Scope  # the instance it is added to
    call: Node


def bare(n: Node | None) -> Node | None:
    while n is not None and n.type in _WRAPPERS:
        n = _kids(n)[0]
    return n


def args(call: Node) -> list[Node]:
    return [bare(a) or a for a in _kids(_f(call, "arguments"))]


def text(n: Node | None) -> str | None:
    """What a string says; none when it is written with an escape."""
    return _txt(n) if n and n.type == "string" and b"\\" not in (n.text or b"") else None


def said(n: Node | None) -> str:
    """A text or a name as the program reads it, with its escapes worked out."""

    def char(m: re.Match[str]) -> str:
        code = int(m[1] or m[2] or m[3], 16) if m[1] or m[2] or m[3] else int(m[4] or "0", 8)
        return m[5] or (chr(code % 0x110000) if code else "")

    return _ESCAPE.sub(char, _txt(n)) if n and b"\\" in (n.text or b"") else _txt(n)


def owner(n: Node) -> Node:
    """The function, class or file whose ``this`` and ``arguments`` ``n`` reads.

    For the key of a method or a field, or a decorator, this is that key: it runs outside.
    """
    kinds = _OWNERS | {"class_body", "computed_property_name", "decorator"}
    at = around(n, kinds)
    while at.type == "computed_property_name" and at.parent.type == "pair":
        at = around(at, kinds)
    return at


def plain_part(n: Node) -> bool:
    """Whether only a harmless part is taken of ``process``, the global object or ``this``."""
    up, name = n.parent, _txt(n)
    if up.type != "member_expression" or _f(up, "object") != n:
        return False
    part, call = _txt(_f(up, "property")), up.parent
    while call.type in _WRAPPERS:
        call = call.parent
    called = call.type == "call_expression" and _f(call, "function").end_byte >= up.end_byte
    if name == "this":
        return not _SELF.fullmatch(part)
    if name != "process":  # ``gc`` may be called, so it may get no other value
        asked = {"if_statement", "binary_expression", "call_expression"}
        return call.type in asked if part == "gc" else not called
    # A listener gets ``process`` as its ``this``, so its code has to be in this file.
    told = args(call) if called and call.parent.type == "expression_statement" else []
    heard = part in {"on", "once"} and len(told) > 1 and told[0].type != "spread_element"
    code = local(told[1]) if heard and told[1].type == "identifier" else told[1] if heard else None
    return bool(_PROCESS.fullmatch(part)) or (code is not None and code.type in _FN)


def old_comment(n: Node) -> bool:
    """``<!--``, or ``-->`` on a new line: Node and the parser may not agree what is code."""
    if n.type == "unary_expression":
        return (n.text or b"").startswith(b"!--") and n.parent.type == "binary_expression"
    ends = n.type == "update_expression" and n.children[-1].type == "--"
    return ends and n.children[0].end_point[0] != n.children[-1].start_point[0]


def odd_load(n: Node) -> bool:
    """Whether ``n`` may load a file by a path, or hold a module, in a way that is not read."""
    up, name = n.parent, _txt(n)
    texts = {"string", "template_string"}
    if (
        n.type not in texts | _BOUND | {"this", "super", "import", "property_identifier"}
        or up is None
    ):
        return old_comment(n)
    if (word := said(n)) in _ODD or (word == "caller" and n.type != "identifier"):
        method = name == "constructor" and up.type in {"method_definition", "method_signature"}
        return not (method and up.parent.type == "class_body")
    if n.type in texts:
        by = up.parent if up.type == "arguments" else up
        loaded = by is not None and (by.type in _FROM or _txt(_f(by, "function")) in _LOADS)
        return loaded and (name in {"module", "node:module"} or text(n) is None)
    # In a class ``this`` is an instance; elsewhere it may be the global object.
    if n.type in {"this", "super"}:
        at = owner(n)
        sure = at.type in {"program", "class_body"} or at.parent.type == "class_body"
        plain = up.type == "required_parameter" or plain_part(n)
        return at.type in {"computed_property_name", "decorator"} or not (sure or plain)
    if b"\\" in (n.text or b"") or (name == "this" and n.type == "identifier"):
        return True  # ``this`` as a name: the parser did not understand the code around it
    if name in _WHOLE:
        return up.type != "unary_expression" and not plain_part(n)  # ``typeof process``
    if n.type in _NAMED and name == "arguments":  # those of the file hold ``require``
        return owner(n).type not in _OWNERS
    if up.type == "call_expression" and _f(up, "function") == n and name in _LOADS:
        path = _kids(_f(up, "arguments"))  # one plain string and nothing around it
        return len(path) != 1 or text(path[0]) is None
    if n.type == "property_identifier" or name not in {"require", "module"}:
        return False
    main_check = (
        name == "require"
        and _txt(up) == "require.main"
        and _txt(up.parent) in {"require.main === module", "module === require.main"}
    ) or (name == "module" and _txt(up) in {"require.main === module", "module === require.main"})
    asked = up.type == "unary_expression" or main_check
    kept = {"require": "resolve", "module": "exports"}[name]
    return not asked and _txt(_f(up, "property")) != kept


def plain_params(fn: Node) -> bool:
    """Whether every parameter of ``fn`` is a plain identifier with no default or pattern."""
    ps = _kids(_f(fn, "parameters")) or [p for p in [_f(fn, "parameter")] if p]
    for i, p in enumerate(ps):
        if p.type == "identifier":
            continue
        if p.type == "required_parameter" and _f(p, "value") is None:
            pat = _f(p, "pattern")
            if pat is not None and (pat.type == "identifier" or (i == 0 and pat.type == "this")):
                continue
        return False
    return True


def params(fn: Node) -> list[str]:
    ps = _kids(_f(fn, "parameters")) or [p for p in [_f(fn, "parameter")] if p]
    names = [_txt(_f(p, "pattern") or _f(p, "left") or p) for p in ps]
    return names[1:] if names[:1] == ["this"] else names


def around(n: Node, kinds: set[str]) -> Node:
    """The nearest node of these types that holds ``n``, or the file."""
    up = n.parent
    while up is not None and up.parent is not None and up.type not in kinds:
        up = up.parent
    return up or n


def options(obj: Node | None, allowed: str) -> dict[str, Node]:
    """The entries of an object literal that names all its keys, each once and all allowed."""
    out: dict[str, Node] = {}
    for c in [] if obj is None else _kids(obj) if obj.type == "object" else [obj]:
        key = _f(c, "key") or _f(c, "name") or c
        fine = key.type in {"property_identifier", "string", "shorthand_property_identifier"}
        fine = fine and all(x.type not in {"get", "set", "*"} for x in c.children)
        if not fine or _txt(key) in out or _txt(key) not in allowed.split():
            raise Unrecognised(f"option {_txt(key)[:40]}")
        out[_txt(key)] = bare(_f(c, "value")) or c
    return out


def stable(at: Node) -> bool:
    """Whether the file only declares and reads this name: nothing else may give it a value."""
    declarations = 0
    for n in _walk(around(at, set())):
        if n.type not in _BOUND or (_txt(n) != _txt(at) and b"\\" not in (n.text or b"")):
            continue
        raw = n
        up = n.parent
        while up is not None and up.type in _WRAPPERS:
            n, up = up, up.parent
        # ``var``, and a function in a nested block, count for the whole function around them.
        block = up.parent.parent if up.type == "variable_declarator" else up.parent
        nested = block and block.type == "statement_block" and block.parent.type not in _FN
        fine = (
            up.type in _READS
            and (_f(up, "left") != n or up.type == "binary_expression")
            and _f(up, "parameter") != n
        )
        if up.type in _IMPORTS - {"export_specifier"} and (
            up.type != "import_specifier" or (_f(up, "alias") or _f(up, "name")) == n
        ):
            declarations += 1
        elif up.type == "object_pattern" and up.parent.type == "variable_declarator":
            held = up.parent.parent  # ``const { name } = require(...)``
            fine = (
                held.type == "lexical_declaration"
                and held.parent.type == "program"
                and _txt(held).startswith("const")
            )
            declarations += 1
        elif _f(up, "name") == n and up.type in _FN | {"variable_declarator"}:
            fine = block.type in {"program", "statement_block", "export_statement"}
            if up.type == "variable_declarator":
                fine = (
                    fine
                    and up.parent.type == "lexical_declaration"
                    and _txt(up.parent).startswith("const")
                )
            else:
                fine = fine and up.type == "function_declaration" and not nested
            declarations += 1
        if not fine or declarations > 1 or b"\\" in (raw.text or b""):
            return False
    return True


def loads(call: Node | None) -> bool:
    """Whether this is a call of the real ``require``: the file gives that name no value."""
    fn = _f(call, "function")
    names = (n for n in _walk(around(call, set())) if _txt(n) == "require") if call else ()
    uses = {n.parent.type for n in names if n.type != "string"}
    return _txt(fn) == "require" and uses <= {"call_expression", "member_expression"}


def real_console(at: Node) -> bool:
    """Whether the file only calls ``console.x``, or passes it on: ``console`` is the real one."""
    names = (n for n in _walk(around(at, set())) if _txt(n) == "console" and n.type != "string")
    ups = [(n.parent, n.parent.parent) for n in names]
    uses = {"call_expression", "arguments"}
    return all(up.type == "member_expression" and by and by.type in uses for up, by in ups)


def local(at: Node) -> Node | None:
    """The constant or function a plain name stands for, when it can only be that one."""
    name, n = _txt(at), at.parent
    while n is not None:
        if n.type in _FN and name in params(n):
            return None
        found = []
        for c in _kids(n) if n.type in {"statement_block", "program"} else ():
            c = _f(c, "declaration") or c
            if c.type == "function_declaration" and _txt(_f(c, "name")) == name:
                found.append(c)
            for d in _kids(c) if c.type.endswith("_declaration") else ():
                if d.type == "variable_declarator" and _txt(_f(d, "name")) == name:
                    found.append(_f(d, "value") if _txt(c).startswith("const") else None)
        if found:
            return bare(found[0]) if len(found) == 1 and stable(at) else None
        n = n.parent
    return None


def own_exports(root: Node) -> int:
    """How often a file names ``module`` or ``exports``: none for a file in the import style."""
    return sum(n.type in _WORD and _txt(n) in {"module", "exports"} for n in _walk(root))


def _told(n: Node | None, error: str, request: str) -> bool:
    """Fixed text, the error, or parts of the request that hold no way to the answer."""
    parts = {f"{request}.{p}" for p in ("method", "url", "query", "params", "id", "ip")}
    if n is None or literal(n) or _txt(n) in {error} | parts:
        return True
    return n.type in {"arguments", "object", "pair"} and all(
        c.type == "property_identifier" or _told(c, error, request) for c in _kids(n)
    )


def answers_error(fn: Node, logs: list[Node]) -> bool:
    """An error handler that answers at once, with the status code of the error.

    ``logs`` gets each ``x.log`` it calls that is not the one of the request.
    """
    known = fn.type in _FN and plain_params(fn) and len(params(fn)) == 3
    if not known or fn.children[0].type == "async":
        return False
    error, request, reply = params(fn)
    codes = {f"{reply}.{how}({error}.statusCode {op} 500)" for how in _CODE for op in ("??", "||")}
    *steps, last = _kids(_f(fn, "body")) or [fn]
    calls = [bare(_kids(n)[0]) for n in steps if n.type == "expression_statement"]
    others = [n for n in steps if n.type != "expression_statement"]
    lines = [c for c in calls if _txt(c) not in codes]
    called = [_f(c, "function") for c in lines]
    logs += [on for m in called if (on := _f(m, "object")) and _txt(on) != f"{request}.log"]
    fine = all(re.fullmatch(r"\w+\.log\.(\w+)", _txt(m) or "") for m in called)
    fine = fine and all(_txt(_f(m, "property")) in LEVELS for m in called)
    fine = fine and all(_told(_f(c, "arguments"), error, request) for c in lines)
    fine = fine and all(
        n.type in {"lexical_declaration", "if_statement"} and plain(n, set(params(fn)))
        for n in others
    )
    sent = bare(_kids(last)[0]) if last.type == "return_statement" and _kids(last) else None
    coded = any(_txt(c) in codes and _f(c, "function") for c in calls)
    return bool(fine and coded and sent and sent.type == "object" and plain(sent, set()))


def export(root: Node, name: str) -> Node | None:
    """What a file exports as ``name``, when it writes that once and at its top level."""
    found: list[Node | None] = []
    known, ways = 0, set()
    style = {n.type for n in _kids(root)}
    for n in _kids(root):
        at = _kids(n)[0] if n.type == "expression_statement" and _kids(n) else None
        sets = re.fullmatch(r"(module\.exports|exports(?=\.))(?:\.(\w+))?", _txt(_f(at, "left")))
        decl = _f(n, "declaration")
        if sets and at and at.type == "assignment_expression":
            value = bare(_f(at, "right"))
            known += 1 + sets[1].startswith("module")
            ways.add(bool(sets[2]))
            if name == (sets[2] or "default"):
                found.append(value)
            elif not sets[2] and value and value.type == "object" and plain_keys(value):
                fields = {
                    _txt(_f(c, "key") or _f(c, "name") or c): _f(c, "value") or c
                    for c in _kids(value)
                }
                found += [fields[name]] if name in fields else []
        elif n.type == "export_statement" and any(c.type == "default" for c in n.children):
            own = _f(decl, "name")
            value = _f(n, "value") or (decl if own is None or stable(own) else None)
            found += [value] if name == "default" else []
        elif n.type == "export_statement" and decl:
            for d in [decl] if decl.type in _FN else _kids(decl):
                if (own := _f(d, "name")) and _txt(own) == name:
                    value = d if d.type in _FN else _f(d, "value")
                    found.append(value if stable(own) else None)
        elif n.type == "export_statement":
            for c in (c for clause in _kids(n) for c in _kids(clause)):
                if said(_f(c, "alias") or _f(c, "name")) == name:  # none: from another file
                    found.append(None if _f(n, "source") else _f(c, "name"))
    words = own_exports(root)
    # A file that sets its exports as a whole and by name, or in both styles, or that uses its
    # own ``this``, may give another value than the one read here.
    mixed = words and "export_statement" in style or (len(ways) > 1 and name != "default")
    if len(found) != 1 or words != known or mixed or own_this(root):
        return None
    return bare(found[0])


def names_default(n: Node) -> bool:
    """Whether an export statement may give the default export."""
    lists = b"" if _f(n, "declaration") else n.text or b""  # ``export { x as default }``
    named = any(c.type == "default" for c in n.children) or re.search(rb"default|\\", lists)
    return n.type == "export_statement" and bool(named)


def only_typed(at: Node) -> bool:
    """Whether only types use this imported name."""
    uses = (n for n in _walk(around(at, set())) if n.type in _BOUND and _txt(n) == _txt(at))
    return all(n.parent.type in {"import_clause"} | _TYPES for n in uses)


def own_this(root: Node) -> bool:
    """Whether a file uses ``this`` outside its functions: there it is what the file exports."""
    return any(
        n.type == "this" and around(n, _FN - {"arrow_function"} | {"class_body"}).parent is None
        for n in _walk(root)
    )


def literal(n: Node | None) -> bool:
    return n is None or all(c.type in _LITERAL for c in _walk(n))


def plain(n: Node | None, keep: set[str]) -> bool:
    """Code that calls, leaves and waits for nothing, and gives none of ``keep`` a value."""
    for c in _walk(n) if n is not None else ():
        left = _f(c, "left") if "assignment" in c.type else None
        sets = left is not None and (left.type != "identifier" or _txt(left) in keep)
        if sets or c.type in _FN | _ACTS:
            return False
    return True


def plain_keys(obj: Node) -> bool:
    """Whether an object literal names all its keys, and Fastify reads none of them as a getter."""
    seen: set[str] = set()
    for c in _kids(obj):
        key = _f(c, "key") or _f(c, "name") or c
        name = _txt(key)
        odd = key.type not in _KEYS or b"\\" in (key.text or b"")
        odd = odd or name in {"getter", "setter", "__proto__"} or name in seen
        if odd or any(x.type in {"get", "set", "*"} for x in c.children):
            return False
        seen.add(name)
    return True


def given_back(fn: Node) -> list[Node | None]:
    """All that a function may give back."""
    back = [_kids(n)[:1] for n in _walk(fn) if n.type in _BACK and around(n, _FN) == fn]
    body = bare(_f(fn, "body"))
    ends = [None] if body and body.type == "statement_block" and _kids(body)[-1:] else []
    return [bare(b[0]) if b else None for b in back] or ends or [body]


def used_once(n: Node) -> bool:
    """Whether this is the only use of a name of the file: nothing can add a property to it."""
    uses = [x for x in _walk(around(n, set())) if x.type in _BOUND and _txt(x) == _txt(n)]
    ups = [x.parent for x in uses if x.parent.type != "type_query"]
    ups = [up.parent if up.type == "variable_declarator" else up for up in ups]
    return len(ups) == 2 and all(up.parent.type != "export_statement" for up in ups)


def _dir(rel: str) -> str:
    return rel[: rel.rfind("/") + 1]


@dataclass
class FastifyUnit:
    names: NameResolver
    load: Callable[[str], tuple[bytes, Node] | None]
    text: Callable[[str], bytes]  # of a file, without parsing it
    files: list[str]  # the files that ship
    # The file that a path in a file loads: empty for a package, none when that is not sure.
    target: Callable[[str, str], str | None] = lambda spec, rel: None if spec[0] == "." else ""
    autoloaded: Callable[[Node, str], list[str]] | None = None  # the files autoload reads
    hooks: list[Hook] = field(default_factory=list)
    routes: dict[tuple[str, int], tuple[Node, Scope] | None] = field(default_factory=dict)
    decorated: dict[str, list[tuple[Node, str]]] = field(default_factory=dict)
    held: set[str] = field(default_factory=set)
    taken: set[str] = field(default_factory=set)  # names that get a second name: ``{ x } = app``
    called: set[str] = field(default_factory=set)
    unread: set[str] = field(default_factory=set)  # decorated, and maybe a function using ``this``
    seen: set[tuple[str, int, int]] = field(default_factory=set)
    returns: set[tuple[str, int]] = field(default_factory=set)
    factories: set[tuple[str, int]] = field(default_factory=set)
    started: dict[Scope, int] = field(default_factory=dict)
    blocks: dict[Scope, int] = field(default_factory=dict)  # where a scope's own statements are
    reads: set[tuple[str, int]] = field(default_factory=set)
    # For each scope that a function sets up: every place that passes it an instance, as the
    # scopes whose hooks then count for it as well.
    mounts: dict[Scope, list[set[Scope]]] = field(default_factory=dict)
    mount_pos: dict[tuple[Scope, Scope], int] = field(default_factory=dict)
    fp_mounts: dict[Scope, list[tuple[Scope, int]]] = field(default_factory=dict)
    named: set[tuple[str, int]] = field(default_factory=set)  # names read as a plugin or helper
    limits: set[tuple[str, int]] = field(
        default_factory=set
    )  # what has to be a read of an instance
    apps: int = 0  # how many instances the unit makes
    checked: dict[Scope, bool] = field(default_factory=dict)
    mentions: dict[str, list[tuple[str, Node]]] | None = None  # of each file, by the others
    paths: dict[str, set[tuple[bool, str]]] = field(default_factory=dict)  # in each file
    prefixed: bool = False  # whether a route may have a prefix that its own path does not show

    def read(self) -> None:
        for rel in self.files:
            if any(map(odd_load, _walk(self.root(rel)))):
                raise Unrecognised(f"a file loaded in {rel}")
        self.all_mentions()
        for rel in self.files:
            src = self.text(rel)
            nodes = list(_walk(self.root(rel))) if _IMPORT.search(src) else []
            loaded = [n for n in nodes if n.type == "string" and _txt(n) == "fastify"]
            names = {_txt(x) for n in loaded for x in _walk(around(n, _LOADERS))}
            for n in (
                n
                for n in nodes
                if n.type in {"string", "identifier", "shorthand_property_identifier"}
                and _txt(n) in names
            ):
                self.created(n, rel)
            for n in _walk(self.root(rel)) if _SETS_UP.search(src) else ():
                self.plugin_function(n, rel)
        own = set(self.decorated)
        unknown = self.held - _HELD - own | self.taken - own | own & (_PARTS | set(_CALLED))
        if unknown := unknown | self.called & self.unread:
            raise Unrecognised(f"instance property {sorted(unknown)}")
        if self.limits - self.reads:
            raise Unrecognised("a rate limit or log that is not of an instance")
        added = {(h.rel, h.call.id) for h in self.hooks}
        for rel in self.files:
            for n in _walk(self.root(rel)) if _WORDS.search(self.text(rel)) else ():
                if n.type == "identifier" or not _WORDS.fullmatch(_txt(n).encode()):
                    continue
                call = n.parent.parent if n.parent else None
                called = call is not None and _f(call, "function") == n.parent
                if not called or not (_txt(n) == "jwtVerify" or (rel, call.id) in added):
                    raise Unrecognised(f"{_txt(n)} in {rel}")

    def root(self, rel: str) -> Node:
        if rel not in self.files or (loaded := self.load(rel)) is None:
            raise Unrecognised(f"file {rel}")
        return loaded[1]

    def created(self, n: Node, rel: str) -> None:
        """Follow ``Fastify(...)``: the imported name may stand for nothing else."""
        up = n.parent
        if n.type == "string" and _txt(n) == "fastify" and up and up.type in _OTHER_IMPORTS:
            raise Unrecognised("the fastify import")
        if n.type == "string" and _txt(n) == "fastify" and up and up.type == "arguments":
            call = up.parent  # ``require("fastify")``
            value = call.parent if call else None
            if call is None or value is None or _txt(_f(call, "function")) not in _LOADS:
                return
            if (
                value.type == "variable_declarator"
                and _f(value, "name").type == "identifier"
                and (not value.parent.parent or value.parent.parent.type != "export_statement")
            ):
                if self.names(_txt(_f(value, "name")), rel) is None:
                    raise Unrecognised("the fastify import")
                return
        elif (
            n.type in {"identifier", "shorthand_property_identifier"}
            and up
            and _txt(n) not in {"require", "undefined"}
        ):
            if up.type in _TYPES:
                return
            if up.type in _IMPORTS - {"export_specifier"}:
                if up.type == "import_specifier" and (_f(up, "alias") or n) != n:
                    return
                if self.names(_txt(n), rel) is None:
                    raise Unrecognised("the fastify import")
                return
            made = self.names(_txt(n), rel)
            if made is None or made.kind != "library" or made.symbol not in _FASTIFY:
                return
            if up.type == "variable_declarator" and _f(up, "name") == n:
                return
            call, value = n, up
        else:
            return
        sure = stable(call) if call.type == "identifier" else loads(call)
        if value.type != "call_expression" or _f(value, "function") != call or not sure:
            raise Unrecognised("the fastify import")
        own = options(args(value)[0] if args(value) else None, _ROOT)
        if _txt(own.get("disableRequestLogging")) not in {"", "true", "false"}:
            raise Unrecognised("disableRequestLogging")  # a function gets the request
        self.constructor(own, rel)
        self.apps += 1
        self.use(value, rel, (rel, value.start_byte, 0))

    def constructor(self, given: dict[str, Node], rel: str) -> None:
        if not literal(options(given.get("ajv"), "customOptions").get("customOptions")):
            raise Unrecognised("ajv options")
        log = given.get("logger")
        plain = log is None or log.type in {"true", "false"} or self.from_a_row(log, rel)
        logs, where = [] if plain else [log], rel
        if log and log.type == "call_expression" and not args(log):
            fn, where, _ = self.stands_for(_f(log, "function"), rel)
            logs = given_back(fn) if fn else []
            if not logs or fn is None or fn.children[0].type == "async":
                raise Unrecognised("logger")
        for log in logs:
            self.logger(log, where)
        options(given.get("http"), "headersTimeout keepAliveTimeout requestTimeout")
        if factory := given.get("serverFactory"):
            self.passes_on(factory, rel)

    def logger(self, given: Node, rel: str) -> None:
        """Options of a logger. A stream made here may ask for the request itself."""
        own = options(given, _LOGGER)
        stream = own.get("stream")
        if stream and stream.type in _NAMED:
            stream = local(stream) if used_once(stream) else given
        if "stream" in own and self.library_name(_f(stream, "function"), rel) not in _STREAMS:
            raise Unrecognised("logger")

    def from_a_row(self, log: Node, rel: str) -> bool:
        """``row.field || false``, when the statement before got the row from a Prisma client.

        A row holds data only. Nothing in the project may do more with the client than ask it.
        """
        before = around(log, {"lexical_declaration"}).prev_named_sibling
        row = (
            _kids(before)[0]
            if before
            and before.type == "lexical_declaration"
            and len(_kids(before)) == 1
            and _txt(before).startswith("const")
            else None
        )
        row_name = _f(row, "name")
        value = _f(row, "value")
        read = _kids(value)[0] if value and value.type == "await_expression" else None
        client = _f(_f(_f(read, "function"), "object"), "object")
        left = _f(log, "left")
        if (
            log.type != "binary_expression"
            or _txt(_f(log, "right")) != "false"
            or left is None
            or left.type != "member_expression"
            or not _FINDS.fullmatch(_txt(_f(read, "function")))
            or row_name is None
            or row_name.type != "identifier"
            or _txt(row_name) != _txt(_f(left, "object"))
            # Only its own block can see the row: one more mention there may change it.
            or sum(x.type in _BOUND and said(x) == _txt(row_name) for x in _walk(before.parent))
            != 2
        ):
            return False
        path, taken = self.taken_from(client)
        file = rel if path is None else self.target(path, rel)
        new = (local(client) if path is None else self.take(file, taken)) if file else None
        cls = _f(new, "constructor") if new and new.type == "new_expression" else None
        if self.library_name(cls, file) != _PRISMA or not all(map(literal, args(new))):
            return False
        decl = around(new, {"lexical_declaration"})
        if path is None and decl.parent and decl.parent.type == "export_statement":
            self.seal(rel)
        for n in (n for f in self.files for n in _walk(self.root(f)) if n.type in _WORD):
            up, name = n.parent, said(n)
            made = up.type in _GETS_CLASS and not _f(up, "alias")
            if name == "PrismaClient" and not made:
                return False
            if name != _txt(client):
                continue
            if n.type not in _BOUND:
                if (up.type == "pair_pattern" and _f(up, "key") == n) or (
                    up.type == "import_specifier" and _f(up, "name") == n
                ):
                    return False
                continue
            if up.type == "import_specifier" and not _f(up, "alias"):
                continue
            asked = up if _txt(_f(up, "property"))[:1] == "$" else up.parent
            call = asked.parent if asked and asked.type == "member_expression" else None
            fine = call and _f(call, "function") == asked and _f(up, "object") == n
            own = _txt(_f(_f(up, "value"), "constructor")) == "PrismaClient"
            if not own and (not fine or _txt(_f(asked, "property")) in _ALTERS):
                return False
        return True

    def library_name(self, n: Node | None, rel: str) -> str:
        """``package.name`` for a value that is surely from a library, else nothing."""
        on = _f(n, "object") if n and n.type == "member_expression" else n
        if on is None or on.type != "identifier" or not stable(on):
            return ""
        made = self.names(_txt(n), rel)
        return made.symbol or "" if made is not None and made.kind == "library" else ""

    def passes_on(self, factory: Node, rel: str) -> None:
        """A server factory whose request function only sets timeouts and calls the handler."""
        inner = [n for n in _walk(factory) if n.type in _FN]
        body, back = _f(factory, "body"), [n for n in _walk(factory) if n.type in _BACK]
        back = [_kids(n)[0] for n in back if around(n, _FN) == factory and _kids(n)]
        servers = [bare(body)] if body and body.type != "statement_block" else back or [None]
        servers = [local(n) if n and n.type == "identifier" else n for n in map(bare, servers)]
        fine = factory.type in _FN and all(map(plain_params, inner))
        fine = fine and all(
            _SERVER.fullmatch(self.library_name(_f(n, "function"), rel)) for n in servers
        )
        handler, handed = params(factory)[:1] if fine else [], 0
        held = {p for fn in inner for p in params(fn)}
        for n in _walk(factory) if fine else ():
            up, sets = n.parent, _f(n, "left") if "assignment" in n.type else None
            fine &= not sets or _txt(_f(sets, "property")) in _LIMITS
            fine &= n.type != "this"
            fine &= n.type != "arguments" or all(c.type in _GIVEN for c in args(up))
            if n.type != "identifier" or up.type in {"required_parameter", "formal_parameters"}:
                continue
            call = up.parent
            alone = call is not None and call.parent and call.parent.type == "expression_statement"
            if [_txt(n)] == handler:
                cb = around(n, _FN)
                served = (
                    cb.parent.parent in servers
                    and _f(up, "function") == n
                    and call.type == "expression_statement"
                    and call.parent == _f(cb, "body")
                )
                fine, handed = fine and served, handed + 1
            elif _txt(n) in held:
                called = up.type == "member_expression" and _f(call, "function") == up
                waits = called and _txt(_f(up, "property")) in {"on", "once", "setTimeout"}
                passed = up.type == "arguments" and _txt(_f(call, "function")) in handler
                fine &= bool(alone and (waits or passed))
            else:
                fine &= up.type != "arguments"
        if not fine or handed != 1:
            raise Unrecognised("serverFactory")

    def plugin_function(self, n: Node, rel: str) -> None:
        """A function that sets up its first parameter, although nothing here passes it one."""
        on = _f(n, "function") if n.type == "call_expression" else None
        if on is None or _txt(_f(on, "property")) not in {"addHook", "register", "decorate"}:
            return
        while on and on.type in {"member_expression", "call_expression"}:
            on = _f(on, "object") or _f(on, "function")
        fn = n
        while (fn := around(fn, _FN)).type in _FN:
            if on and params(fn)[:1] == [_txt(on)]:
                self.given(fn, 0, rel, None)
                return

    def given(self, fn: Node, i: int, rel: str, above: set[Scope] | None) -> None:
        """Follow the instance through parameter ``i`` of a function of the project."""
        scope = (rel, fn.start_byte, i)
        if above is not None:
            self.mounts.setdefault(scope, []).append(above)
        if (rel, fn.id, i) in self.seen:
            return
        self.seen.add((rel, fn.id, i))
        if not plain_params(fn):
            raise Unrecognised("parameters")
        if i == 0 and len(params(fn)) > 2 and fn.children[0].type == "async":
            raise Unrecognised("async plugin with a callback")
        name = (params(fn) + [""] * (i + 1))[i]
        if (name and not re.fullmatch(r"[\w$]+", name)) or not (body := _f(fn, "body")):
            raise Unrecognised("parameters")
        self.follow(name, body, scope, rel)

    def follow(
        self, name: str, where: Node, scope: Scope, rel: str, own: Node | None = None
    ) -> None:
        self.blocks.setdefault(scope, where.start_byte)
        todo = [where]
        while todo:
            n = todo.pop()
            if n.type in _BOUND | {"property_identifier"} and b"\\" in (n.text or b""):
                raise Unrecognised("a name written with an escape")
            if (
                n.type == "method_definition"
                and (method_name := _f(n, "name")) is not None
                and method_name.type == "computed_property_name"
            ):
                raise Unrecognised("computed method name")
            if n.type in _FN and (name in params(n) or self.at_request(n, name)):
                if n.type == "arrow_function" and not self.at_request(n, name):
                    self.follow("", n, scope, rel)
                continue
            todo.extend(reversed(n.named_children))
            named = n.type in _BOUND and _txt(n) == name
            if n.type == "variable_declarator" and _txt(_f(n, "name")) == name and n != own:
                raise Unrecognised(f"{name} has two values")
            if n.type in _NAMED and _txt(n) == "arguments":
                raise Unrecognised("arguments")
            if n.type == "this" and n.parent.type != "required_parameter":
                named = around(n, _FN - {"arrow_function"}).type != "method_definition"
            if named and (own is None or n != _f(own, "name")):
                self.use(n, rel, scope)

    def at_request(self, fn: Node, name: str) -> bool:
        """Whether ``fn`` is a handler or hook of a route: it runs when all is set up."""
        if fn.type == "method_definition" and any(c.type in {"get", "set"} for c in fn.children):
            return False
        up = fn.parent
        if up and up.type == "arguments":
            n = fn
        elif (
            fn.type == "method_definition"
            and up
            and up.type == "object"
            and _txt(_f(fn, "name")) in _REQUEST_KEYS
        ):
            n = up
        else:
            pair = up.parent if up and up.type == "array" else up
            if (
                not pair
                or pair.type != "pair"
                or _txt(_f(pair, "key")) not in _REQUEST_KEYS
                or not pair.parent
                or pair.parent.type != "object"
            ):
                return False
            n = pair.parent
        call = n.parent.parent if n.parent and n.parent.type == "arguments" else None
        on = _f(call, "function")
        if _txt(_f(on, "property")) not in _VERBS | {"decorateRequest", "decorateReply"}:
            return False
        while on and on.type in {"member_expression", "call_expression"}:
            on = _f(on, "object") or _f(on, "function")
        return bool(name) and _txt(on) == name

    def placed(self, call: Node, scope: Scope) -> int:
        """Where a call runs among the statements that set up an instance, or -1.

        A call that is not a direct statement may run earlier than it is written (a
        hoisted helper), so no fp() hook counts as placed before it.
        """
        cur, up = call, call.parent
        while up is not None and (
            (up.type == "member_expression" and _f(up, "object") == cur)
            or (up.type == "call_expression" and _f(up, "function") == cur)
            or up.type == "await_expression"
        ):
            cur, up = up, up.parent
        direct = (
            up is not None
            and up.type == "expression_statement"
            and up.parent is not None
            and up.parent.start_byte == self.blocks.get(scope)
        )
        return call.start_byte if direct else -1

    def use(self, n: Node, rel: str, scope: Scope) -> None:
        """One use of an instance, or of a call that gives it back."""
        up = n.parent
        while up and up.type in _WRAPPERS:
            if up.type == "await_expression":
                self.started[scope] = min(self.started.get(scope, n.start_byte), n.start_byte)
            n, up = up, up.parent
        kind = up.type if up else ""
        if kind in {"expression_statement", "type_query"}:
            return
        if kind == "member_expression" and _f(up, "object") == n:
            self.member(up, rel, scope)
        elif kind == "return_statement" or (kind == "arrow_function" and _f(up, "body") == n):
            self.returned(around(n, _FN), rel, scope)
        elif kind == "arguments" and up.parent.type == "call_expression":
            fn, where, library = self.stands_for(_f(up.parent, "function"), rel)
            if fn is None:
                raise Unrecognised(f"instance given to {library}")
            if any(a.type == "spread_element" for a in _kids(up)):
                raise Unrecognised("spread argument")
            i = [a.id for a in _kids(up)].index(n.id)
            child_scope: Scope = (where, fn.start_byte, i)
            pos = self.placed(up.parent, scope)
            prev = self.mount_pos.get((scope, child_scope))
            self.mount_pos[(scope, child_scope)] = pos if prev is None else min(prev, pos)
            self.given(fn, i, where, {scope})
            if (where, fn.start_byte, i) in self.started:
                self.started[scope] = min(self.started.get(scope, n.start_byte), n.start_byte)
            if (where, fn.start_byte) in self.returns:
                self.use(up.parent, rel, scope)
        elif kind == "variable_declarator" and _f(up, "name").type == "object_pattern":
            for c in _kids(_f(up, "name")):
                if c.type not in {"shorthand_property_identifier_pattern", "pair_pattern"}:
                    raise Unrecognised("destructured instance")
                self.taken.add(_txt(_f(c, "key") or c))
        elif (
            kind == "variable_declarator"
            and _txt(up.parent).startswith("const")
            and up.parent.parent.type != "export_statement"
        ):
            block = around(up, {"statement_block", "program"})
            self.follow(_txt(_f(up, "name")), block, scope, rel, own=up)
        elif kind == "export_statement" or _txt(_f(up, "left")) == "module.exports":
            self.exported(rel)
        else:
            raise Unrecognised(f"instance in a {kind}")

    def exported(self, rel: str) -> None:
        if any(f != rel and self.loading(f, rel) for f in self.files):
            raise Unrecognised("instance used from another file")

    def loading(self, f: str, rel: str) -> set[str]:
        """The strings in file ``f`` that may be a path to ``rel``."""
        name = re.escape(re.sub(r"(/index)?\.\w+$", "", rel).rpartition("/")[2])
        folder = (
            r"|^[./]+$|^(?:\.\.?/)*index(?:\.\w+)?$"
            if re.search(r"(?:^|/)index\.\w+$", rel)
            else ""
        )
        path = re.compile(rf"(?:^|/){name}(?:/index)?(?:\.\w+)?/?$" + folder)
        found = set()
        for loads, spec in self.paths.get(f, ()):
            if path.search(spec):
                found.add(spec)
            elif loads and spec[0] != ".":  # a library, or a name the project maps to a file
                made = self.names(f"require:{spec}", f)
                if made is None or made.file_path == rel or spec[0] == "#":
                    found.add(spec)
        return found

    def returned(self, fn: Node, rel: str, scope: Scope) -> None:
        self.returns.add((rel, fn.start_byte))
        if scope[:2] == (rel, fn.start_byte) and (rel, fn.id, scope[2]) in self.seen:
            return
        done = (rel, fn.start_byte) in self.factories
        self.factories.add((rel, fn.start_byte))
        if done:
            return
        name = _txt(_f(fn, "name") or _f(fn.parent, "name"))
        for f in self.files if name else ():
            names = {name} if f == rel else self.names_for(fn, rel, f)
            for n in _walk(self.root(f)) if names else ():
                if n.type not in _NAMED or _txt(n) not in names:
                    continue
                if n.parent.type in _IMPORTS:
                    continue
                if (made := self.names(_txt(n), f)) is None or made.file_path != rel:
                    raise Unrecognised(f"{name} in {f}")
                given = n.type != "identifier" and _txt(_f(n.parent.parent, "left"))
                if given == "module.exports":
                    continue
                if _f(n.parent, "function") == n:
                    self.use(n.parent, f, (f, n.start_byte, 0))
                elif _f(n.parent, "name") != n:
                    raise Unrecognised(f"{name} in {f}")
        if not name:
            raise Unrecognised("instance returned")

    def names_for(self, fn: Node, rel: str, f: str) -> set[str]:
        """The names under which file ``f`` imports this function of ``rel``."""
        paths, found = self.loading(f, rel), set()
        for s in _walk(self.root(f)) if paths else ():
            if s.type != "string" or _txt(s) not in paths:
                continue
            other = self.names(f"require:{_txt(s)}", f)  # another file with the same name?
            other = other is not None and other.file_path not in {None, "", rel}
            if other or (s.parent.type == "array" and _txt(s)[0] == "/"):  # or folders on disk
                continue
            by = around(s, _LOADERS)
            value = bare(_f(by, "value"))
            if by.type not in _LOADERS or (
                value and (not _f(value, "function") or s not in args(value))
            ):
                raise Unrecognised(f"{rel} is loaded in {f}")
            for x in _walk(_f(by, "name") or by):
                if x.type not in _BOUND or (_f(x.parent, "alias") or x) != x:
                    continue
                if (made := self.names(_txt(x), f)) is None:
                    raise Unrecognised(f"{_txt(x)} in {f}")
                if made.file_path == rel:
                    at = self.stands_at(export(self.root(rel), made.symbol or "default"), rel)
                    if at != fn.start_byte and (
                        at < 0 or not made.symbol or made.symbol == "default"
                    ):
                        raise Unrecognised(f"{_txt(x)} in {f}")
                    found |= {_txt(x)} if at == fn.start_byte else set()
        return found

    def stands_for(
        self, n: Node | None, rel: str, depth: int = 0, fp_out: list[bool] | None = None
    ) -> tuple[Node | None, str, str]:
        """The function of the project that ``n`` is, with its file; or the name of a library.

        A function may come from one other file, which has to hold it itself.
        """
        start = rel
        while n is None or n.type not in _FN:
            depth += 1
            if n is None or depth > 8:
                raise Unrecognised("plugin or helper")
            name = _txt(n)[:60]
            self.named.add((rel, n.start_byte))
            if n.type == "call_expression" and not loads(n):
                if self.stands_for(_f(n, "function"), rel, depth)[2] != "plugin":
                    raise Unrecognised(name)
                fp_args = args(n)
                fp_opts = fp_args[1] if len(fp_args) == 2 else None
                no_encap = len(fp_args) == 1 or (
                    fp_opts is not None
                    and fp_opts.type == "object"
                    and plain_keys(fp_opts)
                    and all(
                        _txt(_f(c, "key") or _f(c, "name") or c) != "encapsulate"
                        for c in _kids(fp_opts)
                    )
                )
                if fp_out is not None and no_encap:
                    fp_out.append(True)
                n = (fp_args or [None])[0]
                continue
            path, taken = self.taken_from(n)
            if path is None:
                n = local(n) if n.type in _NAMED else None
                continue
            file = self.target(path, rel)
            if file == "":
                return None, rel, self.library(n, path, rel)
            if file is None or rel != start:
                raise Unrecognised(f"{name} in {rel}")
            n, rel = self.take(file, taken), file
        return n, rel, ""

    def library(self, n: Node, path: str, rel: str) -> str:
        made = self.names(f"require:{path}" if loads(n) else _txt(n), rel)
        name = made.symbol or "" if made is not None and made.kind == "library" else ""
        short = re.sub(r"^(@fastify/|fastify-)", "", name)
        if short == name and short[:1] != "@":
            raise Unrecognised(f"library {short}")  # a package of the project, or no plugin
        short, _, symbol = short.rpartition(".")
        return f"{short}.{symbol}" if symbol == "contentParser" else short

    def taken_from(self, n: Node) -> tuple[str | None, str]:
        """The path that gives ``n``, and which export: ``*`` for all, ``=`` for the default."""
        if loads(n):
            return text((args(n) or [None])[0]) or "", "*"
        if n.type == "member_expression" and _txt(_f(n, "property")) == "contentParser":
            return self.taken_from(_f(n, "object"))[0], ""  # only of a library
        for d in _walk(around(n, set())) if n.type in _NAMED and stable(n) else ():
            if d.type not in _BOUND or _txt(d) != _txt(n):
                continue
            up, by = d.parent, around(d, _LOADERS)
            path = text(_f(by, "source")) or ""
            if up.type == "import_clause":
                return path, "="
            if up.type == "import_specifier" and (_f(up, "alias") or d) == d:
                name = said(_f(up, "name"))
                return path, "=" if name == "default" else name
            value = bare(_f(by, "value"))
            if loads(value) and up.type == "object_pattern":
                return self.taken_from(value)[0], _txt(d)
        return None, ""

    def take(self, rel: str, taken: str) -> Node | None:
        """What file ``rel`` exports under this name, when no other file can have changed it."""
        root = self.root(rel)
        first = (_f((_kids(n) or [None])[0], "left") for n in _kids(root))
        if taken in {"*", "="} and "module.exports" in map(_txt, first):
            return export(root, "default")  # the one value of the file: only it can replace that
        self.seal(rel)
        return export(root, "default" if taken == "=" else taken)

    def all_mentions(self) -> dict[str, list[tuple[str, Node]]]:
        """Every path in the project that leads to one of its files; each load must be clear."""
        if self.mentions is None:
            found: dict[str, list[tuple[str, Node]]] = {}
            for f, s in ((rel, s) for rel in self.files for s in _walk(self.root(rel))):
                if s.type not in {"string", "template_string"}:
                    continue
                by, spec = s.parent, _txt(s)
                called = _f(by.parent, "function") if by.type == "arguments" else None
                load = by.type in _FROM or _txt(called) in _LOADS
                if spec and (load or not re.search(r"\s", spec)):
                    self.paths.setdefault(f, set()).add((load, spec))
                typed = by.type in _FROM and any(c.type == "type" for c in by.children)
                if typed or not (load or re.search(r"^\.+\w|/.*\w", spec)):
                    continue  # ``import type``, or no path
                file = self.target(spec, f)
                if load and (file is None or (file and file not in self.files)):
                    raise Unrecognised(f"{spec} loaded in {f}")
                if file:
                    found.setdefault(file, []).append((f, s))
            self.mentions = found
        return self.mentions

    def seal(self, rel: str) -> None:
        """Refuse a file unless each mention of it, anywhere, only takes single values from it."""
        for f, s in self.all_mentions().get(rel, []):
            if not self.takes_values(s, own_exports(self.root(rel)) > 0):
                raise Unrecognised(f"{rel} is held in {f}")

    def takes_values(self, s: Node, old_style: bool) -> bool:
        """``import { x } from``, ``const { x } = require()``, or a load that keeps nothing."""
        by = s.parent
        if by.type == "arguments" and loads(by.parent):
            up = by.parent.parent
            pattern = _f(up, "name")
            return up.type == "expression_statement" or (
                pattern is not None
                and pattern.type == "object_pattern"
                and all(
                    c.type == "shorthand_property_identifier_pattern"
                    or (
                        c.type == "pair_pattern"
                        and (_f(c, "key") or c).type in {"property_identifier", "string"}
                    )
                    for c in _kids(pattern)
                )
            )
        for c in _kids(_kids(by)[0]) if by.type == "import_statement" and _kids(by)[0] != s else ():
            named = {said(_f(x, "name")) for x in _kids(c)} if c.type == "named_imports" else set()
            if old_style and named & {"default", "module.exports"}:
                return False
            if not named and (c.type != "identifier" or (old_style and not only_typed(c))):
                return False  # all exports under one name
        return by.type == "import_statement"

    def only_named_here(self, scope: Scope) -> bool:
        """Whether every use of the function that sets up ``scope`` is one that was followed."""
        if scope not in self.checked:
            self.checked[scope] = self.find_uses(scope)
        return self.checked[scope]

    def find_uses(self, scope: Scope) -> bool:
        rel, start, _ = scope
        fns = [n for n in _walk(self.root(rel)) if n.type in _FN and n.start_byte == start]
        if not fns:
            return True  # a constant, not a function
        fn = fns[0]
        own = _txt(_f(fn, "name") or _f(fn.parent, "name"))
        default = export(self.root(rel), "default")
        if scope not in self.mounts and (default is None or self.stands_at(default, rel) != start):
            return False
        apart: dict[str, bool] = {}  # exported name -> it is something else than this function
        for f in self.files:
            paths = self.loading(f, rel) if f != rel else set()
            nodes = _walk(self.root(f)) if paths or f == rel else ()
            nodes = [n for n in nodes if n.type in _NAMING]
            loads = [n for n in nodes if n.type == "string" and _txt(n) in paths]
            holds = [up for n in loads if (up := around(n, _LOADERS)).type in _LOADERS]
            near = {_txt(x) for up in holds for x in _walk(_f(up, "name") or up)} | {own}
            for n in nodes:
                up, name = n.parent, _txt(n)
                if (f, n.start_byte) in self.named or up is None or up.type in _IMPORTS:
                    continue
                if n.type == "string" and up.type == "export_statement":
                    name = f"require:{name}"
                elif n.type == "call_expression" and _txt(_f(n, "function")) in _LOADS and args(n):
                    name = "" if _f(up, "name") else f"require:{_txt(args(n)[0])}"
                elif (
                    n.type not in _NAMED
                    or name not in near
                    or up.type == "export_statement"
                    or _f(up, "name") == n
                    or _txt(_f(up, "left")) == "module.exports"
                ):
                    continue
                made = self.names(name, f) if name else None
                if made is None or made.file_path != rel:
                    continue
                if f == rel and name != own and n.type in _NAMED:
                    continue
                sym = made.symbol or "default"
                if sym not in apart:
                    what = export(self.root(rel), sym)
                    parts = _walk(what) if what is not None else ()
                    named = any(x.type in _NAMED and _txt(x) == own for x in parts)
                    apart[sym] = not named and self.stands_at(what, rel) not in (start, -2)
                if not apart[sym]:
                    return False
        return True

    def stands_at(self, n: Node | None, rel: str) -> int:
        if n is None:
            return -2
        try:
            fn = self.stands_for(n, rel)[0]
        except Unrecognised:
            return -1
        return fn.start_byte if fn else -1

    def known(self, scope: Scope, seen: tuple[Scope, ...] = ()) -> bool:
        """Whether all that sets up this instance was followed, up to where it is made."""
        above = [s for any_of in self.mounts.get(scope, []) for s in any_of if s not in seen]
        return self.only_named_here(scope) and all(self.known(s, (*seen, scope)) for s in above)

    def member(self, m: Node, rel: str, scope: Scope) -> None:
        """``app.name``: a method on the lists, or a value that is only read."""
        name, call, top = _txt(_f(m, "property")), m.parent, m
        if call is None or _f(call, "function") != m:
            call = None
        given = args(call) if call else []
        if call and name in _VERBS:
            at = (rel, call.start_byte)  # a chain of routes starts at one place: which is not known
            self.routes[at] = None if at in self.routes else (call, scope)
        elif call and name == "addHook" and len(given) == 2:
            kind = text(given[0])
            if kind not in KINDS and kind not in _LATE:
                raise Unrecognised(f"hook {kind}")
            cb = given[1]
            if kind in _LATE and (
                cb.type != "arrow_function"
                or not plain_params(cb)
                or (kind != "onClose" and bool(params(cb)))
                or any(
                    x.type == "this" or (x.type in _NAMED and _txt(x) == "arguments")
                    for x in _walk(cb)
                )
            ):
                raise Unrecognised(f"hook {kind}")
            self.hooks.append(Hook(kind or "", cb, rel, scope, call))
        elif call and name == "register" and given:
            placed = self.placed(call, scope)
            self.plugin(
                given[0],
                given[1] if given[1:] else None,
                rel,
                {scope},
                reg_pos=(scope, placed),
                sure=placed >= 0,
            )
        elif call and name == "setErrorHandler" and len(given) == 1:
            logs: list[Node] = []
            if not answers_error(given[0], logs):
                raise Unrecognised("setErrorHandler")
            self.limits |= {(rel, n.start_byte) for n in logs}
        elif call and name in {"decorateRequest", "decorateReply"} and len(given) in {1, 2}:
            value = self.stored(given[1]) if len(given) == 2 else None
            if len(given) == 2 and (value is None or value.type not in _FN | _VALUES):
                raise Unrecognised(name)
            if text(given[0]) in _SHAPED | {None}:
                raise Unrecognised(name)
        elif call and name == "decorate" and len(given) == 2 and text(given[0]):
            self.decorated.setdefault(_txt(given[0]), []).append((given[1], rel))
            value = self.stored(given[1])
            if value and value.type in _FN:
                self.follow("", value, (rel, value.start_byte, 0), rel)
            elif value and (
                value.type == "object" and plain_keys(value) or self.made_here(value, rel)
            ):
                self.unread.add(_txt(given[0]))
            elif not value or not (value.type in _VALUES or self.of_library(value, rel)):
                raise Unrecognised("decorator value")
        elif call and name in _CHAINED:
            if "Compiler" in name and not self.library_name((given or [None])[0], rel):
                raise Unrecognised(name)
        elif call and name in {"after", "ready"}:
            if any(
                a.type != "arrow_function"
                or not plain_params(a)
                or len(params(a)) > (name == "ready")
                for a in given
            ):
                raise Unrecognised(name)
        elif not call or name not in _PLAIN:
            self.held.add(name)
            self.called |= {name} if call else set()
            self.reads.add((rel, m.start_byte))
            while top.parent and (_f(top.parent, "object") == top or top.parent.type in _WRAPPERS):
                top = top.parent
            if _f(top.parent, "left") == top or top.parent.type in _CHANGES:
                raise Unrecognised(f"{name} is changed")
            use = m.parent if m.parent and _f(m.parent, "object") == m else None
            if name in _PARTS and use is None:
                raise Unrecognised(f"the whole {name}")
            called = use is not None and _f(use.parent, "function") == use
            if name in _CALLED and not (called and _txt(_f(use, "property")) in _CALLED[name]):
                raise Unrecognised(f"{name} is not only called")
            return
        if name in {"ready", "listen", "inject", "after", "then"}:
            self.started[scope] = min(self.started.get(scope, m.start_byte), m.start_byte)
        if call and name not in _PLAIN:
            self.use(call, rel, scope)

    def stored(self, n: Node) -> Node | None:
        """What ``decorate`` stores: a constant or function that nothing else can add to."""
        if n.type != "identifier" or _txt(n) == "undefined":
            return n
        return local(n) if used_once(n) else None

    def real_env(self) -> bool:
        """Whether every file reads ``process.env`` only by its parts."""
        for f in self.files:
            for n in _walk(self.root(f)) if b"process" in self.text(f) else ():
                if n.type != "identifier" or _txt(n) != "process":
                    continue
                up = n.parent
                whole = _txt(up) == "process.env" and _f(up.parent, "object") != up
                if whole and up.parent.type != "pair":
                    return False
        return True

    def made_here(self, call: Node, rel: str) -> bool:
        """Whether a function of the project gives back an object literal, new on every call."""
        if call.type != "call_expression" or self.of_library(call, rel):
            return False
        fn = self.stands_for(_f(call, "function"), rel)[0]
        back = given_back(fn) if fn else [None]
        return all(b is not None and b.type == "object" and plain_keys(b) for b in back)

    def of_library(self, call: Node, rel: str) -> bool:
        """Whether this is a client of a library on the list, which is never a getter."""
        fn = _f(call, "function")
        made = self.names(_txt(fn), rel) if fn and fn.type == "identifier" and stable(fn) else None
        return made is not None and made.kind == "library" and made.symbol in _CLIENTS

    def plugin(
        self,
        t: Node,
        opts: Node | None,
        rel: str,
        above: set[Scope],
        *,
        reg_pos: tuple[Scope, int] | None = None,
        sure: bool = False,
    ) -> None:
        """``register(t, opts)``: a function of the project, or a library that is on the list."""
        fp_seen: list[bool] = []
        fn, where, library = self.stands_for(t, rel, fp_out=fp_seen)
        if fn is not None:
            own = local(opts) if opts and opts.type == "identifier" else opts
            if opts and (own is None or own.type != "object"):
                raise Unrecognised("options")  # Fastify gives the instance to a function here
            child_scope: Scope = (where, fn.start_byte, 0)
            if reg_pos is not None:
                parent_scope, pos = reg_pos
                prev = self.mount_pos.get((parent_scope, child_scope))
                self.mount_pos[(parent_scope, child_scope)] = (
                    pos if prev is None else min(prev, pos)
                )
                if fp_seen and sure:
                    self.fp_mounts.setdefault(parent_scope, []).append((child_scope, pos))
            self.given(fn, 0, where, above)
            self.prefixes(opts)
            return
        if opts and opts.type == "identifier":
            opts = local(opts) if used_once(opts) else None
            if opts is None:
                raise Unrecognised("options")
        if library == "autoload" and opts and self.autoloaded:
            own = options(opts, "dir options autoHooks cascadeHooks")
            if not self.fixed(own.get("dir"), rel):
                raise Unrecognised("autoload folder")
            self.prefixes(own.get("options"))
            files = self.autoloaded(opts, rel)
            cascade = {_txt(own.get("autoHooks")), _txt(own.get("cascadeHooks"))} == {"true"}
            hooks = [f for f in files if _AUTOHOOKS.search(f)] if cascade else []
            if len({_dir(h) for h in hooks}) != len(hooks):
                raise Unrecognised("two hook files in one folder")  # only one of them is used
            for file in files:
                near = {self.hook_file(h) for h in hooks if h != file and file.startswith(_dir(h))}
                self.autoload(file, above | {n for n in near if n})
            return
        if library not in LIBRARIES:
            raise Unrecognised(f"library {library}")
        if LIBRARIES[library] == "*" and (opts is None or opts.type == "object"):
            return
        own = options(opts, LIBRARIES[library])
        limit, check, wait = own.get("max"), own.get("healthCheck"), own.get("timeWindow")
        fine = "transform" not in own or self.library_name(own["transform"], rel)
        fine = fine and (
            library != "env"
            or (
                literal(own.get("data"))
                or (_txt(own.get("data")) == "process.env" and self.real_env())
            )
        )
        fine = fine and (not wait or wait.type in {"number", "string"})
        fine = fine and (not check or (check.type in _FN and not params(check)))
        if limit and limit.type != "number":
            self.limits.add((rel, limit.start_byte))
            fine = fine and re.fullmatch(r"\w+\.config\.\w+", _txt(limit))
        if not fine or _txt(own.get("confKey")) not in {"", "config"}:
            raise Unrecognised(f"options of {library}")

    def fixed(self, n: Node | None, rel: str) -> bool:
        """Whether a folder is the same on every start: no default, choice or changing name."""
        for x in _walk(n) if n else ():
            if x.type in _CHOICES | _FN:
                return False
            if x.type == "call_expression" and not loads(x):
                fn = _f(x, "function")
                if loads(on := _f(fn, "object")):  # ``require("path").join(...)``
                    name = f"{text((args(on) or [None])[0])}.{_txt(_f(fn, 'property'))}"
                else:
                    made = self.names(_txt(fn), rel)
                    name = made.symbol if made and made.kind == "library" else None
                if not _JOINS.fullmatch(name or ""):
                    return False
            if x.type == "identifier":
                file, value = [*_walk(self.root(rel))], local(x)
                named = [d for d in file if _txt(_f(d, "name")) == _txt(x) and "decl" in d.type]
                given = any(d.type in _FN and _txt(x) in params(d) for d in file)
                if given or len(named) > 1 or not stable(x):
                    return False
                if not loads(value) and not self.fixed(value, rel):
                    return False
        return True

    def hook_file(self, rel: str) -> Scope | None:
        made = export(self.root(rel), "default")
        fn, where, _ = self.stands_for(made, rel) if made else (None, "", "")
        return (where, fn.start_byte, 0) if fn else None

    def prefixes(self, opts: Node | None) -> None:
        """Note options that may set a ``prefix``; passing on the plugin's own options is fine."""
        for c in _kids(opts) if opts and opts.type == "object" else [opts] if opts else []:
            fn, on = around(c, _FN), _kids(c)[0] if c.type == "spread_element" else None
            passed = on and fn.type in _FN and params(fn)[1:2] == [_txt(on)]
            key = _f(c, "key")
            other = key and key.type == "property_identifier" and _txt(key) != "prefix"
            self.prefixed |= not (passed or other)

    def autoload(self, rel: str, above: set[Scope]) -> None:
        """A file that ``@fastify/autoload`` registers, with the options it asks for."""
        root = self.root(rel)
        if (made := export(root, "default")) is None:
            if own_exports(root) or any(map(names_default, _kids(root))):
                raise Unrecognised(f"default export of {rel}")
            return
        fn, where, library = self.stands_for(made, rel)
        if where != rel:
            raise Unrecognised(f"plugin of {rel}")
        for _, s in self.all_mentions().get(rel, []):  # who holds it may add ``autoConfig``
            names = _kids(_kids(s.parent)[0]) if s.parent.type == "import_statement" else []
            others = [_f(x, "name") for c in names if c.type == "named_imports" for x in _kids(c)]
            typed = [c for c in names if c.type == "identifier" and only_typed(c)]
            kept = {"default", "module.exports", "autoConfig"}
            sure = names and all(c in typed or c.type == "named_imports" for c in names)
            if not sure or kept & set(map(said, others)):
                raise Unrecognised(f"{rel} is loaded twice")
        held = made.type == "identifier" and local(made) and not used_once(made)
        if held or any(c.type == "*" for n in _kids(root) for c in n.children):
            raise Unrecognised(f"exports of {rel}")  # ``autoConfig`` may be added
        conf = export(root, "autoConfig")
        if self.text(rel).count(b"autoConfig") > 1 or any(
            n.type == "export_specifier"
            and (
                said(alias := _f(n, "alias") or _f(n, "name") or n) == "autoConfig"
                or b"\\" in (alias.text or b"")
            )
            for n in _walk(root)
        ):
            raise Unrecognised("autoConfig")
        if conf is not None and conf.type in _FN:
            self.given(conf, 0, rel, None)
            confs = given_back(conf)
            if library == "autoload" and len(confs) > 1:
                raise Unrecognised("autoConfig")  # each one may name another folder
            for c in confs:
                own = local(c) if c and c.type == "identifier" else c
                if own is None or own.type != "object":
                    raise Unrecognised("autoConfig")
                if fn is not None:  # a library puts a ``prefix`` only before its own routes
                    self.prefixes(c)
            conf = confs[0]
        self.prefixed |= bool(_FILE_PREFIX.search(self.text(rel)))
        self.plugin(made, conf, rel, above)
