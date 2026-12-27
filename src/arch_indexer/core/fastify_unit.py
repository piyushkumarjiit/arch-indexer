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
_CHAINED = {"addSchema", "withTypeProvider", "setNotFoundHandler"}
_PLAIN = {"listen", "close", "inject", "printRoutes", "hasDecorator", "ready"}
# What an instance holds besides its methods.
_HELD = {"log", "jwt", "prefix"}
_ROOT = "trustProxy bodyLimit disableRequestLogging connectionTimeout keepAliveTimeout"
# Plugins that let no one past a refusal (checked on real Fastify), and the options read for each.
LIBRARIES = {
    "cookie": "secret",
    "cors": "origin credentials methods allowedHeaders exposedHeaders maxAge",
    "helmet": "global",
    "jwt": "secret cookie sign messages",
}
_FASTIFY = {"fastify.default", "fastify.fastify", "fastify.Fastify"}
_LOADS = {"require", "import"}
_LOADERS = {"import_statement", "variable_declarator"}
_IMPORTS = {"import_clause", "import_specifier", "export_specifier", "namespace_import"}
_OTHER_IMPORTS = {"import_require_clause", "export_statement"}
_TYPES = {"type_query", "nested_type_identifier"}
_JWT = {"sign", "verify", "decode"}
_CHANGES = {"update_expression", "unary_expression", "pair_pattern", "array_pattern"}
# Where a name is read, or declared as an import or a parameter.
_IMPORT = re.compile(rb"['\"]fastify['\"]")
# Words with no recognised use: options that change a request, or where its token is read.
_NEVER = rb"\b(?:extractToken|serializers|formatters|mixin|require\.cache)\b"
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
    return _txt(n) if n is not None and n.type == "string" else None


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


@dataclass
class FastifyUnit:
    names: NameResolver
    load: Callable[[str], tuple[bytes, Node] | None]
    text: Callable[[str], bytes]  # of a file, without parsing it
    files: list[str]  # the files that ship
    hooks: list[Hook] = field(default_factory=list)
    routes: dict[tuple[str, int], tuple[Node, Scope] | None] = field(default_factory=dict)
    held: set[str] = field(default_factory=set)
    seen: set[tuple[str, int, int]] = field(default_factory=set)
    started: dict[Scope, int] = field(default_factory=dict)
    blocks: dict[Scope, int] = field(default_factory=dict)  # where a scope's own statements are

    def read(self) -> None:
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
        if unknown := self.held - _HELD:
            raise Unrecognised(f"instance property {sorted(unknown)}")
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
        if value.type != "call_expression" or _f(value, "function") != call:
            raise Unrecognised("the fastify import")
        options(args(value)[0] if args(value) else None, _ROOT)
        self.use(value, rel, (rel, value.start_byte, 0))

    def given(self, fn: Node, i: int, rel: str) -> None:
        """Follow the instance through parameter ``i`` of a function of the project."""
        scope = (rel, fn.start_byte, i)
        if (rel, fn.id, i) in self.seen:
            return
        self.seen.add((rel, fn.id, i))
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
            if n.type in _FN and (name in params(n) or self.at_request(n, name)):
                continue
            todo.extend(reversed(n.named_children))
            named = (
                n.type
                in {
                    "identifier",
                    "shorthand_property_identifier",
                    "shorthand_property_identifier_pattern",
                }
                and _txt(n) == name
            )
            if n.type == "variable_declarator" and _txt(_f(n, "name")) == name and n != own:
                raise Unrecognised(f"{name} has two values")
            if n.type == "identifier" and _txt(n) == "arguments":
                raise Unrecognised("arguments")
            if n.type == "this" and n.parent.type != "required_parameter":
                named = around(n, _FN - {"arrow_function"}).type != "method_definition"
            if named and (own is None or n != _f(own, "name")):
                self.use(n, rel, scope)

    def at_request(self, fn: Node, name: str) -> bool:
        """Whether ``fn`` is a handler or hook of a route: it runs when all is set up."""
        n = fn
        while n.parent and n.parent.type in {"pair", "object", "array"}:
            n = n.parent
        call = n.parent.parent if n.parent and n.parent.type == "arguments" else None
        on = _f(call, "function")
        if _txt(_f(on, "property")) not in _VERBS | {"decorateRequest", "decorateReply"}:
            return False
        while on and on.type in {"member_expression", "call_expression"}:
            on = _f(on, "object") or _f(on, "function")
        return bool(name) and _txt(on) == name

    def use(self, n: Node, rel: str, scope: Scope) -> None:
        """One use of an instance, or of a call that gives it back."""
        up = n.parent
        while up and up.type in _WRAPPERS:
            n, up = up, up.parent
        kind = up.type if up else ""
        if kind in {"expression_statement", "type_query"}:
            return
        if kind == "member_expression" and _f(up, "object") == n:
            self.member(up, rel, scope)
        elif (
            kind == "variable_declarator"
            and _txt(up.parent).startswith("const")
            and _f(up, "name").type == "identifier"
            and (not up.parent.parent or up.parent.parent.type != "export_statement")
        ):
            block = around(up, {"statement_block", "program"})
            self.follow(_txt(_f(up, "name")), block, scope, rel, own=up)
        else:
            raise Unrecognised(f"instance in a {kind}")

    def library(self, n: Node, rel: str) -> str:
        """The name of the library that ``n`` is, without the usual prefix."""
        name = _txt(n)
        if n.type == "call_expression" and _txt(_f(n, "function")) == "require":
            name = f"require:{text((args(n) or [None])[0])}"
        made = self.names(name, rel)
        if made is None or made.kind != "library":
            raise Unrecognised(f"{name[:60]} in {rel}")
        pkg = (made.symbol or "").rpartition(".")[0]
        if not (m := re.match(r"^(?:@fastify/|fastify-)(.+)$", pkg)):
            raise Unrecognised(f"library {pkg}")
        return m.group(1)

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
            self.hooks.append(Hook(kind or "", given[1], rel, scope, call))
        elif call and name == "register" and given:
            self.plugin(given[0], given[1] if given[1:] else None, rel)
        elif call and name in {"after", "ready"}:
            if any(a.type not in _FN or (params(a) and name == "after") for a in given):
                raise Unrecognised(name)
        elif not call or name not in _PLAIN | _CHAINED:
            self.held.add(name)
            while top.parent and (_f(top.parent, "object") == top or top.parent.type in _WRAPPERS):
                top = top.parent
            if _f(top.parent, "left") == top or top.parent.type in _CHANGES:
                raise Unrecognised(f"{name} is changed")
            use = m.parent if m.parent and _f(m.parent, "object") == m else None
            if name == "jwt" and (not use or _txt(_f(use, "property")) not in _JWT):
                raise Unrecognised("the jwt object")
            return
        if name in {"ready", "listen", "inject"}:
            self.started[scope] = min(self.started.get(scope, m.start_byte), m.start_byte)
        elif call and name not in _PLAIN:
            self.use(call, rel, scope)

    def plugin(self, t: Node, opts: Node | None, rel: str) -> None:
        """``register(t, opts)``: a function of the project, or a library that is on the list."""
        if t.type in _FN:
            self.given(t, 0, rel)
        elif (library := self.library(t, rel)) in LIBRARIES:
            options(opts, LIBRARIES[library])
        else:
            raise Unrecognised(f"library {library}")
