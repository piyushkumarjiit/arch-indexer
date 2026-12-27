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
_ACTS = {"call_expression", "new_expression", "await_expression", "update_expression"}
_ACTS |= {"return_statement", "throw_statement", "yield_expression", "spread_element"}
_LOADS = {"require", "import"}
_SPEC = re.compile(rb"(\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)?['\"]([^'\"\s]+)['\"]")
_LOADERS = {"import_statement", "variable_declarator"}
_IMPORTS = {"import_clause", "import_specifier", "export_specifier", "namespace_import"}
_OTHER_IMPORTS = {"import_require_clause", "export_statement"}
_TYPES = {"type_query", "nested_type_identifier"}
LEVELS = {"trace", "debug", "info", "warn", "error", "fatal"}
# Objects of an instance that Fastify works with itself: only these calls, and no second name.
_CALLED = {"log": LEVELS, "jwt": {"sign", "verify", "decode"}}
_CHANGES = {"update_expression", "unary_expression", "pair_pattern", "array_pattern"}
_NAMED = {"identifier", "shorthand_property_identifier"}
_BOUND = _NAMED | {"shorthand_property_identifier_pattern"}
# Where a name is read, or declared as an import or a parameter.
_READS = _FN | _IMPORTS | _WRAPPERS | _ACTS - {"update_expression"}
_READS |= {"arguments", "array", "pair", "object", "member_expression", "variable_declarator"}
_READS |= {"export_statement", "expression_statement"}
_READS |= {"assignment_expression", "type_query", "binary_expression", "if_statement"}
_IMPORT = re.compile(rb"['\"]fastify['\"]")
# A path written with an escape or as a template: which file it loads is not read.
_ODD_PATH = re.compile(
    rb"\b(?:from|import\s*\(?|require\s*\()\s*['\"][^'\"\n]*\\"
    rb"|\b(?:import|require)\s*\(\s*`[^`$]*`"
)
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
    """What a string says; none when it is written with an escape."""
    return _txt(n) if n and n.type == "string" and b"\\" not in (n.text or b"") else None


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
        up = n.parent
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
        if not fine or declarations > 1 or b"\\" in (n.text or b""):
            return False
    return True


def loads(call: Node | None) -> bool:
    """Whether this is a call of the real ``require``: the file gives that name no value."""
    fn = _f(call, "function")
    names = (n for n in _walk(around(call, set())) if _txt(n) == "require") if call else ()
    uses = {n.parent.type for n in names if n.type != "string"}
    return _txt(fn) == "require" and uses <= {"call_expression", "member_expression"}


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


def plain(n: Node | None) -> bool:
    """Code that calls, leaves and waits for nothing."""
    for c in _walk(n) if n is not None else ():
        if "assignment" in c.type or c.type in _FN | _ACTS:
            return False
    return True


def values(n: Node | None, names: list[str]) -> bool:
    """Plain code that hands on none of ``names`` itself, only what they hold."""
    whole = (c for c in _walk(n) if c.type in _NAMED and _txt(c) in names) if n else ()
    return plain(n) and all(_f(c.parent, "object") == c for c in whole)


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
            if _ODD_PATH.search(src):
                raise Unrecognised(f"import path in {rel}")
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
        sure = stable(call) if call.type == "identifier" else loads(call)
        if value.type != "call_expression" or _f(value, "function") != call or not sure:
            raise Unrecognised("the fastify import")
        options(args(value)[0] if args(value) else None, _ROOT)
        self.use(value, rel, (rel, value.start_byte, 0))

    def given(self, fn: Node, i: int, rel: str) -> None:
        """Follow the instance through parameter ``i`` of a function of the project."""
        scope = (rel, fn.start_byte, i)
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
            if n.type == "identifier" and _txt(n) == "arguments":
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
        folder = r"|^[./]+$|^(?:\.\.?/)*index(?:\.\w+)?$" if re.search(r"(?:^|/)index\.\w+$", rel) else ""
        path = re.compile(rf"(?:^|/){name}(?:/index)?(?:\.\w+)?/?$" + folder)
        found = set()
        for loads, raw in _SPEC.findall(self.text(f)):
            spec = raw.decode(errors="replace")
            if path.search(spec):
                found.add(spec)
            elif loads and spec[0] != ".":  # a library, or a name the project maps to a file
                made = self.names(f"require:{spec}", f)
                if made is None or made.file_path == rel or spec[0] == "#":
                    found.add(spec)
        return found

    def library(self, n: Node, rel: str) -> str:
        """The name of the library that ``n`` is, without the usual prefix."""
        name = _txt(n)
        if loads(n):
            name = f"require:{text((args(n) or [None])[0])}"
        made = self.names(name, rel) if n.type != "identifier" or stable(n) else None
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
            cb = given[1]
            if kind in _LATE and (
                cb.type != "arrow_function"
                or not plain_params(cb)
                or (kind != "onClose" and bool(params(cb)))
                or any(
                    x.type == "this" or (x.type == "identifier" and _txt(x) == "arguments")
                    for x in _walk(cb)
                )
            ):
                raise Unrecognised(f"hook {kind}")
            self.hooks.append(Hook(kind or "", cb, rel, scope, call))
        elif call and name == "register" and given:
            self.plugin(given[0], given[1] if given[1:] else None, rel)
        elif call and name in {"after", "ready"}:
            if any(
                a.type != "arrow_function"
                or not plain_params(a)
                or len(params(a)) > (name == "ready")
                for a in given
            ):
                raise Unrecognised(name)
        elif not call or name not in _PLAIN | _CHAINED:
            self.held.add(name)
            while top.parent and (_f(top.parent, "object") == top or top.parent.type in _WRAPPERS):
                top = top.parent
            if _f(top.parent, "left") == top or top.parent.type in _CHANGES:
                raise Unrecognised(f"{name} is changed")
            use = m.parent if m.parent and _f(m.parent, "object") == m else None
            called = use is not None and _f(use.parent, "function") == use
            if name in _CALLED and not (called and _txt(_f(use, "property")) in _CALLED[name]):
                raise Unrecognised(f"{name} is not only called")
            return
        if name in {"ready", "listen", "inject"}:
            self.started[scope] = min(self.started.get(scope, m.start_byte), m.start_byte)
        elif call and name not in _PLAIN:
            self.use(call, rel, scope)

    def plugin(self, t: Node, opts: Node | None, rel: str) -> None:
        """``register(t, opts)``: a function of the project, or a library that is on the list."""
        if t.type in _FN:
            if opts is not None and opts.type != "object":
                raise Unrecognised("options")
            self.given(t, 0, rel)
        elif (library := self.library(t, rel)) in LIBRARIES:
            options(opts, LIBRARIES[library])
        else:
            raise Unrecognised(f"library {library}")
