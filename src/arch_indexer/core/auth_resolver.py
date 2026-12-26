"""Shared login guard resolver: follow an anonymous caller through a route's guards."""

from __future__ import annotations

import ast
import re
from collections import ChainMap, deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from arch_indexer.core import auth_status as _as
from arch_indexer.core.http_wrappers import _get_ts_parser

MAX_CALL_DEPTH = 4
MAX_PATHS = 256
_LOGIN_ERR = re.compile(r"unauthori[sz]ed|unauthenticated|forbidden|\bauth\w*error", re.I)
_LOGIN_URL = re.compile(r"\b(login|signin|sign-in|auth|sso|oauth)\b", re.I)
_ERROR = re.compile(r"(error|exception|unauthori[sz]ed|forbidden)$", re.I)
_NOT_IDENTITY = re.compile(r"(body|query|params)\b|.*(csrf|xsrf)", re.I)
_IDENTITY = re.compile(
    r"(user|auth|currentUser|account|principal|((session|state)\.(user|userId|auth))|locals\.user"
    r"|headers\.(authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-token))$"
)
_UNREAD_REQ = re.compile(r"^(cookies\.|signedCookies\.|headers\.cookie$|session\.)")
_UNREAD_ROOTS = {"", "cookies", "signedCookies", "session"}
_FN = {"arrow_function", "function_expression", "function_declaration", "method_definition"}
_WRAPPERS = {"parenthesized_expression", "await_expression", "non_null_expression"}
_WRAPPERS |= {"as_expression", "satisfies_expression"}
_SENDS = {"json", "send", "end", "sendStatus", "redirect", "render"}
_SENDS |= {"unauthorized", "forbidden", "badRequest", "notFound"}
_SETTERS = {"set", "setHeader", "header", "type", "cookie", "clearCookie", "append", "vary"}
_SETTERS |= {"status", "code", "removeHeader", "on", "once"}
_LITERALS: dict[str, Any] = {"true": True, "false": False, "null": None, "undefined": ()}
# JavaScript built-ins given a login value: always false, and never empty.
_JS_FALSE = {"Boolean", "Number", "parseInt", "parseFloat", "Array.isArray", "Number.parseInt"}
_JS_FALSE |= {"Number.parseFloat"}
_JS_STR = {"String", "encodeURIComponent", "decodeURIComponent", "encodeURI", "decodeURI"}
_JS_STR |= {"btoa", "escape", "unescape"}
_JS_HELD = {"Object.keys", "Object.values", "Object.entries", "Object.assign"}
_JS_HELD |= {"Array.of", "Array.from"} | _JS_STR
_JS_ROOTS = {"Object", "Array", "JSON", "Number", "Math", "Reflect", "Symbol", "BigInt"}
_JS_ROOTS |= {"Date", "String", "Buffer"}
_COMPARE = {"==", "===", "!=", "!==", "<", "<=", ">", ">=", "instanceof", "in"}
_NAMES = {"req": "req", "request": "req", "ctx": "req", "context": "req", "res": "res"}
_NAMES |= {"reply": "res", "response": "res", "next": "next"}
_UNKNOWN_TRUTH = {"unknown", "unread", "cmp"}
# Class A: a library guard, and the literal option value that lets anonymous callers in.
CLASS_A_LIBRARIES: dict[str, tuple[str, Any] | None] = {
    "express-jwt": ("credentialsRequired", False),
    "express-basic-auth": None,
    "passport.authenticate": None,
    "flask_httpauth": ("optional", True),
}
# Other passport strategies start a login (OAuth) or check the request body (local).
_TOKEN_STRATEGIES = {"jwt", "bearer", "basic"}
# Library middleware that never decides on login.
NON_LOGIN_LIBRARIES = {"cors", "helmet", "compression", "morgan", "body-parser", "cookie-parser"}
NON_LOGIN_LIBRARIES |= {"express.json", "express.urlencoded", "express.static", "express.raw"}


@dataclass(frozen=True)
class FrameworkSemantics:
    """Whether a guard that ends without calling ``next()`` lets the request through."""

    fallthrough_reaches_handler: bool = False


EXPRESS_SEMANTICS = FrameworkSemantics()
FASTIFY_HOOK_SEMANTICS = FrameworkSemantics(fallthrough_reaches_handler=True)


@dataclass(frozen=True)
class GuardRef:
    """A guard as the plugin found it. ``in_handler``: the handler returns what it returns."""

    name: str
    file_path: str
    call_text: str | None = None
    in_handler: bool = False
    symbol: str | None = None


@dataclass(frozen=True)
class ResolvedTarget:
    """What the caller's name-resolution callback found: a ``library`` or a ``function``."""

    kind: str
    library_name: str | None = None
    file_path: str | None = None
    source: str | bytes | None = None
    symbol: str | None = None
    options: dict[str, Any] | None = None


NameResolver = Callable[[str, str], ResolvedTarget | None]


@dataclass(frozen=True)
class AuthResolutionResult:
    """Login status of a route's guards combined."""

    status: str
    reason: str | None = None
    auth_symbols: list[str] = field(default_factory=list)
    files_read: list[str] = field(default_factory=list)


@dataclass
class _ResolveContext:
    resolve_name: NameResolver
    framework: FrameworkSemantics
    files_read: list[str] = field(default_factory=list)


@dataclass
class Val:
    kind: str  # unknown unread lit id cmp truthy falsy obj fn function req res next resp err
    data: Any = None


UNKNOWN = Val("unknown")
UNREAD = Val("unread")
ID = Val("id")
CMP = Val("cmp")
# ``ID`` is an ``undefined`` login value. ``FOUND`` is what a lookup with one returned: null,
# undefined or empty. ``("lit", x)`` is a login value known to be ``x``. ``("held", n)`` is an
# object or string that exists, with ``n`` items, although the login value inside it does not.
FOUND = Val("id", "found")
UNDEF = Val("lit", ())


class _Exit(Exception):
    pass


def _f(n: Node | None, k: str) -> Node | None:
    return n.child_by_field_name(k) if n else None


def _txt(n: Node | None) -> str:
    return (n.text or b"").decode("utf-8", "replace").strip("\"'`").replace("?.", ".") if n else ""


def _held(v: Val) -> bool:
    return v.kind == "id" and isinstance(v.data, tuple) and v.data[0] == "held"


def _opt_chain(n: Node | None) -> bool:
    while n is not None:
        if any(c.type == "optional_chain" for c in n.children):
            return True
        n = (
            _f(n, "object")
            if n.type in {"member_expression", "subscript_expression"}
            else _f(n, "function")
            if n.type == "call_expression"
            else None
        )
    return False


def _kids(n: Node | None) -> list[Node]:
    return [c for c in n.named_children if c.type != "comment"] if n else []


def _walk(root: Node) -> Iterator[Node]:
    todo = deque([root])
    while todo:
        n = todo.popleft()
        yield n
        todo.extend(n.named_children)


def _find_decl(root: Node, sym: str) -> Node | None:
    obj, _, mem = sym.rpartition(".")
    for n in _kids(root) if sym == "default" else ():
        if n.type == "export_statement" and any(c.type == "default" for c in n.children):
            return _f(n, "value") or _f(n, "declaration")
        a = (_kids(n) or [None])[0]
        if a and a.type == "assignment_expression" and _txt(_f(a, "left")) == "module.exports":
            return _f(a, "right")
    for n in _walk(root):
        if n.type == "assignment_expression" and _txt(_f(n, "left")) in {sym, f"exports.{sym}"}:
            return _f(n, "right")
        if n.type in _FN | {"variable_declarator", "class_declaration"}:
            name = _txt(_f(n, "name"))
            value = n if n.type in _FN else _f(n, "value") or _f(n, "body")
            if name == sym:
                return value
            for c in _kids(value) if obj and name == obj else ():
                if _txt(_f(c, "key") or _f(c, "name")) == mem:
                    return _f(c, "value") or c
    return None


class TypeScriptReader:
    """Runs a guard once per mix of unknown answers: path outcomes, and is identity read."""

    def analyze_function(
        self, target: ResolvedTarget, guard: GuardRef, ctx: _ResolveContext, depth: int
    ) -> tuple[list[str], bool]:
        self.ctx = ctx
        self.fp = guard.file_path
        self.decls: dict[tuple[str, str], Node | None] = {}
        self.reads_identity = False
        self.opaque: set[tuple[str, str]] = set()
        self.plan: list[bool] = []
        outs: set[str] = set()
        cmp_outs: dict[tuple[bool, ...], set[str]] = {}
        for _ in range(MAX_PATHS):
            self.env: ChainMap[str, Val] = ChainMap()
            self.fn_scope = self.env.maps[0]
            self.stack = [("", "")] * depth
            self.pos = self.in_try = 0
            self.code = self.sent = None
            self.seen: set[str] = set()
            self.cmp_prefixes: list[tuple[bool, ...]] = []
            if (out := self.one_path(target, guard)) == "unresolved":
                return ["unresolved"], self.reads_identity
            outs.add(out)
            for prefix in self.cmp_prefixes:
                cmp_outs.setdefault(prefix, set()).add(out)
            while self.plan and not self.plan[-1]:
                self.plan.pop()
            if not self.plan:
                res = ["unresolved"] if any(len(v) > 1 for v in cmp_outs.values()) else sorted(outs)
                if self.opaque and not self.reads_identity:
                    res = ["unresolved"]
                return res, self.reads_identity
            self.plan[-1] = False
        return ["unresolved"], self.reads_identity

    def choose(self) -> bool:
        if self.pos == len(self.plan):
            self.plan.append(True)
        self.pos += 1
        return self.plan[self.pos - 1]

    def _choose_kind(self, kind: str) -> bool:
        self.seen.add(kind)
        if kind == "cmp":
            self.cmp_prefixes.append(tuple(self.plan[: self.pos]))
        return self.choose()

    def test(self, v: Val) -> bool:
        kind = "unread" if v.kind == "req" and v.data and v.data in _UNREAD_ROOTS else v.kind
        if kind in _UNKNOWN_TRUTH or (v.kind in {"req", "res"} and v.data):
            return self._choose_kind(kind)
        self.seen.add(kind)
        if v.kind == "id":
            return _held(v)
        return bool(v.data) if v.kind == "lit" else v.kind != "falsy"

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        own = [Val(p, "") for p in ("req", "res", "next")]
        text = guard.call_text
        try:
            args = own
            if text:
                root = _get_ts_parser("a.ts").parse(text.encode()).root_node
                call = next((n for n in _walk(root) if n.type == "call_expression"), None)
                args = self.args(_f(call, "arguments"))
            got = self.invoke(Val(target.kind, target), args, bool(guard.in_handler and text))
            if text and not guard.in_handler:
                got = self.invoke(got, own)
            if self.sent:
                return self.sent
            if guard.in_handler and got.kind == "obj":
                hs = [self.invoke(v, []) if v.kind == "fn" else v for v in got.data.values()]
                rs = [v for v in hs if v.kind == "resp"]
                got = next((v for w in (True, False, None) for v in rs if v.data is w), UNDEF)
            if got.kind == "resp":
                return "continue" if got.data is None else self.refuse(got.data)
            reaches = guard.in_handler or self.ctx.framework.fallthrough_reaches_handler
            return "continue" if reaches else "stopped_non_auth"
        except _Exit as left:
            how, val = left.args
            if how == "unresolved":
                return "unresolved"
            return "continue" if how == "handler" else self.refuse(val.kind == "err" and val.data)

    def args(self, n: Node | None) -> list[Val]:
        kids = _kids(n)
        if any(a.type == "spread_element" for a in kids):
            raise _Exit("unresolved", UNDEF)
        return [self.ev(a) for a in kids]

    def refuse(self, login: bool) -> str:
        asked = self.seen & {"id", "cmp"}
        if login and "unread" in self.seen and not asked:
            raise _Exit("unresolved", UNDEF)
        return "refused_auth" if login and asked else "stopped_non_auth"

    def _block(self, nodes: list[Node], param: Node | None = None, val: Val = UNDEF) -> None:
        self.env = self.env.new_child()
        try:
            if param:
                self.bind(param, val, self.env.maps[0])
            for c in nodes:
                self.stmt(c)
        finally:
            self.env = self.env.parents

    def stmt(self, n: Node | None) -> None:
        t = n.type if n else "comment"
        if t in {"statement_block", "else_clause"}:
            self._block(_kids(n))
        elif t == "expression_statement":
            self.ev(_kids(n)[0])
        elif t in {"return_statement", "throw_statement"}:
            raise _Exit(t.split("_")[0], self.ev(_kids(n)[0]) if _kids(n) else UNDEF)
        elif t == "if_statement":
            taken = self.test(self.ev(_f(n, "condition")))
            self.stmt(_f(n, "consequence" if taken else "alternative"))
        elif t in {"lexical_declaration", "variable_declaration"}:
            dest = self.env.maps[0] if t == "lexical_declaration" else self.fn_scope
            for d in _kids(n):
                self.bind(_f(d, "name"), self.ev(_f(d, "value")), dest)
        elif t in _FN:
            self.env[_txt(_f(n, "name"))] = Val("fn", (n, self.env, self.fp))
        elif t == "try_statement":
            if (handler := _f(n, "handler")) is None or _f(n, "finalizer"):
                raise _Exit("unresolved", UNDEF)
            self.in_try += 1
            try:
                return self.stmt(_f(n, "body"))
            except _Exit as left:
                if left.args[0] != "throw":
                    raise
                caught = left.args[1]
            finally:
                self.in_try -= 1
            self._block(_kids(_f(handler, "body")), _f(handler, "parameter"), caught)
        elif t not in {"comment", "empty_statement", "type_alias_declaration"}:
            raise _Exit("unresolved", UNDEF)

    def _key(self, n: Node | None) -> str | None:
        if n and n.type == "member_expression":
            return _txt(_f(n, "property"))
        if n and n.type in {"subscript_expression", "computed_property_name"}:
            v = self.ev(_f(n, "index") or (_kids(n) or [None])[0])
            return str(v.data) if v.kind == "lit" and v.data not in (None, ()) else None
        return _txt(n) if n else None

    def bind(self, pat: Node | None, v: Val, dest: dict[str, Val] | None = None) -> None:
        t = pat.type if pat else ""
        if t in {"identifier", "shorthand_property_identifier_pattern"}:
            name = _txt(pat)
            if dest is None:
                dest = next((m for m in self.env.maps if name in m), self.env.maps[0])
            dest[name] = v
        elif t in {"assignment_pattern", "object_assignment_pattern"}:
            if v == UNDEF or (v.kind == "id" and v.data in (None, ("lit", ()))):
                self.test(v)
                v = self.ev(_f(pat, "right"))
            elif v == FOUND:
                v = CMP
            self.bind(_f(pat, "left"), v, dest)
        elif t == "object_pattern":
            for c in _kids(pat):
                key = _f(c, "key") or _f(c, "left") or c
                part = v if c.type == "rest_pattern" else self.member(v, _txt(key))
                self.bind(_f(c, "value") or c, part, dest)
        elif t == "array_pattern":
            elem = (
                CMP
                if (_held(v) and v.data[1] is None) or v == CMP
                else FOUND
                if v.kind == "id"
                else UNKNOWN
            )
            for c in _kids(pat):
                self.bind(c, v if c.type == "rest_pattern" else elem, dest)
        elif t == "rest_pattern":
            rest = Val("id", ("held", None)) if v.kind == "id" else Val("truthy")
            for c in _kids(pat):
                self.bind(c, rest, dest)
        elif t in {"member_expression", "subscript_expression"}:
            base = self.ev(_f(pat, "object"))
            key = self._key(pat) or "?"
            if base.kind == "res" and not base.data and key == "statusCode":
                self.code = v.data
            elif base.kind in {"req", "res"}:
                norm = key.lower() if base.data == "headers" else key
                self.env.maps[-1][f"{base.kind}:{base.data}.{norm}"] = v
            elif base.kind == "obj":
                self.bind(_f(pat, "object"), Val("obj", {**base.data, key: v}))
        else:
            raise _Exit("unresolved", UNDEF)

    def member(self, v: Val, key: str) -> Val:
        if v.kind == "id":
            if key == "length":
                self.seen.add("id")
                size = v.data[1] if _held(v) else 0
                return CMP if size is None else Val("lit", size)
            if _held(v) and v.data[1] is None:
                return CMP
            if _held(v) and key == "0" and v.data[1]:
                return Val("id", ("lit", ""))
            return ID if v == ID or (_held(v) and key.isdigit()) else FOUND
        if v.kind == "unread":
            return UNKNOWN if _NOT_IDENTITY.match(key) else UNREAD
        if v in (UNDEF, Val("lit", None)):
            return UNDEF
        if v.kind == "obj":
            return v.data.get(key, UNKNOWN if "..." in v.data else UNDEF)
        if v.kind in {"req", "res"}:
            norm = key.lower() if v.data == "headers" else key
            if (known := self.env.get(f"{v.kind}:{v.data}.{norm}")) is not None:
                return known
            path = f"{v.data}.{norm}".lstrip(".")
            if _NOT_IDENTITY.match(path):
                return UNKNOWN
            if _IDENTITY.match(path):
                self.reads_identity = True
                return ID
            return UNREAD if v.kind == "req" and _UNREAD_REQ.match(path) else Val(v.kind, path)
        code = {"UNAUTHORIZED": 401, "FORBIDDEN": 403}.get(key)
        return Val("lit", code) if code else UNKNOWN

    def ev(self, n: Node | None) -> Val:
        t = n.type if n else "undefined"
        if t in _WRAPPERS:
            v = self.ev(_kids(n)[0])
            if t != "await_expression" or v.kind != "promise":
                return v
            if v.data[0]:
                return v.data[1]
            raise _Exit("throw", v.data[1])
        if t in {"identifier", "shorthand_property_identifier"}:
            return self.env.get(k := _txt(n), Val(_NAMES[k], "") if k in _NAMES else UNKNOWN)
        if t in _LITERALS:
            return Val("lit", _LITERALS[t])
        if t == "number" and _txt(n).isdigit():
            return Val("lit", int(_txt(n)))
        if t == "string" or (t == "template_string" and not _kids(n)):
            return Val("lit", (n.text or b"").decode("utf-8", "replace")[1:-1] if n else "")
        if t in _FN:
            return Val("fn", (n, self.env, self.fp))
        if t == "object":
            props: dict[str, Val] = {}
            for c in _kids(n):
                if c.type == "spread_element":
                    sp = self.ev(_kids(c)[0])
                    if sp.kind == "obj" and "..." not in sp.data:
                        props.update(sp.data)
                    else:
                        props = dict(sp.data) if sp.kind == "obj" else {"...": UNKNOWN}
                else:
                    val = self.ev(_f(c, "value") or c)
                    key = self._key(_f(c, "key") or _f(c, "name") or c)
                    props = {"...": UNKNOWN} if key is None else {**props, key: val}
            return Val("obj", props)
        if t in {"member_expression", "subscript_expression"}:
            base, key = self.ev(_f(n, "object")), self._key(n) or "?"
            if _opt_chain(n):
                if base.kind == "id" and base.data in (None, ("lit", None), ("lit", ())):
                    return ID  # optional chaining on a missing value yields undefined
                if base == FOUND:
                    return CMP
            return self.member(base, key)
        if t == "unary_expression" and _txt(_f(n, "operator")) == "!":
            v = self.ev(_f(n, "argument"))
            return v if v.kind in {"cmp", "unread"} else Val("lit", not self.test(v))
        if t == "ternary_expression":
            taken = self.test(self.ev(_f(n, "condition")))
            return self.ev(_f(n, "consequence" if taken else "alternative"))
        if t == "binary_expression":
            return self.binary(n, _txt(_f(n, "operator")))
        if t in {"assignment_expression", "augmented_assignment_expression", "update_expression"}:
            lhs = _f(n, "left") or _f(n, "argument")
            rhs = self.ev(_f(n, "right")) if _f(n, "right") else UNKNOWN
            if t != "assignment_expression":
                self.ev(lhs)
                rhs = UNKNOWN
            self.bind(lhs, rhs)
            return rhs
        if t == "call_expression":
            return self.call(n)
        if t == "new_expression" and _txt(_f(n, "constructor")) == "Promise":
            p_args = self.args(_f(n, "arguments"))
            if not p_args:
                raise _Exit("unresolved", UNDEF)
            return self.promise(p_args[0])
        if t == "new_expression":
            return self.unread(_txt(_f(n, "constructor")), "new", self.args(_f(n, "arguments")))
        parts = [self.ev(c) for c in _kids(n) if "type" not in c.type]
        has_id = any(p.kind in {"id", "cmp"} for p in parts)
        return CMP if has_id else Val("truthy") if t == "array" else UNKNOWN

    def binary(self, n: Node, op: str) -> Val:
        a = self.ev(_f(n, "left"))
        if op in {"&&", "||", "??"}:
            if op == "??":
                if a == FOUND:
                    return CMP
                if a.kind in _UNKNOWN_TRUTH or (a.kind in {"req", "res"} and a.data):
                    return a if self._choose_kind(a.kind) else self.ev(_f(n, "right"))
                kept = _held(a) or a.data == ("lit", "")
                if a not in (UNDEF, Val("lit", None)) and (a.kind != "id" or kept):
                    return a
                self.seen |= {"id"} & {a.kind}
            else:
                taken = self.test(a)
                if taken is not (op == "&&"):
                    return Val("truthy" if taken else "falsy") if a.kind in _UNKNOWN_TRUTH else a
            b = self.ev(_f(n, "right"))
            empty = b.kind == "lit" and b.data in (None, (), "")
            return Val("id", ("lit", b.data)) if a.kind == "id" and empty else b
        b = self.ev(_f(n, "right"))
        if op not in _COMPARE:
            return UNKNOWN
        self.seen |= {"id"} & {a.kind, b.kind}
        if "cmp" in {a.kind, b.kind}:
            return CMP
        same = op[0] == "="
        if "id" in {a.kind, b.kind}:
            who, other = (a, b) if a.kind == "id" else (b, a)
            if other.kind != "lit" or other.data not in (None, (), "") or op[0] not in "=!":
                return CMP
            if _held(who):
                # ``[undefined] == ""`` is true: a loose comparison joins the array.
                return CMP if len(op) == 2 and other.data == "" else Val("lit", not same)
            value = who.data[1] if isinstance(who.data, tuple) else ()
            alike = value == other.data or (len(op) == 2 and "" not in (value, other.data))
            return Val("lit", same) if who == FOUND or alike else CMP
        if a.kind == b.kind == "lit":
            x = None if a.data == () and len(op) == 2 else a.data
            y = None if b.data == () and len(op) == 2 else b.data
            if op[0] in "=!":
                return Val("lit", (type(x) is type(y) and x == y) is same)
            if type(x) is int and type(y) is int and op[0] in "<>":
                return Val("lit", (x < y if op[0] == "<" else x > y) or (op[1:] == "=" and x == y))
        return UNREAD if "unread" in {a.kind, b.kind} else UNKNOWN

    def call(self, n: Node) -> Val:
        fn = _f(n, "function")
        name = _txt(fn)
        root, _, prop = name.partition(".")
        obj = target = None
        if root not in self.env and root not in _NAMES and re.fullmatch(r"[\w$.]+", name):
            target = self.ctx.resolve_name(name, self.fp)
        if target:
            if target.file_path:
                self.ctx.files_read.append(target.file_path)
            if target.kind == "function":
                target = replace(target, symbol=target.symbol or name)
            callee = Val(target.kind, target)
        elif prop and fn is not None and fn.type == "member_expression":
            obj = self.ev(_f(fn, "object"))
            prop = _txt(_f(fn, "property"))
            callee = obj.data.get(prop, UNKNOWN) if obj.kind == "obj" else UNKNOWN
        else:
            callee = self.ev(fn)
        args = self.args(_f(n, "arguments"))
        if obj and _opt_chain(fn):
            if obj.kind == "id" and obj.data in (None, ("lit", None), ("lit", ())):
                self.seen.add("id")
                return ID
            if obj == FOUND:
                return CMP
        if obj and obj.kind == "res" and not obj.data:
            if prop in {"status", "code", "sendStatus"}:
                self.code = args[0].data if args else None
            if prop in _SENDS:
                is_login = any(a.kind == "lit" and _LOGIN_URL.search(str(a.data)) for a in args)
                login = prop in {"unauthorized", "forbidden"} or self.code in (401, 403)
                self.sent = self.refuse(is_login if prop == "redirect" else login)
            elif prop not in _SETTERS:
                raise _Exit("unresolved", UNDEF)
            return Val("res", "")
        if obj and obj.kind == "req" and obj.data in {"", "headers"} and prop in {"get", "header"}:
            hdr = str(args[0].data) if args and args[0].kind == "lit" else "?"
            return self.member(Val("req", "headers"), hdr)
        if obj and obj.kind == "promise" and prop in {"then", "catch"} and len(args) == 1:
            hit = obj.data[0] == (prop == "then")
            return self.settle(args[0], [obj.data[1]]) if hit else obj
        if callee.kind == "unknown":
            return self.unread(name, prop, args, obj)
        if callee.kind != "function" or {a.kind for a in args} - {"lit", "unknown"}:
            return self.invoke(callee, args)
        if (self.fp, name) in self.opaque:
            return UNKNOWN
        start = self.pos
        saved = (
            self.env,
            self.fn_scope,
            self.fp,
            self.stack[:],
            set(self.seen),
            len(self.cmp_prefixes),
        )
        try:
            return self.invoke(callee, args)
        except _Exit as left:
            if left.args[0] != "unresolved":
                raise
            # A settings lookup we cannot read: its value is unknown, the guard is not.
            self.opaque.add((self.fp, name))
            del self.plan[start:]
            self.pos = start
            self.env, self.fn_scope, self.fp, self.stack, self.seen, cmp_len = saved
            del self.cmp_prefixes[cmp_len:]
            return UNKNOWN

    def library(self, lib: str, args: list[Val]) -> Val:
        """Configure a library guard: ``jwt({...})``, ``passport.authenticate('jwt', cb)``."""
        if lib == "passport.authenticate":
            names = args[0].data if args and args[0].kind == "lit" else None
            if names not in _TOKEN_STRATEGIES:
                raise _Exit("unresolved", UNDEF)
            if args[-1].kind == "fn":
                return Val("guard", args[-1])
            if any(a.kind != "obj" for a in args[1:]):
                raise _Exit("unresolved", UNDEF)
            args = []
        if lib in CLASS_A_LIBRARIES and any(a.kind != "obj" for a in args):
            raise _Exit("unresolved", UNDEF)
        opts = (
            {k: v.data if v.kind == "lit" else v for a in args for k, v in a.data.items()}
            if (lib in CLASS_A_LIBRARIES)
            else {}
        )
        key = (CLASS_A_LIBRARIES.get(lib) or ("",))[0]
        opts = {k: v for k, v in opts.items() if k in {key, "..."}}
        if (out := _library_outcome(lib, opts)) == "unresolved":
            raise _Exit("unresolved", UNDEF)
        return Val("guard", out)

    def settle(self, fn: Val, args: list[Val]) -> Val:
        """Run a promise callback and keep what it settles to."""
        try:
            got = self.invoke(fn, args)
        except _Exit as left:
            if left.args[0] != "throw":
                raise
            return Val("promise", (False, left.args[1]))
        return got if got.kind == "promise" else Val("promise", (True, got))

    def promise(self, executor: Val) -> Val:
        cell: list[tuple[bool, Val]] = []
        got = self.settle(executor, [Val("settle", (cell, True)), Val("settle", (cell, False))])
        if not got.data[0]:
            cell.append(got.data)
        if not cell:
            raise _Exit("unresolved", UNDEF)
        return Val("promise", cell[0])

    def _decl(self, fp: str, sym: str, raw: bytes) -> Node | None:
        return _find_decl(_get_ts_parser(fp).parse(raw).root_node, sym)

    def invoke(self, fn: Val, args: list[Val], promote: bool = False) -> Val:
        if fn.kind == "settle":
            fn.data[0].append((fn.data[1], args[0] if args else UNDEF))
            return UNDEF
        if fn.kind == "library":
            return self.library(fn.data.library_name or "", args)
        if fn.kind == "guard" and [a.kind for a in args] == ["req", "res", "next"]:
            if fn.data == "ignored":
                return self.invoke(args[2], [])
            self.reads_identity = True
            self.seen.add("id")
            if isinstance(fn.data, Val):
                return self.invoke(fn.data, [Val("lit", None), ID, UNKNOWN])
            if fn.data == "continue":
                return self.invoke(args[2], [])
            self.sent = self.refuse(True)
            return UNDEF
        if fn.kind == "next":
            if not self.test(args[0] if args else UNDEF):
                raise _Exit("handler", UNDEF)
            self.sent = self.refuse(args[0].kind == "err" and args[0].data)
            return UNDEF
        if fn.kind == "fn":
            return self.run(fn.data, args, promote)
        if fn.kind != "function":
            raise _Exit("unresolved", UNDEF)
        fp = fn.data.file_path or self.fp
        sym = fn.data.symbol or ""
        self.ctx.files_read.append(fp)
        if (fp, sym) in self.stack or len(self.stack) > MAX_CALL_DEPTH:
            raise _Exit("unresolved", UNDEF)
        if (fp, sym) not in self.decls:
            src = fn.data.source or (Path(fp).read_bytes() if Path(fp).is_file() else b"")
            raw = src.encode() if isinstance(src, str) else src
            self.decls[fp, sym] = self._decl(fp, sym, raw)
        if (node := self.decls[fp, sym]) is None:
            raise _Exit("unresolved", UNDEF)
        if node.type == "identifier" and (target := self.ctx.resolve_name(_txt(node), fp)):
            self.stack.append((fp, sym))
            try:
                nxt = replace(target, symbol=target.symbol or _txt(node))
                return self.invoke(Val(target.kind, nxt), args, promote)
            finally:
                self.stack.pop()
        saved = (self.env, self.fp)
        self.stack.append((fp, sym))
        self.env = ChainMap({}, self.env.maps[-1])
        self.fp = fp
        try:
            return self.invoke(self.ev(node), args, promote)
        finally:
            self.stack.pop()
            self.env, self.fp = saved

    def run(self, fn_data: Any, args: list[Val], promote: bool = False) -> Val:
        fn, scope, fp = fn_data
        saved = (self.env, self.fn_scope, self.fp)
        self.env = scope.new_child()
        self.fn_scope = self.env.maps[0]
        self.fp = fp
        try:
            ps = _kids(p) if (p := _f(fn, "parameters")) else [_f(fn, "parameter")]
            for i, p in enumerate(ps):
                pat = _f(p, "pattern") or p
                if pat is not None and pat.type == "rest_pattern":
                    if any(a.kind != "lit" for a in args[i:]):
                        raise _Exit("unresolved", UNDEF)
                    self.bind(pat, UNKNOWN, self.fn_scope)
                    break
                val = args[i] if i < len(args) else UNDEF
                if val == UNDEF and (default := _f(p, "value")):
                    val = self.ev(default)
                if promote and val.kind == "unknown" and pat and pat.type == "identifier":
                    val = Val(_NAMES[_txt(pat)], "") if _txt(pat) in _NAMES else val
                self.bind(pat, val, self.fn_scope)
            if (body := _f(fn, "body")) is None or body.type != "statement_block":
                return self.ev(body)
            self.stmt(body)
            return UNDEF
        except _Exit as left:
            if left.args[0] != "return":
                raise
            return left.args[1]
        finally:
            self.env, self.fn_scope, self.fp = saved

    def unread(self, name: str, prop: str, args: list[Val], obj: Val | None = None) -> Val:
        lits = [a.data for a in args if a.kind == "lit"]
        opts = [kv for a in args if a.kind == "obj" for kv in a.data.items()]
        codes = {v.data for k, v in opts if k in {"status", "statusCode"} and v.kind == "lit"}
        if name.split(".")[0] in {"Response", "NextResponse"}:
            is_login = any(_LOGIN_URL.search(str(x)) for x in lits)
            login = is_login if prop == "redirect" else bool(codes & {401, 403})
            return Val("resp", None if prop == "next" else login)
        codes.update(x for x in lits if type(x) is int)
        if _ERROR.search(name) and (prop == "new" or codes):
            text = " ".join([name, *map(str, lits)])
            return Val("err", bool(codes & {401, 403} or _LOGIN_ERR.search(text)))
        if name == "URL" and args:
            return args[0]
        if name.split(".")[-1] == "abort" and codes:
            raise _Exit("throw", Val("err", bool(codes & {401, 403})))
        vals: list[Val] = []
        pending = deque([obj, *args] if obj else args)
        while pending:
            v = pending.popleft()
            vals.append(v)
            if v.kind == "obj":
                pending.extend(v.data.values())
        kinds = {v.kind for v in vals}
        if name.startswith("Promise.") or kinds & {"res", "next", "fn"}:
            raise _Exit("unresolved", UNDEF)
        u = "unread" in kinds or any(v.kind == "req" and v.data in _UNREAD_ROOTS for v in vals)
        out = FOUND if "id" in kinds else UNREAD if u else UNKNOWN
        if out is not UNKNOWN and self.in_try and self.choose():
            self.seen.add(out.kind)
            raise _Exit("throw", Val("err", False))
        return self.built_in(name, prop, args, obj) if out is FOUND else out

    def built_in(self, name: str, prop: str, args: list[Val], obj: Val | None = None) -> Val:
        """What a call given a login value returns; only an unknown lookup finds nothing."""
        if prop == "new":
            return Val("id", ("held", None))
        root = name.split(".")[0]
        first = obj if obj is not None and root not in _JS_ROOTS else (args[0] if args else UNKNOWN)
        if obj is not None and _held(obj):
            return CMP
        if obj is not None and root not in _JS_ROOTS and obj.kind != "id":
            return CMP
        if (
            name in _JS_FALSE
            and first.kind == "id"
            and not _held(first)
            and not (name == "Array.isArray" and first == FOUND)
        ):
            self.seen.add("id")
            return Val("falsy")
        if name in _JS_STR:
            if first.data == ("lit", "") or first == Val("lit", ""):
                return first
            if (
                first == FOUND
                or first.kind in _UNKNOWN_TRUTH
                or (first.kind in {"req", "res"} and first.data)
            ):
                return CMP
            return Val("id", ("held", None))
        if first.data == ("lit", "") and prop in {"trim", "toLowerCase", "toString"}:
            return first
        if first.data == ("lit", "") and prop == "split":
            sep = args[0].data if args else ()
            return Val("id", ("held", 1 if sep and isinstance(sep, str) else None))
        if name in _JS_HELD or (name == "JSON.stringify" and first.kind == "obj"):
            return Val("id", ("held", None))
        if first.kind in _UNKNOWN_TRUTH:
            return CMP
        if prop == "concat" or name in _JS_FALSE or name in {"isNaN", "isFinite"}:
            return CMP
        if root in _JS_ROOTS:
            return CMP
        return FOUND


# Session keys that name the signed-in account, or say that someone signed in.
_PY_SESSION = re.compile(
    r"session\.(id|user_id|_auth_user_id|user|username|userid|logged_in|loggedin"
    r"|authenticated|is_admin|admin|admin_logged_in)$",
    re.I,
)
_PY_IDENTITY = re.compile(
    rf"(user|authorization|META\.HTTP_(AUTHORIZATION|X_API_KEY)|{_PY_SESSION.pattern})$", re.I
)
# Values that hold the anonymous caller's request, by the import that provides them.
_PY_GLOBALS = {"flask.request": Val("req", ""), "flask.session": Val("req", "session")}
USER = Val("id", "user")
_PY_ANONYMOUS = {"is_authenticated": False, "is_anonymous": True, "is_active": False}
_PY_ANONYMOUS |= {"is_staff": False, "is_superuser": False}
_PY_GLOBALS |= {"flask.g": Val("req", "g"), "flask_login.current_user": USER}
_PY_LOGIN_ERRORS = {"HttpResponseForbidden", "PermissionDenied", "Unauthorized", "Forbidden"}
_PY_OTHER_ERRORS = {"HttpResponseBadRequest", "HttpResponseNotFound", "HttpResponseNotAllowed"}
_PY_RESPONSES = {"HttpResponse", "JsonResponse", "Response", "make_response", "jsonify"}
_PY_REDIRECTS = {"redirect", "HttpResponseRedirect"}
_PY_NO_OPS = {"comment", "pass_statement", "import_statement", "import_from_statement"}
_PY_UNREADABLE = {"augmented_assignment", "named_expression", "yield", "list_splat"}
# Calls that may change who the caller is.
_PY_SIGN_INS = {"login", "login_user", "authenticate", "setdefault", "update"}
_PY_LITERALS: dict[str, Any] = {"true": True, "false": False, "none": None}


def _py_import_binds(node: Node, sym: str) -> bool:
    """Return whether a Python import statement binds ``sym`` locally."""
    if node.type == "import_statement":
        for c in node.children:
            if c.type == "dotted_name" and _txt(c).split(".", 1)[0] == sym:
                return True
            if c.type == "aliased_import":
                a = _f(c, "alias") or _f(c, "name")
                if a and _txt(a).split(".", 1)[0] == sym:
                    return True
        return False
    mod = _f(node, "module_name")
    for c in node.children:
        if c.type == "dotted_name" and c != mod and _txt(c) == sym:
            return True
        if c.type == "aliased_import":
            a = _f(c, "alias") or _f(c, "name")
            if a and _txt(a) == sym:
                return True
    return False


def _find_py_decl(root: Node, sym: str) -> Node | None:
    """The one unconditional top-level definition of ``sym``; None when bound twice or nested."""
    found: list[Node | None] = []
    for n in _kids(root):
        if n.type in {"function_definition", "class_definition"}:
            if _txt(_f(n, "name")) == sym:
                found.append(n)
        elif n.type == "decorated_definition":
            defn = _f(n, "definition")
            if defn and _txt(_f(defn, "name")) == sym:
                found.append(None)
        elif n.type == "expression_statement":
            for c in _kids(n):
                if c.type == "assignment" and _txt(_f(c, "left")) == sym:
                    found.append(_f(c, "right"))
        elif n.type in {"import_statement", "import_from_statement"}:
            if _py_import_binds(n, sym):
                found.append(None)
        else:
            for sub in _walk(n):
                if (
                    (
                        sub.type in {"function_definition", "class_definition"}
                        and _txt(_f(sub, "name")) == sym
                    )
                    or (sub.type == "assignment" and _txt(_f(sub, "left")) == sym)
                    or (
                        sub.type in {"import_statement", "import_from_statement"}
                        and _py_import_binds(sub, sym)
                    )
                ):
                    return None
    return found[0] if len(found) == 1 else None


class PythonReader(TypeScriptReader):
    """Runs a Python decorator, then the wrapper it returns, for an anonymous caller."""

    def __init__(self, visitor_keys: Callable[[], set[str]] = set) -> None:
        self.trees: dict[str, Node] = {}
        self.hook_keys: set[str] | None = None
        self.visitor_keys = visitor_keys  # session keys a request hook gives every visitor

    def _decl(self, fp: str, sym: str, raw: bytes) -> Node | None:
        if fp not in self.trees:
            self.trees[fp] = Parser(Language(tspython.language())).parse(raw).root_node
        return _find_py_decl(self.trees[fp], sym)

    def hook_writes(self, target: ResolvedTarget, module: str, resolve: NameResolver) -> set[str]:
        """Session keys a request hook may set for an anonymous caller; ``*`` when unreadable."""
        self.hook_keys = set()
        ctx = _ResolveContext(resolve, EXPRESS_SEMANTICS)
        outs, _ = self.analyze_function(target, GuardRef(target.symbol or "", module), ctx, 0)
        keys, self.hook_keys = self.hook_keys, None
        return {"*"} if "unresolved" in outs else keys

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        if self.hook_keys is not None:
            try:
                fp = target.file_path or guard.file_path
                raw = target.source or b""
                if fp not in self.trees:
                    self.trees[fp] = Parser(Language(tspython.language())).parse(raw).root_node
                matches = [
                    n
                    for n in _walk(self.trees[fp])
                    if n.type == "function_definition" and _txt(_f(n, "name")) == target.symbol
                ]
                if len(matches) != 1:
                    return "unresolved"
                self.invoke(Val("fn", (matches[0], self.env, fp)), [])
            except _Exit as left:
                if left.args[0] == "unresolved":
                    return "unresolved"
            self.hook_keys.update(k[12:] for k in self.env.maps[-1] if k.startswith("req:session."))
            return "continue"
        try:
            got, args = Val(target.kind, target), []
            if guard.call_text:
                root = Parser(Language(tspython.language())).parse(guard.call_text.encode())
                stmts = _kids(root.root_node)
                exprs = (
                    _kids(stmts[0])
                    if len(stmts) == 1 and stmts[0].type == "expression_statement"
                    else []
                )
                expr = exprs[0] if len(exprs) == 1 else None
                if (
                    expr is None
                    or expr.type != "call"
                    or re.sub(r"\s+", "", _txt(_f(expr, "function"))) != guard.name
                ):
                    raise _Exit("unresolved", UNDEF)
                args = self.args(_f(expr, "arguments"))
            if target.kind == "library":
                if any(a.kind != "kw" for a in args):
                    raise _Exit("unresolved", UNDEF)
                opts = args[-1].data if args else {}
                self.reads_identity = True
                return self.library(target.library_name or "", [Val("obj", opts)]).data
            if guard.call_text:
                got = self.invoke(got, args)
            got = self.invoke(self.invoke(got, [Val("next")]), [])
            return self.refuse(got.data) if got.kind == "resp" else "stopped_non_auth"
        except _Exit as left:
            how, val = left.args
            if how == "handler":
                return "continue"
            try:
                return "unresolved" if how == "unresolved" else self.refuse(bool(val.data))
            except _Exit:
                return "unresolved"

    def args(self, n: Node | None) -> list[Val]:
        pos, kw = [], {}
        for c in _kids(n):
            if c.type in {"list_splat", "dictionary_splat"}:
                raise _Exit("unresolved", UNDEF)
            if c.type == "keyword_argument":
                kw[_txt(_f(c, "name"))] = self.ev(_f(c, "value"))
            else:
                pos.append(self.ev(c))
        return [*pos, Val("kw", kw)] if kw else pos

    def invoke(self, fn: Val, args: list[Val], promote: bool = False) -> Val:
        if fn.kind == "next":
            raise _Exit("handler", UNDEF)
        return super().invoke(fn, args, promote)

    def run(self, fn_data: Any, args: list[Val], promote: bool = False) -> Val:
        fn, scope, fp = fn_data
        kw = args.pop().data if args and args[-1].kind == "kw" else {}
        saved = (self.env, self.fn_scope, self.fp)
        self.env, self.fp = scope.new_child(), fp
        self.fn_scope = self.env.maps[0]
        try:
            for p in _kids(_f(fn, "parameters")):
                if p.type in {"list_splat_pattern", "keyword_separator"}:
                    args = []
                name_n = _f(p, "name") or (_kids(p)[0] if p.type == "typed_parameter" else p)
                if name_n.type != "identifier":
                    continue
                name, default = _txt(name_n), _f(p, "value")
                if name in kw:
                    val = kw[name]
                elif args:
                    val = args.pop(0)
                elif default:
                    val = self.ev(default)
                else:
                    val = Val("req", "") if name == "request" else UNKNOWN
                self.fn_scope[name] = val
            if fn.type == "lambda":
                return self.ev(_f(fn, "body"))
            self.stmt(_f(fn, "body"))
            return Val("lit", None)
        except _Exit as left:
            if left.args[0] != "return":
                raise
            return left.args[1]
        finally:
            self.env, self.fn_scope, self.fp = saved

    def stmt(self, n: Node | None) -> None:
        t = n.type if n else "comment"
        if t in {"block", "else_clause"}:
            for c in _kids(n):
                self.stmt(c)
        elif t == "decorated_definition" and all(
            re.match(r"@\s*(functools\.)?wraps\b", _txt(d)) for d in _kids(n)[:-1]
        ):
            self.stmt(_f(n, "definition"))
        elif t == "expression_statement":
            self.ev(_kids(n)[0])
        elif t == "return_statement":
            raise _Exit("return", self.ev(_kids(n)[0]) if _kids(n) else Val("lit", None))
        elif t == "raise_statement":
            text = _txt(_kids(n)[0]) if _kids(n) else ""
            name = text.split("(")[0].rsplit(".", 1)[-1]
            raise _Exit(
                "throw", Val("err", bool(name in _PY_LOGIN_ERRORS or _LOGIN_ERR.search(name)))
            )
        elif t == "if_statement":
            for br in [n, *n.children_by_field_name("alternative")]:
                if br.type == "else_clause" or self.test(self.ev(_f(br, "condition"))):
                    return self.stmt(_f(br, "consequence") or _f(br, "body"))
        elif t == "function_definition":
            self.fn_scope[_txt(_f(n, "name"))] = Val("fn", (n, self.env, self.fp))
        elif t == "try_statement" and [c.type for c in _kids(n)] == ["block", "except_clause"]:
            self.in_try += 1
            try:
                return self.stmt(_f(n, "body"))
            except _Exit as left:
                if left.args[0] != "throw":
                    raise
            finally:
                self.in_try -= 1
            self.stmt(_kids(_kids(n)[1])[-1])
        elif t not in _PY_NO_OPS:
            raise _Exit("unresolved", UNDEF)

    def test(self, v: Val) -> bool:
        if v.kind == "id" and not isinstance(v.data, tuple):
            return self._choose_kind("cmp")
        return super().test(v)

    def member(self, v: Val, key: str) -> Val:
        if v.kind == "id" and v.data == "user" and key in _PY_ANONYMOUS:
            self.seen.add("id")
            return Val("lit", _PY_ANONYMOUS[key])
        if v.kind == "id":
            return CMP
        norm = key.lower() if v.data == "headers" else key
        path = f"{v.data}.{norm}".lstrip(".")
        known = v.kind == "req" and f"req:{v.data}.{norm}" in self.env
        if (
            v.kind == "req"
            and v.data == "session"
            and not known
            and _PY_SESSION.match(path)
            and self.visitor_keys() & {key, "*"}
        ):
            return UNREAD
        # An API key may arrive in the request body, but never in a settings object.
        body = v.kind == "unread" or (v.kind == "req" and v.data in {"json", "POST", "form"})
        if (v.kind == "req" and not known and _PY_IDENTITY.match(path)) or (
            body and re.fullmatch(r"api_?key", key, re.I)
        ):
            self.reads_identity = True
            return USER if path == "user" else Val("id", ("lit", None))
        if v.kind == "req" and not known and path in {"json", "body", "data", "POST", "form"}:
            return UNREAD
        got = super().member(v, key)
        return Val("id", ("lit", None)) if v.kind == "req" and got is ID else got

    def imported(self, name: str) -> Val:
        """Resolve a global or ``import flask`` attribute to a known request/identity value."""
        found = self.ctx.resolve_name(name, self.fp)
        val = _PY_GLOBALS.get(found.library_name or "" if found else "", UNKNOWN)
        self.reads_identity |= val is USER
        return val

    def ev(self, n: Node | None) -> Val:
        t = n.type if n else "none"
        if t in {"parenthesized_expression", "await"}:
            return self.ev(_kids(n)[0])
        if t == "identifier":
            if (k := _txt(n)) in self.env:
                return self.env[k]
            return self.imported(k)
        if t in _PY_LITERALS:
            return Val("lit", _PY_LITERALS[t])
        if t == "integer" and _txt(n).isdigit():
            return Val("lit", int(_txt(n)))
        if t == "string" and not any(c.type == "interpolation" for c in _kids(n)):
            try:
                text = ast.literal_eval((n.text or b"").decode("utf-8", "replace"))
            except (ValueError, SyntaxError):
                return UNKNOWN
            return Val("lit", text) if isinstance(text, str) else UNKNOWN
        if t in {"lambda", "function_definition"}:
            return Val("fn", (n, self.env, self.fp))
        if t == "dictionary" and all(c.type == "pair" for c in _kids(n)):
            props: dict[str, Val] = {}
            for c in _kids(n):
                k, v = self.ev(_f(c, "key")), self.ev(_f(c, "value"))
                props = {"...": UNKNOWN} if k.kind != "lit" else {**props, str(k.data): v}
            return Val("obj", props)
        if (
            t == "attribute"
            and (k := re.sub(r"\s+", "", _txt(n))).split(".")[0] not in self.env
            and (val := self.imported(k)) is not UNKNOWN
        ):
            return val
        if t in {"attribute", "subscript"}:
            base, key = self.ev(_f(n, "object") or _f(n, "value")), self._key(n)
            if key is None:
                return UNKNOWN if base.kind == "obj" else self.member(base, "?")
            got = self.member(base, key)
            if t == "subscript" and base.kind in {"req", "unread", "id"}:
                self.may_raise(got, got.data == ("lit", None))
            return got
        if t == "not_operator":
            v = self.ev(_f(n, "argument"))
            return v if v.kind in {"cmp", "unread"} else Val("lit", not self.test(v))
        if t == "conditional_expression":
            yes, cond, no = _kids(n)
            return self.ev(yes if self.test(self.ev(cond)) else no)
        if t == "boolean_operator":
            a = self.ev(_f(n, "left"))
            taken = self.test(a)
            if taken is not (_txt(_f(n, "operator")) == "and"):
                return Val("truthy" if taken else "falsy") if a.kind in _UNKNOWN_TRUTH else a
            return self.ev(_f(n, "right"))
        if t == "comparison_operator":
            return self.compare(n)
        if t == "assignment":
            left, rhs = _f(n, "left"), self.ev(_f(n, "right"))
            if left and left.type == "identifier":
                self.fn_scope[_txt(left)] = rhs
            elif left and (obj := _f(left, "object") or _f(left, "value")):
                if (base := self.ev(obj)).kind == "req":
                    if (key := self._key(left)) is None:
                        raise _Exit("unresolved", UNDEF)
                    norm = key.lower() if base.data == "headers" else key
                    self.env.maps[-1][f"req:{base.data}.{norm}"] = rhs
                elif base.kind == "obj":
                    if (key := self._key(left)) is None:
                        raise _Exit("unresolved", UNDEF)
                    base.data[key] = rhs
            else:
                raise _Exit("unresolved", UNDEF)
            return rhs
        if t == "call":
            return self.call(n)
        if t in _PY_UNREADABLE:
            raise _Exit("unresolved", UNDEF)
        parts = [self.ev(c) for c in _kids(n)]
        if t == "expression_list" and len(parts) in {2, 3} and type(parts[1].data) is int:
            return Val("resp", parts[1].data in {401, 403})  # Flask's ``body, status``
        return CMP if any(p.kind in {"id", "cmp"} for p in parts) else UNKNOWN

    def may_raise(self, v: Val, certain: bool) -> None:
        """Inside ``try``, take the ``except`` path a missing login value leads to."""
        if self.in_try and (certain or self.choose()):
            self.seen.add("id" if v.kind == "id" else "unread")
            raise _Exit("throw", Val("err", False))

    def _key(self, n: Node | None) -> str | None:
        if n and n.type == "attribute":
            return _txt(_f(n, "attribute"))
        v = self.ev(_f(n, "subscript"))
        return str(v.data) if v.kind == "lit" else None

    def compare(self, n: Node) -> Val:
        kids = [c for c in n.children if c.type != "comment"]
        if len(kids) != 3:
            raise _Exit("unresolved", UNDEF)
        a, op, b = self.ev(kids[0]), _txt(kids[1]), self.ev(kids[2])
        if op in {"in", "not in"} and a.kind == "lit" and b.kind == "obj":
            if str(a.data) not in b.data and "..." in b.data:
                return UNKNOWN
            return Val("lit", (str(a.data) in b.data) is (op == "in"))
        if op in {"in", "not in"} and a.kind == "lit" and b.kind in {"req", "unread"}:
            v = self.member(b, str(a.data))
            return Val("lit", self.test(v) is (op == "in")) if v.kind == "id" else UNKNOWN
        self.seen |= {"id"} & {a.kind, b.kind}
        same = {"is": True, "==": True, "is not": False, "!=": False}.get(op)
        if a.kind == b.kind == "lit" and same is not None:
            alike = type(a.data) is type(b.data) or op in {"==", "!="}
            return Val("lit", (alike and a.data == b.data) is same)
        if {a.kind, b.kind} == {"id", "lit"} and same is not None:
            who, other = (a, b) if a.kind == "id" else (b, a)
            if isinstance(who.data, tuple) and who.data[0] == "lit" and other.data in (None, ""):
                return Val("lit", (other.data == who.data[1]) is same)
            return CMP
        return CMP if {a.kind, b.kind} & {"id", "cmp"} else UNKNOWN

    def call(self, n: Node) -> Val:
        fn = _f(n, "function")
        name = re.sub(r"\s+", "", _txt(fn))
        short = name.rsplit(".", 1)[-1]
        if fn and self.env.get(name, UNKNOWN).kind == "next":
            raise _Exit("handler", UNDEF)
        args = self.args(_f(n, "arguments"))
        if fn is None or fn.type not in {"identifier", "attribute"} or name in self.env:
            return self.invoke(self.ev(fn), args)
        target = None if name.split(".", 1)[0] in self.env else self.ctx.resolve_name(name, self.fp)
        if target and target.kind == "function":
            return self.invoke(Val("function", target), args)
        kw = args.pop().data if args and args[-1].kind == "kw" else {}
        first = args[0] if args else UNKNOWN
        if self.hook_keys is not None and short in {"setdefault", "update"}:
            obj = self.ev(_f(fn, "object")) if fn.type == "attribute" else UNKNOWN
            if obj.kind != "req" or obj.data != "session":
                return UNKNOWN
            if short == "setdefault" and first.kind == "lit":
                dflt = args[1] if len(args) >= 2 else kw.get("default", Val("lit", None))
                return self.env.maps[-1].setdefault(f"req:session.{first.data}", dflt)
            if (
                short == "update"
                and len(args) <= 1
                and (not args or (first.kind == "obj" and "..." not in first.data))
            ):
                items = {**(first.data if args else {}), **kw}
                self.env.maps[-1].update({f"req:session.{k}": v for k, v in items.items()})
                return UNKNOWN
            raise _Exit("unresolved", UNDEF)
        if short in _PY_SIGN_INS:
            raise _Exit("unresolved", UNDEF)
        if name == "bool":
            return Val("lit", self.test(first))
        if name == "url_for" or (
            target and target.kind == "library" and target.library_name == "flask.url_for"
        ):
            return first
        if name == "str":
            if first.kind == "lit":
                return Val("lit", str(first.data))
            return CMP if first.kind == "id" else UNKNOWN
        if name == "len" and first.kind in {"id", "lit"}:
            data = first.data[1] if isinstance(first.data, tuple) and first.data else first.data
            self.may_raise(first, first.data == ("lit", None))
            if not isinstance(data, str):
                return CMP
            self.seen.add(first.kind)
            return Val("lit", len(data))
        codes = {a.data for a in [*args, *kw.values()] if a.kind == "lit" and type(a.data) is int}
        login = bool(codes & {401, 403})
        if (
            target
            and target.kind == "library"
            and target.library_name in {"flask.abort", "werkzeug.exceptions.abort"}
            and codes
        ):
            raise _Exit("throw", Val("err", login))
        if short in _PY_REDIRECTS:
            login = any(a.kind == "lit" and _LOGIN_URL.search(str(a.data)) for a in args)
        if short in _PY_REDIRECTS | _PY_RESPONSES | _PY_LOGIN_ERRORS | _PY_OTHER_ERRORS:
            return Val("resp", login or short in _PY_LOGIN_ERRORS)
        if fn.type == "attribute":
            obj = self.ev(_f(fn, "object"))
            if obj.kind == "obj" and short in {"pop", "popitem", "clear"}:
                raise _Exit("unresolved", UNDEF)
            if short == "get" and first.kind == "lit":
                val = self.member(obj, str(first.data))
                default = args[1] if len(args) >= 2 else kw.get("default")
                if obj.kind == "obj" and val == UNDEF:
                    return Val("lit", None) if default is None else default
                empty = default is None or (default.kind == "lit" and not default.data)
                if val.kind != "id":
                    return val
                return (
                    Val("id", ("lit", default.data if default else None))
                    if empty and val.data != "user"
                    else CMP
                )
            args.append(obj)
        return self.unread(name, short, [*args, *kw.values()])

    def built_in(self, name: str, prop: str, args: list[Val], obj: Val | None = None) -> Val:
        return FOUND

    def unread(self, name: str, prop: str, args: list[Val], obj: Val | None = None) -> Val:
        safe = "abort_noop" if name.split(".")[-1] == "abort" else name
        got = super().unread(safe, prop, args, obj)
        first = args[-1] if args else UNKNOWN
        if got.kind == "id" and prop in {"strip", "lower"} and first.data == ("lit", ""):
            return first
        return CMP if got.kind == "id" else got


def _library_outcome(lib: str, opts: dict[str, Any] | None) -> str:
    """What a Class A guard does with an anonymous caller; ``opts`` holds literal options."""
    if lib in NON_LOGIN_LIBRARIES:
        return "ignored"
    if lib not in CLASS_A_LIBRARIES or opts is None or "..." in opts:
        return "unresolved"
    key, off = CLASS_A_LIBRARIES[lib] or ("", None)
    if key in opts and not isinstance(opts[key], bool):
        return "unresolved"
    return "continue" if key in opts and opts[key] is off else "refused_auth"


def resolve_guards(
    guards: list[GuardRef],
    resolve_name: NameResolver,
    framework: FrameworkSemantics = EXPRESS_SEMANTICS,
    reader: TypeScriptReader | None = None,
) -> AuthResolutionResult:
    """Combine an ordered list of guards into the route's login status."""
    ctx = _ResolveContext(resolve_name, framework)
    pairs: list[tuple[str, str | None]] = []
    syms: list[str] = []
    for g in guards:
        outs_l, reads = ["unresolved"], False
        if target := resolve_name(g.name, g.file_path):
            if target.file_path:
                ctx.files_read.append(target.file_path)
            if target.kind == "library" and g.call_text is None:
                out = _library_outcome(target.library_name or "", target.options)
                outs_l, reads = ["continue" if out == "ignored" else out], out != "ignored"
            elif target.kind in {"function", "library"}:
                fn_t = replace(target, symbol=target.symbol or g.name)
                outs_l, reads = (reader or TypeScriptReader()).analyze_function(fn_t, g, ctx, 0)
        outs = set(outs_l)
        if not reads and "unresolved" not in outs:
            pairs.append((_as.AUTH_STATUS_PUBLIC, None))
        elif outs == {"continue"}:
            pairs.append((_as.AUTH_STATUS_OPTIONAL, None))
        elif "refused_auth" not in outs or "unresolved" in outs:
            pairs.append((_as.AUTH_STATUS_NOT_DETERMINED, _as.AUTH_REASON_UNRESOLVED_GUARD))
        elif "continue" in outs:
            pairs.append((_as.AUTH_STATUS_NOT_DETERMINED, _as.AUTH_REASON_SETTING_DEPENDENT))
        else:
            pairs.append((_as.AUTH_STATUS_PROTECTED, None))
            syms.append(g.symbol or g.name)
    status, reason = _as.combine_auth_status_pairs(pairs or [(_as.AUTH_STATUS_PUBLIC, None)])
    return AuthResolutionResult(status, reason, syms, list(dict.fromkeys(ctx.files_read)))
