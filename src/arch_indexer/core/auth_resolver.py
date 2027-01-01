"""Shared login guard resolver: follow an anonymous caller through a route's guards."""

from __future__ import annotations

import ast
import re
from collections import ChainMap, deque
from collections.abc import Callable, Iterator
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Any

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from arch_indexer.core import auth_status as _as
from arch_indexer.core.http_wrappers import _get_ts_parser

MAX_CALL_DEPTH = 4
MAX_PATHS = 256
MAX_OPEN_PATHS = 32
MAX_STATES = 8
_LOGIN_ERR = re.compile(r"unauthori[sz]ed|unauthenticated|forbidden|\bauth\w*error", re.I)
_LOGIN_URL = re.compile(r"\b(login|signin|sign-in|auth|sso|oauth)\b", re.I)
# Request headers that carry a login token, and words that say a header or cookie does not.
_TOKEN_HEADER = re.compile(r"headers\..*(auth|token|jwt|session|api-?key)")
_NOT_LOGIN_HEADER = re.compile(
    r"hook|signature|csrf|xsrf|captcha|turnstile"
    r"|challenge|bot|attest|integrity|app-?check|callback|event|nonce|idempotency",
    re.I,
)
_ERROR = re.compile(r"(error|exception|unauthori[sz]ed|forbidden)$", re.I)
_NOT_IDENTITY = re.compile(r"(body|query|params)\b|.*(csrf|xsrf)", re.I)
_IDENTITY = re.compile(
    r"(user|auth|currentUser|account|principal|((session|state)\.(user|userId|auth))|locals\.user"
    r"|headers\.(authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-token))$"
)
_UNREAD_REQ = re.compile(r"^(cookies\.|signedCookies\.|headers\.cookie$|session\.)")
_UNREAD_ROOTS = {"", "cookies", "signedCookies", "session"}
_BODY_METHODS = {"json", "text", "formData", "arrayBuffer", "blob", "bytes"}
_IDENTS = {"identifier", "shorthand_property_identifier"}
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
_ASSIGNS = {"assignment_expression", "augmented_assignment_expression", "update_expression"}
_LOUD = _ASSIGNS | {"throw_statement", "new_expression"}
_PLAIN = {"lit", "unknown", "id", "cmp", "unread", "req", "truthy", "falsy", "err", "c"}
_COMPARE = {"==", "===", "!=", "!==", "<", "<=", ">", ">=", "instanceof", "in"}
_NAMES = {"req": "req", "request": "req", "ctx": "req", "context": "req", "res": "res"}
_NAMES |= {"reply": "res", "response": "res", "next": "next"}
_UNKNOWN_TRUTH = {"unknown", "unread", "cmp"}
# Values through which code we did not read could change the request of a NestJS guard.
_NEST_LIVE = {"req", "nest", "fn"}
# Class A: a library guard, and the literal option value that lets anonymous callers in.
CLASS_A_LIBRARIES: dict[str, tuple[str, Any] | None] = {
    "express-jwt": ("credentialsRequired", False),
    "express-basic-auth": None,
    "passport.authenticate": None,
    "hono/bearer-auth": None,
    "hono/basic-auth": None,
    "hono/jwt": None,
    "hono/jwk": ("allow_anon", True),
    "flask_httpauth": ("optional", True),
}
# Python library decorators and mixins that refuse every anonymous caller, by import name.
LIBRARY_LOGINS = {
    "braces.views.LoginRequiredMixin",
    "django.contrib.admin.views.decorators.staff_member_required",
    "django.contrib.auth.decorators.login_required",
    "django.contrib.auth.mixins.LoginRequiredMixin",
    "flask_login.login_required",
    "flask_login.utils.login_required",
    "flask_security.login_required",
    "flask_security.decorators.login_required",
    "guardian.mixins.LoginRequiredMixin",
    "quart_auth.login_required",
}
# Those that refuse an anonymous caller only if the argument named here does.
LIBRARY_ASKS = {
    "django.contrib.auth.decorators.permission_required": "perm",
    "django.contrib.auth.decorators.user_passes_test": "test_func",
}
# Other passport strategies start a login (OAuth) or check the request body (local).
_TOKEN_STRATEGIES = {"jwt", "bearer", "basic"}
# Library middleware that never decides on login.
NON_LOGIN_LIBRARIES = {"cors", "helmet", "compression", "morgan", "body-parser", "cookie-parser"}
NON_LOGIN_LIBRARIES |= {"express.json", "express.urlencoded", "express.static", "express.raw"}
# Library calls that look up the caller's session. An anonymous caller gets null, or an
# object whose listed fields are null.
SESSION_CALLS: dict[str, tuple[str, ...]] = {
    "next-auth.getServerSession": (),
    "next-auth/next.getServerSession": (),
    "next-auth/jwt.getToken": (),
    "@clerk/nextjs/server.currentUser": (),
    "@clerk/nextjs/server.auth": ("userId", "sessionId", "orgId"),
    "@hono/clerk-auth.getAuth": ("userId", "sessionId", "orgId"),
}
SYNC_SESSION_CALLS = {"@hono/clerk-auth.getAuth"}
# Library factories, and the member of their result that looks up the session.
SESSION_FACTORIES = {
    "next-auth.default": "auth",
    "better-auth.betterAuth": "api.getSession",
    "better-auth/minimal.betterAuth": "api.getSession",
}
# Library calls that throw unless given a token this server signed.
TOKEN_CHECKS = {"jsonwebtoken.verify", "jose.jwtVerify", "jose.jwtDecrypt", "hono/jwt.verify"}
TOKEN_CHECKS |= {"hono/utils/jwt.verify"}
# Next.js calls that end the request by throwing. Is it a login refusal? None: the URL decides.
NEXT_EXITS = {
    "next/navigation.redirect": None,
    "next/navigation.permanentRedirect": None,
    "next/navigation.notFound": False,
    "next/navigation.unauthorized": True,
    "next/navigation.forbidden": True,
}
_CLERK_MIDDLEWARES = {"@clerk/nextjs/server.clerkMiddleware", "@clerk/nextjs.clerkMiddleware"}
_CLERK_MATCHERS = {
    "@clerk/nextjs/server.createRouteMatcher",
    "@clerk/nextjs.createRouteMatcher",
}
# Library wrappers that return the function they are given.
SAME_FUNCTION = {"react.cache", "hono/factory.createMiddleware", "express-async-handler.default"}

NON_LOGIN_LIBRARIES |= {
    "@hono/clerk-auth",
    "@hono/sentry",
    "@hono/otel",
    "@hono/zod-validator",
    "hono-rate-limiter",
}
NON_LOGIN_LIBRARIES |= {
    f"hono/{m}"
    for m in ("cors", "logger", "secure-headers", "pretty-json", "timing", "request-id", "etag")
    + ("compress", "body-limit", "csrf", "cache", "timeout", "context-storage", "powered-by")
}
_CONTEXT_IDENTITY = {"user", "userId", "auth", "session", "currentUser", "account", "jwtPayload"}
_SESSION_IDENTITY = {
    "user",
    "userId",
    "user_id",
    "auth",
    "isLoggedIn",
    "loggedIn",
    "isAuthenticated",
    "authenticated",
    "currentUser",
    "account",
    "principal",
}
_ANSWERS = {"json", "text", "html", "body", "newResponse", "notFound", "redirect"}


@dataclass(frozen=True)
class FrameworkSemantics:
    """Whether a guard that ends without calling ``next()`` lets the request through."""

    fallthrough_reaches_handler: bool = False
    params: tuple[str, ...] = ("req", "res", "next")
    # The function read is the route handler: answering with success is reaching it.
    is_handler: bool = False
    # An error in an async function reaches its caller only through ``await``.
    promises: bool = False
    # A NestJS guard: it answers true or false, and code that was not read proves nothing.
    nest_guard: bool = False
    # Next.js middleware: require a verified auth primitive, never an unverified cookie/header.
    verified_only: bool = False


EXPRESS_SEMANTICS = FrameworkSemantics(promises=True)
FASTIFY_HOOK_SEMANTICS = FrameworkSemantics(fallthrough_reaches_handler=True)
HONO_SEMANTICS = FrameworkSemantics(params=("c", "next"), promises=True)
NEXT_ROUTE_SEMANTICS = FrameworkSemantics(True, ("req", "unknown"), True, True)
NEXT_API_SEMANTICS = FrameworkSemantics(True, ("req", "res"), True, True)
NEXT_MIDDLEWARE_SEMANTICS = FrameworkSemantics(True, ("req",), True, True, verified_only=True)
NEST_GUARD_SEMANTICS = FrameworkSemantics(params=("nest",), promises=True, nest_guard=True)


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
    # Guards whose body is empty: they never call ``next()``, so no caller gets past them.
    stubs: list[str] = field(default_factory=list)
    # Whether a guard stored a value (``c.set``) that a later guard may read.
    writes: bool = False
    auth_evidence: list[str] = field(default_factory=list)


_LOGIN_ERROR_TAGS = frozenset({"UNAUTHORIZED", "UNAUTHENTICATED", "FORBIDDEN"})


@dataclass
class _ResolveContext:
    resolve_name: NameResolver
    framework: FrameworkSemantics
    # The route's full path, when every app above it is known; else None.
    route: str | None = None
    files_read: list[str] = field(default_factory=list)
    # ``c.set`` values when the guard starts, and on each way a stranger gets past it.
    given: dict[str, Val] = field(default_factory=dict)
    left: dict[str, dict[str, Val]] = field(default_factory=dict)
    # Every question asked about the route's path, with its answer.
    asked: dict[tuple[str, Any], Val] = field(default_factory=dict)
    refusals: list[str] = field(default_factory=list)
    verified_auth: bool = False
    error_status_map: dict[tuple[str, str, str], int] = field(default_factory=dict)


def _is_token(v: Val) -> bool:
    return v.kind == "unread" and (
        v.data == "token"
        or (isinstance(v.data, tuple) and len(v.data) == 2 and v.data[0] == "token")
    )


def _token_key(v: Val) -> str | None:
    if (
        v.kind == "unread"
        and isinstance(v.data, tuple)
        and len(v.data) == 2
        and v.data[0] == "token"
    ):
        return str(v.data[1])
    return None


@dataclass
class Val:
    kind: str  # unknown unread lit id cmp truthy falsy obj fn function req res next resp err
    data: Any = None
    at: str = field(default="", compare=False, repr=False)


UNKNOWN = Val("unknown")
# What anyone may put in the body, the query or the path. It is never a login.
SENT = Val("unknown", "sent")
UNREAD = Val("unread")
# One cookie or session value whose name is known and may be a login.
TOKEN = Val("unread", "token")
_IRON_SESSION = Val("unread", "session")
ID = Val("id")
CMP = Val("cmp")
MIXED = Val("cmp", "sent")  # a login value together with something from the body or the query
# ``ID`` is an ``undefined`` login value. ``FOUND`` is what a lookup with one returned: null,
# undefined or empty. ``("lit", x)`` is a login value known to be ``x``. ``("held", n)`` is an
# object or string that exists, with ``n`` items, although the login value inside it does not.
FOUND = Val("id", "found")
# A present but invalid login header used by Pass 2 to probe catch/fallthrough paths.
FORGED = Val("id", ("held", None))
UNDEF = Val("lit", ())


class _Exit(Exception):
    pass


def _f(n: Node | None, k: str) -> Node | None:
    return n.child_by_field_name(k) if n else None


def _txt(n: Node | None) -> str:
    return (n.text or b"").decode("utf-8", "replace").strip("\"'`").replace("?.", ".") if n else ""


def _blend(vals: list[Val]) -> Val:
    return MIXED if SENT in vals or MIXED in vals else CMP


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


@lru_cache(maxsize=4096)
def _ts_decl(fp: str, src: str | bytes, sym: str) -> Node | None:
    return _find_decl(_root(fp, src), sym)


def _path_test(route: str, how: str, text: Any) -> Val:
    """A test on the path; unknown when a trailing slash, which Hono may allow, changes it."""
    got = _one_path_test(route, how, text)
    return got if got == _one_path_test(route.rstrip("/") + "/", how, text) else UNKNOWN


def _one_path_test(route: str, how: str, text: Any) -> Val:
    """``startsWith`` and the like on the route's own path; unknown once a parameter decides."""
    if not isinstance(text, str) or how not in {"is", "startsWith", "endsWith", "includes"}:
        return UNKNOWN
    fixed = re.split(r"[:*{?(\[]", route)[0]
    if fixed == route:
        tests = {"is": route == text, "startsWith": route.startswith(text)}
        tests |= {"endsWith": route.endswith(text), "includes": text in route}
        return Val("lit", tests[how])
    first = route[len(fixed) :].split("/", 1)[0]
    if len(fixed) > 1 and fixed.endswith("/") and (first.startswith("*") or first.endswith("?")):
        fixed = fixed[:-1]
    if how == "startsWith" and fixed.startswith(text):
        return Val("lit", True)
    if how in {"is", "startsWith"} and not (text.startswith(fixed) or fixed.startswith(text)):
        return Val("lit", False)
    return Val("lit", False) if how == "is" and len(text) < len(fixed) else UNKNOWN


@lru_cache(maxsize=256)
def _compile_next_matcher(pattern: str) -> re.Pattern[str] | None:
    """Compile a literal Next.js/Clerk route matcher pattern, rejecting lookaheads/unsafe regex."""
    if not pattern.startswith("/") or "(?" in pattern or "[" in pattern or "\\" in pattern:
        return None
    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "(":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if pattern[j] == "(":
                    depth += 1
                elif pattern[j] == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                return None
            inner = pattern[i + 1 : j - 1]
            if inner == ".*":
                out.append(".*")
            elif re.fullmatch(r"[A-Za-z0-9_/-]+(?:\|[A-Za-z0-9_/-]+)*", inner):
                out.append(f"(?:{inner})")
            else:
                return None
            i = j
        elif ch == ":" and i > 0 and pattern[i - 1] == "/":
            m = re.match(r":([A-Za-z_][A-Za-z0-9_]*)([*+?]?)", pattern[i:])
            if not m:
                return None
            mod = m.group(2)
            next_i = i + len(m.group(0))
            if next_i < n and pattern[next_i] == "(":
                return None
            out.pop()  # replace preceding '/' with modifier-aware group
            if mod == "*":
                out.append("(?:/.*)?")
            elif mod == "+":
                out.append("/.+")
            elif mod == "?":
                out.append("(?:/[^/]+)?")
            else:
                out.append("/[^/]+")
            i = next_i
        elif ch in {"*", "+", "?", "{", "}", "|", "^", "$", ")"}:
            return None
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("/?$")
    try:
        return re.compile("".join(out))
    except re.error:
        return None


def match_next_matcher(route: str, patterns: tuple[str, ...] | list[str]) -> bool | None:
    """Return whether ``route`` matches any literal Next.js matcher, or None if any is unsafe."""
    if not patterns:
        return None
    compiled: list[re.Pattern[str]] = []
    for pat in patterns:
        rx = _compile_next_matcher(pat)
        if rx is None:
            return None
        compiled.append(rx)
    return any(rx.match(route) is not None for rx in compiled)


def _literal_string_list(arg_node: Node | None) -> tuple[str, ...] | None:
    """Return a tuple of string literals from a string or array literal AST node, else None."""
    if arg_node is None:
        return None
    while arg_node.type in _WRAPPERS:
        kids = _kids(arg_node)
        if not kids:
            return None
        arg_node = kids[0]
    if arg_node.type == "string" or (arg_node.type == "template_string" and not _kids(arg_node)):
        return ((arg_node.text or b"").decode("utf-8", "replace")[1:-1],)
    if arg_node.type != "array":
        return None
    out: list[str] = []
    for item in _kids(arg_node):
        while item.type in _WRAPPERS:
            kids = _kids(item)
            if not kids:
                return None
            item = kids[0]
        if item.type == "string" or (item.type == "template_string" and not _kids(item)):
            out.append((item.text or b"").decode("utf-8", "replace")[1:-1])
        else:
            return None
    return tuple(out) if out else None


def _kids(n: Node | None) -> list[Node]:
    return [c for c in n.named_children if c.type != "comment"] if n else []


def _walk(root: Node) -> Iterator[Node]:
    todo = deque([root])
    while todo:
        n = todo.popleft()
        yield n
        todo.extend(n.named_children)


@lru_cache(maxsize=128)
def _root(fp: str, src: str | bytes) -> Node:
    return _get_ts_parser(fp).parse(src.encode() if isinstance(src, str) else src).root_node


@lru_cache(maxsize=4096)
def _made_by(fp: str, src: str | bytes, sym: str) -> tuple[str, str] | None:
    """The call that builds ``sym``'s root, and the member of its result ``sym`` names."""
    head, _, rest = sym.partition(".")
    for n in _kids(_root(fp, src)):
        for d in _kids(_f(n, "declaration") or n):
            pat, value = _f(d, "name"), _f(d, "value")
            if d.type != "variable_declarator" or not value or value.type != "call_expression":
                continue
            maker = _txt(_f(value, "function"))
            if _txt(pat) == head:
                return maker, rest
            for c in _kids(pat) if pat and pat.type == "object_pattern" else ():
                if _txt(_f(c, "value") or c) == head:
                    return maker, _txt(_f(c, "key") or c)
    return None


def _find_decl(root: Node, sym: str) -> Node | None:
    obj, _, mem = sym.rpartition(".")
    if obj == "default" and (made := _find_decl(root, "default")) is not None:
        made = _find_decl(root, _txt(made)) if made.type == "identifier" else made
        while made is not None and made.type in _WRAPPERS:
            made = _kids(made)[0]
        for c in _kids(made) if made is not None and made.type == "object" else ():
            if _txt(_f(c, "key") or _f(c, "name") or c) == mem:
                return _f(c, "value") or c
        return None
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


def _class_body_for_target(target: ResolvedTarget, fallback_fp: str) -> Node | None:
    """Return the ``class_body`` node when ``target`` resolves to a same-repo class."""
    fp = target.file_path or fallback_fp
    src = target.source or (Path(fp).read_bytes() if Path(fp).is_file() else b"")
    raw = src.encode() if isinstance(src, str) else src
    if not raw:
        return None
    node = _ts_decl(fp, raw, target.symbol or "")
    if node is None:
        return None
    if node.type == "class_body":
        return node
    if node.type in {"class_declaration", "class"}:
        return _f(node, "body")
    return None


def _literal_int_or_str(n: Node | None) -> int | str | None:
    while n is not None and n.type in _WRAPPERS:
        n = _kids(n)[0]
    if n is None:
        return None
    if n.type == "number" and _txt(n).isdigit():
        return int(_txt(n))
    if n.type == "string" or (n.type == "template_string" and not _kids(n)):
        return (n.text or b"").decode("utf-8", "replace")[1:-1]
    return None


def _class_ancestors(
    target: ResolvedTarget, fallback_fp: str, resolve_name: NameResolver, files: list[str]
) -> set[str]:
    """Ids (``file::symbol``) of a same-repo class and the same-repo classes it extends."""
    out: set[str] = set()
    cur: ResolvedTarget | None = target
    fp = fallback_fp
    while cur is not None and cur.kind == "function" and cur.symbol:
        fp = cur.file_path or fp
        ident = f"{fp}::{cur.symbol}"
        if ident in out:
            break
        out.add(ident)
        files.append(fp)
        body = _class_body_for_target(cur, fp)
        decl = body.parent if body is not None else None
        heritage = (
            next((c for c in _kids(decl) if c.type == "class_heritage"), None) if decl else None
        )
        ext = (
            next((c for c in _kids(heritage) if c.type == "extends_clause"), None)
            if heritage
            else None
        )
        base = _kids(ext)[0] if ext is not None and _kids(ext) else None
        if base is None or not re.fullmatch(r"[\w$.]+", _txt(base)):
            break
        cur = resolve_name(_txt(base), fp)
    return out


def _is_login_error_class(
    body: Node,
    error_status_map: dict[tuple[str, str, str], int],
    ancestors: set[str] | None = None,
) -> bool:
    """True when a same-repo error class carries a literal 401/403 status or mapped auth tag.

    A mapping read under ``if (err instanceof X)`` counts only when the class extends ``X``.
    """
    bases = {""} | (ancestors or set())

    def _mapped(prop: str, tag: str) -> bool:
        codes = [
            c for (p, t, b), c in error_status_map.items() if p == prop and t == tag and b in bases
        ]
        return bool(codes) and all(c in (401, 403) for c in codes)

    status_props: dict[str, set[int]] = {}
    tag_props: dict[str, set[str]] = {}
    bad_props: set[str] = set()
    explicit_non_login_status = False

    def _record(prop: str, val_node: Node | None, *, top_level: bool) -> None:
        nonlocal explicit_non_login_status
        lit = _literal_int_or_str(val_node)
        if prop in {"status", "statusCode"}:
            if type(lit) is int and lit in (401, 403):
                if top_level:
                    status_props.setdefault(prop, set()).add(lit)
            elif val_node is not None:
                bad_props.add(prop)
                if type(lit) is int:
                    explicit_non_login_status = True
        elif prop == "code":
            if type(lit) is int:
                if lit in (401, 403):
                    if top_level:
                        status_props.setdefault(prop, set()).add(lit)
                else:
                    bad_props.add(prop)
                    explicit_non_login_status = True
            elif isinstance(lit, str):
                if lit in _LOGIN_ERROR_TAGS and _mapped(prop, lit):
                    if top_level:
                        tag_props.setdefault(prop, set()).add(lit)
                else:
                    bad_props.add(prop)
            elif val_node is not None:
                bad_props.add(prop)
        elif prop in {"type", "name"}:
            if isinstance(lit, str) and lit in _LOGIN_ERROR_TAGS and _mapped(prop, lit):
                if top_level:
                    tag_props.setdefault(prop, set()).add(lit)
            elif val_node is not None:
                bad_props.add(prop)

    for c in _kids(body):
        if c.type in {"public_field_definition", "field_definition"}:
            if any(ch.type == "static" for ch in c.children):
                continue
            _record(_txt(_f(c, "name")), _f(c, "value"), top_level=True)
        elif c.type == "method_definition" and _txt(_f(c, "name")) == "constructor":
            ctor_body = _f(c, "body")
            top_assigns: set[int] = set()
            for stmt in _kids(ctor_body) if ctor_body else ():
                if stmt.type == "expression_statement":
                    for ch in _kids(stmt):
                        if ch.type == "assignment_expression":
                            top_assigns.add(id(ch))
            for sub in _walk(ctor_body) if ctor_body else ():
                if sub.type == "assignment_expression":
                    left = _f(sub, "left")
                    if (
                        left is not None
                        and left.type == "member_expression"
                        and _txt(_f(left, "object")) == "this"
                    ):
                        _record(
                            _txt(_f(left, "property")),
                            _f(sub, "right"),
                            top_level=id(sub) in top_assigns,
                        )

    if explicit_non_login_status:
        return False
    if any(p not in bad_props and vals for p, vals in status_props.items()):
        return True
    return any(p not in bad_props and vals for p, vals in tag_props.items())


def _has_try_token_check(
    decls: dict[tuple[str, str], Node | None], guard: GuardRef, ctx: _ResolveContext
) -> bool:
    """Return True if any node in ``decls`` or ``guard.call_text`` calls TOKEN_CHECKS in try."""

    def _scan(node: Node | None, fp: str, in_try: bool) -> bool:
        if node is None:
            return False
        if node.type == "try_statement":
            body = _f(node, "body")
            return any(_scan(ch, fp, True if ch == body else in_try) for ch in node.children)
        if in_try and node.type == "call_expression":
            fn_node = _f(node, "function")
            if fn_node is not None and fn_node.type == "await_expression":
                kids = _kids(fn_node)
                fn_node = kids[0] if kids else None
            name = _txt(fn_node)
            if name and re.fullmatch(r"[\w$.]+", name):
                t = ctx.resolve_name(name, fp)
                if t and t.kind == "library" and t.symbol in TOKEN_CHECKS:
                    args = _kids(_f(node, "arguments"))
                    if t.symbol != "jsonwebtoken.verify" or not any(
                        a.type in _FN for a in args[2:]
                    ):
                        return True
        return any(_scan(ch, fp, in_try) for ch in node.children)

    for (fp, _), node in decls.items():
        if _scan(node, fp, False):
            return True
    if guard.call_text:
        root = _get_ts_parser("a.ts").parse(guard.call_text.encode()).root_node
        if _scan(root, guard.file_path, False):
            return True
    return False


class TypeScriptReader:
    """Runs a guard once per mix of unknown answers: path outcomes, and is identity read."""

    # Refusal-line state; analyze_function resets these for each path it walks.
    here: str = ""
    sent_at: str = ""
    refusal_at: str = ""
    in_catch: int = 0
    tested_unread_tokens: set[str] = set()
    verified_tokens: set[str] = set()
    forged_headers: bool = False
    forged_header: str | None = None
    hit_token_check: bool = False
    id_headers: set[str] = set()

    def analyze_function(
        self, target: ResolvedTarget, guard: GuardRef, ctx: _ResolveContext, depth: int
    ) -> tuple[list[str], bool]:
        self.ctx = ctx
        self.fp = guard.file_path
        self.decls: dict[tuple[str, str], Node | None] = {}
        self.results: dict[str, list[Any] | None] = {}
        self.made: dict[tuple[str, str], bool] = {}
        self.reads_identity = False
        self.opaque: set[tuple[str, str]] = set()
        self.plan: list[bool] = []
        self.id_headers: set[str] = set()
        self.hit_token_check = False
        whole = ctx.framework.is_handler
        # A sign-in or cookie write found on one path counts on every later path.
        self.session_written = False
        outs: set[str] = set()
        cmp_outs: dict[tuple[bool, ...], set[str]] = {}
        provisional_tokens: set[str] = set()
        verified_refused_tokens: set[str] = set()
        for tried in range(MAX_PATHS):
            if whole and tried >= MAX_OPEN_PATHS and "continue" in outs:
                break  # it can no longer be protected: stop looking
            self.env: ChainMap[str, Val] = ChainMap(dict(ctx.given))
            self.fn_scope = self.env.maps[0]
            self.stack = [("", "")] * depth
            self.pos = self.in_try = self.in_catch = 0
            self.code = self.sent = None
            self.sent_at = self.refusal_at = self.here = ""
            self.seen: set[str] = set()
            self.tested_unread_tokens: set[str] = set()
            self.verified_tokens: set[str] = set()
            self.cmp_prefixes: list[tuple[bool, ...]] = []
            self.hit_token_check = False
            if (out := self.one_path(target, guard)) == "unresolved":
                return ["unresolved"], self.reads_identity
            if out == "provisional_refused_auth":
                provisional_tokens |= self.tested_unread_tokens
            elif out == "refused_auth" and ctx.verified_auth:
                verified_refused_tokens |= self.verified_tokens
            outs.add(out)
            if out == "refused_auth" and self.refusal_at and self.refusal_at not in ctx.refusals:
                ctx.refusals.append(self.refusal_at)
            if out == "continue":
                kept = {k: _kept(v) for k, v in self.env.maps[-1].items() if k.startswith("c:")}
                ctx.left[repr(kept)] = kept
            for prefix in self.cmp_prefixes:
                cmp_outs.setdefault(prefix, set()).add(out)
            while self.plan and not self.plan[-1]:
                self.plan.pop()
            if not self.plan:
                if "provisional_refused_auth" in outs:
                    outs.discard("provisional_refused_auth")
                    if "continue" not in outs and (provisional_tokens & verified_refused_tokens):
                        outs.add("refused_auth")
                    else:
                        outs.add("unresolved")
                mixed = any(
                    len(v) > 1 and not (whole and "continue" not in v) for v in cmp_outs.values()
                )
                res = ["unresolved"] if mixed else sorted(outs)
                if self.opaque and (not self.reads_identity or "continue" in outs):
                    res = ["unresolved"]
                if (
                    type(self) is TypeScriptReader
                    and not self.forged_headers
                    and not ctx.framework.verified_only
                    and self.id_headers
                    and "refused_auth" in res
                    and "unresolved" not in res
                    and "continue" not in res
                    and not self._check_forged_header_token_checks(target, guard, ctx, depth)
                ):
                    return ["unresolved"], self.reads_identity
                return res, self.reads_identity
            self.plan[-1] = False
        return ["unresolved"], self.reads_identity

    def _run_forged_pass(
        self,
        target: ResolvedTarget,
        guard: GuardRef,
        ctx: _ResolveContext,
        depth: int,
        forged_header: str | None,
    ) -> tuple[bool, bool, bool, TypeScriptReader]:
        """Replay a guard with forged login header(s) to catch swallowed TOKEN_CHECKS errors."""
        probe = TypeScriptReader()
        probe.forged_headers = True
        probe.forged_header = forged_header
        probe.id_headers = set()
        probe.hit_token_check = False
        probe.ctx = _ResolveContext(
            resolve_name=ctx.resolve_name,
            framework=ctx.framework,
            route=ctx.route,
            files_read=ctx.files_read,
            given=dict(ctx.given),
            asked=ctx.asked,
            error_status_map=ctx.error_status_map,
        )
        probe.fp = guard.file_path
        probe.decls = {}
        probe.results = {}
        probe.made = {}
        probe.reads_identity = False
        probe.opaque = set()
        probe.plan = []
        probe.session_written = False
        any_hit = False
        saw_unresolved = False
        for _ in range(MAX_PATHS):
            probe.env = ChainMap(dict(probe.ctx.given))
            probe.fn_scope = probe.env.maps[0]
            probe.stack = [("", "")] * depth
            probe.pos = probe.in_try = probe.in_catch = 0
            probe.code = probe.sent = None
            probe.sent_at = probe.refusal_at = probe.here = ""
            probe.seen = set()
            probe.tested_unread_tokens = set()
            probe.verified_tokens = set()
            probe.cmp_prefixes = []
            probe.hit_token_check = False
            out = probe.one_path(target, guard)
            saw_unresolved |= out == "unresolved"
            if probe.hit_token_check:
                any_hit = True
                if out in {"continue", "unresolved"}:
                    return False, True, saw_unresolved, probe
            while probe.plan and not probe.plan[-1]:
                probe.plan.pop()
            if not probe.plan:
                return True, any_hit, saw_unresolved, probe
            probe.plan[-1] = False
        return not any_hit, any_hit, True, probe

    def _check_forged_header_token_checks(
        self, target: ResolvedTarget, guard: GuardRef, ctx: _ResolveContext, depth: int
    ) -> bool:
        """Return True if forged-header replay proves no TOKEN_CHECKS catch/fallthrough opens."""
        ok, ever_hit, ever_unres, probe = self._run_forged_pass(target, guard, ctx, depth, None)
        if not ok:
            return False
        decls = dict(probe.decls)
        headers = self.id_headers | probe.id_headers
        if len(headers) >= 2:
            for hdr in sorted(headers):
                ok_h, hit_h, unres_h, probe_h = self._run_forged_pass(
                    target, guard, ctx, depth, hdr
                )
                decls.update(probe_h.decls)
                ever_hit |= hit_h
                ever_unres |= unres_h
                if not ok_h:
                    return False
        return not (not ever_hit and ever_unres and _has_try_token_check(decls, guard, ctx))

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
        if tok_key := _token_key(v):
            self.tested_unread_tokens.add(tok_key)
        kind = "unread" if v.kind == "req" and v.data and v.data in _UNREAD_ROOTS else v.kind
        if kind in _UNKNOWN_TRUTH or (v.kind in {"req", "res"} and v.data):
            return self._choose_kind(kind)
        self.seen.add(kind)
        if v.kind == "id":
            return _held(v)
        return bool(v.data) if v.kind == "lit" else v.kind != "falsy"

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        how = self.ctx.framework
        own = [Val(p, "") if p != "unknown" else SENT for p in how.params]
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
            got = self.awaited(got)
            if how.nest_guard:
                if got.kind != "lit" or type(got.data) is not bool:
                    return "unresolved"
                if not got.data:
                    self.refusal_at = got.at
                    return "refused_auth"
                return "continue"
            if self.sent:
                if self.sent == "refused_auth":
                    self.refusal_at = self.sent_at
                return self.sent
            if guard.in_handler and got.kind == "obj":
                hs = [self.invoke(v, []) if v.kind == "fn" else v for v in got.data.values()]
                hs = [self.awaited(v) for v in hs]
                rs = [v for v in hs if v.kind == "resp"]
                got = next((v for w in (True, False, None) for v in rs if v.data is w), UNDEF)
            if got.kind == "resp":
                if got.data in (None, "ok"):
                    return "continue"
                out = self.refuse(got.data)
                if out == "refused_auth":
                    self.refusal_at = got.at
                return out
            if self.ctx.framework is NEXT_ROUTE_SEMANTICS and got != UNDEF:
                return "unresolved"  # an answer we cannot read may be a refusal
            reaches = guard.in_handler or self.ctx.framework.fallthrough_reaches_handler
            return "continue" if reaches else "stopped_non_auth"
        except _Exit as left:
            how, val = left.args
            if self.sent and self.ctx.framework.is_handler:
                if self.sent == "refused_auth":
                    self.refusal_at = self.sent_at
                return self.sent
            if how in {"unresolved", "unread"}:
                return "unresolved"
            if how == "handler":
                return "continue"
            try:
                out = self.refuse(val.kind == "err" and val.data)
                if out == "refused_auth":
                    self.refusal_at = val.at
                return out
            except _Exit:
                return "unresolved"

    def args(self, n: Node | None) -> list[Val]:
        kids = _kids(n)
        if any(a.type == "spread_element" for a in kids):
            raise _Exit("unresolved", UNDEF)
        return [self.ev(a) for a in kids]

    def refuse(self, login: bool) -> str:
        asked = self.seen & {"id", "cmp"}
        if login and "unread" in self.seen and not asked:
            if self.tested_unread_tokens:
                return "provisional_refused_auth"
            raise _Exit("unresolved", UNDEF)
        return "refused_auth" if login and asked else "stopped_non_auth"

    def answer(self, login: bool) -> str:
        """What ``res.json()`` and the like mean; a handler's first answer is the one sent."""
        if not self.ctx.framework.is_handler:
            return self.refuse(login)
        if self.sent:
            return self.sent
        failed = login or self.failed(200 if self.code is None else self.code)
        return self.refuse(login) if failed else "continue"

    def failed(self, code: Any) -> bool:
        """Whether a status is an error; unclear when it is not a number, or sends elsewhere."""
        if type(code) is not int or (300 <= code < 400 and code != 304):
            raise _Exit("unresolved", UNDEF)
        return code >= 400

    def loop(self, n: Node) -> None:
        """Skip a loop that only computes; whatever it assigns is unknown from here on."""
        self.nest_unread()
        if _f(n, "right"):
            self.ev(_f(n, "right"))
        body = Val("fn", (_f(n, "body"), self.env, self.fp))
        if not self.quiet(body, {"return_statement", "throw_statement", "await_expression"}):
            raise _Exit("unresolved", UNDEF)
        for c in [n, *_walk(body.data[0])]:
            target = _f(c, "left") or _f(c, "argument") if c.type in _ASSIGNS | {n.type} else None
            for name in _walk(target) if target else ():
                if "identifier" in name.type:
                    self.bind_name(_txt(name), UNKNOWN)

    def bind_name(self, name: str, v: Val) -> None:
        dest = next((m for m in self.env.maps if name in m), None)
        if dest is not None:
            dest[name] = v

    def _block(self, nodes: list[Node], param: Node | None = None, val: Val = UNDEF) -> None:
        self.env = self.env.new_child()
        try:
            if param:
                self.bind(param, val, self.env.maps[0])
            for c in nodes:
                self.stmt(c)
        finally:
            self.env = self.env.parents

    def _set_sent(self, status: str) -> None:
        if not self.sent:
            self.sent = status
            if status == "refused_auth" and self.here:
                self.sent_at = self.here

    def stmt(self, n: Node | None) -> None:
        t = n.type if n else "comment"
        prev_here = self.here
        if (
            self.fp
            and n is not None
            and t not in {"statement_block", "else_clause", "comment", "empty_statement"}
        ):
            self.here = f"{self.fp}:{n.start_point[0] + 1}"
        try:
            if t in {"statement_block", "else_clause"}:
                self._block(_kids(n))
            elif t == "expression_statement":
                self.ev(_kids(n)[0])
            elif t == "return_statement":
                val = self.ev(_kids(n)[0]) if _kids(n) else UNDEF
                if (
                    self.ctx.framework.nest_guard
                    and val.kind == "lit"
                    and val.data is False
                    and not val.at
                    and self.here
                ):
                    val = replace(val, at=self.here)
                raise _Exit("return", val)
            elif t == "throw_statement":
                val = self.ev(_kids(n)[0]) if _kids(n) else UNDEF
                if val.kind == "err" and val.data and self.here:
                    val = replace(val, at=self.here)
                raise _Exit("throw", val)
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
                if final := _f(n, "finalizer"):
                    return self.with_finally(n, _f(final, "body"))
                self.try_catch(n)
            elif t in {"for_in_statement", "for_statement"}:
                self.loop(n)
            elif t not in {"comment", "empty_statement", "type_alias_declaration"}:
                raise _Exit("unresolved", UNDEF)
        finally:
            self.here = prev_here

    def with_finally(self, n: Node, final: Node | None) -> None:
        if not self.quiet(Val("fn", (final, self.env, self.fp)), _LOUD | {"return_statement"}):
            raise _Exit("unresolved", UNDEF)
        try:
            self.try_catch(n) if _f(n, "handler") else self.stmt(_f(n, "body"))
        except _Exit as left:
            if left.args[0] == "unresolved":
                raise
            self.stmt(final)
            raise
        self.stmt(final)

    def try_catch(self, n: Node) -> None:
        handler = _f(n, "handler")
        self.in_try += 1
        try:
            return self.stmt(_f(n, "body"))
        except _Exit as left:
            if left.args[0] != "throw":
                raise
            caught = left.args[1]
        finally:
            self.in_try -= 1
        self.in_catch += 1
        try:
            self._block(_kids(_f(handler, "body")), _f(handler, "parameter"), caught)
        finally:
            self.in_catch -= 1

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
                part = v if c.type == "rest_pattern" else self.member(v, self._key(key) or "?")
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
                if self.ctx.framework.is_handler and (v.kind != "lit" or type(v.data) is not int):
                    raise _Exit("unresolved", UNDEF)
                self.code = v.data
            elif base.kind in {"req", "res"}:
                if self.ctx.framework.nest_guard and len(self.stack) > 1:
                    raise _Exit("unresolved", UNDEF)
                norm = key.lower() if base.data == "headers" else key
                self.env.maps[-1][f"{base.kind}:{base.data}.{norm}"] = v
            elif base.kind == "obj":
                if base.data.get("...") == _IRON_SESSION:
                    self.session_written = True
                self.bind(_f(pat, "object"), Val("obj", {**base.data, key: v}))
            else:
                self.nest_unread()
        else:
            raise _Exit("unresolved", UNDEF)

    def path_test(self, route: str, how: str, text: Any) -> Val:
        return self.ctx.asked.setdefault((how, text), _path_test(route, how, text))

    def context(self, prop: str, args: list[Val]) -> Val:
        """A call on Hono's context: an answer, a variable, or a response header."""
        given = args[0].data if args and args[0].kind == "lit" else None
        if prop in _ANSWERS:
            code = next((a.data for a in args[1:] if a.kind == "lit" and type(a.data) is int), None)
            login = (self.code if code is None else code) in (401, 403)
            if prop == "redirect":
                login = bool(_LOGIN_URL.search(str(given)))
            return Val("resp", login, at=self.here if login is True else "")
        if prop == "get" and given:
            return self.member(Val("c", "var"), given)
        if prop == "set" and given and len(args) > 1:
            self.env.maps[-1][f"c:{given}"] = args[1]
        elif prop == "status":
            self.code = given
        elif prop != "header":
            raise _Exit("unresolved", UNDEF)
        return UNDEF

    def member(self, v: Val, key: str) -> Val:
        if v.kind == "c":
            if v.data != "var":
                return {"req": Val("req", ""), "var": Val("c", "var")}.get(key, UNKNOWN)
            known = self.env.get(f"c:{key}")
            empty = known in (UNDEF, Val("lit", None))
            if known is not None and not (empty and key in _CONTEXT_IDENTITY):
                self.reads_identity |= known.kind in {"id", "cmp"}
                return known
            if key in _CONTEXT_IDENTITY:
                self.reads_identity = True
                return ID
            return UNKNOWN
        if v == Val("req", "") and key in {"raw", "path"} and "c" in self.ctx.framework.params:
            path = Val("path", self.ctx.route) if self.ctx.route else UNKNOWN
            return v if key == "raw" else path
        if v.kind == "path":
            return UNKNOWN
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
            if _NOT_IDENTITY.match(key):
                return UNKNOWN
            return UNREAD if key == "?" or _NOT_LOGIN_HEADER.search(key) else v
        if v in (UNDEF, Val("lit", None)):
            return UNDEF
        if v.kind == "supabase":
            if v.data[0] == "client" and key == "auth":
                return Val("supabase", ("auth", v.data[1]))
            return UNKNOWN
        if v.kind == "obj":
            if key in v.data:
                return v.data[key]
            if (default := v.data.get("...", UNDEF)) != _IRON_SESSION:
                return default
            if self.session_written:
                return UNREAD
            if key == "?":
                return UNREAD
            if _NOT_IDENTITY.match(key) or _NOT_LOGIN_HEADER.search(key):
                return UNKNOWN
            if key in _SESSION_IDENTITY:
                self.reads_identity = True
                return Val("id", ("lit", None))
            return TOKEN
        if v.kind in {"req", "res"}:
            norm = key.lower() if v.data == "headers" else key
            if (known := self.env.get(f"{v.kind}:{v.data}.{norm}")) is not None:
                return known
            path = f"{v.data}.{norm}".lstrip(".")
            if _NOT_IDENTITY.match(path) or path.startswith(("url", "nextUrl")):
                return SENT
            if v.data in {"cookies", "signedCookies"} and _NOT_LOGIN_HEADER.search(norm):
                return UNKNOWN
            if _IDENTITY.match(path):
                if self.ctx.framework.nest_guard and v.data != "headers":
                    return UNKNOWN  # ``request.user`` is whatever code we did not read put there
                if self.ctx.framework.verified_only and v.kind == "req" and v.data == "headers":
                    return CMP
                self.reads_identity = True
                if v.kind == "req" and v.data == "headers":
                    self.id_headers.add(path)
                    if self.forged_headers and (
                        self.forged_header is None or self.forged_header == path
                    ):
                        return FORGED
                return ID
            if v.kind == "req" and _UNREAD_REQ.match(path):
                named = v.data != "headers" and norm != "?" and not _NOT_LOGIN_HEADER.search(norm)
                if self.ctx.framework.verified_only and named:
                    return CMP
                return Val("unread", ("token", path)) if named else UNREAD
            return Val(v.kind, path)
        if v == CMP and key == "value" and self.ctx.framework.verified_only:
            return CMP
        if self.forged_headers and v == CMP and key.isdigit():
            return CMP
        code = {"UNAUTHORIZED": 401, "FORBIDDEN": 403}.get(key)
        return Val("lit", code) if code else SENT if v == SENT else UNKNOWN

    def ev(self, n: Node | None) -> Val:
        t = n.type if n else "undefined"
        if t in _WRAPPERS:
            v = self.ev(_kids(n)[0])
            return self.awaited(v) if t == "await_expression" else v
        if t in {"identifier", "shorthand_property_identifier"}:
            named = (k := _txt(n)) in _NAMES and not self.ctx.framework.nest_guard
            return self.env.get(k, Val(_NAMES[k], "") if named else UNKNOWN)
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
                    if sp.kind == "obj" and (
                        "..." not in sp.data or sp.data.get("...") == _IRON_SESSION
                    ):
                        # A session never settles the fields of an earlier value we cannot read.
                        unread = props.get("...", _IRON_SESSION)
                        props.update(sp.data)
                        if unread != _IRON_SESSION:
                            props["..."] = unread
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
        if t == "unary_expression" and _txt(_f(n, "operator")) == "typeof":
            v = self.ev(_f(n, "argument"))
            if v in (ID, UNDEF):
                self.seen |= {"id"} & {v.kind}
                return Val("lit", "undefined")
            return CMP if v.kind in {"id", "cmp"} else UNKNOWN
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
            ctor_name = _txt(_f(n, "constructor"))
            ctor_args = self.args(_f(n, "arguments"))
            root = ctor_name.partition(".")[0]
            if root in self.env:
                return Val("err", False)
            if re.fullmatch(r"[\w$.]+", ctor_name):
                target = self.ctx.resolve_name(ctor_name, self.fp)
                if target and target.kind == "function":
                    if target.file_path:
                        self.ctx.files_read.append(target.file_path)
                    if (body := _class_body_for_target(target, self.fp)) is not None:
                        ancestors = _class_ancestors(
                            target, self.fp, self.ctx.resolve_name, self.ctx.files_read
                        )
                        return Val(
                            "err",
                            _is_login_error_class(body, self.ctx.error_status_map, ancestors),
                        )
                    return Val("err", False)
                if target is None:
                    is_bound = getattr(self.ctx.resolve_name, "is_bound", None)
                    if callable(is_bound) and is_bound(root, self.fp):
                        return Val("err", False)
            return self.unread(ctor_name, "new", ctor_args)
        parts = [self.ev(c) for c in _kids(n) if "type" not in c.type]
        if any(p.kind in _NEST_LIVE for p in parts):
            self.nest_unread()
        has_id = any(p.kind in {"id", "cmp"} for p in parts)
        text = t == "template_string" and any(c.type == "string_fragment" for c in n.children)
        if has_id or not (t == "array" or text):
            return _blend(parts) if has_id else SENT if SENT in parts else UNKNOWN
        return Val("truthy")

    def binary(self, n: Node, op: str) -> Val:
        a = self.ev(_f(n, "left"))
        if op in {"&&", "||", "??"}:
            if op == "??":
                if tok_key := _token_key(a):
                    self.tested_unread_tokens.add(tok_key)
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
            if (
                a.kind == "id"
                and (r := _f(n, "right")) is not None
                and r.type == "array"
                and not _kids(r)
            ):
                return Val("id", ("held", 0))
            empty = b.kind == "lit" and b.data in (None, (), "")
            return Val("id", ("lit", b.data)) if a.kind == "id" and empty else b
        b = self.ev(_f(n, "right"))
        if op not in _COMPARE:
            return _blend([a, b]) if {"id", "cmp"} & {a.kind, b.kind} else UNKNOWN
        is_resp = op == "instanceof" and _txt(_f(n, "right")) in {"Response", "NextResponse"}
        if is_resp and a.kind not in _UNKNOWN_TRUTH:
            return Val("lit", a.kind == "resp")
        self.seen |= {"id"} & {a.kind, b.kind}
        if "cmp" in {a.kind, b.kind}:
            return CMP
        same = op[0] == "="
        if "id" in {a.kind, b.kind}:
            who, other = (a, b) if a.kind == "id" else (b, a)
            if op[0] not in "=!":
                return CMP
            if other.kind == "truthy" and who.data in (None, ("lit", None), ("lit", ())):
                return Val("lit", not same)  # a missing value never equals a real string
            if other.kind != "lit" or other.data not in (None, (), ""):
                return CMP
            if _held(who):
                # ``[undefined] == ""`` is true: a loose comparison joins the array.
                return CMP if len(op) == 2 and other.data == "" else Val("lit", not same)
            value = who.data[1] if isinstance(who.data, tuple) else ()
            alike = value == other.data or (len(op) == 2 and "" not in (value, other.data))
            return Val("lit", same) if who == FOUND or alike else CMP
        if {"path", "lit"} == {a.kind, b.kind} and op[0] in "=!":
            path, text = (a.data, b.data) if a.kind == "path" else (b.data, a.data)
            hit = self.path_test(path, "is", text)
            return hit if same or hit is UNKNOWN else Val("lit", not hit.data)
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
        if (
            fn is not None
            and fn.type == "await_expression"
            and _f(n, "type_arguments") is not None
            and _kids(fn)
        ):
            return self.awaited(self._call(n, _kids(fn)[0]))
        return self._call(n, fn)

    def _call(self, n: Node, fn: Node | None) -> Val:
        name = _txt(fn)
        root, _, prop = name.partition(".")
        obj = target = None
        plain = root not in self.env and re.fullmatch(r"[\w$.]+", name)
        plain = plain and not (self.ctx.framework.nest_guard and root == "this")
        if plain and (found := self.session(name)) is not None:
            self.reads_identity = True
            self.ctx.verified_auth = True
            given = self.args(_f(n, "arguments"))
            if found.kind == "promise":
                # Without ``await`` this is a promise, which is never empty.
                return next((a for a in given if a.kind == "fn"), found)
            return found
        if plain and root not in _NAMES:
            target = self.ctx.resolve_name(name, self.fp)
        elif (
            self.ctx.framework.nest_guard
            and root == "this"
            and prop
            and "." not in prop
            and self.stack
            and (cls := self.stack[-1][1].partition(".")[0])
        ):
            target = self.ctx.resolve_name(f"{cls}.{prop}", self.fp)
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
        if obj and obj.kind == "c":
            return self.context(prop, args)
        if obj and obj.kind == "nest" and not args and prop in {"switchToHttp", "getRequest"}:
            return obj if prop == "switchToHttp" else Val("req", "")
        if obj and obj.kind == "path":
            text = args[0].data if args and args[0].kind == "lit" else None
            return self.path_test(obj.data, prop, text)
        if target and target.library_name == "hono/cookie" and args:
            if target.symbol not in {"hono/cookie.getCookie", "hono/cookie.getSignedCookie"}:
                return UNDEF
            at = 1 if target.symbol == "hono/cookie.getCookie" else 2
            got = self.member(Val("req", "cookies"), self.named(n, args, at))
            return got if at == 1 else Val("promise", (True, got))
        if obj and obj.kind == "res" and not obj.data:
            if prop in {"status", "code", "sendStatus"}:
                arg = args[0] if args else UNDEF
                if self.ctx.framework.is_handler and (
                    arg.kind != "lit" or type(arg.data) is not int
                ):
                    raise _Exit("unresolved", UNDEF)
                self.code = arg.data if args else None
            if prop in _SENDS:
                login = prop in {"unauthorized", "forbidden"} or self.code in (401, 403)
                self._set_sent(self.answer(self.goes_to(args) if prop == "redirect" else login))
            elif prop not in _SETTERS:
                raise _Exit("unresolved", UNDEF)
            return Val("res", "")
        holders = {"", "headers", "cookies"}
        if obj and obj.kind == "req" and obj.data in holders and prop in {"get", "header"}:
            hdr = self.named(n, args)
            if obj.data == "cookies":  # reading a cookie never throws
                return self.member(obj, hdr)
            return self.member(Val("req", "headers"), hdr)
        if obj and obj.kind == "promise":
            if prop == "then" and len(args) in {1, 2}:
                if obj.data[0]:
                    return self.settle(lambda: self.invoke(args[0], [obj.data[1]]))
                if len(args) == 2:
                    return self.settle(lambda: self.invoke(args[1], [obj.data[1]]))
                return obj
            if prop == "catch" and len(args) == 1:
                if not obj.data[0]:
                    return self.settle(lambda: self.invoke(args[0], [obj.data[1]]))
                return obj
            raise _Exit("unresolved", UNDEF)
        if obj and obj.kind == "clerk_auth" and prop == "protect":
            self.ctx.verified_auth = True
            self.reads_identity = True
            self.seen.add("id")
            raise _Exit("throw", Val("err", True, at=self.here))
        if callee.kind == "clerk_auth" and not args:
            self.ctx.verified_auth = True
            self.reads_identity = True
            null = Val("id", ("lit", None))
            val = Val("obj", {"...": UNKNOWN, "userId": null, "sessionId": null, "orgId": null})
            return Val("promise", (True, val))
        if obj and obj.kind == "supabase" and obj.data[0] == "auth":
            if prop in {"getUser", "getSession", "getClaims"}:
                if self.session_written or not obj.data[1][0]:
                    return Val("promise", (True, UNREAD))
                if prop == "getUser":
                    self.ctx.verified_auth = True
                    self.reads_identity = True
                    user_null = Val("id", ("lit", None))
                    res = Val("obj", {"data": Val("obj", {"user": user_null}), "error": UNKNOWN})
                    return Val("promise", (True, res))
            else:
                obj.data[1][0] = False
                self.session_written = True
        if obj and obj.kind == "err" and prop.lower().endswith("response"):
            return Val("resp", obj.data, at=(obj.at or self.here) if obj.data is True else "")
        if target and target.kind == "library":
            if target.symbol in _CLERK_MIDDLEWARES:
                cb = args[0] if args and args[0].kind == "fn" else None
                return Val("clerk_mw", cb)
            if target.symbol in _CLERK_MATCHERS:
                arg_kids = _kids(_f(n, "arguments"))
                patterns = _literal_string_list(arg_kids[0]) if len(arg_kids) == 1 else None
                return Val("route_matcher", patterns) if patterns else UNKNOWN
            if target.symbol == "@supabase/ssr.createServerClient":
                args_node = _f(n, "arguments")
                raw_args = (args_node.text or b"").decode("utf-8", "replace") if args_node else ""
                if not re.search(r"service[_-]?role", raw_args, re.IGNORECASE):
                    return Val("supabase", ("client", [True]))
                return UNKNOWN
            if target.symbol in TOKEN_CHECKS and args and self.from_caller(args[0]):
                self.ctx.verified_auth = True
                self.seen.add("id")
                self.reads_identity = True
                if tok_key := _token_key(args[0]):
                    self.verified_tokens.add(tok_key)
                forged = self.forged_headers and not _is_token(args[0])
                if target.symbol != "jsonwebtoken.verify":
                    self.hit_token_check |= forged
                    return Val("promise", (False, Val("err", False)))
                loose = forged and self.in_try > 0
                if any(a.kind == "fn" if loose else a.kind != "obj" for a in args[2:]):
                    raise _Exit("unresolved", UNDEF)  # a callback gets the error: no throw
                self.hit_token_check |= forged
                raise _Exit("throw", Val("err", False))
            if (sym := target.symbol or "") in NEXT_EXITS:
                login = NEXT_EXITS[sym]
                is_login = self.goes_to(args) if login is None else login
                raise _Exit("throw", Val("err", is_login, at=self.here if is_login else ""))
            if target.symbol in SAME_FUNCTION and args and args[-1].kind == "fn":
                return args[-1]
            lib = target.library_name or ""
            if lib not in CLASS_A_LIBRARIES and lib not in NON_LOGIN_LIBRARIES:
                callee = UNKNOWN  # an ordinary library function: like any unread call
        if callee.kind == "unknown":
            return self.unread(name, prop, args, obj)
        if callee.kind != "function" or {a.kind for a in args} - {"lit", "unknown"}:
            try:
                out = self.summary(callee, args)
                self._taint_escaped(args)
                return out
            except _Exit as left:
                if left.args[0] != "unread":
                    raise
                self.session_written = True
                return self.unread(name, prop, args, obj)
        if (self.fp, name) in self.opaque:
            self.session_written = True
            return UNKNOWN
        start = self.pos
        saved = (
            self.env,
            self.fn_scope,
            self.fp,
            self.stack[:],
            set(self.seen),
            len(self.cmp_prefixes),
            self.reads_identity,
            self.code,
            self.sent,
            self.sent_at,
            self.hit_token_check,
        )
        try:
            return self.invoke(callee, args)
        except _Exit as left:
            if left.args[0] == "unread":
                self.session_written = True
                return self.unread(name, prop, args, obj)
            if left.args[0] != "unresolved":
                raise
            # A settings lookup we cannot read: its value is unknown, the guard is not.
            self.opaque.add((self.fp, name))
            self.session_written = True  # the part we did not read may sign the caller in
            del self.plan[start:]
            self.pos = start
            (
                self.env,
                self.fn_scope,
                self.fp,
                self.stack,
                self.seen,
                cmp_len,
                self.reads_identity,
                self.code,
                self.sent,
                self.sent_at,
                self.hit_token_check,
            ) = saved
            del self.cmp_prefixes[cmp_len:]
            return UNKNOWN

    def named(self, n: Node, args: list[Val], at: int = 0) -> str:
        """The cookie or header name a call is given; ``?`` when it is not plain text."""
        name = args[at] if at < len(args) else UNKNOWN
        if name.kind == "unknown" and at < len(args):
            name = self.constant(_txt(_kids(_f(n, "arguments"))[at]))
        return str(name.data) if name.kind == "lit" else "?"

    def constant(self, name: str) -> Val:
        """The text of a project constant such as ``TOKEN_HEADER``; unknown when not plain text."""
        plain = name.split(".")[0] not in self.env and re.fullmatch(r"[\w$.]+", name)
        target = self.ctx.resolve_name(name, self.fp) if plain else None
        if target is None or target.kind != "function":
            return UNKNOWN
        node = _ts_decl(target.file_path or self.fp, target.source or b"", target.symbol or name)
        while node is not None and node.type in _WRAPPERS:
            node = _kids(node)[0]
        return self.ev(node) if node is not None and node.type == "string" else UNKNOWN

    def goes_to(self, args: list[Val]) -> bool:
        """Whether a redirect is a login refusal; in a handler, any other target is unclear."""
        urls = [str(a.data) for a in args if a.kind == "lit" and isinstance(a.data, str)]
        if self.ctx.framework.is_handler:  # ``/docs?ref=login`` is not a login page
            urls = [re.split(r"[?#]", u)[0] for u in urls]
        if any(map(_LOGIN_URL.search, urls)):
            return True
        if self.ctx.framework.is_handler:
            raise _Exit("unresolved", UNDEF)
        return False

    def session(self, name: str) -> Val | None:
        """What a library session lookup such as ``auth.api.getSession`` gives a stranger."""
        fp, null = self.fp, Val("id", ("lit", None))
        for _ in range(MAX_CALL_DEPTH):
            root, _, rest = name.partition(".")
            target = self.ctx.resolve_name(name, fp) or self.ctx.resolve_name(root, fp)
            if target is None:
                return None
            if target.kind == "library":
                sym = target.symbol or ""
                if sym == "iron-session.getIronSession":
                    default = UNREAD if self.session_written else _IRON_SESSION
                    return Val("promise", (True, Val("obj", {"...": default})))
                if (fields := SESSION_CALLS.get(sym)) is None:
                    return None
                val = (
                    Val("obj", {"...": UNKNOWN, **dict.fromkeys(fields, null)}) if fields else null
                )
                return val if sym in SYNC_SESSION_CALLS else Val("promise", (True, val))
            if target.file_path is None:
                return None
            fp, sym = target.file_path, target.symbol or name
            sym = f"{sym}.{rest}" if rest and sym == root else sym
            made = _made_by(fp, target.source or b"", sym)
            if made is None:
                return None
            maker, member = made
            lib = self.ctx.resolve_name(maker, fp)
            if lib and lib.kind == "library" and (want := SESSION_FACTORIES.get(lib.symbol or "")):
                return Val("promise", (True, null)) if member == want else None
            return None
        return None

    def summary(self, fn: Val, args: list[Val]) -> Val:
        """Call a project helper: read it once, then choose only between its distinct results."""
        if fn.kind != "function" or any(a.kind not in _PLAIN for a in args):
            return self.invoke(fn, args)
        writes = {k: v for k, v in self.env.maps[-1].items() if ":" in k}
        key = repr(
            (
                fn.data.file_path,
                fn.data.symbol,
                args,
                writes,
                self.in_try > 0,
                len(self.stack),
                self.session_written,
                self.forged_headers,
                self.forged_header,
            )
        )
        if key not in self.results:
            self.results[key] = self.explore(fn, args)
        if (found := self.results[key]) is None:
            if self.ctx.framework.nest_guard:
                raise _Exit("unresolved", UNDEF)
            return self.invoke(fn, args)
        for i, (how, val, seen, tested_toks, ver_toks, hit_tok) in enumerate(found):
            last = i == len(found) - 1
            if last or (self._choose_kind("cmp") if "cmp" in seen else self.choose()):
                self.seen |= seen
                self.tested_unread_tokens |= tested_toks
                self.verified_tokens |= ver_toks
                self.hit_token_check |= hit_tok
                if how == "return":
                    return val
                raise _Exit(how, val)
        raise _Exit("unresolved", UNDEF)

    def explore(self, fn: Val, args: list[Val]) -> list[Any] | None:
        """Every distinct ``(how, value, kinds seen)`` of a call; None if it changes the request."""
        outer = (
            self.plan,
            self.pos,
            self.seen,
            self.cmp_prefixes,
            self.tested_unread_tokens,
            self.verified_tokens,
            self.hit_token_check,
        )
        found: dict[str, list[Any]] = {}
        shared = self.env.maps[-1]
        before, sent, was_written = (
            dict(shared),
            (self.code, self.sent, self.sent_at, self.here),
            self.session_written,
        )
        self.plan = []
        any_hit = False
        try:
            for _ in range(MAX_PATHS):
                self.pos, self.seen, self.cmp_prefixes, self.here = 0, set(), [], ""
                self.tested_unread_tokens, self.verified_tokens = set(), set()
                self.hit_token_check = False
                try:
                    how, val = "return", self.invoke(fn, args)
                except _Exit as left:
                    how, val = left.args
                any_hit |= self.hit_token_check
                same = shared.keys() == before.keys()
                if not same or any(shared[k] is not v for k, v in before.items()):
                    return None
                if (self.code, self.sent, self.session_written) != (sent[0], sent[1], was_written):
                    return None
                key = repr((how, val, "id" in self.seen, "cmp" in self.seen, self.hit_token_check))
                old = found.setdefault(key, [how, val, set(), set(), set(), self.hit_token_check])
                old[2].update(self.seen)
                old[3].update(self.tested_unread_tokens)
                old[4].update(self.verified_tokens)
                if how == "unresolved" and not self.forged_headers:
                    return [tuple(old)]
                while self.plan and not self.plan[-1]:
                    self.plan.pop()
                if not self.plan:
                    return [tuple(v) for v in found.values()]
                self.plan[-1] = False
            return [("unresolved", UNDEF, set(), set(), set(), any_hit)]
        finally:
            shared.clear()
            shared.update(before)
            self.code, self.sent, self.sent_at, self.here = sent
            (
                self.plan,
                self.pos,
                self.seen,
                self.cmp_prefixes,
                self.tested_unread_tokens,
                self.verified_tokens,
                self.hit_token_check,
            ) = outer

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

    def awaited(self, v: Val) -> Val:
        if v.kind == "promise" and not v.data[0]:
            err = v.data[1]
            if err.kind == "err" and err.data and not err.at and self.here:
                err = replace(err, at=self.here)
            raise _Exit("throw", err)
        return v.data[1] if v.kind == "promise" else v

    def settle(self, work: Callable[[], Val]) -> Val:
        """Run a promise callback or an async function and keep what it settles to."""
        try:
            got = work()
        except _Exit as left:
            if left.args[0] != "throw":
                raise
            return Val("promise", (False, left.args[1]))
        return got if got.kind == "promise" else Val("promise", (True, got))

    def promise(self, executor: Val) -> Val:
        cell: list[tuple[bool, Val]] = []
        ends = [Val("settle", (cell, True)), Val("settle", (cell, False))]
        got = self.settle(lambda: self.invoke(executor, ends))
        if not got.data[0]:
            cell.append(got.data)
        if not cell:
            raise _Exit("unresolved", UNDEF)
        return Val("promise", cell[0])

    def _decl(self, fp: str, sym: str, raw: bytes) -> Node | None:
        return _ts_decl(fp, raw, sym)

    def invoke(self, fn: Val, args: list[Val], promote: bool = False) -> Val:
        if fn.kind == "settle":
            val = args[0] if args else UNDEF
            if not fn.data[1] and val.kind == "err" and val.data and not val.at and self.here:
                val = replace(val, at=self.here)
            fn.data[0].append((fn.data[1], val))
            return UNDEF
        if fn.kind == "clerk_mw":
            if fn.data is None:
                return UNDEF
            return self.invoke(fn.data, [Val("clerk_auth", ""), Val("req", "")], promote)
        if fn.kind == "route_matcher":
            if self.ctx.route is None:
                return UNKNOWN
            matched = match_next_matcher(self.ctx.route, fn.data)
            return Val("lit", matched) if matched is not None else UNKNOWN
        if fn.kind == "library":
            return self.library(fn.data.library_name or "", args)
        if fn.kind == "guard" and len(args) > 1 and args[-1].kind in {"next", "fn"}:
            if fn.data == "ignored":
                return self.invoke(args[-1], [])
            self.reads_identity = True
            self.seen.add("id")
            if isinstance(fn.data, Val):
                return self.invoke(fn.data, [Val("lit", None), ID, UNKNOWN])
            if fn.data == "continue":
                return self.invoke(args[-1], [])
            self._set_sent(self.refuse(True))
            return UNDEF
        if fn.kind == "next":
            arg0 = args[0] if args else UNDEF
            skip = self.forged_headers and arg0.kind == "lit" and arg0.data == "route"
            if skip or not self.test(arg0):
                if self.in_catch > 0:
                    raise _Exit("unresolved", UNDEF)
                raise _Exit("handler", UNDEF)
            self._set_sent(self.refuse(arg0.kind == "err" and arg0.data))
            return UNDEF
        if fn.kind == "fn":
            is_async = any(c.type == "async" for c in fn.data[0].children)
            if is_async and self.ctx.framework.promises:
                return self.settle(lambda: self.run(fn.data, args, promote))
            return self.run(fn.data, args, promote)
        if fn.kind != "function":
            raise _Exit("unresolved", UNDEF)
        fp = fn.data.file_path or self.fp
        sym = fn.data.symbol or ""
        self.ctx.files_read.append(fp)
        if (fp, sym) in self.stack or len(
            self.stack
        ) > MAX_CALL_DEPTH + 2 * self.ctx.framework.is_handler:
            raise _Exit("unresolved", UNDEF)
        if (fp, sym) not in self.decls:
            src = fn.data.source or (Path(fp).read_bytes() if Path(fp).is_file() else b"")
            raw = src.encode() if isinstance(src, str) else src
            self.decls[fp, sym] = self._decl(fp, sym, raw)
        if (node := self.decls[fp, sym]) is None:
            raise _Exit("unread" if self.built(fp, sym, fn.data) else "unresolved", UNDEF)
        if node.type in {"call_expression", "new_expression"} and self.built(fp, sym, fn.data):
            raise _Exit("unread", UNDEF)
        if node.type in _IDENTS and (target := self.ctx.resolve_name(_txt(node), fp)):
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

    def built(self, fp: str, sym: str, target: ResolvedTarget) -> bool:
        """Whether ``sym`` belongs to a constant that a library call or constructor built."""
        if (fp, sym) in self.made:
            return self.made[fp, sym]
        self.made[fp, sym] = out = self.is_built(fp, sym.partition(".")[0], target)
        return out

    def is_built(self, fp: str, sym: str, target: ResolvedTarget) -> bool:
        node = _ts_decl(fp, target.source or b"", sym)
        while node is not None and node.type in _WRAPPERS | {"binary_expression"}:
            node = _f(node, "right") or _kids(node)[0]
        if node is None or node.type not in {"call_expression", "new_expression"}:
            return False
        maker = _txt(_f(node, "function") or _f(node, "constructor"))
        lib = self.ctx.resolve_name(maker, fp) if re.fullmatch(r"[\w$.]+", maker) else None
        return bool(
            lib
            and lib.kind == "library"
            and lib.symbol not in SAME_FUNCTION | _CLERK_MIDDLEWARES | _CLERK_MATCHERS
        )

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
                prev_here = self.here
                if self.fp and body is not None:
                    self.here = f"{self.fp}:{body.start_point[0] + 1}"
                try:
                    got = self.ev(body)
                    if (
                        self.ctx.framework.nest_guard
                        and got.kind == "lit"
                        and got.data is False
                        and not got.at
                        and self.here
                    ):
                        got = replace(got, at=self.here)
                finally:
                    self.here = prev_here
                return got
            self.stmt(body)
            return UNDEF
        except _Exit as left:
            if left.args[0] != "return":
                raise
            return left.args[1]
        finally:
            self.env, self.fn_scope, self.fp = saved

    def nest_unread(self) -> None:
        """A NestJS guard is judged only when every step that could change the answer is read."""
        if self.ctx.framework.nest_guard:
            raise _Exit("unresolved", UNDEF)

    def _taint_escaped(self, args: list[Val]) -> None:
        pending = deque(args)
        seen: set[int] = set()
        while pending:
            v = pending.popleft()
            if id(v) in seen:
                continue
            seen.add(id(v))
            if v.kind == "obj":
                pending.extend(v.data.values())
                if v.data.get("...") == _IRON_SESSION:
                    v.data.clear()
                    v.data["..."] = UNREAD
                    self.session_written = True
            elif v.kind == "supabase":
                v.data[1][0] = False
                self.session_written = True

    def unread(self, name: str, prop: str, args: list[Val], obj: Val | None = None) -> Val:
        self._taint_escaped(args)
        if obj is not None and obj == Val("req", "") and prop in _BODY_METHODS | {"clone"}:
            return obj if prop == "clone" else SENT
        lits = [a.data for a in args if a.kind == "lit"]
        opts = [kv for a in args if a.kind == "obj" for kv in a.data.items()]
        codes = {v.data for k, v in opts if k in {"status", "statusCode"} and v.kind == "lit"}
        if name.split(".")[0] in {"Response", "NextResponse"}:
            if prop == "redirect" and self.ctx.framework.is_handler:
                login = self.goes_to(args)
                return Val("resp", login, at=self.here if login is True else "")
            # The status is in the second argument. The first is the body, whatever it says.
            init = args[1] if len(args) > 1 and args[1] != Val("lit", None) else UNDEF
            fields = init.data if init.kind == "obj" else {} if init == UNDEF else {"...": UNKNOWN}
            status = fields.get("status", UNKNOWN if "..." in fields else Val("lit", 200))
            code = status.data if status.kind == "lit" else None
            is_login = any(_LOGIN_URL.search(str(x)) for x in lits)
            login = is_login if prop == "redirect" else code in (401, 403)
            if prop == "next" or login or not self.ctx.framework.is_handler:
                out_login = None if prop == "next" else login
                return Val("resp", out_login, at=self.here if out_login is True else "")
            return Val("resp", False if self.failed(code) else "ok")
        codes.update(x for x in lits if type(x) is int)
        if _ERROR.search(name) and (prop == "new" or codes):
            words = [v.data for k, v in opts if k in {"code", "name", "type"} and v.kind == "lit"]
            text = " ".join([name, *map(str, lits + words)])
            return Val("err", bool(codes & {401, 403} or _LOGIN_ERR.search(text)))
        if name == "URL" and args:
            return args[0]
        if name.split(".")[-1] == "abort" and codes:
            is_login = bool(codes & {401, 403})
            raise _Exit("throw", Val("err", is_login, at=self.here if is_login else ""))
        vals: list[Val] = []
        pending = deque([obj, *args] if obj else args)
        while pending:
            v = pending.popleft()
            vals.append(v)
            if v.kind == "obj":
                pending.extend(v.data.values())
        if any(v.kind in _NEST_LIVE for v in vals):
            self.nest_unread()  # it may write a login into the request
        plain = [v for v in vals if v.kind != "fn" or not self.quiet(v)]
        closes = len(plain) < len(vals) and any(self.uses_id(v) for v in vals if v.kind == "fn")
        kinds = {v.kind for v in plain}
        if name.startswith("Promise.") or kinds & {"res", "c", "next", "fn"}:
            raise _Exit("unresolved", UNDEF)
        u = "unread" in kinds or any(v.kind == "req" and v.data in _UNREAD_ROOTS for v in vals)
        closes = closes or "cmp" in kinds
        # Still one login token only when nothing else went in.
        sent = TOKEN if all(v.kind == "lit" or _is_token(v) for v in vals) else UNREAD
        out = FOUND if "id" in kinds else sent if u else _blend(vals) if closes else UNKNOWN
        if out is not UNKNOWN and self.in_try and self.choose():
            self.seen.add(out.kind)
            raise _Exit("throw", Val("err", False))
        if out is not FOUND:
            return SENT if out is UNKNOWN and SENT in vals else out
        if self.ctx.framework.nest_guard:
            return CMP  # a lookup we did not read may find a guest
        got = self.built_in(name, prop, args, obj)
        if self.forged_headers and got == FOUND and any(map(_held, vals)):
            got = CMP
        # A lookup that is also given an id from the request may find something for a stranger.
        if self.ctx.framework.is_handler and _blend(vals) is MIXED:
            return Val("truthy") if _held(got) else MIXED if got in (FOUND, CMP) else got
        return got

    def from_caller(self, v: Val) -> bool:
        """A credential taken from the headers, cookies or session; never the body or query."""
        if v.kind != "req":
            return v.kind == "id" or v == CMP or _is_token(v)
        name = str(v.data)
        return bool(_TOKEN_HEADER.match(name)) and not _NOT_LOGIN_HEADER.search(name)

    def quiet(self, fn: Val, loud: AbstractSet[str] = _LOUD) -> bool:
        """A callback that only computes: it cannot answer, continue, throw or assign."""
        for n in _walk(fn.data[0]):
            if n.type in loud or (
                n.type == "identifier" and self.word(n, fn) in {"res", "c", "next", "resp"}
            ):
                return False
        return True

    def word(self, n: Node, fn: Val) -> str:
        name = _txt(n)
        if name in {"Response", "NextResponse"}:
            return "resp"
        up = n.parent
        if up and up.type == "member_expression" and _txt(_f(up, "property")) in {"req", "env"}:
            return "unknown"
        return fn.data[1].get(name, Val(_NAMES.get(name, "unknown"))).kind

    def uses_id(self, fn: Val) -> bool:
        words = {self.word(n, fn) for n in _walk(fn.data[0]) if n.type == "identifier"}
        return bool(words & {"id", "cmp", "req", "unread"})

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


_PY_SESSION = re.compile(r"session\.(id|user_id|_auth_user_id|user)$")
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
_PY_SIGN_INS = {
    "login",
    "login_user",
    "authenticate",
    "setdefault",
    "update",
    "setattr",
    "delattr",
    "__setattr__",
    "__delattr__",
    "__setitem__",
    "__delitem__",
}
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


def names_permission(n: Node | None) -> bool:
    """Whether ``n`` is a permission, or a list of them. Django lets everyone pass an empty list."""
    if n is not None and n.type in {"list", "tuple"}:
        return bool(_kids(n)) and all(c.type == "string" and names_permission(c) for c in _kids(n))
    parts = [c.type for c in _kids(n)] if n is not None and n.type == "string" else []
    return "string_content" in parts and "interpolation" not in parts


class PythonReader(TypeScriptReader):
    """Runs a Python decorator, then the wrapper it returns, for an anonymous caller."""

    # Says whether code of the project that this reader cannot follow is surely harmless.
    vet: Callable[[str, Node], bool] | None = None

    def __init__(self) -> None:
        self.trees: dict[str, Node] = {}
        self._no_async: bool = False

    def _decl(self, fp: str, sym: str, raw: bytes) -> Node | None:
        if fp not in self.trees:
            self.trees[fp] = Parser(Language(tspython.language())).parse(raw).root_node
        return _find_py_decl(self.trees[fp], sym)

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        try:
            if target.kind == "method":
                return self.method(target)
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
                if target.kind == "library" and target.library_name in LIBRARY_ASKS:
                    asked = LIBRARY_ASKS[target.library_name]
                    return self.asks(asked, _kids(_f(expr, "arguments")))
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
            if got.kind == "resp":
                out = self.refuse(got.data)
                if out == "refused_auth":
                    self.refusal_at = got.at
                return out
            return "stopped_non_auth"
        except RecursionError:  # an expression nested too deep to follow
            return "unresolved"
        except _Exit as left:
            how, val = left.args
            if how == "handler":
                return "continue"
            try:
                if how == "unresolved":
                    return "unresolved"
                out = self.refuse(bool(val.data))
                if out == "refused_auth":
                    self.refusal_at = val.at
                return out
            except _Exit:
                return "unresolved"

    def asks(self, key: str, args: list[Node]) -> str:
        """What Django does with a stranger, given a permission or a test of the user."""
        named = {_txt(_f(a, "name")): _f(a, "value") for a in args if a.type == "keyword_argument"}
        arg = args[0] if args and args[0].type != "keyword_argument" else named.get(key)
        self.reads_identity = True
        self.seen.add("id")
        if key == "perm":
            return "refused_auth" if names_permission(arg) else "unresolved"
        fn = self.ev(arg)
        if arg is not None and arg.type in {"identifier", "attribute"}:
            target = self.ctx.resolve_name(re.sub(r"\s+", "", _txt(arg)), self.fp)
            fn = Val("function", target) if target and target.kind == "function" else UNKNOWN
        if fn.kind not in {"fn", "function"}:
            return "unresolved"
        saved = self._no_async
        self._no_async = True
        try:
            return "continue" if self.test(self.invoke(fn, [USER])) else self.refuse(True)
        finally:
            self._no_async = saved

    def method(self, target: ResolvedTarget) -> str:
        """Run a method of a Django view for a stranger; ``super()`` is what it guards.

        With ``keeps`` a refusal counts as handing on: neither lets the stranger in by itself.
        """
        node, keeps = (target.options or {})["node"], (target.options or {})["keeps"]
        cls, _, name = (target.symbol or "").rpartition(".")
        for sup in ("super()", f"super({cls},self)"):
            self.env[f"{sup}.{name}"] = Val("next")
        view = Val("obj", {"request": Val("req", ""), "...": UNKNOWN})
        saved = self._no_async
        self._no_async = True
        try:
            got = self.run((node, self.env, target.file_path), [view, Val("req", "")])
            if name == "test_func":
                self.seen.add("id")
                out = "continue" if self.test(got) else self.refuse(True)
                if out == "refused_auth":
                    self.refusal_at = got.at
            else:
                out = self.refuse(got.data) if got.kind == "resp" else "stopped_non_auth"
                out = "refused_auth" if keeps and got == Val("resp", True) else out
                if out == "refused_auth":
                    self.refusal_at = got.at
        except _Exit as left:
            how, val = left.args
            if how not in {"handler", "throw"}:
                return "unresolved"
            try:
                out = "continue" if how == "handler" else self.refuse(bool(val.data))
            except _Exit:
                return "unresolved"
            out = "refused_auth" if keeps and how == "throw" else out  # an error serves nobody
            if out == "refused_auth":
                self.refusal_at = val.at
        finally:
            self._no_async = saved
        return "continue" if keeps and out == "refused_auth" else out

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
        if (self._no_async and any(c.type == "async" for c in fn.children)) or any(
            n.type == "yield" for n in _walk(_f(fn, "body"))
        ):
            raise _Exit("unresolved", UNDEF)
        kw = args.pop().data if args and args[-1].kind == "kw" else {}
        saved = (self.env, self.fn_scope, self.fp, self.here)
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
                self.here = f"{self.fp}:{fn.start_point[0] + 1}"
                val = self.ev(_f(fn, "body"))
                if val.kind == "resp" and val.data is True and not val.at:
                    val = replace(val, at=self.here)
                return val
            self.stmt(_f(fn, "body"))
            return Val("lit", None)
        except _Exit as left:
            if left.args[0] != "return":
                raise
            return left.args[1]
        finally:
            self.env, self.fn_scope, self.fp, self.here = saved

    def stmt(self, n: Node | None) -> None:
        t = n.type if n else "comment"
        if t in {"block", "else_clause"}:
            for c in _kids(n):
                self.stmt(c)
        elif t == "decorated_definition" and all(
            re.match(r"@\s*(functools\.)?wraps\b", _txt(d)) for d in _kids(n)[:-1]
        ):
            self.stmt(_f(n, "definition"))
        else:
            prev_here = self.here
            if n is not None and self.fp:
                self.here = f"{self.fp}:{n.start_point[0] + 1}"
            try:
                if t == "expression_statement":
                    self.ev(_kids(n)[0])
                elif t == "return_statement":
                    val = self.ev(_kids(n)[0]) if _kids(n) else Val("lit", None)
                    if not val.at and self.here and val.kind in {"resp", "lit", "cmp", "id"}:
                        val = replace(val, at=self.here)
                    raise _Exit("return", val)
                elif t == "raise_statement":
                    text = _txt(_kids(n)[0]) if _kids(n) else ""
                    name = text.split("(")[0].rsplit(".", 1)[-1]
                    is_login = bool(name in _PY_LOGIN_ERRORS or _LOGIN_ERR.search(name))
                    raise _Exit("throw", Val("err", is_login, at=self.here if is_login else ""))
                elif t == "if_statement":
                    for br in [n, *n.children_by_field_name("alternative")]:
                        if br.type == "else_clause" or self.test(self.ev(_f(br, "condition"))):
                            return self.stmt(_f(br, "consequence") or _f(br, "body"))
                elif t == "function_definition":
                    self.fn_scope[_txt(_f(n, "name"))] = Val("fn", (n, self.env, self.fp))
                elif t == "try_statement" and [c.type for c in _kids(n)] == [
                    "block",
                    "except_clause",
                ]:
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
            finally:
                self.here = prev_here

    def test(self, v: Val) -> bool:
        if v.kind == "empty_mgr":
            return True  # EmptyManager itself is truthy; only a queryset is empty
        if v.kind == "empty_qs":
            return False
        if v.kind == "id" and not isinstance(v.data, tuple):
            return self._choose_kind("cmp")
        return super().test(v)

    def member(self, v: Val, key: str) -> Val:
        if v.kind == "id" and v.data == "user" and key in _PY_ANONYMOUS:
            self.seen.add("id")
            return Val("lit", _PY_ANONYMOUS[key])
        sets = {"groups", "user_permissions"} if not self.vet else set()
        if v.kind == "id" and v.data == "user" and key in sets:
            self.seen.add("id")
            return Val("empty_mgr", key)
        if v.kind == "id":
            return CMP
        norm = key.lower() if v.data == "headers" else key
        path = f"{v.data}.{norm}".lstrip(".")
        known = v.kind == "req" and f"req:{v.data}.{norm}" in self.env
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
                elif base.kind in {"id", "cmp"}:
                    raise _Exit("unresolved", UNDEF)
            else:
                raise _Exit("unresolved", UNDEF)
            return rhs
        if t == "call":
            return self.call(n)
        if t in _PY_UNREADABLE:
            raise _Exit("unresolved", UNDEF)
        parts = [self.ev(c) for c in _kids(n)]
        if t == "expression_list" and len(parts) in {2, 3} and type(parts[1].data) is int:
            is_login = parts[1].data in {401, 403}
            return Val(
                "resp", is_login, at=self.here if is_login else ""
            )  # Flask's ``body, status``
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
            raise _Exit("throw", Val("err", login, at=self.here if login else ""))
        if short in _PY_REDIRECTS:
            login = any(a.kind == "lit" and _LOGIN_URL.search(str(a.data)) for a in args)
        if short in _PY_REDIRECTS | _PY_RESPONSES | _PY_LOGIN_ERRORS | _PY_OTHER_ERRORS:
            is_login = login or short in _PY_LOGIN_ERRORS
            return Val("resp", is_login, at=self.here if is_login else "")
        if fn.type == "attribute":
            obj = self.ev(_f(fn, "object"))
            if (
                obj is USER
                and not self.vet  # a Flask user is the project's own class
                and short in {"has_perm", "has_module_perms"}
                and first.kind == "lit"
                and isinstance(first.data, str)
                and first.data
            ):
                self.seen.add("id")
                return Val("lit", False)
            if obj is USER and not self.vet and short == "has_perms":
                arg_nodes = _kids(_f(n, "arguments"))
                if arg_nodes and names_permission(arg_nodes[0]):
                    self.seen.add("id")
                    return Val("lit", False)
            if obj.kind in {"empty_mgr", "empty_qs"}:
                if short in {
                    "filter",
                    "exclude",
                    "all",
                    "only",
                    "defer",
                    "distinct",
                    "order_by",
                    "values",
                    "values_list",
                }:
                    return Val("empty_qs", "")
                if short == "exists":
                    self.seen.add("id")
                    return Val("lit", False)
                if short == "count":
                    self.seen.add("id")
                    return Val("lit", 0)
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
        if self.vet and not self.vet(self.fp, n):
            raise _Exit("unresolved", UNDEF)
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


def _kept(v: Val) -> Val:
    """A ``c.set`` value as a later middleware sees it; functions only need to exist."""
    plain = v.kind in _PLAIN or (v.kind == "obj" and all(x.kind in _PLAIN for x in v.data.values()))
    return v if plain else Val("truthy")


def _is_stub(target: ResolvedTarget) -> bool:
    """A function with an empty body."""
    node = _ts_decl(target.file_path or "a.ts", target.source or b"", target.symbol or "")
    body = _f(node, "body") if node is not None and node.type in _FN else None
    return body is not None and body.type == "statement_block" and not _kids(body)


def _stored(code: Node) -> set[str]:
    """The keys that ``c.set`` may store in this code; a computed key may be any login key."""
    fns = [f for f in _walk(code) if f.type in _FN]
    params = [_f(f, "parameter") or next(iter(_kids(_f(f, "parameters"))), None) for f in fns]
    firsts = {_txt(i) for p in params if p for i in _walk(p) if i.type == "identifier"}
    out: set[str] = set()
    for n in _walk(code):
        fn = _f(n, "function") if n.type == "call_expression" else None
        if fn is None or _txt(_f(fn, "property")) != "set" or _txt(_f(fn, "object")) not in firsts:
            continue
        key = (_kids(_f(n, "arguments")) or [n])[0]
        out |= {_txt(key)[1:-1]} if key.type == "string" else _CONTEXT_IDENTITY
    return out


def _run_guard(
    g: GuardRef, ctx: _ResolveContext, reader: TypeScriptReader | None
) -> tuple[set[str], bool, bool, set[str] | None, bool]:
    """One guard: outcomes, reads identity, is a stub, keys it may store (None when read in
    full), and whether its source was unreadable."""
    target = ctx.resolve_name(g.name, g.file_path)
    if target is None:
        return {"unresolved"}, False, False, set(), True
    if target.file_path:
        ctx.files_read.append(target.file_path)
    if target.kind == "library" and g.call_text is None:
        out = _library_outcome(target.library_name or "", target.options)
        return {"continue" if out == "ignored" else out}, out != "ignored", False, None, False
    if target.kind not in {"function", "library"}:
        return {"unresolved"}, False, False, set(), True
    fn_t = replace(target, symbol=target.symbol or g.name)
    outs, reads = (reader or TypeScriptReader()).analyze_function(fn_t, g, ctx, 0)
    ours = target.kind == "function" or target.symbol in SAME_FUNCTION
    stub = outs == ["stopped_non_auth"] and target.kind == "function" and _is_stub(fn_t)
    if not ours or "unresolved" not in outs:
        return set(outs), reads, stub, None, False
    code = _ts_decl(target.file_path or "a.ts", target.source or b"", fn_t.symbol or "")
    code = code or _root("a.ts", g.call_text or target.source or b"")
    return set(outs), reads, stub, _stored(code), False


@dataclass
class HonoProject:
    """What is known across a project's Hono routes."""

    # Guard results by guard and incoming values, each with the path answers it depended on.
    memo: dict[Any, list[Any]] = field(default_factory=dict)
    # ``c.set`` keys that some code gives a value of its own, such as ``{ id: "guest" }``.
    guests: set[str] = field(default_factory=set)


def resolve_guards(
    guards: list[GuardRef],
    resolve_name: NameResolver,
    framework: FrameworkSemantics = EXPRESS_SEMANTICS,
    reader: TypeScriptReader | None = None,
    route: str | None = None,
    hono: HonoProject | None = None,
    error_status_map: dict[tuple[str, str, str], int] | None = None,
) -> AuthResolutionResult:
    """Combine an ordered list of guards into the route's login status."""
    files: list[str] = []
    pairs: list[tuple[str, str | None]] = []
    syms: list[str] = []
    evidences: list[str] = []
    stubs: list[str] = []
    states: list[dict[str, Val]] = [{}]  # what ``c.set`` holds, for each way to get this far
    for g in guards:
        outs: set[str] = set()
        reads = False
        hidden: set[str] | None = None
        blind = False
        verified_auth = False
        guard_refusals: list[str] = []
        after: dict[str, dict[str, Val]] = {}
        for given in states:
            # A guard learns only the path answers from the route: same answers, same result.
            old = hono.memo.setdefault((g, route is None, repr(given)), []) if hono else []
            same = (
                o for o in old if all(_path_test(route or "", *q) == a for q, a in o[0].items())
            )
            if (hit := next(same, None)) is None:
                ctx = _ResolveContext(
                    resolve_name,
                    framework,
                    route,
                    given=given,
                    error_status_map=error_status_map or {},
                )
                hit = (
                    ctx.asked,
                    _run_guard(g, ctx, reader),
                    ctx.left,
                    ctx.files_read,
                    ctx.refusals,
                    ctx.verified_auth,
                )
                old.append(hit)
            _, got, left, read, refusals, got_verified = hit
            outs |= got[0]
            reads |= got[1]
            hidden = hidden if got[3] is None else (hidden or set()) | got[3]
            blind |= got[4]
            verified_auth |= got_verified
            after |= left
            files += read
            for ref in refusals:
                if ref not in guard_refusals:
                    guard_refusals.append(ref)
            if got[2]:
                stubs.append(g.symbol or g.name)
        if hono and (hidden is not None or len(after) > MAX_STATES):
            # Unseen stores: keep what is certain; any guest value in the project is possible.
            pool = [*states, *after.values()]
            drop = {f"c:{k}" for k in (hidden or set()) | (hono.guests if blind else set())}
            sure = {
                k: v
                for k, v in pool[0].items()
                if k not in drop and all(o.get(k) == v for o in pool)
            }
            maybe = {f"c:{k}" for k in hono.guests | (hidden or set())}.union(*pool)
            states = [{k: sure.get(k, UNKNOWN) for k in sorted(maybe)}]
        elif after:
            states = list(after.values())
        if not reads and "unresolved" not in outs:
            pairs.append((_as.AUTH_STATUS_PUBLIC, None))
        elif outs == {"continue"}:
            pairs.append((_as.AUTH_STATUS_OPTIONAL, None))
        elif (
            "refused_auth" not in outs
            or "unresolved" in outs
            or (framework.verified_only and not verified_auth)
        ):
            pairs.append((_as.AUTH_STATUS_NOT_DETERMINED, _as.AUTH_REASON_UNRESOLVED_GUARD))
        elif "continue" in outs:
            pairs.append((_as.AUTH_STATUS_NOT_DETERMINED, _as.AUTH_REASON_SETTING_DEPENDENT))
        else:
            pairs.append((_as.AUTH_STATUS_PROTECTED, None))
            syms.append(g.symbol or g.name)
            evidences.append(guard_refusals[0] if guard_refusals else "")
    status, reason = _as.combine_auth_status_pairs(pairs or [(_as.AUTH_STATUS_PUBLIC, None)])
    return AuthResolutionResult(
        status, reason, syms, list(dict.fromkeys(files)), stubs, states != [{}], evidences
    )
