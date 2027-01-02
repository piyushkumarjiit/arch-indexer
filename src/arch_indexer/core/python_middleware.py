# SPDX-License-Identifier: BUSL-1.1
"""FastAPI/Starlette middleware and Flask ``before_request`` login guard analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any

from tree_sitter import Node

from arch_indexer.core.auth_resolver import (
    CMP,
    EXPRESS_SEMANTICS,
    UNDEF,
    UNKNOWN,
    GuardRef,
    PythonReader,
    ResolvedTarget,
    Val,
    _Exit,
    _f,
    _kids,
    _ResolveContext,
    _txt,
)
from arch_indexer.core.auth_status import (
    AUTH_REASON_SETTING_DEPENDENT,
    AUTH_REASON_UNRESOLVED_GUARD,
)
from arch_indexer.core.fastapi_login import _HTTP_ERROR, _STATUS, only_raises

KNOWN_HARMLESS_MIDDLEWARES: frozenset[str] = frozenset(
    {
        "starlette.middleware.cors.CORSMiddleware",
        "fastapi.middleware.cors.CORSMiddleware",
        "starlette.middleware.gzip.GZipMiddleware",
        "fastapi.middleware.gzip.GZipMiddleware",
        "starlette.middleware.httpsredirect.HTTPSRedirectMiddleware",
        "fastapi.middleware.httpsredirect.HTTPSRedirectMiddleware",
        "starlette.middleware.trustedhost.TrustedHostMiddleware",
        "fastapi.middleware.trustedhost.TrustedHostMiddleware",
        "starlette.middleware.sessions.SessionMiddleware",
        "starlette.middleware.exceptions.ExceptionMiddleware",
        "starlette.middleware.errors.ServerErrorMiddleware",
        "starlette.middleware.wsgi.WSGIMiddleware",
    }
)


@dataclass(frozen=True)
class MiddlewareReg:
    """A registered app/router middleware or Flask ``before_request`` hook."""

    module: str
    kind: str  # "add_middleware" | "http_middleware" | "init_middleware" | "before_request"
    target_text: str
    line: int
    func_scope: str | None = None


@dataclass(frozen=True)
class MiddlewareOutcome:
    """Result of evaluating a middleware or ``before_request`` hook for one route."""

    verdict: str  # "protected" | "harmless" | "setting_dependent" | "unresolved"
    symbol: str
    evidence: str
    reason: str | None = None


def _is_http_error_target(resolver: Any, module: str, name: str) -> bool:
    target = resolver.resolve(module, name)
    return bool(target and target[0] == "external" and _HTTP_ERROR.match(target[1]))


def _find_fn_in_block(block: Node | None, name: str) -> Node | None:
    """Find ``function_definition`` ``name`` in ``block`` (unwrapping decorators)."""
    for c in _kids(block):
        if c.type == "function_definition" and _txt(_f(c, "name")) == name:
            return c
        if c.type == "decorated_definition":
            defn = _f(c, "definition")
            if (
                defn is not None
                and defn.type == "function_definition"
                and _txt(_f(defn, "name")) == name
            ):
                return defn
    return None


def _find_middleware_fn(root: Node | None, sym: str) -> Node | None:
    """Locate a middleware/hook ``function_definition`` (top-level, class method, or nested)."""
    if root is None or not sym:
        return None
    if "::" in sym:
        outer_sym, _, inner_sym = sym.partition("::")
        outer = _find_fn_in_block(root, outer_sym)
        return _find_fn_in_block(_f(outer, "body"), inner_sym) if outer is not None else None
    if "." in sym:
        cls_name, _, method_name = sym.partition(".")
        for c in _kids(root):
            defn = _f(c, "definition") if c.type == "decorated_definition" else c
            if (
                defn is not None
                and defn.type == "class_definition"
                and _txt(_f(defn, "name")) == cls_name
            ):
                return _find_fn_in_block(_f(defn, "body"), method_name)
        return None
    return _find_fn_in_block(root, sym)


def _route_path_test(route: str, how: str, text: Any) -> Val:
    """Evaluate path checks conservatively when ``route`` contains ``{...}`` or ``<...>`` params."""
    if not isinstance(text, str) or how not in {"is", "startsWith", "endsWith", "includes"}:
        return UNKNOWN
    fixed = re.split(r"[<{]", route, maxsplit=1)[0]
    if fixed == route:
        tests = {
            "is": route == text,
            "startsWith": route.startswith(text),
            "endsWith": route.endswith(text),
            "includes": text in route,
        }
        return Val("lit", tests[how])
    if how == "startsWith" and fixed.startswith(text):
        return Val("lit", True)
    if how == "includes" and text in fixed:
        return Val("lit", True)
    if how in {"is", "startsWith"} and not (text.startswith(fixed) or fixed.startswith(text)):
        return Val("lit", False)
    return Val("lit", False) if how == "is" and len(text) < len(fixed) else UNKNOWN


class MiddlewareReader(PythonReader):
    """Simulates a middleware or ``before_request`` hook for a caller without credentials."""

    def __init__(
        self,
        resolver: Any,
        route_path: str,
        route_method: str,
        *,
        mode: str = "http_middleware",
    ) -> None:
        super().__init__()
        self.resolver = resolver
        self.route_path = route_path
        self.route_method = route_method
        self.mode = mode  # "http_middleware" | "dispatch" | "asgi" | "before_request"
        self._const_stack: set[tuple[str, str]] = set()
        self.raised_http_exc = False

    def ev(self, n: Node | None) -> Val:
        t = n.type if n else "none"
        if t in {"set", "list", "tuple"}:
            items: list[Any] = []
            for c in _kids(n):
                if c.type in {"list_splat", "dictionary_splat"}:
                    return UNKNOWN
                v = self.ev(c)
                if v.kind != "lit":
                    return UNKNOWN
                items.append(v.data)
            return Val("seq", tuple(items))
        return super().ev(n)

    def _path_val(self) -> Val:
        if not self.route_path:
            return UNKNOWN
        if "{" in self.route_path or "<" in self.route_path:
            return Val("route_path", self.route_path)
        return Val("lit", self.route_path)

    def compare(self, n: Node) -> Val:
        kids = [c for c in n.children if c.type != "comment"]
        if len(kids) == 3:
            op = _txt(kids[1])
            if op in {"in", "not in"}:
                a, b = self.ev(kids[0]), self.ev(kids[2])
                if a.kind == "lit" and b.kind == "seq":
                    try:
                        hit = a.data in b.data
                    except TypeError:
                        return UNKNOWN
                    return Val("lit", hit is (op == "in"))
                if a.kind == "route_path" and b.kind == "seq":
                    results = [
                        _route_path_test(a.data, "is", item)
                        if isinstance(item, str)
                        else Val("lit", False)
                        for item in b.data
                    ]
                    if any(r.kind == "lit" and r.data is True for r in results):
                        return Val("lit", op == "in")
                    if all(r.kind == "lit" and r.data is False for r in results):
                        return Val("lit", op == "not in")
                    return UNKNOWN
                if a.kind == "lit" and b.kind == "route_path":
                    res = _route_path_test(b.data, "includes", a.data)
                    if res.kind == "lit":
                        return Val("lit", res.data is (op == "in"))
                    return UNKNOWN
            if op in {"==", "!=", "is", "is not"}:
                a, b = self.ev(kids[0]), self.ev(kids[2])
                if {a.kind, b.kind} == {"route_path", "lit"}:
                    rp, lit = (a, b) if a.kind == "route_path" else (b, a)
                    res = _route_path_test(rp.data, "is", lit.data)
                    if res.kind == "lit":
                        return Val("lit", res.data is (op in {"==", "is"}))
                    return UNKNOWN
        return super().compare(n)

    def member(self, v: Val, key: str) -> Val:
        if v.kind == "req":
            if v.data == "" and key == "path" and self.route_path:
                return self._path_val()
            if v.data == "" and key == "url":
                return Val("req", "url")
            if v.data == "url" and key == "path" and self.route_path:
                return self._path_val()
            if v.data == "" and key == "method":
                if (
                    self.route_method
                    and "," not in self.route_method
                    and self.route_method != "ANY"
                ):
                    return Val("lit", self.route_method)
                return CMP
        return super().member(v, key)

    def imported(self, name: str) -> Val:
        val = super().imported(name)
        if val is not UNKNOWN:
            return val
        if self.fp:
            target = self.resolver.resolve(self.fp, name)
            if target and target[0] == "external":
                m = _STATUS.match(target[1])
                if m:
                    return Val("lit", int(m[1]))
            if target and target[0] == "internal":
                key = (target[1], target[2])
                if key not in self._const_stack:
                    facts = self.resolver.facts(target[1])
                    node = facts.string_const_nodes.get(target[2]) if facts else None
                    if node is not None and not facts.replaced(target[2]):
                        self._const_stack.add(key)
                        prev_fp = self.fp
                        self.fp = target[1]
                        try:
                            return self.ev(node)
                        finally:
                            self.fp = prev_fp
                            self._const_stack.discard(key)
        return UNKNOWN

    def is_error(self, fn: Node | None) -> bool:
        name = re.sub(r"\s+", "", _txt(fn))
        return bool(
            self.fp and name not in self.env and _is_http_error_target(self.resolver, self.fp, name)
        )

    def call(self, n: Node) -> Val:
        fn = _f(n, "function")
        name = re.sub(r"\s+", "", _txt(fn))
        short = name.rsplit(".", 1)[-1]
        if fn and self.env.get(name, UNKNOWN).kind == "asgi_send":
            args = self.args(_f(n, "arguments"))
            if args and args[0].kind == "obj":
                msg_type = args[0].data.get("type", UNKNOWN)
                status = args[0].data.get("status", UNKNOWN)
                if (
                    msg_type.kind == "lit"
                    and msg_type.data == "http.response.start"
                    and status.kind == "lit"
                    and type(status.data) is int
                ):
                    is_login = status.data in {401, 403}
                    raise _Exit("return", Val("resp", is_login, at=self.here if is_login else ""))
            return UNKNOWN
        if self.mode == "asgi" and fn and name in {"self.app", "self._app"}:
            raise _Exit("handler", UNDEF)
        if self.is_error(fn):
            args = self.args(_f(n, "arguments"))
            kw = args.pop().data if args and args[-1].kind == "kw" else {}
            code = args[0] if args else kw.get("status_code", UNKNOWN)
            is_login = code.kind == "lit" and code.data in {401, 403}
            return Val("err", is_login, at=self.here if is_login else "")
        if fn is not None and fn.type == "attribute" and short in {"startswith", "endswith"}:
            obj = self.ev(_f(fn, "object"))
            args = self.args(_f(n, "arguments"))
            if obj.kind == "lit" and isinstance(obj.data, str) and len(args) == 1:
                arg = args[0]
                if arg.kind == "lit" and isinstance(arg.data, str):
                    return Val("lit", getattr(obj.data, short)(arg.data))
                if arg.kind == "seq" and all(isinstance(x, str) for x in arg.data):
                    return Val("lit", getattr(obj.data, short)(arg.data))
            if obj.kind == "route_path" and len(args) == 1:
                how = "startsWith" if short == "startswith" else "endsWith"
                arg = args[0]
                if arg.kind == "lit" and isinstance(arg.data, str):
                    return _route_path_test(obj.data, how, arg.data)
                if arg.kind == "seq" and all(isinstance(x, str) for x in arg.data):
                    results = [_route_path_test(obj.data, how, x) for x in arg.data]
                    if any(r.kind == "lit" and r.data is True for r in results):
                        return Val("lit", True)
                    if all(r.kind == "lit" and r.data is False for r in results):
                        return Val("lit", False)
                    return UNKNOWN
        if name in {"set", "frozenset", "tuple", "list"}:
            args = self.args(_f(n, "arguments"))
            if len(args) == 1 and args[0].kind == "seq":
                return args[0]
        if short in {
            "JSONResponse",
            "PlainTextResponse",
            "HTMLResponse",
            "ORJSONResponse",
            "UJSONResponse",
        }:
            args = self.args(_f(n, "arguments"))
            kw = args.pop().data if args and args[-1].kind == "kw" else {}
            codes = {
                a.data for a in [*args, *kw.values()] if a.kind == "lit" and type(a.data) is int
            }
            is_login = bool(codes & {401, 403})
            return Val("resp", is_login, at=self.here if is_login else "")
        return super().call(n)

    def stmt(self, n: Node | None) -> None:
        if n is not None and n.type == "try_statement":
            body, *rest = _kids(n)
            if any(c.type != "except_clause" or not only_raises(c) for c in rest):
                raise _Exit("unresolved", CMP)
            return self.stmt(body)
        if n is not None and n.type == "raise_statement" and _kids(n):
            what = _kids(n)[0]
            line_at = f"{self.fp}:{n.start_point[0] + 1}" if self.fp else self.here
            prev_here = self.here
            self.here = line_at
            try:
                if what.type == "identifier" and self.env.get(_txt(what), UNKNOWN).kind == "err":
                    err = self.env[_txt(what)]
                    if err.data and not err.at and line_at:
                        err = replace(err, at=line_at)
                    self.raised_http_exc = True
                    raise _Exit("throw", err)
                if what.type == "call" and self.is_error(_f(what, "function")):
                    err = self.ev(what)
                    if err.kind == "err" and err.data and not err.at and line_at:
                        err = replace(err, at=line_at)
                    self.raised_http_exc = True
                    raise _Exit("throw", err)
            finally:
                self.here = prev_here
        return super().stmt(n)

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        try:
            if target.kind != "function":
                return "unresolved"
            facts = self.resolver.facts(target.file_path)
            if facts is None:
                return "unresolved"
            sym = target.symbol or ""
            if target.file_path not in self.trees:
                self._decl(target.file_path, "__missing__", facts.source_bytes)
            node = _find_middleware_fn(self.trees.get(target.file_path), sym)
            if node is None or node.type != "function_definition":
                return "unresolved"
            if self.mode == "before_request":
                args: list[Val] = []
            elif self.mode == "http_middleware":
                args = [Val("req", ""), Val("next")]
            elif self.mode == "dispatch":
                args = [Val("obj", {"...": UNKNOWN}), Val("req", ""), Val("next")]
            elif self.mode == "asgi":
                scope = Val(
                    "obj",
                    {
                        "type": Val("lit", "http"),
                        "path": self._path_val() if self.route_path else Val("lit", ""),
                        "headers": Val("req", "headers"),
                        "...": UNKNOWN,
                    },
                )
                args = [Val("obj", {"...": UNKNOWN}), scope, UNKNOWN, Val("asgi_send")]
            else:
                return "unresolved"

            got = self.invoke(Val("fn", (node, self.env.new_child(), target.file_path)), args)
            if got.kind == "promise":
                got = got.data[1]
            if self.mode == "before_request" and got.kind == "lit" and got.data is None:
                return "continue"
            if got.kind == "resp":
                out = self.refuse(got.data)
                if out == "refused_auth":
                    self.refusal_at = got.at
                return out
            return "stopped_non_auth"
        except RecursionError:
            return "unresolved"
        except _Exit as left:
            how, val = left.args
            if how == "handler":
                return "continue"
            if how == "return":
                if self.mode == "before_request" and val.kind == "lit" and val.data is None:
                    return "continue"
                if val.kind == "resp":
                    try:
                        out = self.refuse(val.data)
                    except _Exit:
                        return "unresolved"
                    if out == "refused_auth":
                        self.refusal_at = val.at
                    return out
                return "stopped_non_auth"
            if how == "throw":
                try:
                    out = self.refuse(bool(val.data))
                except _Exit:
                    return "unresolved"
                if out == "refused_auth":
                    self.refusal_at = val.at
                return out
            return "unresolved"


def _resolve_middleware_callable(resolver: Any, reg: MiddlewareReg) -> tuple[str, str, str] | None:
    """Resolve ``reg`` to ``(module, symbol, reader_mode)``, or ``None`` if harmless/external."""
    if reg.kind == "before_request":
        if "::" in reg.target_text:
            return reg.module, reg.target_text, "before_request"
        target = resolver.resolve(reg.module, reg.target_text)
        if target is None and reg.func_scope and "." not in reg.target_text:
            return reg.module, f"{reg.func_scope}::{reg.target_text}", "before_request"
        if target is None or target[0] != "internal":
            return None
        return target[1], target[2], "before_request"

    if reg.kind == "http_middleware":
        return reg.module, reg.target_text, "http_middleware"

    # add_middleware / init_middleware -> class
    target = resolver.resolve(reg.module, reg.target_text)
    if target is None:
        return None
    if target[0] == "external":
        return None  # handled by caller via KNOWN_HARMLESS_MIDDLEWARES check
    if target[0] != "internal":
        return None
    cls_mod, cls_name = target[1], target[2]
    facts = resolver.facts(cls_mod)
    if facts is None:
        return None
    methods = facts.class_methods.get(cls_name, set())
    if "dispatch" in methods:
        return cls_mod, f"{cls_name}.dispatch", "dispatch"
    if "__call__" in methods:
        return cls_mod, f"{cls_name}.__call__", "asgi"
    return None


def evaluate_middleware_reg(
    resolver: Any,
    reg: MiddlewareReg,
    route_path: str,
    route_method: str,
    *,
    bad_exception_handler: bool = False,
) -> MiddlewareOutcome:
    """Evaluate a registered middleware or ``before_request`` hook for one route."""
    symbol_label = reg.target_text.rsplit("::", 1)[-1]
    reg_ev = f"{reg.module}:{reg.line}"

    if reg.kind in ("add_middleware", "init_middleware"):
        ext = resolver.resolve(reg.module, reg.target_text)
        if ext and ext[0] == "external":
            if ext[1] in KNOWN_HARMLESS_MIDDLEWARES:
                return MiddlewareOutcome("harmless", symbol_label, "")
            return MiddlewareOutcome(
                "unresolved",
                symbol_label,
                "",
                AUTH_REASON_UNRESOLVED_GUARD,
            )

    resolved = _resolve_middleware_callable(resolver, reg)
    if resolved is None:
        return MiddlewareOutcome("unresolved", symbol_label, "", AUTH_REASON_UNRESOLVED_GUARD)

    fn_mod, fn_sym, mode = resolved
    if "::" in fn_sym or "." in fn_sym:
        fn_facts = resolver.facts(fn_mod)
        if fn_facts is None:
            return MiddlewareOutcome("unresolved", symbol_label, "", AUTH_REASON_UNRESOLVED_GUARD)
        target = ResolvedTarget("function", None, fn_mod, fn_facts.source_bytes, fn_sym)
    else:
        target = resolver.guard_target(fn_sym, fn_mod)
        if target is None or target.kind != "function":
            return MiddlewareOutcome("unresolved", symbol_label, "", AUTH_REASON_UNRESOLVED_GUARD)

    reader = MiddlewareReader(resolver, route_path, route_method, mode=mode)
    ctx = _ResolveContext(resolver.guard_target, EXPRESS_SEMANTICS)
    outs, _ = reader.analyze_function(target, GuardRef(fn_sym, fn_mod), ctx, 0)
    out_set = set(outs)

    if out_set == {"continue"}:
        return MiddlewareOutcome("harmless", symbol_label, "")

    if out_set == {"refused_auth"}:
        if reader.raised_http_exc and bad_exception_handler:
            return MiddlewareOutcome("unresolved", symbol_label, "", AUTH_REASON_UNRESOLVED_GUARD)
        ev = ctx.refusals[0] if ctx.refusals else reg_ev
        return MiddlewareOutcome("protected", symbol_label, ev)

    if "refused_auth" in out_set and "continue" in out_set:
        return MiddlewareOutcome(
            "setting_dependent", symbol_label, "", AUTH_REASON_SETTING_DEPENDENT
        )

    return MiddlewareOutcome("unresolved", symbol_label, "", AUTH_REASON_UNRESOLVED_GUARD)
