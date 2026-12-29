"""Decorators above a login guard that surely leave the guard in force."""

from __future__ import annotations

import re
from typing import Any

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from arch_indexer.core.auth_resolver import (
    _PY_OTHER_ERRORS,
    _PY_REDIRECTS,
    _PY_RESPONSES,
    EXPRESS_SEMANTICS,
    LIBRARY_ASKS,
    LIBRARY_LOGINS,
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
    _walk,
)
from arch_indexer.core.drf_views import _NEUTRAL_DECORATORS

# Methods of library objects that only register or describe the function they get.
_REGISTERS = {
    "flask": {"route", "get", "post", "put", "patch", "delete", "endpoint"},
    "flask_restx": {"route", "doc", "param", "expect", "response", "marshal_with", "hide"},
    "flask_wtf": {"exempt"},
    "flask_limiter": {"limit", "shared_limit", "exempt"},
    "aiohttp": {"route", "view", "get", "post", "put", "delete", "patch", "options", "head"},
    "fastapi": {
        "route",
        "api_route",
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "options",
        "head",
        "trace",
    },
    "ninja": {
        "api_route",
        "api_operation",
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "options",
        "head",
    },
}
_WHO = re.compile(r"req:(g\.|session|.*(user|auth|token|login|meta|headers|cookies))", re.I)
_NAMES = {"__name__", "__qualname__", "__module__", "__doc__"}
_LOG_CALL = re.compile(
    r"^(?:[\w.]*\.)?(?:log|logger|logging)\."
    r"(?:debug|info|warning|warn|error|critical|exception|log)$"
)
_REQ = Val("req", "")
_PARSER = Parser(Language(tspython.language()))


def is_empty(n: Node | None) -> bool:
    """Whether a call makes a redirect, an error, or a 204/304 response without content."""
    if n is None or n.type != "call":
        return False
    short = re.split(r"\W", _txt(_f(n, "function")))[-1]
    if short in _PY_REDIRECTS | _PY_OTHER_ERRORS:
        return True
    args = [a for a in _kids(_f(n, "arguments")) if a.type != "comment"]
    status = [a for a in args if _txt(_f(a, "name")) == "status"]
    code = _txt(_f(status[0], "value")) if status else ""
    return short in _PY_RESPONSES and (code[:1] in {"4", "5"} or code in {"204", "304"})


def _hands_name_to_call(call_node: Node, name: str) -> bool:
    """Whether ``call_node`` passes ``name`` directly as an argument."""
    args_node = _f(call_node, "arguments")
    for arg in _kids(args_node):
        val = _f(arg, "value") if arg.type == "keyword_argument" else arg
        if val is not None and val.type in {"list_splat", "dictionary_splat"}:
            val = _kids(val)[0] if _kids(val) else None
        if val is not None and val.type == "identifier" and _txt(val) == name:
            return True
    return False


def _post_call_safe(fn: Node, n: Node, up: Node, name: str) -> bool:
    """Whether code after ``name = f(...)`` only reads, sets headers/cookies, logs, or returns."""
    for c in _walk(fn):
        if c.start_byte <= n.start_byte:
            continue
        if c.type == "return_statement":
            if _txt(_kids(c)[0] if _kids(c) else None) != name:
                return False
        elif c.type == "assignment":
            left = _f(c, "left")
            left_txt = re.sub(r"\s+", "", _txt(left))
            if c != up and left_txt == name:
                if not is_empty(_f(c, "right")):
                    return False
            elif left is not None and left.type == "subscript":
                obj_txt = re.sub(r"\s+", "", _txt(_f(left, "value")))
                if obj_txt not in {name, f"{name}.headers"} and (
                    obj_txt == name or obj_txt.startswith(f"{name}.")
                ):
                    return False
            elif left_txt.startswith(f"{name}."):
                return False
        elif c.type == "augmented_assignment":
            left_txt = re.sub(r"\s+", "", _txt(_f(c, "left")))
            if left_txt == name or left_txt.startswith(f"{name}."):
                return False
        elif c.type == "call":
            fn_txt = re.sub(r"\s+", "", _txt(_f(c, "function")))
            if fn_txt in {f"{name}.set_cookie", f"{name}.delete_cookie"}:
                continue
            if fn_txt.endswith((".set_cookie", ".delete_cookie")):
                return False
            if fn_txt == name or fn_txt.startswith(f"{name}."):
                return False
            if _hands_name_to_call(c, name) and not _LOG_CALL.match(fn_txt):
                return False
    return True


def hands_back(n: Node) -> bool:
    """Whether what the guard answers is what the wrapper returns, whatever that is."""
    up = n.parent
    while up is not None and up.type in {
        "await",
        "parenthesized_expression",
        "argument_list",
        "call",
    }:
        if up.type == "call" and _txt(_f(up, "function")).rsplit(".", 1)[-1] != "make_response":
            return False
        up = up.parent
    name = _txt(_f(up, "left")) if up is not None and up.type == "assignment" else ""
    if up is None or not (up.type in {"return_statement", "lambda"} or name.isidentifier()):
        return False
    fn = up
    while fn.type not in {"function_definition", "lambda"}:
        if fn.type == "try_statement":
            if any(c.type == "except_clause" for c in _kids(fn)):
                return False  # an ``except`` may answer in the place of a guard that raises
            if any(
                x.type == "return_statement"
                for c in _kids(fn)
                if c.type == "finally_clause"
                for x in _walk(c)
            ):
                return False
        elif fn.type == "with_statement":
            return False
        if fn.parent is None:
            return False
        fn = fn.parent
    return _post_call_safe(fn, n, up, name) if name else True


class OuterReader(PythonReader):
    """Runs a decorator around a guard that is not read here: ``next`` is the guard."""

    def __init__(self, project: Any) -> None:
        super().__init__()
        self.project = project

    def neutral(self, module: str, text: str, vet: Any = None) -> bool:
        """Whether ``@text`` hands an unchanged stranger to the guard, or turns them away."""
        head = re.split(r"[(#]", text, maxsplit=1)[0]
        name = re.sub(r"\s+", "", head)
        if self.registers(module, name):
            return True
        target = self.project.guard_target(name, module)
        if target is None:
            return False
        if target.kind == "library":
            lib = target.library_name or ""
            return lib in LIBRARY_LOGINS | LIBRARY_ASKS.keys() or bool(
                _NEUTRAL_DECORATORS.match(lib)
            )
        self.vet = vet
        called = text[len(head) :].lstrip().startswith("(")
        ctx = _ResolveContext(self.project.guard_target, EXPRESS_SEMANTICS)
        guard = GuardRef(name, module, text if called else None)
        try:
            return self.analyze_function(target, guard, ctx, 0)[0] == ["continue"]
        finally:
            self.trees.clear()
            self.decls.clear()

    def registers(self, module: str, name: str) -> bool:
        obj, _, attr = name.rpartition(".")
        target = self.project.resolve(module, obj) if obj else None
        if not target or target[0] != "internal" or self.project.replaced(module, obj):
            return False
        facts = self.project.facts(target[1])
        made = self.project.resolve(target[1], facts.variables.get(target[2]) or "")
        lib = made[1].split(".", 1)[0] if made and made[0] == "external" else ""
        return attr in _REGISTERS.get(lib, ())

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        """``continue`` when the guard is still asked, or this path ends in an error."""
        try:
            got = Val(target.kind, target)
            if guard.call_text:
                root = self.parse(guard.call_text)
                got = self.invoke(got, self.args(_f(root, "arguments")))
            got = self.invoke(self.invoke(got, [Val("next")]), [_REQ] if not self.vet else [])
            # Both frameworks answer None with an error.
            safe = got == Val("lit", None) or (got.kind == "resp" and got.data)
            out = "continue" if safe else "unresolved"
        except RecursionError:
            return "unresolved"
        except _Exit as left:
            how = left.args[0]
            out = "continue" if how in {"handler", "throw"} else "unresolved"
        self.cmp_prefixes = []  # who the caller is does not matter: each answer must be safe
        return "unresolved" if any(_WHO.match(k) for k in self.env.maps[-1]) else out

    @staticmethod
    def parse(text: str) -> Node:
        """The call in a decorator's text."""
        root = _PARSER.parse(text.encode()).root_node
        node = _kids(_kids(root)[0])[0] if _kids(root) and _kids(_kids(root)[0]) else None
        if node is None or node.type != "call":
            raise _Exit("unresolved", UNDEF)
        return node

    def member(self, v: Val, key: str) -> Val:
        if v.kind == "next" and key not in _NAMES:
            raise _Exit("unresolved", UNDEF)  # ``f.__wrapped__`` is the view without its guard
        return super().member(v, key)

    def call(self, n: Node) -> Val:
        fn = _f(n, "function")
        name = re.sub(r"\s+", "", _txt(fn))
        if self.env.get(name, UNKNOWN).kind == "next":
            same = self.vet or self.same_request(_kids(_f(n, "arguments")))
            if not same or not hands_back(n):
                raise _Exit("unresolved", UNDEF)
            raise _Exit("handler", UNDEF)
        if self.vet and self.is_ours(name) and self.vet(self.fp, n):
            return UNKNOWN  # project code that surely leaves a stranger a stranger
        got = super().call(n)
        return Val("resp", "stop") if got.kind == "resp" and is_empty(n) else got

    def is_ours(self, name: str) -> bool:
        """Whether ``name`` is a function of the project, not one that was passed in."""
        if name.split(".", 1)[0] in self.env:
            return False
        target = self.ctx.resolve_name(name, self.fp)
        return target is not None and target.kind == "function"

    def same_request(self, args: list[Node]) -> bool:
        """Whether the guard gets the request that came in."""
        for a in args[:2]:
            if a.type == "list_splat":
                name = _txt(_kids(a)[0])
                return self.env.get(name, UNKNOWN) == Val("rest", "")
            if a.type == "identifier" and self.ev(a) == _REQ:
                return True
        return False

    def run(self, fn_data: Any, args: list[Val], promote: bool = False) -> Val:
        fn, scope, fp = fn_data
        for p in _kids(_f(fn, "parameters")):
            if p.type == "list_splat_pattern" and args and args[0] == _REQ:
                scope = scope.new_child({_txt(_kids(p)[0]): Val("rest", "")})
        return super().run((fn, scope, fp), args, promote)

    def stmt(self, n: Node | None) -> None:
        if n is not None and n.type == "try_statement":
            kinds = [c.type for c in _kids(n)]
            if kinds == ["block", "finally_clause"]:
                body, final_clause = _kids(n)
                final = _kids(final_clause)[-1]
                if not self.quiet(
                    Val("fn", (final, self.env, self.fp)),
                    {"return_statement", "raise_statement", "assignment", "augmented_assignment"},
                ):
                    raise _Exit("unresolved", UNDEF)
                try:
                    self.stmt(body)
                except _Exit as left:
                    if left.args[0] == "unresolved":
                        raise
                    self.stmt(final)
                    raise
                self.stmt(final)
                return
        return super().stmt(n)

    def unread(self, name: str, prop: str, args: list[Val], obj: Val | None = None) -> Val:
        if any(a.kind == "next" for a in args) and prop not in {
            "update_wrapper",
            "iscoroutinefunction",
        }:
            raise _Exit("unresolved", UNDEF)
        if not self.vet and args and _REQ in args:
            target = self.ctx.resolve_name(name, self.fp)
            on_request = self.env.get(name.split(".", 1)[0]) == _REQ
            library = target is not None and (target.library_name or "").startswith("django.")
            if not on_request and not library:
                raise _Exit("unresolved", UNDEF)
        return super().unread(name, prop, args, obj)
