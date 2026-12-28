"""Which Fastify routes surely need a login.

A route is ``protected`` only if every hook that runs before its handler, and every option or
decorator it depends on, matches a shape read here. Everything else stays ``not_determined``.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from tree_sitter import Node

from arch_indexer.core.auth_resolver import _FN, _f, _kids, _txt, _walk
from arch_indexer.core.fastify_unit import (
    _NAMED,
    KINDS,
    LEVELS,
    FastifyUnit,
    Hook,
    Scope,
    Unrecognised,
    args,
    around,
    bare,
    literal,
    local,
    options,
    params,
    plain_keys,
    plain_params,
    real_console,
    text,
)

_DOES = {"expression_statement", "return_statement"}
_LEAVES = ([], ["true"])
_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH"}
GUARD, HARMLESS = "guard", "harmless"
# What a route may say about itself; none of it runs before the hooks or changes an answer.
_ROUTE = "schema config handler url method path logLevel bodyLimit " + " ".join(KINDS)


class Route(NamedTuple):
    path: str
    method: str
    sure: bool  # no prefix is missing from the path


def _statement(n: Node) -> Node | None:
    """What a statement does, without ``return``, ``await`` and brackets."""
    return bare(_kids(n)[0]) if n.type != "try_statement" and _kids(n) else None


def _logs(n: Node, given: list[str]) -> bool:
    """A log line of fixed text: a logger someone replaced gets nothing it could answer with."""
    call = _statement(n) if n.type == "expression_statement" else None
    fn = _f(call, "function")
    on, how = _txt(_f(fn, "object")), _txt(_f(fn, "property"))
    real = how in LEVELS and on in {f"{name}.log" for name in given[:1]}
    real = real or (on == "console" and how in LEVELS | {"log"} and real_console(n))
    args_node = _f(call, "arguments")
    return real and args_node is not None and literal(args_node)


def _checks(n: Node | None, request: str) -> bool:
    return bool(n and n.type == "call_expression" and _txt(n) == f"{request}.jwtVerify()")


def _verifies(n: Node | None, request: str) -> bool:
    """``[return] await request.jwtVerify()``, or ``return request.jwtVerify()``."""
    if n is None or n.type not in _DOES or not _kids(n):
        return False
    waited = n.type == "return_statement" or _kids(n)[0].type == "await_expression"
    return waited and _checks(_statement(n), request)


def _refuses(n: Node, reply: str, error: str) -> bool:
    """``reply.code(401).send(...)`` with 401 or 403 and fixed text, or ``reply.send(error)``."""
    call = _statement(n) if n.type in _DOES else None
    fn = _f(call, "function")
    if call is None or _txt(_f(fn, "property")) != "send" or not reply:
        return False
    on, sent = _txt(_f(fn, "object")), args(call)
    if on == reply:
        return len(sent) == 1 and sent[0].type == "identifier" and _txt(sent[0]) == error
    codes = {f"{reply}.{how}({code})" for how in ("code", "status") for code in (401, 403)}
    return on in codes and all(map(literal, sent))


def _needs_header(n: Node, request: str) -> bool:
    """``const x = request.headers.authorization.split(...)``: throws without the header."""
    values = _kids(n) if n.type == "lexical_declaration" else []
    at = bare(_f(values[0], "value")) if len(values) == 1 else None
    while at is not None and all(c.type != "optional_chain" for c in at.children):
        on = bare(_f(at, "object"))
        if _txt(_f(at, "property")) == "split":
            same = _txt(on) == f"{request}.headers.authorization"
            return same and on is not None and on.type == "member_expression"
        at = on or bare(_f(at, "function"))
    return False


def _needs_session(n: Node, request: str, reply: str) -> bool:
    """``if (!request.session.user) { reply.unauthorized(...) }``."""
    inner = _kids(_f(n, "consequence"))
    if n.type != "if_statement" or _f(n, "alternative") or not inner or not reply:
        return False
    call = _statement(inner[0]) if inner[0].type in _DOES else None
    refuses = _txt(_f(call, "function")) == f"{reply}.unauthorized"
    refuses = refuses and len(inner) == 1 and literal(_f(call, "arguments"))
    return refuses and _txt(bare(_f(n, "condition"))) == f"!{request}.session.user"


def _lets_by(n: Node, request: str) -> list[tuple[str, str]] | None:
    """The tests of ``if (request.url === "/login" && ...) return``; they all have to hold."""
    then = _f(n, "consequence")
    inner = _kids(then) if then and then.type == "statement_block" else [then]
    if n.type != "if_statement" or _f(n, "alternative") or len(inner) != 1:
        return None
    if inner[0].type != "return_statement" or [_txt(c) for c in _kids(inner[0])] not in _LEAVES:
        return None
    todo, tests = [bare(_f(n, "condition"))], []
    while todo:
        t = todo.pop()
        left, right, op = bare(_f(t, "left")), bare(_f(t, "right")), _txt(_f(t, "operator"))
        fn, given = _f(t, "function"), args(t) if t and t.type == "call_expression" else []
        if op == "&&":
            todo += [left, right]
        elif op == "===" and _txt(left) in {f"{request}.url", f"{request}.method"} and text(right):
            tests.append(("is" if _txt(left).endswith("url") else "method", _txt(right)))
        elif _txt(fn) == f"{request}.url.startsWith" and len(given) == 1 and text(given[0]):
            tests.append(("startsWith", _txt(given[0])))
        else:
            return None
    return tests


def _surely_not(route: str, method: str, how: str, wanted: str) -> bool:
    """Whether no request for this route passes the test; the caller writes the URL."""
    if how == "method":
        return wanted not in {method, "HEAD", "OPTIONS"} and method in _METHODS
    route, wanted = route.lower(), wanted.lower()
    if "%" in wanted or not wanted.startswith("/") or wanted.startswith("//"):
        return False
    fixed = re.split(r"[:*{?(\[]", route)[0]
    base = fixed.rstrip("/")
    if wanted.startswith(base):
        return fixed == route and re.match(r"/?[^/?#;]", wanted[len(base) :]) is not None
    return how == "is" or not base.startswith(wanted)


def _checks_all(steps: list[Node], request: str, route: Route | None) -> bool:
    """Drops the exemptions at the start of ``steps``; false when one may let the route by."""
    while steps and (tests := _lets_by(steps[0], request)) is not None:
        surely = route and any(_surely_not(route.path, route.method, *t) for t in tests)
        if route and not (route.sure and surely):
            return False
        steps.pop(0)
    return True


def shape(fn: Node | None, route: Route | None = None) -> str:
    """What a hook function does for a caller without a login, when its shape is known."""
    body = _f(fn, "body")
    if (
        fn is None
        or fn.type not in _FN
        or body is None
        or not plain_params(fn)
        or len(params(fn)) > 2
    ):
        return ""
    if route and not shape(fn):  # the rest of the hook runs too, when an exemption is not taken
        return ""
    request, reply = (params(fn) + ["", ""])[:2]
    if body.type != "statement_block":
        return GUARD if _checks(bare(body), request) else ""
    steps = [n for n in _kids(body) if not _logs(n, params(fn))]
    if not _checks_all(steps, request, route) or not steps:
        return HARMLESS
    if _verifies(steps[0], request):
        return GUARD
    if len(steps) == 1 and _needs_session(steps[0], request, reply):
        return GUARD
    if steps[0].type != "try_statement" or len(steps) > 1 or _f(steps[0], "finalizer"):
        return ""
    tried, handler = _kids(_f(steps[0], "body")), _f(steps[0], "handler")
    if not _checks_all(tried, request, route):
        return HARMLESS
    if not tried or handler is None:
        return ""
    if not (verifies := _verifies(tried[0], request)) and not _needs_header(tried[0], request):
        return ""
    after = [n for n in _kids(_f(handler, "body")) if not _logs(n, params(fn))]
    ends = after[-1:] and after[-1].type == "return_statement" and not _kids(after[-1])
    after = after[:-1] if ends else after
    if not after and len(tried) == 1 and verifies:
        return HARMLESS
    error = _txt(_f(handler, "parameter"))
    return GUARD if len(after) == 1 and _refuses(after[0], reply, error) else ""


class FastifyLogin:
    """The login rule of every Fastify route of a unit."""

    def __init__(self, unit: FastifyUnit) -> None:
        self.unit, self.unread = unit, ""
        try:
            unit.read()
            for hook in unit.hooks:
                if hook.kind in KINDS and not self.hook(hook.code, hook.rel, True):
                    raise Unrecognised(f"{hook.kind} hook in {hook.rel}")
        except (Unrecognised, RecursionError) as stop:
            self.unread = str(stop) or "unread"

    def hook(self, n: Node, rel: str, listed: bool, route: Route | None = None) -> str:
        """The shape of a hook value. ``listed``: Fastify does not start if it is missing."""
        if n.type != "member_expression":
            return shape(local(n) if n.type in _NAMED else n, route)
        made = self.unit.decorated.get(_txt(_f(n, "property")), [])
        if not listed or (rel, n.start_byte) not in self.unit.reads or len(made) != 1:
            return ""
        return self.hook(*made[0], False, route)

    def covers(self, hook: Hook) -> bool:
        """Whether ``addHook`` surely runs: a plain statement where the instance is set up."""
        at = hook.call.parent
        block = at.parent if at and at.type == "expression_statement" else None
        if block is None or block.start_byte != self.unit.blocks.get(hook.scope):
            return False
        before = [n for n in _kids(block) if n.start_byte < at.start_byte]
        left = any(
            (
                x.type == "return_statement"
                or (x.type == "await_expression" and x.start_byte >= hook.scope[1])
            )
            and around(x, _FN | {"program"}) == around(at, _FN | {"program"})
            for n in before
            for x in _walk(n)
        )
        return not left and self.unit.started.get(hook.scope, at.start_byte) >= at.start_byte

    def refusal(
        self,
        scope: Scope,
        route: Route,
        seen: tuple[Scope, ...] = (),
        *,
        at_pos: int | None = None,
        up: bool = True,
    ) -> tuple[int, str]:
        """The first kind of hook that refuses the caller for all routes of a scope."""
        found = [(len(KINDS), "")]
        for hook in self.unit.hooks:
            ours = hook.kind in KINDS and hook.scope == scope and self.covers(hook)
            if ours and self.hook(hook.code, hook.rel, True, route) == GUARD:
                found.append((KINDS.index(hook.kind), _label(hook.code)))
        for fp_child, fp_pos in self.unit.fp_mounts.get(scope, ()):
            if fp_child not in seen and (at_pos is None or fp_pos < at_pos):
                found.append(
                    self.refusal(fp_child, route, (*seen, scope), at_pos=None, up=False)
                )
        mounts = self.unit.mounts.get(scope, [])
        if up and mounts and scope not in seen:
            above = [
                min(
                    (
                        self.refusal(
                            s,
                            route,
                            (*seen, scope),
                            at_pos=self.unit.mount_pos.get((s, scope), -1),
                        )
                        for s in any_of
                    ),
                    default=(len(KINDS), ""),
                )
                for any_of in mounts
            ]
            found.append(max(above))
        return min(found)

    def login(self, rel: str, at: int, path: str, method: str) -> list[str]:
        """The hooks that refuse a caller without a login on the route set up at ``at``."""
        known = self.unit.routes.get((rel, at)) if not self.unread else None
        if known is None or not self.unit.known(known[1]):
            return []
        call, scope = known
        given, is_route = args(call), _txt(_f(_f(call, "function"), "property")) == "route"
        if len(given) != 1 if is_route else len(given) not in {2, 3}:
            return []
        last = given[-1]
        opts = given[1] if len(given) == 3 else last if is_route or last.type == "object" else None
        if opts is None and last.type not in _FN:
            return []
        try:
            own = options(opts, _ROUTE)
        except Unrecognised:
            return []
        if (config := own.get("config")) and any(n.type in _FN | _NAMED for n in _walk(config)):
            return []  # the rate limit plugin may call it with the request
        if is_route:
            fixed_path = ("url" in own or "path" in own) and all(
                text(own[k]) is not None for k in ("url", "path") if k in own
            )
            method_node = own.get("method")
            fixed_method = method_node is not None and (
                text(method_node) is not None
                or (
                    method_node.type == "array"
                    and all(text(c) is not None for c in _kids(method_node))
                )
            )
            fixed = fixed_path and fixed_method
        else:
            fixed = text(given[0]) is not None
        once = all(len(m) == 1 for m in self.unit.mounts.values())
        sure = once and self.unit.apps > 0 and not self.unit.prefixed and fixed
        route = Route(path, method, sure)
        refused, by = self.refusal(scope, route, at_pos=at)
        for i, kind in enumerate(KINDS):
            if kind == "preHandler" and not _keeps_headers(own.get("schema")):
                return []
            if i == refused:
                return [by]
            value = own.get(kind)
            listed = value is not None and value.type == "array"
            for n in _kids(value) if listed else [value] if value else []:
                found = self.hook(bare(n) or n, rel, listed, route)
                if found == GUARD:
                    return [_label(n)]
                if not found:
                    return []
        return []


def _keeps_headers(schema: Node | None) -> bool:
    """Whether validation leaves the headers alone: a schema may fill in a missing one."""
    if schema is None:
        return True
    return schema.type == "object" and plain_keys(schema) and b"headers" not in (schema.text or b"")


def _label(n: Node) -> str:
    named = n.type in _NAMED | {"member_expression"}
    return _txt(n) if named else f"<inline>@L{n.start_point[0] + 1}"
