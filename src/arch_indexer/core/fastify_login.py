"""Which Fastify routes surely need a login.

A route is ``protected`` only if every hook that runs before its handler, and every option or
decorator it depends on, matches a shape read here. Everything else stays ``not_determined``.
"""

from __future__ import annotations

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
)

_DOES = {"expression_statement", "return_statement"}
GUARD, HARMLESS = "guard", "harmless"
# What a route may say about itself; none of it runs before the hooks or changes an answer.
_ROUTE = "schema config handler url method path logLevel bodyLimit " + " ".join(KINDS)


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


def shape(fn: Node | None) -> str:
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
    request, reply = (params(fn) + ["", ""])[:2]
    if body.type != "statement_block":
        return GUARD if _checks(bare(body), request) else ""
    steps = [n for n in _kids(body) if not _logs(n, params(fn))]
    if not steps:
        return HARMLESS
    if _verifies(steps[0], request):
        return GUARD
    if steps[0].type != "try_statement" or len(steps) > 1 or _f(steps[0], "finalizer"):
        return ""
    tried, handler = _kids(_f(steps[0], "body")), _f(steps[0], "handler")
    if not tried or handler is None or not _verifies(tried[0], request):
        return ""
    after = [n for n in _kids(_f(handler, "body")) if not _logs(n, params(fn))]
    ends = after[-1:] and after[-1].type == "return_statement" and not _kids(after[-1])
    after = after[:-1] if ends else after
    if not after and len(tried) == 1:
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

    def hook(self, n: Node, rel: str, listed: bool) -> str:
        """The shape of a hook value. ``listed``: Fastify does not start if it is missing."""
        if n.type != "member_expression":
            return shape(local(n) if n.type in _NAMED else n)
        made = self.unit.decorated.get(_txt(_f(n, "property")), [])
        if not listed or (rel, n.start_byte) not in self.unit.reads or len(made) != 1:
            return ""
        return self.hook(*made[0], False)

    def covers(self, hook: Hook) -> bool:
        """Whether ``addHook`` surely runs: a plain statement where the instance is set up."""
        at = hook.call.parent
        block = at.parent if at and at.type == "expression_statement" else None
        if block is None or block.start_byte != self.unit.blocks.get(hook.scope):
            return False
        before = [n for n in _kids(block) if n.start_byte < at.start_byte]
        left = any(
            x.type == "return_statement"
            and around(x, _FN | {"program"}) == around(at, _FN | {"program"})
            for n in before
            for x in _walk(n)
        )
        return not left and self.unit.started.get(hook.scope, at.start_byte) >= at.start_byte

    def refusal(self, scope: Scope) -> tuple[int, str]:
        """The first kind of hook that refuses the caller for all routes of a scope."""
        found = [(len(KINDS), "")]
        for hook in self.unit.hooks:
            ours = hook.kind in KINDS and hook.scope == scope and self.covers(hook)
            if ours and self.hook(hook.code, hook.rel, True) == GUARD:
                found.append((KINDS.index(hook.kind), _label(hook.code)))
        return min(found)

    def login(self, rel: str, at: int) -> list[str]:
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
        refused, by = self.refusal(scope)
        for i, kind in enumerate(KINDS):
            if kind == "preHandler" and not _keeps_headers(own.get("schema")):
                return []
            if i == refused:
                return [by]
            value = own.get(kind)
            listed = value is not None and value.type == "array"
            for n in _kids(value) if listed else [value] if value else []:
                found = self.hook(bare(n) or n, rel, listed)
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
