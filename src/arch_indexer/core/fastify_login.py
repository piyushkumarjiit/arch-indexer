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
    local,
    options,
    params,
    plain_params,
)

_DOES = {"expression_statement", "return_statement"}
# All that a log line in a hook may hold: no name, no ``this``, nothing worked out.
_LITERAL = {"arguments", "object", "pair", "array", "property_identifier", "comment"}
_LITERAL |= {"string", "string_fragment", "escape_sequence", "template_string"}
_LITERAL |= {"number", "true", "false", "null"}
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
    known = {f"{name}.log.{level}" for name in given[:1] for level in LEVELS}
    args_node = _f(call, "arguments")
    return (
        _txt(fn) in known
        and args_node is not None
        and all(c.type in _LITERAL for c in _walk(args_node))
    )


def _checks(n: Node | None, request: str) -> bool:
    return bool(n and n.type == "call_expression" and _txt(n) == f"{request}.jwtVerify()")


def _verifies(n: Node | None, request: str) -> bool:
    """``[return] await request.jwtVerify()``, or ``return request.jwtVerify()``."""
    if n is None or n.type not in _DOES or not _kids(n):
        return False
    waited = n.type == "return_statement" or _kids(n)[0].type == "await_expression"
    return waited and _checks(_statement(n), request)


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
    return ""


def hook_shape(n: Node) -> str:
    return shape(local(n) if n.type in _NAMED else n)


class FastifyLogin:
    """The login rule of every Fastify route of a unit."""

    def __init__(self, unit: FastifyUnit) -> None:
        self.unit, self.unread = unit, ""
        try:
            unit.read()
            for hook in unit.hooks:
                if hook.kind in KINDS and not hook_shape(hook.code):
                    raise Unrecognised(f"{hook.kind} hook in {hook.rel}")
        except (Unrecognised, RecursionError) as stop:
            self.unread = str(stop) or "unread"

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
            if ours and hook_shape(hook.code) == GUARD:
                found.append((KINDS.index(hook.kind), _label(hook.code)))
        return min(found)

    def login(self, rel: str, at: int) -> list[str]:
        """The hooks that refuse a caller without a login on the route set up at ``at``."""
        known = self.unit.routes.get((rel, at)) if not self.unread else None
        if known is None:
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
            if kind == "preHandler" and "schema" in own:
                return []
            if i == refused:
                return [by]
            value = own.get(kind)
            listed = value is not None and value.type == "array"
            for n in _kids(value) if listed else [value] if value else []:
                found = hook_shape(bare(n) or n)
                if found == GUARD:
                    return [_label(n)]
                if not found:
                    return []
        return []


def _label(n: Node) -> str:
    named = n.type in _NAMED | {"member_expression"}
    return _txt(n) if named else f"<inline>@L{n.start_point[0] + 1}"
