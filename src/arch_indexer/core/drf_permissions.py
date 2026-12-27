"""Login rules of Django REST Framework views, for a caller who is not signed in.

Project code is not run. It is matched with two shapes: ``refuses`` for ``has_permission()`` and
``appends`` for ``get_permissions()``. Any other code leaves the route not determined.
"""

from __future__ import annotations

import re

from tree_sitter import Node

from arch_indexer.core import auth_status as _as
from arch_indexer.core.auth_resolver import ResolvedTarget, Val, _Exit, _f, _kids, _txt, _walk
from arch_indexer.core.drf_views import (
    AUTHENTICATORS,
    DRF,
    HELPERS,
    HOOKS,
    MUTATORS,
    PERMS,
    RULES,
    VIEW_BASES,
    Cls,
    DrfViews,
    Given,
    Items,
    flat,
    head,
    unread,
)

_API_VIEW = "rest_framework.decorators.api_view"
_POLICY = {f"rest_framework.decorators.{rule}": rule for rule in RULES}
_TRANSLATE = re.compile(r"django\.utils\.translation\.gettext(_lazy)?$")
# Set on any object of the project, these may change how a permission is made or what it answers.
_MAKERS = {"__init__", "__new__", "__class__", "__bases__", "__dict__"}
_CODE = {"__code__", "__defaults__", "__kwdefaults__"}
_PARTS = {"op1_class", "op2_class", "operator_class"}
# The same for what a test of ``request.user`` gives.
_USER = {"is_authenticated", "is_anonymous", "__bool__", "__len__", "Request.user"}
_WRAPPERS = {"@staticmethod", "@classmethod"}
# Errors that answer 403.
_REFUSALS = re.compile(r"(rest_framework|django\.core)\.exceptions\.PermissionDenied$")


class DrfReader(DrfViews):
    """Decides from DRF's own permission classes; project code only in two shapes."""

    # -- values ----------------------------------------------------------------------------

    def at(self, fp: str, node: Node) -> Val:
        """Evaluate an expression of module ``fp``."""
        saved, self.fp = self.fp, fp
        try:
            return self.ev(node)
        finally:
            self.fp = saved

    def items(self, v: Val) -> Items:
        if not isinstance(v.data, Items):
            raise unread()
        return v.data

    def ev(self, n: Node | None) -> Val:
        t = n.type if n else "none"
        if t in {"list", "tuple"}:
            out = Items()
            for c in _kids(n):
                if c.type == "list_splat":
                    out.extend(self.items(self.ev(_kids(c)[0])))
                else:
                    out.append(self.ev(c))
            return Val("obj", out)
        if t == "string":
            return Val("lit", _txt(n).strip("\"'"))
        if t == "binary_operator" and _txt(_f(n, "operator")) == "+":
            a, b = self.ev(_f(n, "left")), self.ev(_f(n, "right"))
            return Val("obj", Items([*self.items(a), *self.items(b)]))
        if t == "binary_operator" and (op := _txt(_f(n, "operator"))) in {"&", "|"}:
            return Val("perm", (op, self.ev(_f(n, "left")), self.ev(_f(n, "right"))))
        if t == "unary_operator" and _txt(n).startswith("~"):
            return Val("perm", ("~", self.ev(_f(n, "argument"))))
        if t == "parenthesized_expression":
            return self.ev(_kids(n)[0])
        if t in {"identifier", "attribute"}:
            return self.named(re.sub(r"\s+", "", _txt(n)), n)
        raise unread()

    def named(self, name: str, n: Node | None) -> Val:
        """A module-level name: a class, or the value assigned to it."""
        cls = self.cls_named(name, self.fp)
        node, _ = self.definition(cls)
        if {name.rpartition(".")[2], cls[1].rpartition(".")[2]} & self.assigned:
            raise unread()  # ``module.name = ...`` in some module
        if not cls[0] or (node is not None and node.type == "class_definition"):
            return Val("cls", cls)
        # A list that the module changes later, or a value that is defined by itself.
        change = rf"\b{cls[1]}\s*(\.\s*{MUTATORS}\b|(\[[^\]]*\]\s*)+=(?!=)|[-+*|&^]=)"
        change += rf"|\b(del|global)\b[^\n]*\b{cls[1]}\b"
        if node is None or cls in self.stack or re.search(change, _txt(self.trees[cls[0]])):
            raise unread()
        self.stack.append(cls)
        try:
            got = self.at(cls[0], node)
        finally:
            self.stack.pop()
        if not self.sole(cls, apart=True):
            raise unread()  # another module or another name could change it
        return got

    # -- verdicts --------------------------------------------------------------------------

    def rule(self, cls: Cls, name: str) -> Items:
        """The view's ``permission_classes`` or ``authentication_classes``."""
        hit = self.find(cls, name)
        if name in self.given:
            if hit and hit[2]:  # a descriptor could keep a value of its own
                self.items(self.at(hit[1][0], hit[2]))
            return self.items(self.at(*self.given[name]))
        if hit and hit[2]:
            return self.items(self.at(hit[1][0], hit[2]))
        if hit is None or not VIEW_BASES.match(hit[1][1]):
            raise unread()
        return self.default(f"DEFAULT_{name.upper()}")

    def combine(self, parts: list[Val], method: str, on: str = "C") -> str:
        """R: a login is needed. C: open. U: not known, and it may even sign the caller in.

        ``on`` is the answer that leaves the decision to the next part: C for ``&``, R for ``|``.
        """
        for p in parts:
            if (got := self.verdict(p, method)) != on:
                return got
        return on

    def verdict(self, p: Val, method: str) -> str:
        if p.kind == "perm":
            op, *parts = p.data
            if op == "~":
                return "C" if self.verdict(parts[0], method) == "R" else "U"
            return self.combine(parts, method, "R" if op == "|" else "C")
        if p.kind != "cls":
            return "U"
        if self.assigned & (_CODE | _USER):
            return "U"
        hit = self.find(p.data, "has_permission")
        own = [c for c in self.mro(p.data) or [] if c[0]]
        fine = "has_permission" not in self.assigned and all(map(self.sole, own))
        if hit and hit[2] and fine and self.refuses(hit[1][0], hit[2]):
            self.refusers.append(p.data[1])
            return "R"
        if hit is None or hit[2]:
            return "U"
        short = hit[1][1].removeprefix(PERMS)
        if short in {"DjangoModelPermissions", "DjangoObjectPermissions"}:
            short = "U" if self.find(p.data, "authenticated_users_only") else "IsAuthenticated"
        if short == "IsAuthenticatedOrReadOnly" and method != "ANY":
            short = "AllowAny" if method in {"GET", "HEAD", "OPTIONS"} else "IsAuthenticated"
        if short in {"IsAuthenticated", "IsAdminUser"}:
            self.refusers.append(p.data[1].rsplit(".", 1)[-1])
            return "R"
        return "C" if short in {"AllowAny", "BasePermission"} else "U"

    # -- project code ----------------------------------------------------------------------

    def made(self, p: Val) -> bool:
        """Whether DRF can make an instance of ``p`` without running code of the project."""
        if p.kind == "perm" and not self.assigned & (_PARTS | _MAKERS):
            return all(self.made(part) for part in p.data[1:])
        order = self.mro(p.data) if p.kind == "cls" else None
        if order is None or ("", "?") in order:
            return False
        own = [c for c in order if c[0]]
        if own and self.assigned & _MAKERS:
            return False
        for c in own:
            node, decs = self.definition(c)
            body = _kids(_f(node, "body"))
            if decs or not self.sole(c, apart=True) or not all(self.still(s, c[0]) for s in body):
                return False
        return True

    def still(self, s: Node, fp: str) -> bool:
        """Whether a line in the body of a permission is a text, a plain value or a method."""
        e = _kids(s)[0] if s.type == "expression_statement" else s
        if s.type == "decorated_definition" and {flat(d) for d in _kids(s)[:-1]} <= _WRAPPERS:
            e = _f(s, "definition") or s
            if not (self.fixed("staticmethod", fp, 0) and self.fixed("classmethod", fp, 0)):
                return False
        name = _txt(_f(e, "name") or _f(e, "left"))
        if name in {"message", "code"}:  # DRF reads these two from a permission that refuses
            fine = e.type == "assignment" and not _f(e, "type")  # Python runs an annotation
            return fine and self.is_message(_f(e, "right"), fp)
        if name and (
            head(s, "call", "named_expression") or "assignment" in {c.type for c in _kids(e)}
        ):
            return False
        if e.type == "assignment":
            if not name.isidentifier() or _f(e, "type"):
                return False
        elif e.type != "function_definition":
            return e.type == "pass_statement" or _is_text(e)
        return not name.startswith("__")

    def is_message(self, n: Node | None, fp: str) -> bool:
        """``"text"`` or ``_("text")``."""
        if n is None or n.type != "call":
            return _is_text(n)
        name, args = flat(_f(n, "function")), _kids(_f(n, "arguments"))
        known = _TRANSLATE.match(self.cls_named(name, fp)[1]) and self.fixed(name, fp, 1)
        return bool(known) and len(args) == 1 and _is_text(args[0])

    def stranger(self, n: Node | None, request: str) -> bool | None:
        """Whether a test of ``request.user`` holds for a stranger; ``None``: not read."""
        kids, what = _kids(n), flat(n).removeprefix(f"{request}.")
        if n is None or n.type == "parenthesized_expression":
            return self.stranger(kids[0], request) if kids else None
        if n.type == "not_operator":
            got = self.stranger(kids[0], request)
            return None if got is None else not got
        if n.type == "boolean_operator":
            got = self.stranger(_f(n, "left"), request)
            goes_on = got is (_txt(_f(n, "operator")) == "and")
            return self.stranger(_f(n, "right"), request) if goes_on else got
        if what == flat(n):
            return None
        known = {"user": True, "user.is_anonymous": True, "user.is_authenticated": False}
        return known.get(what)

    def refuses(self, fp: str, fn: Node, helper: bool = False) -> bool:
        """Whether a function begins with a refusal of strangers, or just calls one that does.

        ``if not request.user.is_authenticated: return False``, or the test itself is returned.
        """
        names = [_txt(_f(p, "name") or p) for p in _kids(_f(fn, "parameters"))][not helper :]
        body = [s for s in _kids(_f(fn, "body")) if not _is_text((_kids(s) or [s])[0])]
        if not plain(fn) or not names or not names[0].isidentifier() or not body:
            return False
        first, kids = body[0], _kids(body[0])
        if first.type == "if_statement":
            then = _kids(_f(first, "consequence"))
            no = [c.type for s in then for c in (s, *_kids(s))] == ["return_statement", "false"]
            return no and bool(self.stranger(_f(first, "condition"), names[0]))
        if first.type != "return_statement" or not kids:
            return False
        args = _kids(_f(kids[0], "arguments"))
        if kids[0].type != "call" or helper or [flat(a) for a in args[:1]] != names[:1]:
            return self.stranger(kids[0], names[0]) is False
        cls = self.cls_named(flat(_f(kids[0], "function")), fp)
        node, decs = self.definition(cls)
        fine = bool(cls[0]) and not decs and all(_is_words(a) for a in args[1:])
        return fine and node is not None and self.sole(cls) and self.refuses(cls[0], node, True)

    def appends(self, fp: str, fn: Node) -> bool:
        """Whether ``get_permissions()`` only adds permissions to the end of what DRF gives.

        ``rules = super().get_permissions()``, then ``if self.action == "x": rules.append(X())`` any
        number of times, then ``return rules``.
        """
        body = [s for s in _kids(_f(fn, "body")) if not _is_text((_kids(s) or [s])[0])]
        if not plain(fn) or len(body) < 2 or not self.fixed("super", fp, 0):
            return False
        first, *ifs, last = body
        name = flat(first).partition("=")[0]
        if not name.isidentifier() or name == "self" or _txt(_f(fn, "parameters")) != "(self)":
            return False
        if (
            last.type != "return_statement"
            or flat(first) != f"{name}=super().get_permissions()"
            or flat(last) != f"return{name}"
        ):
            return False
        return all(s.type == "if_statement" and self.adds(s, name, fp) for s in ifs)

    def adds(self, s: Node, rules: str, fp: str) -> bool:
        """Whether a line only appends a permission to ``rules``, or refuses."""
        value = (_kids(s) or [s])[0]
        args = _kids(_f(value, "arguments"))
        if s.type == "if_statement":
            value = _f(s, "condition") or s
            sides = _kids(value)
            fine = value.type == "comparison_operator" and len(sides) == 2 and _is_words(sides[1])
            fine = fine and flat(sides[0]) in {"self.action", "self.request.method"}
            lines = _kids(_f(s, "consequence"))
            return fine and not _f(s, "alternative") and all(self.adds(c, rules, fp) for c in lines)
        if s.type == "raise_statement" and value.type == "call" and len(_kids(s)) == 1:
            name = flat(_f(value, "function"))
            known = _REFUSALS.match(self.cls_named(name, fp)[1]) and self.fixed(name, fp, 1)
            return bool(known) and all(_is_text(a) for a in args)
        if s.type != "expression_statement" or flat(_f(value, "function")) != f"{rules}.append":
            return False
        new = args[0] if len(args) == 1 and args[0].type == "call" else None
        if new is None or _kids(_f(new, "arguments")):
            return False
        return self.made(self.at(fp, _f(new, "function")))

    def api_view(self, cls: Cls, decs: list[Node]) -> list[tuple[str, str, Node]] | None:
        """The rules given below ``@api_view``; ``None`` for a function without it."""
        names = [self.cls_named(_txt(_f(d, "function") or d), cls[0])[1] for d in decs]
        if _API_VIEW not in names:
            return None
        at, given = names.index(_API_VIEW), []
        fine = all(self.neutral(d, cls[0]) for d in decs[:at]) and not {*names[:at]} & {*_POLICY}
        if not fine or "*" in self.writes(cls[0]) or cls[1] in self.patched:
            raise unread()
        for lib, d in zip(names[at + 1 :], decs[at + 1 :], strict=True):
            if (kind := _POLICY.get(lib)) and all(kind != g[1] for g in given):
                given.append((cls[0], kind, _kids(_f(d, "arguments"))[0]))
            elif not self.neutral(d, cls[0]):
                raise unread()
            helper = lib.rpartition(".")[2] in HELPERS
            if helper and not self.library(_kids(_f(d, "arguments"))[0], cls[0]):
                raise unread()
        return given

    def gather(
        self, target: ResolvedTarget, method: str, action: str | None, given: Given
    ) -> tuple[Cls, list[tuple[str, str, Node]]] | None:
        """The view, and the rules that its route or decorators add; ``None`` if DRF has no part."""
        cls, attrs = self._load(target), [(given[0], k, v) for k, v in given[1]]
        node, decs = self.definition(cls)
        if node is not None and node.type == "function_definition":
            if (rules := self.api_view(cls, decs)) is None:
                return None
            attrs, cls = attrs + rules, ("", "rest_framework.views.APIView")
        order = self.mro(cls)
        if order is not None and not any(c[1].startswith(DRF) for c in order if not c[0]):
            return None
        if not self.is_usable(cls) or not self.safe_settings():
            raise unread()
        hit = self.find(cls, action) if action else None
        for d in _kids(hit[2])[:-1] if hit and hit[2] else ():
            call = _kids(d)[0] if d.type == "decorator" else d
            if re.match(r"([\w.]+\.)?action$", _txt(_f(call, "function"))):
                for a in _kids(_f(call, "arguments")):
                    name = "*" if a.type.endswith("_splat") else _txt(_f(a, "name"))
                    attrs.append((hit[1][0] if hit else "", name, _f(a, "value") or a))
        writes = method in {"POST", "PUT", "PATCH", "DELETE"}
        for at, k, v in attrs:
            if k in HOOKS or k == "*" or (k == "()" and not self.neutral(v, at, writes)):
                raise unread()
            if k in HELPERS and not self.library(v, at):
                raise unread()
        return cls, attrs

    def login(
        self, target: ResolvedTarget, method: str, action: str | None, given: Given
    ) -> tuple[list[str], str | None]:
        """Permissions that refuse a stranger, and why the answer is not known when it is not.

        ``action`` is the method that a router's route runs, with the arguments of ``@action``.
        ``given`` has a wrapper around ``as_view()`` as ``()``.
        """
        try:
            found = self.gather(target, method, action, given)
        except _Exit:
            return [], _as.AUTH_REASON_UNRESOLVED_GUARD
        if found is None:
            return [], None
        cls, attrs = found
        self.given = {kind: (fp, value) for fp, kind, value in attrs}
        self.stack: list[Cls] = []
        self.refusers: list[str] = []
        try:
            for a in self.rule(cls, "authentication_classes"):
                if a.kind != "cls" or a.data[0] or not AUTHENTICATORS.match(a.data[1]):
                    raise unread()
                if self.mro(a.data) is None or self.assigned & _CODE:
                    raise unread()  # changed at run time
            for c in self.mro(cls) or []:
                node = self.own(c, "get_permissions") if c[0] else None
                if node is None:
                    continue
                asked = [self.find(cls, name) for name in ("action", "request")]
                if any(hit and hit[2] for hit in asked) or not self.appends(c[0], node):
                    raise unread()
            rules = self.rule(cls, "permission_classes")
            if not all(self.made(p) for p in rules):
                raise unread()  # DRF makes them all before it asks the first
            answer = self.combine(rules, method)
        except _Exit:
            answer = "U"
        if answer == "U":
            return [], _as.AUTH_REASON_UNRESOLVED_GUARD
        return self.refusers if answer == "R" else [], None


def plain(fn: Node) -> bool:
    """Whether ``fn`` is a ``def`` without a decorator that runs its body when it is called."""
    lazy = any(n.type in {"yield", "await"} for n in _walk(fn))
    return fn.type == "function_definition" and _txt(fn).startswith("def ") and not lazy


def _is_text(n: Node | None) -> bool:
    """Whether ``n`` is a string that runs nothing."""
    return n is not None and n.type == "string" and all(c.type != "interpolation" for c in _kids(n))


def _is_words(n: Node) -> bool:
    """Whether ``n`` is a string, or a list of them."""
    return _is_text(n) or (n.type in {"list", "tuple"} and all(_is_text(c) for c in _kids(n)))
