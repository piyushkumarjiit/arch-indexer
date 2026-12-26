"""Login rules of Django REST Framework views, for a caller who is not signed in."""

from __future__ import annotations

import re

from tree_sitter import Node

from arch_indexer.core import auth_status as _as
from arch_indexer.core.auth_resolver import ResolvedTarget, Val, _Exit, _f, _kids, _txt
from arch_indexer.core.drf_views import (
    AUTHENTICATORS,
    DRF,
    HOOKS,
    MUTATORS,
    PERMS,
    VIEW_BASES,
    Cls,
    DrfViews,
    Items,
    unread,
)

# The keyword arguments of ``as_view()``, and the module they stand in.
Given = tuple[str, list[tuple[str, Node]]]
_API_VIEW = "rest_framework.decorators.api_view"
_POLICY = {
    "rest_framework.decorators.permission_classes": "permission_classes",
    "rest_framework.decorators.authentication_classes": "authentication_classes",
}
# Methods that can swap ``has_permission``, or the whole object.
_MAKERS = ("__init__", "__new__", "__init_subclass__", "__getattribute__")


class DrfReader(DrfViews):
    """Decides from DRF's own permission classes; a project-written one stays unread."""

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
        if t in {"identifier", "attribute"}:
            return self.named(re.sub(r"\s+", "", _txt(n)), n)
        raise unread()

    def named(self, name: str, n: Node | None) -> Val:
        """A module-level name: a class, or the value assigned to it."""
        cls = self.cls_named(name, self.fp)
        node, _ = self.definition(cls)
        if not cls[0] or (node is not None and node.type == "class_definition"):
            return Val("cls", cls)
        # A list that the module changes later, or a value that is defined by itself.
        change = rf"\b{cls[1]}\s*(\.\s*{MUTATORS}\b|(\[[^\]]*\]\s*)+=(?!=)|[-+*|&^]=)"
        change += rf"|\b(del|global)\b[^\n]*\b{cls[1]}\b"
        if node is None or cls in self.stack or re.search(change, _txt(self.trees[cls[0]])):
            raise unread()
        self.stack.append(cls)
        try:
            return self.at(cls[0], node)
        finally:
            self.stack.pop()

    # -- verdicts --------------------------------------------------------------------------

    def rule(self, cls: Cls, name: str) -> Items:
        """The view's ``permission_classes`` or ``authentication_classes``."""
        if name in self.given:
            return self.items(self.at(*self.given[name]))
        hit = self.find(cls, name)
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
        hit = self.find(p.data, "has_permission")
        if hit is None or hit[2] or any(self.find(p.data, n) for n in _MAKERS):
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

    def api_view(self, cls: Cls, decs: list[Node]) -> list[tuple[str, str, Node]] | None:
        """The rules given below ``@api_view``; ``None`` for a function without it."""
        names = [self.cls_named(_txt(_f(d, "function") or d), cls[0])[1] for d in decs]
        if _API_VIEW not in names:
            return None
        at, given = names.index(_API_VIEW), []
        above = [
            lib in _POLICY or not self.neutral(d, cls[0])
            for lib, d in zip(names, decs, strict=True)
        ]
        if any(above[:at]) or "*" in self.writes(cls[0]) or cls[1] in self.patched:
            raise unread()
        for lib, d in zip(names[at + 1 :], decs[at + 1 :], strict=True):
            if (kind := _POLICY.get(lib)) and all(kind != g[1] for g in given):
                given.append((cls[0], kind, _kids(_f(d, "arguments"))[0]))
            elif not self.neutral(d, cls[0]):
                raise unread()
        return given

    def gather(
        self,
        target: ResolvedTarget,
        method: str,
        action: str | None,
        given: Given,
        wrappers: list[Node] | tuple[Node, ...] = (),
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
        writes = method in {"POST", "PUT", "PATCH", "DELETE"}
        if any(not self.neutral(w, given[0], writes) for w in wrappers):
            raise unread()
        if not self.is_usable(cls, method) or not self.safe_settings():
            raise unread()
        hit = self.find(cls, action) if action else None
        for d in _kids(hit[2])[:-1] if hit and hit[2] else ():
            call = _kids(d)[0] if d.type == "decorator" else d
            if re.match(r"([\w.]+\.)?action$", _txt(_f(call, "function"))):
                for a in _kids(_f(call, "arguments")):
                    name = "*" if a.type.endswith("_splat") else _txt(_f(a, "name"))
                    attrs.append((hit[1][0] if hit else "", name, _f(a, "value") or a))
        if any(k in HOOKS or k == "*" for _, k, _ in attrs):
            raise unread()
        return cls, attrs

    def login(
        self,
        target: ResolvedTarget,
        method: str,
        action: str | None = None,
        routed: bool = False,
        given: Given = ("", []),
        wrappers: list[Node] | tuple[Node, ...] = (),
    ) -> tuple[list[str], str | None]:
        """Permissions that refuse a stranger, and why the answer is not known when it is not.

        ``routed`` is a router's route, which applies the arguments of ``@action``. ``given``
        holds the keyword arguments of ``as_view()`` and the module they stand in.
        """
        try:
            found = self.gather(target, method, action if routed else None, given, wrappers)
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
            answer = self.combine(self.rule(cls, "permission_classes"), method)
        except _Exit:
            answer = "U"
        if answer == "U":
            return [], _as.AUTH_REASON_UNRESOLVED_GUARD
        return self.refusers if answer == "R" else [], None
