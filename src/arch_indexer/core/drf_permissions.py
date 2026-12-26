"""Login rules of Django REST Framework views, for a caller who is not signed in."""

from __future__ import annotations

import re

from tree_sitter import Node

from arch_indexer.core import auth_status as _as
from arch_indexer.core.auth_resolver import ResolvedTarget, Val, _Exit, _f, _kids, _txt
from arch_indexer.core.drf_views import (
    AUTHENTICATORS,
    DRF,
    MUTATORS,
    PERMS,
    VIEW_BASES,
    Cls,
    DrfViews,
    Items,
    unread,
)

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
        hit = self.find(cls, name)
        if hit and hit[2]:
            return self.items(self.at(hit[1][0], hit[2]))
        if hit is None or not VIEW_BASES.match(hit[1][1]):
            raise unread()
        return self.default(f"DEFAULT_{name.upper()}")

    def combine(self, parts: list[Val], method: str) -> str:
        """R: a login is needed. C: open. U: not known, and it may even sign the caller in."""
        got = ""
        for p in parts:
            got += self.verdict(p, method)
            if got[-1] != "C":
                return got[-1]
        return "C"

    def verdict(self, p: Val, method: str) -> str:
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

    def login(self, target: ResolvedTarget, method: str) -> tuple[list[str], str | None]:
        """Permissions that refuse a stranger, and why the answer is not known when it is not."""
        cls = self._load(target)
        self.stack: list[Cls] = []
        self.refusers: list[str] = []
        try:
            order = self.mro(cls)
            node = self.definition(cls)[0]
            if (node is not None and node.type != "class_definition") or (
                order is not None and not any(c[1].startswith(DRF) for c in order if not c[0])
            ):
                return [], None
            if not self.is_usable(cls) or not self.safe_settings():
                raise unread()
            for a in self.rule(cls, "authentication_classes"):
                if a.kind != "cls" or a.data[0] or not AUTHENTICATORS.match(a.data[1]):
                    raise unread()
            answer = self.combine(self.rule(cls, "permission_classes"), method)
        except _Exit:
            answer = "U"
        if answer == "U":
            return [], _as.AUTH_REASON_UNRESOLVED_GUARD
        return self.refusers if answer == "R" else [], None
