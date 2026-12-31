"""Login rules of Django REST Framework views, for a caller who is not signed in."""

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
    only_text,
    unread,
)

_API_VIEW = "rest_framework.decorators.api_view"
_POLICY = {f"rest_framework.decorators.{rule}": rule for rule in RULES}
_TRANSLATE = re.compile(r"django\.utils\.translation\.gettext(_lazy)?$")
_WRAPPERS = {"@staticmethod", "@classmethod"}
_KEPT = {"authenticate", "authenticate_credentials", "enforce_csrf"}  # the last two run later
# ``return bool(settings.A or getattr(settings, "B", None))``, whatever it answers.
_ON = r"(settings\.\w+|getattr\(settings,([\"'])\w+\2,None\))"
_SETTING = re.compile(rf"return bool\({_ON}( ?or {_ON.replace('2', '5')})?\)")
_EXCEPT = re.compile(r"except(?:\s+[\w.]+(?:\s+as\s+\w+)?)?\s*:")
# Errors that answer 403.
_REFUSALS = re.compile(r"(rest_framework|django\.core)\.exceptions\.PermissionDenied$")


class DrfReader(DrfViews):
    """Decides from DRF's own permission classes; project code only in two shapes, never run."""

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
        if {name.rpartition(".")[2], cls[1].rpartition(".")[2]} & self.patched:
            raise unread()  # changed or handed on in some module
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
        if name in self.given:
            if hit and hit[2]:  # a descriptor could keep a value of its own
                self.items(self.at(hit[1][0], hit[2]))
            fp, val = self.given[name]
            if name == "permission_classes":
                self._perm_source = f"{fp}:{val.start_point[0] + 1}" if fp and val else ""
            return self.items(self.at(fp, val))
        if hit and hit[2]:
            if name == "permission_classes":
                self._perm_source = f"{hit[1][0]}:{hit[2].start_point[0] + 1}"
            return self.items(self.at(hit[1][0], hit[2]))
        if hit is None or not VIEW_BASES.match(hit[1][1]):
            raise unread()
        if name == "permission_classes":
            self._perm_source = ""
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
        own = [c for c in self.mro(p.data) or [] if c[0]]
        if (
            hit
            and hit[2]
            and all(map(self.sole, own))
            and self.refuses(hit[1][0], hit[2], method=method)
        ):
            self.refusers.append(p.data[1])
            self.refuser_lines.append(f"{hit[1][0]}:{hit[2].start_point[0] + 1}")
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
            self.refuser_lines.append(getattr(self, "_perm_source", ""))
            return "R"
        return "C" if short in {"AllowAny", "BasePermission"} else "U"

    # -- project code ----------------------------------------------------------------------

    def made(self, p: Val) -> bool:
        """Whether DRF can make an instance of ``p`` without running code of the project."""
        if p.kind == "perm":
            return all(self.made(part) for part in p.data[1:])
        order = self.mro(p.data) if p.kind == "cls" else None
        if order is None or ("", "?") in order:
            return False
        for c in [c for c in order if c[0]]:
            node, decs = self.definition(c)
            body = _kids(_f(node, "body"))
            if decs or not all(self.still(s, c[0]) for s in body):
                return False
        return True

    def still(self, s: Node, fp: str) -> bool:
        """Whether a line in the body of a permission is a text, a plain value or a method."""
        e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
        if s.type == "decorated_definition" and {flat(d) for d in _kids(s)[:-1]} <= _WRAPPERS:
            e = _f(s, "definition") or s
            if not (self.fixed("staticmethod", fp, 0) and self.fixed("classmethod", fp, 0)):
                return False
        name = _txt(_f(e, "name") or _f(e, "left"))
        if name in {"message", "code"}:  # DRF reads these two from a permission that refuses
            fine = e.type == "assignment" and not _f(e, "type")  # Python runs an annotation
            return fine and self.is_message(_f(e, "right"), fp)
        if e.type not in {"assignment", "function_definition"}:
            return e.type == "pass_statement" or _is_text(e)
        runs = head(s, "call", "named_expression") or "assignment" in {c.type for c in _kids(e)}
        ann = _f(e, "type")
        if e.type == "assignment" and ann is not None and _f(e, "right") is None:
            kids = _kids(ann)
            if len(kids) != 1 or kids[0].type != "identifier" or runs:
                return False
            simple = _txt(kids[0])
            cls = self.cls_named(simple, fp)
            if cls[0]:
                node, _ = self.definition(cls)
                ok = node is not None and node.type == "class_definition"
                ok = ok and (cls[0] == fp or self.fixed(simple, fp, 1))
            else:
                ok = cls[1] != "?" and self.fixed(simple, fp, 1)
            return ok and name.isidentifier() and not name.startswith("__")
        return name.isidentifier() and not (runs or ann or name.startswith("__"))

    def is_message(self, n: Node | None, fp: str) -> bool:
        """``"text"`` or ``_("text")``."""
        if n is None or n.type != "call":
            return _is_text(n)
        name, args = flat(_f(n, "function")), _kids(_f(n, "arguments"))
        known = _TRANSLATE.match(self.cls_named(name, fp)[1]) and self.fixed(name, fp, 1)
        return bool(known) and len(args) == 1 and _is_text(args[0])

    def stranger(self, n: Node | None, request: str, method: str = "ANY") -> bool | None:
        """Whether a test of ``request.user`` or ``request.method`` holds; ``None``: not read."""
        kids, what = _kids(n), flat(n).removeprefix(f"{request}.")
        if n is None or n.type == "parenthesized_expression":
            return self.stranger(kids[0], request, method) if kids else None
        if n.type == "not_operator":
            got = self.stranger(kids[0], request, method)
            return None if got is None else not got
        if n.type == "boolean_operator":
            got = self.stranger(_f(n, "left"), request, method)
            goes_on = got is (_txt(_f(n, "operator")) == "and")
            return self.stranger(_f(n, "right"), request, method) if goes_on else got
        if n.type == "call":
            if flat(_f(n, "function")) == "isinstance" and self.fixed("isinstance", self.fp, 0):
                args = _kids(_f(n, "arguments"))
                if len(args) == 2 and flat(args[0]) == f"{request}.user":
                    cls_txt = flat(args[1])
                    if self.cls_named(cls_txt, self.fp) == (
                        "",
                        "django.contrib.auth.models.AnonymousUser",
                    ) and self.fixed(cls_txt, self.fp, 1):
                        return True
            return None
        if n.type == "comparison_operator":
            ops = [c.type for c in n.children if not c.is_named]
            if (
                len(kids) == 2
                and flat(kids[0]) == f"{request}.method"
                and ops in (["in"], ["not in"])
            ):
                right = kids[1]
                rtxt = flat(right)
                is_drf_safe = self.cls_named(rtxt, self.fp) == (
                    "",
                    "rest_framework.permissions.SAFE_METHODS",
                ) and self.fixed(rtxt, self.fp, 1)
                is_lit_safe = (
                    right.type in {"list", "tuple"}
                    and all(_is_text(c) for c in _kids(right))
                    and {_txt(c).strip("\"'") for c in _kids(right)} == {"GET", "HEAD", "OPTIONS"}
                )
                if is_drf_safe or is_lit_safe:
                    if method == "ANY":
                        return None
                    safe = method in {"GET", "HEAD", "OPTIONS"}
                    return safe if ops == ["in"] else not safe
            return None
        if what == flat(n):
            return None
        known = {"user": True, "user.is_anonymous": True, "user.is_authenticated": False}
        return known.get(what)

    def refuses(self, fp: str, fn: Node, helper: bool = False, method: str = "ANY") -> bool:
        """Whether ``fn`` begins with ``if <stranger>: return False``, or returns such a test."""
        names = [_param_name(p) for p in _kids(_f(fn, "parameters"))][not helper :]
        body = [s for s in _kids(_f(fn, "body")) if not only_text(s) and s.type != "comment"]
        if not plain(fn) or not names or not names[0].isidentifier() or not body:
            return False
        first, kids = body[0], _kids(body[0])
        saved, self.fp = self.fp, fp
        try:
            if first.type == "if_statement":
                then = _kids(_f(first, "consequence"))
                no = [c.type for s in then for c in (s, *_kids(s))] == [
                    "return_statement",
                    "false",
                ]
                return no and bool(self.stranger(_f(first, "condition"), names[0], method))
            if first.type != "return_statement" or not kids:
                return False
            args = _kids(_f(kids[0], "arguments"))
            if kids[0].type != "call" or helper or [flat(a) for a in args[:1]] != names[:1]:
                return self.stranger(kids[0], names[0], method) is False
            cls = self.cls_named(callee := flat(_f(kids[0], "function")), fp)
            node, decs = self.definition(cls)
            fine = bool(cls[0]) and not decs and self.fixed(callee, fp, 1)
            fine = fine and all(_is_words(a) for a in args[1:])
            return (
                fine
                and node is not None
                and self.sole(cls)
                and self.refuses(cls[0], node, True, method)
            )
        finally:
            self.fp = saved

    def stays_anonymous(self, a: Val) -> bool:
        """Whether an authenticator gives no user to a caller without credentials."""
        if a.kind != "cls" or self.mro(a.data) is None:
            return False  # not a class, or changed at run time
        if not a.data[0]:
            return bool(AUTHENTICATORS.match(a.data[1]))
        order = self.mro(a.data) or [("", "?")]
        own = [c for c in order if c[0]]
        library = [c[1] for c in order if not c[0] and c[1] != "object"]
        if not library or not all(map(AUTHENTICATORS.match, library)):
            return False
        if not all(map(self.sole, own)):
            return False
        direct_base = library == ["rest_framework.authentication.BaseAuthentication"]
        for c in own:
            node, decs = self.definition(c)
            if decs:
                return False
            helpers: set[str] = set()
            stmts = _kids(_f(node, "body"))
            for s in stmts:
                if (
                    s.type == "function_definition"
                    and _txt(_f(s, "name")) == "authenticate"
                    and not self.gives_none(c[0], s, a.data if direct_base else None, helpers)
                ):
                    return False
            for s in stmts:
                fn = _f(s, "definition") if s.type == "decorated_definition" else s
                hname = (
                    _txt(_f(fn, "name"))
                    if fn is not None and fn.type == "function_definition"
                    else ""
                )
                if s.type == "function_definition" and hname == "authenticate":
                    continue
                if direct_base and hname in helpers:
                    continue
                name = _txt(_f(s, "name")) if s.type == "function_definition" else ""
                allowed_fns = _KEPT | ({"authenticate_header"} if direct_base else set())
                known = name in allowed_fns and not head(s, "call", "named_expression")
                if not known and direct_base:
                    e = (
                        _kids(s)[0]
                        if s.type == "expression_statement" and len(_kids(s)) == 1
                        else s
                    )
                    known = (
                        e.type == "assignment"
                        and not _f(e, "type")
                        and _txt(_f(e, "left")).isidentifier()
                        and not _txt(_f(e, "left")).startswith("__")
                        and _is_literal(_f(e, "right"))
                    )
                if (
                    not known
                    and s.type != "pass_statement"
                    and not only_text(s)
                    and s.type != "comment"
                ):
                    return False
        return True

    def gives_none(
        self,
        fp: str,
        fn: Node,
        cls: Cls | None = None,
        helpers: set[str] | None = None,
    ) -> bool:
        """Whether ``authenticate()`` gives ``None`` when credentials are absent."""
        body = [s for s in _kids(_f(fn, "body")) if not only_text(s) and s.type != "comment"]
        names = [_param_name(p) for p in _kids(_f(fn, "parameters"))]
        if not plain(fn) or len(names) != 2 or not all(map(str.isidentifier, names)):
            return False
        if cls is not None and self._gives_none_direct(fp, body, names, cls, helpers):
            return True
        while body and body[0].type == "if_statement" and _quits(body[0]):
            ask = re.fullmatch(r"not (\w+)\(\)", flat(_f(body[0], "condition")))
            if (
                not ask
                or not self.fixed(ask[1], fp, 1)
                or not self.asks_settings(self.cls_named(ask[1], fp))
            ):
                return False
            body = body[1:]
        call = f"super().authenticate({names[1]})"
        if not body or not self.fixed("super", fp, 0):
            return False
        first, rest = body[0], body[1:]
        if first.type == "try_statement":
            block, *clauses = _kids(first)
            if len(_kids(block)) != 1 or any(
                c.type != "except_clause"
                or not _EXCEPT.fullmatch(_txt(c).partition(":")[0].strip() + ":")
                or [(s.type, flat(s)) for s in _kids(_kids(c)[-1])]
                != [("return_statement", "return None")]
                for c in clauses
            ):
                return False
            first = _kids(block)[0]
        x = flat(first).partition("=")[0]
        if first.type == "return_statement" and flat(first) == f"return {call}":
            return True
        if flat(first) != f"{x}={call}" or not x.isidentifier() or x in names:
            return False
        for s in rest:
            asks = flat(_f(s, "condition")) if s.type == "if_statement" else ""
            if asks == f"{x} is not None" and not _f(s, "alternative"):
                continue  # not for a stranger
            return (s.type == "return_statement" and flat(s) == f"return {x}") or (
                asks == f"{x} is None" and _quits(s)
            )
        return False

    def _is_auth_read(
        self, n: Node | None, fp: str, req: str, *, none_on_missing: bool = False
    ) -> bool:
        """Whether ``n`` reads an auth header or HTTP_ META key without a non-empty default."""
        if n is None:
            return False
        if n.type == "parenthesized_expression" and _kids(n):
            return self._is_auth_read(_kids(n)[0], fp, req, none_on_missing=none_on_missing)
        if n.type != "call":
            return False
        fn_node = _f(n, "function")
        fn_txt = flat(fn_node)
        args = _kids(_f(n, "arguments"))
        if fn_txt.endswith(".split") and not args and fn_node is not None:
            if none_on_missing:
                return False
            return self._is_auth_read(_f(fn_node, "object"), fp, req)
        if (
            self.cls_named(fn_txt, fp)
            == ("", "rest_framework.authentication.get_authorization_header")
            and self.fixed(fn_txt, fp, 1)
            and [flat(a) for a in args] == [req]
        ):
            return not none_on_missing
        if fn_txt in {f"{req}.headers.get", f"{req}.META.get"} and 1 <= len(args) <= 2:
            if not _is_text(args[0]):
                return False
            key = _txt(args[0]).strip("\"'")
            if fn_txt.endswith(".META.get") and not key.startswith("HTTP_"):
                return False
            if len(args) == 2:
                d = args[1]
                return d.type == "none" or (
                    not none_on_missing and _is_text(d) and _txt(d).strip("\"'") == ""
                )
            return True
        return False

    def _helper_reads_auth(
        self, cls: Cls, name: str, *, none_on_missing: bool = False
    ) -> bool:
        """Whether ``cls.name(self, request)`` returns only auth header reads or ``None``."""
        hit = self.find(cls, name)
        if hit is None or hit[2] is None:
            return False
        fp, raw_fn = hit[1][0], hit[2]
        is_static = False
        if raw_fn.type == "decorated_definition":
            decs = {flat(d) for d in _kids(raw_fn)[:-1]}
            if decs != {"@staticmethod"} or not self.fixed("staticmethod", fp, 0):
                return False
            fn = _f(raw_fn, "definition")
            is_static = True
        else:
            fn = raw_fn
        if fn is None or fn.type != "function_definition":
            return False
        names = [_param_name(p) for p in _kids(_f(fn, "parameters"))]
        if (
            not plain(fn)
            or len(names) != (1 if is_static else 2)
            or not all(map(str.isidentifier, names))
        ):
            return False
        req = names[0] if is_static else names[1]
        body = [s for s in _kids(_f(fn, "body")) if not only_text(s) and s.type != "comment"]
        if not body:
            return False
        read_vars: set[str] = set()
        for n in body:
            if n.type == "pass_statement":
                continue
            if n.type == "expression_statement" and len(_kids(n)) == 1:
                assign = _kids(n)[0]
                if assign.type == "assignment" and not _f(assign, "type"):
                    var = _txt(_f(assign, "left"))
                    if (
                        var.isidentifier()
                        and var not in names
                        and self._is_auth_read(
                            _f(assign, "right"), fp, req, none_on_missing=none_on_missing
                        )
                    ):
                        read_vars.add(var)
                        continue
            if n.type == "if_statement" and not _f(n, "alternative"):
                then = [
                    c for c in _kids(_f(n, "consequence")) if not only_text(c) and c.type != "comment"
                ]
                if (
                    len(then) == 1
                    and then[0].type == "return_statement"
                    and self._safe_helper_cond(_f(n, "condition"), read_vars, fp, req)
                ):
                    continue
            if n.type != "return_statement":
                return False
        rets = [n for n in _walk(fn) if n.type == "return_statement"]
        if not rets:
            return False
        for r in rets:
            rkids = _kids(r)
            if not rkids or rkids[0].type == "none":
                continue
            if len(rkids) != 1:
                return False
            if (
                rkids[0].type == "identifier"
                and _txt(rkids[0]) in read_vars
                or (not none_on_missing and self._is_read_var_expr(rkids[0], read_vars))
            ):
                continue
            if not self._is_auth_read(
                rkids[0], fp, req, none_on_missing=none_on_missing
            ):
                return False
        return True

    def _safe_helper_cond(
        self, cond: Node | None, read_vars: set[str], fp: str, req: str
    ) -> bool:
        while cond is not None and cond.type == "parenthesized_expression" and _kids(cond):
            cond = _kids(cond)[0]
        if cond is None:
            return False
        if cond.type == "not_operator" and len(_kids(cond)) == 1:
            cond = _kids(cond)[0]
        elif (
            cond.type == "comparison_operator"
            and len(_kids(cond)) == 2
            and _kids(cond)[1].type == "none"
        ):
            cond = _kids(cond)[0]
        return self._is_read_var_expr(cond, read_vars) or self._is_auth_read(cond, fp, req)

    def _is_const_index(self, n: Node) -> bool:
        if n.type == "integer":
            return True
        if n.type == "unary_operator" and len(_kids(n)) == 1:
            return _kids(n)[0].type == "integer"
        if n.type == "slice":
            return all(self._is_const_index(k) for k in _kids(n))
        return False

    def _is_read_var_expr(self, n: Node, read_vars: set[str]) -> bool:
        """Whether ``n`` is ``var``, ``var.strip()``, or ``var[...].strip()``."""
        if (
            n.type == "call"
            and flat(_f(n, "function")).endswith(".strip")
            and not _kids(_f(n, "arguments"))
        ):
            obj = _f(_f(n, "function"), "object")
            return obj is not None and self._is_read_var_expr(obj, read_vars)
        if n.type == "subscript":
            val = _f(n, "value")
            idxs = [c for c in _kids(n) if c != val]
            return (
                val is not None
                and bool(idxs)
                and all(self._is_const_index(c) for c in idxs)
                and self._is_read_var_expr(val, read_vars)
            )
        return n.type == "identifier" and _txt(n) in read_vars

    def _gives_none_direct(
        self,
        fp: str,
        body: list[Node],
        names: list[str],
        cls: Cls,
        helpers: set[str] | None,
    ) -> bool:
        """Direct ``BaseAuthentication`` check: read auth header, then return ``None`` if absent."""
        if len(body) < 2:
            return False
        first, second = body[0], body[1]
        if first.type != "expression_statement" or len(_kids(first)) != 1:
            return False
        assign = _kids(first)[0]
        if assign.type != "assignment" or _f(assign, "type"):
            return False
        x, rhs = _txt(_f(assign, "left")), _f(assign, "right")
        if not x.isidentifier() or x in names or rhs is None:
            return False
        if second.type != "if_statement" or not _quits(second):
            return False
        cond = _f(second, "condition")
        while cond is not None and cond.type == "parenthesized_expression" and _kids(cond):
            cond = _kids(cond)[0]
        if (
            cond is not None
            and cond.type == "boolean_operator"
            and _txt(_f(cond, "operator")) == "or"
        ):
            cond = _f(cond, "left")
            while cond is not None and cond.type == "parenthesized_expression" and _kids(cond):
                cond = _kids(cond)[0]
        cond_txt = flat(cond)
        if cond_txt not in {f"not {x}", f"{x} is None"}:
            return False
        none_on_missing = cond_txt == f"{x} is None"
        ok = self._is_auth_read(rhs, fp, names[1], none_on_missing=none_on_missing)
        if not ok and rhs.type == "call":
            fn_txt = flat(_f(rhs, "function"))
            args = _kids(_f(rhs, "arguments"))
            if fn_txt.startswith(f"{names[0]}.") and [flat(a) for a in args] == [names[1]]:
                hname = fn_txt.removeprefix(f"{names[0]}.")
                if hname.isidentifier() and self._helper_reads_auth(
                    cls, hname, none_on_missing=none_on_missing
                ):
                    ok = True
                    if helpers is not None:
                        helpers.add(hname)
        return ok

    def asks_settings(self, cls: Cls) -> bool:
        """Whether a function only tells whether a setting is on."""
        node, decs = self.definition(cls)
        ok = cls[0] and node is not None and plain(node) and not decs
        ok = ok and not _kids(_f(node, "parameters"))
        lines = _kids(_f(node, "body")) if ok else []
        texts = [only_text(n) for n in lines[:-1]]
        if (
            not lines
            or not all(texts)
            or lines[-1].type != "return_statement"
            or not _SETTING.fullmatch(flat(lines[-1]))
        ):
            return False
        known = self.cls_named("settings", cls[0])[1] == "django.conf.settings"
        known = known and self.fixed("settings", cls[0], 1) and self.sole(cls)
        return known and all(self.fixed(name, cls[0], 0) for name in ("bool", "getattr"))

    def appends(self, fp: str, fn: Node) -> bool:
        """Whether ``get_permissions()`` only appends to what ``super()`` gives."""
        body = [s for s in _kids(_f(fn, "body")) if not only_text(s)]
        if not plain(fn) or len(body) < 2 or not self.fixed("super", fp, 0):
            return False
        first, *ifs, last = body
        name = flat(first).partition("=")[0]
        fits = name.isidentifier() and name != "self" and _txt(_f(fn, "parameters")) == "(self)"
        fits = fits and flat(first) == f"{name}=super().get_permissions()"
        fits = fits and last.type == "return_statement" and flat(last) == f"return {name}"
        return fits and all(s.type == "if_statement" and self.adds(s, name, fp) for s in ifs)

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
        syms, _, reason = self.login_with_evidence(target, method, action, given)
        return syms, reason

    def login_with_evidence(
        self, target: ResolvedTarget, method: str, action: str | None, given: Given
    ) -> tuple[list[str], list[str], str | None]:
        """Like :meth:`login`, also returning ``module:line`` evidence per permission."""
        try:
            found = self.gather(target, method, action, given)
        except _Exit:
            return [], [], _as.AUTH_REASON_UNRESOLVED_GUARD
        if found is None:
            return [], [], None
        if self.changed():
            return [], [], _as.AUTH_REASON_UNRESOLVED_GUARD
        cls, attrs = found
        self.given = {kind: (fp, value) for fp, kind, value in attrs}
        self.stack: list[Cls] = []
        self.refusers: list[str] = []
        self.refuser_lines: list[str] = []
        self._perm_source = ""
        try:
            for a in self.rule(cls, "authentication_classes"):
                if not self.stays_anonymous(a):
                    raise unread()
            for c in self.mro(cls) or []:
                node = self.own(c, "get_permissions") if c[0] else None
                asked = [self.find(cls, name) for name in ("action", "request")] if node else []
                if any(hit and hit[2] for hit in asked) or (node and not self.appends(c[0], node)):
                    raise unread()
            rules = self.rule(cls, "permission_classes")
            if not all(self.made(p) for p in rules):
                raise unread()  # DRF makes them all before it asks the first
            answer = self.combine(rules, method)
        except _Exit:
            answer = "U"
        if answer == "U":
            return [], [], _as.AUTH_REASON_UNRESOLVED_GUARD
        if answer == "R":
            return self.refusers, self.refuser_lines, None
        return [], [], None


def _param_name(p: Node) -> str:
    """Extract parameter identifier from plain, default, or typed parameter nodes."""
    if p.type == "typed_parameter" and _kids(p):
        p = _kids(p)[0]
    return _txt(_f(p, "name") or p)


def _is_literal(n: Node | None) -> bool:
    """Whether ``n`` is a plain literal (string, number, bool, None, or list/tuple of them)."""
    if n is None:
        return False
    if n.type in {"integer", "float", "true", "false", "none"}:
        return True
    if n.type == "string":
        return _is_text(n)
    if n.type in {"list", "tuple"}:
        return all(_is_literal(c) for c in _kids(n))
    return False


def plain(fn: Node) -> bool:
    """Whether ``fn`` is a ``def`` without a decorator that runs its body when it is called."""
    lazy = any(n.type in {"yield", "await"} for n in _walk(fn))
    return fn.type == "function_definition" and _txt(fn).startswith("def ") and not lazy


def _quits(s: Node) -> bool:
    """Whether an ``if`` does nothing but ``return None``."""
    lines = _kids(_f(s, "consequence"))
    return (
        len(lines) == 1
        and lines[0].type == "return_statement"
        and flat(lines[0]) in {"return", "return None"}
        and not _f(s, "alternative")
    )


def _is_text(n: Node | None) -> bool:
    """Whether ``n`` is a string that runs nothing."""
    return n is not None and n.type == "string" and all(c.type != "interpolation" for c in _kids(n))


def _is_words(n: Node) -> bool:
    """Whether ``n`` is a string, or a list of them."""
    return _is_text(n) or (n.type in {"list", "tuple"} and all(_is_text(c) for c in _kids(n)))
