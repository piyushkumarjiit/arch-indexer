"""Login rules of Django REST Framework views, for a caller who is not signed in."""

from __future__ import annotations

import ast
import re
from typing import Any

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
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_CRED_HEADER = re.compile(r"AUTH|TOKEN|SECRET|API[_-]?KEY", re.I)
_CSRF_HEADER = re.compile(r"CSRF|XSRF", re.I)
_UNK = object()
_REQ = object()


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
        if not name.isidentifier() or runs or name.startswith("__"):
            return False
        if (ann := _f(e, "type")) is None:
            return True
        if e.type != "assignment" or _f(e, "right") is not None:
            return False
        ak = _kids(ann)
        if [c.type for c in ak] != ["identifier"]:
            return False
        simple = _txt(ak[0])
        cls = self.cls_named(simple, fp)
        if cls[0]:
            node, _ = self.definition(cls)
            return (
                node is not None
                and node.type == "class_definition"
                and (cls[0] == fp or self.fixed(simple, fp, 1))
            )
        return cls[1] != "?" and self.fixed(simple, fp, 1)

    def is_message(self, n: Node | None, fp: str) -> bool:
        """``"text"`` or ``_("text")``."""
        if n is None or n.type != "call":
            return _is_text(n)
        name, args = flat(_f(n, "function")), _kids(_f(n, "arguments"))
        known = _TRANSLATE.match(self.cls_named(name, fp)[1]) and self.fixed(name, fp, 1)
        return bool(known) and len(args) == 1 and _is_text(args[0])

    def stranger(self, n: Node | None, request: str, method: str = "ANY") -> bool | None:
        """Whether a test of ``request.user`` or ``request.method`` holds for a stranger."""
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
        if n.type == "call" and flat(_f(n, "function")) == "isinstance":
            args = _kids(_f(n, "arguments"))
            if len(args) == 2 and flat(args[0]) == f"{request}.user":
                cls_txt = flat(args[1])
                if (
                    self.fixed("isinstance", self.fp, 0)
                    and self.cls_named(cls_txt, self.fp)
                    == ("", "django.contrib.auth.models.AnonymousUser")
                    and self.fixed(cls_txt, self.fp, 1)
                ):
                    return True
            return None
        if (
            n.type == "comparison_operator"
            and len(kids) == 2
            and flat(kids[0]) == f"{request}.method"
        ):
            ops = [c.type for c in n.children if not c.is_named]
            if ops not in (["in"], ["not in"]):
                return None
            rhs = kids[1]
            if rhs.type in {"list", "tuple"} and all(_is_text(c) for c in _kids(rhs)):
                lits = [_lit_val(c) for c in _kids(rhs)]
                is_safe_set = all(ok for ok, _ in lits) and {v for _, v in lits} == _SAFE_METHODS
            elif rhs.type in {"identifier", "attribute"}:
                rtxt = flat(rhs)
                is_safe_set = self.cls_named(rtxt, self.fp) == (
                    "",
                    f"{PERMS}SAFE_METHODS",
                ) and self.fixed(rtxt, self.fp, 1)
            else:
                is_safe_set = False
            if not is_safe_set or method == "ANY":
                return None
            safe = method in _SAFE_METHODS
            return safe if ops == ["in"] else not safe
        if what == flat(n):
            return None
        known = {"user": True, "user.is_anonymous": True, "user.is_authenticated": False}
        return known.get(what)

    def refuses(self, fp: str, fn: Node, helper: bool = False, method: str = "ANY") -> bool:
        """Whether ``fn`` begins with ``if <stranger>: return False``, or returns such a test."""
        saved, self.fp = self.fp, fp
        try:
            names = [_param_name(p) for p in _kids(_f(fn, "parameters"))][not helper :]
            body = [s for s in _kids(_f(fn, "body")) if not only_text(s) and s.type != "comment"]
            if not plain(fn) or not names or not names[0].isidentifier() or not body:
                return False
            first, kids = body[0], _kids(body[0])
            if first.type == "if_statement":
                then = _kids(_f(first, "consequence"))
                no = [c.type for s in then for c in (s, *_kids(s))] == ["return_statement", "false"]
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
                and self.refuses(cls[0], node, True, method=method)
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
        if (
            not library
            or not all(map(AUTHENTICATORS.match, library))
            or not all(map(self.sole, own))
            or any(map(self.set_from_outside, own))
        ):
            return False
        direct_base = library == ["rest_framework.authentication.BaseAuthentication"]
        if not direct_base:
            for c in own:
                node, decs = self.definition(c)
                if decs:
                    return False
                for s in _kids(_f(node, "body")):
                    name = _txt(_f(s, "name")) if s.type == "function_definition" else ""
                    if name == "authenticate":
                        if head(s, "call", "named_expression") or not self.gives_none(c[0], s):
                            return False
                    elif not (
                        (name in _KEPT and not head(s, "call", "named_expression"))
                        or s.type in {"pass_statement", "comment"}
                        or only_text(s)
                    ):
                        return False
            return True
        members: dict[str, tuple[str, Any]] = {}
        for c in reversed(own):
            node, decs = self.definition(c)
            if decs:
                return False
            for s in _kids(_f(node, "body")):
                if s.type in {"pass_statement", "comment"} or only_text(s):
                    continue
                e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
                is_static = False
                if s.type == "decorated_definition":
                    if {flat(d) for d in _kids(s)[:-1]} != {"@staticmethod"} or not self.fixed(
                        "staticmethod", c[0], 0
                    ):
                        return False
                    e, is_static = _f(s, "definition") or s, True
                if e.type == "assignment" and not is_static and not _f(e, "type"):
                    left = _f(e, "left")
                    aname = _txt(left) if left and left.type == "identifier" else ""
                    ok, val = _lit_val(_f(e, "right"))
                    if not aname or aname.startswith("__") or not ok:
                        return False
                    members[aname] = ("attr", val)
                elif e.type == "function_definition" and not head(s, "call", "named_expression"):
                    mname = _txt(_f(e, "name"))
                    if mname.startswith("__") or (
                        mname in (_KEPT | {"authenticate_header"}) and is_static
                    ):
                        return False
                    members[mname] = ("method", (c[0], e, is_static))
                else:
                    return False
        auth = members.get("authenticate")
        if auth is None or auth[0] != "method" or auth[1][2]:
            return False
        hdr = members.get("authenticate_header")
        if hdr is not None and (hdr[0] != "method" or hdr[1][2]):
            return False
        cls_attrs = {k: v for k, (kind, v) in members.items() if kind == "attr"}
        helpers = {
            k: v
            for k, (kind, v) in members.items()
            if kind == "method" and k not in _KEPT and k != "authenticate_header"
        }
        auth_fp, auth_node, _ = auth[1]
        return self._eval_no_creds(auth_fp, auth_node, cls_attrs, helpers)

    def _eval_no_creds(
        self,
        fp: str,
        fn: Node,
        cls_attrs: dict[str, Any],
        helpers: dict[str, tuple[str, Node, bool]],
        depth: int = 0,
        steps: list[int] | None = None,
        is_static: bool = False,
    ) -> Any:
        """Evaluate ``authenticate`` or a 1-level helper with missing credentials."""
        steps = steps if steps is not None else [0]
        params = [_param_name(p) for p in _kids(_f(fn, "parameters"))]
        want = 1 if is_static else 2
        if not plain(fn) or len(params) != want or not all(map(str.isidentifier, params)):
            return False if depth == 0 else _UNK
        self_name = "" if is_static else params[0]
        req_name = params[0] if is_static else params[1]
        env: dict[str, Any] = {req_name: _REQ}
        body = [s for s in _kids(_f(fn, "body")) if not only_text(s) and s.type != "comment"]
        done, val = self._eval_block(
            body, fp, env, self_name, params, cls_attrs, helpers, depth, steps
        )
        if depth == 0:
            return done and val is None
        return val if done else None

    def _eval_block(
        self,
        stmts: list[Node],
        fp: str,
        env: dict[str, Any],
        self_name: str,
        params: list[str],
        cls_attrs: dict[str, Any],
        helpers: dict[str, tuple[str, Node, bool]],
        depth: int,
        steps: list[int],
    ) -> tuple[bool, Any]:
        for s in stmts:
            steps[0] += 1
            if steps[0] > 20:
                return True, _UNK
            if s.type in {"pass_statement", "comment"} or only_text(s):
                continue
            if s.type == "return_statement":
                kids = _kids(s)
                if not kids:
                    return True, None
                return True, self._eval_expr(
                    kids[0], fp, env, self_name, cls_attrs, helpers, depth, steps
                )
            if s.type == "if_statement":
                for cur in (s, *s.children_by_field_name("alternative")):
                    if cur.type == "else_clause":
                        branch = _kids(_f(cur, "body"))
                    else:
                        cond = self._eval_expr(
                            _f(cur, "condition"),
                            fp,
                            env,
                            self_name,
                            cls_attrs,
                            helpers,
                            depth,
                            steps,
                        )
                        if cond is _UNK:
                            return True, _UNK
                        if not cond:
                            continue
                        branch = _kids(_f(cur, "consequence"))
                    done, val = self._eval_block(
                        branch, fp, env, self_name, params, cls_attrs, helpers, depth, steps
                    )
                    if done:
                        return True, val
                    break
                continue
            e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
            if e.type == "assignment" and not _f(e, "type"):
                left = _f(e, "left")
                vname = _txt(left) if left and left.type == "identifier" else ""
                if not vname or vname in params:
                    return True, _UNK
                val = self._eval_expr(
                    _f(e, "right"), fp, env, self_name, cls_attrs, helpers, depth, steps
                )
                if val is _UNK:
                    return True, _UNK
                env[vname] = val
                continue
            return True, _UNK
        return False, None

    def _eval_expr(
        self,
        n: Node | None,
        fp: str,
        env: dict[str, Any],
        self_name: str,
        cls_attrs: dict[str, Any],
        helpers: dict[str, tuple[str, Node, bool]],
        depth: int,
        steps: list[int],
    ) -> Any:
        if n is None or steps[0] > 20:
            return _UNK
        t = n.type
        if t == "parenthesized_expression":
            return self._eval_expr(
                _kids(n)[0], fp, env, self_name, cls_attrs, helpers, depth, steps
            )
        if t == "identifier":
            return env.get(_txt(n), _UNK)
        if t == "attribute" and self_name and flat(_f(n, "object")) == self_name:
            return cls_attrs.get(_txt(_f(n, "attribute")), _UNK)
        if t in {"string", "integer", "float", "true", "false", "none"}:
            ok, val = _lit_val(n)
            return val if ok else _UNK
        if t == "not_operator":
            v = self._eval_expr(_kids(n)[0], fp, env, self_name, cls_attrs, helpers, depth, steps)
            return _UNK if v is _UNK else not v
        if t == "boolean_operator":
            op = _txt(_f(n, "operator"))
            lv = self._eval_expr(
                _f(n, "left"), fp, env, self_name, cls_attrs, helpers, depth, steps
            )
            if lv is _UNK:
                return _UNK
            if (op == "and" and not lv) or (op == "or" and lv):
                return lv
            return self._eval_expr(
                _f(n, "right"), fp, env, self_name, cls_attrs, helpers, depth, steps
            )
        if t == "comparison_operator" and len(_kids(n)) == 2:
            ops = [c.type for c in n.children if not c.is_named]
            lv = self._eval_expr(_kids(n)[0], fp, env, self_name, cls_attrs, helpers, depth, steps)
            rv = self._eval_expr(_kids(n)[1], fp, env, self_name, cls_attrs, helpers, depth, steps)
            if lv is _UNK or rv is _UNK:
                return _UNK
            if ops == ["=="]:
                return lv == rv
            if ops == ["!="]:
                return lv != rv
            if ops in (["is"], ["is not"]) and (
                lv is None or rv is None or isinstance(lv, bool) or isinstance(rv, bool)
            ):
                return (lv is rv) if ops == ["is"] else (lv is not rv)
            return _UNK
        if t != "call":
            return _UNK
        fn_node, args = _f(n, "function"), _kids(_f(n, "arguments"))
        if any(a.type in {"keyword_argument", "list_splat", "dictionary_splat"} for a in args):
            return _UNK
        fn_txt = flat(fn_node)
        if (
            len(args) == 1
            and self._eval_expr(args[0], fp, env, self_name, cls_attrs, helpers, depth, steps)
            is _REQ
            and self.cls_named(fn_txt, fp)
            == ("", "rest_framework.authentication.get_authorization_header")
            and self.fixed(fn_txt, fp, 1)
        ):
            return b""
        if fn_node and fn_node.type == "attribute":
            mname = _txt(_f(fn_node, "attribute"))
            recv = _f(fn_node, "object")
            if (
                mname == "get"
                and recv is not None
                and recv.type == "attribute"
                and (attr := _txt(_f(recv, "attribute"))) in {"headers", "META"}
                and self._eval_expr(
                    _f(recv, "object"), fp, env, self_name, cls_attrs, helpers, depth, steps
                )
                is _REQ
                and 1 <= len(args) <= 2
            ):
                kval = self._eval_expr(
                    args[0], fp, env, self_name, cls_attrs, helpers, depth, steps
                )
                if not isinstance(kval, str) or not _is_cred_header(kval, attr == "META"):
                    return _UNK
                if len(args) == 1:
                    return None
                return self._eval_expr(
                    args[1], fp, env, self_name, cls_attrs, helpers, depth, steps
                )
            if (
                depth == 0
                and self_name
                and flat(recv) == self_name
                and mname in helpers
                and len(args) == 1
                and self._eval_expr(args[0], fp, env, self_name, cls_attrs, helpers, depth, steps)
                is _REQ
            ):
                hfp, hfn, hstatic = helpers[mname]
                return self._eval_no_creds(hfp, hfn, cls_attrs, helpers, 1, steps, hstatic)
            rval = self._eval_expr(recv, fp, env, self_name, cls_attrs, helpers, depth, steps)
            if isinstance(rval, (str, bytes)):
                if mname in {"split", "lower", "upper", "strip"} and not args:
                    return getattr(rval, mname)()
                if mname == "startswith" and len(args) == 1:
                    aval = self._eval_expr(
                        args[0], fp, env, self_name, cls_attrs, helpers, depth, steps
                    )
                    if type(aval) is type(rval) and isinstance(aval, (str, bytes)):
                        return rval.startswith(aval)
        return _UNK

    def gives_none(self, fp: str, fn: Node) -> bool:
        """Whether ``authenticate()`` gives ``None`` when ``super().authenticate(request)`` does.

        ``x = super().authenticate(request)``, also in a ``try``, then
        ``if x is None: return None``, or ``if x is not None: ...`` and ``return x``.
        """
        body = [s for s in _kids(_f(fn, "body")) if not only_text(s) and s.type != "comment"]
        names = [_param_name(p) for p in _kids(_f(fn, "parameters"))]
        if not plain(fn) or len(names) != 2 or not all(map(str.isidentifier, names)):
            return False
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

    def _resolve_permissions(self, cls: Cls, method: str, action: str | None) -> Items:
        """Resolve ``get_permissions()`` in MRO order or fall back to ``permission_classes``."""
        overrides = [
            (c, node)
            for c in self.mro(cls) or []
            if c[0] and (node := self.own(c, "get_permissions")) is not None
        ]
        if not overrides:
            return self.rule(cls, "permission_classes")
        if any((hit := self.find(cls, name)) and hit[2] for name in ("action", "request")):
            raise unread()

        def _gp_at(idx: int) -> Items:
            if idx >= len(overrides):
                return self.rule(cls, "permission_classes")
            c, fn = overrides[idx]
            fp = c[0]
            if self.appends(fp, fn):
                return _gp_at(idx + 1)
            body = [s for s in _kids(_f(fn, "body")) if not only_text(s) and s.type != "comment"]
            has_else = bool(
                body
                and body[-1].type == "if_statement"
                and any(
                    c.type == "else_clause" for c in body[-1].children_by_field_name("alternative")
                )
            )
            if (
                not plain(fn)
                or head(fn, "call", "named_expression")
                or _txt(_f(fn, "parameters")) != "(self)"
                or not body
                or (not has_else and body[-1].type != "return_statement")
                or any(s.type != "if_statement" for s in body[:-1])
            ):
                raise unread()
            saw_method = False
            for s in body if has_else else body[:-1]:
                for cur in (s, *s.children_by_field_name("alternative")):
                    if cur.type == "else_clause":
                        stmts = [
                            x
                            for x in _kids(_f(cur, "body"))
                            if not only_text(x) and x.type != "comment"
                        ]
                        if len(stmts) != 1 or stmts[0].type != "return_statement":
                            raise unread()
                        return self._gp_return(
                            stmts[0], fp, saw_method, True, lambda: _gp_at(idx + 1)
                        )
                    matched, used_method = self._gp_cond(
                        _f(cur, "condition"), cls, fp, method, action
                    )
                    saw_method = saw_method or used_method
                    if matched:
                        stmts = [
                            x
                            for x in _kids(_f(cur, "consequence"))
                            if not only_text(x) and x.type != "comment"
                        ]
                        if len(stmts) != 1 or stmts[0].type != "return_statement":
                            raise unread()
                        return self._gp_return(
                            stmts[0], fp, saw_method, False, lambda: _gp_at(idx + 1)
                        )
            return self._gp_return(body[-1], fp, saw_method, True, lambda: _gp_at(idx + 1))

        return _gp_at(0)

    def _gp_cond(
        self, cond: Node | None, cls: Cls, fp: str, method: str, action: str | None
    ) -> tuple[bool, bool]:
        """Evaluate ``get_permissions()`` branch condition; return ``(matched, saw_method)``."""
        if cond is None:
            raise unread()
        if cond.type == "parenthesized_expression":
            return self._gp_cond(_kids(cond)[0], cls, fp, method, action)
        if cond.type == "boolean_operator":
            op = _txt(_f(cond, "operator"))
            if op not in {"or", "and"}:
                raise unread()
            lv, lm = self._gp_cond(_f(cond, "left"), cls, fp, method, action)
            rv, rm = self._gp_cond(_f(cond, "right"), cls, fp, method, action)
            return (lv or rv if op == "or" else lv and rv), (lm or rm)
        if cond.type != "comparison_operator" or len(_kids(cond)) != 2:
            raise unread()
        ops = [c.type for c in cond.children if not c.is_named]
        op = "not in" if ops in (["not in"], ["not", "in"]) else ops[0] if len(ops) == 1 else ""
        if op not in {"==", "!=", "in", "not in"}:
            raise unread()
        lhs, rhs = _kids(cond)
        lhs_txt = flat(lhs)
        if lhs_txt == "self.request.method":
            if method == "ANY":
                raise unread()
            val, saw_m = method, True
        elif lhs_txt == "self.action":
            if action is None:
                raise unread()
            val, saw_m = action, False
        else:
            raise unread()
        target = self._gp_rhs(rhs, cls)
        if op in {"==", "!="}:
            if not isinstance(target, str):
                raise unread()
            return (val == target if op == "==" else val != target), saw_m
        if isinstance(target, str):
            raise unread()
        return (val in target if op == "in" else val not in target), saw_m

    def _gp_rhs(self, rhs: Node, cls: Cls) -> str | list[str]:
        """Evaluate literal string, string collection, or unmutated ``self.<ATTR>``."""
        if _is_text(rhs):
            try:
                val = ast.literal_eval((rhs.text or b"").decode("utf-8", "replace"))
            except (ValueError, SyntaxError) as exc:
                raise unread() from exc
            if isinstance(val, str):
                return val
            raise unread()
        if rhs.type in {"list", "tuple", "set"}:
            out: list[str] = []
            for elem in _kids(rhs):
                if not _is_text(elem):
                    raise unread()
                try:
                    val = ast.literal_eval((elem.text or b"").decode("utf-8", "replace"))
                except (ValueError, SyntaxError) as exc:
                    raise unread() from exc
                if not isinstance(val, str):
                    raise unread()
                out.append(val)
            return out
        if rhs.type == "attribute" and _txt(_f(rhs, "object")) == "self":
            attr = _txt(_f(rhs, "attribute"))
            if not attr or (attr.startswith("__") and attr.endswith("__")):
                raise unread()
            if attr in self.given or attr in self.attrs or attr in self.mutated_attrs:
                raise unread()
            hit = self.find(cls, attr)
            if (
                hit is None
                or not hit[1][0]
                or hit[2] is None
                or any(self.set_from_outside(c) for c in self.mro(cls) or () if c[0])
                or self._mutates_attr(cls, attr)
            ):
                raise unread()
            if hit[2].type not in {"list", "tuple", "set"}:
                raise unread()
            return self._gp_rhs(hit[2], cls)
        raise unread()

    def _mutates_attr(self, cls: Cls, attr: str) -> bool:
        """Whether any class in ``cls``'s MRO mutates or rebinds ``self.<attr>``/``cls.<attr>``."""
        muts = MUTATORS.replace("(", "(?:", 1)
        name = re.escape(attr)
        pat = re.compile(
            rf"(?:\bdel\b[^\n]*\b(?:self|cls)\s*\.\s*{name}\b"
            rf"|\b(?:self|cls)\s*\.\s*{name}\s*(?:(?:\[[^\]]*\]\s*)?(?:[-+*|&^/@%]|//|\*\*|<<|>>)?=(?!=)"
            rf"|\.\s*{muts}\b)"
            rf"|\b(?:setattr|delattr)\s*\(\s*(?:self|cls)\s*,\s*['\"]{name}['\"]"
            rf"|\b(?:self|cls)\s*\.\s*__dict__\b"
            rf"|\bvars\s*\(\s*(?:self|cls)\s*\))"
        )
        for c in self.mro(cls) or ():
            if c[0]:
                node, _ = self.definition(c)
                if node is not None and pat.search(_txt(node)):
                    return True
        return False

    def _gp_return(self, ret: Node, fp: str, saw_method: bool, is_fallback: bool, next_gp) -> Items:
        """Evaluate a ``get_permissions()`` return statement."""
        val = _kids(ret)[0] if len(_kids(ret)) == 1 else None
        if val is None:
            raise unread()
        if flat(val) == "super().get_permissions()":
            if (is_fallback and saw_method) or not self.fixed("super", fp, 0):
                raise unread()
            return next_gp()
        if val.type not in {"list", "tuple"}:
            raise unread()
        items: Items = []
        for elem in _kids(val):
            if elem.type != "call" or _kids(_f(elem, "arguments")):
                raise unread()
            fn = _f(elem, "function")
            if fn is None or fn.type not in {"identifier", "attribute"}:
                raise unread()
            items.append(self.at(fp, fn))
        self._perm_source = f"{fp}:{ret.start_point[0] + 1}"
        return items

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
            rules = self._resolve_permissions(cls, method, action)
            if not all(self.made(p) for p in rules):
                raise unread()  # DRF makes them all before it asks the first
            answer = self.combine(rules, method)
        except _Exit:
            answer = "U"
        if answer == "U":
            return [], [], _as.AUTH_REASON_UNRESOLVED_GUARD
        if answer == "R":
            return self.refusers, self.refuser_lines, None
        return [], [], _as.AUTH_REASON_DRF_PERMISSION_OPEN


def plain(fn: Node) -> bool:
    """Whether ``fn`` is a ``def`` without a decorator that runs its body when it is called."""
    lazy = any(n.type in {"yield", "await"} for n in _walk(fn))
    return (
        fn.type == "function_definition"
        and _txt(fn).startswith("def ")
        and not lazy
        and not head(fn, "call", "named_expression")
    )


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


def _param_name(p: Node) -> str:
    """Parameter identifier for plain, default, or typed parameters."""
    if p.type == "identifier":
        return _txt(p)
    if p.type == "typed_parameter":
        kids = _kids(p)
        return _txt(kids[0]) if kids and kids[0].type == "identifier" else ""
    if p.type in {"default_parameter", "typed_default_parameter"}:
        return _txt(_f(p, "name"))
    return ""


def _lit_val(n: Node | None) -> tuple[bool, Any]:
    """Safely parse a literal node using its raw source text."""
    if n is None or n.type not in {"string", "integer", "float", "true", "false", "none"}:
        return False, None
    if n.type == "string" and any(c.type == "interpolation" for c in _kids(n)):
        return False, None
    try:
        return True, ast.literal_eval((n.text or b"").decode("utf-8", "replace"))
    except (ValueError, SyntaxError):
        return False, None


def _is_cred_header(key: str, meta: bool) -> bool:
    """Whether a header key is a credential header (not CSRF/XSRF)."""
    if meta:
        if not key.startswith("HTTP_"):
            return False
        key = key[5:]
    return not _CSRF_HEADER.search(key) and bool(_CRED_HEADER.search(key))


def _is_words(n: Node) -> bool:
    """Whether ``n`` is a string, or a list of them."""
    return _is_text(n) or (n.type in {"list", "tuple"} and all(_is_text(c) for c in _kids(n)))
