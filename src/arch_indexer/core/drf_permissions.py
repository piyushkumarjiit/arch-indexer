"""Login rules of Django REST Framework views, for a caller who is not signed in.

``get_permissions()`` and ``has_permission()`` are run on a closed list of Python: the statements of
``block``, the expressions of ``ev``, the calls of ``call``, the attributes of ``attr`` and the
classes of ``plain``. Anything else ends in ``unread()``, and the route is not determined.
"""

from __future__ import annotations

import re

from tree_sitter import Node

from arch_indexer.core import auth_status as _as
from arch_indexer.core.auth_resolver import (
    UNKNOWN,
    ResolvedTarget,
    Val,
    _Exit,
    _f,
    _kids,
    _txt,
    _walk,
)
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
    unread,
)

_API_VIEW = "rest_framework.decorators.api_view"
_POLICY = {f"rest_framework.decorators.{rule}": rule for rule in RULES}
_SAFE = ("GET", "HEAD", "OPTIONS")
_CONSTANTS = {"true": True, "false": False, "none": None}
# The request, its caller, and what Django's ``AnonymousUser`` answers.
_REQUEST, _USER = Val("request"), Val("user")
_ANONYMOUS = {"is_authenticated": False, "is_anonymous": True}
# Errors that always answer 401 or 403.
_REFUSALS = re.compile(
    r"rest_framework\.exceptions\.(PermissionDenied|NotAuthenticated|AuthenticationFailed)$"
    r"|django\.core\.exceptions\.PermissionDenied$"
)
_TRANSLATE = re.compile(r"django\.utils\.translation\.gettext(_lazy)?$")
_PARAMETERS = {"identifier", "typed_parameter", "default_parameter", "typed_default_parameter"}
_MAX_PATHS = 256


class Obj:
    """The view, or one permission."""

    def __init__(self, cls: Cls) -> None:
        self.cls = cls
        # What this request set on the view; ``None`` is a value that is not read.
        self.attrs: dict[str, Val | None] = {}


class DrfReader(DrfViews):
    """Decides from DRF's own permission classes, and from project code on the closed list."""

    # -- values ----------------------------------------------------------------------------

    def at(self, fp: str, node: Node | None) -> Val:
        """Evaluate an expression of module ``fp``."""
        saved = self.fp, self.env
        self.fp, self.env = fp, {}
        try:
            return self.ev(node)
        finally:
            self.fp, self.env = saved

    def items(self, v: Val) -> Items:
        if not isinstance(v.data, Items):
            raise unread()
        return v.data

    def ev(self, n: Node | None) -> Val:
        t, kids = n.type if n else "none given", _kids(n)
        if t in {"list", "tuple"}:
            out = Items()
            for c in kids:
                if c.type == "list_splat":
                    out.extend(self.items(self.ev(_kids(c)[0])))
                else:
                    out.append(self.ev(c))
            return Val("list", out)
        if t == "string" and (m := re.fullmatch(r"([\"'])([^\"'\\{}]*)\1", _raw(n))):
            return Val("lit", m[2])
        if t in _CONSTANTS:
            return Val("lit", _CONSTANTS[t])
        if t == "parenthesized_expression":
            return self.ev(kids[0])
        if t == "binary_operator":
            op, a, b = _txt(_f(n, "operator")), self.ev(_f(n, "left")), self.ev(_f(n, "right"))
            if op == "+":
                return Val("list", Items([*self.items(a), *self.items(b)]))
            if op in {"&", "|"} and {a.kind, b.kind} <= {"cls", "perm"}:
                return Val("perm", (op, a, b))
        if t == "unary_operator" and _raw(n).startswith("~"):
            a = self.ev(_f(n, "argument"))
            if a.kind in {"cls", "perm"}:
                return Val("perm", ("~", a))
        if t == "not_operator":
            return Val("lit", not self.test(self.ev(_f(n, "argument"))))
        if t == "boolean_operator":
            a = self.ev(_f(n, "left"))
            goes_on = self.test(a) is (_txt(_f(n, "operator")) == "and")
            return self.ev(_f(n, "right")) if goes_on else a
        if t == "comparison_operator":
            return self.compare(n)
        if t == "list_comprehension" and [c.type for c in kids] == ["call", "for_in_clause"]:
            return self.each(kids[0], kids[1])
        if t == "call":
            return self.call(n)
        if t in {"identifier", "attribute"}:
            name, whole = flat(n), _f(n, "object")
            if t == "identifier" and name in self.env:
                return self.env[name]
            if whole and name.split(".")[0] in self.env:
                return self.attr(self.ev(whole), _txt(_f(n, "attribute")))
            if re.fullmatch(r"[\w.]+", name):
                return self.named(name)
        raise unread()

    def each(self, body: Node, loop: Node) -> Val:
        """``[rule() for rule in rules]``."""
        var, saved = _f(loop, "left"), self.env
        if var is None or var.type != "identifier" or loop.children[0].type != "for":
            raise unread()
        out = Items()
        for item in self.items(self.ev(_f(loop, "right"))):
            self.env = {**saved, _txt(var): item}
            out.append(self.ev(body))
        self.env = saved
        return Val("list", out)

    def compare(self, n: Node) -> Val:
        """A test of the method or the action against plain strings."""
        a, b = self.ev(n.named_children[0]), self.ev(n.named_children[-1])
        op = " ".join(c.type for c in n.children if not c.is_named)
        inside = [v.data for v in b.data] if isinstance(b.data, Items) else [b.data]
        plain = all(v.kind == "lit" for v in (b.data if isinstance(b.data, Items) else [b]))
        listed = op in {"in", "not in"} and isinstance(b.data, Items)
        if len(n.named_children) != 2 or not plain or a.kind not in {"lit", "unknown"}:
            raise unread()
        if not listed and (op not in {"==", "!="} or isinstance(b.data, Items)):
            raise unread()
        return a if a == UNKNOWN else Val("lit", (a.data in inside) is (op in {"in", "=="}))

    def named(self, name: str) -> Val:
        """A module-level name: a class, a function, or the value assigned to it."""
        cls = self.cls_named(name, self.fp)
        if name.rpartition(".")[2] in self.assigned or cls[1].rpartition(".")[2] in self.assigned:
            raise unread()
        if cls == ("", PERMS + "SAFE_METHODS"):
            return Val("list", Items(Val("lit", m) for m in _SAFE))
        node, decs = self.definition(cls)
        if not cls[0] or (node is not None and node.type == "class_definition"):
            return Val("cls", cls)
        fn = node is not None and node.type == "function_definition" and not decs
        if fn and self.fixed(name, self.fp, 1) and self.fixed(cls[1], cls[0], 1):
            return Val("function", cls)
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

    def attr(self, v: Val, name: str) -> Val:
        """An attribute of the request, of its caller or of the view."""
        if v == _USER and name in _ANONYMOUS and name not in self.assigned:
            self.asked = True
            return Val("lit", _ANONYMOUS[name])
        if v == _REQUEST and name in {"user", "method"}:
            return _USER if name == "user" else self.verb
        if v != self.view or name not in {"request", "action", *RULES}:
            raise unread()
        hit = self.find(v.data.cls, name)
        if name in v.data.attrs:
            if (got := v.data.attrs[name]) is None or (hit and name not in RULES):
                raise unread()
            return got
        if hit and hit[2]:
            return self.at(hit[1][0], hit[2])
        if hit is None or not VIEW_BASES.match(hit[1][1]):
            raise unread()
        return Val("list", self.default(f"DEFAULT_{name.upper()}"))

    # -- code ------------------------------------------------------------------------------

    def test(self, v: Val) -> bool:
        if v == UNKNOWN:
            return self.choose()
        if v.kind not in {"lit", "list", "user"}:
            raise unread()
        return v == _USER or bool(v.data)  # ``AnonymousUser`` is an object

    def run(self, cls: Cls, fn: Node, args: list[Val], me: tuple[Val, int] | None = None) -> Val:
        """Call a plain ``def`` of the project; ``me`` is its object and its place in the MRO."""
        names = _kids(_f(fn, "parameters"))
        lazy = any(n.type in {"yield", "await"} for n in _walk(fn))
        if lazy or not _raw(fn).startswith("def ") or fn.id in self.running:
            raise unread()
        env: dict[str, Val] = {}
        for p in names:
            name = _f(p, "name") or (_kids(p)[0] if p.type == "typed_parameter" else p)
            if p.type not in _PARAMETERS or name.type != "identifier":
                raise unread()
            env[_txt(name)] = args.pop(0) if args else self.at(cls[0], _f(p, "value"))
        saved = self.fp, self.env, self.me
        self.fp, self.env, self.me = cls[0], env, me
        self.running.append(fn.id)
        try:
            if args:
                raise unread()
            return self.block(_f(fn, "body")) or Val("lit", None)
        finally:
            self.running.pop()
            self.fp, self.env, self.me = saved

    def block(self, block: Node | None) -> Val | None:
        """Run statements; the value that they return, if they do."""
        for n in _kids(block):
            first = (_kids(n) or [n])[0]
            simple = n.type == "expression_statement" and len(_kids(n)) == 1
            if len(_kids(n)) > 1 and n.type != "if_statement":
                raise unread()
            if n.type == "return_statement":
                return self.ev(first) if first != n else Val("lit", None)
            if n.type == "raise_statement":
                raise self.refusal(first)
            if n.type == "if_statement":
                for br in [n, *n.children_by_field_name("alternative")]:
                    if br.type == "else_clause" or self.test(self.ev(_f(br, "condition"))):
                        if (got := self.block(_f(br, "consequence") or _f(br, "body"))) is not None:
                            return got
                        break
            elif simple and first.type == "assignment":
                self.assign(first)
            elif simple and first.type == "call":
                self.ev(first)
            elif n.type != "pass_statement" and not (simple and _is_text(first)):
                raise unread()
        return None

    def assign(self, n: Node) -> None:
        """``name = value`` in a function, or ``self.permission_classes = [...]`` on the view."""
        left, value = _f(n, "left"), self.ev(_f(n, "right"))
        if left is not None and left.type == "identifier":
            self.env[_txt(left)] = value
            return
        name = _txt(_f(left, "attribute"))
        if name != "permission_classes" or self.ev(_f(left, "object")) != self.view:
            raise unread()
        self.items(self.attr(self.view, name))  # a plain list, so nothing runs when it is set
        self.view.data.attrs[name] = Val("list", self.items(value))

    def refusal(self, n: Node) -> _Exit:
        """``raise PermissionDenied("...")``."""
        name, args = flat(_f(n, "function") or n), _f(n, "arguments")
        known = _REFUSALS.match(self.cls_named(name, self.fp)[1]) and name not in self.env
        plain = all(self.is_message(a, self.fp) for a in _kids(args))
        if not known or not self.fixed(name, self.fp, 1) or not plain:
            return unread()
        return _Exit("throw", Val("err"))

    def is_message(self, n: Node | None, fp: str) -> bool:
        """``"text"`` or ``_("text")``."""
        if n is None or n.type != "call":
            return _is_text(n)
        name, args = flat(_f(n, "function")), _kids(_f(n, "arguments"))
        known = _TRANSLATE.match(self.cls_named(name, fp)[1]) and self.fixed(name, fp, 1)
        return bool(known) and len(args) == 1 and _is_text(args[0])

    def call(self, n: Node) -> Val:
        fn, args_n = _f(n, "function"), _f(n, "arguments")
        whole, name = _f(fn, "object"), _txt(_f(fn, "attribute"))
        if fn is None or args_n is None or args_n.type != "argument_list":
            raise unread()
        args = [self.ev(a) for a in _kids(args_n)]
        if whole and whole.type == "call" and flat(whole).startswith("super(") and self.me:
            v, i = self.me
            here = (self.mro(v.data.cls) or [])[i]
            usual = flat(whole) == "super()" or (
                flat(whole) == f"super({here[1]},self)" and self.env.get("self") == v
            )
            usual = usual and name in {"get_permissions", "has_permission"}
            if usual and self.fixed("super", self.fp, 0):
                return self.method(v, name, args, i + 1)
            raise unread()
        if whole and name == "append" and whole.type == "identifier":
            held = self.env.get(_txt(whole), UNKNOWN)
            if held.kind != "new" or len(args) != 1 or args[0].kind not in {"perm", "obj"}:
                raise unread()
            held.data.append(args[0])
            return Val("lit", None)
        callee = self.ev(fn)
        if callee.kind == "function":
            return self.run(callee.data, self.definition(callee.data)[0] or fn, args)
        if args:
            raise unread()
        return self.make(callee)

    def method(self, v: Val, name: str, args: list[Val], start: int = 0) -> Val:
        """Call a method; ``start`` skips the classes that ``super()`` has passed."""
        i, c, node = self.find(v.data.cls, name, start) or (0, ("", ""), None)
        if node is not None and node.type == "function_definition":
            return self.run(c, node, [v, *args], (v, i))
        if node is None and name == "get_permissions" and VIEW_BASES.match(c[1]) and not args:
            rules = self.items(self.attr(v, "permission_classes"))
            return Val("new", Items(self.make(r, strict=False) for r in rules))
        if node is None and name == "has_permission" and args == [_REQUEST, self.view]:
            return self.library_rule(v.data.cls, c[1].removeprefix(PERMS))
        raise unread()

    def library_rule(self, cls: Cls, short: str) -> Val:
        """What a permission of DRF answers a stranger."""
        if short in {"AllowAny", "BasePermission"}:
            return Val("lit", True)
        if short in {"DjangoModelPermissions", "DjangoObjectPermissions"}:
            ignores = self.find(self.view.data.cls, "_ignore_model_permissions")
            if not ignores and not self.find(cls, "authenticated_users_only"):
                short = "IsAuthenticated"
        if short == "IsAuthenticatedOrReadOnly" and "SAFE_METHODS" in self.assigned:
            raise unread()
        if short == "IsAuthenticatedOrReadOnly" and self.verb != UNKNOWN:
            self.asked = True
            return Val("lit", self.verb.data in _SAFE)
        if short not in {"IsAuthenticated", "IsAdminUser"}:
            raise unread()
        self.asked = True
        return Val("lit", False)

    def make(self, c: Val, strict: bool = True) -> Val:
        """An instance of a permission class, or of a combination of them.

        DRF itself makes one of a class that is not read (``strict`` is off), but never runs it
        when an earlier permission refuses.
        """
        if c.kind == "perm":
            op, *parts = c.data
            return Val("perm", (op, *(self.make(p, strict) for p in parts)))
        if c.kind == "cls" and self.plain(c.data):
            return Val("obj", Obj(c.data))
        if strict:
            raise unread()
        return Val("not read")

    def plain(self, cls: Cls) -> bool:
        """Whether ``cls`` is a permission that runs project code only in ``has_permission()``.

        Its body, and those of its bases, have only texts, functions without another decorator than
        ``@staticmethod``, and plain values.
        """
        order = self.mro(cls) or [("", "?")]
        if not all(c[0] or c[1].startswith(PERMS) or c[1] == "object" for c in order):
            return False
        for c in (c for c in order if c[0]):
            node, decs = self.definition(c)
            if decs:
                return False
            for s in _kids(_f(node, "body")):
                e = _kids(s)[0] if s.type == "expression_statement" else s
                if [flat(d) for d in _kids(s)[:-1]] == ["@staticmethod"]:
                    e = _f(s, "definition") if self.fixed("staticmethod", c[0], 0) else s
                e, name = e or s, _txt(_f(e, "name") or _f(e, "left"))
                known = e.type == "function_definition" and name not in {"message", "code"}
                if e.type == "assignment":  # DRF reads those two from a permission that refuses
                    runs = {"call", "assignment", "named_expression"}
                    known = not runs & {x.type for x in _walk(_f(e, "right") or e)}
                    if name in {"message", "code"}:
                        known = self.is_message(_f(e, "right"), c[0])
                known = known and name.isidentifier() and not name.startswith("__")
                if not known and not _is_text(e) and e.type != "pass_statement":
                    return False
        return True

    # -- verdicts --------------------------------------------------------------------------

    def combine(self, parts: list[Val], order: str) -> str:
        """The first letter of ``order`` that any part gives; the first letter settles it.

        A permission that is not read may sign the caller in, so nothing after it is certain.
        """
        got = ""
        for p in parts:
            got += self.verdict(p)
            if order[0] == "R" and "U" in got:
                return "U"
            if order[0] in got:
                break
        return next((x for x in order if x in got), "C")

    def verdict(self, p: Val) -> str:
        """R: refused for lack of a login. B: refused for another reason. C: let in. U: unread."""
        if p.kind == "perm":
            op, *parts = p.data
            if op == "~":
                return {"R": "C", "B": "C", "C": "B"}.get(self.verdict(parts[0]), "U")
            return self.combine(parts, "RBUC" if op == "&" else "CURB")
        if not isinstance(p.data, Obj):
            return "U"
        self.asked = False
        try:
            if self.test(self.method(p, "has_permission", [_REQUEST, self.view])):
                return "C"
        except _Exit as left:
            if left.args[0] != "throw":
                return "U"
        if not self.asked:
            return "B"
        self.refusers.append(p.data.cls[1].rsplit(".", 1)[-1])
        return "R"

    def answer(self, attrs: list[tuple[str, str, Node]]) -> str:
        """What a stranger gets on one path through the view's rules."""
        given = self.view.data.attrs = {"request": _REQUEST, "action": self.action}
        try:
            for fp, k, v in attrs:
                given[k] = self.at(fp, v) if k in RULES else None
                if k == "action" and v.type == "dictionary":  # ``as_view({"get": "list"})``
                    pairs = {_raw(_f(p, "key") or p)[1:-1]: _f(p, "value") for p in _kids(v)}
                    known = all(p.type == "pair" for p in _kids(v))
                    handler = pairs.get(str(self.verb.data).lower()) if known else None
                    given[k] = self.at(fp, handler)
            for a in self.items(self.attr(self.view, "authentication_classes")):
                if a.kind != "cls" or a.data[0] or not AUTHENTICATORS.match(a.data[1]):
                    raise unread()  # an authenticator of the project is not read
            return self.combine(self.items(self.method(self.view, "get_permissions", [])), "RBUC")
        except _Exit as left:
            return "B" if left.args[0] == "throw" else "U"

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
        self.stack: list[Cls] = []
        self.running: list[int] = []
        self.env: dict[str, Val] = {}
        self.me: tuple[Val, int] | None = None
        self.view = UNKNOWN
        try:
            found = self.gather(target, method, action, given)
        except _Exit:
            return [], _as.AUTH_REASON_UNRESOLVED_GUARD
        if found is None:
            return [], None
        cls, attrs = found
        self.verb = UNKNOWN if method == "ANY" else Val("lit", method)
        self.action = Val("lit", action) if action else UNKNOWN
        self.view = Val("obj", Obj(cls))
        self.refusers: list[str] = []
        self.plan: list[bool] = []
        outs: set[str] = set()
        for _ in range(_MAX_PATHS):  # one for each mix of answers that are not known
            self.pos = 0
            outs.add(self.answer(attrs))
            while self.plan and not self.plan[-1]:
                self.plan.pop()
            if not self.plan or "U" in outs:
                break
            self.plan[-1] = False
        else:
            outs.add("U")
        if outs == {"C"}:
            return [], None  # read and open, but the handler may still refuse
        if "R" in outs and not outs & {"C", "U"}:
            return list(dict.fromkeys(self.refusers)), None
        return [], _as.AUTH_REASON_UNRESOLVED_GUARD


def _raw(n: Node) -> str:
    return (n.text or b"").decode("utf-8", "replace")


def _is_text(n: Node | None) -> bool:
    """Whether ``n`` is a string that runs nothing."""
    return n is not None and n.type == "string" and all(c.type != "interpolation" for c in _kids(n))
