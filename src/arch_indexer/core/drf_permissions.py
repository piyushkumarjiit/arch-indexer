"""Login rules of Django REST Framework views, for a caller who is not signed in."""

from __future__ import annotations

import builtins
import re
from collections import ChainMap
from typing import Any

from tree_sitter import Node

from arch_indexer.core import auth_status as _as
from arch_indexer.core.auth_resolver import (
    CMP,
    UNDEF,
    UNKNOWN,
    USER,
    GuardRef,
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
    _NEUTRAL,
    Cls,
    DrfViews,
    Given,
    Items,
    flat,
    unread,
)

_API_VIEW = "rest_framework.decorators.api_view"
_SAFE = ("GET", "HEAD", "OPTIONS")
_BUILTINS = {"bool", "str", "len", "isinstance", "getattr", "hasattr", "print", "super"}
_ABSENT = Val("id", ("lit", None))
# Parts of a request that do not lead back to it, and calls that only look at what they get.
_PARTS = re.compile(
    r"(_request\.)?(headers|META|COOKIES|GET|POST|FILES|query_params|data|method|path|path_info"
    r"|content_type|auth)(\.|$)"
)
_READS = re.compile(
    r"(isinstance|str|bool|len|print"
    r"|(view\.|self\.)?request\.(get_host|get_full_path|build_absolute_uri|is_secure))$"
)
# Code that is not run: it may do anything to the request without a call that shows it.
_ODD = {"setattr", "delattr", "vars", "globals", "locals", "exec", "eval", "type"}
_ODD_KINDS = re.compile(
    r"lambda|yield|with_statement|\w+_definition|(global|nonlocal|import|import_from)_statement"
)
# What the reader notes when code gives the request another caller.
_WHO = [f"req:{r}.{k}" for r in ("", "_request") for k in ("user", "_user", "_auth")]
_POLICY = {f"rest_framework.decorators.{rule}": rule for rule in RULES}
# What makes an instance of a project class do more than its methods show.
_SWAPS = re.compile(
    r"\.\s*(has_permission|authenticate|__class__)\s*(:[^=\n]*)?=(?!=)|\bdef (message|code)\b"
    r"|[\"'](has_permission|authenticate)[\"']|\b(setattr|vars|globals|exec|eval)\b"
    r"|\b__(?!init__|name__|doc__|class__\.__name__)\w+__"
)


class Obj(dict[str, Val]):
    """The attributes set on one instance of ``cls``."""

    def __init__(self, cls: Cls, **attrs: Val) -> None:
        super().__init__(attrs)
        self.cls = cls


def _live(v: Val) -> bool:
    """Whether ``v`` leads to the request, the view or a permission."""
    if v.kind == "kw":
        return any(map(_live, v.data.values()))
    if isinstance(v.data, Items):
        return any(map(_live, v.data))
    return isinstance(v.data, Obj) or (v.kind == "req" and not _PARTS.match(str(v.data)))


class DrfReader(DrfViews):
    """Runs a view's ``get_permissions()``, then each permission, for an anonymous caller."""

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.certain: dict[tuple[str, str], bool] = {}
        self.stack: list[tuple[str, str]] = []
        self.where: list[tuple[Val, int]] = []
        self.touched = False
        self.env, self.fp = ChainMap({}), ""  # settings are read before the first path
        self.in_try, self.seen = 0, set()
        self.lent: set[int] = set()  # argument lists with the request, the view or a permission

    def attr(self, v: Val, name: str) -> Val:
        if name in v.data:
            return v.data[name]
        hit = self.find(v.data.cls, name)
        changed = any(name in self.assigned[c[0]] for c in self.mro(v.data.cls) or [] if c[0])
        if hit is None:
            return UNKNOWN  # may be set on the instance somewhere else
        if (node := hit[2]) is None:
            if name not in RULES:
                return UNKNOWN
            if not VIEW_BASES.match(hit[1][1]):
                raise unread()
            default = Items(self.default(f"DEFAULT_{name.upper()}"))
            return v.data.setdefault(name, Val("obj", default))
        if node.type == "decorated_definition" and any(
            re.sub(r"\s+", "", _txt(d))[1:] == "property" and self.fixed("property", hit[1][0], 0)
            for d in _kids(node)
            if d.type == "decorator"
        ):
            return self.method(v, name, [])
        if node.type in {"function_definition", "decorated_definition"}:
            raise unread()
        got = self.at(hit[1][0], node)
        if got.kind == "unknown":
            raise unread()
        if changed and name not in RULES:
            return UNKNOWN
        return v.data.setdefault(name, got) if name in RULES else got  # one list for all reads

    def run(self, fn_data: Any, args: list[Val], promote: bool = False) -> Val:
        for n in _walk(_f(fn_data[0], "body") or fn_data[0]):
            name = _txt(n) if n.type == "identifier" else ""
            hidden = name.startswith("__") and flat(n.parent) != "super().__init__"
            if _ODD_KINDS.fullmatch(n.type) or name in _ODD or hidden:
                raise unread()
        return super().run(fn_data, args, promote)

    def stmt(self, n: Node | None) -> None:
        if n and n.type == "raise_statement" and _kids(n):
            name = flat(_f(_kids(n)[0], "function") or _kids(n)[0])
            mod, lib = self.cls_named(name, self.fp)
            known = lib.startswith((DRF + "exceptions.", "django.")) or self.builtin(name)
            if mod or name in self.env or not known:
                raise unread()  # DRF may answer it with 200
            for c in _kids(n):
                self.ev(c)
        super().stmt(n)

    def builtin(self, name: str) -> bool:
        if (key := (name, self.fp)) not in self.certain:
            self.certain[key] = name in dir(builtins) and self.fixed(name, self.fp, 0)
        return self.certain[key]

    def args(self, n: Node | None) -> list[Val]:
        got = super().args(n)
        self.lent |= {n.id} if n and any(map(_live, got)) else set()
        return got

    def at(self, fp: str, node: Node) -> Val:
        """Evaluate an expression of module ``fp``."""
        saved = (self.env, self.fp)
        self.env, self.fp = ChainMap({}, self.env.maps[-1]), fp
        try:
            return self.ev(node)
        finally:
            self.env, self.fp = saved

    def _valid_dec(self, d: str, fp: str) -> bool:
        if d in {"staticmethod", "classmethod", "property"}:
            return self.fixed(d, fp, 0)
        mod, lib = self.cls_named(d, fp)
        return not mod and lib in {"typing.override", "typing_extensions.override"}

    def method(self, v: Val, name: str, args: list[Val], start: int = 0) -> Val:
        """Call a method; ``start`` skips the classes that ``super()`` has passed."""
        if not start and name in v.data:
            raise unread()  # code that ran has put something else in its place
        i, c, node = self.find(v.data.cls, name, start) or (0, ("", ""), None)
        if node is None:
            return self.library_method(v, name, c[1], args)
        fn, decs = _f(node, "definition") or node, set()
        if fn is not node:
            decs = {re.sub(r"\s+", "", _txt(d))[1:] for d in _kids(node) if d.type == "decorator"}
            if not all(self._valid_dec(d, c[0]) for d in decs):
                raise unread()
        static = "staticmethod" in decs
        first = Val("obj", Obj(v.data.cls)) if "classmethod" in decs else v
        key = (c[0], f"{c[1]}.{name}")
        if fn.type != "function_definition" or key in self.stack:
            raise unread()
        self.stack.append(key)
        self.where.append((v, i))
        try:
            scope = ChainMap({}, self.env.maps[-1])
            return self.invoke(Val("fn", (fn, scope, c[0])), args if static else [first, *args])
        finally:
            self.stack.pop()
            self.where.pop()

    def library_method(self, v: Val, name: str, lib: str, args: list[Val]) -> Val:
        if name in {"get_permissions", "get_authenticators"}:
            if not VIEW_BASES.match(lib):
                raise unread()
            kind = "permission_classes" if name == "get_permissions" else "authentication_classes"
            return Val("obj", Items(self.make(c, []) for c in self.items(self.attr(v, kind))))
        if name != "has_permission":
            self.touched |= name != "__init__" or any(map(_live, args))
            return UNKNOWN
        short = lib.removeprefix(PERMS)
        if short in {"AllowAny", "BasePermission"}:
            return Val("lit", True)
        if self.caller_changed():
            raise unread()
        self.reads_identity = True
        self.seen.add("id")
        if short in {"DjangoModelPermissions", "DjangoObjectPermissions"}:
            changed = any(
                "authenticated_users_only" in self.assigned[c[0]]
                for c in self.mro(v.data.cls) or []
                if c[0]
            )
            if "authenticated_users_only" in v.data:
                got = v.data["authenticated_users_only"]
                return Val("lit", False) if got.kind == "lit" and got.data else UNKNOWN
            hit = self.find(v.data.cls, "authenticated_users_only")
            return Val("lit", False) if hit is None and not changed else UNKNOWN
        if short == "IsAuthenticatedOrReadOnly":
            safe = self.env["req:.method"]
            return UNKNOWN if safe.kind != "lit" else Val("lit", safe.data in _SAFE)
        if short in {"IsAuthenticated", "IsAdminUser"}:
            return Val("lit", False)
        raise unread()

    def make(self, c: Val, args: list[Val]) -> Val:
        """Instantiate a permission class or a combination of them."""
        if c.kind == "perm":
            op, *parts = c.data
            return Val("perm", (op, *(self.make(p, args) for p in parts)))
        order = (self.mro(c.data) if c.kind == "cls" else None) or []
        hit = self.find(c.data, "__init__") if order and c.data[0] else None
        own = "".join(_txt(self.definition(k)[0]) for k in order if k[0])
        bad_lib = any(
            not k[0]
            and not (
                k[1].startswith(PERMS)
                or k[1] == "builtins.object"
                or AUTHENTICATORS.match(k[1])
                or VIEW_BASES.match(k[1])
                or (_NEUTRAL.match(k[1]) and "cached_property" not in k[1])
            )
            for k in order
        )
        odd = not order or bad_lib or bool(_SWAPS.search(own))
        self.touched |= any(map(_live, args)) and (odd or not (hit and hit[2]))
        if odd:
            return UNKNOWN
        v = Val("obj", Obj(c.data))
        if hit and hit[2]:
            self.method(v, "__init__", args)
        return v

    def items(self, v: Val) -> Items:
        if not isinstance(v.data, Items):
            raise unread()
        return v.data

    # -- values ----------------------------------------------------------------------------

    def ev(self, n: Node | None) -> Val:
        got, t = self.value(n), n.type if n else "identifier"
        if self.in_try and t != "identifier" and got.kind in {"unknown", "cmp"} and self.choose():
            raise _Exit("throw", Val("err", False))  # nearly anything may raise
        return got

    def value(self, n: Node | None) -> Val:
        t = n.type if n else "none"
        holds = t in {"dictionary", "set", "expression_list"} or t[:4] in {"set_", "dict"}
        if n and holds and any(_live(self.env.get(_txt(c), UNKNOWN)) for c in _walk(n)):
            raise unread()  # the request in a container is not followed
        if t == "comparison_operator" and any(_live(self.ev(c)) for c in _kids(n) if c.is_named):
            raise unread()  # an object of the project may define the operator
        if t == "subscript":
            base = self.ev(_f(n, "value"))
            subs = [
                x
                for c in n.children_by_field_name("subscript")
                for x in ([k for k in _kids(c) if k.is_named] if c.type == "slice" else [c])
            ]
            if _live(base) or any(_live(self.ev(s)) for s in subs):
                raise unread()
        if t == "assignment" and (to := _f(n, "left")) and to.type != "identifier":
            base = self.ev(_f(to, "object") or _f(to, "value"))
            self.touched |= base.kind == "req"
            kept = base.kind != "req" and _live(self.ev(_f(n, "right")))
            if kept or isinstance(base.data, Items):
                raise unread()
        if t in {"list", "tuple"}:
            out = Items()
            for c in _kids(n):
                if c.type == "list_splat":
                    out.extend(self.items(self.ev(_kids(c)[0])))
                else:
                    out.append(self.ev(c))
            if any(v.kind == "req" and _live(v) for v in out):
                raise unread()
            return Val("obj", out)
        if t in {"list_comprehension", "generator_expression"}:
            body, loop, *rest = _kids(n)
            var = _f(loop, "left")
            if rest or var is None or var.type != "identifier":
                raise unread()
            source, saved = self.items(self.ev(_f(loop, "right"))), self.env
            out = Items()
            try:
                for item in source:
                    self.env = saved.new_child({_txt(var): item})
                    out.append(self.ev(body))
            finally:
                self.env = saved
            if any(v.kind == "req" and _live(v) for v in out):
                raise unread()
            return Val("obj", out)
        if t == "binary_operator":
            a, b = self.ev(_f(n, "left")), self.ev(_f(n, "right"))
            op = _txt(_f(n, "operator"))
            if op == "+" and isinstance(a.data, Items) and isinstance(b.data, Items):
                return Val("obj", Items([*a.data, *b.data]))
            if op in {"&", "|"} and {a.kind, b.kind} & {"cls", "perm"} and not (_live(a) or _live(b)):
                return Val("perm", (op, a, b))
            if _live(a) or _live(b):
                raise unread()
            return UNKNOWN if op in {"&", "|", "+"} else super().ev(n)
        if t == "unary_operator" and _txt(n).startswith("~"):
            arg = self.ev(_f(n, "argument"))
            if _live(arg):
                raise unread()
            if arg.kind in {"cls", "perm"}:
                return Val("perm", ("~", arg))
            return CMP if arg.kind in {"id", "cmp"} else UNKNOWN
        if t in {"identifier", "attribute"}:
            name = re.sub(r"\s+", "", _txt(n))
            if re.fullmatch(r"[\w.]+", name) and name.split(".")[0] not in self.env:
                return self.named(name, n)
        return super().ev(n)

    def named(self, name: str, n: Node | None) -> Val:
        """A module-level name: a class, a function, or the value assigned to it."""
        t = self.ctx.resolve_name(name, self.fp)
        if t is None:
            return super().ev(n)
        if t.kind == "library":
            lib = t.library_name or ""
            if lib == PERMS + "SAFE_METHODS":
                return Val("obj", Items(Val("lit", m) for m in _SAFE))
            known = lib.startswith(PERMS) or AUTHENTICATORS.match(lib)
            return Val("cls", ("", lib)) if known else super().ev(n)
        cls = self._load(t)
        node, _ = self.definition(cls)
        if node is None:
            return super().ev(n)
        if node.type == "class_definition":
            return Val("cls", cls)
        if node.type == "function_definition":
            return Val("function", t)
        # A list that the module changes later, or a value that is defined by itself.
        change = rf"\b{cls[1]}\s*(\.\s*{MUTATORS}\b|(\[[^\]]*\]\s*)+=(?!=)|[-+*|&^]=)"
        change += rf"|\b(del|global)\b[^\n]*\b{cls[1]}\b"
        if cls in self.stack or re.search(change, _txt(self.trees[cls[0]])):
            raise unread()
        self.stack.append(cls)
        try:
            return self.at(cls[0], node)
        finally:
            self.stack.pop()

    def test(self, v: Val) -> bool:
        if v is USER or v == USER:
            self.seen.add("id")
            return True  # ``AnonymousUser`` is an object
        return bool(v.data) if isinstance(v.data, Items) else super().test(v)

    def member(self, v: Val, key: str) -> Val:
        if isinstance(v.data, Obj):
            return self.attr(v, key)
        if isinstance(v.data, Items):
            return UNKNOWN
        got = super().member(v, key)
        if v.kind == "obj" and got == UNDEF:
            raise _Exit("throw", Val("err", False))  # ``KeyError``
        return got

    def call(self, n: Node) -> Val:
        fn, args_n = _f(n, "function"), _f(n, "arguments")
        name = re.sub(r"\s+", "", _txt(fn))
        head, _, prop = name.rpartition(".")
        cls, word = self.cls_named(name, self.fp), name.split("(")[0]
        if word in _BUILTINS and (word in self.env or not self.builtin(word)):
            raise unread()
        if head.startswith("super(") and self.where:
            v, i = self.where[-1]
            if head not in {"super()", f"super({(self.mro(v.data.cls) or [])[i][1]},self)"}:
                raise unread()  # skips a class
            return self.method(v, prop, self.args(args_n), i + 1)
        if name in {"getattr", "hasattr"}:
            obj, key, *rest = self.args(args_n)
            if key.kind != "lit":
                raise unread()
            hit = self.find(obj.data.cls, key.data) if isinstance(obj.data, Obj) else True
            known = isinstance(obj.data, Obj) and key.data in obj.data
            got = self.member(obj, key.data) if known or hit else UNKNOWN
            if name == "getattr" and rest and _live(rest[0]):
                raise unread()
            if name == "getattr" or got is UNKNOWN:
                return got
            return Val("lit", True) if isinstance(obj.data, Obj) else UNKNOWN
        if name == "isinstance":
            who, *_ = self.args(args_n) or [UNKNOWN]
            self.seen |= {"id"} & {who.kind}
            return UNKNOWN
        if fn and fn.type == "attribute":
            root = self.env.get(name.split(".")[0], UNKNOWN)
            if isinstance(root.data, (Obj, Items)):
                obj = self.ev(_f(fn, "object"))
                if isinstance(obj.data, Obj):
                    return self.method(obj, prop, self.args(args_n))
                if isinstance(obj.data, Items):
                    if prop not in {"append", "extend"}:
                        raise unread()
                    got = self.args(args_n)[0]
                    obj.data.extend(self.items(got) if prop == "extend" else [got])
                    return Val("lit", None)
        made = name in self.env or prop[:1].isupper() or name.startswith("(")
        if fn and made and name.split(".")[0] != "self":
            callee = self.ev(fn)
            if callee.kind in {"cls", "perm"}:
                return self.make(callee, self.args(args_n))
            if name in self.env:
                raise unread()
        kind = self.definition(cls)[0] if cls[0] else None
        got = super().call(n)
        if args_n and args_n.id in self.lent and not (kind and kind.type == "function_definition"):
            self.touched |= not _READS.match(name)
        return got

    def unread(self, name: str, prop: str, args: list[Val], obj: Val | None = None) -> Val:
        self.touched |= any(map(_live, args)) and not _READS.match(name)
        args = [UNKNOWN if isinstance(a.data, Items) else a for a in args]
        return super().unread(name, prop, args, obj)

    def caller_changed(self) -> bool:
        """Whether code that ran may have given the request a user."""
        return self.touched or any(self.env.get(k) not in (None, Val("lit", None)) for k in _WHO)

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
        before, self.seen = self.seen, set()
        try:
            if self.test(self.method(p, "has_permission", [Val("req", ""), self.view])):
                return "U" if self.caller_changed() else "C"
        except _Exit as left:
            if left.args[0] != "throw":
                return "U"
        finally:
            asked, self.seen = self.seen, before | self.seen
        if self.caller_changed():
            return "U"
        if asked & {"id", "cmp"}:
            self.refusers.append(p.data.cls[1].rsplit(".", 1)[-1])
            return "R"
        return "U" if "unread" in asked else "B"

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        self.where = []
        try:
            return self.start()
        except _Exit:
            return "unresolved"

    def explore(self, fp: str) -> set[str]:
        ref = GuardRef("", fp)
        return set(self.analyze_function(ResolvedTarget("function"), ref, self.ctx, 0)[0])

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
        self.refusers: list[str] = []

        def start() -> str:
            verb = UNKNOWN if method == "ANY" else Val("lit", method)
            self.env.maps[-1].update({"req:.method": verb, "req:.auth": _ABSENT})
            self.view = Val("obj", Obj(cls, request=Val("req", ""), kwargs=UNKNOWN))
            self.view.data["action"] = Val("lit", action) if action else UNKNOWN
            self.touched = False
            for fp, k, v in attrs:
                try:
                    self.view.data[k] = self.at(fp, v)
                except _Exit:
                    self.view.data[k] = UNKNOWN
            if any(k == "action" for _, k, _ in attrs):
                self.view.data["action"] = self.member(self.view.data["action"], method.lower())
            for a in self.items(self.method(self.view, "get_authenticators", [])):
                if not isinstance(a.data, Obj) or a.data.cls[0]:
                    raise unread()  # an authenticator of the project is not read
            perms = self.items(self.method(self.view, "get_permissions", []))
            ends = {"R": "refused_auth", "B": "stopped_non_auth", "C": "continue"}
            return ends.get(self.combine(perms, "RBUC"), "unresolved")

        self.start = start
        outs = self.explore(cls[0])
        if "refused_auth" in outs and not outs & {"continue", "unresolved"}:
            return list(dict.fromkeys(self.refusers)), None
        if outs == {"continue"}:
            return [], None  # read and open, but the handler may still refuse
        mixed = "refused_auth" in outs and "unresolved" not in outs
        return [], _as.AUTH_REASON_SETTING_DEPENDENT if mixed else _as.AUTH_REASON_UNRESOLVED_GUARD
