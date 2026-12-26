"""How Django REST Framework views are put together: classes, overrides and settings.

``DrfViews`` decides whether DRF's own permission check is certain to run, with the rules that
the view's source shows, before anything else can answer. When in doubt it says no.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from tree_sitter import Node

from arch_indexer.core.auth_resolver import (
    UNDEF,
    UNKNOWN,
    FrameworkSemantics,
    NameResolver,
    PythonReader,
    ResolvedTarget,
    Val,
    _Exit,
    _f,
    _kids,
    _ResolveContext,
    _txt,
    _walk,
)

# A class: ``(module, name)`` in the project, or ``("", dotted name)`` in a library.
Cls = tuple[str, str]
Decorated = tuple[Node | None, list[Node]]
Given = tuple[str, list[tuple[str, Node]]]  # the module and arguments of an ``as_view()`` call
DRF = "rest_framework."
PERMS = "rest_framework.permissions."
RULES = {"permission_classes", "authentication_classes"}
VIEW_BASES = re.compile(r"rest_framework\.(views|generics|viewsets)\.(?!ViewSetMixin)\w+$")
# Library bases and decorators that leave a view's login rules alone.
_NEUTRAL = re.compile(
    r"(rest_framework\.(mixins|viewsets\.ViewSetMixin)|django|django_filters|typing|abc|object)(\.|$)"
)
_NEUTRAL_DECORATORS = re.compile(
    r"(rest_framework\.decorators|drf_spectacular|drf_yasg|django\.(contrib\.auth\.decorators"
    r"|db\.transaction|utils\.functional|views\.decorators\.(clickjacking|common|csrf|debug|gzip"
    r"|http|vary)))\.|functools\.(cache|cached_property|lru_cache)$"
    r"|django\.views\.decorators\.cache\.(cache_control|never_cache)$"
)
# Library authenticators that sign nobody in without credentials.
AUTHENTICATORS = re.compile(
    r"(rest_framework\.authentication|rest_framework_simplejwt|rest_framework_jwt|knox|durin"
    r"|oauth2_provider|dj_rest_auth|allauth|mozilla_django_oidc)\."
)
_CHOOSERS = ("get_permissions", "get_authenticators")
# Overrides that must hand over to DRF; the answer of the last four is what the caller gets.
_CHECKS = ("initial", "check_permissions", "permission_denied")
_ANSWERS = ("dispatch", "as_view", "handle_exception", "finalize_response")
_REPLACERS = ("initialize_request", "perform_authentication", "get_exception_handler", "settings")
_REPLACERS += ("__getattribute__", "__setattr__", "__new__", "__init_subclass__")
# What else DRF calls before the permission check.
_EARLY = ("__init__", "setup", "default_response_headers", "allowed_methods", "get_parsers")
_EARLY += ("get_parser_context", "get_content_negotiator", "perform_content_negotiation")
_EARLY += ("determine_version", "get_format_suffix", "get_renderers", "get_renderer_context")
_EARLY += ("get_exception_handler_context", "get_authenticate_header")
HOOKS = {*_CHOOSERS, *_CHECKS, *_ANSWERS, *_REPLACERS, *_EARLY}
_RULE_NAMES = HOOKS | RULES | {"has_permission", "authenticate", "authenticated_users_only"}
# What ``find`` looks up in DRF's own classes.
_FOUND = {*_CHOOSERS, *RULES, "has_permission", "authenticate"}
MUTATORS = r"(append|extend|insert|remove|pop|popitem|clear|sort|reverse|update|setdefault|__\w+__)"
_IDENTITY = {"user", "_user", "auth", "_auth", "_authenticator", "authenticators", "is_staff"}
_IDENTITY |= {"is_active", "is_superuser", "is_authenticated", "is_anonymous"}
_IDENTITY |= {"_force_auth_user", "_force_auth_token"}
_REQUEST = {"request", "_request", "method", "action", "action_map", "accepted_renderer"}
_MAPS = re.compile(rf"\b(META|COOKIES|session|environ|authenticators)(\.{MUTATORS})?$")
# What leads on from the view or the request to something that decides who is let in.
_LIVE = RULES | {"request", "_request", "user", "_user", "META", "COOKIES", "session", "environ"}
_LIVE |= {"parser_context", "accepted_renderer", "response", "authenticators", "settings"}
_LIVE |= {"__class__"}
# Names that sign a caller in or go round the names that are watched.
_ODD_NAMES = {"login", "login_user", "force_authenticate", "setattr", "delattr", "exec", "eval"}
_ODD_NAMES |= {"locals", "globals", "vars", "sys", "exc_info", "_getframe", "gc", "inspect"}
_ODD_PARTS = re.compile(r"(?!super\(.*__init__$).*(\.__(?!(name|class)__)\w+__|_post_render\w+)$")
_PLAIN_GET = re.compile(rf"getattr\([^,]+,[\"'](?!_|({'|'.join(_LIVE)})[\"'])\w+[\"'][,)]")
# Where a value is only looked at, and what may be read or set on an answer or a refusal.
_TESTS = {"if_statement", "elif_clause", "not_operator", "comparison_operator", "interpolation"}
_WRAPS = {"boolean_operator", "parenthesized_expression", "list_splat", "dictionary_splat"}
_PARTS = {"status_code", "data", "headers", "content", "get", "items", "has_header", "set_cookie"}
_PARTS |= {"delete_cookie", "csrf_exempt", "detail", "args", "get_codes", "get_full_details"}
_LOOKS = re.compile(r"(logging\.\w+|isinstance|hasattr|str|repr|print|bool|len)$")
HARMLESS = re.compile(
    r"(?!.*\blogin$|rest_framework\.request\.)((django|rest_framework|drf_spectacular|logging)\..*"
    r"|(getattr|hasattr|isinstance|str|repr|print|bool|id|len|super)$)"
)
# The parameter in which an override gets the refusal or the answer.
_HOLDS = {"handle_exception": 1, "finalize_response": 2}
_LIBRARY_ERROR = re.compile(r"(rest_framework|django)\..|[A-Z]\w*(Error|Exception)$")
_ERROR_STATUS = re.compile(r"([\w.]*\.)?status(_code)?=([\w.]*\.)?(HTTP_)?[45]\d\d(_\w+)?$")
_ERROR_ANSWER = re.compile(r"[\w.]*HttpResponse(Forbidden|BadRequest|NotFound|Gone|ServerError)\(")

# What an exception handler may not hold: it can bind names, or run later.
_ODD = re.compile(r"import_|lambda$|\w+_definition$|(global|nonlocal|match)_statement$")
# Library exception handlers whose source was read: they keep the status of the refusal.
_EXC_HANDLERS = {
    "rest_framework.views.exception_handler",
    "certego_saas.ext.exceptions.custom_exception_handler",
}

# ``X.permission_classes = ...`` and ``X.check_permissions = ...``, in any module.
_RN = "|".join(sorted(_RULE_NAMES))
PATCHES = re.compile(
    rf"(?:\bdel\b[^\n]*\b(\w+)\s*\.\s*(?:{_RN})\b"
    rf"|\b(\w+)\s*\.\s*(?:{_RN})\s*"
    rf"(?:(?:\[[^\]]*\]\s*)?(?:[-+*|&^/@%]|//|\*\*|<<|>>)?=(?!=)"
    rf"|\.\s*{MUTATORS.replace('(', '(?:', 1)}\b))".encode()
)


class Items(list[Val]):
    """A Python list or tuple."""


def unread() -> _Exit:
    return _Exit("unresolved", UNDEF)


def flat(n: Node | None) -> str:
    return re.sub(r"\s+", "", _txt(n))


def lazy(fn: Node) -> bool:
    """Whether calling ``fn`` only makes a coroutine or a generator, which counts as true."""
    return fn.children[0].type == "async" or any(n.type == "yield" for n in _walk(fn))


def _key(n: Node | None) -> str | None:
    """A plain string key; ``None`` for an f-string, an escape or anything that is not a string."""
    m = re.fullmatch(r"[rRuU]?([\"'])(\w+)\1", (n.text or b"").decode()) if n else None
    return m[2] if m else None


def _targets(n: Node) -> list[Node]:
    """The names, attributes and items that ``n`` binds or deletes."""
    fields = {"for_statement": "left", "for_in_clause": "left", "named_expression": "name"}
    # ``type(self).x = ...`` is read as a type alias by the parser.
    fields |= {"as_pattern": "alias", "type_alias_statement": "left"}
    if n.type in {"assignment", "augmented_assignment"} and _f(n, "right"):
        todo = [_f(n, "left")]
    else:
        todo = _kids(n) if n.type == "delete_statement" else [_f(n, fields.get(n.type, "?"))]
    out: list[Node] = []
    while todo:
        t = todo.pop()
        if t is not None and t.type in {"identifier", "attribute", "subscript"}:
            out.append(t)
        else:
            todo.extend(_kids(t))
    return out


def _around(n: Node) -> Node:
    """What uses the value ``n``, past ``and``, ``or``, brackets and stars."""
    up = n.parent or n
    while up.type in _WRAPS and up.parent:
        up = up.parent
    return up


def _params(fn: Node | None) -> list[str]:
    ps = [p for p in _kids(_f(fn, "parameters")) if not p.type.endswith("_separator")]
    return [re.split("[:=]", flat(p))[0] for p in ps]


class DrfViews(PythonReader):
    """Python's class rules for DRF views, and the project's ``REST_FRAMEWORK`` settings."""

    def __init__(
        self, resolve: NameResolver, dotted: Callable[[str], Cls | None], settings: list[str]
    ) -> None:
        super().__init__()
        self.ctx = _ResolveContext(resolve, FrameworkSemantics())
        self.dotted, self.settings = dotted, settings
        self.mros: dict[Cls, list[Cls] | None] = {}
        self.defined: dict[Cls, Decorated] = {}
        self.written: dict[str, set[str]] = {}
        self.patched: set[str] = set()  # classes whose rules any module of the project changes
        self.usable: dict[tuple[Cls, bool], bool] = {}
        self.defaults: dict[str, Items | None] = {}
        self.safe: bool | None = None
        self.fp = ""

    # -- classes ---------------------------------------------------------------------------

    def _load(self, t: ResolvedTarget) -> Cls:
        fp = t.file_path or ""
        self._decl(fp, "", t.source if isinstance(t.source, bytes) else b"")
        return fp, t.symbol or ""

    def cls_named(self, text: str, fp: str) -> Cls:
        t = self.ctx.resolve_name(re.sub(r"\s+", "", text), fp)
        if t is None or t.kind == "library":
            return "", (t.library_name or "?") if t else "object" if text == "object" else "?"
        return self._load(t)

    def called(self, n: Node, fp: str) -> Cls:
        """What ``n`` calls, by its full name; ``?`` for a name that the function itself binds."""
        head, top, bound = flat(_f(n, "function") or n), n, set[str]()
        while top.parent and top.parent.type not in {"module", "class_definition"}:
            top = top.parent
        for m in _walk(top):
            bound |= {_txt(t) for t in _targets(m)} | {p.strip("*") for p in _params(m)}
            if re.match("import_|match_|.*_definition", m.type):
                text = _txt(_f(m, "name") if "_def" in m.type else m)
                bound |= {*re.findall(r"\w+", text)}
        if head.split(".")[0] in bound:
            return "?", "?"
        mod, lib = self.cls_named(head, fp)
        return mod, head if lib == "?" else lib

    def definition(self, cls: Cls) -> Decorated:
        """A top-level definition or assigned value, and its decorators from top to bottom."""
        if cls not in self.defined:
            fp, name = cls
            for n in _kids(self.trees.get(fp)):
                if (
                    n.type == "decorated_definition"
                    and _txt(_f(_f(n, "definition"), "name")) == name
                ):
                    decs = [_kids(d)[0] for d in _kids(n) if d.type == "decorator"]
                    self.defined[cls] = _f(n, "definition"), decs
                    break
            else:
                self.defined[cls] = self._decl(fp, name, b"") if fp in self.trees else None, []
        return self.defined[cls]

    def neutral(self, d: Node, fp: str, writes: bool = False) -> bool:
        """Whether a decorator, or each in a list, leaves login alone and runs no project code.

        ``cache_page`` may give a stranger what a member was sent, but it leaves writes alone.
        """
        if d.type in {"list", "tuple"}:
            return all(self.neutral(c, fp, writes) for c in _kids(d))
        head = flat(_f(d, "function") or d)
        mod, lib = self.cls_named(head, fp)
        if lib == "django.utils.decorators.method_decorator" and d.type == "call":
            return self.neutral(_kids(_f(d, "arguments"))[0], fp, writes)
        if lib == "django.views.decorators.cache.cache_page":
            return writes
        return head in {"classmethod", "staticmethod", "property", "override"} or bool(
            not mod and _NEUTRAL_DECORATORS.match(lib)
        )

    def writes(self, fp: str) -> set[str]:
        """Classes whose rules ``fp`` changes (``*``: any)."""
        if fp not in self.written:
            patched: set[str] = set()
            for n in _walk(self.trees[fp]):
                hits = [(t, False) for t in _targets(n)]
                if n.type == "call" and re.search(rf"\.{MUTATORS}$", flat(_f(n, "function"))):
                    hits = [(_f(_f(n, "function"), "object"), True)]
                for t, inside in hits:
                    while t is not None and t.type == "subscript":
                        t, inside = _f(t, "value"), True
                    if t is None or t.type != "attribute":
                        continue
                    name, up = _txt(_f(t, "attribute")), n.parent
                    while up and up.type != "function_definition":
                        up = up.parent
                    own = _txt(_f(t, "object")) == "self"
                    if name in _RULE_NAMES and (inside and name in RULES or not own or up is None):
                        whose = _txt(_f(t, "object"))
                        while whose == "cls" and up and up.type != "class_definition":
                            up = up.parent
                        whose = _txt(_f(up, "name")) if whose == "cls" and up else whose
                        kind = self.definition((fp, whose))[0]
                        one = kind and kind.type == "class_definition" and not inside
                        patched.add(whose if one else "*")
            self.written[fp] = patched
        return self.written[fp]

    def mro(self, cls: Cls) -> list[Cls] | None:
        """Python's lookup order; ``None`` when a class in it cannot be read."""
        if "*" in self.patched or cls[1].rpartition(".")[2] in self.patched:
            return None
        if not cls[0]:
            return [cls]
        if cls not in self.mros:
            self.mros[cls] = None  # a class that inherits from itself stays unreadable
            node, decs = self.definition(cls)
            if node is None or node.type != "class_definition":
                return None
            if self.writes(cls[0]) & {"*", cls[1]}:
                return None
            if not all(self.neutral(d, cls[0]) for d in decs):
                return None
            bases: list[Cls] = []
            for b in _kids(_f(node, "superclasses")):
                b = (_f(b, "value") or b) if b.type == "subscript" else b
                if b.type not in {"identifier", "attribute"}:
                    return None
                bases.append(self.cls_named(_txt(b), cls[0]))
            orders = [self.mro(b) for b in bases]
            if any(o is None for o in orders):
                return None
            seqs, out = [list(o or []) for o in orders] + [bases], [cls]
            while seqs := [s for s in seqs if s]:
                head = next((s[0] for s in seqs if all(s[0] not in o[1:] for o in seqs)), None)
                if head is None:
                    return None
                out.append(head)
                seqs = [s[1:] if s[0] == head else s for s in seqs]
            self.mros[cls] = out
        return self.mros[cls]

    def own(self, cls: Cls, name: str) -> Node | None:
        """What the body of ``cls`` binds ``name`` to: a value, a ``def``, or a decorated one."""
        node, decs = self.definition(cls)
        for d in decs:
            lib = self.cls_named(flat(_f(d, "function") or d), cls[0])[1]
            if lib == f"rest_framework.decorators.{name}" and d.type == "call" and name in RULES:
                return _kids(_f(d, "arguments"))[0]
        found: list[Node | None] = []
        bound: set[str] = set()
        for s in _kids(_f(node, "body")):
            e = _kids(s)[0] if s.type == "expression_statement" else s
            fn = _f(s, "definition") or s
            inside = [n for n in _walk(e) if fn.type != "function_definition"]
            if any(n.type.startswith("import_") for n in inside):
                raise unread()  # may bind any name
            bound |= {_txt(_f(n, "name")) for n in [fn, *inside] if n.type.endswith("_definition")}
            bound |= {_txt(t) for n in inside for t in _targets(n)}
            if fn.type == "function_definition":
                found += [s] if _txt(_f(fn, "name")) == name else []
            elif e.type == "assignment" and _txt(_f(e, "left")) == name:
                found.append(_f(e, "right"))
            elif e.type != "string" and any(
                n.type == "identifier" and _txt(n) == name for n in _walk(e)
            ):
                found.append(None)  # set under an ``if``, or changed in place
        value = found[0] if found else None
        if len(found) > 1 or None in found:
            raise unread()
        names = [] if value is None or "definition" in value.type else list(_walk(value))
        if any(n.type == "identifier" and _txt(n) in bound - {name} for n in names):
            raise unread()  # a name of the class body, not of the module
        return value

    def find(self, cls: Cls, name: str) -> tuple[int, Cls, Node | None] | None:
        """The first class in MRO that has ``name``; no node means a library has it."""
        order = self.mro(cls)
        if order is None:
            raise unread()
        for i, c in enumerate(order):
            if c[0]:
                if (node := self.own(c, name)) is not None:
                    return i, c, node
            elif not _NEUTRAL.match(c[1]) and (not c[1].startswith(DRF) or name in _FOUND):
                return i, c, None
        return None

    # -- overrides -------------------------------------------------------------------------

    def is_usable(self, cls: Cls, method: str) -> bool:
        """Whether DRF's own permission check always runs before the view can answer."""
        key = cls, method in {"POST", "PUT", "PATCH", "DELETE"}
        if key not in self.usable:
            self.usable[key] = self._is_usable(*key)
        return self.usable[key]

    def _is_usable(self, cls: Cls, writes: bool) -> bool:
        order = self.mro(cls) or []
        bases = [i for i, c in enumerate(order) if not c[0] and VIEW_BASES.match(c[1])]
        if any(self.own(c, name) for c in order if c[0] for name in _REPLACERS):
            return False
        for i, c in enumerate(order[: bases[-1]] if bases else []):
            if not c[0]:
                if VIEW_BASES.match(c[1]) or _NEUTRAL.match(c[1]):
                    continue
                return False
            # A class between two of DRF's own can change what the first one seems to settle.
            if i > bases[0] or any(self.own(c, name) for name in _CHOOSERS):
                return False
            for name in (*_CHECKS, *_ANSWERS, "__init__"):
                if (node := self.own(c, name)) is None:
                    continue
                fn, decs = _f(node, "definition") or node, _kids(node)[:-1]
                if fn != node and not all(self.neutral(_kids(d)[0], c[0], writes) for d in decs):
                    return False
                if fn.type != "function_definition" or not self.hands_over(fn, name, c):
                    return False
        return bool(bases) and not self.tampers(cls, (*_CHOOSERS, *_CHECKS, *_ANSWERS, *_EARLY))

    @staticmethod
    def _super_calls(cls_name: str, name: str, node: Node) -> list[Node]:
        head = re.compile(rf"super\(({re.escape(cls_name)},(self|cls))?\)\.{name}$")
        return [n for n in _walk(node) if n.type == "call" and head.match(flat(_f(n, "function")))]

    def hands_over(self, fn: Node, name: str, cls: Cls) -> bool:
        """Whether ``fn`` always calls ``super().<name>()`` with what it was given.

        The refusal it gets and DRF's answer may only be looked at, and that answer returned.
        """
        fp, params, calls = cls[0], _params(fn), self._super_calls(cls[1], name, fn)
        body, answers = _f(fn, "body") or fn, name in _ANSWERS
        fixed = name in {"as_view", "__init__"}  # gets the rules that the route gives
        preset = fixed and any("default" in p.type for p in _kids(_f(fn, "parameters")))
        args = _f(calls[0], "arguments") if len(calls) == 1 else None
        given = [re.sub(r"^(\w+)=\1$", r"\1", flat(a)) for a in _kids(args)]
        same = given == params[1:] or name == "permission_denied"
        if args is None or lazy(fn) or preset or not same:
            return False
        made = calls[0].parent or fn
        into = _txt(_f(made, "left")) if made.type == "assignment" else ""
        stmt = made.parent if into and made.parent else made
        passes = stmt.type == "expression_statement" and (into.isidentifier() or not answers)
        passes = passes or stmt.type == "return_statement"
        at, errors = stmt.parent, []  # the ``except`` clauses, which may answer with errors only
        while at and at != body:
            if not answers or at.type not in {"block", "try_statement", "with_statement"}:
                return False  # may be skipped, or the refusal swallowed
            errors += [c for c in _kids(at) if c.type.startswith("except")]
            at = at.parent
        if not passes or not all(self._only_errors(c, fp, name) for c in errors):
            return False
        names, last = {p.strip("*") for p in params}, _HOLDS.get(name, 0)
        held = {p.strip("*") for i, p in enumerate(params[: last + 1]) if i == last or p[0] == "*"}
        held = (names - {"self", "cls"} if fixed else held if last else set()) | {into}
        names |= {into, "super"}
        for n in _walk(body):
            if any(c.start_byte <= n.start_byte < c.end_byte for c in [args, *errors]):
                continue
            if n.type == "finally_clause" and any(r.type == "return_statement" for r in _walk(n)):
                return False
            if n.type == "return_statement" and n != stmt:
                late = n.start_byte > stmt.start_byte
                if not late or answers and (not into or _txt((_kids(n) or [None])[0]) != into):
                    return False
            bound = {_txt(t) for t in _targets(n) if n != made}
            bound |= set(re.findall(r"\w+", _txt(n))) if _ODD.match(n.type) else set()
            # What ``handle_exception()`` catches leads back to the refusal.
            if bound & names or (n.type, name) == ("except_clause", "handle_exception"):
                return False
            if n.type != "identifier" or _txt(n) not in held or n == _f(made, "left"):
                continue
            if n not in {_f(n.parent, "attribute"), _f(n.parent, "name")} and (
                fixed and _txt(n) != into or not self._only_read(n, fp)
            ):
                return False
        return True

    def _is_error(self, value: Node | None, fp: str, caught: str = "") -> bool:
        """Whether an answer has a 4xx or 5xx status, or is ``handle_exception(caught)``."""
        if value is None or value.type != "call":
            return False
        ours = bool(caught) and flat(value) == f"self.handle_exception({caught})"
        if ours or not re.match(
            r"(rest_framework\.response|django\.http)\.", self.called(value, fp)[1]
        ):
            return ours  # a project's own class may drop the status
        args = [flat(a) for a in _kids(_f(value, "arguments"))]
        if given := [a for a in args if a.startswith(("status=", "*"))]:
            return all(_ERROR_STATUS.match(a) for a in given)
        return bool(_ERROR_ANSWER.match(flat(value))) and len(args) < 2

    def _only_errors(self, clause: Node, fp: str, name: str) -> bool:
        """Whether an ``except`` clause answers with nothing but errors."""
        if _kids(_kids(clause)[-1])[-1].type not in {"return_statement", "raise_statement"}:
            return False  # what follows may return an answer from before the ``try``
        caught = [_txt(t) for n in _kids(clause) for t in _targets(n) if name == "dispatch"]
        uses = [n for n in _walk(clause) if n.type == "identifier" and _txt(n) in caught]
        for n in uses[1:]:  # it must reach ``handle_exception()`` as it was
            whole = flat(_around(n).parent) == f"self.handle_exception({_txt(n)})"
            caught = caught if whole or self._only_read(n, fp) else []
        for r in (n for n in _walk(clause) if n.type == "return_statement"):
            value, before = (_kids(r) or [None])[0], r.prev_named_sibling
            if value and value.type == "identifier" and before and _kids(before):
                bound = _kids(before)[0]  # ``x = Response(status=500)`` right above ``return x``
                value = _f(bound, "right") if _txt(_f(bound, "left")) == _txt(value) else None
            if not self._is_error(value, fp, *caught):
                return False
        return True

    def _only_read(self, n: Node, fp: str) -> bool:
        """Whether the answer or refusal called ``n`` is only looked at, or changed harmlessly."""
        up = _around(n)
        if up.type == "attribute":
            named = flat(up.parent) == f"{_txt(n)}.__class__.__name__"
            return named or _txt(_f(up, "attribute")) in _PARTS
        if up.type == "subscript" and up.parent:  # ``x["Header"] = ...``, but not ``f(args[0])``
            used = up.parent.type == "comparison_operator" or up in _targets(up.parent)
            return used and _f(up, "value") == n
        if up.type == "argument_list":
            mod, lib = self.called(up.parent, fp) if up.parent else ("?", "?")
            return not mod and bool(_LOOKS.match(lib))
        return up.type in _TESTS or up.type == "return_statement"

    def tampers(self, cls: Cls, names: tuple[str, ...]) -> bool:
        """Whether code around the check may change the caller, the view's rules or the answer.

        Follows ``self.<method>()`` and the project's own functions. The view, the request and what
        they lead to may be looked at and given to such code or ``HARMLESS``, but get no other name.
        """
        order = [c for c in self.mro(cls) or [] if c[0]]
        todo: list[tuple[str, Node, int, bool, int]] = []  # parameters that may be live, and end
        if not names and (own_fn := self.definition(cls)[0]):  # an exception handler
            todo.append((cls[0], own_fn, 0, False, own_fn.end_byte))
        for name in names:
            for c in order:
                if node := self.own(c, name):
                    calls = self._super_calls(c[1], name, node) if name in _CHECKS else []
                    end = calls[0].end_byte if calls else node.end_byte  # later code is too late
                    todo.append((c[0], node, 2, name in _CHOOSERS, end))
        sets = {flat(t) for c in order for n in _walk(self.definition(c)[0]) for t in _targets(n)}
        seen: set[tuple[str, int, int, bool]] = set()
        while todo:
            fp, fn, live, chooses, end = todo.pop()
            if (fp, fn.id, live, chooses) in seen:
                continue
            seen.add((fp, fn.id, live, chooses))
            if fn.type == "decorated_definition":
                if not all(self.neutral(_kids(d)[0], fp, True) for d in _kids(fn)[:-1]):
                    return True
                fn = _f(fn, "definition") or fn
            watched = {"self", "cls", "request", *(p.strip("*") for p in _params(fn)[:live])}
            nodes = [n for n in _walk(_f(fn, "body") or fn) if n.start_byte < end]
            lent: set[int] = set()  # calls that get a watched value
            for n in reversed(nodes):  # what is inside a call comes before the call
                if self._changes_caller(n, fp, chooses):
                    return True
                if self._is_live(n, watched, chooses):
                    up, part = _around(n), False
                    if up.type == "subscript" and _f(up, "value") == n:
                        part = not re.search(r"^\w+$|_context$", flat(n))  # not for ``args[0]``
                        up = _around(up)
                    up = up.parent if up.type == "keyword_argument" and up.parent else up
                    if up.type == "argument_list" and up.parent and not part:
                        lent.add(up.parent.id)
                    elif not (part or up.type in {*_TESTS, "attribute"} or n in _targets(up)):
                        return True
                if n.type == "raise_statement" and _kids(n):
                    mod, lib = self.called(_kids(n)[0], fp)
                    if mod or not _LIBRARY_ERROR.match(lib):
                        return True  # DRF answers with the status that it carries
                called = n.type == "call"
                head = flat(_f(n, "function") if called else n)
                if own := re.match(r"(?:self|cls|super\(.*\))\.(\w+)$", head):
                    given = called and f"self.{own[1]}" in sets  # not a method of the class
                    if given or (own[1] == "__init__" and _txt(_f(fn, "name")) != own[1]):
                        return True  # ``__init__()`` sets any attribute of the view
                    for c in order if own[1] not in names else ():
                        if (node := self.own(c, own[1])) and node.type.endswith("_definition"):
                            todo.append((c[0], node, 99, chooses, node.end_byte))
                        elif node and called:
                            return True
                elif called:
                    target = self.called(n, fp)
                    d, decs = self.definition(target) if target[0] else (None, [])
                    if d and (d.type == "function_definition" or n.id not in lent):
                        if not all(self.neutral(x, target[0]) for x in decs):
                            return True
                        todo.append((target[0], d, 99 * (n.id in lent), chooses, d.end_byte))
                    elif n.id in lent and (target[0] or not HARMLESS.match(target[1])):
                        return True  # code that is not read gets the request
        return False

    @staticmethod
    def _is_live(n: Node, watched: set[str], chooses: bool) -> bool:
        """Whether ``n`` is the whole name of the view, the request or what they lead to."""
        up = n.parent
        if n.type not in {"identifier", "attribute"} or up is None or up.type == "attribute":
            return False
        root, *more = flat(n).split(".")
        named = up.type == "keyword_argument" and _f(up, "name") == n
        live = _LIVE - RULES if chooses else _LIVE
        return root in watched and set(more) <= live and not named and "param" not in up.type

    def _changes_caller(self, n: Node, fp: str, chooses: bool = False) -> bool:
        """What no override, exception handler or function they call may do."""
        if n.type == "identifier" and n.parent and n != _f(n.parent, "name"):
            return _txt(n) in _ODD_NAMES
        if n.type == "call":
            head = flat(_f(n, "function"))
            held, gets = _MAPS.search(head), head == "getattr"
            odd = _ODD_NAMES & {*self.called(n, fp)[1].split(".")}  # under another name
            return bool(odd or (held and held[2]) or (gets and not _PLAIN_GET.match(flat(n))))
        if n.type == "attribute":
            return bool(_ODD_PARTS.match(flat(n)))
        for t in _targets(n):
            if t.type == "subscript" and _MAPS.search(flat(_f(t, "value"))):
                return True
            obj, name = flat(_f(t, "object")), _txt(_f(t, "attribute"))
            value = _txt(_f(n, "right"))
            if name in HOOKS or name.isupper() or (name in RULES and not chooses):
                return True
            opens = name == "status_code" and not _ERROR_STATUS.match(flat(n))
            foreign = name in _IDENTITY and obj != "self" and value != "None"
            library = self.cls_named(value.split("(")[0], fp)[1].startswith(DRF + "renderers.")
            if opens or foreign or (name in _REQUEST and value != name and not library):
                return True
        return False

    # -- project settings ------------------------------------------------------------------

    def default(self, key: str) -> Items:
        """``REST_FRAMEWORK[key]``, when every settings file agrees on it."""
        if key not in self.defaults:
            self.defaults[key] = None
            found = [v for fp in self.settings for v in self._settings_values(fp, key)]
            if found and None not in found and all(v == found[0] for v in found):
                self.defaults[key] = found[0]
        if (got := self.defaults[key]) is None:
            raise unread()
        return got

    def _settings_values(self, fp: str, key: str) -> list[Items | None]:
        """Each value module ``fp`` gives ``key``; ``None`` for any use that is not understood."""
        out: list[Items | None] = []
        more = Items()

        def top(n: Node) -> bool:
            return n.parent is not None and n.parent.parent == self.trees[fp]  # not under an ``if``

        for n in _walk(self.trees[fp]):
            if n.type != "identifier" or _txt(n) != "REST_FRAMEWORK" or n.parent is None:
                continue
            at = n.parent if n.parent.type == "attribute" and _f(n.parent, "attribute") == n else n
            up = at.parent
            kind = up.type if up else ""
            if up is None or kind in {"global_statement", "comparison_operator"}:
                continue
            if kind == "dotted_name" and not (up.parent and up.parent.type == "aliased_import"):
                continue
            if kind == "assignment" and _f(up, "left") == at:
                out.append(self._from_dict(fp, _f(up, "right"), key) if top(up) else None)
            elif kind == "attribute" and _txt(up).endswith(".get"):
                asked = _key((_kids(_f(up.parent, "arguments")) or [None])[0])
                out += [None] if asked in {None, key} else []
            elif kind == "subscript" and (item := _key(_kids(up)[-1])):
                user = up.parent
                if item != key or user is None or user.type == "comparison_operator":
                    continue
                if user.type == "assignment" and _f(user, "left") == up and top(user):
                    out.append(self._classes(fp, _f(user, "right")))
                elif (
                    key == "DEFAULT_AUTHENTICATION_CLASSES" and user.type == "augmented_assignment"
                ):
                    more.extend(self._classes(fp, _f(user, "right")) or [UNKNOWN])
                elif key == "DEFAULT_AUTHENTICATION_CLASSES" and re.search(
                    r"\.(append|extend|insert)$", _txt(user)
                ):
                    added = _kids(_f(user.parent, "arguments"))[-1]
                    more.extend(self._classes(fp, added) or [UNKNOWN])
                else:
                    out.append(None)
            else:
                out.append(None)
        if more:
            return [None if v is None else Items([*v, *more]) for v in out] or [None]
        return out

    def _from_dict(self, fp: str, node: Node | None, key: str) -> Items | None:
        pairs = _kids(node)
        if node is None or node.type != "dictionary" or any(p.type != "pair" for p in pairs):
            return None
        keys = [_key(_f(p, "key")) for p in pairs]
        if None in keys:
            return None
        if key in keys:
            return self._classes(
                fp, dict(zip(keys, pairs, strict=True))[key].child_by_field_name("value")
            )
        return Items([Val("cls", ("", PERMS + "AllowAny"))] if "PERM" in key else [])

    def _classes(self, fp: str, node: Node | None) -> Items | None:
        """The classes in a settings list, given by name or as dotted strings."""
        try:
            got = self.at(fp, node) if node else UNKNOWN
        except _Exit:
            return None
        out = Items()
        for v in got.data if isinstance(got.data, Items) else [got]:
            c = self.dotted(str(v.data)) if v.kind == "lit" else None
            out.append(Val("cls", c) if c else v if v.kind == "cls" else UNKNOWN)
        return out

    def safe_settings(self) -> bool:
        """Whether a stranger is ``AnonymousUser``, and a refusal is answered with an error."""
        if self.safe is None:
            text = "\n".join((self.trees[fp].text or b"").decode() for fp in self.settings)
            strange = re.search(
                r"UNAUTHENTICATED_USER\b(?!\W+django\.contrib\.auth\.models\.AnonymousUser\b)"
                r"|UNAUTHENTICATED_TOKEN\b(?!\W+None\b)",
                text,
            )
            readable = all(None not in self._settings_values(fp, "") for fp in self.settings)
            handlers = re.findall(r"EXCEPTION_HANDLER\b\W*([\w.]*)", text)
            self.safe = readable and not strange and all(self._reports(h) for h in handlers)
        return self.safe

    def _reports(self, handler: str) -> bool:
        """Whether an exception handler never answers without an error status."""
        cls = self.dotted(handler) if "." in handler else None
        if cls is None or not cls[0]:
            return cls is not None and cls[1] in _EXC_HANDLERS
        node, decs = self.definition(cls)
        if node is None or node.type != "function_definition" or decs or lazy(node):
            return False
        nodes = list(_walk(node))
        if any(_ODD.match(n.type) for n in _walk(_f(node, "body"))) or self.tampers(cls, ()):
            return False
        exc = re.split("[:=]", flat((_kids(_f(node, "parameters")) or [None])[0]))[0]
        sets: dict[str, list[Node]] = {}
        live = {p.strip("*") for p in _params(node)} - {
            exc
        }  # what leads to the view and the request
        for n in nodes:
            for t in _targets(n):
                sets.setdefault(flat(t), []).append(n)
                live |= {flat(t)} if live & {*re.findall(r"\w+", _txt(n))} else set()

        def is_answer(v: Node | None) -> bool:
            """Whether ``v`` is an error, DRF's own answer, or nothing, which DRF raises again."""
            if v is None or v.type != "call":
                return v is None or v.type == "none" or _txt(v) in held
            late = all(n.start_byte >= v.start_byte for n in [*sets.get(exc, []), *lends])
            asks = late and flat((_kids(_f(v, "arguments")) or [None])[0]) == exc
            asks = asks and self.called(v, cls[0])[1] in _EXC_HANDLERS
            return asks or self._is_error(v, cls[0])

        def binds_answer(n: Node, name: str) -> bool:
            whole = n.type == "assignment" and flat(_f(n, "left")) == name
            return whole and is_answer(_f(n, "right"))

        uses = [n for n in _walk(_f(node, "body")) if n.type == "identifier" and _txt(n) == exc]
        lends = [n for n in uses if not self._only_read(n, cls[0])]
        held = {x for x in sets if x.isidentifier()}
        while bad := {x for x in held if not all(binds_answer(n, x) for n in sets[x])}:
            held -= bad
        for n in nodes:
            if n.type == "call" and (live - held) & {*re.findall(r"\w+", _txt(n))}:
                head = flat(_f(n, "function"))
                root, lib = head.split(".")[0], self.called(n, cls[0])[1]
                log = _txt(self.definition(self.cls_named(root, cls[0]))[0])
                known = lib in _EXC_HANDLERS or root in held or log.startswith("logging.getLogger(")
                if not (known or HARMLESS.match(lib) or re.search(r"\.(get|items)$", head)):
                    return False  # code that is not read gets the view
            up, answer = n.parent, n.type == "identifier" and _txt(n) in held
            used = up if answer and up and not self._only_read(n, cls[0]) else None
            if used and (used.type != "assignment" or flat(_f(used, "left")) not in held):
                return False
        returns = [n for n in nodes if n.type == "return_statement"]
        return bool(returns) and all(is_answer((_kids(r) or [None])[0]) for r in returns)
