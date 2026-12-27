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
    r"|db\.transaction|views\.decorators\.(clickjacking|common|csrf|debug|gzip|http|vary)))\."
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
_EARLY += ("get_exception_handler_context", "get_authenticate_header", "raise_uncaught_exception")
_EARLY += ("_allowed_methods", "__getattr__")
# What DRF reads or sets on the view up to then, which must not run code, and its handlers.
_PLAIN = ("request", "args", "kwargs", "headers", "format_kwarg", "response", "action")
_PLAIN += ("action_map", "http_method_names")
# Classes that DRF runs before the check, or on the refusal: a project's own could change it.
HELPERS = ("renderer_classes", "parser_classes", "versioning_class", "content_negotiation_class")
_HANDLERS = ("get", "post", "put", "patch", "delete", "head", "options", "trace", "list", "create")
_HANDLERS += ("retrieve", "update", "partial_update", "destroy")
HOOKS = {*_CHOOSERS, *_CHECKS, *_ANSWERS, *_REPLACERS, *_EARLY}
_RULE_NAMES = HOOKS | RULES | {"has_permission", "authenticate", "authenticated_users_only"}
# What ``find`` looks up in DRF's own classes.
_FOUND = {*_CHOOSERS, *RULES, "has_permission", "authenticate"}
MUTATORS = r"(append|extend|insert|remove|pop|popitem|clear|sort|reverse|update|setdefault|__\w+__)"
# Refusals of DRF that come after the permission check, so never from it.
_LATE_ERRORS = {"rest_framework.exceptions.Throttled", "rest_framework.exceptions.ValidationError"}
# Library exception handlers whose source was read: they keep the status of the refusal.
_EXC_HANDLERS = {
    "rest_framework.views.exception_handler",
    "certego_saas.ext.exceptions.custom_exception_handler",
}
# Ways to give a module's names another value that a look at its assignments does not show.
_REACHES = re.compile(
    r"\b(globals|locals|vars|setattr|delattr|exec|eval|__dict__|__builtins__|builtins|modules"
    r"|__globals__|f_globals|f_locals|f_builtins|__setattr__|__delattr__|__import__)\b"
)

# ``x.name = ...``: ``name`` may then be something else. ``f"{x.name=}"`` only prints.
ASSIGNED = re.compile(rb"(?<!\bself)\s*\.\s*(\w+)\s*(?:[-+*|&^]?=(?!=|\s*\}))")

# Names of Django and DRF that decide the answer to a stranger; ``CHANGED``: a module may set one.
_USER = {"is_authenticated", "is_anonymous", "__bool__", "__len__"}
_DECIDES = _RULE_NAMES - {"settings", "setup"} | _USER | {"__class__", "__bases__", "__code__"}
_DECIDES |= {"__dict__", "__defaults__", "__kwdefaults__"}
_DECIDES |= {"op1_class", "op2_class", "operator_class"}  # the parts of ``A & B``
CHANGED = re.compile(
    rf"(?:\bvars\s*\(|\.\s*(?:{'|'.join(sorted(_DECIDES))})\b(?!\s*\()"
    rf"|attr(?:__)?\s*\([^)]*[\"'](?:{'|'.join(sorted(_DECIDES))})[\"'])".encode()
)
# What makes a rule class answer something else, when it is set on ``?``: ``?()``.
_OF_RULES = {"has_permission", "authenticated_users_only", "__getattribute__", "__new__"}
_OF_RULES |= {"__init__", "authenticate"}
_FRAMEWORK = re.compile(
    r"rest_framework(\.(authentication|exceptions|generics|permissions|request|response|settings"
    r"|views|viewsets)(\.|$)|$)"
)
_DICT = re.compile(r"(.+)\.__dict__|vars\((.+)\)")
# ``Request.user = ...``, not ``request.user = ...``.
USERS = re.compile(
    rb"\b[A-Z]\w*\s*\.\s*_?user\s*=(?!=)|attr(?:__)?\s*\(\s*[\w.]*\b[A-Z]\w*\s*,\s*[\"']_?user[\"']"
)

# ``X.permission_classes = ...`` and ``X.check_permissions = ...``, in any module.
_RN = "|".join(sorted(_RULE_NAMES))
PATCHES = re.compile(
    rf"(?:\bdel\b[^\n]*\b(\w+)\s*\.\s*(?:{_RN})\b"
    rf"|\b(\w+)\s*\.\s*(?:{_RN})\s*"
    rf"(?:(?:\[[^\]]*\]\s*)?(?:[-+*|&^/@%]|//|\*\*|<<|>>)?=(?!=)"
    rf"|\.\s*{MUTATORS.replace('(', '(?:', 1)}\b))".encode()
)


_KEEPS = r"\b(register|isinstance|issubclass|super)$"  # calls that leave a class as it is

# What a class may stand in on its way into a list of rules.
_GROUPS = {"list", "tuple", "parenthesized_expression", "binary_operator", "unary_operator"}
_GROUPS |= {"list_splat"}


class Items(list[Val]):
    """A Python list or tuple."""


def unread() -> _Exit:
    return _Exit("unresolved", UNDEF)


def flat(n: Node | None) -> str:
    return re.sub(r"\s+", "", _txt(n))


def _key(n: Node | None) -> str | None:
    """A plain string key; ``None`` for an f-string, an escape or anything that is not a string."""
    m = re.fullmatch(r"[rRuU]?([\"'])(\w+)\1", (n.text or b"").decode()) if n else None
    return m[2] if m else None


def _reaches(n: Node, name: str) -> bool:
    """Whether ``n`` may set a name of its module without an assignment that shows it.

    ``locals()`` in a function does not, nor does ``x.__dict__.update(other=1)``, nor does running a
    plain string that neither has ``name`` nor imports.
    """
    if n.type == "string":
        return any(_REACHES.search(_txt(c)) for c in _kids(n) if c.type == "string_content")
    if n.type != "identifier" or not _REACHES.fullmatch(_txt(n)) or n.parent is None:
        return False
    up, word = n.parent, _txt(n)
    if word == "exec" and up.type == "call":
        code = _kids(_f(up, "arguments"))
        plain = [c.type for c in code] == ["string"]
        plain = plain and all(c.type != "interpolation" for c in _kids(code[0]))
        return not plain or bool(re.search(rf"\b(import|{name})\b|\\", _txt(code[0])))
    if word == "__dict__" and up.parent and up.parent.type == "interpolation":
        return False  # ``f"{x.__dict__}"`` only prints
    if word == "__dict__" and up.type == "attribute":
        call = up.parent.parent if up.parent else None
        given = [_txt(_f(a, "name")) for a in _kids(_f(call, "arguments"))]  # "" for ``**other``
        update = re.fullmatch(r"(\w+)\.__dict__\.update", flat(_f(call, "function")))
        return not update or name in {*given, update[1]} or "" in given
    part, fn = n, n.parent
    while fn and fn.type != "function_definition":
        part, fn = fn, fn.parent
    return word != "locals" or fn is None or part != _f(fn, "body")


def _gets(n: Node) -> str:
    """``name`` in ``getattr(x, "name")``, ``attrgetter("name")`` and ``vars(x)["name"]``."""
    up = n.parent
    if n.type != "string" or up is None:
        return ""
    whose = _f(up, "value") if up.type == "subscript" else _f(up.parent, "function")
    known = re.search(r"(attr(__)?|attrgetter|__getattribute__|vars\(.*\)|__dict__)$", flat(whose))
    return "".join(_txt(c) for c in _kids(n) if c.type == "string_content") if known else ""


def head(s: Node, *kinds: str) -> list[str]:
    """Names of the ``kinds`` of code that a ``def`` runs itself: not that in its body."""
    body = _f(_f(s, "definition") or s, "body")
    span = (body.start_byte, body.end_byte) if body else (0, 0)
    found = [n for n in _walk(s) if n.type in kinds and not span[0] <= n.start_byte < span[1]]
    return [_txt(_f(n, "name")) for n in found]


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
        self.usable: dict[Cls, bool] = {}
        self.texts: dict[str, bytes] = {}  # every module of the project
        self.soles: dict[tuple[Cls, bool], bool] = {}
        self.handed: dict[Cls, bool] = {}
        self.assigned: set[str] = set()  # names that any module sets on something but ``self``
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
        mod, lib = self.cls_named(flat(_f(d, "function") or d), fp)
        if lib == "django.utils.decorators.method_decorator" and d.type == "call":
            return self.neutral(_kids(_f(d, "arguments"))[0], fp, writes)
        if lib == "django.views.decorators.cache.cache_page":
            return writes
        return not mod and bool(_NEUTRAL_DECORATORS.match(lib))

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

    def changes(self, fp: str) -> tuple[set[str], set[str]]:
        """The names of ``_DECIDES`` that ``fp`` sets on something but ``self``, and on what.

        ``*`` stands for a change of any name of Django REST's own modules that serve a request.
        """
        names, owners = set(), set()
        for n in _walk(self.trees[fp]):
            pairs = []
            for t in _targets(n):
                key = _key(_kids(t)[-1]) if t.type == "subscript" else None
                t = _f(t, "value") if t.type == "subscript" else t
                if m := _DICT.fullmatch(flat(t)):
                    pairs.append((m[1] or m[2], key or "__dict__"))
                elif t is not None and t.type == "attribute":
                    pairs.append((flat(_f(t, "object")), _txt(_f(t, "attribute"))))
            called = _f(n, "function") if n.type == "call" else None
            m = _DICT.fullmatch(flat(_f(called, "object")))
            if m and re.fullmatch(MUTATORS, _txt(_f(called, "attribute"))):
                given = [_txt(_f(a, "name")) or "__dict__" for a in _kids(_f(n, "arguments"))]
                pairs += [(m[1] or m[2], name) for name in given]
            if n.type == "string" and n.parent and n.parent.type == "argument_list":
                call = flat(_f(n.parent.parent, "function"))
                if re.search(r"(set|del)attr(__)?$", call):
                    pairs.append((flat(_kids(n.parent)[0]), _gets(n)))
            for whose, name in pairs:
                plain = re.fullmatch(r"[\w.]+", whose)
                if plain and _FRAMEWORK.match(self.cls_named(whose, fp)[1]):
                    owners.add("*")  # Django REST itself is changed
                if name in _DECIDES and whose not in {"self", "cls", "(self)", "type(self)"}:
                    names.add(name)
                    if name in _RULE_NAMES and plain:
                        real = self.real_name(whose, fp)
                        real += "()" if real == "?" and name in _OF_RULES else ""
                        owners |= {whose.rpartition(".")[2], real}
                    elif name in _FOUND:
                        owners.add("*")
        return names, owners

    def real_name(self, name: str, fp: str) -> str:
        """The class that ``name`` stands for in ``fp``; ``?`` for an argument or another value.

        ``*`` for one of a library, as other classes of the library may inherit from it.
        """
        cls = self.cls_named(name, fp)
        if not cls[0]:
            return "?" if cls[1] == "?" else "*"
        node, _ = self.definition(cls)
        known = node is not None and node.type == "class_definition"
        return cls[1] if known else "?"

    def handed_on(self, cls: Cls) -> bool:
        """Whether the project gives a class another name or passes it on.

        Its instances, its attributes, ``isinstance()`` and ``router.register()`` do not count.
        """
        if cls not in self.handed:
            self.handed[cls] = any(self._hands_on(cls, fp) for fp in self.texts)
        return self.handed[cls]

    def _hands_on(self, cls: Cls, fp: str) -> bool:
        name, raw = cls[1].rpartition(".")[2], self.texts[fp]
        if b"__subclasses__" in raw:
            return True
        if re.search(rb"\b" + re.escape(name.encode()) + rb"\b", raw):
            self._decl(fp, "", raw)
            here = not self.elsewhere(cls, fp)
            for n in _walk(self.trees[fp]):
                up = n.parent
                dotted = up is not None and _f(up, "attribute") == n
                if _gets(n) == name:
                    return True
                if n.type != "identifier" or _txt(n) != name or not (dotted or here):
                    continue
                top = up if dotted else n
                over = top.parent if top else None
                call = over.parent if over and over.type == "argument_list" else None
                known = call and re.search(_KEEPS, _txt(_f(call, "function")))
                reads = over is not None and _f(over, "object") == top
                binds = over is not None and _f(over, "name") == n and over.type != "aliased_import"
                if not (known or reads or binds) and self._use(n, cls, fp) == "other":
                    while over and over.type in _GROUPS:
                        over = over.parent
                    # ``RULES = [IsAuthenticated]`` is fine when nothing hands on ``RULES``.
                    into = _txt(_f(over, "left"))
                    at_top = over and over.parent and over.parent.parent == self.trees[fp]
                    if not (at_top and into.isidentifier() and self.sole((fp, into), apart=True)):
                        return True
        return False

    def elsewhere(self, cls: Cls, fp: str, name: str = "") -> bool:
        """Whether ``name`` is only something else in ``fp``, which binds it once.

        Without ``name`` it is the name of ``cls`` itself.
        """
        name, binds = name or cls[1].rpartition(".")[2], 0
        if self.cls_named(name, fp) in {cls, ("", "?")}:
            return False
        for n in _walk(self.trees[fp]):
            if n.type.startswith("import_"):
                for c in n.children_by_field_name("name"):
                    given = _txt(_f(c, "name") or c).rpartition(".")[2]
                    binds += name in {given, _txt(_f(c, "alias"))}
            binds += n.type.endswith("_definition") and _txt(_f(n, "name")) == name
            binds += sum(_txt(t) == name for t in _targets(n))
        return binds <= 1

    def lends(self, fp: str) -> set[str]:
        """Classes whose list of rules ``fp`` hands on, so other code could change it (``*``: any).

        A list may be tested with ``in``, looped over, unpacked or added to another list. The last
        three give ``[]``: other code then has the classes in it.
        """
        lent: set[str] = set()
        for n in _walk(self.trees[fp]):
            up, name = n.parent, _txt(_f(n, "attribute") or n)
            read = _gets(n) in RULES and not re.search(
                r"(set|del)attr\(|self\.__d", flat(up and up.parent)
            )
            if read or (name in RULES and up and up.type == "keyword_pattern"):
                lent.add("*")
            if name not in RULES or up is None or n.type not in {"attribute", "identifier"}:
                continue
            within: list[Node] = [up]
            while within[-1].parent and within[-1].type != "class_definition":
                within.append(within[-1].parent)
            if n.type == "identifier" and (
                n in (_f(up, "attribute"), _f(up, "name"))
                or within[-1].type != "class_definition"
                or any(w.type == "function_definition" for w in within)
            ):
                continue  # a name of its own, not the one of the class
            sides = [c.type for c in up.children if c != n]
            if up.type == "comparison_operator" and sides[1:] in (["in"], ["not in"]):
                continue
            if (
                up.type == "list_splat"
                or (up.type in {"for_statement", "for_in_clause"} and _f(up, "right") == n)
                or (up.type == "binary_operator" and sorted(sides) == ["+", "list"])
            ):
                lent.add("[]")
                continue
            changes = up.type == "delete_statement"
            changes = changes or (up.type == "subscript" and up in _targets(up.parent or up))
            changes = changes or (n == _f(up, "left") and up.type.endswith("assignment"))
            changes = changes or bool(re.fullmatch(MUTATORS, _txt(_f(up, "attribute"))))
            whose, c = flat(_f(n, "object")), _txt(_f(within[-1], "name"))
            if changes and re.fullmatch(r"[\w.]*", whose):
                continue  # ``writes`` and ``PATCHES`` judge these
            # The parser takes ``type(self).x = []`` for an alias of a type.
            on_class = up.type == "type" and whose == "(self)" and _f(up.parent, "left") == up
            try:
                one = whose in {"", "self", "(self)"} and (on_class or self.own((fp, c), name))
            except _Exit:
                one = False
            lent.add(c if one else "*")
        return lent

    def mro(self, cls: Cls) -> list[Cls] | None:
        """Python's lookup order; ``None`` when a class in it cannot be read."""
        if "*" in self.patched or cls[1].rpartition(".")[2] in self.patched:
            return None
        # Something is changed under a name of its own: ``?()`` a rule, ``?`` anything else.
        library, view = not cls[0], bool(VIEW_BASES.match(cls[1]))
        if ("?" in self.patched and (view or not library)) or "?()" in self.patched:
            seen = [cls, ("", "rest_framework.views.APIView")][: 1 + view]
            if {"[]", "?()"} <= self.patched or any(self.handed_on(c) for c in seen):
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
            if name in head(s, "named_expression"):
                raise unread()  # ``def f(self, x=(name := ...))`` binds it as well
            if fn.type == "function_definition":
                found += [s] if _txt(_f(fn, "name")) == name else []
            elif e.type == "assignment" and _txt(_f(e, "left")) == name:
                found += [_f(e, "right")] if _f(e, "right") else []  # ``name: str`` binds nothing
            elif e.type != "string" and any(
                n.type == "identifier" and _txt(n) == name and (n.parent or n).type != "type"
                for n in _walk(e)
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

    def fixed(self, name: str, fp: str, bound: int) -> bool:
        """Whether module ``fp`` binds ``name`` just ``bound`` times, at its top, and else reads it.

        A builtin has none, an import or a ``def`` one. Any use that is not known to read is a no.
        """
        root, tree, found = name.split(".")[0], self.trees[fp], 0
        for n in _walk(tree):
            if n.type == "wildcard_import" or _reaches(n, root):
                return False
            if any(re.search(rf"\b{root}\b", _txt(t)) for t in _targets(n)):
                return False
            up = n.parent
            if n.type in {"import_statement", "import_from_statement"}:
                names = [_f(c, "alias") or c for c in n.children_by_field_name("name")]
                hits = sum(_txt(c).split(".")[0] == root for c in names)
            elif n.type != "identifier" or _txt(n) != root or up is None:
                continue
            elif up.type in {"dotted_name", "aliased_import"}:
                hits, part = 0, up
                while part.parent and part.type in {"dotted_name", "aliased_import"}:
                    part = part.parent
                if not part.type.startswith("import_"):
                    return False  # a ``case`` may bind it
            elif up.type == "function_definition" and _f(up, "name") == n:
                hits, n = 1, up
            else:
                whose = up.parent if up.type == "argument_list" else None
                reads = up.type in {"call", "attribute", "except_clause", "raise_statement", "type"}
                reads = reads or up.type == "decorator"
                if whose and whose.type == "call":
                    reads = _txt(_f(whose, "function")) == "isinstance"
                if not (reads or (whose and whose.type == "class_definition")):
                    return False
                hits = 0
            if hits and n.parent != tree:
                return False
            found += hits
        return found == bound

    def sole(self, cls: Cls, apart: bool = False) -> bool:
        """Whether the whole project binds this name once, and never hands on what it names.

        With ``apart``, a module may use the name for something of its own.
        """
        if (cls, apart) not in self.soles:
            word = re.compile(rb"\b" + re.escape(cls[1].encode()) + rb"\b")
            uses = []
            for fp, raw in self.texts.items():
                if word.search(raw):
                    self._decl(fp, "", raw)
                    apart_here = apart and self.elsewhere(cls, fp)
                    for n in _walk(self.trees[fp]):
                        dotted = _f(n.parent, "attribute") == n if n.parent else False
                        if dotted or not apart_here or n.type == "string":
                            uses.append(self._use(n, cls, fp))
            self.soles[cls, apart] = uses.count("binds") == 1 and "other" not in uses
        return self.soles[cls, apart]

    def _use(self, n: Node, cls: Cls, fp: str) -> str:
        """``binds``, ``other`` for a use that could change the name, or nothing."""
        word = cls[1].rpartition(".")[2]
        if _reaches(n, word) and fp == cls[0]:
            return "other"
        if n.type == "string":
            return "other" if _gets(n) == word else ""
        if n.type != "identifier" or _txt(n) != word or (up := n.parent) is None:
            return ""
        if up.type.endswith("_definition") and _f(up, "name") == n:
            return "binds" if fp == cls[0] and up.parent == self.trees[fp] else "other"
        if n == _f(up, "left") and up.type == "assignment" and up.parent:
            return "binds" if fp == cls[0] and up.parent.parent == self.trees[fp] else "other"
        if up.type == "dotted_name":
            alias = _txt(_f(up.parent, "alias"))
            return "other" if alias and not self.elsewhere(cls, fp, alias) else ""
        if up.type == "attribute" and _f(up, "attribute") == n:
            n, up = up, up.parent or up  # ``module.name``
        combined = False
        while up.type in _GROUPS and up.parent:
            combined = combined or up.type in {"binary_operator", "unary_operator", "list_splat"}
            n, up = up, up.parent
        if up.type == "call" and _f(up, "function") == n:
            return ""
        if up.type == "argument_list" and up.parent:
            whose = _txt(_f(up.parent, "function")).rpartition(".")[2]
            above = up.parent.parent.type if up.parent.parent else ""
            fine = up.parent.type == "class_definition" or (whose in RULES and above == "decorator")
            return "" if fine else "other"
        if n != (_f(up, "right") or _f(up, "value")):
            return "other"
        # The rules of a class, of ``as_view()`` or of ``@action``, or a new list or permission.
        name, over = _txt(_f(up, "name") or _f(up, "left")), [up]
        while over[-1].parent and len(over) < 5:
            over.append(over[-1].parent)
        call = _txt(_f(over[2], "function")) if len(over) > 2 else ""
        body = len(over) > 3 and over[3].type == "class_definition"
        taken = call.rpartition(".")[2] in {"as_view", "action"} if "key" in up.type else body
        keeps = up.type in {"assignment", "keyword_argument"}
        return "" if keeps and (combined or (name in RULES and taken)) else "other"

    # -- overrides -------------------------------------------------------------------------

    def is_usable(self, cls: Cls) -> bool:
        """Whether nothing but DRF itself runs up to its permission check, and answers a refusal."""
        if cls not in self.usable:
            order = self.mro(cls) or []
            known = any(VIEW_BASES.match(c[1]) for c in order if not c[0])
            for c in order:
                if c[0]:
                    known = known and not self._runs_code(c)
                else:
                    known = known and bool(VIEW_BASES.match(c[1]) or _NEUTRAL.match(c[1]))
            self.usable[cls] = known
        return self.usable[cls]

    def _runs_code(self, cls: Cls) -> bool:
        """Whether a project class has code of its own that DRF runs before or around the check."""
        for name in (*_PLAIN, *HELPERS, *_HANDLERS):
            node = self.own(cls, name)
            kind = node.type if node else ""
            decs = _kids(node)[:-1] if kind == "decorated_definition" else []
            code = kind == "call" or any("property" in _txt(d) for d in decs)
            code = code or (name in _PLAIN and kind.endswith("_definition"))
            if code or (node and name in HELPERS and not self.library(node, cls[0])):
                return True
        return any(self.own(cls, name) for name in HOOKS - {"get_permissions"})

    def library(self, node: Node, fp: str) -> bool:
        """Whether ``node`` is a class of a library, or a list of them."""
        if node.type in {"list", "tuple"}:
            return all(self.library(c, fp) for c in _kids(node))
        mod, lib = self.cls_named(flat(node), fp)
        return node.type == "none" or (not mod and lib != "?")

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
                changes = asked == key and key.endswith("CLASSES")  # only a list can be changed
                out += [None] if changes or asked is None else []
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
            for key in (f"DEFAULT_{name.upper()}" for name in HELPERS):
                for v in (v for fp in self.settings for v in self._settings_values(fp, key)):
                    readable = readable and v is not None
                    readable = readable and all(c.kind == "cls" and not c.data[0] for c in v or [])
            # The name must be a whole string: an expression around it may choose another.
            whole = r"EXCEPTION_HANDLER\b(?:[\"']\s*:\s*[\"']([\w.]+)[\"']\s*[,}]"
            whole += r"|[\"']\]\s*=\s*[\"']([\w.]+)[\"'][ \t]*(?:#.*)?(?:\n|$))?"
            handlers = [a or b for a, b in re.findall(whole, text)]
            self.safe = readable and not strange and all(self._reports(h) for h in handlers)
        return self.safe

    def _reports(self, handler: str) -> bool:
        """Whether an exception handler never answers a refusal without an error status."""
        cls = self.dotted(handler) if "." in handler else None
        if cls is None or not cls[0]:
            return cls is not None and handler in _EXC_HANDLERS
        node, decs = self.definition(cls)
        names = [_txt(p) for p in _kids(_f(node, "parameters"))]
        plain = _txt(node).startswith("def ") and all(p.isidentifier() for p in names)
        if decs or not plain or len(names) != 2 or not self.fixed(cls[1], cls[0], 1):
            return False
        body = _kids(_f(node, "body"))
        return body[-1].type == "return_statement" and self._keeps(body, cls[0], names, set())

    def _keeps(self, body: list[Node], fp: str, names: list[str], held: set[str]) -> bool:
        """Whether each statement has a shape that is known to leave a refusal an error.

        These are ``x = exception_handler(exc, context)``, ``x.status_code = 401``, returning ``x``
        or that call, and ``if isinstance(exc, SomeError):`` around them. Below an error that only
        comes after the permission check anything may stand.
        """
        for n in body:
            text, first = flat(n), (_kids(n) or [n])[0]
            words = n.type == "expression_statement" and first.type == "string"
            if words or n.type in {"comment", "pass_statement"}:
                fine = not any(m.type == "interpolation" for m in _walk(n))
            elif n.type == "return_statement" and text.removeprefix("return") in held:
                fine = True
            elif m := re.fullmatch(r"(\w+)\.status_code=[45]\d\d", text):
                fine = m[1] in held
            elif n.type == "if_statement":
                m = re.fullmatch(rf"isinstance\({names[0]},([\w.]+)\)", flat(_f(n, "condition")))
                lib = self.cls_named(m[1], fp)[1] if m else ""
                fine = lib.startswith(DRF + "exceptions.") and not _f(n, "alternative")
                fine = fine and self.fixed(m[1], fp, 1) and self.fixed("isinstance", fp, 0)
                if lib not in _LATE_ERRORS or re.search(r"\b(global|yield)\b", _txt(n)):
                    fine = fine and self._keeps(_kids(_f(n, "consequence")), fp, names, held)
            else:
                into = _txt(_f(first, "left")) if first.type == "assignment" else ""
                call = _f(first, "right") if into else first
                mod, lib = self.cls_named(flat(_f(call, "function")), fp)
                fine = flat(_f(call, "arguments")) == f"({names[0]},{names[1]})"
                fine = fine and not mod and lib in _EXC_HANDLERS and into not in names
                fine = fine and self.fixed(_txt(_f(call, "function")), fp, 1)
                held |= {into} if into.isidentifier() else set()
            if not fine:
                return False
        return True
