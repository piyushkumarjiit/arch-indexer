"""How Django REST Framework views are put together: classes, overrides and settings.

``DrfViews`` decides whether DRF's own permission check is certain to run, with the rules that
the view's source shows, before anything else can answer. When in doubt it says no.
"""

from __future__ import annotations

import builtins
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
    r"(rest_framework\.decorators|drf_spectacular|drf_yasg|django\."
    r"(contrib\.admin\.views\.decorators|db\.transaction|views\.decorators\.(clickjacking|common|csrf|debug|gzip|http|vary)))\."
    r"|django\.contrib\.auth\.decorators\.(login_required|permission_required|login_not_required)$"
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
# The one thing a ``dispatch()`` may do between DRF's answer and returning it.
_DEBUG = r"if settings\.DEBUG:from django\.db import connection print\(f\"[^\"{]*(?:{(?:"
_DEBUG += r"request\.method|request\.get_full_path\(\)|len\(connection\.queries\))}[^\"{]*)*\"\)"
_TRY = "try_statement"
# What a line that logs an error, or the data of an error answer, may be made of.
_LOGS = {"call", "argument_list", "keyword_argument", "attribute", "identifier", "dictionary"}
_LOGS |= {"pair", "string", "string_start", "string_content", "string_end", "escape_sequence"}
_LOGS |= {"expression_statement", "parenthesized_expression", "conditional_expression", "integer"}
_LOGS |= {"true", "false", "none", "comment"}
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

# ``X.permission_classes = ...`` and ``X.check_permissions = ...``, in any module.
_RN = "|".join(sorted(_RULE_NAMES))
PATCHES = re.compile(
    rf"(?:\bdel\b[^\n]*\b(\w+)\s*\.\s*(?:{_RN})\b"
    rf"|\b(\w+)\s*\.\s*(?:{_RN})\s*"
    rf"(?:(?:\[[^\]]*\]\s*)?(?:[-+*|&^/@%]|//|\*\*|<<|>>)?=(?!=)"
    rf"|\.\s*{MUTATORS.replace('(', '(?:', 1)}\b))".encode()
)


# Names that decide the answer to a stranger. On any object: ``_ALWAYS``. On a class, a view or a
# setting of Django REST: ``_RELIED``. ``request.user = x`` is usual, ``Request.user`` is not.
_words = lambda text: set(text.split())  # noqa: E731
_ALWAYS = _words("is_authenticated is_anonymous __bool__ __len__ __code__ __defaults__ get_user")
_ALWAYS |= _words("__kwdefaults__ AnonymousUser op1_class op2_class operator_class")
_OF_REQUEST = _words("user _user _authenticate _not_authenticated authenticators status_code")
_RELIED = _words("__class__ __bases__ __dict__ __call__ user_settings _user_settings format_kwarg")
_RELIED |= _words("EXCEPTION_HANDLER select_renderer UNAUTHENTICATED_USER UNAUTHENTICATED_TOKEN")
_RELIED |= _RULE_NAMES | _ALWAYS | _OF_REQUEST | {*HELPERS}
_RELIED |= {f"DEFAULT_{name.upper()}" for name in (*RULES, *HELPERS)}
# Django REST, but for what only a handler uses.
_FRAMEWORK = re.compile(
    r"rest_framework(?!\.(serializers|fields|relations|validators|filters|pagination|test|utils"
    r"|authtoken|reverse|routers|schemas|decorators|templatetags))(\.\w+)*$|django\.views"
)
_CLASS_METHODS = {"__init_subclass__", "__class_getitem__", "__new__"}
# Calls that leave a class as it is, and ways from a class to others.
_KEEPS = {"register", "isinstance", "issubclass", "super"}
_TO_CLASS = _words("__class__ __mro__ __bases__ __base__ mro __subclasses__ __dict__")
_PLAIN_DECORATORS = {"@contextmanager", "@contextlib.contextmanager", "@staticmethod"}
_CLASS = r"([\w.]+\.)?[A-Z]\w*[a-z]\w*$|.*\.__class__$"
_OWN = r"^type\((\w+)\)$|^(\w+)\.__class__$"
# What a class may stand in on its way into a list of rules.
_GROUPS = _words("list tuple parenthesized_expression binary_operator unary_operator list_splat")


class Items(list[Val]):
    """A Python list or tuple."""


def unread() -> _Exit:
    return _Exit("unresolved", UNDEF)


def flat(n: Node | None) -> str:
    """The code without spaces, but for one between two words: ``notis_on()`` is one name.

    A string keeps its quotes, so that it is never taken for the code it spells.
    """
    text = (n.text or b"").decode("utf-8", "replace") if n else ""
    return re.sub(r" (?!\w)|(?<!\w) ", "", re.sub(r"\s+", " ", text))


def only_text(n: Node) -> bool:
    """Whether a statement is one string and no more, so that it runs nothing.

    ``if "x": ...`` and ``"x", open_up()`` only begin with one.
    """
    kids = _kids(n)
    plain = n.type == "expression_statement" and [c.type for c in kids] == ["string"]
    return plain and all(c.type != "interpolation" for c in _kids(kids[0]))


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
    if word == "vars" and up.parent and up.parent.type == "comparison_operator":
        # ``if name in vars(cls):`` only looks: nobody else gets the names.
        kinds = [c.type for c in up.parent.children][1:]
        looks = kinds in (["in", "call"], ["not in", "call"]) and up == up.parent.children[-1]
        return not looks or not re.fullmatch(r"vars\(\w+\)", flat(up))
    part, fn = n, n.parent
    while fn and fn.type != "function_definition":
        part, fn = fn, fn.parent
    return word != "locals" or fn is None or part != _f(fn, "body")


def _names_module(n: Node, last: str) -> bool:
    """Whether ``n`` may stand for a module called ``last``, not just import from it."""
    up, part = n.parent, n
    if n.type == "string":
        return _txt(n).strip("\"'").rpartition(".")[2] == last
    if n.type != "identifier" or _txt(n) != last or up is None:
        return False
    while up.parent and up.type in {"dotted_name", "aliased_import", "relative_import"}:
        part, up = up, up.parent
    if up.type.startswith("import_"):
        return _f(up, "module_name") != part
    return _f(up, "attribute") == n or not _is_local(n)


def _logs(line: Node, names: list[str]) -> bool:
    """Whether ``line`` only calls something, and gives it none of ``names``."""
    parts = list(_walk(line))
    return {n.type for n in parts} <= _LOGS and not {_txt(n) for n in parts} & {"super", *names}


def _returns(block: list[Node], call: str) -> bool:
    """Whether the statements are just ``return call``, or ``x = call`` and ``return x``."""
    lines, x = [flat(n) for n in block], _txt(block[-1])[6:].strip()
    known = lines == ["return " + call] or (
        x.isidentifier() and lines == [f"{x}={call}", "return " + x]
    )
    return known and block[-1].type == "return_statement"


def _headers_only(block: list[Node], call: str) -> bool:
    """Whether the statements are ``x = call``, ``x["Name"] = "text"`` lines and ``return x``."""
    if len(block) < 2 or block[-1].type != "return_statement":
        return False
    x = _txt(block[-1])[6:].strip()
    header = rf"{re.escape(x)}\[([\"'])[\w-]+\1\]=([\"'])[^\"'{{}}\\]*\2"
    sets = all(
        n.type == "expression_statement"
        and re.fullmatch(header, re.sub(r"\s+", "", (n.text or b"").decode()))
        for n in block[1:-1]
    )
    return x.isidentifier() and flat(block[0]) == f"{x}={call}" and sets


def _gets(n: Node) -> str:
    """``name`` in ``getattr(x, "name")``, ``attrgetter("name")`` and ``vars(x)["name"]``."""
    up = n.parent
    if n.type != "string" or up is None:
        return ""
    whose = _f(up, "value") if up.type == "subscript" else _f(up.parent, "function")
    known = re.search(r"(attr(__)?|attrgetter|__getattribute__|vars\(.*\)|__dict__)$", flat(whose))
    return "".join(_txt(c) for c in _kids(n) if c.type == "string_content") if known else ""


def _last(n: Node | None) -> str:
    return _txt(_f(n, "attribute") or n)


def _held(n: Node | None) -> set[str]:
    """The names that a list, a tuple or ``A | B`` holds."""
    if n is not None and n.type in _GROUPS:
        return {name for c in _kids(n) for name in _held(c)}
    return {_last(n)} if n is not None and n.type in {"identifier", "attribute"} else set()


def _method(n: Node, name: str) -> tuple[str, str]:
    """The class whose method has ``name`` as its first argument, and ``self`` or ``cls``."""
    up = n.parent
    while up is not None:
        names = [_txt(_f(p, "name") or p) for p in _kids(_f(up, "parameters"))]
        if up.type == "function_definition" and name in names:
            at = up.parent if up.parent and up.parent.type == "decorated_definition" else up
            decs = " ".join(_txt(d) for d in _kids(at) if d.type == "decorator")
            body = at.parent.parent if at.parent else None
            if names[0] != name or body is None or body.type != "class_definition":
                return "", ""
            on_class = "classmethod" in decs or _txt(_f(up, "name")) in _CLASS_METHODS
            kind = "" if "staticmethod" in decs else "cls" if on_class else "self"
            return (_txt(_f(body, "name")) if kind else ""), kind
        up = up.parent
    return "", ""


def _owner(n: Node | None, seen: tuple[Node | None, ...] = ()) -> str:
    """The function that ``n`` is an argument of, or an item of one; ``?f`` in a cycle, else ""."""
    while n is not None and n.type in {"subscript", "list_splat", "dictionary_splat"}:
        n = _kids(n)[0]
    if n is not None and re.fullmatch(r"(\w+)\.get\([\"']\w+[\"']\)", flat(n)):
        n = _f(_f(n, "function"), "object")
    up = n.parent if n is not None and n.type == "identifier" else None
    while up is not None and up.type != "lambda":
        if up.type == "function_definition":
            for m in _walk(up):
                if _txt(n) in map(_txt, _targets(m)):
                    right = _f(m, "right") if m.type == "assignment" else None
                    if not re.match(rf"super\(\)\.\w+\(.*\b{_txt(n)}\b", flat(right)):
                        again = f"?{_txt(_f(up, 'name'))}"  # set from itself
                        return again if right in seen else _owner(right, (*seen, right))
            plain = [p for p in _kids(_f(up, "parameters")) if not _f(p, "value")]
            if _txt(n) in {_txt(_kids(p)[0] if _kids(p) else p) for p in plain}:
                return re.sub("^__.*", "", _txt(_f(up, "name")))
        up = up.parent
    return ""


def _around(n: Node | None) -> list[tuple[str, str]]:
    """``class`` or ``funct`` and the name of what ``n`` stands in, from the inside out."""
    found = []
    while n := n and n.parent:
        found += [(n.type[:5], _txt(_f(n, "name")))] if n.type.endswith("_definition") else []
    return found


def _is_local(n: Node) -> bool:
    """Whether a function around ``n`` has its own meaning for the name that ``n`` starts with."""
    root, up = flat(n).partition(".")[0], n.parent
    while up is not None:
        if up.type in {"function_definition", "lambda"}:
            names = {_txt(_f(p, "name") or p).lstrip("*") for p in _kids(_f(up, "parameters"))}
            if root in names or any(_txt(t) == root for m in _walk(up) for t in _targets(m)):
                return True
        up = up.parent
    return False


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
        self.soles: dict[Cls, bool] = {}
        self.objects: dict[str, bool] = {}  # modules that code names as an object
        self.kin: set[str] = set()  # names of views, permissions, authenticators and their lists
        self.lists: set[str] = set()  # those of ``kin`` that are no classes
        self.theirs: set[str] = set()  # names of Django REST itself, and of its modules
        self.quiet = _words("type:request Request Response HttpResponse")  # their objects change
        self.modules: set[str] = set()
        self.renamed = {"AnonymousUser", "HttpResponse"}  # and names given by ``import ... as``
        self.handed: set[str] = set()  # classes passed on, and what strings end with
        self.writers: set[str] = set()  # functions that change what they are given
        self.spread: bool | None = None
        self.attrs: set[str] = set()  # names that are set on anything but ``self``
        self.own_writes: set[tuple[str, str]] = set()  # a method, and what it sets on ``self``
        self.called = {""}  # methods taken from anything but ``self`` and ``super()``
        self.defaults: dict[str, Items | None] = {}
        self.safe: bool | None = None
        self.fp = ""

    # -- classes ---------------------------------------------------------------------------

    def _load(self, t: ResolvedTarget) -> Cls:
        fp = t.file_path or ""
        self._decl(fp, "", t.source if isinstance(t.source, bytes) else b"")
        return fp, t.symbol or ""

    def cls_named(self, text: str, fp: str) -> Cls:
        if self.attrs.intersection(text.split(".")):
            return "", "?"  # another module may have put something else there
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

    # -- changes at run time -----------------------------------------------------------------

    def learn(self) -> None:
        """Collect the names of all views, permissions and rule lists, in every module."""
        new = {"rest_framework", "View", "AnonymousUser", "Request", "api_settings", "HttpResponse"}
        while new:
            word = re.compile(rb"\b(" + "|".join(sorted(new)).encode() + rb")\b")
            self.kin, new = self.kin | new, set()
            for fp, raw in self.texts.items():
                if word.search(raw):
                    self._decl(fp, "", raw)
                    new |= self._learn(fp) - self.kin
        self.kin -= {"rest_framework"}

    def _learn(self, fp: str) -> set[str]:
        new: set[str] = set()
        for n in _walk(self.trees[fp]):
            if n.type in {"import_from_statement", "import_statement"}:
                module = flat(_f(n, "module_name"))
                for c in n.children_by_field_name("name"):
                    name = _txt(_f(c, "name") or c)
                    given = _txt(_f(c, "alias")) or name.rpartition(".")[2]
                    top = "." not in module or ("dj" in module and name.islower())
                    if top and _FRAMEWORK.match(f"{module}.{name}".strip(".")):
                        self.modules.add(given)
                    elif _FRAMEWORK.match(module) and ("dj" not in module or name == "View"):
                        self.theirs.add(given)
                        new |= {given} if name[:1].isupper() else set()
                        self.quiet |= {given} if "exc" in module or name in self.quiet else set()
                    elif name in self.kin and given != name:
                        self.renamed.add(given)
                        self.quiet |= {given} if name in self.quiet else set()
                        ours = "." not in self.cls_named(given, fp)[1]  # not from a library
                        self.patched |= {name} & self.lists if ours else set()
                        new.add(given)
            elif n.type == "attribute" and _last(_f(n, "object")) in self.modules:
                self.theirs.add(_last(n))
                self.quiet |= {_last(n)} if "exc" in flat(n) else set()
                new |= {_last(n)} if _last(n)[:1].isupper() else set()
            elif n.type == "class_definition":
                bases = {_last(_f(b, "value") or b) for b in _kids(_f(n, "superclasses"))}
                new |= {_txt(_f(n, "name"))} if bases & self.kin else set()
            elif n.type == "assignment" and _held(_f(n, "right")) & self.kin:
                left = {_txt(_f(n, "left"))} - RULES
                self.lists |= {name for name in left if name.isidentifier()}
                new |= left & self.lists
        return new

    def look(self, fp: str) -> None:
        """Note in ``fp`` each change of a name DRF relies on, and what it may change."""
        for n in _walk(self.trees[fp]):
            whole = n.parent if n.parent and _f(n.parent, "attribute") == n else n
            up, by, given = whole.parent, _last(_f(n, "function")), _kids(_f(n, "arguments"))
            if n.type == "identifier" and _txt(n) in self.kin and not self._keeps_class(whole):
                self.handed.add(_txt(n))
                self.patched |= {_txt(n)} & self.lists
            word = _txt(n).strip("\"'") if n.type == "string" else ""
            if ("." in word or _gets(n)) and "EXCEPTION_HANDLER" not in flat(up):
                self.handed.add(word.rpartition(".")[2])
            if (by == "type" or _last(n) == "__class__") and up:
                into = _last(_f(up.parent, "function")) if up.type == "argument_list" else "-"
                self.handed |= {f"type:{w}" for w in (into, *re.findall(r"\brequest\b", flat(n)))}
            self.patched |= self.lends(n, fp)
            if _txt(n) == "__func__":
                self.patched.add("*")  # it takes any class for ``cls``
            if n.type == "attribute" and not re.match(r"self\.\w+$|super\(", flat(n)):
                own = _txt((_kids(_f(up, "arguments")) or [None])[0]) == "self"
                self.called |= {_last(n)} if not own else set()  # ``Base.dispatch(self)`` is usual
            elif n.type == "identifier" and up and up.type in {"assignment", "argument_list"}:
                self.called.add(_txt(n))
            self.called |= {_gets(n)}
            self.patched |= {_gets(n)} & self.kin  # ``setattr(module, "RULES", [])``
            hits, named = [(t, False) for t in _targets(n)], [_txt(_f(a, "name")) for a in given]
            if re.fullmatch(MUTATORS, by):
                hits = [(_f(_f(n, "function"), "object"), True)]
            within = _around(n) if hits else []
            keys = {*named, *(_key(c) for a in given for c in _walk(a))} if hits else set()
            for t, inside in hits:
                key = None
                while t is not None and t.type == "subscript":
                    key, inside, t = _key(_kids(t)[-1]), True, _f(t, "value")
                odd = not key and (inside or n.type == "augmented_assignment")
                odd = odd and bool(re.search(r"(?<!^self)\.(view_init|init)?kwargs$", flat(t)))
                if (odd or RULES & {key, *keys}) and not {name for _, name in within} & self.kin:
                    self.patched.add("*")  # ``view.view_initkwargs["permission_classes"] = []``
                shape = t.type if t is not None else ""
                if shape == "identifier" and within and within[0][0] == "class":
                    self.patched |= {_txt(t)} & self.lists  # ``name.RULES`` may be this one
                if _last(t) in self.kin and not (inside or shape == "identifier"):
                    self.patched.add(_last(t))  # ``module.IsOwner = ...``
                if _last(t) == "__dict__" or flat(t).startswith("vars("):
                    of = _f(t, "object") or (_kids(_f(t, "arguments")) or [None])[0]
                    for name in named or [key or "__dict__"]:
                        self._write(of, name or "__dict__", n, fp, False)
                elif shape == "attribute" and (not inside or _last(t) in RULES):
                    self._write(_f(t, "object"), _last(t), n, fp, inside)
            if n.type == "identifier" and re.fullmatch(r"(__)?(set|del)attr(__)?", _txt(n)) and up:
                called = _f(up, "function") == whole
                args = _kids(_f(up, "arguments")) if called else _kids(up)[1:]
                if len(args) > 1 and _key(args[1]):
                    self._write(args[0], _key(args[1]) or "", n, fp, False)
                elif not called and up.type != "function_definition":
                    self.patched.add("*")  # ``change = setattr``

    def _write(self, of: Node | None, name: str, n: Node, fp: str, inside: bool) -> None:
        """``of.name`` is changed; with ``inside``, the list that it holds."""
        while of is not None and of.type == "parenthesized_expression":
            of = _kids(of)[0]
        text = f"type({flat(of)})" if n.type == "type_alias_statement" else flat(of)
        named = _last(of) in self.kin - self.lists and of is not None and not _is_local(of)
        library = _last(of) in self.modules and _FRAMEWORK.match(self.cls_named(text, fp)[1])
        cls, kind = _method(n, re.sub(_OWN, r"\1\2", text))
        self.attrs |= {name} - RULES if not cls else set()
        own = name == "status_code" and self.kin & {c for _, c in _around(n)}  # of its own error
        a_class = text[:5] == "type(" or (re.match(_CLASS, text) and not _is_local(of))
        if of is None or library or (_last(of) in self.theirs and not _is_local(of)):
            self.patched.add("*")  # Django REST itself
        elif name not in _RELIED:
            self.patched |= {_last(of)} if named else set()
        elif cls and (kind or not text.isidentifier()):
            self.own_writes |= {(m, name) for k, m in _around(n) if k == "funct" and kind != "cls"}
            if inside or kind != "self" or not text.isidentifier():
                mine = not inside or self._holds((fp, cls), name)
                self.patched.add(cls if mine else "*")
        elif name in _OF_REQUEST and (own or not a_class):
            self.own_writes.add(("", name))
            self.quiet.add(f"type:{_owner(of).strip('?') or name}")  # not to be given a class
        elif named and name not in _ALWAYS and _last(of) not in self.renamed:
            self.patched.add(_last(of))
        elif inside or name in _ALWAYS or a_class or not _owner(of).isidentifier():
            self.patched.add("*")
        else:
            self.writers.add(_owner(of))

    def changed(self) -> bool:
        """Whether some class may be changed under a name that does not tell which one."""
        if self.spread is None:
            self.spread = self._spreads() or "*" in self.patched
            own = {name for method, name in self.own_writes if method in self.called}
            quiet = own and self.handed & self.quiet
            self.spread = self.spread or bool(own - _OF_REQUEST or quiet)
        return self.spread

    def _spreads(self) -> bool:
        """Whether a function that changes its argument may be given a class."""
        done: set[str] = set()
        while new := self.writers - done:
            done |= new
            nodes = (n for tree in list(self.trees.values()) for n in _walk(tree))
            uses = (n for n in nodes if n.type == "identifier" and _txt(n) in new)
            if new & self.handed or not all(map(self._gives_object, uses)):
                return True
        return False

    def _gives_object(self, n: Node) -> bool:
        whole = n.parent if n.parent and _f(n.parent, "attribute") == n else n
        up = whole.parent
        if up is None or up.type == "dotted_name" or whole in _targets(up) or _f(up, "name") == n:
            decs = _kids(up.parent)[:-1] if up and up.type == "function_definition" else []
            known = {flat(d) for d in decs if d.type == "decorator"} <= _PLAIN_DECORATORS
            return known and not (up and up.parent and up.parent.type == "aliased_import")
        if whole == n and _is_local(n):
            return True
        for a in _kids(_f(up, "arguments")):
            a = (_f(a, "value") or a) if a.type == "keyword_argument" else a
            cls, kind = _method(a, re.sub(_OWN, r"\1\2", flat(a)))
            if not kind and not _owner(a).isidentifier():
                return False
            self.patched |= {cls} - {""} if flat(a) != "self" else set()
            self.own_writes |= {(m, "") for k, m in _around(a) if k == "funct" and kind == "self"}
            self.writers |= {_owner(a)} if not kind else set()
        return _f(up, "function") == whole

    def _keeps_class(self, n: Node) -> bool:
        """Whether this use of a class or a list of rules can neither change nor hand it on."""
        up, combined = n.parent, False
        if up is None or up.type in {"dotted_name", "aliased_import", "type", "decorator"}:
            return True
        if _f(up, "attribute") or (up.type == "keyword_argument" and _f(up, "name") == n):
            held = _f(up, "object") == n and _last(n) in self.lists
            return _last(up) not in _TO_CLASS and not (held and re.match(MUTATORS, _last(up)))
        while up.type in _GROUPS and up.parent:
            combined = combined or up.type != "parenthesized_expression"
            n, up = up, up.parent
        if up.type.endswith("_definition") or up.type in {"except_clause", "as_pattern", "type"}:
            return _f(up, "name") == n or not up.type.endswith("_definition")
        if up.type in {"call", "comparison_operator", "raise_statement"}:
            return up.type != "call" or _f(up, "function") == n
        call = up.parent if up.type == "argument_list" else None
        if call:
            name, above = _last(_f(call, "function")), call.parent
            rules = name in RULES and above is not None and above.type == "decorator"
            return call.type == "class_definition" or name in _KEEPS or rules
        if up.type == "keyword_argument" and up.parent:
            called = _last(_f(up.parent.parent, "function"))
            return _txt(_f(up, "name")) in RULES and called in {"as_view", "action"}
        if up.type != "assignment" or _f(up, "left") == n:
            return up.type == "assignment" and n.type == "identifier"
        left = _f(up, "left")
        body = up.parent.parent.parent if up.parent and up.parent.parent else None
        own = _f(left, "attribute") or (body is not None and body.type == "class_definition")
        return bool(_last(left) in RULES and own) or (combined and _txt(left).isidentifier())

    def lends(self, n: Node, fp: str) -> set[str]:
        """The class (``*``: any) whose list of rules ``n`` hands on, instead of just reading it."""
        up, name = n.parent, _last(n)
        if up is None or (name not in RULES and _gets(n) not in RULES):
            return set()
        if n.type not in {"attribute", "identifier"} or up.type == "keyword_pattern":
            reads = not re.search(r"(set|del)attr\(|self\.__d", flat(up.parent))
            return {"*"} if up.type == "keyword_pattern" or (_gets(n) and reads) else set()
        around = _around(n)
        inside = n.type == "attribute" or (around and around[0][0] == "class")
        sides = [c.type for c in up.children if c != n]
        reads = sides[1:] in (["in"], ["not in"]) or up.type == "list_splat"
        reads = reads or (up.type in {"for_statement", "for_in_clause"} and _f(up, "right") == n)
        reads = reads or (up.type == "binary_operator" and sorted(sides) == ["+", "list"])
        if not inside or reads or n in (_f(up, "attribute"), _f(up, "name")):
            return set()  # only read, or a name of its own and not the one of the class
        item = up if up.type == "subscript" else n
        changes = item in _targets(item.parent or up) or up.type.endswith("assignment")
        changes = changes and _f(up, "right") != n
        changes = changes or bool(re.fullmatch(MUTATORS, _txt(_f(up, "attribute"))))
        whose, c = flat(_f(n, "object")), next((c for kind, c in around if kind == "class"), "")
        if changes and re.fullmatch(r"[\w.]*", whose):
            return set()  # ``_write`` and ``PATCHES`` judge these
        # The parser takes ``type(self).x = []`` for an alias of a type.
        on_class = up.type == "type" and whose == "(self)" and _f(up.parent, "left") == up
        one = whose in {"", "self", "(self)"} and (on_class or self._holds((fp, c), name))
        return {c if one else "*"}

    def _holds(self, cls: Cls, name: str) -> bool:
        try:
            return (node := self.own(cls, name)) is not None and node.type in {"list", "tuple"}
        except _Exit:
            return False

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

    def imports(self, fp: str, name: str, module: str) -> bool:
        """Whether ``name`` in module ``fp`` is that of a library, whatever other modules do.

        They may set a ``name`` on objects of their own if none of them ever names this module.
        """
        last, tops = fp.rpartition(".")[2], [flat(n) for n in _kids(self.trees[fp])]
        if name in self.attrs and fp not in self.objects:
            near = [m for m, raw in self.texts.items() if last.encode() in raw]
            nodes = (n for m in near for n in _walk(self.trees[m]))
            self.objects[fp] = any(_names_module(n, last) for n in nodes)
        direct = any(
            re.match(rf"from {re.escape(module)} import[ (](\w+,)*{name}\b(?! as)", t) for t in tops
        )
        return direct and not self.objects.get(fp) and self.fixed(name, fp, 1, True)

    def fixed(self, name: str, fp: str, bound: int, alone: bool = False) -> bool:
        """Whether module ``fp`` binds ``name`` just ``bound`` times, at its top, and else reads it.

        A builtin has none, an import or a ``def`` one. Any use that is not known to read is a no.
        """
        root, tree, found = name.split(".")[0], self.trees[fp], 0
        if root in self.attrs and not alone:
            return False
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
                reads = reads or (up.type == "keyword_argument" and _f(up, "name") == n)
                reads = reads or (
                    up.type == "comparison_operator"
                    and [c.type for c in up.children if not c.is_named] in (["in"], ["not in"])
                    and [c for c in up.children if c.is_named and c.type != "comment"][1:] == [n]
                )
                if whose and whose.type == "call":
                    asks = _txt(_f(whose, "function"))
                    reads = asks == "isinstance" or (
                        asks == "getattr" != name and self.fixed("getattr", fp, 0)
                    )
                if not (reads or (whose and whose.type == "class_definition")):
                    return False
                hits = 0
            if hits and n.parent != tree:
                return False
            found += hits
        return found == bound

    def sole(self, cls: Cls) -> bool:
        """Whether the whole project binds this name once, and never hands on what it names."""
        if cls not in self.soles:
            binds, kept = 0, self.definition(cls)[0] is not None and cls[1] not in self.attrs
            kept = kept and not any(_reaches(n, cls[1]) for n in _walk(self.trees[cls[0]]))
            near = [fp for fp, raw in self.texts.items() if cls[1].encode() in raw]
            for n in (n for fp in near for n in _walk(self.trees[fp])):
                up = n.parent
                if n.type == "identifier" and _txt(n) == cls[1] and up:
                    kept = kept and self._keeps_class(up if _f(up, "attribute") == n else n)
                    binds += up.type.endswith("_definition") and _f(up, "name") == n
                    binds += up.type == "assignment" and _f(up, "left") == n
            self.soles[cls] = kept and binds == 1
        return self.soles[cls]

    def set_from_outside(self, cls: Cls) -> bool:
        """Whether any module assigns or deletes an attribute of this class by its name.

        ``Base.run = lambda self: None`` swaps a method that ``sole`` lets through.
        """
        tail = re.compile(rf"(?:^|\.){re.escape(cls[1])}$")
        for fp, raw in self.texts.items():
            if cls[1].encode() not in raw:
                continue
            for n in _walk(self.trees[fp]):
                for t in _targets(n):
                    while t is not None and t.type == "subscript":
                        t = _f(t, "value")
                    if (
                        t is not None
                        and t.type == "attribute"
                        and tail.search(flat(_f(t, "object")))
                    ):
                        return True
        return False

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
        return not all(self._hands_over(cls, name) for name in HOOKS)

    def _hands_over(self, cls: Cls, name: str) -> bool:
        """Whether a hook is absent, or has one of the shapes that keep DRF's check and refusal.

        ``initial()`` and ``check_permissions()`` call DRF first: a refusal ends them there.
        ``dispatch()`` and ``handle_exception()`` are one ``try`` that returns DRF's own answer.
        ``finalize_response()`` takes DRF's answer, only sets plain headers on it and returns it.
        """
        node, fp = self.own(cls, name), cls[0]
        if node is None or name == "get_permissions":
            return True  # the reader runs the latter
        names = [_txt(p) for p in _kids(_f(node, "parameters"))]
        plain = all(re.fullmatch(r"\*{0,2}\w+", p) for p in names) and names[:1] == ["self"]
        lazy = any(n.type == "yield" for n in _walk(node))  # the call would run nothing
        if lazy or not plain or not _txt(node).startswith("def "):
            return False
        body = _kids(_f(node, "body"))
        if only_text(body[0]):
            body = body[1:] or body
        call = f"super().{name}({','.join(names[1:])})"
        if name in {"initial", "check_permissions"}:
            return flat(body[0]) == call and self.fixed("super", fp, 0)
        if name == "finalize_response":
            return _headers_only(body, call) and self._builtins(fp, "super")
        if name not in {"dispatch", "handle_exception"} or [n.type for n in body] != [_TRY]:
            return False
        block, *clauses = _kids(body[0])
        does = _kids(block)
        if len(does) == 3 and name == "dispatch" and re.fullmatch(_DEBUG, flat(does[1])):
            django = self.imports(fp, "settings", "django.conf")
            if django and self._builtins(fp, "print", "len"):
                del does[1]
        fine = _returns(does, call) and self._builtins(fp, "super")
        return fine and all(self._only_errors(c, name, fp, names) for c in clauses)

    def _builtins(self, fp: str, *names: str) -> bool:
        return all(self.fixed(n, fp, 0) for n in names)

    def _only_errors(self, clause: Node, hook: str, fp: str, names: list[str]) -> bool:
        """Whether an ``except`` does nothing but ask DRF again, or log its error and answer one."""
        caught = re.fullmatch(
            r"except\s+[\w.]+\s+as\s+(\w+)\s*:", _txt(clause).split("\n")[0].strip()
        )
        if clause.type != "except_clause" or not caught:
            return False
        does = _kids(_kids(clause)[-1])
        if hook == "dispatch":
            return _returns(does, f"self.handle_exception({caught[1]})")
        known = self.imports(fp, "Response", "rest_framework.response")
        known = known and self.imports(fp, "status", "rest_framework")
        return known and self._answers(does, caught[1], names)

    def _answers(self, does: list[Node], error: str, names: list[str]) -> bool:
        """Whether the statements log ``error`` and end in an error answer of their own."""
        for n in does:
            value = (_kids(n) or [n])[0]
            given = [flat(a) for a in _kids(_f(value, "arguments"))]
            if n.type == "if_statement":
                asks = re.fullmatch(rf"isinstance\({error},[\w.]+\)", flat(_f(n, "condition")))
                fine = bool(asks) and not _f(n, "alternative")
                fine = fine and self._answers(_kids(_f(n, "consequence")), error, names)
            elif n.type == "return_statement":
                fine = flat(_f(value, "function")) == "Response" and _logs(value, names)
                codes = [re.fullmatch(r"status=status\.(HTTP_[45]\w+)", a) for a in given]
                fine = fine and any(c and c[1] not in self.attrs for c in codes)
            else:
                fine = n.type == "expression_statement" and _logs(n, names)
            if not fine and flat(n) != "raise":
                return False
        return does[-1].type in {"return_statement", "raise_statement"}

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
                    got = (
                        self._renderer_items(fp, _f(user, "right"))
                        if key == "DEFAULT_RENDERER_CLASSES"
                        else self._classes(fp, _f(user, "right"))
                    )
                    out.append(got)
                elif (
                    key == "DEFAULT_RENDERER_CLASSES"
                    and (got := self._cond_renderer_rf(fp, user)) is not None
                ):
                    out.append(got)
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
            val_node = dict(zip(keys, pairs, strict=True))[key].child_by_field_name("value")
            if key == "DEFAULT_RENDERER_CLASSES":
                return self._renderer_items(fp, val_node)
            return self._classes(fp, val_node)
        return Items([Val("cls", ("", PERMS + "AllowAny"))] if "PERM" in key else [])

    def _renderer_items(
        self, fp: str, node: Node | None, seen: frozenset[str] = frozenset()
    ) -> Items | None:
        """Accept literal ``rest_framework.renderers.*`` lists or a safe module variable."""
        if node is None:
            return None
        if node.type == "identifier":
            var = _txt(node)
            if var in seen:
                return None
            return self._renderer_var(fp, var, seen | {var})
        if node.type not in {"list", "tuple"}:
            return None
        items = self._classes(fp, node)
        if items is None or not all(
            c.kind == "cls" and not c.data[0] and c.data[1].startswith("rest_framework.renderers.")
            for c in items
        ):
            return None
        return items

    def _is_debug_if(self, cond: Node | None) -> bool:
        return flat(cond) in {"DEBUG", "settings.DEBUG"}

    def _cond_renderer_rf(self, fp: str, user: Node) -> Items | None:
        """Accept ``REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES']`` under ``if DEBUG:``/``else``."""
        stmt = user.parent if user.type == "attribute" else user
        while stmt is not None and stmt.type != "if_statement":
            stmt = stmt.parent
        if stmt is None or stmt.parent != self.trees[fp]:
            return None
        clauses = [c for c in _kids(stmt) if c.type in {"elif_clause", "else_clause"}]
        if any(c.type == "elif_clause" for c in clauses):
            return None
        if not clauses:
            if not self._is_debug_if(_f(stmt, "condition")):
                return None
            return self._rf_renderer_block(fp, _kids(_f(stmt, "consequence")), allow_extend=True)
        then_items = self._rf_renderer_block(fp, _kids(_f(stmt, "consequence")), allow_extend=False)
        else_items = self._rf_renderer_block(fp, _kids(_f(clauses[0], "body")), allow_extend=False)
        if then_items is None or else_items is None:
            return None
        return Items([*then_items, *else_items])

    def _rf_renderer_block(self, fp: str, stmts: list[Node], allow_extend: bool) -> Items | None:
        out = Items()
        for s in stmts:
            if only_text(s) or s.type == "comment":
                continue
            e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
            if (
                e.type == "assignment"
                and flat(_f(e, "left"))
                in {
                    'REST_FRAMEWORK["DEFAULT_RENDERER_CLASSES"]',
                    "REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES']",
                }
            ) or (
                allow_extend
                and e.type == "augmented_assignment"
                and flat(_f(e, "left"))
                in {
                    'REST_FRAMEWORK["DEFAULT_RENDERER_CLASSES"]',
                    "REST_FRAMEWORK['DEFAULT_RENDERER_CLASSES']",
                }
            ):
                items = self._renderer_items(fp, _f(e, "right"))
            elif (
                allow_extend
                and e.type == "call"
                and re.fullmatch(
                    r"REST_FRAMEWORK\[([\"'])DEFAULT_RENDERER_CLASSES\1\]\.(extend|append)",
                    flat(_f(e, "function")),
                )
            ):
                args = _kids(_f(e, "arguments"))
                if len(args) != 1:
                    return None
                arg = args[0]
                if flat(_f(e, "function")).endswith(".append"):
                    items = self._classes(fp, arg)
                    if items is None or not all(
                        c.kind == "cls"
                        and not c.data[0]
                        and c.data[1].startswith("rest_framework.renderers.")
                        for c in items
                    ):
                        return None
                else:
                    items = self._renderer_items(fp, arg)
            else:
                return None
            if items is None:
                return None
            out.extend(items)
        return out if out else None

    def _renderer_var(self, fp: str, var: str, seen: frozenset[str] = frozenset()) -> Items | None:
        """Accept a module var holding literal renderers under ``if DEBUG:`` or ``if/else``."""
        if not var.isidentifier() or var in self.patched or var in self.attrs:
            return None
        seen = seen | {var}
        out = Items()
        saw_assign = False
        allowed_nodes: set[int] = set()
        for s in _kids(self.trees[fp]):
            if s.type == "expression_statement" and len(_kids(s)) == 1:
                e = _kids(s)[0]
                if e.type == "assignment" and flat(_f(e, "left")) == var and not _f(e, "type"):
                    items = self._renderer_items(fp, _f(e, "right"), seen)
                    if items is None:
                        return None
                    out.extend(items)
                    saw_assign = True
                    allowed_nodes.add(_f(e, "left").start_byte)
            elif s.type == "if_statement":
                clauses = [c for c in _kids(s) if c.type in {"elif_clause", "else_clause"}]
                if any(c.type == "elif_clause" for c in clauses):
                    continue
                if not clauses and self._is_debug_if(_f(s, "condition")):
                    got = self._var_renderer_block(
                        fp, var, _kids(_f(s, "consequence")), True, allowed_nodes, seen
                    )
                    if got is None:
                        continue
                    out.extend(got)
                elif len(clauses) == 1:
                    g1 = self._var_renderer_block(
                        fp, var, _kids(_f(s, "consequence")), False, allowed_nodes, seen
                    )
                    g2 = self._var_renderer_block(
                        fp, var, _kids(_f(clauses[0], "body")), False, allowed_nodes, seen
                    )
                    if g1 is None or g2 is None:
                        continue
                    out.extend(g1)
                    out.extend(g2)
                    saw_assign = True
        if not saw_assign:
            return None
        for n in _walk(self.trees[fp]):
            if n.type == "identifier" and _txt(n) == var and n.start_byte not in allowed_nodes:
                up = n.parent
                if up is None or up.type != "pair" or _f(up, "value") != n:
                    return None
                if _key(_f(up, "key")) != "DEFAULT_RENDERER_CLASSES":
                    return None
        return out

    def _var_renderer_block(
        self,
        fp: str,
        var: str,
        stmts: list[Node],
        allow_extend: bool,
        allowed: set[int],
        seen: frozenset[str] = frozenset(),
    ) -> Items | None:
        out = Items()
        local_allowed: list[int] = []
        for s in stmts:
            if only_text(s) or s.type == "comment":
                continue
            e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
            if (e.type == "assignment" and flat(_f(e, "left")) == var and not _f(e, "type")) or (
                allow_extend and e.type == "augmented_assignment" and flat(_f(e, "left")) == var
            ):
                rhs = _f(e, "right")
                while rhs is not None and rhs.type == "parenthesized_expression" and _kids(rhs):
                    rhs = _kids(rhs)[0]
                if (
                    allow_extend
                    and e.type == "assignment"
                    and rhs is not None
                    and rhs.type == "binary_operator"
                    and _txt(_f(rhs, "operator")) == "+"
                    and flat(_f(rhs, "left")) == var
                ):
                    items = self._renderer_items(fp, _f(rhs, "right"), seen)
                    if items is not None:
                        local_allowed.append(_f(rhs, "left").start_byte)
                else:
                    items = self._renderer_items(fp, _f(e, "right"), seen)
                if items is None:
                    return None
                out.extend(items)
                local_allowed.append(_f(e, "left").start_byte)
            elif (
                allow_extend
                and e.type == "call"
                and flat(_f(e, "function"))
                in {
                    f"{var}.extend",
                    f"{var}.append",
                }
            ):
                args = _kids(_f(e, "arguments"))
                if len(args) != 1:
                    return None
                if flat(_f(e, "function")).endswith(".append"):
                    items = self._classes(fp, args[0])
                    if items is None or not all(
                        c.kind == "cls"
                        and not c.data[0]
                        and c.data[1].startswith("rest_framework.renderers.")
                        for c in items
                    ):
                        return None
                else:
                    items = self._renderer_items(fp, args[0], seen)
                if items is None:
                    return None
                out.extend(items)
                local_allowed.append(_f(_f(e, "function"), "object").start_byte)
            else:
                return None
        if not out:
            return None
        allowed.update(local_allowed)
        return out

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
            if re.search(r"\bEXCEPTION_FORMATTER_CLASS\b", text):
                self.safe = False
                return False
            readable = all(None not in self._settings_values(fp, "") for fp in self.settings)
            for key in (f"DEFAULT_{name.upper()}" for name in HELPERS):
                for v in (v for fp in self.settings for v in self._settings_values(fp, key)):
                    readable = readable and v is not None
                    readable = readable and all(c.kind == "cls" and not c.data[0] for c in v or [])
            # The name must be a whole string: an expression around it may choose another.
            whole = r"EXCEPTION_HANDLER\b(?:[\"']\s*:\s*[\"']([\w.]+)[\"']\s*[,}]"
            whole += r"|[\"']\]\s*=\s*[\"']([\w.]+)[\"'][ \t]*(?:#.*)?(?:\n|$))?"
            handlers = [a or b for a, b in re.findall(whole, text)]
            self._settings_text = text
            self.safe = readable and not strange and all(self._reports(h) for h in handlers)
        return self.safe

    def _reports(self, handler: str) -> bool:
        """Whether an exception handler never answers a refusal without an error status."""
        if handler == "drf_standardized_errors.handler.exception_handler":
            return self._safe_std_err(getattr(self, "_settings_text", ""))
        cls = self.dotted(handler) if "." in handler else None
        if cls is None or not cls[0]:
            return cls is not None and handler in _EXC_HANDLERS
        node, decs = self.definition(cls)
        names = [_txt(p) for p in _kids(_f(node, "parameters"))]
        plain = _txt(node).startswith("def ") and all(p.isidentifier() for p in names)
        if decs or not plain or len(names) != 2 or not self.fixed(cls[1], cls[0], 1):
            return False
        body = _kids(_f(node, "body"))
        return body[-1].type == "return_statement" and (
            self._keeps(body, cls[0], names, set()) or self._keeps_passthrough(body, cls[0], names)
        )

    def _safe_std_err(self, text: str) -> bool:
        """Accept ``drf_standardized_errors`` unless ``EXCEPTION_HANDLER_CLASS`` is unsafe."""
        if not re.search(r"\bEXCEPTION_HANDLER_CLASS\b", text):
            return True
        whole = r"EXCEPTION_HANDLER_CLASS\b(?:[\"']\s*:\s*[\"']([\w.]+)[\"']\s*[,}]"
        whole += r"|[\"']\]\s*=\s*[\"']([\w.]+)[\"'][ \t]*(?:#.*)?(?:\n|$))"
        classes = [a or b for a, b in re.findall(whole, text)]
        if len(classes) != len(re.findall(r"\bEXCEPTION_HANDLER_CLASS\b", text)):
            return False
        return all(self._is_safe_std_err_handler(c) for c in classes)

    def _is_safe_std_err_handler(self, cls_name: str) -> bool:
        cls = self.dotted(cls_name) if "." in cls_name else None
        if cls is None or not cls[0]:
            return False
        if self.definition(cls)[0] is None:
            orig_mod, orig_sym = cls
            resolved = self.cls_named(orig_sym, orig_mod)
            if resolved[0] and self.definition(resolved)[0] is not None:
                cls = resolved
        if not cls[0] or not self.sole(cls):
            return False
        order = self.mro(cls)
        if order is None:
            return False
        library = [c[1] for c in order if not c[0] and c[1] != "object"]
        if library != ["drf_standardized_errors.handler.ExceptionHandler"]:
            return False
        for c in [c for c in order if c[0]]:
            if not self.sole(c) or self.set_from_outside(c):
                return False
            node, decs = self.definition(c)
            if node is None or decs:
                return False
            for s in _kids(_f(node, "body")):
                if only_text(s) or s.type in {"pass_statement", "comment"}:
                    continue
                if (
                    s.type != "function_definition"
                    or _txt(_f(s, "name")) != "convert_known_exceptions"
                ):
                    return False
                if not self._safe_convert_known(c[0], s):
                    return False
        return True

    def _safe_convert_known(self, fp: str, fn: Node) -> bool:
        names = [
            _txt(_f(p, "name") or p) if p.type != "typed_parameter" else _txt(_kids(p)[0])
            for p in _kids(_f(fn, "parameters"))
        ]
        if (
            not _txt(fn).startswith("def ")
            or len(names) != 2
            or not all(p.isidentifier() for p in names)
        ):
            return False
        if any(n.type in {"yield", "await"} for n in _walk(fn)):
            return False
        body = [s for s in _kids(_f(fn, "body")) if not only_text(s) and s.type != "comment"]
        if not body or not self.fixed("super", fp, 0):
            return False
        end = f"return super().convert_known_exceptions({names[1]})"
        if body[-1].type != "return_statement" or flat(body[-1]) != end:
            return False
        return self._std_err_stmts(body[:-1], fp, names[1], {names[1]})

    def _std_err_stmts(self, stmts: list[Node], fp: str, exc: str, vars_: set[str]) -> bool:
        for s in stmts:
            if only_text(s) or s.type in {"pass_statement", "comment"}:
                continue
            if s.type == "if_statement":
                cond = _f(s, "condition")
                while cond is not None and cond.type == "parenthesized_expression" and _kids(cond):
                    cond = _kids(cond)[0]
                m = re.fullmatch(rf"isinstance\({re.escape(exc)},([\w.]+)\)", flat(cond))
                if not m or not self.fixed("isinstance", fp, 0):
                    return False
                ecls = self.cls_named(m[1], fp)
                if not (self.sole(ecls) if ecls[0] == fp else self.fixed(m[1], fp, 1)):
                    return False
                if not self._std_err_stmts(_kids(_f(s, "consequence")), fp, exc, set(vars_)):
                    return False
                for cl in [c for c in _kids(s) if c.type in {"elif_clause", "else_clause"}]:
                    if cl.type == "elif_clause":
                        mc = re.fullmatch(
                            rf"isinstance\({re.escape(exc)},([\w.]+)\)",
                            flat(_f(cl, "condition")),
                        )
                        if not mc:
                            return False
                        ecls_c = self.cls_named(mc[1], fp)
                        if not (self.sole(ecls_c) if ecls_c[0] == fp else self.fixed(mc[1], fp, 1)):
                            return False
                        sub = _kids(_f(cl, "consequence"))
                    else:
                        sub = _kids(_f(cl, "body"))
                    if not self._std_err_stmts(sub, fp, exc, set(vars_)):
                        return False
                continue
            if s.type == "return_statement" and len(_kids(s)) == 1:
                rk = _kids(s)[0]
                if self._is_drf_exc_call(rk, fp):
                    continue
                return False
            e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
            if e.type != "assignment" or _f(e, "type"):
                return False
            lhs, rhs = _f(e, "left"), _f(e, "right")
            if lhs is None or rhs is None:
                return False
            if lhs.type == "attribute" and _txt(_f(lhs, "attribute")) == "status_code":
                obj = _txt(_f(lhs, "object"))
                if obj not in vars_ or not self._is_error_status_code(rhs, fp):
                    return False
                continue
            if lhs.type == "identifier" and _txt(lhs).isidentifier():
                if self._is_drf_exc_call(rhs, fp):
                    vars_.add(_txt(lhs))
                    continue
                if _txt(lhs) == exc and rhs.type == "identifier" and _txt(rhs) in vars_:
                    continue
            return False
        return True

    def _is_error_status_code(self, rhs: Node, fp: str, *, allow_5xx: bool = False) -> bool:
        rtxt = flat(rhs)
        pat = r"[45]\d\d" if allow_5xx else r"4\d\d"
        if re.fullmatch(pat, rtxt):
            return True
        kpat = r"(\w+)\.HTTP_[45]\w+" if allow_5xx else r"(\w+)\.HTTP_4\w+"
        if m := re.fullmatch(kpat, rtxt):
            t = self.ctx.resolve_name(m[1], fp)
            return (
                t is not None
                and t.kind == "library"
                and t.library_name == "rest_framework.status"
                and self.fixed(m[1], fp, 1, True)
            )
        return False

    def _is_drf_exc_call(self, call: Node | None, fp: str) -> bool:
        if call is None or call.type != "call":
            return False
        args = _f(call, "arguments")
        if args is not None:
            for n in _walk(args):
                if n.type in {"lambda", "yield", "await", "named_expression"}:
                    return False
                if n.type == "call" and not (
                    flat(_f(n, "function")) == "str" and self.fixed("str", fp, 0)
                ):
                    return False
        fn_txt = flat(_f(call, "function"))
        cls = self.cls_named(fn_txt, fp)
        if not cls[0] and cls[1].startswith(DRF + "exceptions.") and self.fixed(fn_txt, fp, 1):
            return True
        if not cls[0] or not (self.sole(cls) if cls[0] == fp else self.fixed(fn_txt, fp, 1)):
            return False
        order = self.mro(cls)
        if order is None:
            return False
        lib_bases = [c[1] for c in order if not c[0]]
        if not any(b.startswith(DRF + "exceptions.") for b in lib_bases):
            return False
        if not all(
            b.startswith(DRF + "exceptions.")
            or b
            in {
                "object",
                "builtins.object",
                "Exception",
                "BaseException",
                "builtins.Exception",
                "builtins.BaseException",
            }
            for b in lib_bases
        ):
            return False
        for c in [c for c in order if c[0]]:
            if not self.sole(c) or self.set_from_outside(c):
                return False
            node, decs = self.definition(c)
            if node is None or decs:
                return False
            for s in _kids(_f(node, "body")):
                if only_text(s) or s.type in {"pass_statement", "comment"}:
                    continue
                e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
                if e.type != "assignment" or _f(e, "type"):
                    return False
                lhs, rhs = _f(e, "left"), _f(e, "right")
                if lhs is None or lhs.type != "identifier" or rhs is None:
                    return False
                if _txt(lhs) == "status_code":
                    if not self._is_error_status_code(rhs, c[0], allow_5xx=True):
                        return False
                elif not (
                    rhs.type == "string" and all(k.type != "interpolation" for k in _kids(rhs))
                ) and rhs.type not in {
                    "integer",
                    "float",
                    "true",
                    "false",
                    "none",
                }:
                    return False
        return True

    def _keeps_passthrough(self, body: list[Node], fp: str, names: list[str]) -> bool:
        """Accept a project handler that delegates once to DRF's ``exception_handler``."""
        stmts = [s for s in body if not only_text(s) and s.type != "comment"]
        if not stmts:
            return False
        for n in body:
            if any(
                _txt(_f(t, "attribute") or t) == "status_code"
                for t in _walk(n)
                if t.type == "attribute"
            ):
                return False
        drf_calls = [
            node
            for n in body
            for node in _walk(n)
            if node.type == "call"
            and self.cls_named(flat(_f(node, "function")), fp)
            == ("", "rest_framework.views.exception_handler")
            and self.fixed(flat(_f(node, "function")), fp, 1)
        ]
        if len(drf_calls) != 1:
            return False
        exc_name, ctx_name = names[0], names[1]
        call_idx = -1
        resp_var = ""
        for i, s in enumerate(stmts):
            if s.type == "return_statement" and len(_kids(s)) == 1 and _kids(s)[0] == drf_calls[0]:
                if flat(_f(drf_calls[0], "arguments")) != f"({exc_name},{ctx_name})":
                    return False
                if i != len(stmts) - 1:
                    return False
                call_idx = i
                break
            e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
            if e.type == "assignment" and _f(e, "right") == drf_calls[0] and not _f(e, "type"):
                if flat(_f(drf_calls[0], "arguments")) != f"({exc_name},{ctx_name})":
                    return False
                v = _txt(_f(e, "left"))
                if not v.isidentifier() or v in names:
                    return False
                resp_var = v
                call_idx = i
                break
        if call_idx < 0:
            return False
        for s in stmts[:call_idx]:
            e = _kids(s)[0] if s.type == "expression_statement" and len(_kids(s)) == 1 else s
            if e.type != "assignment" or _f(e, "type") or _txt(_f(e, "left")) != exc_name:
                return False
            rhs = _f(e, "right")
            if rhs is None or rhs.type != "call" or flat(_f(rhs, "arguments")) != f"({exc_name})":
                return False
            if not self._safe_exc_mapper(flat(_f(rhs, "function")), fp):
                return False
        if not resp_var:
            return True
        after = stmts[call_idx + 1 :]
        if (
            not after
            or after[-1].type != "return_statement"
            or flat(after[-1]) != f"return {resp_var}"
        ):
            return False
        return self._safe_after_handler(after, resp_var, exc_name, ctx_name)

    def _safe_after_handler(
        self, stmts: list[Node], resp_var: str, exc_name: str, ctx_name: str
    ) -> bool:
        """Allow safe data formatting and returns after DRF's ``exception_handler``."""
        reaches = _REACHES.pattern.strip(r"\b()").split("|")
        for s in stmts:
            for node in _walk(s):
                if node.type in {"lambda", "yield", "await", "named_expression"}:
                    return False
                if node.type == "identifier" and _txt(node) in reaches:
                    return False
                if node.type == "identifier" and _txt(node) == resp_var:
                    up = node.parent
                    if up is None:
                        return False
                    ok_use = (
                        up.type == "return_statement"
                        or (
                            up.type == "attribute"
                            and _f(up, "object") == node
                            and _txt(_f(up, "attribute")) == "data"
                        )
                        or (
                            up.type == "comparison_operator"
                            and flat(up) in {f"{resp_var} is None", f"{resp_var} is not None"}
                        )
                        or (up.type == "not_operator" and flat(up) == f"not {resp_var}")
                        or (up.type == "if_statement" and _f(up, "condition") == node)
                    )
                    if not ok_use:
                        return False
                if node.type == "call":
                    fn_txt = flat(_f(node, "function"))
                    if fn_txt.rsplit(".", 1)[-1].endswith("Response"):
                        return False
                    args = _kids(_f(node, "arguments"))
                    for a in args:
                        val = _f(a, "value") if a.type == "keyword_argument" else a
                        vtxt = flat(val)
                        if vtxt in {ctx_name, "view"} or vtxt.startswith(
                            (f"{ctx_name}[", f"{ctx_name}.")
                        ):
                            return False
            for m in _walk(s):
                for t in _targets(m):
                    if t.type == "attribute":
                        obj = flat(_f(t, "object"))
                        if obj in {ctx_name, "view"} or obj.startswith(f"{ctx_name}["):
                            return False
            for r in [node for node in _walk(s) if node.type == "return_statement"]:
                r_txt = flat(r)
                if r_txt == f"return {resp_var}":
                    continue
                if r_txt in {"return", "return None"} and self._inside_none_check(r, resp_var):
                    continue
                return False
        return True

    def _inside_none_check(self, r: Node, resp_var: str) -> bool:
        child = r
        up = r.parent
        while up is not None and up.type != "function_definition":
            if (
                up.type == "if_statement"
                and child == _f(up, "consequence")
                and flat(_f(up, "condition")) in {f"{resp_var} is None", f"not {resp_var}"}
            ):
                return True
            child, up = up, up.parent
        return False

    def _safe_exc_mapper(self, fn_name: str, fp: str) -> bool:
        cls = self.cls_named(fn_name, fp)
        if not cls[0] or not self.fixed(fn_name, fp, 1) or not self.sole(cls):
            return False
        node, decs = self.definition(cls)
        if node is None or decs or not _txt(node).startswith("def "):
            return False
        if any(n.type in {"yield", "await"} for n in _walk(node)):
            return False
        names = [
            _txt(_f(p, "name") or p) if p.type != "typed_parameter" else _txt(_kids(p)[0])
            for p in _kids(_f(node, "parameters"))
        ]
        if len(names) != 1 or not names[0].isidentifier():
            return False
        p = names[0]
        body = [s for s in _kids(_f(node, "body")) if not only_text(s) and s.type != "comment"]
        if not body or body[-1].type != "return_statement" or flat(body[-1]) != f"return {p}":
            return False
        if not self.fixed("isinstance", cls[0], 0):
            return False
        forbidden = {
            "?",
            "rest_framework.exceptions.NotAuthenticated",
            "rest_framework.exceptions.AuthenticationFailed",
            "rest_framework.exceptions.PermissionDenied",
            "rest_framework.exceptions.APIException",
            "django.core.exceptions.PermissionDenied",
            "Exception",
            "BaseException",
            "builtins.Exception",
            "builtins.BaseException",
            "object",
            "builtins.object",
            "type",
            "builtins.type",
        }
        for s in body[:-1]:
            if s.type != "if_statement" or any(c.type == "else_clause" for c in _kids(s)):
                return False
            conds = [_f(s, "condition")] + [
                _f(c, "condition") for c in _kids(s) if c.type == "elif_clause"
            ]
            for cond in conds:
                m = re.fullmatch(rf"isinstance\({re.escape(p)},([\w.]+)\)", flat(cond))
                if not m:
                    return False
                ecls = self.cls_named(m[1], cls[0])
                # A library class, even one this index cannot read, may be a refusal's base.
                if not ecls[0] or not self.sole(ecls) or self.set_from_outside(ecls):
                    return False
                if ecls[0] != cls[0] and not self.fixed(m[1], cls[0], 1):
                    return False
                _, lib = ecls
                if not lib or lib in forbidden or lib.startswith(DRF + "exceptions."):
                    return False
                order = self.mro(ecls)
                if order is None or not all(self._builtin_bases(c) for c in order if c[0]):
                    return False
                # Only builtins, checked above, may stand among its bases: a library class may
                # itself be a refusal.
                if any(not c[0] and c[1] not in {"?", "object"} for c in order):
                    return False
                if any(
                    c[1]
                    in {
                        "django.core.exceptions.PermissionDenied",
                        "type",
                        "builtins.type",
                    }
                    or c[1].startswith(DRF + "exceptions.")
                    for c in order
                ):
                    return False
        return True

    def _builtin_bases(self, cls: Cls) -> bool:
        """Whether each base of ``cls`` the index cannot name is a builtin exception, unshadowed."""
        node, _ = self.definition(cls)
        for b in _kids(_f(node, "superclasses")) if node is not None else []:
            if b.type == "comment" or self.cls_named(_txt(b), cls[0]) != ("", "?"):
                continue
            name = _txt(b)
            known = isinstance(getattr(builtins, name, None), type) and name.isidentifier()
            if not known or not issubclass(getattr(builtins, name), BaseException):
                return False
            if not self.fixed(name, cls[0], 0):
                return False
        return True

    def _keeps(self, body: list[Node], fp: str, names: list[str], held: set[str]) -> bool:
        """Whether each statement has a shape that is known to leave a refusal an error.

        These are ``x = exception_handler(exc, context)``, ``x.status_code = 401``, returning ``x``
        or that call, and ``if isinstance(exc, SomeError):`` around them. Below an error that only
        comes after the permission check anything may stand.
        """
        for n in body:
            text, first = flat(n), (_kids(n) or [n])[0]
            if (
                only_text(n)
                or n.type in {"comment", "pass_statement"}
                or n.type == "return_statement"
                and text.removeprefix("return ") in held
            ):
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
