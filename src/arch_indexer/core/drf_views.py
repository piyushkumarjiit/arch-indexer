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
_EARLY += ("determine_version", "get_format_suffix", "get_renderers")
HOOKS = {*_CHOOSERS, *_CHECKS, *_ANSWERS, *_REPLACERS, *_EARLY}
_RULE_NAMES = HOOKS | RULES | {"has_permission", "authenticate", "authenticated_users_only"}
# What ``find`` looks up in DRF's own classes.
_FOUND = {*_CHOOSERS, *RULES, "has_permission", "authenticate"}
MUTATORS = r"(append|extend|insert|remove|pop|popitem|clear|sort|reverse|update|setdefault|__\w+__)"
_IDENTITY = {"user", "_user", "auth", "_auth", "_authenticator", "authenticators"}
_REQUEST = {"request", "_request", "method", "action", "action_map"}
_CREDENTIAL_MAPS = re.compile(
    rf"(\.|^)(META|COOKIES|session|environ|__dict__|vars\(\w+\))(\.{MUTATORS})?$"
)
_SIGN_INS = {"login", "login_user", "force_authenticate"}
_CALLERS = {"request", "self.request", "request._request", "self.request._request", "self"}
HARMLESS = re.compile(
    r"(?!.*\blogin$)((django|rest_framework|drf_spectacular|logging)\..*"
    r"|(getattr|hasattr|isinstance|type|str|repr|print|bool|id|len|super)$)"
)
_ERROR_STATUS = re.compile(r"([\w.]*\.)?status(_code)?=([\w.]*\.)?(HTTP_)?[45]\d\d(_\w+)?$")
_ERROR_ANSWER = re.compile(
    r"([\w.]*\.)?HttpResponse(Forbidden|BadRequest|NotFound|Gone|ServerError)\("
)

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


def _binds(node: Node, names: set[str]) -> bool:
    return any(_txt(t) in names for n in _walk(node) for t in _targets(n))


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
        return head in {"classmethod", "override"} or bool(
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
            for name in _CHECKS + _ANSWERS:
                if (node := self.own(c, name)) is None:
                    continue
                decs = [_kids(d)[0] for d in _kids(node) if d.type == "decorator"]
                fn = _f(node, "definition") or node
                if (
                    not all(self.neutral(d, c[0], writes) for d in decs)
                    or fn.type != "function_definition"
                ):
                    return False
                ps = [p for p in _kids(_f(fn, "parameters")) if not p.type.endswith("_separator")]
                if name == "as_view" and any("default" in p.type for p in ps):
                    return False  # hands DRF a value that the route does not show
                params = [re.split("[:=]", flat(p))[0] for p in ps]
                if lazy(fn) or not self.hands_over(_kids(_f(fn, "body")), params, name, c):
                    return False
        return bool(bases) and not self.tampers(cls, (*_CHECKS, "dispatch", *_CHOOSERS, *_EARLY))

    @staticmethod
    def _super_calls(cls_name: str, name: str, node: Node) -> list[Node]:
        head = re.compile(rf"super\(({re.escape(cls_name)},(self|cls))?\)\.{name}$")
        return [n for n in _walk(node) if n.type == "call" and head.match(flat(_f(n, "function")))]

    def hands_over(self, todo: list[Node], params: list[str], name: str, cls: Cls) -> bool:
        """Whether the statements always call ``super().<name>()`` and pass its answer on."""
        fp, names = cls[0], {p.strip("*") for p in params}
        for i, s in enumerate(todo):
            if not self._super_calls(cls[1], name, s):
                early = any(n.type == "return_statement" for n in _walk(s))
                used = name == "as_view" and any(_txt(n) in names - {"cls"} for n in _walk(s))
                if early or used or _binds(s, names):
                    return False
                if name == "finalize_response" and not self.kept([s], params[2:3], fp):
                    return False
                continue
            if name in _ANSWERS and s.type in {"try_statement", "with_statement"}:
                inner, after = _kids(_f(s, "body")), todo[i + 1 :]
                for part in _kids(s):
                    if part.type in {"except_clause", "except_group_clause"}:
                        if not self._only_errors(part, fp):
                            return False
                    elif part.type == "finally_clause":
                        if any(n.type == "return_statement" for n in _walk(part)):
                            return False
                        after = _kids(_kids(part)[-1]) + after
                    elif part.type == "else_clause":
                        after = _kids(_kids(part)[-1]) + after
                    elif part.type == "with_clause" and _binds(part, names):
                        return False
                return self.hands_over([*inner, *after], params, name, cls)
            value = (_kids(s) or [None])[0]
            into = _f(value, "left") if value and value.type == "assignment" else None
            call = self._bare(_f(value, "right") if into else value, fp)
            if s.type not in {"expression_statement", "return_statement"} or not (
                call and self._super_calls(cls[1], name, call)[:1] == [call]
            ):
                return False  # under an ``if``, or in a ``try`` that may swallow the refusal
            given = [re.sub(r"^(\w+)=\1$", r"\1", flat(a)) for a in _kids(_f(call, "arguments"))]
            if given != params[1:] and name != "permission_denied":
                return False
            if name not in _ANSWERS:
                return True
            if s.type == "return_statement":  # a later one is reached when an ``except`` goes on
                return not any(
                    n.type == "return_statement" for t in todo[i + 1 :] for n in _walk(t)
                )
            return into is not None and self.kept(todo[i + 1 :], [_txt(into)], fp)
        return False

    def _bare(self, value: Node | None, fp: str) -> Node | None:
        """``x`` out of ``csrf_exempt(x)``."""
        while value and value.type == "call" and self.neutral(_f(value, "function") or value, fp):
            value = _kids(_f(value, "arguments"))[0]
        return value

    def _is_error(self, value: Node | None, fp: str) -> bool:
        """Whether an answer carries a 4xx or 5xx status, or comes from ``handle_exception()``."""
        if value is None or value.type != "call":
            return False
        if (head := flat(_f(value, "function"))) == "self.handle_exception":
            return True
        if not re.match(r"(rest_framework\.response|django\.http)\.", self.cls_named(head, fp)[1]):
            return False  # a project's own class may drop the status
        args = _kids(_f(value, "arguments"))
        return bool(_ERROR_ANSWER.match(flat(value))) or any(
            _ERROR_STATUS.match(flat(a)) for a in args
        )

    def _only_errors(self, clause: Node, fp: str) -> bool:
        """Whether an ``except`` clause answers with nothing but errors."""
        calls = [n for n in _walk(clause) if n.type == "call"]
        if not all(
            self._is_error(n, fp) for n in calls if _txt(_f(n, "function")).endswith("Response")
        ):
            return False
        body = _kids(clause)[-1]
        if not _kids(body) or _kids(body)[-1].type not in {"return_statement", "raise_statement"}:
            return False
        sets = [n for n in _walk(clause) if n.type == "assignment"]
        checked: set[str] = set()
        for r in (n for n in _walk(clause) if n.type == "return_statement"):
            value = (_kids(r) or [None])[0]
            if value and value.type == "identifier":
                name = _txt(value)
                bound = [n for n in sets if _txt(_f(n, "left")) == name]
                top_bound = any(
                    n.parent
                    and n.parent.type == "expression_statement"
                    and n.parent.parent == body
                    and n.end_byte < r.start_byte
                    for n in bound
                )
                if (
                    not bound
                    or not top_bound
                    or not all(self._is_error(_f(n, "right"), fp) for n in bound)
                ):
                    return False
                checked.add(name)
            elif not self._is_error(value, fp):
                return False
        for n in _walk(clause):
            up = n.parent
            if n.type != "identifier" or _txt(n) not in checked or up is None:
                continue
            if up.type == "assignment" and _f(up, "left") == n:
                continue
            lent = up.type == "argument_list" and up.parent
            if not (self.neutral(_f(lent, "function") or up, fp) if lent else self._only_read(n)):
                return False
        return True

    def kept(self, todo: list[Node], answer: list[str], fp: str) -> bool:
        """Whether the statements return DRF's answer, if any, with the status it came with."""
        for n in (n for s in todo for n in _walk(s)):
            up = n.parent
            if n.type == "return_statement":
                value = self._bare((_kids(n) or [None])[0], fp)
                if value is None or [_txt(value)] != answer:
                    return False
            if n.type != "identifier" or [_txt(n)] != answer or up is None:
                continue
            lent = up.type == "argument_list" and up.parent
            if not (self.neutral(_f(lent, "function") or up, fp) if lent else self._only_read(n)):
                return False
        return True

    @staticmethod
    def _only_read(n: Node) -> bool:
        """Whether the answer called ``n`` is only looked at here, or given an error status."""
        up = n.parent
        if up and up.type == "attribute" and _f(up, "object") == n:
            attr, setter = _txt(_f(up, "attribute")), up.parent
            while setter and setter.type in {
                "pattern_list",
                "tuple_pattern",
                "list_pattern",
                "list_splat_pattern",
                "as_pattern_target",
            }:
                setter = setter.parent
            if attr == "status_code" and setter and up in _targets(setter):
                return bool(_ERROR_STATUS.match(flat(setter)))
            return not (attr.startswith("__") or "initkwargs" in attr or attr == "cls")
        return up is not None and (
            up.type in {"attribute", "subscript", "return_statement", "comparison_operator"}
            or up.type in {"if_statement", "not_operator", "interpolation"}
            or (up.type == "keyword_argument" and _f(up, "name") == n)
        )

    def tampers(self, cls: Cls, names: tuple[str, ...], lends: bool = False) -> bool:
        """Whether code that runs before the check may change the caller or the view's rules.

        Follows ``self.<method>()`` and the project's own functions. ``lends`` accepts code that
        gives the request to a function that is not read.
        """
        order = [c for c in self.mro(cls) or [] if c[0]]

        def bodies(name: str) -> list[tuple[Cls, Node]]:
            defs = [(c, _f(s, "definition") or s) for c in order for s in self._body(c)]
            return [(c, d) for c, d in defs if _txt(_f(d, "name")) == name]

        todo: list[tuple[str, Node, bool]] = []
        for name in names:
            for c, d in bodies(name):
                parts = _kids(_f(d, "body"))
                if name in {"dispatch", "initial", "check_permissions"}:  # later code is too late
                    at = [bool(self._super_calls(c[1], name, s)) for s in parts]
                    if True in at:  # a ``try`` or ``with`` around the call is read as a whole
                        end = at.index(True)
                        parts = parts[
                            : end + (parts[end].type in {"try_statement", "with_statement"})
                        ]
                todo += [(c[0], s, name in _CHOOSERS) for s in parts]
        seen: set[tuple[str, int, bool]] = set()
        while todo:
            fp, node, chooses = todo.pop()
            if (fp, node.id, chooses) in seen:
                continue
            seen.add((fp, node.id, chooses))
            fn = node if node.type in {"function_definition", "class_definition"} else node.parent
            fn = fn.parent if fn and fn.type == "block" else fn
            given = [re.split("[:=]", flat(p))[0].lstrip("*") for p in _kids(_f(fn, "parameters"))]
            callers = _CALLERS | set(given if fn == node else given[:2])
            for n in _walk(fn or node):  # other names for the request
                if n.type == "assignment" and flat(_f(n, "right")) in callers:
                    callers.add(_txt(_f(n, "left")))
            for n in _walk(node):
                if self._changes_caller(n, chooses):
                    return True
                if n.type == "attribute" and re.match(
                    r"(self|cls)$|super\(", _txt(_f(n, "object"))
                ):
                    todo += [(c[0], d, chooses) for c, d in bodies(_txt(_f(n, "attribute")))]
                if n.type != "call" or re.match(
                    r"(self|cls)\.\w+$|super\(", head := flat(_f(n, "function"))
                ):
                    continue
                target = self.cls_named(head, fp)
                if target[0] and (d := self.definition(target)[0]):
                    todo.append((target[0], d, chooses))
                    continue
                sent = {  # ``[request]`` and ``request.__dict__`` count, ``request.path`` does not
                    flat(x).split(".__")[0]
                    for x in _walk(_f(n, "arguments") or n)
                    if x.type in {"identifier", "attribute"}
                    and not (x.parent and x.parent.type == "attribute")
                }
                if (
                    not lends
                    and sent & callers
                    and not HARMLESS.match(head if target[1] == "?" else target[1])
                ):
                    return True  # code that is not read gets the request
        return False

    def _body(self, cls: Cls) -> list[Node]:
        return _kids(_f(self.definition(cls)[0], "body"))

    @staticmethod
    def _changes_caller(n: Node, chooses: bool) -> bool:
        if n.type == "call":
            head = flat(_f(n, "function"))
            held = _CREDENTIAL_MAPS.search(head)
            return head.rpartition(".")[2] in _SIGN_INS or bool(held and held[3])
        for t in _targets(n):
            if t.type == "subscript" and _CREDENTIAL_MAPS.search(flat(_f(t, "value"))):
                return True
            obj, name = flat(_f(t, "object")), _txt(_f(t, "attribute"))
            value = _txt(_f(n, "right"))
            if name in HOOKS or name == "__class__" or (name in RULES and not chooses):
                return True
            if name in _REQUEST and value != name:
                return True
            if name in _IDENTITY and obj != "self" and value != "None":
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
        if any(_ODD.match(n.type) for n in _walk(_f(node, "body"))):
            return False
        exc = re.split("[:=]", flat((_kids(_f(node, "parameters")) or [None])[0]))[0]
        sets: dict[str, list[Node]] = {}
        for n in nodes:
            for t in _targets(n):
                sets.setdefault(flat(t), []).append(n)

        def is_answer(v: Node | None) -> bool:
            """Whether ``v`` is an error, DRF's own answer, or nothing, which DRF raises again."""
            if v is None or v.type != "call":
                return v is None or v.type == "none" or _txt(v) in held
            fn, first = flat(_f(v, "function")), _kids(_f(v, "arguments"))[:1]
            late = all(n.start_byte > v.start_byte for n in sets.get(exc, []))
            asks = late and fn not in sets and [flat(a) for a in first] == [exc]
            return self._is_error(v, cls[0]) or (
                asks and self.cls_named(fn, cls[0])[1] in _EXC_HANDLERS
            )

        def binds_answer(n: Node, name: str) -> bool:
            whole = n.type == "assignment" and flat(_f(n, "left")) == name
            return whole and is_answer(_f(n, "right"))

        held = {x for x in sets if x.isidentifier()}
        while bad := {x for x in held if not all(binds_answer(n, x) for n in sets[x])}:
            held -= bad
        for n in nodes:
            rule = [t for t in _targets(n) if re.search(r"\.(status_code|__\w+__)$", flat(t))]
            if rule and not _ERROR_STATUS.match(flat(n)):
                return False
            up = n.parent
            if n.type != "identifier" or _txt(n) not in held or up is None or self._only_read(n):
                continue
            if not (
                up.type == "assignment"
                and (
                    _f(up, "left") == n
                    or (_f(up, "right") == n and flat(_f(up, "left")) in held)
                )
            ):
                return False
        returns = [n for n in nodes if n.type == "return_statement"]
        return bool(returns) and all(is_answer((_kids(r) or [None])[0]) for r in returns)
