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
    r"\b(globals|locals|vars|setattr|delattr|exec|eval|__dict__|__builtins__|builtins|modules)\b"
)

# ``X.permission_classes = ...`` and ``X.check_permissions = ...``, in any module.
_RN = "|".join(sorted(_RULE_NAMES))
PATCHES = re.compile(
    rf"(?:\bdel\b[^\n]*\b(\w+)\s*\.\s*(?:{_RN})\b"
    rf"|\b(\w+)\s*\.\s*(?:{_RN})\s*"
    rf"(?:(?:\[[^\]]*\]\s*)?(?:[-+*|&^/@%]|//|\*\*|<<|>>)?=(?!=)"
    rf"|\.\s*{MUTATORS.replace('(', '(?:', 1)}\b))".encode()
)


class Items(list[Val]):
    """A Python list or tuple, with what the reader asks of an ``obj`` value."""

    values = list.copy

    def __contains__(self, key: object) -> bool:
        if key == "...":
            return any(v.kind != "lit" for v in self)
        return any(v.kind == "lit" and str(v.data) == key for v in self)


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
        update = re.fullmatch(r"\w+\.__dict__\.update", flat(_f(call, "function")))
        return not update or bool({"", name} & {*given})
    fn: Node | None = up
    while fn and fn.type != "function_definition":
        fn = fn.parent
    return word != "locals" or fn is None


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
        self.assigned: dict[str, set[str]] = {}  # attributes that ``writes()`` saw a module change
        self.patched: set[str] = set()  # classes whose rules any module of the project changes
        self.usable: dict[Cls, bool] = {}
        self.defaults: dict[str, Items | None] = {}
        self.safe: bool | None = None
        self.pos = 0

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
            names = self.assigned.setdefault(fp, set())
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
                    names.add(name)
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

    def find(self, cls: Cls, name: str, start: int = 0) -> tuple[int, Cls, Node | None] | None:
        """The first class in MRO that has ``name``; no node means a library has it."""
        order = self.mro(cls)
        if order is None:
            raise unread()
        for i, c in enumerate(order[start:], start):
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
                if whose and whose.type == "call":
                    reads = _txt(_f(whose, "function")) == "isinstance"
                if not (reads or (whose and whose.type == "class_definition")):
                    return False
                hits = 0
            if hits and n.parent != tree:
                return False
            found += hits
        return found == bound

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
        special = re.search(r"\bdef __", _txt(self.definition(cls)[0]))
        return bool(special) or any(self.own(cls, name) for name in HOOKS - set(_CHOOSERS))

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
            self.defaults[key], before = None, self.pos
            found = [v for fp in self.settings for v in self._settings_values(fp, key)]
            if self.pos != before:
                found = []  # the value depends on a choice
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
