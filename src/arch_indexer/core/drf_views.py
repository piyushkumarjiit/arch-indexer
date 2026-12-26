"""How Django REST Framework views are put together: classes, overrides and settings.

``DrfViews`` decides whether DRF's own permission check is certain to run, with the rules that
the view's source shows, before anything else can answer. When in doubt it says no.
"""

from __future__ import annotations

import ast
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
# Library bases that leave a view's login rules alone.
_NEUTRAL = re.compile(
    r"(rest_framework\.(mixins|viewsets\.ViewSetMixin)|django|django_filters|typing|abc|object)(\.|$)"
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

# ``X.permission_classes = ...`` and ``X.check_permissions = ...``, in any module.
PATCHES = re.compile(
    rf"\b(\w+)\s*\.\s*(?:{'|'.join(sorted(_RULE_NAMES))})\s*"
    rf"(?:(?:\[[^\]]*\]\s*)?=(?!=)|\+=|\.\s*{MUTATORS.replace('(', '(?:', 1)}\b)".encode()
)

# Arguments of ``as_view()`` that change the rules of one route.
GIVEN = re.compile(rf"\*|\b({'|'.join(sorted(HOOKS | RULES))})\s*=")


class Items(list[Val]):
    """A Python list or tuple."""


def unread() -> _Exit:
    return _Exit("unresolved", UNDEF)


def flat(n: Node | None) -> str:
    return re.sub(r"\s+", "", _txt(n))


def _str_key(n: Node | None) -> str | None:
    """Decode a plain Python string literal node, rejecting interpolations and non-strings."""
    if n is None or n.type != "string" or any(c.type == "interpolation" for c in n.children):
        return None
    try:
        val = ast.literal_eval((n.text or b"").decode("utf-8", "replace"))
    except (SyntaxError, ValueError):
        return None
    return val if isinstance(val, str) else None


def _imported_names(n: Node) -> set[str]:
    """Local names bound by an ``import`` or ``from ... import ...`` statement."""
    if n.type == "import_statement":
        out: set[str] = set()
        for c in n.children:
            if c.type == "dotted_name":
                out.add(_txt(c).split(".", 1)[0])
            elif c.type == "aliased_import":
                if a := _f(c, "alias") or _f(c, "name"):
                    out.add(_txt(a).split(".", 1)[0])
        return out
    if n.type == "import_from_statement":
        mod = _f(n, "module_name")
        out = set()
        for c in n.children:
            if c.type == "dotted_name" and c != mod:
                out.add(_txt(c))
            elif c.type == "aliased_import":
                if a := _f(c, "alias") or _f(c, "name"):
                    out.add(_txt(a))
        return out
    return set()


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
                    if name in RULES and (inside or not own) or name in _RULE_NAMES and up is None:
                        whose = _txt(_f(t, "object"))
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
            if node is None or node.type != "class_definition" or decs:
                return None
            if self.writes(cls[0]) & {"*", cls[1]}:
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
        node, _ = self.definition(cls)
        found: list[Node | None] = []
        bound: set[str] = set()
        for s in _kids(_f(node, "body")):
            e = _kids(s)[0] if s.type == "expression_statement" else s
            fn = _f(s, "definition") or s
            if any(n.type == "wildcard_import" for n in _walk(e)):
                raise unread()
            bound |= {
                *(
                    _txt(_f(n, "name"))
                    for n in _walk(e)
                    if n.type in {"class_definition", "function_definition"}
                ),
                *(_txt(t) for n in _walk(e) for t in _targets(n)),
                *(name for n in _walk(e) for name in _imported_names(n)),
            }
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

    def is_usable(self, cls: Cls) -> bool:
        """Whether nothing but DRF itself runs up to its permission check, and answers a refusal."""
        if cls not in self.usable:
            order = self.mro(cls) or []
            known = any(VIEW_BASES.match(c[1]) for c in order if not c[0])
            for c in order:
                if c[0]:
                    known = known and not any(self.own(c, name) for name in HOOKS)
                else:
                    known = known and bool(VIEW_BASES.match(c[1]) or _NEUTRAL.match(c[1]))
            self.usable[cls] = known
        return self.usable[cls]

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
                top = (
                    up.parent is not None
                    and up.parent.type == "expression_statement"
                    and up.parent.parent == self.trees[fp]
                )
                out.append(self._from_dict(fp, _f(up, "right"), key) if top else None)
            elif kind == "attribute" and re.search(r"\.get$", _txt(up)):
                arg = (_kids(_f(up.parent, "arguments")) or [None])[0]
                if (k := _str_key(arg)) is None or k == key:
                    out.append(None)
            elif kind == "subscript":
                k = _str_key(_kids(up)[-1])
                user = up.parent
                if k is None:
                    out.append(None)
                elif k != key or (user is not None and user.type == "comparison_operator"):
                    continue
                elif user is not None and user.type == "assignment" and _f(user, "left") == up:
                    top = (
                        user.parent is not None
                        and user.parent.type == "expression_statement"
                        and user.parent.parent == self.trees[fp]
                    )
                    out.append(self._classes(fp, _f(user, "right")) if top else None)
                else:
                    out.append(None)
            else:
                out.append(None)
        return out

    def _from_dict(self, fp: str, node: Node | None, key: str) -> Items | None:
        pairs = _kids(node)
        if node is None or node.type != "dictionary" or any(p.type != "pair" for p in pairs):
            return None
        keys = [_str_key(_f(p, "key")) for p in pairs]
        if any(k is None for k in keys):
            return None
        if vals := [_f(p, "value") for p, k in zip(pairs, keys) if k == key]:
            return self._classes(fp, vals[-1])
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
            readable = all(
                None not in self._settings_values(fp, k)
                for fp in self.settings
                for k in ("UNAUTHENTICATED_USER", "UNAUTHENTICATED_TOKEN", "EXCEPTION_HANDLER")
            )
            self.safe = readable and not strange and "EXCEPTION_HANDLER" not in text
        return self.safe
