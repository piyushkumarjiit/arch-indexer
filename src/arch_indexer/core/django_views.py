"""Login mixins of Django class-based views, for a caller who is not signed in."""

from __future__ import annotations

import re
from collections.abc import Callable

from tree_sitter import Node

from arch_indexer.core.auth_resolver import (
    LIBRARY_LOGINS,
    GuardRef,
    PythonReader,
    ResolvedTarget,
    _Exit,
    _f,
    _kids,
    _txt,
    _walk,
    names_permission,
)
from arch_indexer.core.drf_views import Cls, DrfViews, flat

_AUTH = "django.contrib.auth.mixins."
_METHOD_DECORATOR = "django.utils.decorators.method_decorator"
_MIXINS = {"LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin"}
# Library bases that have no ``dispatch`` of their own, so the next class still gets its turn.
_NO_DISPATCH = re.compile(
    r"object$|django\.(views\.generic|contrib\.messages\.views)\.(\w+\.)?\w+Mixin$"
)
# What an argument of ``as_view()`` could replace.
_REPLACES = {"*", "dispatch", "handle_no_permission", "has_permission", "permission_required"}
_REPLACES |= {
    "setup",
    "get_permission_required",
    "test_func",
    "get_test_func",
    "raise_exception",
    "no_permissions_fail",
}
# Methods that could swap a class, a view or its ``dispatch`` behind the reader's back.
_SWAPS = (
    "as_view",
    "__getattribute__",
    "__setattr__",
    "__new__",
    "__init_subclass__",
    "request",
    "_adispatch",
    "view_is_async",
)
# Methods that Django runs before or inside the guards.
_EARLY = ("__init__", "setup", "dispatch", "test_func", "get_test_func", "has_permission")
_EARLY += ("get_permission_required", "handle_no_permission", "get_login_url")
_EARLY += ("get_redirect_field_name", "no_permissions_fail")
_GUARDED = ("setup", "dispatch", "handle_no_permission", "no_permissions_fail")
# Code that signs a stranger in, or changes a rule, before the guard is asked.
_TAMPERS = re.compile(
    r"\b(setattr|__dict__|__class__|vars)\b"
    r"|\.is_(active|staff|superuser|authenticated|anonymous)\s*=(?!=)"
    r"|\._?(cached_)?(user|wrapped)\s*=(?!=)(?!\s*(self\.)?request\.user\s*$)"
    r"|\bself\.request\s*=(?!=)(?!\s*request\s*$)"
    rf"|\bself\.({'|'.join(sorted(_REPLACES - {'*'}))})\s*=(?!=)",
    re.MULTILINE,
)


def class_logins(
    drf: DrfViews, cls: Cls, guards: Callable[[Cls, str], list[str]], given: set[str]
) -> list[str]:
    """The login mixins and decorators that a stranger meets before the view's own code."""
    return [
        sym
        for sym, _ in class_logins_with_evidence(
            drf, cls, lambda c, only: [(g, "") for g in guards(c, only)], given
        )
    ]


def class_logins_with_evidence(
    drf: DrfViews,
    cls: Cls,
    guards: Callable[[Cls, str], list[tuple[str, str]]],
    given: set[str],
) -> list[tuple[str, str]]:
    """Like :func:`class_logins`, returning ``(symbol, module_or_file:line)`` pairs."""
    out: list[tuple[str, str]] = []
    try:
        order, walk = drf.mro(cls), None
        if not order:
            order = _under_project_decorator(drf, cls)
            walk = [cls]  # what lies below the project's decorator may get another request
        if not order:
            return []
        own = [c for c in order if c[0]]
        if given & _REPLACES or any(drf.own(c, name) for c in own for name in _SWAPS):
            return []
        if any(b"globals()" in drf.texts.get(c[0], b"") for c in own):
            return []
        if not all(_passes_on(drf, own, name, True, set()) for name in _EARLY):
            return []
        for c in walk or order:
            short = c[1].rpartition(".")[2]
            if not c[0]:
                if c[1] in LIBRARY_LOGINS or c[1].startswith(_AUTH):
                    ok, ev = _refuses_with_evidence(drf, own, short)
                    if ok:
                        out.append((short, ev))
                elif not _NO_DISPATCH.match(c[1]):
                    break
                continue
            node = drf.own(c, "dispatch")
            if node is None:
                out += guards(c, "")
                continue
            decs = _kids(node)[:-1] if node.type == "decorated_definition" else []
            neutral = [_neutral_on_dispatch(drf, d, c[0]) for d in decs]
            if not all(neutral):  # what lies below the first one that is not may never be asked
                above = decs[: neutral.index(False) + 1]
                out += [g for d in above for g in guards(c, _wrapped_by(drf, d, c[0]))]
                break
            out += guards(c, "")
            if not _keeps(drf, c, "dispatch", node):
                break
            if short in _MIXINS:
                outs, ev = _runs_with_evidence(drf, c, "dispatch", node, False)
                if outs == ["refused_auth"]:
                    out.append((short, ev))
    except _Exit:
        pass  # what was found so far is asked first
    seen: dict[str, str] = {}
    for sym, ev in out:
        if sym not in seen:
            seen[sym] = ev
    return list(seen.items())


def _wrapped_by(drf: DrfViews, dec: Node, fp: str) -> str:
    """What stands in ``@method_decorator(...)``, without spaces, or ``"?"``."""
    call = _kids(dec)[0]
    lib = drf.cls_named(flat(_f(call, "function")), fp)[1] if call.type == "call" else ""
    args = _kids(_f(call, "arguments")) if lib == _METHOD_DECORATOR else []
    return re.sub(r"\s+", "", _txt(args[0])) if len(args) == 1 else "?"


def _neutral_on_dispatch(drf: DrfViews, dec: Node, fp: str) -> bool:
    """Whether a decorator on ``dispatch`` is Django's own and wrapped for use on a method."""
    call = _kids(dec)[0]
    lib = drf.cls_named(flat(_f(call, "function")), fp)[1] if call.type == "call" else ""
    return lib == _METHOD_DECORATOR and drf.neutral(call, fp)


def _under_project_decorator(drf: DrfViews, cls: Cls) -> list[Cls] | None:
    """The order of a class whose last decorator wraps its ``dispatch`` in the project's own code.

    ``method_decorator`` gives the class back, so all but the decorated method can be read.
    """
    node, decs = drf.definition(cls)
    last = decs[-1] if decs else None
    if last is None or last.type != "call" or drf.own(cls, "dispatch") is not None:
        return None
    lib = drf.cls_named(flat(_f(last, "function")), cls[0])[1]
    named = re.search(r"""\bname=(["'])dispatch\1""", flat(_f(last, "arguments")))
    arg_nodes = _kids(_f(last, "arguments"))
    dec_arg = next(
        (
            _f(a, "value")
            for a in arg_nodes
            if a.type == "keyword_argument" and _txt(_f(a, "name")) == "decorator"
        ),
        arg_nodes[0] if arg_nodes and arg_nodes[0].type != "keyword_argument" else None,
    )
    if (
        lib != _METHOD_DECORATOR
        or not named
        or dec_arg is None
        or dec_arg.type in {"list", "tuple"}
    ):
        return None
    drf.defined[cls] = node, decs[:-1]
    drf.mros.pop(cls, None)
    try:
        return drf.mro(cls)
    finally:
        drf.defined[cls], drf.mros[cls] = (node, decs), None


def _mixin_applied_at(drf: DrfViews, own: list[Cls], mixin: str) -> str:
    """Return ``module:line`` of the project class in ``own`` that inherits ``mixin``."""
    for c in own:
        node, _ = drf.definition(c)
        if node is None or node.type != "class_definition":
            continue
        supers = _f(node, "superclasses")
        if supers is not None and re.search(rf"\b{re.escape(mixin)}\b", _txt(supers)):
            return f"{c[0]}:{node.start_point[0] + 1}"
    if own:
        node, _ = drf.definition(own[0])
        if node is not None:
            return f"{own[0][0]}:{node.start_point[0] + 1}"
    return ""


def _refuses_with_evidence(drf: DrfViews, own: list[Cls], mixin: str) -> tuple[bool, str]:
    """Whether a library mixin refuses a stranger, and ``module:line`` of its proof."""

    def first(name: str) -> tuple[Cls, Node] | None:
        return next(((c, n) for c in own if (n := drf.own(c, name)) is not None), None)

    try:
        for name in ("handle_no_permission", "no_permissions_fail"):
            for c in own:
                if (n := drf.own(c, name)) is not None and not _keeps(drf, c, name, n):
                    return False, ""
        # In django-braces it may be a function that answers.
        if (hit := first("raise_exception")) and _txt(hit[1]) not in {"True", "False"}:
            return False, ""
        if mixin == "PermissionRequiredMixin":
            hit = first("permission_required")
            custom = first("has_permission") or first("get_permission_required")
            ok = hit is not None and not custom and names_permission(hit[1])
            return ok, (_mixin_applied_at(drf, own, mixin) if ok else "")
        if mixin == "UserPassesTestMixin":
            hit = first("test_func")
            if hit is None or first("get_test_func"):
                return False, ""
            outs, ev = _runs_with_evidence(drf, hit[0], "test_func", hit[1], False)
            if outs != ["refused_auth"]:
                return False, ""
            return True, (ev or _mixin_applied_at(drf, own, mixin))
    except _Exit:
        return False, ""
    if mixin == "LoginRequiredMixin":
        return True, _mixin_applied_at(drf, own, mixin)
    return False, ""


def _runs(drf: DrfViews, cls: Cls, name: str, node: Node, keeps: bool) -> list[str]:
    return _runs_with_evidence(drf, cls, name, node, keeps)[0]


def _runs_with_evidence(
    drf: DrfViews, cls: Cls, name: str, node: Node, keeps: bool
) -> tuple[list[str], str]:
    """Return ``(outcomes, refusal_at)`` for a method of the project's class."""
    if node.type != "function_definition" or _txt(node).startswith("async"):
        return ["unresolved"], ""
    options = {"node": node, "keeps": keeps}
    target = ResolvedTarget("method", None, cls[0], None, f"{cls[1]}.{name}", options)
    reader = PythonReader()
    reader.trees = drf.trees
    drf.ctx.refusals.clear()
    outs = reader.analyze_function(target, GuardRef(name, cls[0]), drf.ctx, 0)[0]
    ev = drf.ctx.refusals[0] if drf.ctx.refusals else ""
    return outs, ev


def _passes_on(drf: DrfViews, own: list[Cls], name: str, user: bool, seen: set[str]) -> bool:
    """Whether the methods called ``name`` give the request to ``super()`` and no project code.

    The view leads to the same request, so it may not be handed on either. The same holds for the
    methods they call. With ``user``, the user may not be handed on: code could give it rights.
    """
    seen.add(name)
    for cls in own:
        node = drf.own(cls, name)
        if node is None:
            continue
        node = _f(node, "definition") or node
        if node.type != "function_definition":
            if name in _EARLY:
                return False
            continue  # a plain value
        if _TAMPERS.search(_txt(node)):
            return False
        params = [
            _txt(p).split(":")[0].split("=")[0].strip()
            for p in _kids(_f(node, "parameters"))
            if _txt(p) != "/"
        ][1:]
        request = params[0] if params and name in {"setup", "dispatch"} else "request"
        kept = {"self", request, request.lstrip("*"), "self.request"}  # ``*args`` holds it too
        kept |= {f"{request}.user", "self.request.user"} if user else set()
        for n in _reached(node, request):
            if m := re.fullmatch(r"(self|super\((?:\w+,self)?\))\.(\w+)", flat(n)):
                if m[1] != "self" and m[2] in _GUARDED and not _answers(n, request, node):
                    return False
                if m[2] not in seen and not _passes_on(drf, own, m[2], user, seen):
                    return False
            if flat(n) in kept and not _harmless(drf, cls[0], n, request):
                return False
    return True


def _reached(method: Node, request: str) -> list[Node]:
    """The code of ``method`` that a stranger can reach.

    It ends at a plain ``if not request.user.is_authenticated: return ...``, which may read the
    user through a name set on the line above. What is returned there is judged by ``_keeps``.
    """
    found: list[Node] = []
    held: list[Node] = []  # ``user = request.user``: harmless if the check comes next
    users = {f"{request}.user", "self.request.user"}
    for s in _kids(_f(method, "body")):
        e = _kids(s)[0] if s.type == "expression_statement" and _kids(s) else s
        asked = {flat(_f(_kids(held[0])[0], "left"))} if held else users
        then = _kids(_f(s, "consequence"))
        if (
            s.type == "if_statement"
            and flat(_f(s, "condition")) in {f"not {u}.is_authenticated" for u in asked}
            and then
            and then[-1].type in {"return_statement", "raise_statement"}
        ):
            inside = [n for t in then for n in _walk(t)]
            uses_alias = bool(held) and any(
                n.type == "identifier" and _txt(n) in asked for n in inside
            )
            return found + (held if uses_alias else []) + inside
        found, held = found + held, []
        left = _f(e, "left")
        if left and left.type == "identifier" and flat(_f(e, "right")) in users:
            held = list(_walk(s))
        else:
            found += _walk(s)
    return found + held


def _answers(n: Node, request: str, method: Node) -> bool:
    """Whether ``super().dispatch`` gets the request, and its answer is returned as it is."""
    call = n.parent
    args = [flat(a) for a in _kids(_f(call, "arguments"))]
    up = call.parent if call else None
    if flat(n).endswith(".setup"):
        return args[:1] == [request]
    if up is None or up.type != "return_statement":
        return False
    while up and up.type not in {"function_definition", "try_statement", "with_statement"}:
        up = up.parent
    return up == method and (
        args[:1] == [request] or flat(n).endswith((".handle_no_permission", ".no_permissions_fail"))
    )


def _harmless(drf: DrfViews, fp: str, n: Node, request: str) -> bool:
    """Whether ``n``, a request, a view or a user, is only read or goes to Django's own code."""
    up = n.parent
    if up is None or up.type in {"attribute", "list_splat"}:
        return True
    if up.type == "comparison_operator":
        is_id = any(c.type in {"is", "is not"} for c in up.children)
        return is_id or flat(n) not in {"self", request, request.lstrip("*"), "self.request"}
    if up.type == "assignment":
        return flat(up) == f"self.request={request}"
    up = up.parent if up.type == "keyword_argument" else up
    call = up.parent if up and up.type == "argument_list" else None
    called = flat(_f(call, "function"))
    if called == "super" or re.fullmatch(rf"super\(.*\)\.({'|'.join(_GUARDED)})", called):
        return True  # the caller looks at these
    lib = drf.cls_named(called, fp)[1] if called else ""
    django = lib.startswith("django.") and not lib.startswith(
        ("django.contrib.auth.", "django.contrib.sessions.")
    )
    return bool(django or re.search(r"\.objects\.(get|filter|exclude)$", called))


def _keeps(drf: DrfViews, cls: Cls, name: str, node: Node) -> bool:
    """Whether an override only refuses, or hands on to ``super()`` the caller it was given."""
    if node.type == "decorated_definition":
        *decs, fn = _kids(node)
        for d in decs:
            on_dispatch = name != "dispatch" or _neutral_on_dispatch(drf, d, cls[0])
            if not on_dispatch or not drf.neutral(_kids(d)[0], cls[0]):
                return False
        node = _f(node, "definition") or fn
    return _runs(drf, cls, name, node, True) == ["continue"]
