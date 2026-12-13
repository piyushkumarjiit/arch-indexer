# SPDX-License-Identifier: FSL-1.1-ALv2
"""Pure-AST Django ORM manager and QuerySet receiver typing."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from tree_sitter import Node

_DJANGO_MODEL_BASES: frozenset[str] = frozenset(
    {
        "django.db.models.Model",
        "django.db.models.base.Model",
        "django.contrib.gis.db.models.Model",
    }
)

_DJANGO_MANAGER_BASES: frozenset[str] = frozenset(
    {
        "django.db.models.Manager",
        "django.db.models.manager.Manager",
        "django.db.models.manager.BaseManager",
        "django.contrib.auth.base_user.BaseUserManager",
        "django.contrib.auth.models.BaseUserManager",
        "django.contrib.auth.models.UserManager",
    }
)

SINGLE_OBJECT_METHODS: frozenset[str] = frozenset(
    {"get", "first", "last", "create", "earliest", "latest"}
)

TUPLE_OBJECT_METHODS: frozenset[str] = frozenset({"get_or_create", "update_or_create"})

QUERYSET_METHODS: frozenset[str] = frozenset(
    {
        "all",
        "filter",
        "exclude",
        "order_by",
        "distinct",
        "select_related",
        "prefetch_related",
        "select_for_update",
        "only",
        "defer",
        "annotate",
        "alias",
        "using",
        "none",
        "reverse",
        "union",
        "intersection",
        "difference",
    }
)

SHORTCUT_SINGLE_FNS: frozenset[str] = frozenset({"django.shortcuts.get_object_or_404"})
SHORTCUT_LIST_FNS: frozenset[str] = frozenset({"django.shortcuts.get_list_or_404"})

_MAX_BASE_DEPTH = 6
_MAX_CHAIN_DEPTH = 12


@dataclass(frozen=True, slots=True)
class OrmBinding:
    """Result of typing a Django ORM expression on a variable assignment or loop."""

    kind: Literal["instance", "queryset", "tuple0"]
    model_fq: str


def _node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace").strip()


def _unwrap_await(node: Node | None) -> Node | None:
    while node is not None and node.type == "await" and node.named_children:
        node = node.named_children[0]
    return node


def _is_zero_subscript(node: Node, source_bytes: bytes) -> bool:
    sub = node.child_by_field_name("subscript")
    if sub is None:
        return False
    return sub.type == "integer" and _node_text(sub, source_bytes) == "0"


def _first_positional_arg(call_node: Node) -> Node | None:
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return None
    for child in args.named_children:
        if child.type in ("keyword_argument", "list_splat", "dictionary_splat", "comment"):
            continue
        return child
    return None


def _inherits_from(
    class_fq: str,
    class_bases_fn: Callable[[str], list[str]],
    is_target_base: Callable[[str], bool],
) -> bool:
    if not class_fq:
        return False
    visited: set[str] = {class_fq}
    queue: list[str] = list(class_bases_fn(class_fq))
    for _ in range(_MAX_BASE_DEPTH):
        if not queue:
            break
        next_queue: list[str] = []
        for base_fq in queue:
            if not base_fq:
                continue
            if is_target_base(base_fq):
                return True
            if base_fq in visited:
                continue
            visited.add(base_fq)
            next_queue.extend(class_bases_fn(base_fq))
        queue = next_queue
    return False


def is_django_model(class_fq: str, class_bases_fn: Callable[[str], list[str]]) -> bool:
    """Return True when ``class_fq`` inherits from a Django ``Model`` base class."""
    return _inherits_from(
        class_fq,
        class_bases_fn,
        lambda b: b in _DJANGO_MODEL_BASES or (b.endswith(".models.Model") and "django" in b),
    )


def is_django_manager(class_fq: str, class_bases_fn: Callable[[str], list[str]]) -> bool:
    """Return True when ``class_fq`` inherits from a Django manager base class."""
    return _inherits_from(class_fq, class_bases_fn, _DJANGO_MANAGER_BASES.__contains__)


def _is_queryset_annotation(raw_ret: tuple[bool, str] | None) -> bool:
    if raw_ret is None or raw_ret[0]:
        return False
    return raw_ret[1].rsplit(".", 1)[-1] == "QuerySet"


def resolve_django_orm_rhs(
    rhs_node: Node | None,
    source_bytes: bytes,
    *,
    resolve_symbol_fn: Callable[[str], str],
    is_known_class_fn: Callable[[str], bool],
    class_bases_fn: Callable[[str], list[str]],
    resolve_manager_class_fn: Callable[[str, str], str | None],
    resolve_class_member_fn: Callable[[str, str], str | None],
    resolve_return_type_fn: Callable[[str], tuple[bool, str] | None],
    raw_return_type_fn: Callable[[str], tuple[bool, str] | None],
    lookup_queryset_fn: Callable[[str], str | None],
    resolve_external_symbol_fn: Callable[[str], str] | None = None,
    max_depth: int = _MAX_CHAIN_DEPTH,
) -> OrmBinding | None:
    """Resolve a Django ORM manager/QuerySet/shortcut RHS expression to an ``OrmBinding``."""

    def _eval_manager_base(node: Node) -> tuple[str, str | None] | None:
        if node.type != "attribute":
            return None
        obj_n = node.child_by_field_name("object")
        attr_n = node.child_by_field_name("attribute")
        if obj_n is None or attr_n is None:
            return None
        obj_fq = resolve_symbol_fn(_node_text(obj_n, source_bytes))
        if not obj_fq or not is_known_class_fn(obj_fq):
            return None
        if not is_django_model(obj_fq, class_bases_fn):
            return None
        attr = _node_text(attr_n, source_bytes)
        mgr_cls = resolve_manager_class_fn(obj_fq, attr)
        if mgr_cls is not None and not is_django_manager(mgr_cls, class_bases_fn):
            mgr_cls = None
        if attr == "objects" or mgr_cls is not None:
            return obj_fq, mgr_cls
        return None

    def _eval_shortcut_model(arg_node: Node | None, depth: int) -> str | None:
        arg_node = _unwrap_await(arg_node)
        if arg_node is None or depth > max_depth:
            return None
        if arg_node.type in ("identifier", "attribute"):
            cand_fq = resolve_symbol_fn(_node_text(arg_node, source_bytes))
            if cand_fq and is_known_class_fn(cand_fq) and is_django_model(cand_fq, class_bases_fn):
                return cand_fq
        mgr_base = _eval_manager_base(arg_node)
        if mgr_base is not None:
            return mgr_base[0]
        inner = _eval_expr(arg_node, depth + 1)
        if inner is not None and inner.kind == "queryset":
            return inner.model_fq
        return None

    def _step(
        state: tuple[Literal["manager", "queryset", "instance", "tuple0"], str, str | None],
        method: str,
    ) -> tuple[Literal["manager", "queryset", "instance", "tuple0"], str, str | None] | None:
        kind, model_fq, mgr_cls = state
        if kind not in ("manager", "queryset"):
            return None
        if method in QUERYSET_METHODS:
            return ("queryset", model_fq, None)
        if method in SINGLE_OBJECT_METHODS:
            return ("instance", model_fq, None)
        if method in TUPLE_OBJECT_METHODS:
            return ("tuple0", model_fq, None)
        if kind == "manager" and mgr_cls is not None:
            member_fq = resolve_class_member_fn(mgr_cls, method)
            if not member_fq:
                return None
            ret = resolve_return_type_fn(member_fq)
            if ret is not None and not ret[0] and is_known_class_fn(ret[1]):
                return ("instance", ret[1], None)
            if _is_queryset_annotation(raw_return_type_fn(member_fq)):
                return ("queryset", model_fq, None)
        return None

    def _eval_expr(node: Node | None, depth: int) -> OrmBinding | None:
        node = _unwrap_await(node)
        if node is None or depth > max_depth:
            return None
        if node.type == "subscript":
            if not _is_zero_subscript(node, source_bytes):
                return None
            inner = _eval_expr(node.child_by_field_name("value"), depth + 1)
            if inner is not None and inner.kind == "tuple0":
                return OrmBinding(kind="instance", model_fq=inner.model_fq)
            return None
        if node.type == "identifier":
            qs_model = lookup_queryset_fn(_node_text(node, source_bytes))
            if qs_model is not None:
                return OrmBinding(kind="queryset", model_fq=qs_model)
            return None
        if node.type != "call":
            return None

        fn_n = node.child_by_field_name("function")
        if fn_n is not None and fn_n.type in ("identifier", "attribute"):
            fn_text = _node_text(fn_n, source_bytes)
            fn_fq = (
                resolve_external_symbol_fn(fn_text)
                if resolve_external_symbol_fn is not None
                else resolve_symbol_fn(fn_text)
            )
            if fn_fq in SHORTCUT_SINGLE_FNS:
                model_fq = _eval_shortcut_model(_first_positional_arg(node), depth + 1)
                return OrmBinding(kind="instance", model_fq=model_fq) if model_fq else None
            if fn_fq in SHORTCUT_LIST_FNS:
                model_fq = _eval_shortcut_model(_first_positional_arg(node), depth + 1)
                return OrmBinding(kind="queryset", model_fq=model_fq) if model_fq else None

        steps: list[str] = []
        curr: Node | None = node
        while curr is not None and curr.type == "call" and len(steps) < max_depth:
            call_fn = curr.child_by_field_name("function")
            if call_fn is None or call_fn.type != "attribute":
                break
            obj_n = call_fn.child_by_field_name("object")
            attr_n = call_fn.child_by_field_name("attribute")
            if obj_n is None or attr_n is None:
                break
            steps.append(_node_text(attr_n, source_bytes))
            curr = _unwrap_await(obj_n)
        if not steps or curr is None:
            return None
        steps.reverse()

        state: tuple[Literal["manager", "queryset", "instance", "tuple0"], str, str | None] | None
        state = None
        mgr_base = _eval_manager_base(curr)
        if mgr_base is not None:
            state = ("manager", mgr_base[0], mgr_base[1])
        elif curr.type == "identifier":
            qs_model = lookup_queryset_fn(_node_text(curr, source_bytes))
            if qs_model is not None:
                state = ("queryset", qs_model, None)
        elif curr.type == "call":
            inner = _eval_expr(curr, depth + 1)
            if inner is not None and inner.kind == "queryset":
                state = ("queryset", inner.model_fq, None)

        if state is None:
            return None
        for method in steps:
            state = _step(state, method)
            if state is None:
                return None
        if state[0] in ("instance", "queryset", "tuple0"):
            return OrmBinding(kind=state[0], model_fq=state[1])
        return None

    return _eval_expr(rhs_node, 0)
