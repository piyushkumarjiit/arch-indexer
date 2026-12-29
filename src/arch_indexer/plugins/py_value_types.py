"""Strict declared value-type resolution and API surface hashing for Python."""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING, Any

from tree_sitter import Node

if TYPE_CHECKING:
    from arch_indexer.plugins.python_plugin import _Resolver

_PROPERTY_DECORATOR_RE = re.compile(r"^@(?:cached_|functools\.cached_)?property$")
_ORM_FK_RE = re.compile(r"^(?:models\.)?(?:ForeignKey|OneToOneField)$")
_OPTIONAL_RE = re.compile(r"^(?:typing\.)?Optional\[(.+)\]$")
_TUPLE_RE = re.compile(r"^(?:typing\.)?[Tt]uple\[([\w.]+),.*\]$")
_IDENT_DOTTED_RE = re.compile(r"^[\w.]+$")
_NARROW_CALLS = frozenset({"isinstance", "issubclass", "type"})
_TARGET_GROUPS = frozenset(
    {
        "tuple_pattern",
        "list_pattern",
        "pattern_list",
        "list_splat_pattern",
        "as_pattern_target",
        "expression_list",
        "tuple",
        "list",
        "parenthesized_expression",
    }
)
_ALLOWED_METHOD_DECOS = frozenset({"", "@staticmethod", "@classmethod"})


def _text(node: Node | None) -> str:
    if node is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _strip_ws(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _unquote(text: str) -> str:
    if len(text) >= 6 and (
        (text.startswith('"""') and text.endswith('"""'))
        or (text.startswith("'''") and text.endswith("'''"))
    ):
        return text[3:-3]
    if len(text) >= 2 and (
        (text.startswith('"') and text.endswith('"'))
        or (text.startswith("'") and text.endswith("'"))
    ):
        return text[1:-1]
    return text


def _collect_import_bindings(root: Node) -> set[str]:
    """Return local names bound to more than one distinct import target at module scope."""
    seen: dict[str, tuple[str, ...]] = {}
    conflicts: set[str] = set()

    def record(name: str, target: tuple[str, ...]) -> None:
        if not name or name in conflicts:
            return
        prev = seen.get(name)
        if prev is None:
            seen[name] = target
        elif prev != target:
            conflicts.add(name)

    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        if node.type in ("function_definition", "class_definition"):
            continue
        if node.type == "import_statement":
            for child in node.named_children:
                if child.type == "dotted_name":
                    head = _text(child).split(".", 1)[0]
                    record(head, ("import", head))
                elif child.type == "aliased_import":
                    orig = child.child_by_field_name("name")
                    alias = child.child_by_field_name("alias")
                    orig_name = _text(orig) if orig is not None else ""
                    if alias is not None:
                        record(_text(alias), ("import", orig_name))
                    elif orig_name:
                        head = orig_name.split(".", 1)[0]
                        record(head, ("import", head))
            continue
        if node.type == "import_from_statement":
            mod_node = node.child_by_field_name("module_name")
            mod_text = _text(mod_node) if mod_node is not None else ""
            for child in node.named_children:
                if child == mod_node:
                    continue
                if child.type == "dotted_name":
                    name = _text(child)
                    record(name, ("from", mod_text, name))
                elif child.type == "aliased_import":
                    orig = child.child_by_field_name("name")
                    alias = child.child_by_field_name("alias")
                    if alias is not None:
                        orig_name = _text(orig) if orig is not None else ""
                        record(_text(alias), ("from", mod_text, orig_name))
            continue
        stack.extend(node.named_children)
    return conflicts


def _collect_top_defs(root: Node) -> dict[str, list[Node | None]]:
    """Collect top-level class and function definitions (None sentinel for decorated defs)."""
    defs: dict[str, list[Node | None]] = {}
    for ch in root.children:
        if ch.type == "decorated_definition":
            defn = ch.child_by_field_name("definition")
            if defn is None:
                continue
            nm = _text(defn.child_by_field_name("name"))
            if not nm:
                continue
            if defn.type == "function_definition":
                defs.setdefault(nm, []).append(None)
            elif defn.type == "class_definition":
                defs.setdefault(nm, []).append(defn)
        elif ch.type in ("class_definition", "function_definition"):
            nm = _text(ch.child_by_field_name("name"))
            if nm:
                defs.setdefault(nm, []).append(ch)
        elif ch.type != "import_statement" and ch.type != "import_from_statement":
            for nm in _scope_bindings(ch):
                defs.setdefault(nm, []).append(None)
    return defs


def _target_nodes(node: Node | None) -> list[Node]:
    """Return the names and attributes a target binds, looking inside tuples and lists."""
    if node is None:
        return []
    if node.type in ("identifier", "attribute"):
        return [node]
    if node.type in _TARGET_GROUPS:
        return [t for child in node.named_children for t in _target_nodes(child)]
    return []


def _bound_targets(node: Node) -> list[Node]:
    """Return the targets bound by ``node`` itself: assignment, loop, ``as``, walrus or ``del``."""
    if node.type in ("assignment", "augmented_assignment", "for_statement"):
        return _target_nodes(node.child_by_field_name("left"))
    if node.type == "as_pattern":
        return _target_nodes(node.child_by_field_name("alias"))
    if node.type == "named_expression":
        return _target_nodes(node.child_by_field_name("name"))
    if node.type == "delete_statement":
        return [t for child in node.named_children for t in _target_nodes(child)]
    return []


def _scope_bindings(node: Node) -> list[str]:
    """Return names bound in the scope of ``node``, not entering functions or classes."""
    names: list[str] = []
    stack: list[Node] = [node]
    while stack:
        cur = stack.pop()
        if cur.type in ("function_definition", "class_definition"):
            names.append(_text(cur.child_by_field_name("name")))
            continue
        names += [_text(t) for t in _bound_targets(cur) if t.type == "identifier"]
        stack.extend(cur.named_children)
    return names


def _class_members(cls_node: Node) -> list[tuple[str, Node, str]]:
    """Extract direct method and assignment members of a class body."""
    body = cls_node.child_by_field_name("body")
    if body is None:
        return []
    out: list[tuple[str, Node, str]] = []
    for st in body.named_children:
        deco = ""
        if st.type == "decorated_definition":
            deco = " ".join(_text(x) for x in st.named_children if x.type == "decorator")
            st = st.child_by_field_name("definition")
            if st is None:
                continue
        if st.type == "expression_statement" and st.named_children:
            st = st.named_children[0]
        if st.type == "function_definition":
            nm = _text(st.child_by_field_name("name"))
            if nm:
                out.append((nm, st, deco))
        elif st.type == "assignment":
            nm = _text(st.child_by_field_name("left"))
            if nm:
                out.append((nm, st, ""))
    return out


def _collect_self_attr_sets(body: Node, attr: str) -> list[Node]:
    """Collect statements that bind ``attr`` on the instance (skipping nested classes)."""
    sets: list[Node] = []
    stack: list[tuple[Node, str]] = [(body, "self")]
    while stack:
        node, me = stack.pop()
        if node.type == "class_definition":
            continue
        if node.type == "function_definition" and node.parent is not None:
            holder = node.parent
            if holder.type == "decorated_definition" and holder.parent is not None:
                holder = holder.parent
            params = node.child_by_field_name("parameters")
            if holder == body and params is not None and params.named_children:
                first = params.named_children[0]
                me = _text(first if first.type == "identifier" else first.named_child(0))
        for target in _bound_targets(node):
            if (
                target.type == "attribute"
                and _strip_ws(_text(target)).lstrip("*") == f"{me}.{attr}"
            ):
                sets.append(node)
        stack.extend((child, me) for child in node.named_children)
    return sets


def _bound_below_class_level(body: Node, attr: str) -> bool:
    """Return True if a class body binds ``attr`` inside ``if``, ``try``, ``for`` or a tuple."""
    for st in body.named_children:
        if st.type in ("function_definition", "class_definition", "decorated_definition"):
            continue
        if st.type == "expression_statement" and st.named_children:
            left = st.named_children[0].child_by_field_name("left")
            if left is not None and left.type == "identifier":
                continue
        if attr in _scope_bindings(st):
            return True
    return False


def _param_names(fn_node: Node) -> set[str]:
    """Extract parameter names from a function_definition node."""
    names: set[str] = set()
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return names
    for prm in params.named_children:
        if prm.type == "identifier":
            names.add(_text(prm))
        elif prm.type in (
            "typed_parameter",
            "default_parameter",
            "typed_default_parameter",
            "list_splat_pattern",
            "dictionary_splat_pattern",
        ):
            nm = prm.child_by_field_name("name")
            if nm is None and prm.named_children:
                nm = prm.named_children[0]
            if nm is not None and nm.type == "identifier":
                names.add(_text(nm))
    return names


def _build_scope_info(scope_node: Node) -> dict[str, Any]:
    """Collect narrowing, setattr, attr reassignment, and name assignment counts in a scope."""
    narrowed: set[str] = set()
    setattr_objs: set[str] = set()
    assigned_attrs: set[str] = set()
    assigned_counts: dict[str, int] = {}
    params = _param_names(scope_node) if scope_node.type == "function_definition" else set()

    stack: list[tuple[Node, bool]] = [(scope_node, False)]
    while stack:
        node, in_nested = stack.pop()
        is_nested_def = node is not scope_node and node.type in (
            "function_definition",
            "class_definition",
        )
        if is_nested_def and not in_nested:
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                nm = _strip_ws(_text(name_node))
                if nm:
                    assigned_counts[nm] = assigned_counts.get(nm, 0) + 1
        if node.type == "call":
            fn = node.child_by_field_name("function")
            fn_name = _text(fn).strip()
            args_node = node.child_by_field_name("arguments")
            args = (
                [c for c in args_node.named_children if c.type != "comment"]
                if args_node is not None
                else []
            )
            if fn_name in _NARROW_CALLS and args:
                arg0 = args[0]
                if arg0.type == "named_expression":
                    nm = arg0.child_by_field_name("name")
                    if nm is not None:
                        narrowed.add(_strip_ws(_text(nm)))
                else:
                    narrowed.add(_strip_ws(_text(arg0)))
            elif fn_name == "setattr" and args:
                setattr_objs.add(_strip_ws(_text(args[0])))
        elif node.type == "match_statement":
            for subject in node.children_by_field_name("subject"):
                narrowed.add(_strip_ws(_text(subject)))
        for target in _bound_targets(node):
            name = _strip_ws(_text(target)).lstrip("*")
            if target.type == "attribute":
                assigned_attrs.add(name)
            else:
                assigned_counts[name] = assigned_counts.get(name, 0) + 1

        child_nested = in_nested or is_nested_def
        stack.extend((c, child_nested) for c in node.named_children)

    return {
        "narrowed": narrowed,
        "setattr_objs": setattr_objs,
        "assigned_attrs": assigned_attrs,
        "assigned_counts": assigned_counts,
        "params": params,
    }


class PyValueTypes:
    """Per-unit strict declared-type resolver for Python call and binding sites."""

    def __init__(
        self,
        resolver: _Resolver,
        known_fqnames: set[str],
        parsed_by_path: dict[str, tuple[str, bytes, Node]],
    ) -> None:
        self.resolver = resolver
        self.known_fqnames = known_fqnames
        self.parsed_by_path = parsed_by_path
        self._mod_defs: dict[str, dict[str, list[Node | None]]] = {}
        self._mod_imports: dict[str, set[str]] = {}
        self._ret_cache: dict[tuple[str, str], str | None] = {}
        self._attr_cache: dict[tuple[str, str], str | None] = {}
        self._attr_active: set[tuple[str, str]] = set()
        self._scope_cache: dict[tuple[str, int], dict[str, Any]] = {}
        self._fn_spans_cache: dict[str, list[tuple[int, int, Node]]] = {}

    def _load_module(self, module_name: str) -> Node | None:
        rel_path = self.resolver.paths.get(module_name)
        if not rel_path:
            return None
        if rel_path in self.parsed_by_path:
            return self.parsed_by_path[rel_path][2]
        full = self.resolver.repo_root / rel_path
        try:
            data = full.read_bytes()
        except OSError:
            return None
        return self.resolver.parser.parse(data).root_node

    def _ensure_module(self, module_name: str) -> None:
        if module_name in self._mod_defs:
            return
        root = self._load_module(module_name)
        if root is None:
            self._mod_defs[module_name] = {}
            self._mod_imports[module_name] = set()
            return
        self._mod_defs[module_name] = _collect_top_defs(root)
        self._mod_imports[module_name] = _collect_import_bindings(root)

    def _class_node(self, fqname: str) -> tuple[str, Node | None]:
        mod_name, _, local_name = fqname.rpartition(".")
        if not mod_name or not local_name:
            return mod_name, None
        self._ensure_module(mod_name)
        ds = self._mod_defs.get(mod_name, {}).get(local_name, [])
        return (mod_name, ds[0]) if len(ds) == 1 else (mod_name, None)

    def strict_ann(self, module: str, node: Node | None, inner: str = "") -> str | None:
        """Return class fqname if ``node`` names exactly one class (or ``X | None``)."""
        if node is None:
            return None
        if node.type == "type" and node.named_children:
            node = node.named_children[0]
        tx = _text(node).strip()
        if node.type == "string":
            tx = _unquote(tx).strip()
        parts = [q.strip() for q in tx.split("|")]
        parts = [q for q in parts if q != "None"]
        if len(parts) != 1:
            return None
        tx = parts[0]
        opt_m = _OPTIONAL_RE.fullmatch(tx)
        if opt_m:
            tx = opt_m.group(1).strip()
        if inner == "tuple":
            tup_m = _TUPLE_RE.fullmatch(tx)
            if not tup_m:
                return None
            tx = tup_m.group(1)
        if not _IDENT_DOTTED_RE.fullmatch(tx):
            return None
        self._ensure_module(module)
        head = tx.split(".", 1)[0]
        if head in self._mod_imports.get(module, ()):
            return None
        fq = self.resolver.fqname(self.resolver.resolve(module, tx), "")
        if not fq or not self.resolver.is_class(fq):
            return None
        _, cls_node = self._class_node(fq)
        return fq if cls_node is not None and cls_node.type == "class_definition" else None

    def ret_ann(self, fqname: str, inner: str = "") -> str | None:
        """Return strict declared return class fqname for a function or method."""
        key = (fqname, inner)
        if key in self._ret_cache:
            return self._ret_cache[key]
        res = self._compute_ret_ann(fqname, inner)
        self._ret_cache[key] = res
        return res

    def _compute_ret_ann(self, fqname: str, inner: str) -> str | None:
        mod_name, defn = self._class_node(fqname)
        if defn is None or defn.type != "function_definition":
            cls_fq, _, meth = fqname.rpartition(".")
            mod_name, cls_node = self._class_node(cls_fq)
            if cls_node is None or cls_node.type != "class_definition":
                return None
            hits = [m for m in _class_members(cls_node) if m[0] == meth]
            if (
                len(hits) != 1
                or hits[0][1].type != "function_definition"
                or hits[0][2] not in _ALLOWED_METHOD_DECOS
            ):
                return None
            defn = hits[0][1]
        if any(c.type == "async" for c in defn.children):
            return None
        return self.strict_ann(mod_name, defn.child_by_field_name("return_type"), inner)

    def attr_type(self, cls_fq: str, attr: str, depth: int = 0) -> str | None:
        """Return strict declared class fqname for ``cls_fq.attr``."""
        if depth > 5:
            return None
        key = (cls_fq, attr)
        if key in self._attr_cache:
            return self._attr_cache[key]
        if key in self._attr_active:
            return None
        self._attr_active.add(key)
        try:
            res = self._compute_attr_type(cls_fq, attr, depth)
        finally:
            self._attr_active.discard(key)
        self._attr_cache[key] = res
        return res

    def _compute_attr_type(self, cls_fq: str, attr: str, depth: int) -> str | None:
        mod_name, cls_node = self._class_node(cls_fq)
        if cls_node is None or cls_node.type != "class_definition":
            return None
        body = cls_node.child_by_field_name("body")
        if body is None:
            return None

        sets = _collect_self_attr_sets(body, attr)
        members = _class_members(cls_node)
        hits = [m for m in members if m[0] == attr]
        if len(hits) > 1 or _bound_below_class_level(body, attr):
            return None
        if hits:
            if sets:
                return None
            _, node, deco = hits[0]
            if node.type == "function_definition":
                if _PROPERTY_DECORATOR_RE.fullmatch(deco):
                    return self.strict_ann(mod_name, node.child_by_field_name("return_type"))
                return None
            type_node = node.child_by_field_name("type")
            if type_node is not None:
                return self.strict_ann(mod_name, type_node)
            rhs = node.child_by_field_name("right")
            if rhs is not None and rhs.type == "call":
                fn_node = rhs.child_by_field_name("function")
                if fn_node is not None and _ORM_FK_RE.fullmatch(_text(fn_node).strip()):
                    args_node = rhs.child_by_field_name("arguments")
                    args = (
                        [c for c in args_node.named_children if c.type != "comment"]
                        if args_node is not None
                        else []
                    )
                    if args and args[0].type in ("identifier", "string"):
                        return self.strict_ann(mod_name, args[0])
            return None

        inits = [m[1] for m in members if m[0] == "__init__" and m[1].type == "function_definition"]
        if sets and len(inits) != 1:
            return None
        if len(inits) == 1:
            init_fn = inits[0]
            inside = init_fn.child_by_field_name("body")
            if (
                len(sets) == 1
                and sets[0].type == "assignment"
                and _strip_ws(_text(sets[0].child_by_field_name("left"))) == f"self.{attr}"
                and inside is not None
                and inside.start_byte <= sets[0].start_byte < inside.end_byte
            ):
                set_type = sets[0].child_by_field_name("type")
                if set_type is not None:
                    return self.strict_ann(mod_name, set_type)
                rhs = sets[0].child_by_field_name("right")
                if rhs is not None and rhs.type == "identifier":
                    rhs_name = _text(rhs)
                    if _build_scope_info(init_fn)["assigned_counts"].get(rhs_name):
                        return None
                    params = init_fn.child_by_field_name("parameters")
                    for prm in params.named_children if params is not None else ():
                        if prm.type in ("typed_parameter", "typed_default_parameter"):
                            pnm = prm.child_by_field_name("name") or (
                                prm.named_children[0] if prm.named_children else None
                            )
                            if pnm is not None and _text(pnm) == rhs_name:
                                return self.strict_ann(mod_name, prm.child_by_field_name("type"))
                return None
            if sets:
                return None

        # All parents that have the attribute must agree: which one wins depends on the full
        # method resolution order, and a parent whose type is unknown may be the winner.
        found: str | None = None
        for base_fq in self.resolver.class_bases(cls_fq):
            if not self.resolver.is_class(base_fq):
                return found
            got = self.attr_type(base_fq, attr, depth + 1)
            if got is None and self._may_have_attr(base_fq, attr, depth + 1):
                return None
            if got is not None and found not in (None, got):
                return None
            found = found or got
        return found

    def _may_have_attr(self, cls_fq: str, attr: str, depth: int) -> bool:
        """Return True if a class or any of its parents may bind ``attr``."""
        _, cls_node = self._class_node(cls_fq)
        body = cls_node.child_by_field_name("body") if cls_node is not None else None
        if body is None or depth > 8:
            return True
        return (
            any(m[0] == attr for m in _class_members(cls_node))
            or bool(_collect_self_attr_sets(body, attr))
            or _bound_below_class_level(body, attr)
            or any(
                not self.resolver.is_class(b) or self._may_have_attr(b, attr, depth + 1)
                for b in self.resolver.class_bases(cls_fq)
            )
        )

    def _enclosing_scope(self, rel_path: str, root: Node, at_byte: int) -> Node:
        spans = self._fn_spans_cache.get(rel_path)
        if spans is None:
            spans = []
            stack: list[Node] = [root]
            while stack:
                node = stack.pop()
                if node.type == "function_definition":
                    spans.append((node.start_byte, node.end_byte, node))
                stack.extend(node.named_children)
            spans.sort(key=lambda item: item[1] - item[0])
            self._fn_spans_cache[rel_path] = spans
        for start_b, end_b, fn_node in spans:
            if start_b <= at_byte < end_b:
                return fn_node
        return root

    def _scope_info(self, rel_path: str, root: Node, at_byte: int) -> dict[str, Any]:
        scope = self._enclosing_scope(rel_path, root, at_byte)
        key = (rel_path, scope.id)
        info = self._scope_cache.get(key)
        if info is None:
            info = _build_scope_info(scope)
            self._scope_cache[key] = info
        return info

    def is_changed(self, rel_path: str, root: Node, text: str, at_byte: int) -> bool:
        """Return True if ``text`` or any prefix is narrowed, monkeypatched, or reassigned."""
        clean = _strip_ws(text)
        if not clean:
            return False
        info = self._scope_info(rel_path, root, at_byte)
        parts = clean.split(".")
        for i in range(1, len(parts) + 1):
            prefix = ".".join(parts[:i])
            if prefix in info["narrowed"] or prefix in info["setattr_objs"]:
                return True
            if i > 1 and prefix in info["assigned_attrs"]:
                return True
        head = parts[0]
        if head in info["params"] and info["assigned_counts"].get(head, 0) > 0:
            return True
        return bool(head not in info["params"] and info["assigned_counts"].get(head, 0) > 1)

    def resolve_receiver(
        self,
        rel_path: str,
        root: Node,
        recv_text: str,
        scopes: tuple[str, ...],
        class_fq: str | None,
        var_scope: Any,
        at_byte: int,
        *,
        lookup_var_class_fn: Any,
        resolve_symbol_fn: Any,
        is_known_class_fn: Any,
    ) -> str | None:
        """Resolve a dotted receiver class via strict declared types or Django manager."""
        clean = _strip_ws(recv_text)
        if not _IDENT_DOTTED_RE.fullmatch(clean) or "." not in clean:
            return None
        if self.is_changed(rel_path, root, clean, at_byte):
            return None
        parts = clean.split(".")
        cur = lookup_var_class_fn(parts[0], var_scope, class_fq, at_byte)
        shadow = var_scope is not None and var_scope.lookup(parts[0], at_byte)[0]
        if cur is None and not shadow and len(parts) == 2:
            cls_cand = resolve_symbol_fn(parts[0], scopes, default="")
            if cls_cand and is_known_class_fn(cls_cand):
                return self.resolver.resolve_class_attr_class(
                    cls_cand, parts[1], self.known_fqnames
                )
        for attr in parts[1:]:
            if cur is None:
                return None
            cur = self.attr_type(cur, attr)
        return cur

    def resolve_call_return(
        self,
        right: Node | None,
        scopes: tuple[str, ...],
        class_fq: str | None,
        var_scope: Any,
        *,
        resolve_call_target_fn: Any,
        inner: str = "",
    ) -> str | None:
        """Resolve the strict declared return class of a call expression."""
        if right is None or right.type != "call":
            return None
        fn = right.child_by_field_name("function")
        if fn is None or fn.type not in ("identifier", "attribute"):
            return None
        target_fq = resolve_call_target_fn(
            _text(fn).strip(), scopes, class_fq, var_scope, right.start_byte
        )
        return self.ret_ann(target_fq, inner)


def _hash_class_surface(cls_node: Node, out: list[str]) -> None:
    """Append a class's bases, member annotations, ForeignKeys, and __init__/self.x surface."""
    out.append(f"C:{_text(cls_node.child_by_field_name('name'))}")
    bases = cls_node.child_by_field_name("superclasses")
    if bases is not None:
        out.append(f"B:{_strip_ws(_text(bases))}")
    body = cls_node.child_by_field_name("body")
    if body is None:
        return
    for st in body.named_children:
        decos: list[str] = []
        node = st
        if st.type == "decorated_definition":
            decos = [_strip_ws(_text(c)) for c in st.named_children if c.type == "decorator"]
            node = st.child_by_field_name("definition")
            if node is None:
                continue
        if node.type == "expression_statement" and node.named_children:
            node = node.named_children[0]
        if node.type not in ("assignment", "function_definition", "class_definition"):
            out.append(f"CB:{','.join(sorted(_scope_bindings(node)))}")
        if node.type == "assignment":
            left = _strip_ws(_text(node.child_by_field_name("left")))
            ann = _strip_ws(_text(node.child_by_field_name("type")))
            rhs = node.child_by_field_name("right")
            rhs_sig = ""
            if rhs is not None and rhs.type == "call":
                fn = rhs.child_by_field_name("function")
                if fn is not None and _ORM_FK_RE.fullmatch(_text(fn).strip()):
                    rhs_sig = _strip_ws(_text(rhs))
                elif fn is not None:
                    rhs_sig = f"call:{_strip_ws(_text(fn))}"
            out.append(f"A:{left}:{ann}:{rhs_sig}")
        elif node.type == "function_definition":
            is_async = "async" if any(c.type == "async" for c in node.children) else ""
            mname = _text(node.child_by_field_name("name"))
            params = _strip_ws(_text(node.child_by_field_name("parameters")))
            ret = _strip_ws(_text(node.child_by_field_name("return_type")))
            out.append(f"M:{','.join(decos)}:{is_async}:{mname}:{params}:{ret}")
            fn_body = node.child_by_field_name("body")
            if fn_body is not None:
                _hash_method_self_sets(fn_body, is_init=(mname == "__init__"), out=out)


def _hash_method_self_sets(body: Node, *, is_init: bool, out: list[str]) -> None:
    """Append ``self.<attr>`` assignments; include RHS/type for ``__init__``."""
    stack: list[Node] = [body]
    sets: list[str] = []
    while stack:
        node = stack.pop()
        if node.type == "class_definition":
            continue
        for target in _bound_targets(node):
            name = _strip_ws(_text(target)).lstrip("*")
            if target.type == "attribute" and name.count(".") == 1:
                if is_init and node.type == "assignment":
                    ann = _strip_ws(_text(node.child_by_field_name("type")))
                    left = _strip_ws(_text(node.child_by_field_name("left")))
                    rhs = _strip_ws(_text(node.child_by_field_name("right")))
                    sets.append(f"IS:{left}:{ann}:{rhs}")
                else:
                    sets.append(f"MS:{node.type}:{name}")
            elif is_init and target.type == "identifier":
                sets.append(f"IL:{name}")
        stack.extend(node.named_children)
    if sets:
        out.extend(sorted(sets))


def py_api_signature_hash(root_node: Node) -> str:
    """Return a SHA-256 hex digest of a Python file's cross-file type surface."""
    out: list[str] = []
    for ch in root_node.children:
        if ch.type in ("import_statement", "import_from_statement"):
            out.append(f"I:{_strip_ws(_text(ch))}")
            continue
        if ch.type in ("if_statement", "try_statement", "with_statement", "for_statement"):
            out.append(f"TB:{','.join(sorted(_scope_bindings(ch)))}")
            stack = [ch]
            while stack:
                n = stack.pop()
                if n.type in ("import_statement", "import_from_statement"):
                    out.append(f"CI:{_strip_ws(_text(n))}")
                elif n.type not in ("function_definition", "class_definition"):
                    stack.extend(n.named_children)
            continue
        decos: list[str] = []
        node = ch
        if ch.type == "decorated_definition":
            decos = [_strip_ws(_text(c)) for c in ch.named_children if c.type == "decorator"]
            node = ch.child_by_field_name("definition")
            if node is None:
                continue
        if node.type == "expression_statement" and node.named_children:
            node = node.named_children[0]
        if node.type == "class_definition":
            if decos:
                out.append(f"CD:{','.join(decos)}")
            _hash_class_surface(node, out)
        elif node.type == "function_definition":
            is_async = "async" if any(c.type == "async" for c in node.children) else ""
            fname = _text(node.child_by_field_name("name"))
            params = _strip_ws(_text(node.child_by_field_name("parameters")))
            ret = _strip_ws(_text(node.child_by_field_name("return_type")))
            out.append(f"F:{','.join(decos)}:{is_async}:{fname}:{params}:{ret}")
        elif node.type == "assignment":
            left = _strip_ws(_text(node.child_by_field_name("left")))
            ann = _strip_ws(_text(node.child_by_field_name("type")))
            rhs = node.child_by_field_name("right")
            if left == "__all__":
                out.append(f"ALL:{_strip_ws(_text(rhs))}")
            else:
                rhs_sig = (
                    _strip_ws(_text(rhs.child_by_field_name("function")))
                    if rhs is not None and rhs.type == "call"
                    else ""
                )
                out.append(f"G:{left}:{ann}:{rhs_sig}")
        elif node.type == "type_alias_statement":
            out.append(f"TA:{_strip_ws(_text(node))}")
    payload = "\n".join(out).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()
