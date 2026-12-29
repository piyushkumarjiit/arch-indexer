"""Declared value-type resolution for TypeScript method calls (R1-R6)."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable
from typing import Any

from tree_sitter import Node

_FN_TYPES = (
    "function_declaration",
    "method_definition",
    "arrow_function",
    "function_expression",
    "generator_function_declaration",
    "generator_function",
)
_CLS_TYPES = ("class_declaration", "abstract_class_declaration")
_WRAP_TYPES = ("parenthesized_expression", "non_null_expression", "satisfies_expression")
_UTIL_TYPES = frozenset({"Readonly", "Partial", "Required", "NonNullable"})
_UNKNOWN = object()


def _tx(node: Node | None) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _named_children(node: Node) -> list[Node]:
    return [c for c in node.named_children if c.type != "comment"]


def _pick_names(node: Node | None) -> frozenset[str] | None:
    """Return literal property names from the second type arg of Pick<T, K>, or None."""
    if node is None:
        return None
    if node.type == "parenthesized_type":
        children = _named_children(node)
        return _pick_names(children[0]) if len(children) == 1 else None
    if node.type == "union_type":
        names: set[str] = set()
        for child in _named_children(node):
            sub = _pick_names(child)
            if sub is None:
                return None
            names |= sub
        return frozenset(names) if names else None
    if node.type == "literal_type":
        children = _named_children(node)
        if len(children) == 1 and children[0].type == "string":
            raw = _tx(children[0])
            if len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
                return frozenset({raw[1:-1]})
    return None


def _param_type(target_rel: str, fn_node: Node, idx: int) -> tuple[str, str, Node] | None:
    ps = fn_node.child_by_field_name("parameters")
    if ps is None:
        return None
    pl = [p for p in _named_children(ps) if _tx(p.child_by_field_name("pattern")) != "this"]
    if idx >= len(pl):
        return None
    pat = pl[idx].child_by_field_name("pattern")
    if pat is not None and pat.type == "rest_pattern":
        return None
    ty = pl[idx].child_by_field_name("type")
    return ("type", target_rel, ty) if ty is not None else None


def _collect_pattern_names(pat: Node | None, decl: Node, out: dict[str, list[Node]]) -> None:
    """Collect identifier names bound or assigned by a destructuring/identifier pattern."""
    if pat is None:
        return
    if pat.type in ("identifier", "shorthand_property_identifier_pattern"):
        out.setdefault(_tx(pat), []).append(decl)
        return
    for child in pat.named_children:
        if child.type == "pair_pattern":
            _collect_pattern_names(child.child_by_field_name("value"), decl, out)
        elif child.type in ("object_assignment_pattern", "assignment_pattern"):
            _collect_pattern_names(child.child_by_field_name("left"), decl, out)
        else:
            _collect_pattern_names(child, decl, out)


def _collect_assigned(root: Node) -> dict[str, list[int]]:
    got: dict[str, list[int]] = {}
    stack = [root]
    while stack:
        n = stack.pop()
        stack.extend(n.named_children)
        if n.type in ("assignment_expression", "augmented_assignment_expression"):
            acc: dict[str, list[Node]] = {}
            _collect_pattern_names(n.child_by_field_name("left"), n, acc)
            for nm in acc:
                got.setdefault(nm, []).append(n.start_byte)
    return got


class TsValueTypes:
    """Resolve TypeScript method call targets from declared types within a single unit."""

    def __init__(
        self,
        load: Callable[[str], tuple[bytes, Node] | None],
        resolve_import: Callable[[str, str], tuple[bool, str, str]],
        barrel_target: Callable[[str, str | None], tuple[str, str | None]],
        module_of: Callable[[str], str],
        known_fqnames: set[str],
        import_specifiers: Callable[[Node, bytes], tuple[list[Node], str]],
        scope_names: Callable[[Node, bytes], frozenset[str]],
    ) -> None:
        self._load = load
        self._resolve_import = resolve_import
        self._barrel_target = barrel_target
        self._module_of = module_of
        self._known_fqnames = known_fqnames
        self._import_specifiers = import_specifiers
        self._scope_names = scope_names
        self._tops: dict[str, dict[str, Any]] = {}
        self._imps: dict[str, dict[str, tuple[str, str | None]]] = {}
        self._scopes: dict[tuple[str, int], frozenset[str]] = {}
        self._cache: dict[tuple[str, int], Any] = {}
        self._active: set[tuple[str, int]] = set()
        self._ret_cache: dict[tuple[str, int], tuple[Any, ...] | None] = {}
        self._ret_active: set[tuple[str, int]] = set()
        self._last_parts: set[str] | None = None
        self._instanceof_cache: dict[tuple[str, int], set[str]] = {}
        self._assigned: dict[str, dict[str, list[int]]] = {}

    def _top(self, rel: str) -> dict[str, Any]:
        if rel in self._tops:
            return self._tops[rel]
        top: dict[str, Any] = {"type": {}, "val": {}, "default": None}
        self._tops[rel] = top
        imps: dict[str, tuple[str, str | None]] = {}
        self._imps[rel] = imps
        got = self._load(rel)
        if got is None:
            return top
        src, root = got
        for child in root.children:
            if child.type == "import_statement":
                q = child.child_by_field_name("source")
                if q is None:
                    continue
                spec = _tx(q).strip("'\"`")
                specs, ns = self._import_specifiers(child, src)
                if ns:
                    imps[ns] = (spec, "*")
                for sp in specs:
                    nm = sp.child_by_field_name("name")
                    al = sp.child_by_field_name("alias") or nm or sp
                    sym = _tx(nm) if nm is not None else None
                    imps[_tx(al)] = (spec, None if sym == "default" else sym)
                continue
            decl = child
            if child.type == "export_statement":
                decl = child.child_by_field_name("declaration")
                if any(x.type == "default" for x in child.children):
                    top["default"] = decl or child.child_by_field_name("value")
            if decl is None:
                continue
            if decl.type == "ambient_declaration" and decl.named_children:
                decl = decl.named_children[0]
            if decl.type in ("lexical_declaration", "variable_declaration"):
                for v in decl.named_children:
                    if v.type == "variable_declarator":
                        _collect_pattern_names(v.child_by_field_name("name"), v, top["val"])
                continue
            nm = decl.child_by_field_name("name")
            if nm is None:
                continue
            if decl.type in _CLS_TYPES + (
                "interface_declaration",
                "type_alias_declaration",
                "enum_declaration",
            ):
                top["type"].setdefault(_tx(nm), []).append(decl)
            if decl.type in _CLS_TYPES + (
                "function_declaration",
                "generator_function_declaration",
                "function_signature",
                "enum_declaration",
            ):
                top["val"].setdefault(_tx(nm), []).append(decl)
        return top

    def _exported(self, rel: str, name: str, ns: str, depth: int = 0) -> tuple[str, Node] | None:
        if depth > 6:
            return None
        top = self._top(rel)
        decls = top[ns].get(name)
        if decls:
            return (rel, decls[0]) if len(decls) == 1 else None
        imp = self._imps[rel].get(name)
        if imp is None or imp[1] == "*":
            return None
        ok, target, _ = self._resolve_import(imp[0], os.path.dirname(rel))
        if not ok:
            return None
        target, sym = self._barrel_target(target, imp[1])
        if sym is None:
            default_node = self._top(target)["default"]
            if default_node is None:
                return None
            if default_node.type == "identifier":
                return self._exported(target, _tx(default_node), ns, depth + 1)
            return (target, default_node)
        return self._exported(target, sym, ns, depth + 1)

    def _type_name(self, rel: str, node: Node) -> tuple[str, Node] | None:
        name = _tx(node)
        cur = node.parent
        while cur is not None:
            tp = cur.child_by_field_name("type_parameters")
            if tp is not None and any(
                _tx(p.child_by_field_name("name")) == name for p in tp.named_children
            ):
                return None
            if cur.type == "statement_block":
                for child in cur.named_children:
                    if (
                        child.type
                        in _CLS_TYPES + ("interface_declaration", "type_alias_declaration")
                        and _tx(child.child_by_field_name("name")) == name
                    ):
                        return None
            cur = cur.parent
        return self._exported(rel, name, "type")

    def _shape(self, rel: str, node: Node | None, depth: int = 0) -> tuple[Any, ...] | None:
        if node is None or depth > 8:
            return None
        kind = node.type
        if kind in ("type_annotation", "parenthesized_type", "readonly_type"):
            children = _named_children(node)
            return self._shape(rel, children[0], depth + 1) if len(children) == 1 else None
        if kind == "union_type":
            parts: list[Node] = []
            stack = [node]
            while stack:
                cur = stack.pop()
                for child in _named_children(cur):
                    if child.type == "union_type":
                        stack.append(child)
                    elif _tx(child) not in ("null", "undefined"):
                        parts.append(child)
            return self._shape(rel, parts[0], depth + 1) if len(parts) == 1 else None
        if kind == "function_type":
            return ("fn", rel, node)
        if kind == "object_type":
            return ("decl", rel, node)
        if kind in ("type_identifier", "generic_type"):
            nm = node if kind == "type_identifier" else node.child_by_field_name("name")
            if nm is None or nm.type != "type_identifier":
                return None
            hit = self._type_name(rel, nm)
            if hit is None:
                if (
                    kind == "generic_type"
                    and _tx(nm) not in self._top(rel)["type"]
                    and _tx(nm) not in self._imps[rel]
                ):
                    args_node = node.child_by_field_name("type_arguments")
                    args = _named_children(args_node) if args_node is not None else []
                    tname = _tx(nm)
                    if tname == "Promise" and len(args) == 1:
                        return ("promise", ("type", rel, args[0]))
                    if tname in _UTIL_TYPES and args:
                        return self._shape(rel, args[0], depth + 1)
                    if tname == "Pick" and len(args) == 2:
                        names = _pick_names(args[1])
                        base = self._shape(rel, args[0], depth + 1)
                        if names and base is not None:
                            return ("pick", base, names)
                return None
            target_rel, decl = hit
            if decl.type == "type_alias_declaration":
                return self._shape(target_rel, decl.child_by_field_name("value"), depth + 1)
            if decl.type == "enum_declaration":
                return None
            return ("decl", target_rel, decl)
        return None

    def _norm(self, val: tuple[Any, ...] | None) -> tuple[Any, ...] | None:
        if val is None:
            return None
        if val[0] == "type":
            return self._shape(val[1], val[2])
        return val

    def _member(self, val: tuple[Any, ...] | None, name: str) -> Any:
        got = self._member_lookup(val, name, 0)
        if got is _UNKNOWN:
            return None
        inner = got[1] if got is not None and got[0] == "promise" else got
        if inner is None or inner[0] != "this":
            return got
        # A static field is set once, on the class that declares it; others follow the receiver.
        own = ("static", inner[1], inner[2]) if inner[3] else val
        return own if inner is got else ("promise", own)

    def _member_lookup(self, val: tuple[Any, ...] | None, name: str, depth: int) -> Any:
        val = self._norm(val)
        if val is not None and val[0] == "pick":
            if name not in val[2]:
                return None
            return self._member_lookup(val[1], name, depth)
        if val is None or depth > 6 or val[0] not in ("decl", "static", "this"):
            return _UNKNOWN
        static = val[3] if val[0] == "this" else val[0] == "static"
        _, rel, decl = val[:3]
        body = decl if decl.type == "object_type" else decl.child_by_field_name("body")
        if body is None:
            return _UNKNOWN
        hits: list[Node] = []
        for member in body.named_children:
            if member.type not in (
                "method_definition",
                "method_signature",
                "abstract_method_signature",
                "public_field_definition",
                "property_signature",
            ):
                continue
            member_name = _tx(member.child_by_field_name("name"))
            if member_name == "constructor" and not static:
                params = member.child_by_field_name("parameters")
                for param in params.named_children if params is not None else ():
                    if (
                        any(
                            c.type in ("accessibility_modifier", "readonly", "override_modifier")
                            for c in param.children
                        )
                        and _tx(param.child_by_field_name("pattern")) == name
                    ):
                        hits.append(param)
            elif any(c.type == "static" for c in member.children) != static:
                continue
            elif member_name == name:
                hits.append(member)
        if hits:
            first = hits[0]
            getter = any(c.type == "get" for c in first.children)
            if (
                first.type in ("method_definition", "method_signature", "abstract_method_signature")
                and not getter
                and not any(c.type == "set" for c in first.children)
            ):
                nm = decl.child_by_field_name("name")
                fq = f"{self._module_of(rel)}.{_tx(nm)}.{name}" if nm is not None else None
                return ("method", rel, first if len(hits) == 1 else None, fq, val)
            if getter:
                rt = first.child_by_field_name("return_type")
                return ("type", rel, rt) if rt is not None else _UNKNOWN
            if len(hits) != 1:
                return _UNKNOWN
            ty = first.child_by_field_name("type")
            if ty is not None:
                return ("type", rel, ty)
            val_node = first.child_by_field_name("value")
            if val_node is not None and any(c.type == "readonly" for c in first.children):
                res = self._expr(rel, val_node)
                return res if res is not None else _UNKNOWN
            return _UNKNOWN
        bases = self._bases(rel, decl)
        if any(base_rel is None or base_decl is None for base_rel, base_decl in bases):
            return _UNKNOWN
        matches: list[tuple[Any, ...]] = []
        for base_rel, base_decl in bases:
            base_val = (
                base_decl
                if base_rel == "__pick__"
                else ("static" if static else "decl", base_rel, base_decl)
            )
            got = self._member_lookup(base_val, name, depth + 1)
            if got is _UNKNOWN:
                return _UNKNOWN
            if got is not None:
                matches.append((*got[:4], val) if got[0] == "method" else got)
        if not matches:
            return None
        first_match = matches[0]
        return first_match if all(m == first_match for m in matches[1:]) else _UNKNOWN

    def _bases(self, rel: str, decl: Node) -> list[tuple[str | None, Node | None]]:
        out: list[tuple[str | None, Node | None]] = []
        for child in decl.named_children:
            if child.type == "class_heritage":
                for clause in child.named_children:
                    if clause.type == "extends_clause":
                        val = clause.child_by_field_name("value")
                        hit = (
                            self._exported(rel, _tx(val), "val")
                            if val is not None and val.type == "identifier"
                            else None
                        )
                        out.append(hit if hit and hit[1].type in _CLS_TYPES else (None, None))
            elif child.type == "extends_type_clause":
                entries = _named_children(child)
                for entry in entries:
                    sh = self._shape(rel, entry)
                    if sh and sh[0] == "decl":
                        out.append((sh[1], sh[2]))
                    elif len(entries) == 1 and sh and sh[0] == "pick":
                        out.append(("__pick__", sh))
                    else:
                        out.append((None, None))
        return out

    def _expr(self, rel: str, node: Node | None) -> tuple[Any, ...] | None:
        if node is None:
            return None
        key = (rel, node.id)
        if key in self._cache:
            return self._cache[key]
        if key in self._active or len(self._active) > 40:
            return None
        self._active.add(key)
        try:
            val = self._expr_uncached(rel, node)
        finally:
            self._active.discard(key)
        self._cache[key] = val
        return val

    def _expr_uncached(self, rel: str, node: Node) -> tuple[Any, ...] | None:
        kind = node.type
        if kind in _WRAP_TYPES:
            children = _named_children(node)
            return self._expr(rel, children[0]) if children else None
        if kind == "this":
            return self._this(rel, node)
        if kind == "await_expression":
            children = _named_children(node)
            if not children:
                return None
            sh = self._norm(self._expr(rel, children[0]))
            return sh[1] if sh is not None and sh[0] == "promise" else sh
        if kind == "new_expression":
            ctor = node.child_by_field_name("constructor")
            if ctor is None or ctor.type != "identifier":
                return None
            val = self._ident(rel, ctor)
            return ("decl", val[1], val[2]) if val and val[0] == "static" else None
        if kind == "identifier":
            return self._ident(rel, node)
        if kind == "member_expression":
            obj = self._expr(rel, node.child_by_field_name("object"))
            return (
                self._member(obj, _tx(node.child_by_field_name("property")))
                if obj is not None
                else None
            )
        if kind == "call_expression":
            val = self._expr(rel, node.child_by_field_name("function"))
            return self._result(val)
        if kind in ("arrow_function", "function_expression"):
            return ("func", rel, node)
        if kind == "ternary_expression":
            cons = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            sides = [
                s for s in (cons, alt) if s is not None and _tx(s) not in ("null", "undefined")
            ]
            return self._expr(rel, sides[0]) if len(sides) == 1 else None
        return None

    def _same(self, a: tuple[Any, ...] | None, b: tuple[Any, ...] | None) -> bool:
        if a is None or b is None or a[0] != b[0]:
            return False
        if a[0] in ("decl", "static"):
            return a[1] == b[1] and a[2].id == b[2].id
        if a[0] == "this":
            return a[1] == b[1] and a[2].id == b[2].id and a[3] == b[3]
        if a[0] == "pick":
            return a[2] == b[2] and self._same(a[1], b[1])
        return False

    def _inferred_return(self, rel: str, fn: Node) -> tuple[Any, ...] | None:
        key = (rel, fn.id)
        if key in self._ret_cache:
            return self._ret_cache[key]
        if key in self._ret_active or len(self._ret_active) >= 8:
            return None
        body = fn.child_by_field_name("body")
        if (
            body is None
            or fn.type.startswith("generator")
            or any(c.type == "*" for c in fn.children)
        ):
            return None
        rets: list[Node] = []
        if body.type != "statement_block":
            rets = [body]
        else:
            stack = [body]
            while stack:
                cur = stack.pop()
                if cur.type == "return_statement":
                    kids = _named_children(cur)
                    if not kids:
                        self._ret_cache[key] = None
                        return None
                    rets.append(kids[0])
                elif cur.type not in _FN_TYPES and cur.type not in _CLS_TYPES:
                    stack.extend(cur.named_children)
        self._ret_active.add(key)
        res: tuple[Any, ...] | None = None
        try:
            is_async = any(c.type == "async" for c in fn.children)
            vs: list[tuple[Any, ...] | None] = []
            for ret in rets:
                if _tx(ret) in ("undefined", "null"):
                    continue
                q = self._norm(self._expr(rel, ret))
                if q is not None and q[0] == "promise" and is_async:
                    q = self._norm(q[1])
                vs.append(q)
            if vs and all(x is not None for x in vs) and all(self._same(vs[0], x) for x in vs[1:]):
                res = ("promise", vs[0]) if is_async else vs[0]
        finally:
            self._ret_active.discard(key)
        self._ret_cache[key] = res
        return res

    def _result(self, val: tuple[Any, ...] | None) -> tuple[Any, ...] | None:
        val = val if val is None or val[0] in ("method", "func") else self._norm(val)
        if val is None:
            return None
        if val[0] == "fn":
            return ("type", val[1], val[2].child_by_field_name("return_type"))
        if val[0] not in ("method", "func") or val[2] is None:
            return None
        rel, fn = val[1], val[2]
        rt = fn.child_by_field_name("return_type")
        if rt is not None and rt.type == "type_annotation":
            children = _named_children(rt)
            if not children:
                return None
            if children[0].type == "this_type":
                return val[4] if val[0] == "method" else None
            return ("type", rel, rt)
        if rt is not None:
            return None
        res = self._inferred_return(rel, fn)
        if res is not None and res[0] == "this":
            return val[4] if val[0] == "method" else None
        if res is not None and res[0] == "promise" and res[1][0] == "this":
            return ("promise", val[4]) if val[0] == "method" else None
        return res

    def _this(self, rel: str, node: Node) -> tuple[Any, ...] | None:
        cur = node.parent
        while cur is not None:
            if cur.type in (
                "function_declaration",
                "function_expression",
                "generator_function_declaration",
                "generator_function",
            ):
                return None
            if cur.type in ("method_definition", "public_field_definition", "class_static_block"):
                body = cur.parent
                if body is None or body.type != "class_body":
                    return None
                static = cur.type == "class_static_block" or any(
                    c.type == "static" for c in cur.children
                )
                return ("this", rel, body.parent, static)
            cur = cur.parent
        return None

    def _ident(self, rel: str, node: Node) -> tuple[Any, ...] | None:
        name = _tx(node)
        cur = node.parent
        got = self._load(rel)
        if got is None:
            return None
        src = got[0]
        while cur is not None and cur.type != "program":
            sk = (rel, cur.id)
            names = self._scopes.get(sk)
            if names is None:
                names = self._scopes[sk] = self._scope_names(cur, src)
            if name in names:
                return self._bound(rel, cur, name)
            cur = cur.parent
        hit = self._exported(rel, name, "val")
        if hit is None:
            return None
        return self._decl_value(hit[0], hit[1], name)

    def _decl_value(self, rel: str, decl: Node, name: str) -> tuple[Any, ...] | None:
        if decl.type in _CLS_TYPES:
            return ("static", rel, decl)
        if decl.type in ("function_declaration", "function_signature"):
            return ("func", rel, decl)
        if decl.type == "variable_declarator":
            pat = decl.child_by_field_name("name")
            ty = decl.child_by_field_name("type")
            val = decl.child_by_field_name("value")
            if pat is None or pat.type != "identifier":
                return None
            if ty is not None:
                # The compiler keeps the declared type of a variable after an assignment.
                return ("type", rel, ty)
            if self._is_reassigned(rel, decl, name):
                return None
            if val is None:
                return None
            if val.type in ("arrow_function", "function_expression"):
                return ("func", rel, val)
            return self._expr(rel, val)
        return None

    def _is_reassigned(self, rel: str, decl: Node, name: str) -> bool:
        if decl.parent is None:
            return True
        if decl.parent.type == "lexical_declaration" and decl.parent.children[0].type == "const":
            return False
        scope: Node | None = decl.parent.parent
        if decl.parent.type == "variable_declaration":
            while scope is not None and scope.type not in _FN_TYPES + (
                "program",
                "class_static_block",
            ):
                scope = scope.parent
        else:
            while scope is not None and scope.type in (
                "export_statement",
                "switch_case",
                "switch_default",
            ):
                scope = scope.parent
        if scope is None:
            return True
        if rel not in self._assigned:
            loaded = self._load(rel)
            if loaded is None:
                return True
            self._assigned[rel] = _collect_assigned(loaded[1])
        return any(
            scope.start_byte <= byte_pos < scope.end_byte
            for byte_pos in self._assigned[rel].get(name, ())
        )

    def _bound(self, rel: str, scope: Node, name: str) -> tuple[Any, ...] | None:
        if scope.type in _FN_TYPES:
            ps = scope.child_by_field_name("parameters")
            one = scope.child_by_field_name("parameter")
            plist = (
                [p for p in ps.named_children if p.type != "comment"]
                if ps is not None
                else ([one] if one is not None else [])
            )
            plist = [p for p in plist if _tx(p.child_by_field_name("pattern")) != "this"]
            for i, p in enumerate(plist):
                pat = p.child_by_field_name("pattern") or p
                ty = p.child_by_field_name("type")
                acc: dict[str, list[Node]] = {}
                _collect_pattern_names(pat, p, acc)
                if name not in acc:
                    continue
                if pat.type != "identifier":
                    return None
                if ty is not None:
                    return ("type", rel, ty)
                if p.child_by_field_name("value") is not None:
                    return None
                return self._context_param(rel, scope, i)
            return None
        if scope.type == "for_in_statement":
            return None
        kids = (
            scope.named_children
            if scope.type != "switch_body"
            else [x for c in scope.named_children for x in c.named_children]
        )
        if scope.type == "for_statement":
            init = scope.child_by_field_name("initializer")
            kids = [init] if init is not None else []
        decls: list[Node] = []
        for child in kids:
            if child.type in ("lexical_declaration", "variable_declaration"):
                for decl in child.named_children:
                    if decl.type == "variable_declarator":
                        acc = {}
                        _collect_pattern_names(decl.child_by_field_name("name"), decl, acc)
                        if name in acc:
                            decls.append(decl)
            elif (
                child.type in _FN_TYPES + _CLS_TYPES
                and _tx(child.child_by_field_name("name")) == name
            ):
                decls.append(child)
        if len(decls) != 1 or decls[0].type in _CLS_TYPES:
            return None
        return self._decl_value(rel, decls[0], name)

    def _context_param(self, rel: str, fn: Node, param_idx: int) -> tuple[Any, ...] | None:
        args = fn.parent
        if (
            args is None
            or args.type != "arguments"
            or args.parent is None
            or args.parent.type != "call_expression"
        ):
            return None
        arg_nodes = _named_children(args)
        arg_idx = next((j for j, x in enumerate(arg_nodes) if x.id == fn.id), None)
        if arg_idx is None:
            return None
        callee = self._expr(rel, args.parent.child_by_field_name("function"))
        if callee is None:
            return None
        if callee[0] not in ("method", "func"):
            callee = self._norm(callee)
        if callee is None or callee[0] not in ("method", "func", "fn") or callee[2] is None:
            return None
        cb = self._norm(_param_type(callee[1], callee[2], arg_idx))
        if cb is None or cb[0] != "fn":
            return None
        return _param_type(cb[1], cb[2], param_idx)

    def _narrowed(self, rel: str, fn: Node) -> bool:
        recv: set[str] = set()
        obj = fn.child_by_field_name("object")
        while obj is not None:
            recv.add(_tx(obj))
            obj = obj.child_by_field_name("object") if obj.type == "member_expression" else None
        cur = fn.parent
        top: Node | None = None
        while cur is not None:
            if cur.type in _FN_TYPES:
                top = cur
            cur = cur.parent
        if top is None:
            return False
        key = (rel, top.id)
        if key not in self._instanceof_cache:
            got: set[str] = set()
            loaded = self._load(rel)
            if loaded is not None and b"instanceof" in loaded[0][top.start_byte : top.end_byte]:
                stack = [top]
                while stack:
                    n = stack.pop()
                    stack.extend(n.children)
                    if (
                        n.type == "binary_expression"
                        and _tx(n.child_by_field_name("operator")) == "instanceof"
                    ):
                        got.add(_tx(n.child_by_field_name("left")))
            self._instanceof_cache[key] = got
        return bool(recv & self._instanceof_cache[key])

    def target(self, rel: str, fn: Node) -> str | None:
        """Return the fqname of the method a member call names, or None."""
        while fn.type == "non_null_expression":
            children = _named_children(fn)
            if not children:
                return None
            fn = children[0]
        if fn.type != "member_expression":
            return None
        if self._last_parts is None:
            self._last_parts = {x.rsplit(".", 1)[-1] for x in self._known_fqnames}
        if _tx(fn.child_by_field_name("property")) not in self._last_parts:
            return None
        if self._narrowed(rel, fn):
            return None
        val = self._expr(rel, fn)
        fq = val[3] if val and val[0] == "method" else None
        return fq if fq in self._known_fqnames else None


def _hash_inferred_returns(fn: Node, h: Any) -> None:
    """Hash the body of an unannotated value-returning function/method for cross-file api_hash."""
    if fn.child_by_field_name("return_type") is not None:
        return
    if fn.type.startswith("generator") or any(c.type == "*" for c in fn.children):
        return
    body = fn.child_by_field_name("body")
    if body is None:
        return
    if body.type != "statement_block":
        h.update(b"=>")
        h.update(body.text)
        return
    stack = [body]
    has_value_return = False
    while stack:
        cur = stack.pop()
        if cur.type == "return_statement":
            if _named_children(cur):
                has_value_return = True
                break
        elif cur.type not in _FN_TYPES and cur.type not in _CLS_TYPES:
            stack.extend(cur.named_children)
    if has_value_return:
        h.update(b"{")
        h.update(body.text)


def _hash_decl_signature(decl: Node, h: Any, assigned: dict[str, list[int]] | None = None) -> None:
    """Hash the cross-file type surface of a top-level declaration node."""
    if decl.type == "ambient_declaration" and decl.named_children:
        decl = decl.named_children[0]
    kind = decl.type
    if kind in ("interface_declaration", "type_alias_declaration", "enum_declaration"):
        h.update(decl.text)
        h.update(b"\n")
        return
    if kind in ("function_declaration", "generator_function_declaration", "function_signature"):
        for c in decl.children:
            if c.type in ("async", "*"):
                h.update(c.text)
        for field in ("name", "type_parameters", "parameters", "return_type"):
            node = decl.child_by_field_name(field)
            if node is not None:
                h.update(node.text)
        if kind == "function_declaration":
            _hash_inferred_returns(decl, h)
        h.update(b"\n")
        return
    if kind in _CLS_TYPES:
        for field in ("name", "type_parameters"):
            node = decl.child_by_field_name(field)
            if node is not None:
                h.update(node.text)
        for child in decl.named_children:
            if child.type == "class_heritage":
                h.update(child.text)
        body = decl.child_by_field_name("body")
        if body is not None:
            for member in body.named_children:
                if member.type in ("public_field_definition", "property_signature"):
                    for c in member.children:
                        if c.type in ("static", "readonly", "accessibility_modifier"):
                            h.update(c.text)
                    for field in ("name", "type"):
                        node = member.child_by_field_name(field)
                        if node is not None:
                            h.update(node.text)
                    if (
                        member.type == "public_field_definition"
                        and member.child_by_field_name("type") is None
                        and any(c.type == "readonly" for c in member.children)
                    ):
                        val_node = member.child_by_field_name("value")
                        if val_node is not None:
                            h.update(val_node.text)
                    h.update(b";")
                elif member.type in (
                    "method_definition",
                    "method_signature",
                    "abstract_method_signature",
                ):
                    for c in member.children:
                        if c.type in (
                            "static",
                            "async",
                            "get",
                            "set",
                            "abstract",
                            "accessibility_modifier",
                        ):
                            h.update(c.text)
                    for field in ("name", "type_parameters", "parameters", "return_type"):
                        node = member.child_by_field_name(field)
                        if node is not None:
                            h.update(node.text)
                    if member.type == "method_definition" and not any(
                        c.type == "set" for c in member.children
                    ):
                        _hash_inferred_returns(member, h)
                    h.update(b";")
        h.update(b"\n")
        return
    if kind in ("lexical_declaration", "variable_declaration"):
        h.update(decl.children[0].text if decl.children else b"")
        is_const = (
            kind == "lexical_declaration"
            and bool(decl.children)
            and decl.children[0].type == "const"
        )
        for var in decl.named_children:
            if var.type != "variable_declarator":
                continue
            name_node = var.child_by_field_name("name")
            ty_node = var.child_by_field_name("type")
            val_node = var.child_by_field_name("value")
            if name_node is not None:
                h.update(name_node.text)
                if (
                    ty_node is None
                    and not is_const
                    and assigned is not None
                    and name_node.type == "identifier"
                ):
                    h.update(b":reassigned" if _tx(name_node) in assigned else b":stable")
            if ty_node is not None:
                h.update(ty_node.text)
            elif val_node is not None:
                if val_node.type in ("arrow_function", "function_expression"):
                    for field in ("type_parameters", "parameters", "parameter", "return_type"):
                        node = val_node.child_by_field_name(field)
                        if node is not None:
                            h.update(node.text)
                    _hash_inferred_returns(val_node, h)
                else:
                    h.update(val_node.text)
            h.update(b";")
        h.update(b"\n")


def ts_api_signature_hash(root: Node) -> str:
    """Hash a TypeScript file's cross-file type surface (imports, exports, signatures)."""
    h = hashlib.sha256()
    assigned = _collect_assigned(root)
    for child in root.children:
        if child.type == "import_statement":
            h.update(b"imp:")
            h.update(child.text)
            h.update(b"\n")
        elif child.type == "export_statement":
            h.update(b"exp:")
            if any(c.type == "default" for c in child.children):
                h.update(b"default:")
            decl = child.child_by_field_name("declaration")
            if decl is not None:
                _hash_decl_signature(decl, h, assigned)
            else:
                h.update(child.text)
                h.update(b"\n")
        else:
            _hash_decl_signature(child, h, assigned)
    return h.hexdigest()
