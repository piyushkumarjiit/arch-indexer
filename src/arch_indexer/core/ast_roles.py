"""Language-general Tree-sitter AST node-role classifier for symbol references."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from enum import StrEnum
from functools import cache

import tree_sitter_c_sharp as tscsharp
import tree_sitter_go as tsgo
import tree_sitter_java as tsjava
import tree_sitter_python as tspython
import tree_sitter_rust as tsrust
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser


class RefRole(StrEnum):
    """Semantic AST role of a symbol reference occurrence."""

    METHOD_CALL = "method_call"
    CONSTRUCTOR_CALL = "constructor_call"
    TYPE_REF = "type_ref"
    ANNOTATION = "annotation"
    DECORATOR = "decorator"
    PACKAGE_QUALIFIER = "package_qualifier"
    STRUCT_LITERAL = "struct_literal"
    IMPORT = "import"
    FIELD_READ = "field_read"
    WRITE = "write"
    UNKNOWN = "unknown"


_LEGACY_ROLE_MAP: dict[RefRole, str] = {
    RefRole.METHOD_CALL: "call",
    RefRole.CONSTRUCTOR_CALL: "call",
    RefRole.IMPORT: "import",
    RefRole.WRITE: "write",
    RefRole.TYPE_REF: "type",
    RefRole.ANNOTATION: "type",
    RefRole.PACKAGE_QUALIFIER: "type",
    RefRole.STRUCT_LITERAL: "type",
    RefRole.DECORATOR: "type",
    RefRole.FIELD_READ: "read",
}


def ref_role_to_legacy_kind(role: RefRole, *, fallback: str = "read") -> str:
    """Map RefRole to legacy ref_kind while preserving backward compatibility."""
    return _LEGACY_ROLE_MAP.get(role, fallback)


@cache
def _get_language(lang_key: str) -> Language | None:
    if lang_key == "go":
        return Language(tsgo.language())
    if lang_key == "java":
        return Language(tsjava.language())
    if lang_key == "python":
        return Language(tspython.language())
    if lang_key == "rust":
        return Language(tsrust.language())
    if lang_key in ("typescript", "javascript"):
        return Language(tstypescript.language_typescript())
    if lang_key == "tsx":
        return Language(tstypescript.language_tsx())
    if lang_key == "csharp":
        return Language(tscsharp.language())
    return None


def _str_col_to_byte_col(line_bytes: bytes, str_col: int) -> int | None:
    if str_col < 0:
        return None
    if line_bytes.isascii():
        return str_col if str_col <= len(line_bytes) else None
    line_str = line_bytes.decode("utf-8", errors="replace")
    if str_col > len(line_str):
        return None
    return len(line_str[:str_col].encode("utf-8", errors="surrogatepass"))


def _ancestors(node: Node) -> list[Node]:
    out: list[Node] = []
    cur = node.parent
    while cur is not None:
        out.append(cur)
        cur = cur.parent
    return out


def _has_anc(ancs: Sequence[Node], types: frozenset[str]) -> bool:
    return any(a.type in types for a in ancs)


def _is_field(parent: Node | None, ptype: str, field: str, child: Node) -> bool:
    return (
        parent is not None and parent.type == ptype and parent.child_by_field_name(field) == child
    )


def _text(node: Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _is_lhs(
    node: Node,
    assign_types: frozenset[str],
    field: str = "left",
    *,
    parent_by_id: Mapping[int, Node | None] | None = None,
) -> bool:
    cur: Node | None = node
    while cur is not None:
        parent = parent_by_id.get(cur.id) if parent_by_id is not None else cur.parent
        if parent is None:
            break
        if parent.type in assign_types:
            return parent.child_by_field_name(field) == cur
        if parent.type in ("expression_list", "parenthesized_expression"):
            cur = parent
            continue
        break
    return False


def _go_imports(root: Node, source: bytes) -> frozenset[str]:
    pkgs: set[str] = set()
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "import_spec":
            if (name_node := n.child_by_field_name("name")) is not None:
                alias = _text(name_node, source)
                if alias not in ("_", "."):
                    pkgs.add(alias)
            elif (path_node := n.child_by_field_name("path")) is not None and (
                raw := _text(path_node, source).strip('"`')
            ):
                segments = raw.split("/")
                name = segments[-1]
                if re.fullmatch(r"v[0-9]+", name) and len(segments) > 1:
                    name = segments[-2]
                pkgs.add(re.sub(r"\.v[0-9]+$", "", name))
        else:
            stack.extend(n.children)
    return frozenset(pkgs)


_GO_TYPE_NAME_WRAPPERS = frozenset({"qualified_type", "generic_type"})


def _classify_go(node: Node, source: bytes, imported_pkgs: frozenset[str]) -> RefRole:
    ancs, parent = _ancestors(node), node.parent
    if _has_anc(ancs, frozenset({"import_spec", "import_declaration"})):
        return RefRole.IMPORT
    if node.type == "package_identifier" and parent is not None and parent.type == "qualified_type":
        return RefRole.PACKAGE_QUALIFIER
    if parent is not None and parent.type == "selector_expression":
        if parent.child_by_field_name("operand") == node:
            if node.type == "identifier" and _text(node, source) in imported_pkgs:
                return RefRole.PACKAGE_QUALIFIER
        elif parent.child_by_field_name("field") == node:
            if _is_field(parent.parent, "call_expression", "function", parent):
                return RefRole.METHOD_CALL
            if _is_lhs(parent, frozenset({"assignment_statement"})):
                return RefRole.WRITE
            return RefRole.FIELD_READ
    if _is_field(parent, "call_expression", "function", node):
        return RefRole.METHOD_CALL
    if node.type == "type_identifier":
        for a in ancs:
            if a.type == "composite_literal":
                lit = a.child_by_field_name("type")
                expr = node
                while expr.parent is not None and expr.parent.type in _GO_TYPE_NAME_WRAPPERS:
                    expr = expr.parent
                if lit is not None and expr == lit:
                    return RefRole.STRUCT_LITERAL
                break
        return RefRole.TYPE_REF
    if _is_lhs(node, frozenset({"assignment_statement", "short_var_declaration"})):
        return RefRole.WRITE
    return RefRole.UNKNOWN


_JAVA_ANN = frozenset({"annotation", "marker_annotation"})


def _classify_java(node: Node) -> RefRole:
    ancs, parent = _ancestors(node), node.parent
    if _has_anc(ancs, frozenset({"import_declaration"})):
        return RefRole.IMPORT
    if _has_anc(ancs, _JAVA_ANN):
        return RefRole.ANNOTATION
    if _is_field(parent, "method_invocation", "name", node):
        return RefRole.METHOD_CALL
    if parent is not None and parent.type == "method_reference":
        named = [c for c in parent.children if c.is_named]
        if named and named[-1] == node:
            return RefRole.METHOD_CALL
    if node.type == "type_identifier":
        if not _has_anc(ancs, frozenset({"type_arguments"})):
            for a in ancs:
                if a.type == "object_creation_expression":
                    obj = a.child_by_field_name("type")
                    if obj is not None and obj.start_byte <= node.start_byte <= obj.end_byte:
                        return RefRole.CONSTRUCTOR_CALL
                    break
        return RefRole.TYPE_REF
    if _is_field(parent, "field_access", "field", node):
        if _is_lhs(parent, frozenset({"assignment_expression"})):
            return RefRole.WRITE
        return RefRole.FIELD_READ
    if _is_lhs(node, frozenset({"assignment_expression"})):
        return RefRole.WRITE
    return RefRole.UNKNOWN


_PY_TYPE_CONTEXT = frozenset({"type"})
_PY_SUPERCLASS_WRAPPERS = frozenset({"attribute", "subscript", "parenthesized_expression"})
PY_ANC_IMPORT = 1
PY_ANC_DECORATOR = 2
PY_ANC_TYPE = 4


def _in_python_type_position(
    node: Node,
    ancs: Sequence[Node] | None,
    source: bytes,
    *,
    parent_by_id: Mapping[int, Node | None] | None = None,
    in_type_ctx: bool = False,
) -> bool:
    if in_type_ctx or (ancs is not None and _has_anc(ancs, _PY_TYPE_CONTEXT)):
        return True
    expr = node
    while True:
        parent = parent_by_id.get(expr.id) if parent_by_id is not None else expr.parent
        if parent is None:
            break
        is_type = parent.type in _PY_SUPERCLASS_WRAPPERS or (
            parent.type == "keyword_argument"
            and parent.child_by_field_name("value") == expr
            and (name := parent.child_by_field_name("name")) is not None
            and _text(name, source) == "metaclass"
        )
        if not is_type:
            break
        expr = parent
    expr_parent = parent_by_id.get(expr.id) if parent_by_id is not None else expr.parent
    if expr_parent is None:
        return False
    grandparent = (
        parent_by_id.get(expr_parent.id) if parent_by_id is not None else expr_parent.parent
    )
    return _is_field(grandparent, "class_definition", "superclasses", expr_parent)


def _python_imports(root: Node, source: bytes) -> frozenset[str]:
    pkgs: set[str] = set()
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in ("import_statement", "import_from_statement"):
            is_from = n.type == "import_from_statement"
            for child in n.children_by_field_name("name"):
                if child.type == "aliased_import":
                    target = child.child_by_field_name("alias")
                elif child.type == "dotted_name":
                    target = next((c for c in child.children if c.type == "identifier"), None)
                else:
                    target = None
                if target is not None:
                    name = _text(target, source)
                    if not is_from or not name[:1].isupper():
                        pkgs.add(name)
        else:
            stack.extend(n.children)
    return frozenset(pkgs)


def _python_call_role(node: Node, source: bytes) -> RefRole:
    name = _text(node, source)
    return RefRole.CONSTRUCTOR_CALL if name[:1].isupper() else RefRole.METHOD_CALL


def _build_python_tree_maps(root: Node) -> tuple[dict[int, Node | None], dict[int, int]]:
    parent_by_id: dict[int, Node | None] = {}
    anc_flags_by_id: dict[int, int] = {}
    stack: list[tuple[Node, Node | None, int]] = [(root, None, 0)]
    while stack:
        node, parent, flags = stack.pop()
        nid = node.id
        parent_by_id[nid] = parent
        anc_flags_by_id[nid] = flags
        children = node.children
        if not children:
            continue
        ntype = node.type
        child_flags = flags
        if ntype in ("import_statement", "import_from_statement"):
            child_flags |= PY_ANC_IMPORT
        elif ntype == "decorator":
            child_flags |= PY_ANC_DECORATOR
        elif ntype == "type":
            child_flags |= PY_ANC_TYPE
        for child in children:
            stack.append((child, node, child_flags))
    return parent_by_id, anc_flags_by_id


def _classify_python(
    node: Node,
    source: bytes,
    imported_pkgs: frozenset[str] = frozenset(),
    *,
    parent_by_id: Mapping[int, Node | None] | None = None,
    anc_flags_by_id: Mapping[int, int] | None = None,
) -> RefRole:
    if parent_by_id is not None and anc_flags_by_id is not None:
        flags = anc_flags_by_id.get(node.id, 0)
        if flags & PY_ANC_IMPORT:
            return RefRole.IMPORT
        if flags & PY_ANC_DECORATOR:
            return RefRole.DECORATOR
        ancs: Sequence[Node] | None = None
        parent = parent_by_id.get(node.id)
        in_type_ctx = bool(flags & PY_ANC_TYPE)
    else:
        ancs = _ancestors(node)
        parent = node.parent
        in_type_ctx = False
        if _has_anc(ancs, frozenset({"import_statement", "import_from_statement"})):
            return RefRole.IMPORT
        if _has_anc(ancs, frozenset({"decorator"})):
            return RefRole.DECORATOR

    if _is_field(parent, "call", "function", node):
        return _python_call_role(node, source)
    if _is_field(parent, "attribute", "attribute", node):
        grandparent = (
            (parent_by_id.get(parent.id) if parent_by_id is not None else parent.parent)
            if parent is not None
            else None
        )
        if _is_field(grandparent, "call", "function", parent):
            return _python_call_role(node, source)
        if _is_lhs(
            parent,
            frozenset({"assignment", "augmented_assignment"}),
            parent_by_id=parent_by_id,
        ):
            return RefRole.WRITE
        if _in_python_type_position(
            node, ancs, source, parent_by_id=parent_by_id, in_type_ctx=in_type_ctx
        ):
            return RefRole.TYPE_REF
        return RefRole.FIELD_READ
    if (
        _is_field(parent, "attribute", "object", node)
        and parent is not None
        and not _is_field(
            parent_by_id.get(parent.id) if parent_by_id is not None else parent.parent,
            "call",
            "function",
            parent,
        )
        and node.type == "identifier"
        and _text(node, source) in imported_pkgs
    ):
        return RefRole.PACKAGE_QUALIFIER
    if _in_python_type_position(
        node, ancs, source, parent_by_id=parent_by_id, in_type_ctx=in_type_ctx
    ):
        return RefRole.TYPE_REF
    if _is_lhs(
        node,
        frozenset({"assignment", "augmented_assignment"}),
        parent_by_id=parent_by_id,
    ):
        return RefRole.WRITE
    return RefRole.UNKNOWN


_TS_TYPES = frozenset(
    {
        "type_annotation",
        "type_arguments",
        "type_alias_declaration",
        "interface_declaration",
        "type_parameter",
    }
)
_TS_HERITAGE = frozenset({"extends_clause", "implements_clause"})
_TS_HERITAGE_WRAPPERS = frozenset(
    {
        "member_expression",
        "nested_type_identifier",
        "parenthesized_expression",
    }
)
_TS_ASSIGN = frozenset({"assignment_expression", "augmented_assignment_expression"})


def _in_ts_type_position(node: Node, ancs: Sequence[Node]) -> bool:
    if _has_anc(ancs, _TS_TYPES):
        return True
    expr = node
    while expr.parent is not None and expr.parent.type in _TS_HERITAGE_WRAPPERS:
        expr = expr.parent
    return expr.parent is not None and expr.parent.type in _TS_HERITAGE


def _unwrap_await(node: Node) -> tuple[Node, Node | None]:
    expr = node
    while expr.parent is not None and expr.parent.type == "await_expression":
        expr = expr.parent
    return expr, expr.parent


def _classify_ts(node: Node) -> RefRole:
    ancs, parent = _ancestors(node), node.parent
    if _has_anc(ancs, frozenset({"import_statement"})):
        return RefRole.IMPORT
    if _has_anc(ancs, frozenset({"decorator"})):
        return RefRole.DECORATOR
    if _is_field(parent, "new_expression", "constructor", node):
        return RefRole.CONSTRUCTOR_CALL
    if _is_field(parent, "member_expression", "property", node):
        assert parent is not None
        expr, gp = _unwrap_await(parent)
        if _is_field(gp, "new_expression", "constructor", expr):
            return RefRole.CONSTRUCTOR_CALL
        if _is_field(gp, "call_expression", "function", expr):
            return RefRole.METHOD_CALL
        if _is_lhs(parent, _TS_ASSIGN):
            return RefRole.WRITE
        if _in_ts_type_position(node, ancs):
            return RefRole.TYPE_REF
        return RefRole.FIELD_READ
    expr, call_parent = _unwrap_await(node)
    if _is_field(call_parent, "call_expression", "function", expr):
        return RefRole.METHOD_CALL
    if node.type == "type_identifier" or _in_ts_type_position(node, ancs):
        return RefRole.TYPE_REF
    if _is_lhs(node, _TS_ASSIGN):
        return RefRole.WRITE
    return RefRole.UNKNOWN


def _node_at_pos(root: Node, lines: list[bytes], pos: tuple[int, int]) -> Node | None:
    line, col = pos
    row = line - 1
    byte_col = _str_col_to_byte_col(lines[row], col) if 0 <= row < len(lines) else None
    if byte_col is None:
        return None
    return root.descendant_for_point_range((row, byte_col), (row, byte_col))


def classify_python_call_qualifiers(
    source: bytes | str,
    positions: Sequence[tuple[int, int]],
) -> dict[tuple[int, int], tuple[str, RefRole]]:
    """Classify ``attribute.object`` positions inside Python ``call.function`` by callee name."""
    if not positions:
        return {}
    ts_lang = _get_language("python")
    if ts_lang is None:
        return {}
    source_bytes = source.encode("utf-8") if isinstance(source, str) else source
    root = Parser(ts_lang).parse(source_bytes).root_node
    lines = source_bytes.split(b"\n")
    parent_by_id, _ = _build_python_tree_maps(root)
    results: dict[tuple[int, int], tuple[str, RefRole]] = {}
    for pos in positions:
        node = _node_at_pos(root, lines, pos)
        if node is None:
            continue
        parent = parent_by_id.get(node.id)
        if (
            _is_field(parent, "attribute", "object", node)
            and parent is not None
            and _is_field(parent_by_id.get(parent.id), "call", "function", parent)
            and (attr := parent.child_by_field_name("attribute")) is not None
        ):
            results[pos] = (_text(attr, source_bytes), _python_call_role(attr, source_bytes))
    return results


def _rust_imports(root: Node, source: bytes) -> frozenset[str]:
    pkgs: set[str] = set()
    for child in root.children:
        if child.type == "use_declaration":
            arg = child.child_by_field_name("argument")
            if arg is None:
                continue
            text = _text(arg, source).lstrip(":").strip()
            head = text.split("::", 1)[0].strip()
            if head:
                pkgs.add(head)
    return frozenset(pkgs)


def _classify_rust(
    node: Node, source: bytes, imported_pkgs: frozenset[str] = frozenset()
) -> RefRole:
    ancs, parent = _ancestors(node), node.parent
    if _has_anc(ancs, frozenset({"use_declaration"})):
        return RefRole.IMPORT
    if _has_anc(ancs, frozenset({"attribute_item", "inner_attribute_item"})):
        return RefRole.DECORATOR
    if _is_field(parent, "call_expression", "function", node):
        return RefRole.METHOD_CALL
    if _is_field(parent, "field_expression", "field", node):
        if parent is not None and _is_field(parent.parent, "call_expression", "function", parent):
            return RefRole.METHOD_CALL
        return RefRole.FIELD_READ
    if _is_field(parent, "scoped_identifier", "name", node):
        if parent is not None and _is_field(parent.parent, "call_expression", "function", parent):
            return RefRole.METHOD_CALL
        return RefRole.TYPE_REF
    if node.type == "type_identifier" or _has_anc(
        ancs, frozenset({"type_arguments", "type_parameters", "struct_expression"})
    ):
        return RefRole.TYPE_REF
    if _text(node, source) in imported_pkgs:
        return RefRole.PACKAGE_QUALIFIER
    if _is_lhs(node, frozenset({"assignment_expression", "compound_assignment_expr"})):
        return RefRole.WRITE
    return RefRole.UNKNOWN


def collect_imported_packages(root: Node, language: str, source: bytes) -> frozenset[str]:
    """Return imported package/module names from an already-parsed Tree-sitter root."""
    lang_key = language.strip().lower()
    if lang_key == "go":
        return _go_imports(root, source)
    if lang_key == "python":
        return _python_imports(root, source)
    if lang_key == "rust":
        return _rust_imports(root, source)
    return frozenset()


_CSHARP_ASSIGN = frozenset({"assignment_expression", "compound_assignment_expression"})
_CSHARP_TYPE_ANC = frozenset(
    {
        "type_argument_list",
        "base_list",
        "cast_expression",
        "as_expression",
        "is_pattern_expression",
    }
)


_CSHARP_TYPE_WRAPPERS = frozenset({"generic_name", "nullable_type", "array_type", "qualified_name"})


def _classify_csharp(node: Node) -> RefRole:
    ancs, parent = _ancestors(node), node.parent
    if _has_anc(ancs, frozenset({"using_directive"})):
        return RefRole.IMPORT
    if _has_anc(ancs, frozenset({"attribute"})):
        return RefRole.ANNOTATION
    call_node = (
        parent
        if (
            parent is not None
            and parent.type == "generic_name"
            and not _has_anc(ancs, frozenset({"type_argument_list"}))
        )
        else node
    )
    call_parent = call_node.parent
    if _is_field(call_parent, "invocation_expression", "function", call_node):
        return RefRole.METHOD_CALL
    if _is_field(call_parent, "member_access_expression", "name", call_node):
        if _is_field(call_parent.parent, "invocation_expression", "function", call_parent):
            return RefRole.METHOD_CALL
        if _is_lhs(call_parent, _CSHARP_ASSIGN):
            return RefRole.WRITE
        return RefRole.FIELD_READ
    if _is_field(call_parent, "member_binding_expression", "name", call_node):
        if (
            call_parent is not None
            and call_parent.parent is not None
            and _is_field(
                call_parent.parent.parent, "invocation_expression", "function", call_parent.parent
            )
        ):
            return RefRole.METHOD_CALL
        return RefRole.FIELD_READ
    if not _has_anc(ancs, frozenset({"type_argument_list"})):
        for a in ancs:
            if a.type == "object_creation_expression":
                obj = a.child_by_field_name("type")
                if obj is not None and obj.start_byte <= node.start_byte <= obj.end_byte:
                    return RefRole.CONSTRUCTOR_CALL
                break
    type_node = node
    while type_node.parent is not None and type_node.parent.type in _CSHARP_TYPE_WRAPPERS:
        type_node = type_node.parent
    type_parent = type_node.parent
    if (
        _has_anc(ancs, _CSHARP_TYPE_ANC)
        or _is_field(type_parent, "variable_declaration", "type", type_node)
        or _is_field(type_parent, "parameter", "type", type_node)
        or _is_field(type_parent, "method_declaration", "returns", type_node)
        or _is_field(type_parent, "property_declaration", "type", type_node)
    ):
        return RefRole.TYPE_REF
    if _is_lhs(node, _CSHARP_ASSIGN):
        return RefRole.WRITE
    return RefRole.UNKNOWN


def classify_ast_node(
    node: Node,
    language: str,
    source: bytes = b"",
    imported_pkgs: frozenset[str] = frozenset(),
    *,
    parent_by_id: Mapping[int, Node | None] | None = None,
    anc_flags_by_id: Mapping[int, int] | None = None,
) -> RefRole:
    """Classify an already-located Tree-sitter node into its semantic RefRole."""
    lang_key = language.strip().lower()
    if lang_key == "go":
        return _classify_go(node, source, imported_pkgs)
    if lang_key == "java":
        return _classify_java(node)
    if lang_key == "python":
        return _classify_python(
            node,
            source,
            imported_pkgs,
            parent_by_id=parent_by_id,
            anc_flags_by_id=anc_flags_by_id,
        )
    if lang_key == "rust":
        return _classify_rust(node, source, imported_pkgs)
    if lang_key == "csharp":
        return _classify_csharp(node)
    return _classify_ts(node)


def classify_ast_roles(
    source: bytes | str,
    language: str,
    positions: Sequence[tuple[int, int]],
) -> dict[tuple[int, int], RefRole]:
    """Parse ``source`` once with Tree-sitter and classify each (line, col) occurrence."""
    if not positions:
        return {}
    lang_key = language.strip().lower()
    ts_lang = _get_language(lang_key)
    if ts_lang is None:
        return {pos: RefRole.UNKNOWN for pos in positions}

    source_bytes = source.encode("utf-8") if isinstance(source, str) else source
    root = Parser(ts_lang).parse(source_bytes).root_node
    lines = source_bytes.split(b"\n")
    imported_pkgs = collect_imported_packages(root, lang_key, source_bytes)
    parent_by_id: dict[int, Node | None] | None = None
    anc_flags_by_id: dict[int, int] | None = None
    if lang_key == "python":
        parent_by_id, anc_flags_by_id = _build_python_tree_maps(root)

    results: dict[tuple[int, int], RefRole] = {}
    for pos in positions:
        node = _node_at_pos(root, lines, pos)
        results[pos] = (
            RefRole.UNKNOWN
            if node is None
            else classify_ast_node(
                node,
                lang_key,
                source_bytes,
                imported_pkgs,
                parent_by_id=parent_by_id,
                anc_flags_by_id=anc_flags_by_id,
            )
        )
    return results


def flat_children(node: Node) -> list[Node]:
    """Named children of ``node`` in source order, with ``a + b + c ...`` given as its operands.

    A long operator chain nests one node per operator, so a recursive walk over the plain
    children would exceed Python's recursion limit.
    """
    out: list[Node] = []
    pending = list(reversed(node.named_children))
    while pending:
        child = pending.pop()
        if child.type == "binary_expression":
            pending.extend(reversed(child.named_children))
        else:
            out.append(child)
    return out
