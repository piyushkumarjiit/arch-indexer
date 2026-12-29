# SPDX-License-Identifier: FSL-1.1-ALv2
"""Intra-file receiver-type propagation for unmatched Tree-sitter call facts."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import tree_sitter_python as tspython
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser

from arch_indexer.core.boundaries import (
    _boundary_candidate,
    _boundary_id,
    _is_suppressed_call_edge,
    _is_suppressed_http_site,
    _record_boundary_evidence,
)
from arch_indexer.enclosing import resolve_enclosing_symbol
from arch_indexer.graph_rules import BUILTIN_BOUNDARY_RULES, BoundaryRuleIndex
from arch_indexer.rule_engine import BoundaryRule


@lru_cache(maxsize=4)
def _parser_for_lang(lang: str) -> Parser:
    langs = {
        "python": tspython.language,
        "tsx": tstypescript.language_tsx,
        "ts": tstypescript.language_typescript,
    }
    return Parser(Language(langs[lang]()))


def _lang_for_path(file_path: str) -> str | None:
    if file_path.endswith(".py"):
        return "python"
    if file_path.endswith((".tsx", ".jsx")):
        return "tsx"
    return "ts" if file_path.endswith((".ts", ".js", ".mjs", ".cjs")) else None


def _text(node: Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _resolve_through_imports(expr: str, imports: dict[str, str]) -> str | None:
    """Resolve a dotted expression through file imports; return None if root is unimported."""
    head, sep, rest = expr.strip().partition(".")
    target = imports.get(head)
    return (f"{target}.{rest}" if sep and rest else target) if target is not None else None


def _unwrap_await(node: Node | None) -> Node | None:
    return (
        node.named_children[0]
        if node is not None and node.type in ("await", "await_expression") and node.named_children
        else node
    )


def _dotted(node: Node | None, source: bytes) -> str | None:
    node = _unwrap_await(node)
    return (
        _text(node, source).strip()
        if node is not None
        and node.type in ("identifier", "attribute", "member_expression", "type_identifier")
        else None
    )


def _unwrap_python_type(node: Node, source: bytes) -> str | None:
    if node.type == "type" and node.named_children:
        return _unwrap_python_type(node.named_children[0], source)
    if node.type in ("identifier", "attribute"):
        return _text(node, source).strip()
    if node.type == "string":
        return _text(node, source).strip("\"' ")
    if node.type == "binary_operator":
        return next(
            (
                r
                for c in node.named_children
                if c.type != "none" and (r := _unwrap_python_type(c, source))
            ),
            None,
        )
    if node.type == "subscript":
        val, sub = node.child_by_field_name("value"), node.child_by_field_name("subscript")
        base = _text(val, source).rsplit(".", 1)[-1] if val is not None else ""
        if base in ("Optional", "Annotated", "Union") and sub is not None:
            args = (
                [c for c in sub.named_children if c.type != "none"]
                if sub.type == "tuple"
                else [sub]
            )
            return next((r for a in args if (r := _unwrap_python_type(a, source))), None)
        return _unwrap_python_type(val, source) if val is not None else None
    if node.type == "generic_type" and len(node.named_children) >= 2:
        val, sub = node.named_children[0], node.named_children[1]
        base = _text(val, source).rsplit(".", 1)[-1]
        if base in ("Optional", "Annotated", "Union"):
            args = [c for c in sub.named_children if c.type != "none"]
            return next((r for a in args if (r := _unwrap_python_type(a, source))), None)
        return _unwrap_python_type(val, source)
    return None


unwrap_python_type = _unwrap_python_type


def _unwrap_ts_type(node: Node, source: bytes) -> str | None:
    if node.type == "type_annotation" and node.named_children:
        return _unwrap_ts_type(node.named_children[0], source)
    if node.type in ("type_identifier", "identifier", "nested_type_identifier"):
        return _text(node, source).strip()
    if node.type == "generic_type":
        name_n = node.child_by_field_name("name")
        return _text(name_n, source).strip() if name_n is not None else None
    if node.type == "union_type":
        return next(
            (
                r
                for c in node.named_children
                if c.type not in ("null", "undefined", "literal_type")
                and (r := _unwrap_ts_type(c, source))
            ),
            None,
        )
    return None


_PY_TARGET_TYPES = (
    "pattern_list",
    "tuple_pattern",
    "list_pattern",
    "list_splat_pattern",
    "dictionary_splat_pattern",
    "as_pattern_target",
    "expression_list",
    "tuple",
    "list",
    "parenthesized_expression",
)


def _python_target_names(node: Node | None, source: bytes) -> list[str]:
    if node is None:
        return []
    if node.type in ("identifier", "attribute"):
        return [_text(node, source).strip()]
    if node.type in _PY_TARGET_TYPES:
        return [n for c in node.named_children for n in _python_target_names(c, source)]
    return []


python_target_names = _python_target_names


_TS_TARGET_TYPES = ("object_pattern", "array_pattern", "rest_pattern")

_TS_FUNCTION_TYPES = (
    "function_declaration",
    "function_expression",
    "generator_function",
    "generator_function_declaration",
    "method_definition",
    "arrow_function",
)

_TS_BLOCK_TYPES = ("statement_block", "for_statement", "switch_body")


def _ts_target_names(node: Node | None, source: bytes) -> list[str]:
    if node is None:
        return []
    if node.type in ("identifier", "shorthand_property_identifier_pattern"):
        return [_text(node, source).strip()]
    if node.type == "pair_pattern":
        return _ts_target_names(node.child_by_field_name("value"), source)
    if node.type in ("assignment_pattern", "object_assignment_pattern"):
        return _ts_target_names(node.child_by_field_name("left"), source)
    if node.type in _TS_TARGET_TYPES:
        return [n for c in node.named_children for n in _ts_target_names(c, source)]
    return []


_FACTORY_EXACT_NAMES = frozenset(
    {
        "connect",
        "open",
        "create",
        "client",
        "resource",
        "session",
        "sessionmaker",
        "engine",
        "pool",
        "connection",
        "cursor",
        "database",
        "db",
        "channel",
        "producer",
        "consumer",
    }
)
_FACTORY_PREFIXES = frozenset({"from", "create", "new", "make", "build", "open", "connect", "init"})
_FACTORY_GET_SUFFIXES = frozenset(
    {
        "client",
        "session",
        "connection",
        "pool",
        "db",
        "database",
        "engine",
        "cursor",
        "resource",
        "channel",
    }
)
_IDENT_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|\d+")


def _is_client_factory_callee(resolved_callee: str) -> bool:
    leaf = resolved_callee.rsplit(".", 1)[-1]
    if not leaf:
        return False
    if leaf[0].isupper():
        return True
    if leaf.lower() in _FACTORY_EXACT_NAMES:
        return True
    tokens = [t.lower() for t in _IDENT_TOKEN_RE.findall(leaf)]
    if len(tokens) >= 2 and tokens[0] in _FACTORY_PREFIXES:
        return True
    return len(tokens) >= 2 and tokens[0] == "get" and tokens[-1] in _FACTORY_GET_SUFFIXES


@dataclass
class _Scope:
    start_line: int
    end_line: int
    parent: int | None
    kind: Literal["module", "function", "class", "comprehension", "except", "block"]
    bindings: dict[str, list[tuple[int, str]]]
    nested_functions: list[int] = field(default_factory=list)
    classified: dict[str, list[tuple[int, tuple[str, str, str, str, str] | None]]] = field(
        default_factory=dict
    )


class _ScopeBindings:
    """Intra-file explicit type bindings organized by parent-linked lexical scope."""

    def __init__(self) -> None:
        self.imports: dict[str, str] = {}
        self.scopes: list[_Scope] = []
        self._scopes_by_line: dict[int, list[int]] | None = None

    def open_scope(
        self,
        start: int,
        end: int,
        parent: int | None,
        kind: Literal["module", "function", "class", "comprehension", "except", "block"],
    ) -> int:
        idx = len(self.scopes)
        self.scopes.append(_Scope(start, end, parent, kind, {}))
        if self._scopes_by_line is not None:
            for ln in range(start, end + 1):
                self._scopes_by_line.setdefault(ln, []).append(idx)
        if kind == "function":
            cur = parent
            while cur is not None:
                if self.scopes[cur].kind == "class":
                    self.scopes[cur].nested_functions.append(idx)
                cur = self.scopes[cur].parent
        return idx

    def add(self, scope_idx: int, name: str, resolved_type: str | None, line: int) -> None:
        if name:
            self.scopes[scope_idx].bindings.setdefault(name, []).append((line, resolved_type or ""))

    def add_classified(
        self,
        scope_idx: int,
        name: str,
        classified: tuple[str, str, str, str, str] | None,
        line: int,
    ) -> None:
        if name:
            self.scopes[scope_idx].classified.setdefault(name, []).append((line, classified))

    def nearest_scope(self, scope_idx: int, kinds: tuple[str, ...]) -> int:
        cur = scope_idx
        while self.scopes[cur].kind not in kinds and self.scopes[cur].parent is not None:
            cur = self.scopes[cur].parent
        return cur

    def find_declaring_scope(self, scope_idx: int, name: str, fallback_idx: int) -> int:
        cur: int | None = scope_idx
        while cur is not None:
            if name in self.scopes[cur].bindings:
                return cur
            cur = self.scopes[cur].parent
        return fallback_idx

    def _winning_scope(self, name: str, line: int) -> _Scope | None:
        if self._scopes_by_line is None:
            self._scopes_by_line = {}
            for idx, sc in enumerate(self.scopes):
                for ln in range(sc.start_line, sc.end_line + 1):
                    self._scopes_by_line.setdefault(ln, []).append(idx)
        matches = [
            (idx, self.scopes[idx])
            for idx in self._scopes_by_line.get(line, ())
            if name in self.scopes[idx].bindings
        ]
        for _, sc in sorted(
            matches, key=lambda item: (item[1].end_line - item[1].start_line, -item[0])
        ):
            if sc.kind == "class" and any(
                self.scopes[fn].start_line <= line <= self.scopes[fn].end_line
                for fn in sc.nested_functions
            ):
                continue
            if any(bline <= line for bline, _ in sc.bindings[name]):
                return sc
        return None

    def lookup(self, name: str, line: int) -> str | None:
        sc = self._winning_scope(name, line)
        if sc is None:
            return None
        prior = [typ for bline, typ in sc.bindings[name] if bline <= line]
        return (prior[-1] or None) if prior else None

    def lookup_classified(self, name: str, line: int) -> tuple[str, str, str, str, str] | None:
        sc = self._winning_scope(name, line)
        if sc is None or name not in sc.classified:
            return None
        prior = [tup for bline, tup in sc.classified[name] if bline <= line]
        return prior[-1] if prior else None


def _parse_python_bindings(
    source: bytes,
    *,
    site_classified: dict[int, tuple[tuple[str, str, str, str, str], str]] | None = None,
) -> _ScopeBindings:
    root = _parser_for_lang("python").parse(source).root_node
    sb = _ScopeBindings()
    sb.open_scope(1, root.end_point[0] + 1, None, "module")
    overrides = site_classified or {}

    def resolve_factory_call(
        call_node: Node,
    ) -> tuple[str | None, tuple[str, str, str, str, str] | None]:
        call_line = call_node.start_point[0] + 1
        callee = _dotted(call_node.child_by_field_name("function"), source)
        if not callee:
            return None, None
        raw_callee = callee
        head, sep, tail = callee.partition(".")
        head_classified = None
        if sep and head not in sb.imports:
            head_type = sb.lookup(head, call_line)
            if head_type:
                callee = f"{head_type}.{tail}"
                head_classified = sb.lookup_classified(head, call_line)
        resolved = _resolve_through_imports(callee, sb.imports)
        if not (resolved and _is_client_factory_callee(resolved)):
            return None, None
        override = overrides.get(call_line)
        if override is not None and override[1] in (raw_callee, resolved):
            return resolved, override[0]
        return resolved, head_classified

    # An explicit stack, not recursion: one long expression nests thousands of nodes deep.
    pending: list[tuple[Node, int]] = [(root, 0)]
    while pending:
        node, scope_idx = pending.pop()
        line = node.start_point[0] + 1
        if node.type == "import_statement":
            for child in node.named_children:
                if child.type == "dotted_name":
                    head = _text(child, source).split(".", 1)[0]
                    sb.imports[head] = head
                elif child.type == "aliased_import":
                    n, a = child.child_by_field_name("name"), child.child_by_field_name("alias")
                    if n is not None and a is not None:
                        sb.imports[_text(a, source)] = _text(n, source)
        elif node.type == "import_from_statement":
            mod_n = node.child_by_field_name("module_name")
            mod = _text(mod_n, source) if mod_n is not None else ""
            if mod and not mod.startswith("."):
                for child in node.named_children:
                    if child == mod_n:
                        continue
                    if child.type == "dotted_name":
                        sym = _text(child, source)
                        sb.imports[sym] = f"{mod}.{sym}"
                    elif child.type == "aliased_import":
                        n, a = child.child_by_field_name("name"), child.child_by_field_name("alias")
                        if n is not None and a is not None:
                            sb.imports[_text(a, source)] = f"{mod}.{_text(n, source)}"
        elif node.type == "class_definition":
            scope_idx = sb.open_scope(line, node.end_point[0] + 1, scope_idx, "class")
        elif node.type in ("function_definition", "lambda"):
            scope_idx = sb.open_scope(line, node.end_point[0] + 1, scope_idx, "function")
            if (params := node.child_by_field_name("parameters")) is not None:
                for p in params.named_children:
                    type_n = (
                        p.child_by_field_name("type")
                        if p.type in ("typed_parameter", "typed_default_parameter")
                        else None
                    )
                    pattern_n = p.child_by_field_name("name")
                    if pattern_n is None:
                        pattern_n = next((c for c in p.named_children if c.type != "type"), p)
                    bound = (
                        _resolve_through_imports(
                            _unwrap_python_type(type_n, source) or "", sb.imports
                        )
                        if type_n is not None
                        else None
                    )
                    for name in _python_target_names(pattern_n, source):
                        sb.add(scope_idx, name, bound, line)
        elif node.type == "assignment":
            left, type_n, right = (
                node.child_by_field_name("left"),
                node.child_by_field_name("type"),
                _unwrap_await(node.child_by_field_name("right")),
            )
            names = _python_target_names(left, source)
            if names:
                bound: str | None = None
                bound_classified: tuple[str, str, str, str, str] | None = None
                if left is not None and left.type in ("identifier", "attribute"):
                    if type_n is not None:
                        bound = _resolve_through_imports(
                            _unwrap_python_type(type_n, source) or "", sb.imports
                        )
                    elif right is not None and right.type == "call":
                        bound, bound_classified = resolve_factory_call(right)
                target_scope = sb.nearest_scope(scope_idx, ("module", "function", "class"))
                for name in names:
                    sb.add(target_scope, name, bound, line)
                    if bound_classified is not None or name in sb.scopes[target_scope].classified:
                        sb.add_classified(target_scope, name, bound_classified, line)
        elif node.type == "named_expression":
            value = _unwrap_await(node.child_by_field_name("value"))
            bound, bound_classified = (
                resolve_factory_call(value)
                if value is not None and value.type == "call"
                else (None, None)
            )
            target_scope = sb.nearest_scope(scope_idx, ("module", "function", "class"))
            for name in _python_target_names(node.child_by_field_name("name"), source):
                sb.add(target_scope, name, bound, line)
                if bound_classified is not None or name in sb.scopes[target_scope].classified:
                    sb.add_classified(target_scope, name, bound_classified, line)
        elif node.type == "for_statement":
            target_scope = sb.nearest_scope(scope_idx, ("module", "function", "class"))
            for name in _python_target_names(node.child_by_field_name("left"), source):
                sb.add(target_scope, name, None, line)
        elif node.type == "for_in_clause":
            for name in _python_target_names(node.child_by_field_name("left"), source):
                sb.add(scope_idx, name, None, line)
        elif node.type in (
            "list_comprehension",
            "set_comprehension",
            "dictionary_comprehension",
            "generator_expression",
        ):
            scope_idx = sb.open_scope(line, node.end_point[0] + 1, scope_idx, "comprehension")
        elif node.type == "except_clause":
            scope_idx = sb.open_scope(line, node.end_point[0] + 1, scope_idx, "except")
            value = node.child_by_field_name("value")
            if value is not None and value.type == "as_pattern":
                for name in _python_target_names(value.child_by_field_name("alias"), source):
                    sb.add(scope_idx, name, None, line)
        elif node.type == "with_item":
            val = node.child_by_field_name("value")
            if val is not None and val.type == "as_pattern" and val.named_children:
                expr = _unwrap_await(val.named_children[0])
                target_n = val.child_by_field_name("alias") or next(
                    (c for c in val.named_children if c.type == "as_pattern_target"), None
                )
                bound, bound_classified = (
                    resolve_factory_call(expr)
                    if expr is not None and expr.type == "call"
                    else (None, None)
                )
                target_scope = sb.nearest_scope(scope_idx, ("module", "function", "class"))
                for name in _python_target_names(target_n, source):
                    sb.add(target_scope, name, bound, line)
                    if bound_classified is not None or name in sb.scopes[target_scope].classified:
                        sb.add_classified(target_scope, name, bound_classified, line)
        for child in reversed(node.named_children):
            pending.append((child, scope_idx))
    return sb


def _parse_ts_bindings(source: bytes, lang: str) -> _ScopeBindings:
    root = _parser_for_lang(lang).parse(source).root_node
    sb = _ScopeBindings()
    sb.open_scope(1, root.end_point[0] + 1, None, "module")

    def resolve_ts_rhs(val_n: Node | None) -> str | None:
        if val_n is None:
            return None
        if val_n.type == "new_expression":
            return _resolve_through_imports(
                _dotted(val_n.child_by_field_name("constructor"), source) or "", sb.imports
            )
        if val_n.type == "call_expression":
            resolved = _resolve_through_imports(
                _dotted(val_n.child_by_field_name("function"), source) or "", sb.imports
            )
            return resolved if resolved and _is_client_factory_callee(resolved) else None
        return None

    # An explicit stack, not recursion: one long expression nests thousands of nodes deep.
    pending: list[tuple[Node, int, int]] = [(root, 0, 0)]
    while pending:
        node, scope_idx, var_scope_idx = pending.pop()
        line = node.start_point[0] + 1
        if node.type == "import_statement":
            src_n = node.child_by_field_name("source")
            pkg = _text(src_n, source).strip("\"'") if src_n is not None else ""
            clause = next((c for c in node.named_children if c.type == "import_clause"), None)
            if pkg and not pkg.startswith(".") and clause is not None:
                for child in clause.named_children:
                    if child.type == "identifier":
                        name = _text(child, source)
                        sb.imports[name] = pkg if name == pkg else f"{pkg}.{name}"
                    elif child.type == "namespace_import":
                        if id_n := next(
                            (c for c in child.named_children if c.type == "identifier"), None
                        ):
                            sb.imports[_text(id_n, source)] = pkg
                    elif child.type == "named_imports":
                        for spec in child.named_children:
                            if (
                                spec.type == "import_specifier"
                                and (n := spec.child_by_field_name("name")) is not None
                            ):
                                a = spec.child_by_field_name("alias")
                                sb.imports[
                                    _text(a, source) if a is not None else _text(n, source)
                                ] = f"{pkg}.{_text(n, source)}"
        elif node.type in _TS_FUNCTION_TYPES:
            scope_idx = sb.open_scope(line, node.end_point[0] + 1, scope_idx, "function")
            var_scope_idx = scope_idx
            params = node.child_by_field_name("parameters")
            if params is not None and params.type == "formal_parameters":
                for p in params.named_children:
                    if p.type in ("required_parameter", "optional_parameter"):
                        pattern_n, type_n = (
                            p.child_by_field_name("pattern"),
                            p.child_by_field_name("type"),
                        )
                        bound = (
                            _resolve_through_imports(
                                _unwrap_ts_type(type_n, source) or "", sb.imports
                            )
                            if type_n is not None
                            and pattern_n is not None
                            and pattern_n.type == "identifier"
                            else None
                        )
                        for name in _ts_target_names(pattern_n, source):
                            sb.add(scope_idx, name, bound, line)
            else:
                parameter_n = node.child_by_field_name("parameter")
                for name in _ts_target_names(parameter_n, source):
                    sb.add(scope_idx, name, None, line)
        elif node.type == "variable_declarator":
            name_n, type_n, val_n = (
                node.child_by_field_name("name"),
                node.child_by_field_name("type"),
                _unwrap_await(node.child_by_field_name("value")),
            )
            names = _ts_target_names(name_n, source)
            if names:
                bound: str | None = None
                if name_n is not None and name_n.type == "identifier":
                    if type_n is not None:
                        bound = _resolve_through_imports(
                            _unwrap_ts_type(type_n, source) or "", sb.imports
                        )
                    else:
                        bound = resolve_ts_rhs(val_n)
                parent = node.parent
                target_scope = (
                    var_scope_idx
                    if parent is not None and parent.type == "variable_declaration"
                    else scope_idx
                )
                for name in names:
                    sb.add(target_scope, name, bound, line)
        elif node.type == "assignment_expression":
            left_n, right_n = (
                node.child_by_field_name("left"),
                _unwrap_await(node.child_by_field_name("right")),
            )
            bound = (
                resolve_ts_rhs(right_n)
                if left_n is not None and left_n.type == "identifier"
                else None
            )
            for name in _ts_target_names(left_n, source):
                target_scope = sb.find_declaring_scope(scope_idx, name, var_scope_idx)
                sb.add(target_scope, name, bound, line)
        elif node.type == "for_in_statement":
            parent_scope = scope_idx
            scope_idx = sb.open_scope(line, node.end_point[0] + 1, parent_scope, "block")
            kind_n = node.child_by_field_name("kind")
            kind_txt = _text(kind_n, source) if kind_n is not None else ""
            for name in _ts_target_names(node.child_by_field_name("left"), source):
                if kind_txt in ("let", "const"):
                    target_scope = scope_idx
                elif kind_txt == "var":
                    target_scope = var_scope_idx
                else:
                    target_scope = sb.find_declaring_scope(parent_scope, name, var_scope_idx)
                sb.add(target_scope, name, None, line)
        elif node.type == "catch_clause":
            scope_idx = sb.open_scope(line, node.end_point[0] + 1, scope_idx, "block")
            param_n = next(
                (
                    c
                    for c in node.named_children
                    if c.type in ("identifier", "object_pattern", "array_pattern")
                ),
                None,
            )
            for name in _ts_target_names(param_n, source):
                sb.add(scope_idx, name, None, line)
        elif node.type in _TS_BLOCK_TYPES:
            scope_idx = sb.open_scope(line, node.end_point[0] + 1, scope_idx, "block")
        for child in reversed(node.named_children):
            pending.append((child, scope_idx, var_scope_idx))
    return sb


_DBAPI_CONN_LEAF_RE = re.compile(r"^(?:conn|db_conn|pg_conn|sys_conn|hb_conn|connection|db)$")
_DBAPI_EVIDENCE_METHODS = frozenset({"execute", "executemany", "fetchone", "fetchall", "commit"})
_DBAPI_DRIVER_TYPES: dict[str, str] = {
    "psycopg2": "psycopg2.extensions.connection",
    "psycopg": "psycopg2.extensions.connection",
    "sqlite3": "sqlite3.Connection",
    "pymysql": "pymysql.Connection",
    "MySQLdb": "pymysql.Connection",
    "mysql": "pymysql.Connection",
    "oracledb": "oracledb.Connection",
    "cx_Oracle": "oracledb.Connection",
    "pyodbc": "pyodbc.Connection",
    "pymssql": "pyodbc.Connection",
}
_NON_CONCRETE_SQL_BOUNDARIES = frozenset(
    {
        "ds:sqlalchemy",
        "ds:sql",
        "ds:django-orm",
        "ds:jpa",
        "ds:jdbc",
        "ds:prisma",
        "ds:typeorm",
        "ds:sequelize",
        "ds:knex",
        "ds:gorm",
        "ds:sqlx",
        "ds:ent",
        "ds:bun",
        "ds:diesel",
        "ds:rds",
    }
)
_UNTYPED_RECEIVER_TYPES = frozenset({"typing.Any", "typing_extensions.Any"})
# Chained receivers (``root.member.method()``) inherit the root's type only when the root is
# a client/connection handle whose members are themselves I/O delegates.
_CHAIN_ROOT_CLIENT_TYPES = frozenset(
    {
        "PrismaClient",
        "DataSource",
        "QueryRunner",
        "EntityManager",
        "Connection",
        "Client",
        "Pool",
        "PoolClient",
        "Redis",
        "Cluster",
        "RedisClientType",
        "MongoClient",
        "Db",
        "Mongoose",
        "Sequelize",
        "Knex",
        "S3Client",
        "DynamoDBClient",
        "DynamoDBDocumentClient",
    }
)
_CHAIN_GENERIC_METHODS = frozenset(
    {
        "toString",
        "toISOString",
        "toJSON",
        "toFixed",
        "toLowerCase",
        "toUpperCase",
        "valueOf",
        "startsWith",
        "endsWith",
        "includes",
        "indexOf",
        "lastIndexOf",
        "slice",
        "substring",
        "split",
        "trim",
        "replace",
        "replaceAll",
        "match",
        "padStart",
        "padEnd",
        "map",
        "flatMap",
        "forEach",
        "filter",
        "findIndex",
        "reduce",
        "join",
        "concat",
        "keys",
        "values",
        "entries",
        "has",
        "push",
        "pop",
        "shift",
        "unshift",
        "splice",
        "sort",
        "reverse",
        "some",
        "every",
        "at",
        "getTime",
    }
)
_CHAIN_NON_IO_MEMBERS = frozenset({"middlewareStack", "config", "options", "logger", "constructor"})


def _chained_client_root(
    receiver: str, method: str, bindings: _ScopeBindings, line: int
) -> tuple[str, str] | None:
    """Return ``(root, root_type)`` when ``receiver.method()`` is a delegate call on a
    client handle (``prisma.user.findMany()``, ``queryRunner.manager.find()``)."""
    head, *middle = (part.rstrip("?!") for part in receiver.split("."))
    if (
        not head.isidentifier()
        or method in _CHAIN_GENERIC_METHODS
        or any(m in _CHAIN_NON_IO_MEMBERS for m in middle)
    ):
        return None
    head_type = bindings.lookup(head, line)
    if not head_type or head_type.rsplit(".", 1)[-1] not in _CHAIN_ROOT_CLIENT_TYPES:
        return None
    return head, head_type


def _has_cursor_factory(fact: dict[str, Any]) -> bool:
    raw = fact.get("args_json")
    if not raw or "cursor_factory" not in raw:
        return False
    try:
        args = json.loads(raw)
    except (TypeError, ValueError):
        return False
    return isinstance(args, list) and any(
        isinstance(arg, dict) and arg.get("name") == "cursor_factory" for arg in args
    )


def _resolve_dbapi_cursor_token(
    fact: dict[str, Any],
    file_imports: dict[str, str],
    dbapi_evidence_syms: set[tuple[str, str]],
    sym_fqname: str | None,
    concrete_sql_stores: list[tuple[str, str, str]],
    active_classifier: BoundaryRuleIndex,
    ecosystem: str | None,
) -> tuple[tuple[str, str, str, str, str], str] | None:
    """Resolve an untyped Python ``*.cursor()`` call to a concrete SQL store."""
    has_cursor_factory = _has_cursor_factory(fact)
    receiver = str(fact.get("receiver_text") or "").strip()
    leaf = receiver.rsplit(".", 1)[-1].lower()
    file_path = str(fact.get("file_path") or "")
    has_db_evidence = (
        has_cursor_factory
        or bool(_DBAPI_CONN_LEAF_RE.match(leaf))
        or (sym_fqname is not None and (file_path, sym_fqname) in dbapi_evidence_syms)
    )
    if not has_db_evidence:
        return None

    if has_cursor_factory:
        token = "psycopg2.extensions.connection.cursor"
        classified = active_classifier.classify_token_rule(token, ecosystem=ecosystem)
        return (classified, token) if classified is not None else None

    matched_drivers: set[str] = set()
    for imp_target in file_imports.values():
        pkg = imp_target.split(".", 1)[0]
        if (
            pkg == "mysql"
            and imp_target != "mysql"
            and not imp_target.startswith("mysql.connector")
        ):
            continue
        driver_type = _DBAPI_DRIVER_TYPES.get(pkg)
        if driver_type is not None:
            matched_drivers.add(driver_type)

    if len(matched_drivers) == 1:
        driver_type = next(iter(matched_drivers))
        token = f"{driver_type}.cursor"
        classified = active_classifier.classify_token_rule(token, ecosystem=ecosystem)
        return (classified, token) if classified is not None else None

    if len(matched_drivers) > 1:
        return None

    if len(concrete_sql_stores) != 1:
        return None

    canonical, label, rule_id = concrete_sql_stores[0]
    classified = ("datastore", "sql", canonical, label, rule_id)
    return classified, f"{canonical}.cursor"


def resolve_receiver_boundary_candidates(
    fact_rows: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    *,
    repo: Path | None,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    classifier: BoundaryRuleIndex | None = None,
    eco_by_file: dict[str, str | None] | None = None,
    suppressed_http_sites: set[tuple[str, int]] | None = None,
    boundaries: dict[str, dict[str, Any]],
    call_arg_overrides: dict[tuple[str, int], tuple[tuple[str, str, str, str, str], str]]
    | None = None,
) -> list[dict[str, Any]]:
    """Resolve unmatched call facts whose receiver has an explicit local type binding
    into boundary candidate dicts matching _collect_boundaries' schema."""
    if repo is None:
        return []
    call_facts = [
        fact
        for fact in fact_rows
        if fact.get("kind") == "call"
        and fact.get("receiver_text")
        and "." in str(fact.get("name_text") or "")
        and _lang_for_path(str(fact.get("file_path") or "")) is not None
    ]
    if not call_facts:
        return []

    active_classifier = classifier if classifier is not None else BoundaryRuleIndex(rules)
    request_rules = {
        r.id: r
        for r in (BUILTIN_BOUNDARY_RULES if rules is None else tuple(rules))
        if r.request_calls
    }
    ecos = eco_by_file or {}
    suppressed_http = suppressed_http_sites or set()
    existing_evidence = {tid: set(rec.get("evidence") or ()) for tid, rec in boundaries.items()}
    concrete_sql_stores = [
        (
            str(rec["canonical"]),
            str(rec["label"]),
            sorted(str(r) for r in rec["rule_ids"])[0]
            if rec.get("rule_ids")
            else f"di_cursor:{rec['canonical']}",
        )
        for tid, rec in boundaries.items()
        if rec.get("boundary") == "datastore"
        and rec.get("kind") == "sql"
        and tid not in _NON_CONCRETE_SQL_BOUNDARIES
    ]
    bindings_cache: dict[str, _ScopeBindings | None] = {}
    dbapi_evidence_syms: set[tuple[str, str]] = set()
    if any(
        _lang_for_path(str(f["file_path"])) == "python"
        and str(f["name_text"]).rsplit(".", 1)[-1].strip() == "cursor"
        for f in call_facts
    ):
        for f in call_facts:
            fp = str(f["file_path"])
            if (
                _lang_for_path(fp) == "python"
                and str(f["name_text"]).rsplit(".", 1)[-1].strip() in _DBAPI_EVIDENCE_METHODS
                and (esym := resolve_enclosing_symbol(symbols_by_file, fp, int(f["line"])))
                is not None
            ):
                dbapi_evidence_syms.add((fp, esym["fqname"]))
    seen: set[tuple[str, int, str]] = set()
    candidates: list[dict[str, Any]] = []

    for fact in call_facts:
        file_path, line = str(fact["file_path"]), int(fact["line"])
        receiver, method = (
            str(fact["receiver_text"]).strip(),
            str(fact["name_text"]).rsplit(".", 1)[-1].strip(),
        )
        if not receiver or not method:
            continue
        lang = _lang_for_path(file_path)
        if file_path not in bindings_cache:
            full_path = repo / file_path
            if lang is None or not full_path.is_file():
                bindings_cache[file_path] = None
            else:
                try:
                    src = full_path.read_bytes()
                except OSError:
                    bindings_cache[file_path] = None
                else:
                    file_overrides = (
                        {ln: ov for (fp, ln), ov in call_arg_overrides.items() if fp == file_path}
                        if call_arg_overrides and lang == "python"
                        else None
                    )
                    bindings_cache[file_path] = (
                        _parse_python_bindings(src, site_classified=file_overrides)
                        if lang == "python"
                        else _parse_ts_bindings(src, lang)
                    )
        bindings = bindings_cache[file_path]
        bound_receiver = receiver
        receiver_type = bindings.lookup(receiver, line) if bindings is not None else None
        if (
            receiver_type is None
            and bindings is not None
            and lang != "python"
            and "." in receiver
            and (chained := _chained_client_root(receiver, method, bindings, line))
        ):
            bound_receiver, receiver_type = chained
        if receiver_type in _UNTYPED_RECEIVER_TYPES:
            receiver_type = None
        if receiver_type:
            token = f"{receiver_type}.{method}"
            site_override = (
                call_arg_overrides.get((file_path, line)) if call_arg_overrides else None
            )
            if site_override is not None and site_override[1] not in (
                str(fact.get("name_fqname") or "").strip(),
                str(fact.get("name_text") or "").strip(),
            ):
                site_override = None
            override_classified = (
                bindings.lookup_classified(bound_receiver, line) if bindings is not None else None
            )
            classified = (
                site_override[0]
                if site_override is not None
                else (
                    override_classified
                    or active_classifier.classify_token_rule(token, ecosystem=ecos.get(file_path))
                )
            )
            if classified is None:
                continue
            symbol = resolve_enclosing_symbol(symbols_by_file, file_path, line)
            if symbol is None:
                continue
        elif lang == "python" and method == "cursor":
            symbol = resolve_enclosing_symbol(symbols_by_file, file_path, line)
            if symbol is None:
                continue
            resolved_cursor = _resolve_dbapi_cursor_token(
                fact,
                bindings.imports if bindings is not None else {},
                dbapi_evidence_syms,
                symbol["fqname"],
                concrete_sql_stores,
                active_classifier,
                ecos.get(file_path),
            )
            if resolved_cursor is None:
                continue
            classified, token = resolved_cursor
        else:
            continue
        boundary, kind, canonical, _label, rule_id = classified
        target_id = _boundary_id(boundary, canonical)
        if _is_suppressed_http_site(target_id, file_path, line, suppressed_http) or (
            _is_suppressed_call_edge(token, kind, rule_id, request_rules)
        ):
            continue
        if (
            f"{file_path}:{line}" in existing_evidence.get(target_id, ())
            or (file_path, line, target_id) in seen
        ):
            continue
        seen.add((file_path, line, target_id))
        _record_boundary_evidence(boundaries, classified, file_path, line)
        candidates.append(_boundary_candidate(symbol["fqname"], classified, file_path, line, token))
    return candidates
