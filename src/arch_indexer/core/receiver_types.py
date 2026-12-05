# SPDX-License-Identifier: FSL-1.1-ALv2
"""Intra-file receiver-type propagation for unmatched Tree-sitter call facts."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import tree_sitter_python as tspython
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser

from arch_indexer.enclosing import resolve_enclosing_symbol
from arch_indexer.graph_rules import BUILTIN_BOUNDARY_RULES, BoundaryRuleIndex
from arch_indexer.rule_engine import BoundaryRule, is_request_call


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
    return None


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


class _ScopeBindings:
    """Intra-file explicit type bindings organized by lexical scope."""

    def __init__(self) -> None:
        self.imports: dict[str, str] = {}
        self.scopes: list[tuple[int, int, dict[str, list[tuple[int, str]]]]] = []

    def add(self, scope_idx: int, name: str, resolved_type: str, line: int) -> None:
        if name and resolved_type:
            self.scopes[scope_idx][2].setdefault(name, []).append((line, resolved_type))

    def lookup(self, name: str, line: int) -> str | None:
        matches = [(e - s, b) for s, e, b in self.scopes if s <= line <= e and name in b]
        for _, bindings in sorted(matches, key=lambda x: x[0]):
            prior = [typ for bline, typ in bindings[name] if bline <= line]
            if prior:
                return prior[-1]
        return None


def _parse_python_bindings(source: bytes) -> _ScopeBindings:
    root = _parser_for_lang("python").parse(source).root_node
    sb = _ScopeBindings()
    sb.scopes.append((1, root.end_point[0] + 1, {}))

    def resolve_call(call_node: Node, line: int) -> str | None:
        callee = _dotted(call_node.child_by_field_name("function"), source)
        if not callee:
            return None
        if (resolved := _resolve_through_imports(callee, sb.imports)) is not None:
            return resolved
        if "." in callee:
            recv, method = callee.rsplit(".", 1)
            if recv_type := sb.lookup(recv, line):
                return f"{recv_type}.{method}"
        return None

    def walk(node: Node, scope_idx: int) -> None:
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
        elif node.type == "function_definition":
            scope_idx = len(sb.scopes)
            sb.scopes.append((line, node.end_point[0] + 1, {}))
            if (params := node.child_by_field_name("parameters")) is not None:
                for p in params.named_children:
                    if p.type in ("typed_parameter", "typed_default_parameter"):
                        type_n = p.child_by_field_name("type")
                        id_n = next((c for c in p.named_children if c.type == "identifier"), None)
                        if (
                            id_n is not None
                            and type_n is not None
                            and (
                                resolved := _resolve_through_imports(
                                    _unwrap_python_type(type_n, source) or "", sb.imports
                                )
                            )
                        ):
                            sb.add(scope_idx, _text(id_n, source), resolved, line)
        elif node.type == "assignment":
            left, type_n, right = (
                node.child_by_field_name("left"),
                node.child_by_field_name("type"),
                _unwrap_await(node.child_by_field_name("right")),
            )
            if left is not None and left.type in ("identifier", "attribute"):
                bound = (
                    _resolve_through_imports(_unwrap_python_type(type_n, source) or "", sb.imports)
                    if type_n is not None
                    else None
                )
                if bound is None and right is not None and right.type == "call":
                    bound = resolve_call(right, line)
                if bound:
                    sb.add(scope_idx, _text(left, source).strip(), bound, line)
        elif node.type == "with_item":
            val = node.child_by_field_name("value")
            if val is not None and val.type == "as_pattern" and val.named_children:
                expr = _unwrap_await(val.named_children[0])
                target_n = val.child_by_field_name("alias") or next(
                    (c for c in val.named_children if c.type == "as_pattern_target"), None
                )
                if (
                    expr is not None
                    and expr.type == "call"
                    and target_n is not None
                    and (bound := resolve_call(expr, line))
                ):
                    sb.add(scope_idx, _text(target_n, source).strip(), bound, line)
        for child in node.named_children:
            walk(child, scope_idx)

    walk(root, 0)
    return sb


def _parse_ts_bindings(source: bytes, lang: str) -> _ScopeBindings:
    root = _parser_for_lang(lang).parse(source).root_node
    sb = _ScopeBindings()
    sb.scopes.append((1, root.end_point[0] + 1, {}))

    def walk(node: Node, scope_idx: int) -> None:
        line = node.start_point[0] + 1
        if node.type == "import_statement":
            src_n = node.child_by_field_name("source")
            pkg = _text(src_n, source).strip("\"'") if src_n is not None else ""
            clause = next((c for c in node.named_children if c.type == "import_clause"), None)
            if pkg and not pkg.startswith(".") and clause is not None:
                for child in clause.named_children:
                    if child.type == "identifier":
                        name = _text(child, source)
                        sb.imports[name] = f"{pkg}.{name}"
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
        elif node.type in ("function_declaration", "method_definition", "arrow_function"):
            scope_idx = len(sb.scopes)
            sb.scopes.append((line, node.end_point[0] + 1, {}))
            if (params := node.child_by_field_name("parameters")) is not None:
                for p in params.named_children:
                    if p.type in ("required_parameter", "optional_parameter"):
                        pat, type_n = (
                            p.child_by_field_name("pattern"),
                            p.child_by_field_name("type"),
                        )
                        if (
                            pat is not None
                            and type_n is not None
                            and (
                                resolved := _resolve_through_imports(
                                    _unwrap_ts_type(type_n, source) or "", sb.imports
                                )
                            )
                        ):
                            sb.add(scope_idx, _text(pat, source).strip(), resolved, line)
        elif node.type == "variable_declarator":
            name_n, type_n, val_n = (
                node.child_by_field_name("name"),
                node.child_by_field_name("type"),
                _unwrap_await(node.child_by_field_name("value")),
            )
            if name_n is not None and name_n.type == "identifier":
                bound = (
                    _resolve_through_imports(_unwrap_ts_type(type_n, source) or "", sb.imports)
                    if type_n is not None
                    else None
                )
                if bound is None and val_n is not None:
                    field = (
                        "function"
                        if val_n.type == "call_expression"
                        else "constructor"
                        if val_n.type == "new_expression"
                        else None
                    )
                    if field is not None:
                        bound = _resolve_through_imports(
                            _dotted(val_n.child_by_field_name(field), source) or "", sb.imports
                        )
                if bound:
                    sb.add(scope_idx, _text(name_n, source), bound, line)
        for child in node.named_children:
            walk(child, scope_idx)

    walk(root, 0)
    return sb


def resolve_receiver_boundary_candidates(
    fact_rows: list[dict[str, Any]],
    ref_rows: list[dict[str, Any]],
    unresolved_rows: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    *,
    repo: Path | None,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    classifier: BoundaryRuleIndex | None = None,
    eco_by_file: dict[str, str | None] | None = None,
    boundaries: dict[str, dict[str, Any]],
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
    existing_evidence = {tid: set(rec.get("evidence") or ()) for tid, rec in boundaries.items()}
    bindings_cache: dict[str, _ScopeBindings | None] = {}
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
        if file_path not in bindings_cache:
            lang, full_path = _lang_for_path(file_path), repo / file_path
            if lang is None or not full_path.is_file():
                bindings_cache[file_path] = None
            else:
                src = full_path.read_bytes()
                bindings_cache[file_path] = (
                    _parse_python_bindings(src)
                    if lang == "python"
                    else _parse_ts_bindings(src, lang)
                )
        bindings = bindings_cache[file_path]
        if bindings is None or not (receiver_type := bindings.lookup(receiver, line)):
            continue
        token = f"{receiver_type}.{method}"
        classified = active_classifier.classify_token_rule(token, ecosystem=ecos.get(file_path))
        if classified is None:
            continue
        boundary, kind, canonical, label, rule_id = classified
        if (req_rule := request_rules.get(rule_id)) is not None and not is_request_call(
            req_rule, token
        ):
            continue
        target_id = ("ds:" if boundary == "datastore" else "ext:") + canonical
        if (
            f"{file_path}:{line}" in existing_evidence.get(target_id, ())
            or (file_path, line, target_id) in seen
        ):
            continue
        symbol = resolve_enclosing_symbol(symbols_by_file, file_path, line)
        if symbol is None:
            continue
        seen.add((file_path, line, target_id))
        rec = boundaries.setdefault(
            target_id,
            {
                "boundary": boundary,
                "kind": kind,
                "canonical": canonical,
                "label": label,
                "evidence": set(),
                "rule_ids": set(),
            },
        )
        rec["evidence"].add(f"{file_path}:{line}")
        rec["rule_ids"].add(rule_id)
        candidates.append(
            {
                "source_fqname": symbol["fqname"],
                "target": target_id,
                "boundary": boundary,
                "canonical": canonical,
                "boundary_kind": kind,
                "file": file_path,
                "line": line,
                "token": token,
            }
        )
    return candidates
