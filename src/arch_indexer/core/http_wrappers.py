# SPDX-License-Identifier: FSL-1.1-ALv2
"""JS/TS HTTP wrapper detection (1-hop, multi-hop, and 2-hop object-literal)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser

from arch_indexer.core.boundaries import _graph_token_classifier
from arch_indexer.core.js_url import (
    _is_valid_http_url_or_route,
    _strip_ts_type_assertion,
    _url_param_indices,
    resolve_url_expr,
)
from arch_indexer.core.route_link import _QUERY_TEMPLATE_RE
from arch_indexer.core.source_scope import is_js_ts_path, is_test_path, is_tool_config_file
from arch_indexer.enclosing import resolve_enclosing_symbol
from arch_indexer.graph_rules import BoundaryRuleIndex
from arch_indexer.rule_engine import BoundaryRule

_HTTP_ROOT_EXACT = frozenset(
    {
        "fetch",
        "window.fetch",
        "globalthis.fetch",
        "axios",
        "ky",
        "got",
        "superagent",
        "ofetch",
    }
)

_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})

_TS_LANG: Language | None = None
_TSX_LANG: Language | None = None


def _get_ts_parser(file_path: str) -> Parser:
    global _TS_LANG, _TSX_LANG
    if file_path.endswith((".tsx", ".jsx")):
        if _TSX_LANG is None:
            _TSX_LANG = Language(tstypescript.language_tsx())
        return Parser(_TSX_LANG)
    if _TS_LANG is None:
        _TS_LANG = Language(tstypescript.language_typescript())
    return Parser(_TS_LANG)


@dataclass(frozen=True)
class HttpWrapperDef:
    """Metadata describing a detected JS/TS HTTP client wrapper."""

    wrapper_name: str
    file_path: str
    http_method: str | None
    url_param_index: int
    hops: int
    underlying_fetch_site: tuple[str, int]


@dataclass(frozen=True)
class _ObjMethod:
    wrapper_name: str
    file_path: str
    params: list[str]
    start_line: int
    start_col: int
    end_line: int
    end_col: int


def _unquote_arg(text: str) -> str | None:
    s = text.strip()
    if len(s) >= 2 and s[0] in ("'", '"', "`") and s[-1] == s[0]:
        return s[1:-1]
    return None


def _json_obj(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw:
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None
    return None


def _ancestor_classes(
    cls_fq: str,
    base_classes_by_fq: Mapping[str, Sequence[str]],
    max_depth: int = 5,
) -> list[str]:
    """Return ancestor class fqnames in BFS order with cycle and depth guards."""
    ancestors: list[str] = []
    visited: set[str] = {cls_fq}
    queue: list[tuple[str, int]] = [(cls_fq, 0)]
    while queue:
        cur, depth = queue.pop(0)
        if depth >= max_depth:
            continue
        for base_fq in base_classes_by_fq.get(cur, ()):
            if base_fq in visited:
                continue
            visited.add(base_fq)
            ancestors.append(base_fq)
            queue.append((base_fq, depth + 1))
    return ancestors


def _json_list(raw: Any) -> list[Any]:
    parsed = _json_obj(raw)
    return parsed if isinstance(parsed, list) else []


_EXTERNAL_URL_PREFIX_RE = re.compile(r"""^['"`]https?://""", re.IGNORECASE)


def _is_external_absolute_url_arg(arg: Mapping[str, Any]) -> bool:
    txt = str(arg.get("text") or "").strip()
    if _EXTERNAL_URL_PREFIX_RE.match(txt):
        return True
    unquoted = _unquote_arg(txt)
    if unquoted is None:
        return False
    return unquoted.lower().startswith(("http://", "https://"))


def _unwrap_ts_expr(node: Node | None) -> Node | None:
    while node is not None and node.type in (
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "type_assertion",
        "parenthesized_expression",
    ):
        expr = node.child_by_field_name("expression")
        if expr is not None:
            node = expr
        elif node.named_children:
            node = (
                node.named_children[-1] if node.type == "type_assertion" else node.named_children[0]
            )
        else:
            break
    return node


def _node_text(node: Node | None, source: bytes) -> str:
    if node is None:
        return ""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_ts_params(func_node: Node, source: bytes) -> list[str]:
    single = func_node.child_by_field_name("parameter")
    if single is not None:
        if single.type == "identifier":
            name = _node_text(single, source).strip()
            return [name] if name else []
        return ["\x00"]
    params_node = func_node.child_by_field_name("parameters")
    if params_node is None:
        return []
    out: list[str] = []
    for child in params_node.named_children:
        if child.type in ("required_parameter", "optional_parameter", "rest_parameter"):
            pat = child.child_by_field_name("pattern")
            if pat is not None and pat.type == "this":
                continue
            if pat is not None and pat.type == "identifier":
                pname = _node_text(pat, source).strip()
                out.append(pname if pname else "\x00")
            else:
                out.append("\x00")
        elif child.type == "identifier":
            pname = _node_text(child, source).strip()
            out.append(pname if pname else "\x00")
        elif child.type in ("object_pattern", "array_pattern", "rest_pattern"):
            out.append("\x00")
    return out


def _extract_object_literal_methods_from_tree(
    file_path: str, root: Node, source: bytes
) -> list[_ObjMethod]:
    """Extract object-literal method definitions from a parsed JS/TS AST."""
    methods: list[_ObjMethod] = []

    pending: list[Node] = [root]
    while pending:
        node = pending.pop()
        obj_name: str | None = None
        val_node: Node | None = None
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            if name_node is not None and name_node.type == "identifier":
                obj_name = _node_text(name_node, source).strip()
                val_node = _unwrap_ts_expr(node.child_by_field_name("value"))
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                obj_name = _node_text(left, source).strip()
                val_node = _unwrap_ts_expr(node.child_by_field_name("right"))

        if obj_name and val_node is not None and val_node.type == "object":
            for prop in val_node.named_children:
                prop_name: str | None = None
                fn_node: Node | None = None
                if prop.type == "pair":
                    key = prop.child_by_field_name("key")
                    if key is not None:
                        raw_key = _node_text(key, source).strip()
                        prop_name = _unquote_arg(raw_key) if key.type == "string" else raw_key
                    cand = _unwrap_ts_expr(prop.child_by_field_name("value"))
                    if cand is not None and cand.type in ("arrow_function", "function_expression"):
                        fn_node = cand
                elif prop.type == "method_definition":
                    key = prop.child_by_field_name("name")
                    if key is not None:
                        raw_key = _node_text(key, source).strip()
                        prop_name = _unquote_arg(raw_key) if key.type == "string" else raw_key
                    fn_node = prop
                if prop_name and fn_node is not None:
                    methods.append(
                        _ObjMethod(
                            wrapper_name=f"{obj_name}.{prop_name}",
                            file_path=file_path,
                            params=_extract_ts_params(fn_node, source),
                            start_line=fn_node.start_point[0] + 1,
                            start_col=fn_node.start_point[1],
                            end_line=fn_node.end_point[0] + 1,
                            end_col=fn_node.end_point[1],
                        )
                    )

        pending.extend(reversed(node.children))
    return methods


def _extract_object_literal_methods(file_path: str, source: bytes) -> list[_ObjMethod]:
    """Extract object-literal method definitions (e.g. ``const api = { get: (u) => ... }``)."""
    parser = _get_ts_parser(file_path)
    tree = parser.parse(source)
    return _extract_object_literal_methods_from_tree(file_path, tree.root_node, source)


def _extract_singleton_instantiations_from_tree(root: Node, source: bytes) -> list[tuple[str, str]]:
    """Extract top-level ``const x = new ClassName(...)`` bindings as ``(var_name, ctor_name)``."""
    out: list[tuple[str, str]] = []
    for child in root.children:
        decl_container = child
        if child.type == "export_statement":
            decl_container = child.child_by_field_name("declaration") or child
        if decl_container.type not in ("lexical_declaration", "variable_declaration"):
            continue
        for decl in decl_container.children:
            if decl.type != "variable_declarator":
                continue
            name_node = decl.child_by_field_name("name")
            if name_node is None or name_node.type != "identifier":
                continue
            var_name = _node_text(name_node, source).strip()
            val_node = _unwrap_ts_expr(decl.child_by_field_name("value"))
            if not var_name or val_node is None or val_node.type != "new_expression":
                continue
            ctor_node = val_node.child_by_field_name("constructor")
            ctor_name = _node_text(ctor_node, source).strip()
            if ctor_name:
                out.append((var_name, ctor_name))
    return out


def _fact_in_span(fact: Mapping[str, Any], method: _ObjMethod) -> bool:
    line = int(fact["line"])
    col = int(fact.get("col") or 0)
    if line < method.start_line or line > method.end_line:
        return False
    if line == method.start_line and col < method.start_col:
        return False
    return not (line == method.end_line and col > method.end_col)


def _bound_http_verb(args: Sequence[Mapping[str, Any]], url_idxs: set[int]) -> str | None:
    for arg in args:
        if arg.get("pos") in url_idxs:
            continue
        if arg.get("kind") == "literal":
            val = _unquote_arg(str(arg.get("text") or ""))
            if val and val.upper() in _HTTP_VERBS:
                return val.upper()
    return None


def _analyze_http_wrappers(
    all_facts: Sequence[Mapping[str, Any]],
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    symbols_by_fqname: Mapping[str, Mapping[str, Any]],
    rules: Sequence[BoundaryRule] | None,
    *,
    classifier: BoundaryRuleIndex | None = None,
    reference_rows: Sequence[Mapping[str, Any]] | None = None,
    include_tests: bool = False,
    repo: Path | None = None,
) -> dict[str, Any]:
    classify = _graph_token_classifier(rules, classifier)

    def in_wrapper_scope(fpath: str) -> bool:
        return (
            is_js_ts_path(fpath)
            and not is_tool_config_file(fpath)
            and (include_tests or not is_test_path(fpath))
        )

    js_symbols_by_fqname = {
        fq: sym for fq, sym in symbols_by_fqname.items() if in_wrapper_scope(sym["file_path"])
    }
    same_file_by_name: dict[tuple[str, str], list[str]] = {}
    for fq, sym in js_symbols_by_fqname.items():
        sname = str(sym.get("name") or fq.rsplit(".", 1)[-1])
        same_file_by_name.setdefault((sym["file_path"], sname), []).append(fq)

    call_refs_by_point: dict[tuple[str, int, int], list[str]] = {}
    import_refs_by_file: dict[str, set[str]] = {}
    for ref in reference_rows or ():
        rkind = ref.get("ref_kind")
        rpath = ref.get("file_path")
        rfq = ref.get("symbol_fqname")
        if not rpath or not rfq:
            continue
        rpath_s = str(rpath)
        if not in_wrapper_scope(rpath_s):
            continue
        if rkind == "import":
            import_refs_by_file.setdefault(rpath_s, set()).add(str(rfq))
            continue
        if rkind != "call":
            continue
        rline = ref.get("line")
        rcol = ref.get("col")
        if rline is None or rcol is None:
            continue
        call_refs_by_point.setdefault((rpath_s, int(rline), int(rcol)), []).append(str(rfq))

    # Map literal constants and prefix helper functions (e.g. `lsqmApi = (p='') => '/api/...${p}'`).
    literal_consts_by_file: dict[str, dict[str, str]] = {}
    literal_consts_by_fqname: dict[str, str] = {}
    prefix_fns_by_file: dict[str, dict[str, str | tuple[str, str]]] = {}
    prefix_fns_by_fqname: dict[str, str | tuple[str, str]] = {}
    prefix_fn_by_name: dict[str, list[str | tuple[str, str]]] = {}
    for fact in all_facts:
        if fact.get("kind") != "literal_const" or not in_wrapper_scope(fact["file_path"]):
            continue
        payload = _json_obj(fact.get("args_json"))
        if not isinstance(payload, dict) or not fact.get("name_text"):
            continue
        val = payload.get("value")
        if not isinstance(val, str):
            continue
        fpath = str(fact["file_path"])
        name = str(fact["name_text"])
        fq = str(fact.get("name_fqname") or "")
        if payload.get("prefix_fn"):
            suffix = payload.get("suffix")
            spec: str | tuple[str, str] = (val, str(suffix)) if isinstance(suffix, str) else val
            prefix_fns_by_file.setdefault(fpath, {})[name] = spec
            prefix_fn_by_name.setdefault(name, []).append(spec)
            if fq:
                prefix_fns_by_fqname[fq] = spec
        else:
            literal_consts_by_file.setdefault(fpath, {})[name] = val
            if fq:
                literal_consts_by_fqname[fq] = val

    imported_consts_by_file: dict[str, dict[str, str]] = {}
    imported_helpers_by_file: dict[str, dict[str, str | tuple[str, str]]] = {}
    for ref in reference_rows or ():
        if ref.get("ref_kind") != "import":
            continue
        rpath = str(ref.get("file_path") or "")
        rfq = str(ref.get("symbol_fqname") or "")
        if not rpath or not rfq:
            continue
        ident = rfq.rsplit(".", 1)[-1]
        if rfq in literal_consts_by_fqname:
            imported_consts_by_file.setdefault(rpath, {})[ident] = literal_consts_by_fqname[rfq]
        if rfq in prefix_fns_by_fqname:
            imported_helpers_by_file.setdefault(rpath, {})[ident] = prefix_fns_by_fqname[rfq]

    http_root_cache: dict[tuple[str | None, str], bool] = {}

    def is_http_root_call(fact: Mapping[str, Any]) -> bool:
        name = str(fact.get("name_text") or "")
        name_fq = fact.get("name_fqname")
        cache_key = (str(name_fq) if name_fq else None, name)
        cached = http_root_cache.get(cache_key)
        if cached is not None:
            return cached
        lowered = name.lower()
        res = False
        if lowered in _HTTP_ROOT_EXACT or lowered.startswith("axios."):
            res = True
        else:
            for candidate in (name_fq, name):
                if candidate:
                    cls = classify(str(candidate), ecosystem="npm")
                    if cls is not None and cls[1] == "http_api":
                        res = True
                        break
        http_root_cache[cache_key] = res
        return res

    call_facts = [
        f for f in all_facts if f.get("kind") == "call" and in_wrapper_scope(f["file_path"])
    ]
    wrapper_params: dict[str, set[int]] = {}
    wrapper_hops: dict[str, int] = {}
    wrapper_fetch_sites: dict[str, tuple[str, int]] = {}
    wrapper_methods_by_fq: dict[str, str] = {}
    wrapper_internal_sites: set[tuple[str, int]] = set()
    wrapper_defs: dict[str, HttpWrapperDef] = {}

    file_lines_cache: dict[str, list[str] | None] = {}

    def _get_file_lines(fpath: str) -> list[str] | None:
        if repo is None:
            return None
        if fpath not in file_lines_cache:
            abs_path = repo / fpath
            try:
                file_lines_cache[fpath] = abs_path.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
            except OSError:
                file_lines_cache[fpath] = None
        return file_lines_cache[fpath]

    calls_by_enclosing: dict[str, list[Mapping[str, Any]]] = {}
    calls_with_enclosing: list[tuple[Mapping[str, Any], Mapping[str, Any] | None]] = []

    for fact in call_facts:
        enc = resolve_enclosing_symbol(
            symbols_by_file, fact["file_path"], int(fact["line"]), fact.get("col")
        )
        calls_with_enclosing.append((fact, enc))
        if enc is None or enc["fqname"] not in js_symbols_by_fqname:
            continue
        calls_by_enclosing.setdefault(enc["fqname"], []).append(fact)

    # Extract object-literal methods and class singleton instantiations from JS/TS source files.
    obj_methods_by_file: dict[str, list[_ObjMethod]] = {}
    raw_singletons_by_file: dict[str, list[tuple[str, str]]] = {}
    if repo is not None:
        candidate_files = {f["file_path"] for f in call_facts} | {
            fp for fp in symbols_by_file if in_wrapper_scope(fp)
        }
        for rel_path in sorted(candidate_files):
            abs_path = repo / rel_path
            if not abs_path.is_file():
                continue
            try:
                source = abs_path.read_bytes()
            except OSError:
                continue
            tree = _get_ts_parser(rel_path).parse(source)
            parsed = _extract_object_literal_methods_from_tree(rel_path, tree.root_node, source)
            if parsed:
                obj_methods_by_file[rel_path] = parsed
            singletons = _extract_singleton_instantiations_from_tree(tree.root_node, source)
            if singletons:
                raw_singletons_by_file[rel_path] = singletons

    def _resolve_singleton_class(fpath: str, ctor_name: str) -> str | None:
        for cand in same_file_by_name.get((fpath, ctor_name), ()):
            if js_symbols_by_fqname[cand].get("kind") == "class":
                return cand
        for cand in same_file_by_name.get((fpath, ctor_name), ()):
            return cand
        if "." not in ctor_name:
            for imp in import_refs_by_file.get(fpath, ()):
                imp_norm = _EXT_IN_REF_RE.sub("", imp)
                if imp_norm in js_symbols_by_fqname and (
                    imp_norm.endswith(f".{ctor_name}")
                    or js_symbols_by_fqname[imp_norm].get("name") == ctor_name
                ):
                    return imp_norm
        return None

    singletons_by_file: dict[tuple[str, str], str] = {}
    singletons_by_fqname: dict[str, str] = {}
    for fpath, pairs in raw_singletons_by_file.items():
        no_ext = Path(fpath).with_suffix("").as_posix().replace("/", ".")
        prefixes = (no_ext, no_ext[: -len(".index")]) if no_ext.endswith(".index") else (no_ext,)
        for var_name, ctor_name in pairs:
            cls_fq = _resolve_singleton_class(fpath, ctor_name)
            if cls_fq is None:
                continue
            singletons_by_file[(fpath, var_name)] = cls_fq
            for mp in prefixes:
                singletons_by_fqname[f"{mp}.{var_name}"] = cls_fq

    # Level 0 wrappers directly calling fetch/axios/httpClient with a URL param.
    for enc_fq, facts_list in calls_by_enclosing.items():
        for fact in facts_list:
            if not is_http_root_call(fact):
                continue
            args = _json_list(fact.get("args_json"))
            if args and _is_external_absolute_url_arg(args[0]):
                continue
            extra = _json_obj(fact.get("extra_json"))
            params = extra.get("enclosing_params") if isinstance(extra, dict) else None
            if not isinstance(params, list) or not params:
                continue
            p_idxs = _url_param_indices(args, params, {0})
            if not p_idxs and args:
                arg0 = next((a for a in args if a.get("pos") == 0), None)
                arg0_txt = str(arg0.get("text") or "").strip() if isinstance(arg0, Mapping) else ""
                if arg0_txt and _IDENT_RE.fullmatch(arg0_txt):
                    enc_sym = js_symbols_by_fqname[enc_fq]
                    start_line = enc_sym.get("start_line")
                    lines = (
                        _get_file_lines(str(fact["file_path"])) if start_line is not None else None
                    )
                    if lines is not None:
                        rhs = _extract_local_var_rhs(
                            lines, int(start_line), int(fact["line"]), arg0_txt
                        )
                        if rhs is not None and not _is_external_absolute_url_arg({"text": rhs}):
                            p_idxs = _url_param_indices([{"pos": 0, "text": rhs}], params, {0})
            if p_idxs:
                site = (str(fact["file_path"]), int(fact["line"]))
                wrapper_params.setdefault(enc_fq, set()).update(p_idxs)
                wrapper_hops.setdefault(enc_fq, 1)
                wrapper_fetch_sites.setdefault(enc_fq, site)
                wrapper_internal_sites.add(site)
                sym = js_symbols_by_fqname[enc_fq]
                wname = str(sym.get("name") or enc_fq.rsplit(".", 1)[-1])
                http_method = extra.get("http_method") if isinstance(extra, dict) else None
                if http_method:
                    wrapper_methods_by_fq.setdefault(enc_fq, str(http_method).upper())
                wrapper_defs.setdefault(
                    wname,
                    HttpWrapperDef(
                        wrapper_name=wname,
                        file_path=str(fact["file_path"]),
                        http_method=http_method,
                        url_param_index=min(p_idxs),
                        hops=1,
                        underlying_fetch_site=site,
                    ),
                )

    base_classes_by_fq: dict[str, list[str]] = {}
    for fact in all_facts:
        if fact.get("kind") != "inherits":
            continue
        fpath = str(fact.get("file_path") or "")
        if not in_wrapper_scope(fpath):
            continue
        args_obj = _json_obj(fact.get("args_json"))
        if not isinstance(args_obj, dict):
            continue
        if args_obj.get("relation") != "extends":
            continue
        child_fq = str(args_obj.get("child_fqname") or fact.get("enclosing_fqname") or "").strip()
        if not child_fq:
            continue
        base_fq = str(args_obj.get("base_fqname") or fact.get("name_fqname") or "").strip()
        base_name = str(args_obj.get("base_name") or fact.get("name_text") or "").strip()
        if base_fq not in js_symbols_by_fqname and base_name:
            resolved_base = _resolve_singleton_class(fpath, base_name)
            if resolved_base is not None:
                base_fq = resolved_base
        if base_fq and base_fq not in base_classes_by_fq.get(child_fq, ()):
            base_classes_by_fq.setdefault(child_fq, []).append(base_fq)

    def resolve_call_target_fqs(fact: Mapping[str, Any], enc_fq: str | None = None) -> list[str]:
        out: list[str] = []

        def add_target(fq: str | None) -> None:
            if fq and fq in js_symbols_by_fqname and fq not in out:
                out.append(fq)

        add_target(fact.get("name_fqname"))

        fpath = fact["file_path"]
        extra = _json_obj(fact.get("extra_json"))
        callee_line = extra.get("callee_line") if isinstance(extra, dict) else None
        callee_col = extra.get("callee_col") if isinstance(extra, dict) else None
        point_refs: list[str] = []
        if callee_line is not None and callee_col is not None:
            point_refs = call_refs_by_point.get((fpath, int(callee_line), int(callee_col)), [])
        else:
            col = fact.get("col")
            if col is not None:
                point_refs = call_refs_by_point.get((fpath, int(fact["line"]), int(col)), [])
        for cand in point_refs:
            add_target(cand)

        nt = str(fact.get("name_text") or "").strip()
        short = nt.rsplit(".", 1)[-1]
        if "." not in nt:
            for cand in same_file_by_name.get((fpath, nt), ()):
                if js_symbols_by_fqname[cand].get("kind") != "method":
                    add_target(cand)
        elif nt.startswith("this.") and nt.count(".") == 1:
            if enc_fq and "." in enc_fq:
                cls_fq = enc_fq.rsplit(".", 1)[0]
                own_fq = f"{cls_fq}.{short}"
                if own_fq in js_symbols_by_fqname:
                    add_target(own_fq)
                else:
                    for anc_fq in _ancestor_classes(cls_fq, base_classes_by_fq):
                        anc_method_fq = f"{anc_fq}.{short}"
                        if anc_method_fq in js_symbols_by_fqname:
                            add_target(anc_method_fq)
                            break
        else:
            for cand in same_file_by_name.get((fpath, short), ()):
                if cand.endswith(f".{nt}"):
                    add_target(cand)
            # Textual singleton fallback only when the indexer recorded no reference at the
            # callee: a recorded but unresolved ref means the receiver is a shadowing local.
            head, rest = nt.split(".", 1)
            if not point_refs and (fpath, head) in singletons_by_file:
                add_target(f"{singletons_by_file[(fpath, head)]}.{rest}")
            for imp in () if point_refs else import_refs_by_file.get(fpath, ()):
                imp_norm = _EXT_IN_REF_RE.sub("", imp)
                if imp_norm.rsplit(".", 1)[-1] == head and imp_norm in singletons_by_fqname:
                    add_target(f"{singletons_by_fqname[imp_norm]}.{rest}")
        nfq = str(fact.get("name_fqname") or "").strip()
        if not point_refs and nfq and "." in nfq:
            nfq_head, nfq_rest = nfq.rsplit(".", 1)
            if nfq_head in singletons_by_fqname:
                add_target(f"{singletons_by_fqname[nfq_head]}.{nfq_rest}")
        return out

    # Propagate 1..3 hops for layered symbol wrappers (e.g. apiRequest -> trackedFetch -> fetch).
    for _hop in range(3):
        changed = False
        for enc_fq, facts_list in calls_by_enclosing.items():
            for fact in facts_list:
                targets = resolve_call_target_fqs(fact, enc_fq)
                matched_targets = [t for t in targets if t in wrapper_params]
                if not matched_targets:
                    continue
                target_idxs: set[int] = set()
                for t in matched_targets:
                    target_idxs.update(wrapper_params[t])
                extra = _json_obj(fact.get("extra_json"))
                enc_params = extra.get("enclosing_params") if isinstance(extra, dict) else None
                if not isinstance(enc_params, list):
                    continue
                args = _json_list(fact.get("args_json"))
                for p_idx in _url_param_indices(args, enc_params, target_idxs):
                    if p_idx not in wrapper_params.get(enc_fq, ()):
                        wrapper_params.setdefault(enc_fq, set()).add(p_idx)
                        first_t = matched_targets[0]
                        wrapper_hops.setdefault(enc_fq, wrapper_hops.get(first_t, 1) + 1)
                        if first_t in wrapper_fetch_sites:
                            wrapper_fetch_sites.setdefault(enc_fq, wrapper_fetch_sites[first_t])
                        if enc_fq in wrapper_fetch_sites:
                            sym = js_symbols_by_fqname[enc_fq]
                            wname = str(sym.get("name") or enc_fq.rsplit(".", 1)[-1])
                            http_method = (
                                _bound_http_verb(args, target_idxs)
                                or (extra.get("http_method") if isinstance(extra, dict) else None)
                                or next(
                                    (
                                        wrapper_methods_by_fq[t]
                                        for t in matched_targets
                                        if t in wrapper_methods_by_fq
                                    ),
                                    None,
                                )
                            )
                            if http_method:
                                wrapper_methods_by_fq.setdefault(enc_fq, str(http_method).upper())
                            wrapper_defs.setdefault(
                                wname,
                                HttpWrapperDef(
                                    wrapper_name=wname,
                                    file_path=str(sym["file_path"]),
                                    http_method=http_method,
                                    url_param_index=min(wrapper_params[enc_fq]),
                                    hops=wrapper_hops[enc_fq],
                                    underlying_fetch_site=wrapper_fetch_sites[enc_fq],
                                ),
                            )
                        changed = True
        if not changed:
            break

    # Detect 1-hop and 2-hop object-literal method wrappers.
    obj_wrapper_defs: dict[tuple[str, str], HttpWrapperDef] = {}
    for fpath, obj_methods in obj_methods_by_file.items():
        file_calls = [f for f in call_facts if f["file_path"] == fpath]
        for obj_m in obj_methods:
            if not obj_m.params:
                continue
            for fact in file_calls:
                if not _fact_in_span(fact, obj_m):
                    continue
                args = _json_list(fact.get("args_json"))
                if is_http_root_call(fact):
                    if args and _is_external_absolute_url_arg(args[0]):
                        continue
                    p_idxs = _url_param_indices(args, obj_m.params, {0})
                    if p_idxs:
                        site = (fpath, int(fact["line"]))
                        extra = _json_obj(fact.get("extra_json"))
                        http_method = extra.get("http_method") if isinstance(extra, dict) else None
                        wdef = HttpWrapperDef(
                            wrapper_name=obj_m.wrapper_name,
                            file_path=fpath,
                            http_method=http_method,
                            url_param_index=min(p_idxs),
                            hops=1,
                            underlying_fetch_site=site,
                        )
                        wrapper_internal_sites.add(site)
                        obj_wrapper_defs[(fpath, obj_m.wrapper_name)] = wdef
                        wrapper_defs.setdefault(obj_m.wrapper_name, wdef)
                    continue

                targets = resolve_call_target_fqs(fact, None)
                matched = [t for t in targets if t in wrapper_params]
                if not matched:
                    continue
                first_t = matched[0]
                t_idxs = wrapper_params[first_t]
                p_idxs = _url_param_indices(args, obj_m.params, t_idxs)
                if p_idxs and first_t in wrapper_fetch_sites:
                    extra = _json_obj(fact.get("extra_json"))
                    http_method = _bound_http_verb(args, t_idxs) or (
                        extra.get("http_method") if isinstance(extra, dict) else None
                    )
                    wdef = HttpWrapperDef(
                        wrapper_name=obj_m.wrapper_name,
                        file_path=fpath,
                        http_method=http_method,
                        url_param_index=min(p_idxs),
                        hops=1 + wrapper_hops.get(first_t, 1),
                        underlying_fetch_site=wrapper_fetch_sites[first_t],
                    )
                    obj_wrapper_defs[(fpath, obj_m.wrapper_name)] = wdef
                    wrapper_defs.setdefault(obj_m.wrapper_name, wdef)

    return {
        "wrapper_params": wrapper_params,
        "wrapper_defs": wrapper_defs,
        "wrapper_methods_by_fq": wrapper_methods_by_fq,
        "obj_wrapper_defs": obj_wrapper_defs,
        "obj_methods_by_file": obj_methods_by_file,
        "import_refs_by_file": import_refs_by_file,
        "wrapper_internal_sites": wrapper_internal_sites,
        "js_symbols_by_fqname": js_symbols_by_fqname,
        "literal_consts_by_file": literal_consts_by_file,
        "literal_consts_by_fqname": literal_consts_by_fqname,
        "prefix_fns_by_file": prefix_fns_by_file,
        "prefix_fn_by_name": prefix_fn_by_name,
        "imported_consts_by_file": imported_consts_by_file,
        "imported_helpers_by_file": imported_helpers_by_file,
        "calls_with_enclosing": calls_with_enclosing,
        "resolve_call_target_fqs": resolve_call_target_fqs,
        "get_file_lines": _get_file_lines,
    }


def detect_http_wrappers(
    facts: Sequence[Mapping[str, Any]],
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    repo: Path | None = None,
) -> tuple[dict[str, HttpWrapperDef], set[tuple[str, int]]]:
    """Detect JS/TS HTTP wrappers (1-hop, multi-hop, and 2-hop object-literal).

    Returns ``(wrappers_by_name, wrapper_internal_sites)`` where
    ``wrapper_internal_sites`` holds ``(file_path, line)`` pairs of underlying
    relative-URL ``fetch``/HTTP-client calls inside wrappers.
    """
    symbols_by_fqname: dict[str, dict[str, Any]] = {}
    for fpath, syms in symbols_by_file.items():
        for sym in syms:
            fq = sym.get("fqname")
            if fq:
                s_copy = dict(sym)
                s_copy.setdefault("file_path", fpath)
                symbols_by_fqname[str(fq)] = s_copy

    analysis = _analyze_http_wrappers(
        facts,
        symbols_by_file,
        symbols_by_fqname,
        None,
        repo=repo,
    )
    return analysis["wrapper_defs"], analysis["wrapper_internal_sites"]


_EXT_IN_REF_RE = re.compile(r"\.(?:[cm]?[jt]sx?)(?=\.|$)")
_IDENT_RE = re.compile(r"^[A-Za-z_]\w*$")
_TRAILING_TEMPLATE_IDENT_RE = re.compile(r"(?<!/)\$\{\s*([A-Za-z_]\w*)\s*\}`$")


def _with_hoisted_query_const(
    expr_text: str,
    lines: Sequence[str],
    start_line: int,
    call_line: int,
    local_consts: Mapping[str, str],
) -> dict[str, str] | Mapping[str, str]:
    """Return ``local_consts`` with ``{ident: ''}`` if trailing ``${ident}`` is a query var."""
    s = _strip_ts_type_assertion(expr_text)
    if not (s.startswith("`") and s.endswith("`")):
        return local_consts
    m = _TRAILING_TEMPLATE_IDENT_RE.search(s)
    if not m:
        return local_consts
    ident = m.group(1)
    if ident in local_consts:
        return local_consts
    rhs = _extract_local_var_rhs(lines, start_line, call_line, ident)
    if rhs is None:
        return local_consts
    rhs_s = rhs.lstrip()
    if rhs_s.startswith(("`?", "'?", '"?')) or _QUERY_TEMPLATE_RE.search(rhs_s) is not None:
        return {**local_consts, ident: ""}
    return local_consts


def _slice_before_token(text: str, *, stop_semicolon: bool = False) -> str:
    """Return ``text`` up to the first ``//`` (and ``;`` if requested) outside quotes."""
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"', "`"):
            quote = ch
        elif (ch == "/" and i + 1 < n and text[i + 1] == "/") or (stop_semicolon and ch == ";"):
            return text[:i]
        i += 1
    return text


def _extract_local_var_rhs(
    lines: Sequence[str], start_line: int, call_line: int, ident: str
) -> str | None:
    """Return RHS expression for nearest preceding ``const``/``let``/``var`` ``ident`` in span."""
    decl_re = re.compile(rf"\b(?:const|let|var)\s+{re.escape(ident)}(?:\s*:\s*[^=;]+)?\s*=\s*")
    lo = max(1, start_line)
    hi = min(call_line, len(lines))
    for ln_idx in range(hi - 1, lo - 2, -1):
        line_text = lines[ln_idx]
        stripped = line_text.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        clean_line = _slice_before_token(line_text)
        m = decl_re.search(clean_line)
        if not m:
            continue
        rest = clean_line[m.end() :].strip()
        if not rest and ln_idx + 1 < hi:
            next_stripped = lines[ln_idx + 1].strip()
            if next_stripped and not next_stripped.startswith(("//", "/*", "*")):
                rest = _slice_before_token(next_stripped).strip()
        rhs = _slice_before_token(rest, stop_semicolon=True).strip()
        if rhs:
            return rhs
    return None


def _shared_dir_prefix_len(a: str, b: str) -> int:
    pa = Path(a).parent.parts
    pb = Path(b).parent.parts
    n = 0
    for xa, xb in zip(pa, pb, strict=False):
        if xa != xb:
            break
        n += 1
    return n


def _wdef_module_segments(file_path: str) -> tuple[tuple[str, ...], ...]:
    no_ext = Path(file_path).with_suffix("").as_posix()
    segs = tuple(p for p in no_ext.split("/") if p)
    if segs and segs[-1] == "index" and len(segs) > 1:
        return (segs, segs[:-1])
    return (segs,)


def _nfq_module_segments(nfq: str, nt: str) -> tuple[str, ...]:
    if ".default." in nfq:
        mod_part = nfq.split(".default.", 1)[0]
    elif nt and nfq.endswith(f".{nt}"):
        mod_part = nfq[: -len(f".{nt}")]
    else:
        return ()
    mod_part = _EXT_IN_REF_RE.sub("", mod_part)
    raw_segs = mod_part.split("/") if "/" in mod_part else mod_part.split(".")
    return tuple(s for s in raw_segs if s and s not in (".", "..") and not s.startswith(("@", "~")))


def _http_wrappers(
    all_facts: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    entrypoint_rows: list[dict[str, Any]],
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None,
    *,
    classifier: BoundaryRuleIndex | None = None,
    reference_rows: list[dict[str, Any]] | None = None,
    include_tests: bool = False,
    repo: Path | None = None,
    analysis: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Detect in-repo JS/TS HTTP client wrappers and emit synthetic ``fe:`` caller entries/edges."""
    if analysis is None:
        analysis = _analyze_http_wrappers(
            all_facts,
            symbols_by_file,
            symbols_by_fqname,
            rules,
            classifier=classifier,
            reference_rows=reference_rows,
            include_tests=include_tests,
            repo=repo,
        )
    wrapper_params: dict[str, set[int]] = analysis["wrapper_params"]
    obj_wrapper_defs: dict[tuple[str, str], HttpWrapperDef] = analysis["obj_wrapper_defs"]
    if not wrapper_params and not obj_wrapper_defs:
        return [], []

    import_refs_by_file: dict[str, set[str]] = analysis["import_refs_by_file"]
    js_symbols_by_fqname: dict[str, dict[str, Any]] = analysis["js_symbols_by_fqname"]
    literal_consts_by_file: dict[str, dict[str, str]] = analysis["literal_consts_by_file"]
    literal_consts_by_fqname: dict[str, str] = analysis["literal_consts_by_fqname"]
    prefix_fns_by_file: dict[str, dict[str, str | tuple[str, str]]] = analysis["prefix_fns_by_file"]
    prefix_fn_by_name: dict[str, list[str | tuple[str, str]]] = analysis["prefix_fn_by_name"]
    imported_consts_by_file: dict[str, dict[str, str]] = analysis["imported_consts_by_file"]
    imported_helpers_by_file: dict[str, dict[str, str | tuple[str, str]]] = analysis[
        "imported_helpers_by_file"
    ]
    calls_with_enclosing = analysis["calls_with_enclosing"]
    resolve_call_target_fqs = analysis["resolve_call_target_fqs"]
    wrapper_methods_by_fq: dict[str, str] = analysis.get("wrapper_methods_by_fq", {})
    obj_methods_by_file: dict[str, list[_ObjMethod]] = analysis.get("obj_methods_by_file", {})
    _get_file_lines = analysis.get("get_file_lines")

    def _module_prefixes(fpath: str) -> tuple[str, ...]:
        no_ext = Path(fpath).with_suffix("").as_posix().replace("/", ".")
        if no_ext.endswith(".index"):
            return (no_ext, no_ext[: -len(".index")])
        return (no_ext,)

    obj_wrappers_by_fqname: dict[str, HttpWrapperDef] = {}
    obj_wrappers_by_name: dict[str, list[HttpWrapperDef]] = {}
    for (wpath, wname), wdef in obj_wrapper_defs.items():
        obj_wrappers_by_name.setdefault(wname, []).append(wdef)
        for mp in _module_prefixes(wpath):
            obj_wrappers_by_fqname[f"{mp}.{wname}"] = wdef

    def _matches_wdef_mod_segs(wdef: HttpWrapperDef, mod_segs: tuple[str, ...]) -> bool:
        return any(
            len(wsegs) >= len(mod_segs) and wsegs[-len(mod_segs) :] == mod_segs
            for wsegs in _wdef_module_segments(wdef.file_path)
        )

    def _matches_wdef_imports(wdef: HttpWrapperDef, imports: set[str], obj_root: str) -> bool:
        prefixes = _module_prefixes(wdef.file_path)
        wsegs_list = _wdef_module_segments(wdef.file_path)
        for imp in imports:
            imp_norm = _EXT_IN_REF_RE.sub("", imp)
            if any(imp_norm == f"{mp}.{obj_root}" for mp in prefixes):
                return True
            if "." not in imp_norm:
                continue
            imp_mod, imp_sym = imp_norm.rsplit(".", 1)
            if imp_sym not in (obj_root, "default"):
                continue
            imp_segs = tuple(s for s in imp_mod.split(".") if s and not s.startswith(("@", "~")))
            if imp_segs and any(
                len(wsegs) >= len(imp_segs) and wsegs[-len(imp_segs) :] == imp_segs
                for wsegs in wsegs_list
            ):
                return True
        return False

    def _match_obj_wrapper(fact: Mapping[str, Any], fpath: str) -> HttpWrapperDef | None:
        nt = str(fact.get("name_text") or "").strip()
        if not nt:
            return None
        if (fpath, nt) in obj_wrapper_defs:
            return obj_wrapper_defs[(fpath, nt)]
        nfq = str(fact.get("name_fqname") or "").strip()
        if nfq and nfq in obj_wrappers_by_fqname:
            return obj_wrappers_by_fqname[nfq]
        candidates = list(obj_wrappers_by_name.get(nt, ()))
        if ".default." in nfq:
            method = nfq.split(".default.", 1)[1]
            if method:
                seen = {(w.file_path, w.wrapper_name) for w in candidates}
                for wdef in obj_wrapper_defs.values():
                    if (
                        wdef.wrapper_name.rsplit(".", 1)[-1] == method
                        and (wdef.file_path, wdef.wrapper_name) not in seen
                    ):
                        candidates.append(wdef)
                        seen.add((wdef.file_path, wdef.wrapper_name))
        if not candidates:
            return None
        mod_segs = _nfq_module_segments(nfq, nt) if nfq else ()
        imports = import_refs_by_file.get(fpath, set())
        obj_root = nt.split(".", 1)[0]
        matched = [
            wdef
            for wdef in candidates
            if (mod_segs and _matches_wdef_mod_segs(wdef, mod_segs))
            or (imports and _matches_wdef_imports(wdef, imports, obj_root))
        ]
        if not matched:
            return None
        if len(matched) == 1:
            return matched[0]
        best_len = max(_shared_dir_prefix_len(fpath, w.file_path) for w in matched)
        if best_len == 0:
            return None
        best = [w for w in matched if _shared_dir_prefix_len(fpath, w.file_path) == best_len]
        return best[0] if len(best) == 1 else None

    if _get_file_lines is None:
        file_lines_cache: dict[str, list[str] | None] = {}

        def _get_file_lines(fpath: str) -> list[str] | None:
            if repo is None:
                return None
            if fpath not in file_lines_cache:
                abs_path = repo / fpath
                try:
                    file_lines_cache[fpath] = abs_path.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines()
                except OSError:
                    file_lines_cache[fpath] = None
            return file_lines_cache[fpath]

    known_route_prefixes: set[str] = {"api"}
    for ep in entrypoint_rows:
        if ep.get("kind") == "api_call":
            continue
        ep_path = str(ep.get("route_or_trigger") or ep.get("path") or "").strip()
        if ep_path.startswith("/") and len(ep_path) > 1:
            first_seg = ep_path[1:].split("/", 1)[0].split("?", 1)[0].strip()
            if first_seg and not first_seg.startswith("{") and first_seg.isalnum():
                known_route_prefixes.add(first_seg)

    def _normalize_relative_api_route(url_val: str) -> str:
        if (
            url_val
            and not url_val.startswith(("/", "http://", "https://", "*/"))
            and "/" in url_val
        ):
            first_seg = url_val.split("/", 1)[0].split("?", 1)[0]
            if first_seg in known_route_prefixes:
                return f"/{url_val}"
        return url_val

    def resolve_url_arg(
        arg: dict[str, Any],
        file_path: str,
        enc: Mapping[str, Any] | None = None,
        call_line: int = 0,
        call_fact: Mapping[str, Any] | None = None,
    ) -> str | None:
        raw_txt = str(arg.get("text") or "").strip()
        kind = arg.get("kind")
        if kind == "literal":
            return _unquote_arg(raw_txt)
        local_consts = literal_consts_by_file.get(file_path, {})
        imported_consts = imported_consts_by_file.get(file_path, {})
        helpers: dict[str, str | tuple[str, str]] = {
            fn_name: vals[0] for fn_name, vals in prefix_fn_by_name.items() if len(vals) == 1
        }
        helpers.update(imported_helpers_by_file.get(file_path, {}))
        helpers.update(prefix_fns_by_file.get(file_path, {}))
        if kind in ("ref", "other"):
            raw_txt = _strip_ts_type_assertion(raw_txt)
            lines = _get_file_lines(file_path) if call_line > 0 else None
            start_line: int | None = None
            if enc is not None:
                start_line = int(enc["start_line"])
            elif call_fact is not None:
                start_line = max(
                    (
                        obj_m.start_line
                        for obj_m in obj_methods_by_file.get(file_path, ())
                        if _fact_in_span(call_fact, obj_m)
                    ),
                    default=None,
                )
            if lines is not None and start_line is not None and _IDENT_RE.fullmatch(raw_txt):
                rhs = _extract_local_var_rhs(lines, start_line, call_line, raw_txt)
                if rhs is not None:
                    rhs_consts = _with_hoisted_query_const(
                        rhs, lines, start_line, call_line, local_consts
                    )
                    return resolve_url_expr(rhs, rhs_consts, imported_consts, helper_env=helpers)
            if kind == "ref":
                ref_fq = str(arg.get("ref_fqname") or "")
                if ref_fq and ref_fq in literal_consts_by_fqname:
                    val = literal_consts_by_fqname[ref_fq]
                    resolved = resolve_url_expr(
                        val, local_consts, imported_consts, helper_env=helpers
                    )
                    return resolved if resolved is not None else val
            expr_consts = (
                _with_hoisted_query_const(raw_txt, lines, start_line, call_line, local_consts)
                if lines is not None and start_line is not None
                else local_consts
            )
            return resolve_url_expr(raw_txt, expr_consts, imported_consts, helper_env=helpers)
        return None

    existing_api_sites = {
        (ep["file_path"], int(ep["line"])) for ep in entrypoint_rows if ep.get("kind") == "api_call"
    }
    wrapper_calls: list[dict[str, Any]] = []
    wrapper_caller_edges: list[dict[str, Any]] = []
    seen_sites: set[tuple[str, int, str]] = set()

    for fact, enc in calls_with_enclosing:
        fpath = fact["file_path"]
        line = int(fact["line"])
        targets = resolve_call_target_fqs(fact, enc["fqname"] if enc else None)
        matched_targets: list[str] = []
        matched_idxs: set[int] = set()
        for t in targets:
            if t in wrapper_params:
                matched_targets.append(t)
                matched_idxs.update(wrapper_params[t])

        matched_obj_def: HttpWrapperDef | None = None
        if not matched_idxs and obj_wrapper_defs:
            matched_obj_def = _match_obj_wrapper(fact, fpath)
            if matched_obj_def is not None:
                matched_idxs.add(matched_obj_def.url_param_index)

        if not matched_idxs:
            continue
        if (fpath, line) in existing_api_sites:
            continue
        args = _json_list(fact.get("args_json"))
        url_val: str | None = None
        for arg in args:
            if arg.get("pos") in matched_idxs:
                url_val = resolve_url_arg(arg, fpath, enc=enc, call_line=line, call_fact=fact)
                if url_val:
                    break
        if url_val:
            url_val = _normalize_relative_api_route(url_val)
        if not url_val or not _is_valid_http_url_or_route(url_val):
            continue
        extra = _json_obj(fact.get("extra_json"))
        http_method = extra.get("http_method") if isinstance(extra, dict) else None
        if not http_method and matched_targets:
            for t in matched_targets:
                if t in wrapper_methods_by_fq:
                    http_method = wrapper_methods_by_fq[t]
                    break
        if not http_method and matched_obj_def is not None:
            http_method = matched_obj_def.http_method
        if not http_method:
            http_method = _bound_http_verb(args, matched_idxs)
        key = (fpath, line, url_val)
        if key in seen_sites:
            continue
        seen_sites.add(key)

        fe_id = f"fe:{http_method or 'CALL'}:{url_val}@{fpath}:{line}"
        wrapper_calls.append(
            {
                "id": fe_id,
                "file": fpath,
                "line": line,
                "method": http_method,
                "path": url_val,
                "caller_fqname": enc["fqname"] if enc else None,
            }
        )
        if enc is not None and enc["fqname"] in js_symbols_by_fqname:
            wrapper_caller_edges.append(
                {
                    "caller_fqname": enc["fqname"],
                    "fe_id": fe_id,
                    "file": fpath,
                    "line": line,
                }
            )

    return wrapper_calls, wrapper_caller_edges
