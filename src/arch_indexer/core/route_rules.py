# SPDX-License-Identifier: FSL-1.1-ALv2
"""Declarative framework route-pack engine, coverage matrix, and RouteSource."""

from __future__ import annotations

import ast
import importlib.resources
import json
import re
import sqlite3
import textwrap
import tomllib
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from tree_sitter import Node, Parser

from arch_indexer.core.ast_roles import _get_language
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.source_scope import is_test_path, is_vendor_path

_SUPPORTED_PRIMITIVES = frozenset({"controller_decorator", "fluent_builder"})
_MANIFEST_NAMES = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "Cargo.toml",
    "package.json",
    "go.mod",
)
_EXAMPLE_RE = re.compile(
    r"^(?P<fw>[a-z0-9_+-]+)::(?:(?P<cls>[A-Za-z_][A-Za-z0-9_]*)"
    r"\((?P<base>[A-Za-z_][A-Za-z0-9_.]*)\)(?:\[path=(?P<cpath>'[^']*'|\"[^\"]*\")\])?::)?"
    r"(?P<target>.+?)\s*->\s*(?P<expected>.+)$"
)


@dataclass(frozen=True)
class RoutePack:
    """Declarative framework route extraction pack loaded from ``routes.toml``."""

    id: str
    framework: str
    language: str
    primitive: str
    kind: str
    manifest_packages: tuple[str, ...]
    import_prefixes: tuple[str, ...]
    controller_bases: tuple[str, ...]
    class_path_attr: str
    function_decorators: bool
    method_decorators: Mapping[str, str]
    examples: Mapping[str, tuple[str, ...]]
    exclude_dir_segments: tuple[str, ...] = ()
    builder_constructors: tuple[str, ...] = ()
    prefix_methods: tuple[str, ...] = ()
    mount_methods: tuple[str, ...] = ()
    route_methods: Mapping[str, str] = field(default_factory=dict)
    handler_wrappers: Mapping[str, str] = field(default_factory=dict)


def _norm_method_map(raw: Any) -> dict[str, str]:
    return {
        str(k).strip().lower(): str(v).strip().upper()
        for k, v in (raw or {}).items()
        if str(k).strip()
    }


@lru_cache(maxsize=1)
def load_builtin_route_packs() -> tuple[RoutePack, ...]:
    """Load and validate built-in route packs from ``rules/routes.toml``."""
    raw_text = (
        importlib.resources.files("arch_indexer.rules")
        .joinpath("routes.toml")
        .read_text(encoding="utf-8")
    )
    data = tomllib.loads(raw_text)
    seen_ids: set[str] = set()
    packs: list[RoutePack] = []
    for entry in data.get("pack", ()):
        pack_id = str(entry.get("id") or "").strip()
        if not pack_id.startswith("builtin:routes.") or pack_id in seen_ids:
            raise ValueError(f"Invalid or duplicate route pack id: {pack_id!r}")
        seen_ids.add(pack_id)
        primitive = str(entry.get("primitive") or "").strip()
        if primitive not in _SUPPORTED_PRIMITIVES:
            raise ValueError(f"Unsupported primitive {primitive!r} in pack {pack_id}")
        method_decs = _norm_method_map(entry.get("method_decorators"))
        route_methods = _norm_method_map(entry.get("route_methods"))
        handler_wrappers = _norm_method_map(entry.get("handler_wrappers"))
        builder_ctors = tuple(str(c).strip() for c in entry.get("builder_constructors", ()))
        if primitive == "controller_decorator" and not method_decs:
            raise ValueError(f"Pack {pack_id} has empty method_decorators")
        if primitive == "fluent_builder" and (not route_methods or not builder_ctors):
            raise ValueError(f"Pack {pack_id} must define route_methods and builder_constructors")
        ex_raw = entry.get("examples") or {}
        examples = {
            "positive": tuple(str(x) for x in ex_raw.get("positive", ())),
            "negative": tuple(str(x) for x in ex_raw.get("negative", ())),
        }
        if not examples["positive"] or not examples["negative"]:
            raise ValueError(f"Pack {pack_id} must define positive and negative examples")
        packs.append(
            RoutePack(
                id=pack_id,
                framework=str(entry["framework"]).strip(),
                language=str(entry["language"]).strip(),
                primitive=primitive,
                kind=str(entry.get("kind") or "http").strip(),
                manifest_packages=tuple(str(p).lower() for p in entry.get("manifest_packages", ())),
                import_prefixes=tuple(str(p) for p in entry.get("import_prefixes", ())),
                controller_bases=tuple(str(b) for b in entry.get("controller_bases", ())),
                class_path_attr=str(entry.get("class_path_attr") or "path").strip(),
                function_decorators=bool(entry.get("function_decorators", False)),
                method_decorators=method_decs,
                examples=examples,
                exclude_dir_segments=tuple(
                    str(s).strip().lower() for s in entry.get("exclude_dir_segments", ())
                ),
                builder_constructors=builder_ctors,
                prefix_methods=tuple(str(m).strip() for m in entry.get("prefix_methods", ())),
                mount_methods=tuple(str(m).strip() for m in entry.get("mount_methods", ())),
                route_methods=route_methods,
                handler_wrappers=handler_wrappers,
            )
        )
    return tuple(packs)


def generate_coverage_matrix(packs: Sequence[RoutePack] | None = None) -> list[dict[str, Any]]:
    """Generate a deterministic JSON-serializable coverage matrix for all route packs."""
    resolved = load_builtin_route_packs() if packs is None else packs
    rows = []
    for p in sorted(resolved, key=lambda x: (x.language, x.framework, x.id)):
        decs = sorted(p.method_decorators.keys() or p.route_methods.keys())
        raw_methods = set(p.method_decorators.values()) | set(p.route_methods.values())
        if p.handler_wrappers:
            raw_methods |= set(p.handler_wrappers.values())
        methods = sorted(m for m in raw_methods if m not in ("ANY", "SPEC_ARG", "METHOD_ARG"))
        rows.append(
            {
                "id": p.id,
                "framework": p.framework,
                "language": p.language,
                "primitive": p.primitive,
                "kind": p.kind,
                "manifest_packages": list(p.manifest_packages),
                "import_prefixes": list(p.import_prefixes),
                "controller_bases": list(p.controller_bases),
                "decorators": decs,
                "methods": methods,
                "supports_controller_inheritance": bool(p.controller_bases),
                "supports_standalone_functions": p.function_decorators,
                "positive_examples": len(p.examples.get("positive", ())),
                "negative_examples": len(p.examples.get("negative", ())),
            }
        )
    return rows


def render_coverage_matrix_markdown(packs: Sequence[RoutePack] | None = None) -> str:
    """Render the deterministic route-pack coverage matrix as a Markdown table."""
    rows = generate_coverage_matrix(packs)
    lines = [
        "| Pack ID | Language | Framework | Primitive | Inheritance | Functions | Decorators |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['id']}` | {r['language']} | {r['framework']} | `{r['primitive']}` | "
            f"{'yes' if r['supports_controller_inheritance'] else 'no'} | "
            f"{'yes' if r['supports_standalone_functions'] else 'no'} | "
            f"{', '.join(r['decorators'])} |"
        )
    return "\n".join(lines) + "\n"


def _join_route_path(prefix: str, path: str) -> str:
    pre = "/" + "/".join(s for s in (prefix or "").strip().split("/") if s)
    sub = "/" + "/".join(s for s in (path or "").strip().split("/") if s)
    if pre == "/":
        return sub
    if sub == "/":
        return pre
    return pre + sub


def _extract_str_list(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                out.append(elt.value)
        return out
    return []


def _extract_http_methods(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value.strip().upper()] if node.value.strip() else []
    if isinstance(node, ast.Attribute):
        return [node.attr.strip().upper()] if node.attr.strip() else []
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        methods: list[str] = []
        for elt in node.elts:
            methods.extend(_extract_http_methods(elt))
        return methods
    return []


def _root_attr_name(node: ast.AST) -> str | None:
    cur = node
    while isinstance(cur, ast.Attribute):
        cur = cur.value
    return cur.id if isinstance(cur, ast.Name) else None


def _parse_decorator_routes(
    dec_str: str,
    method_decorators: Mapping[str, str],
    import_prefixes: tuple[str, ...],
    *,
    allow_bare: bool,
) -> list[tuple[str, str]]:
    """Parse a Python decorator string into ``[(HTTP_METHOD, path), ...]``."""
    expr_src = dec_str.strip().lstrip("@").strip()
    if not expr_src:
        return []
    try:
        tree = ast.parse(expr_src, mode="eval")
    except SyntaxError:
        return []
    body = tree.body
    call_node: ast.Call | None = None
    if isinstance(body, ast.Call):
        call_node = body
        func = body.func
    else:
        func = body

    if isinstance(func, ast.Name):
        if not allow_bare:
            return []
        dec_name = func.id.lower()
    elif isinstance(func, ast.Attribute):
        root = _root_attr_name(func.value)
        if root not in import_prefixes:
            return []
        dec_name = func.attr.lower()
    else:
        return []

    mapped = method_decorators.get(dec_name)
    if not mapped:
        return []

    paths: list[str] = []
    methods: list[str] = [mapped]
    if call_node is not None:
        for kw in call_node.keywords:
            if kw.arg == "path":
                paths = _extract_str_list(kw.value)
            elif kw.arg == "http_method" and mapped == "ANY":
                parsed_methods = _extract_http_methods(kw.value)
                if parsed_methods:
                    methods = parsed_methods
        if not paths and call_node.args:
            paths = _extract_str_list(call_node.args[0])
        if mapped == "ANY" and methods == ["ANY"] and len(call_node.args) >= 2:
            parsed_methods = _extract_http_methods(call_node.args[1])
            if parsed_methods:
                methods = parsed_methods

    if not paths:
        paths = [""]
    return [(m, p) for m in methods for p in paths]


def _matches_prefix(token: str, prefixes: tuple[str, ...]) -> bool:
    return any(
        token == pre or token.startswith((pre + ".", pre + "::", pre + "/")) for pre in prefixes
    )


def _is_excluded_path(file_path: str, exclude_dir_segments: tuple[str, ...]) -> bool:
    if is_test_path(file_path) or is_vendor_path(file_path):
        return True
    if not exclude_dir_segments:
        return False
    parts = {part.lower() for part in PurePosixPath(file_path.replace("\\", "/")).parts[:-1]}
    return bool(parts & set(exclude_dir_segments))


def _is_pack_active(
    pack: RoutePack,
    repo_root: Path,
    conn: sqlite3.Connection,
    units: Sequence[IndexUnit] = (),
) -> bool:
    for (raw_sym,) in conn.execute(
        "SELECT DISTINCT u.raw_symbol FROM unresolved_refs u "
        "JOIN files f ON f.path = u.file_path "
        "WHERE u.ref_kind = 'import' AND f.language = ?",
        (pack.language,),
    ):
        if _matches_prefix(str(raw_sym), pack.import_prefixes):
            return True
    for (sym_fq,) in conn.execute(
        'SELECT DISTINCT r.symbol_fqname FROM "references" r '
        "JOIN files f ON f.path = r.file_path "
        "WHERE f.language = ?",
        (pack.language,),
    ):
        if _matches_prefix(str(sym_fq), pack.import_prefixes):
            return True
    for (tgt,) in conn.execute(
        "SELECT DISTINCT sr.target_fqname FROM symbol_relations sr "
        "JOIN files f ON f.path = sr.file_path "
        "WHERE f.language = ?",
        (pack.language,),
    ):
        t = str(tgt)
        if _matches_prefix(t, pack.import_prefixes):
            return True
    roots = [repo_root] + [u.root_dir for u in units if u.root_dir != repo_root]
    for root_dir in roots:
        for name in _MANIFEST_NAMES:
            mpath = root_dir / name
            if not mpath.is_file():
                continue
            try:
                text = mpath.read_text(encoding="utf-8", errors="replace").lower()
            except OSError:
                continue
            if any(pkg in text for pkg in pack.manifest_packages):
                return True
    return False


def _extract_class_path_from_source(
    repo_root: Path, file_path: str, start_line: int, end_line: int, attr_name: str
) -> str | None:
    fpath = repo_root / file_path
    if not fpath.is_file():
        return None
    try:
        lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    snippet = textwrap.dedent("\n".join(lines[max(0, start_line - 1) : end_line]))
    try:
        mod = ast.parse(snippet)
    except SyntaxError:
        return None
    cls_node = next((n for n in mod.body if isinstance(n, ast.ClassDef)), None)
    if cls_node is None:
        return None
    for stmt in cls_node.body:
        if (
            isinstance(stmt, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == attr_name for t in stmt.targets)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            return stmt.value.value
        if (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id == attr_name
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            return stmt.value.value
    return None


def _resolve_controller_classes(
    pack: RoutePack, repo_root: Path, conn: sqlite3.Connection
) -> dict[str, str]:
    """Return ``{controller_fqname: base_path}`` via transitive ``symbol_relations``."""
    bases = set(pack.controller_bases)
    class_rows = {
        str(fq): (str(name), str(fp), int(sl), int(el))
        for fq, name, fp, sl, el in conn.execute(
            "SELECT s.fqname, s.name, s.file_path, s.start_line, s.end_line "
            "FROM symbols s JOIN files f ON f.path = s.file_path "
            "WHERE s.kind = 'class' AND f.language = ?",
            (pack.language,),
        )
        if not is_test_path(str(fp)) and not is_vendor_path(str(fp))
    }
    parents_by_child: dict[str, list[str]] = {}
    children_by_parent: dict[str, list[str]] = {}
    for src, tgt in conn.execute(
        "SELECT sr.source_fqname, sr.target_fqname FROM symbol_relations sr "
        "JOIN files f ON f.path = sr.file_path "
        "WHERE sr.kind IN ('extends', 'implements') AND f.language = ?",
        (pack.language,),
    ):
        s, t = str(src), str(tgt)
        parents_by_child.setdefault(s, []).append(t)
        children_by_parent.setdefault(t, []).append(s)

    controllers: set[str] = set()
    queue: deque[str] = deque()
    for child_fq, targets in parents_by_child.items():
        if child_fq not in class_rows:
            continue
        if any(t in bases or t.rsplit(".", 1)[-1] in bases for t in targets):
            controllers.add(child_fq)
            queue.append(child_fq)

    short_to_fqs: dict[str, list[str]] = {}
    for fq, (name, _fp, _sl, _el) in class_rows.items():
        short_to_fqs.setdefault(name, []).append(fq)

    while queue:
        cur = queue.popleft()
        cur_short = cur.rsplit(".", 1)[-1]
        cand_children = list(children_by_parent.get(cur, ()))
        if len(short_to_fqs.get(cur_short, ())) == 1:
            cand_children.extend(children_by_parent.get(cur_short, ()))
        for nxt in cand_children:
            if nxt in class_rows and nxt not in controllers:
                controllers.add(nxt)
                queue.append(nxt)

    raw_paths: dict[str, str] = {}
    for enc_fq, args_raw in conn.execute(
        "SELECT enclosing_fqname, args_json FROM facts "
        "WHERE kind = 'literal_const' AND name_text = ?",
        (pack.class_path_attr,),
    ):
        if enc_fq not in controllers or not args_raw:
            continue
        try:
            payload = json.loads(args_raw)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and payload.get("scope") == "class":
            val = payload.get("value")
            if isinstance(val, str):
                raw_paths[str(enc_fq)] = val

    resolved: dict[str, str] = {}
    for fq in controllers:
        if fq in raw_paths:
            resolved[fq] = raw_paths[fq]
            continue
        _name, fp, sl, el = class_rows[fq]
        fallback = _extract_class_path_from_source(repo_root, fp, sl, el, pack.class_path_attr)
        if fallback is not None:
            resolved[fq] = fallback

    def _inherited_path(fq: str, seen: set[str]) -> str:
        if fq in resolved:
            return resolved[fq]
        if fq in seen:
            return ""
        seen.add(fq)
        for p in parents_by_child.get(fq, ()):
            parent_fq = p
            if parent_fq not in controllers:
                cands = short_to_fqs.get(p, ())
                if len(cands) == 1:
                    parent_fq = cands[0]
            if parent_fq in controllers:
                val = _inherited_path(parent_fq, seen)
                if val:
                    return val
        return ""

    return {fq: _inherited_path(fq, set()) for fq in controllers}


def _files_importing_pack(pack: RoutePack, conn: sqlite3.Connection) -> set[str]:
    files: set[str] = set()
    for fp, raw_sym in conn.execute(
        "SELECT u.file_path, u.raw_symbol FROM unresolved_refs u "
        "JOIN files f ON f.path = u.file_path "
        "WHERE u.ref_kind = 'import' AND f.language = ?",
        (pack.language,),
    ):
        if _matches_prefix(str(raw_sym), pack.import_prefixes):
            files.add(str(fp))
    for fp, sym_fq in conn.execute(
        'SELECT r.file_path, r.symbol_fqname FROM "references" r '
        "JOIN files f ON f.path = r.file_path "
        "WHERE f.language = ?",
        (pack.language,),
    ):
        if _matches_prefix(str(sym_fq), pack.import_prefixes):
            files.add(str(fp))
    return files


def _decode_decorators(raw_json: str | None) -> list[str]:
    if not raw_json or raw_json == "[]":
        return []
    try:
        decs = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    return [str(d) for d in decs] if isinstance(decs, list) else []


def _extract_controller_decorator_pack(
    pack: RoutePack, repo_root: Path, conn: sqlite3.Connection
) -> list[dict[str, Any]]:
    controllers = _resolve_controller_classes(pack, repo_root, conn)
    imported_files = _files_importing_pack(pack, conn) if pack.function_decorators else set()
    if not controllers and not imported_files:
        return []

    routes: list[dict[str, Any]] = []
    for fq, name, kind, fp, sl, el, sc, dec_raw in conn.execute(
        "SELECT s.fqname, s.name, s.kind, s.file_path, s.start_line, s.end_line, "
        "s.start_col, s.decorators_json "
        "FROM symbols s JOIN files f ON f.path = s.file_path "
        "WHERE s.kind IN ('method', 'function') AND s.decorators_json IS NOT NULL "
        "AND f.language = ?",
        (pack.language,),
    ):
        fp_s = str(fp)
        if is_test_path(fp_s) or is_vendor_path(fp_s):
            continue
        if kind == "method":
            owner = str(fq).rsplit(".", 1)[0] if "." in str(fq) else ""
            if owner not in controllers:
                continue
            prefix = controllers[owner]
        elif fp_s in imported_files:
            prefix = ""
        else:
            continue
        for dec in _decode_decorators(dec_raw):
            for method, sub_path in _parse_decorator_routes(
                dec, pack.method_decorators, pack.import_prefixes, allow_bare=True
            ):
                routes.append(
                    {
                        "kind": pack.kind,
                        "name": str(name),
                        "method": method,
                        "route_or_trigger": _join_route_path(prefix, sub_path),
                        "file_path": fp_s,
                        "line": int(sl),
                        "col": int(sc or 0),
                        "block_end_line": int(el),
                        "symbol_fqname": str(fq),
                        "auth_symbols_json": "[]",
                        "confidence": "exact",
                        "rule_id": pack.id,
                    }
                )
    return routes


def _ts_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _ts_args(call_node: Node) -> list[Node]:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return []
    return [c for c in args_node.named_children if c.type != "comment"]


def _ts_str(node: Node | None, src: bytes) -> str | None:
    if node is None:
        return None
    if node.type in ("string", "string_literal", "interpreted_string_literal"):
        raw = _ts_text(node, src).strip()
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
            return raw[1:-1]
    elif node.type in ("template_string", "raw_string_literal"):
        raw = _ts_text(node, src).strip()
        if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`" and "${" not in raw:
            return raw[1:-1]
    return None


def _ts_str_or_list(node: Node | None, src: bytes) -> list[str]:
    if node is None:
        return []
    single = _ts_str(node, src)
    if single is not None:
        return [single]
    if node.type in ("array", "array_expression"):
        out: list[str] = []
        for child in node.named_children:
            val = _ts_str(child, src)
            if val is not None:
                out.append(val)
        return out
    if node.type == "composite_literal":
        body = node.child_by_field_name("body")
        if body is not None:
            out = []
            for elem in body.named_children:
                target = (
                    elem.named_children[0]
                    if elem.type == "literal_element" and elem.named_children
                    else elem
                )
                val = _ts_str(target, src)
                if val is not None:
                    out.append(val)
            return out
    return []


def _unwrap_fluent_chain(
    node: Node, src: bytes, constructors: tuple[str, ...] = ()
) -> tuple[Node, list[tuple[Node, str, list[Node]]]]:
    """Unwrap ``a.b(...).c(...)`` into ``(root_node, [(call, method, args), ...])``."""
    steps: list[tuple[Node, str, list[Node]]] = []
    cur = node
    while cur.type == "call_expression":
        fn = cur.child_by_field_name("function")
        if fn is None or fn.type not in (
            "field_expression",
            "member_expression",
            "selector_expression",
        ):
            break
        if constructors and _matches_ctor(_ts_text(fn, src), constructors):
            break
        recv = (
            fn.child_by_field_name("value")
            or fn.child_by_field_name("object")
            or fn.child_by_field_name("operand")
        )
        prop = fn.child_by_field_name("field") or fn.child_by_field_name("property")
        if recv is None or prop is None:
            break
        steps.append((cur, _ts_text(prop, src), _ts_args(cur)))
        cur = recv
    steps.reverse()
    return cur, steps


def _matches_ctor(name: str, constructors: tuple[str, ...]) -> bool:
    return any(name == c or name.endswith("::" + c) or name.endswith("." + c) for c in constructors)


def _mounted_routes_receiver(arg: Node, src: bytes) -> Node | None:
    if arg.type != "call_expression" or _ts_args(arg):
        return None
    fn_n = arg.child_by_field_name("function")
    if fn_n is None or fn_n.type not in ("field_expression", "member_expression"):
        return None
    prop_n = fn_n.child_by_field_name("field") or fn_n.child_by_field_name("property")
    if prop_n is None or _ts_text(prop_n, src) != "routes":
        return None
    return fn_n.child_by_field_name("value") or fn_n.child_by_field_name("object")


def _extract_ctor_prefix(root: Node, src: bytes) -> str:
    for arg in _ts_args(root):
        if arg.type != "object":
            continue
        for child in arg.named_children:
            if child.type != "pair":
                continue
            key_n = child.child_by_field_name("key")
            val_n = child.child_by_field_name("value")
            if key_n is not None and _ts_text(key_n, src).strip("'\"") == "prefix":
                p = _ts_str(val_n, src)
                if p is not None:
                    return p
    return ""


def _builder_root_prefix(
    root: Node, builder_vars: Mapping[str, str], constructors: tuple[str, ...], src: bytes
) -> str | None:
    if root.type == "identifier":
        return builder_vars.get(_ts_text(root, src))
    if root.type == "new_expression":
        ctor = root.child_by_field_name("constructor")
        if ctor is not None and _matches_ctor("new " + _ts_text(ctor, src), constructors):
            return _extract_ctor_prefix(root, src)
    elif root.type == "call_expression":
        fn = root.child_by_field_name("function")
        if fn is not None and _matches_ctor(_ts_text(fn, src), constructors):
            return _extract_ctor_prefix(root, src)
    return None


def _resolve_handler_symbol(
    handler_node: Node | None, file_symbols: Mapping[str, str], src: bytes
) -> tuple[str | None, str | None]:
    if handler_node is None:
        return None, None
    if handler_node.type in (
        "identifier",
        "scoped_identifier",
        "member_expression",
        "selector_expression",
    ):
        raw = _ts_text(handler_node, src).strip()
        short = raw.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
        fq = file_symbols.get(short)
        return short, fq
    return None, None


def _extract_spec_routes(
    spec_node: Node,
    handler_wrappers: Mapping[str, str],
    file_symbols: Mapping[str, str],
    src: bytes,
) -> list[tuple[str, str | None, str | None, Node]]:
    """Extract ``[(METHOD, h_name, h_fq, node)]`` from a chained MethodRouter expression."""
    root, steps = _unwrap_fluent_chain(spec_node, src)
    calls: list[tuple[Node, str, list[Node]]] = []
    if root.type == "call_expression":
        fn = root.child_by_field_name("function")
        if fn is not None:
            calls.append((root, _ts_text(fn, src), _ts_args(root)))
    calls.extend(steps)
    out: list[tuple[str, str | None, str | None, Node]] = []
    for call_node, mname, args in calls:
        short = mname.rsplit("::", 1)[-1].rsplit(".", 1)[-1].lower()
        method = handler_wrappers.get(short)
        if not method:
            continue
        h_name, h_fq = _resolve_handler_symbol(args[0] if args else None, file_symbols, src)
        out.append((method, h_name, h_fq, call_node))
    return out


def _extract_fluent_routes_from_bytes(
    pack: RoutePack,
    source_bytes: bytes,
    file_path: str,
    file_symbols: Mapping[str, str],
) -> list[dict[str, Any]]:
    lang_key = pack.language
    if lang_key == "typescript" and file_path.lower().endswith((".tsx", ".jsx")):
        lang_key = "tsx"
    ts_lang = _get_language(lang_key)
    if ts_lang is None:
        return []
    tree = Parser(ts_lang).parse(source_bytes)

    builder_vars: dict[str, str] = {}
    var_routes: dict[str, list[dict[str, Any]]] = {}
    top_routes: list[dict[str, Any]] = []
    mounted_vars: set[str] = set()

    def _make_route(
        method: str, full_path: str, h_name: str | None, h_fq: str | None, node: Node
    ) -> dict[str, Any]:
        return {
            "kind": pack.kind,
            "name": h_name or f"{method} {full_path}",
            "method": method,
            "route_or_trigger": full_path,
            "file_path": file_path,
            "line": node.start_point[0] + 1,
            "col": node.start_point[1],
            "block_end_line": node.end_point[0] + 1,
            "symbol_fqname": h_fq,
            "auth_symbols_json": "[]",
            "confidence": "exact",
            "rule_id": pack.id,
        }

    def _eval_expr(
        expr: Node,
        target_var: str | None = None,
        out_dest: list[dict[str, Any]] | None = None,
    ) -> tuple[bool, str]:
        if expr.type in ("new_expression", "call_expression"):
            root, steps = _unwrap_fluent_chain(expr, source_bytes, pack.builder_constructors)
        else:
            return False, ""
        base_prefix = _builder_root_prefix(
            root, builder_vars, pack.builder_constructors, source_bytes
        )
        if base_prefix is None:
            return False, ""

        cur_prefix = base_prefix
        if out_dest is not None:
            dest = out_dest
        elif target_var:
            if not (root.type == "identifier" and _ts_text(root, source_bytes) == target_var):
                if target_var in var_routes and target_var not in mounted_vars:
                    top_routes.extend(var_routes[target_var])
                var_routes[target_var] = []
                mounted_vars.discard(target_var)
            dest = var_routes.setdefault(target_var, [])
        else:
            dest = top_routes
            if root.type == "identifier":
                rname = _ts_text(root, source_bytes)
                if rname in builder_vars:
                    dest = var_routes.setdefault(rname, [])

        for call_node, mname, args in steps:
            if mname in pack.prefix_methods:
                p = _ts_str(args[0] if args else None, source_bytes)
                if p is not None:
                    cur_prefix = _join_route_path(cur_prefix, p)
            elif mname in pack.mount_methods and args:
                mp = _ts_str(args[0], source_bytes)
                if mp is not None:
                    mount_base = _join_route_path(cur_prefix, mp)
                    mount_args = args[1:]
                else:
                    mount_base = cur_prefix
                    mount_args = args
                sub_routes: list[dict[str, Any]] = []
                for arg in mount_args:
                    if arg.type == "identifier":
                        sub_var = _ts_text(arg, source_bytes)
                        if sub_var in var_routes or sub_var in builder_vars:
                            mounted_vars.add(sub_var)
                            sub_routes.extend(dict(r) for r in var_routes.get(sub_var, ()))
                    elif arg.type in ("new_expression", "call_expression"):
                        routes_recv = _mounted_routes_receiver(arg, source_bytes)
                        if routes_recv is not None:
                            if routes_recv.type == "identifier":
                                sub_var = _ts_text(routes_recv, source_bytes)
                                if sub_var in var_routes or sub_var in builder_vars:
                                    mounted_vars.add(sub_var)
                                    sub_routes.extend(dict(r) for r in var_routes.get(sub_var, ()))
                            else:
                                _eval_expr(routes_recv, out_dest=sub_routes)
                        else:
                            _eval_expr(arg, out_dest=sub_routes)
                for r in sub_routes:
                    r["route_or_trigger"] = _join_route_path(mount_base, r["route_or_trigger"])
                    dest.append(r)
            elif mname.lower() in pack.route_methods:
                spec = pack.route_methods[mname.lower()]
                if spec == "SPEC_ARG" and len(args) >= 2:
                    sub_p = _ts_str(args[0], source_bytes)
                    if sub_p is None:
                        continue
                    full_p = _join_route_path(cur_prefix, sub_p)
                    for meth, hn, hfq, wnode in _extract_spec_routes(
                        args[1], pack.handler_wrappers, file_symbols, source_bytes
                    ):
                        dest.append(_make_route(meth, full_p, hn, hfq, wnode))
                elif spec == "METHOD_ARG" and len(args) >= 2:
                    methods = [m.upper() for m in _ts_str_or_list(args[0], source_bytes) if m]
                    sub_p = _ts_str(args[1], source_bytes)
                    if sub_p is None or not methods:
                        continue
                    full_p = _join_route_path(cur_prefix, sub_p)
                    hn, hfq = _resolve_handler_symbol(
                        args[-1] if len(args) >= 3 else None, file_symbols, source_bytes
                    )
                    for meth in methods:
                        dest.append(_make_route(meth, full_p, hn, hfq, call_node))
                elif args:
                    sub_p = _ts_str(args[0], source_bytes)
                    if sub_p is None:
                        continue
                    full_p = _join_route_path(cur_prefix, sub_p)
                    hn, hfq = _resolve_handler_symbol(
                        args[-1] if len(args) >= 2 else None, file_symbols, source_bytes
                    )
                    dest.append(_make_route(spec, full_p, hn, hfq, call_node))
        if (
            target_var is None
            and out_dest is None
            and root.type == "identifier"
            and steps
            and all(mname in pack.prefix_methods for _, mname, _ in steps)
        ):
            rname = _ts_text(root, source_bytes)
            if rname in builder_vars:
                builder_vars[rname] = cur_prefix
        return True, cur_prefix

    def _walk(node: Node) -> None:
        if node.type in ("variable_declarator", "let_declaration", "var_spec"):
            name_n = node.child_by_field_name("name") or node.child_by_field_name("pattern")
            val_n = node.child_by_field_name("value")
            if val_n is not None and val_n.type == "expression_list":
                val_n = val_n.named_children[0] if val_n.named_children else None
            if name_n is not None and name_n.type == "identifier" and val_n is not None:
                vname = _ts_text(name_n, source_bytes)
                matched, pref = _eval_expr(val_n, target_var=vname)
                if matched:
                    builder_vars[vname] = pref
                    return
        if node.type in ("assignment_expression", "assignment_statement", "short_var_declaration"):
            left_n = node.child_by_field_name("left")
            right_n = node.child_by_field_name("right")
            if left_n is not None and left_n.type == "expression_list":
                left_n = left_n.named_children[0] if len(left_n.named_children) == 1 else None
            if right_n is not None and right_n.type == "expression_list":
                right_n = right_n.named_children[0] if len(right_n.named_children) == 1 else None
            if left_n is not None and left_n.type == "identifier" and right_n is not None:
                vname = _ts_text(left_n, source_bytes)
                matched, pref = _eval_expr(right_n, target_var=vname)
                if matched:
                    builder_vars[vname] = pref
                    return
        if node.type == "call_expression":
            matched, _ = _eval_expr(node)
            if matched:
                return
        for child in node.named_children:
            _walk(child)

    _walk(tree.root_node)
    out = list(top_routes)
    for vname, rlist in var_routes.items():
        if vname not in mounted_vars:
            out.extend(rlist)
    return out


def _extract_fluent_builder_pack(
    pack: RoutePack, repo_root: Path, conn: sqlite3.Connection
) -> list[dict[str, Any]]:
    imported_files = _files_importing_pack(pack, conn) if pack.import_prefixes else None
    if imported_files is not None and not imported_files:
        return []

    file_symbols: dict[str, dict[str, str]] = {}
    for fq, name, fp in conn.execute(
        "SELECT s.fqname, s.name, s.file_path FROM symbols s "
        "JOIN files f ON f.path = s.file_path "
        "WHERE s.kind IN ('function', 'method') AND f.language = ?",
        (pack.language,),
    ):
        file_symbols.setdefault(str(fp), {})[str(name)] = str(fq)

    routes: list[dict[str, Any]] = []
    for (fp,) in conn.execute(
        "SELECT path FROM files WHERE language = ? ORDER BY path",
        (pack.language,),
    ):
        fp_s = str(fp)
        if imported_files is not None and fp_s not in imported_files:
            continue
        if _is_excluded_path(fp_s, pack.exclude_dir_segments):
            continue
        full_path = repo_root / fp_s
        if not full_path.is_file():
            continue
        try:
            source_bytes = full_path.read_bytes()
        except OSError:
            continue
        if not any(ctor.encode("utf-8") in source_bytes for ctor in pack.builder_constructors):
            continue
        routes.extend(
            _extract_fluent_routes_from_bytes(pack, source_bytes, fp_s, file_symbols.get(fp_s, {}))
        )
    return routes


def evaluate_route_example(
    example: str, packs: Sequence[RoutePack] | None = None
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Evaluate a ``routes.toml`` inline example against matching packs.

    Returns ``(actual_routes, expected_routes)`` as ``[(METHOD, path), ...]``.
    """
    m = _EXAMPLE_RE.match(example.strip())
    if m is None:
        raise ValueError(f"Invalid route example syntax: {example!r}")
    fw = m.group("fw")
    cls_name = m.group("cls")
    base_name = m.group("base")
    cpath = m.group("cpath")[1:-1] if m.group("cpath") else ""
    target = m.group("target").strip()
    expected_raw = m.group("expected").strip()

    expected: list[tuple[str, str]] = []
    if expected_raw != "NONE":
        for part in expected_raw.split(","):
            meth, rpath = part.strip().split(" ", 1)
            expected.append((meth.strip().upper(), rpath.strip()))

    resolved = load_builtin_route_packs() if packs is None else packs
    actual: list[tuple[str, str]] = []
    for pack in resolved:
        if pack.framework != fw:
            continue
        if pack.primitive == "fluent_builder":
            for r in _extract_fluent_routes_from_bytes(
                pack, target.encode("utf-8"), "<example>", {}
            ):
                actual.append((r["method"], r["route_or_trigger"]))
        elif cls_name:
            if base_name not in pack.controller_bases:
                continue
            for method, sub in _parse_decorator_routes(
                target, pack.method_decorators, pack.import_prefixes, allow_bare=True
            ):
                actual.append((method, _join_route_path(cpath, sub)))
        elif pack.function_decorators:
            for method, sub in _parse_decorator_routes(
                target, pack.method_decorators, pack.import_prefixes, allow_bare=True
            ):
                actual.append((method, _join_route_path("", sub)))
    return actual, expected


class DeclarativeRouteSource:
    """Post-merge RouteSource evaluating declarative framework packs from ``routes.toml``."""

    def __init__(self, packs: Sequence[RoutePack] | None = None) -> None:
        self._packs = tuple(packs) if packs is not None else load_builtin_route_packs()

    def extract_routes(
        self, repo_root: Path, conn: sqlite3.Connection, units: list[IndexUnit]
    ) -> list[dict[str, Any]]:
        routes: list[dict[str, Any]] = []
        for pack in self._packs:
            if not _is_pack_active(pack, repo_root, conn, units):
                continue
            if pack.primitive == "controller_decorator":
                routes.extend(_extract_controller_decorator_pack(pack, repo_root, conn))
            elif pack.primitive == "fluent_builder":
                routes.extend(_extract_fluent_builder_pack(pack, repo_root, conn))
        return routes
