# SPDX-License-Identifier: FSL-1.1-ALv2
"""Declarative framework route-pack engine, coverage matrix, and RouteSource."""

from __future__ import annotations

import ast
import fnmatch
import importlib.resources
import json
import posixpath
import re
import sqlite3
import textwrap
import tomllib
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import takewhile
from pathlib import Path, PurePosixPath
from typing import Any

import tree_sitter_go as tsgo
import tree_sitter_rust as tsrust
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser

from arch_indexer.core.ast_roles import _get_language
from arch_indexer.core.auth_resolver import LIBRARY_LOGINS
from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    combine_auth_statuses,
)
from arch_indexer.core.litestar_logins import LitestarLogins
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.source_scope import is_test_path, is_vendor_path
from arch_indexer.synthetic import module_symbol_fqname, shared_module_names

_SUPPORTED_PRIMITIVES = frozenset(
    {"controller_decorator", "fluent_builder", "event_listener", "file_router"}
)
_MANIFEST_NAMES = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "Cargo.toml",
    "package.json",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
)
_EXAMPLE_RE = re.compile(
    r"^(?P<fw>[a-z0-9_+-]+)::(?:(?P<cls>[A-Za-z_][A-Za-z0-9_]*)"
    r"\((?P<base>@?[A-Za-z_][A-Za-z0-9_.]*)\)(?:\[path=(?P<cpath>'[^']*'|\"[^\"]*\")\])?::)?"
    r"(?P<target>.+?)\s*->\s*(?P<expected>.+)$",
    re.DOTALL,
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
    class_decorators: tuple[str, ...] = ()
    exclude_dir_segments: tuple[str, ...] = ()
    require_file_import: bool = False
    builder_constructors: tuple[str, ...] = ()
    prefix_methods: tuple[str, ...] = ()
    mutating_prefix: bool = False
    mount_methods: tuple[str, ...] = ()
    mount_overrides_prefix: bool = False
    route_methods: Mapping[str, str] = field(default_factory=dict)
    handler_wrappers: Mapping[str, str] = field(default_factory=dict)
    class_names: tuple[str, ...] = ()
    class_attrs: tuple[str, ...] = ()
    listener_calls: tuple[Mapping[str, Any], ...] = ()
    trait_impls: tuple[Mapping[str, Any], ...] = ()
    auth_decorators: tuple[str, ...] = ()
    auth_kwargs: tuple[str, ...] = ()
    auth_middleware_patterns: tuple[str, ...] = ()
    auth_name_not_proof: bool = False
    route_root_dirs: tuple[str, ...] = ()
    file_pattern: str = ""
    export_methods: Mapping[str, str] = field(default_factory=dict)
    param_syntax: str = ""
    filename_method_suffix: bool = False
    object_router: bool = False
    route_prefix: str = ""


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
        listener_calls = tuple(dict(c) for c in entry.get("listener_calls", ()))
        trait_impls = tuple(dict(t) for t in entry.get("trait_impls", ()))
        class_names = tuple(str(c) for c in entry.get("class_names", ()))
        class_attrs = tuple(str(a) for a in entry.get("class_attrs", ()))
        if (
            primitive == "event_listener"
            and not method_decs
            and not listener_calls
            and not trait_impls
            and not (class_names and class_attrs)
        ):
            raise ValueError(f"Event listener pack {pack_id} has no match rules")
        route_root_dirs = tuple(
            str(d).strip() for d in entry.get("route_root_dirs", ()) if str(d).strip()
        )
        export_methods = {
            str(k).strip(): str(v).strip().upper()
            for k, v in (entry.get("export_methods") or {}).items()
            if str(k).strip()
        }
        if primitive == "file_router" and (not route_root_dirs or not export_methods):
            raise ValueError(
                f"File router pack {pack_id} must define route_root_dirs and export_methods"
            )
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
                class_decorators=tuple(
                    str(d).strip().lstrip("@").lower()
                    for d in entry.get("class_decorators", ())
                    if str(d).strip()
                ),
                exclude_dir_segments=tuple(
                    str(s).strip().lower() for s in entry.get("exclude_dir_segments", ())
                ),
                require_file_import=bool(entry.get("require_file_import", False)),
                builder_constructors=builder_ctors,
                prefix_methods=tuple(str(m).strip() for m in entry.get("prefix_methods", ())),
                mutating_prefix=bool(entry.get("mutating_prefix", False)),
                mount_methods=tuple(str(m).strip() for m in entry.get("mount_methods", ())),
                mount_overrides_prefix=bool(entry.get("mount_overrides_prefix", False)),
                route_methods=route_methods,
                handler_wrappers=handler_wrappers,
                class_names=class_names,
                class_attrs=class_attrs,
                listener_calls=listener_calls,
                trait_impls=trait_impls,
                auth_decorators=tuple(
                    str(d).strip().lower()
                    for d in entry.get("auth_decorators", ())
                    if str(d).strip()
                ),
                auth_kwargs=tuple(
                    str(k).strip().lower() for k in entry.get("auth_kwargs", ()) if str(k).strip()
                ),
                auth_middleware_patterns=tuple(
                    str(p).strip().lower()
                    for p in entry.get("auth_middleware_patterns", ())
                    if str(p).strip()
                ),
                auth_name_not_proof=bool(entry.get("auth_name_not_proof", False)),
                route_root_dirs=route_root_dirs,
                file_pattern=str(entry.get("file_pattern") or "").strip(),
                export_methods=export_methods,
                param_syntax=str(entry.get("param_syntax") or "").strip().lower(),
                filename_method_suffix=bool(entry.get("filename_method_suffix", False)),
                object_router=bool(entry.get("object_router", False)),
                route_prefix=str(entry.get("route_prefix") or "").strip(),
            )
        )
    return tuple(packs)


def generate_coverage_matrix(packs: Sequence[RoutePack] | None = None) -> list[dict[str, Any]]:
    """Generate a deterministic JSON-serializable coverage matrix for all route packs."""
    resolved = load_builtin_route_packs() if packs is None else packs
    rows = []
    for p in sorted(resolved, key=lambda x: (x.language, x.framework, x.id)):
        decs = sorted(
            p.method_decorators.keys() or p.route_methods.keys() or p.export_methods.keys()
        )
        raw_methods = (
            set(p.method_decorators.values())
            | set(p.route_methods.values())
            | set(p.export_methods.values())
        )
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


def generate_full_coverage_matrix(
    packs: Sequence[RoutePack] | None = None,
) -> list[dict[str, Any]]:
    """Return deterministic matrix rows across plugins, IDL sources, and declarative packs."""
    from arch_indexer.core.framework_detect import builtin_framework_specs

    resolved = load_builtin_route_packs() if packs is None else packs
    rows: list[dict[str, Any]] = []
    for spec in builtin_framework_specs():
        rows.append(
            {
                "id": f"{spec.source_kind}:{spec.language}.{spec.framework}",
                "framework": spec.framework,
                "language": spec.language,
                "source_kind": spec.source_kind,
                "kind": spec.kind,
                "auth_extraction": spec.auth_extraction,
                "manifest_packages": list(spec.manifest_packages),
            }
        )
    for p in resolved:
        has_auth = bool(
            getattr(p, "auth_decorators", ())
            or getattr(p, "auth_kwargs", ())
            or getattr(p, "auth_middleware_patterns", ())
        )
        pkgs = [pkg.strip().strip('"').strip("'").lower() for pkg in p.manifest_packages if pkg]
        rows.append(
            {
                "id": p.id,
                "framework": p.framework,
                "language": p.language,
                "source_kind": "pack",
                "kind": p.kind,
                "auth_extraction": has_auth,
                "manifest_packages": pkgs,
            }
        )
    rows.sort(key=lambda r: (r["language"], r["source_kind"], r["framework"], r["id"]))
    return rows


def render_full_coverage_matrix_markdown(
    rows: Sequence[Mapping[str, Any]] | None = None,
) -> str:
    """Render the unified framework coverage matrix as a deterministic Markdown table."""
    resolved = generate_full_coverage_matrix() if rows is None else rows
    lines = [
        "| Framework | Language | Source | Kind | Auth | Manifest Packages |",
        "|---|---|---|---|---|---|",
    ]
    for r in resolved:
        pkgs = ", ".join(f"`{p}`" for p in r["manifest_packages"]) or "—"
        lines.append(
            f"| `{r['framework']}` | {r['language']} | {r['source_kind']} | {r['kind']} | "
            f"{'yes' if r['auth_extraction'] else 'no'} | {pkgs} |"
        )
    return "\n".join(lines) + "\n"


def render_full_coverage_matrix_text(
    rows: Sequence[Mapping[str, Any]] | None = None,
) -> str:
    """Render the unified framework coverage matrix as deterministic tab-separated text."""
    resolved = generate_full_coverage_matrix() if rows is None else rows
    lines = []
    for r in resolved:
        pkgs = ",".join(r["manifest_packages"]) or "-"
        auth = "yes" if r["auth_extraction"] else "no"
        lines.append(
            f"{r['framework']}\t{r['language']}\t{r['source_kind']}\t{r['kind']}\tauth={auth}\t{pkgs}"
        )
    return "\n".join(lines) + ("\n" if lines else "")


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


def _dotted_attr_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    parts.append(cur.id)
    return ".".join(reversed(parts))


_HTTP_METHOD_NAMES = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
)


def _split_top_level_args(arg_str: str) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for ch in arg_str:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if quote is not None:
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            cur.append(ch)
        elif ch in ("(", "[", "{"):
            depth += 1
            cur.append(ch)
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part:
                items.append(part)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _unquote_literal(raw: str) -> str | None:
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        return s[1:-1]
    return None


def _extract_attr_strings(raw: str) -> list[str]:
    s = raw.strip()
    lit = _unquote_literal(s)
    if lit is not None:
        return [lit]
    if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
        out: list[str] = []
        for item in _split_top_level_args(s[1:-1]):
            val = _unquote_literal(item)
            if val is not None:
                out.append(val)
        return out
    return []


def _parse_nonpy_attr(raw: str) -> tuple[str, str, str, list[str], dict[str, str]] | None:
    """Parse Java ``@Ann(...)`` or Rust ``#[attr(...)]`` into parts."""
    s = raw.strip()
    if s.startswith("#[") and s.endswith("]"):
        inner = s[2:-1].strip()
    elif s.startswith("@"):
        inner = s[1:].strip()
    else:
        return None
    if not inner:
        return None
    paren_idx = inner.find("(")
    if paren_idx == -1:
        head, arg_str = inner, ""
    elif inner.endswith(")"):
        head, arg_str = inner[:paren_idx].strip(), inner[paren_idx + 1 : -1].strip()
    else:
        return None
    if "::" in head:
        prefix, short = head.rsplit("::", 1)
    elif "." in head:
        prefix, short = head.rsplit(".", 1)
    else:
        prefix, short = "", head
    short = short.strip()
    if not short or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", short):
        return None
    pos: list[str] = []
    kw: dict[str, str] = {}
    if arg_str:
        for item in _split_top_level_args(arg_str):
            if "=" in item:
                k, v = item.split("=", 1)
                k_clean = k.strip().lower()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k_clean):
                    kw[k_clean] = v.strip()
                    continue
            pos.append(item)
    return prefix.strip(), short, short.lower(), pos, kw


def _parse_nonpy_decorator_routes(
    dec_str: str,
    method_decorators: Mapping[str, str],
    import_prefixes: tuple[str, ...],
    *,
    allow_bare: bool,
) -> list[tuple[str, str]]:
    parsed = _parse_nonpy_attr(dec_str)
    if parsed is None:
        return []
    prefix, _short, short_lower, pos, kw = parsed
    if prefix:
        if not _matches_prefix(prefix, import_prefixes):
            return []
    elif not allow_bare:
        return []
    mapped = method_decorators.get(short_lower)
    if not mapped:
        return []
    paths: list[str] = []
    for key in ("path", "value", "uri", "uris"):
        if key in kw:
            paths = _extract_attr_strings(kw[key])
            if paths:
                break
    if not paths and pos:
        paths = _extract_attr_strings(pos[0])
    methods: list[str] = [mapped]
    if mapped == "ANY":
        m_raw = kw.get("http_method") or kw.get("method") or kw.get("methods")
        if m_raw is None and pos:
            m_raw = pos[0]
        if m_raw is not None:
            cand = [
                (_unquote_literal(x) or x).strip().rsplit(".", 1)[-1].rsplit("::", 1)[-1].upper()
                for x in (
                    _split_top_level_args(m_raw[1:-1])
                    if (
                        (m_raw.startswith("{") and m_raw.endswith("}"))
                        or (m_raw.startswith("[") and m_raw.endswith("]"))
                    )
                    else [m_raw]
                )
            ]
            valid = [m for m in cand if m in _HTTP_METHOD_NAMES]
            if valid:
                methods = valid
    if not paths:
        paths = [""]
    return [(m, p) for m in methods for p in paths]


def _parse_decorator_routes(
    dec_str: str,
    method_decorators: Mapping[str, str],
    import_prefixes: tuple[str, ...],
    *,
    allow_bare: bool,
) -> list[tuple[str, str]]:
    """Parse a Python, Java, or Rust decorator/attribute into ``[(HTTP_METHOD, path), ...]``."""
    stripped = dec_str.strip()
    if stripped.startswith("#["):
        return _parse_nonpy_decorator_routes(
            stripped, method_decorators, import_prefixes, allow_bare=allow_bare
        )
    expr_src = stripped.lstrip("@").strip()
    if not expr_src:
        return []
    try:
        tree = ast.parse(expr_src, mode="eval")
    except (SyntaxError, RecursionError):
        return _parse_nonpy_decorator_routes(
            stripped, method_decorators, import_prefixes, allow_bare=allow_bare
        )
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
        dotted = _dotted_attr_name(func.value)
        if not dotted or not _matches_prefix(dotted, import_prefixes):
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
            if kw.arg in ("path", "value", "uri", "uris"):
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


def _manifest_has_package(text: str, pkg: str) -> bool:
    return bool(re.search(rf"(?<![a-z0-9_.-]){re.escape(pkg)}(?![a-z0-9_.-])", text))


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
    roots = [repo_root]
    for u in units:
        if u.root_dir not in roots:
            roots.append(u.root_dir)
    for root in roots:
        for name in _MANIFEST_NAMES:
            mpath = root / name
            if not mpath.is_file():
                continue
            try:
                text = mpath.read_text(encoding="utf-8", errors="replace").lower()
            except OSError:
                continue
            if any(_manifest_has_package(text, pkg) for pkg in pack.manifest_packages):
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
    except (SyntaxError, RecursionError):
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

    out = {fq: _inherited_path(fq, set()) for fq in controllers}
    if pack.class_decorators:
        dec_cls_set = set(pack.class_decorators)
        imp_files = _files_importing_pack(pack, conn) if pack.require_file_import else None
        for fq, _name, fp, _sl, _el, dec_raw in conn.execute(
            "SELECT s.fqname, s.name, s.file_path, s.start_line, s.end_line, s.decorators_json "
            "FROM symbols s JOIN files f ON f.path = s.file_path "
            "WHERE s.kind = 'class' AND s.decorators_json IS NOT NULL AND f.language = ?",
            (pack.language,),
        ):
            fp_s = str(fp)
            fq_s = str(fq)
            if fq_s in out or is_test_path(fp_s) or is_vendor_path(fp_s):
                continue
            file_ok = imp_files is None or fp_s in imp_files
            for dec in _decode_decorators(dec_raw):
                parsed = _parse_nonpy_attr(dec)
                if parsed is None:
                    continue
                prefix, _short, short_lower, pos, kw = parsed
                if short_lower not in dec_cls_set:
                    continue
                if prefix:
                    if not _matches_prefix(prefix, pack.import_prefixes):
                        continue
                elif not file_ok:
                    continue
                cpath = ""
                for key in ("path", "value", "uri"):
                    if key in kw:
                        vals = _extract_attr_strings(kw[key])
                        if vals:
                            cpath = vals[0]
                            break
                if not cpath and pos:
                    vals = _extract_attr_strings(pos[0])
                    if vals:
                        cpath = vals[0]
                out[fq_s] = cpath
                break
    return out


def _files_importing_prefixes(
    language: str, prefixes: Sequence[str], conn: sqlite3.Connection
) -> set[str]:
    files: set[str] = set()
    for fp, raw_sym in conn.execute(
        "SELECT u.file_path, u.raw_symbol FROM unresolved_refs u "
        "JOIN files f ON f.path = u.file_path "
        "WHERE u.ref_kind = 'import' AND f.language = ?",
        (language,),
    ):
        if _matches_prefix(str(raw_sym), tuple(prefixes)):
            files.add(str(fp))
    for fp, sym_fq in conn.execute(
        'SELECT r.file_path, r.symbol_fqname FROM "references" r '
        "JOIN files f ON f.path = r.file_path "
        "WHERE f.language = ?",
        (language,),
    ):
        if _matches_prefix(str(sym_fq), tuple(prefixes)):
            files.add(str(fp))
    return files


def _files_importing_pack(pack: RoutePack, conn: sqlite3.Connection) -> set[str]:
    return _files_importing_prefixes(pack.language, pack.import_prefixes, conn)


def _decode_decorators(raw_json: str | None) -> list[str]:
    if not raw_json or raw_json == "[]":
        return []
    try:
        decs = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    return [str(d) for d in decs] if isinstance(decs, list) else []


_AUTH_DICT_TOKENS = (
    "auth",
    "guard",
    "role",
    "perm",
    "scope",
    "login",
    "protect",
    "jwt",
    "bearer",
    "token",
    "session",
    "rbac",
    "acl",
    "verify",
)


_AUTH_DICT_NEGATION_TOKENS = (
    "exclude",
    "skip",
    "no_",
    "disable",
    "bypass",
    "allow_anonymous",
    "public",
)


def _ast_auth_values(node: ast.AST, kw_name: str) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        return [node.attr]
    if isinstance(node, ast.Call):
        return _ast_auth_values(node.func, kw_name)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out: list[str] = []
        for elt in node.elts:
            out.extend(_ast_auth_values(elt, kw_name))
        return out
    if isinstance(node, ast.Dict):
        out = []
        for k, v in zip(node.keys, node.values, strict=False):
            if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
                continue
            if isinstance(v, ast.Constant) and v.value in (False, None):
                continue
            kl = k.value.lower()
            if any(neg in kl for neg in _AUTH_DICT_NEGATION_TOKENS):
                continue
            if kw_name != "opt" or any(tok in kl for tok in _AUTH_DICT_TOKENS):
                out.append(f"{kw_name}:{k.value}")
        return out
    return []


def _extract_decorator_auth(
    decs: Sequence[str],
    auth_decorators: tuple[str, ...],
    auth_kwargs: tuple[str, ...],
) -> list[str]:
    if not auth_decorators and not auth_kwargs:
        return []
    dec_set = set(auth_decorators)
    kw_set = set(auth_kwargs)
    found: list[str] = []
    for dec_str in decs:
        stripped = dec_str.strip()
        if stripped.startswith("#["):
            parsed_attr = _parse_nonpy_attr(stripped)
            if parsed_attr is not None and parsed_attr[2] in dec_set:
                found.append(parsed_attr[1])
            continue
        expr_src = stripped.lstrip("@").strip()
        if not expr_src:
            continue
        try:
            tree = ast.parse(expr_src, mode="eval")
        except (SyntaxError, RecursionError):
            parsed_attr = _parse_nonpy_attr(stripped)
            if parsed_attr is not None and parsed_attr[2] in dec_set:
                found.append(parsed_attr[1])
            continue
        body = tree.body
        call_node = body if isinstance(body, ast.Call) else None
        func = body.func if call_node is not None else body
        short = (
            func.id
            if isinstance(func, ast.Name)
            else func.attr
            if isinstance(func, ast.Attribute)
            else ""
        )
        if short and short.lower() in dec_set:
            found.append(short)
        if call_node is not None and kw_set:
            for kw in call_node.keywords:
                if kw.arg and kw.arg.lower() in kw_set:
                    found.extend(_ast_auth_values(kw.value, kw.arg.lower()))
    return list(dict.fromkeys(found))


_LIBRARY_ROOTS = frozenset(lib.split(".", 1)[0] for lib in LIBRARY_LOGINS)
_LIBRARY_NAMES = frozenset(lib.rsplit(".", 1)[-1] for lib in LIBRARY_LOGINS)


def _shadowed_library_roots(
    repo_root: Path, fp_s: str, mod_name: str | None, py_modules: frozenset[str]
) -> frozenset[str]:
    """Library root packages shadowed at the repo root, beside ``fp_s``, or in a parent."""
    pkg_parts = mod_name.split(".")[:-1] if mod_name else list(Path(fp_s).parent.parts)
    file_dir = repo_root / Path(fp_s).parent
    dirs = [repo_root]
    cur = file_dir
    while cur != repo_root and repo_root in cur.parents:
        dirs.append(cur)
        cur = cur.parent
    shadowed: set[str] = set()
    for root in _LIBRARY_ROOTS:
        prefixes = tuple(".".join([*pkg_parts[:k], root]) for k in range(len(pkg_parts) + 1))
        if any(
            p in py_modules or any(m.startswith(f"{p}.") for m in py_modules) for p in prefixes
        ) or any(
            (d / f"{root}.py").is_file() or (d / root / "__init__.py").is_file() for d in dirs
        ):
            shadowed.add(root)
    return frozenset(shadowed)


@lru_cache(maxsize=256)
def _library_login(dec: str, source: bytes, shadowed_roots: frozenset[str] = frozenset()) -> bool:
    """Whether ``dec`` is a login decorator that the file surely imports from a library."""
    name = re.sub(r"\s+", "", dec.lstrip("@ ")).split("(", 1)[0]
    if name.rsplit(".", 1)[-1] not in _LIBRARY_NAMES:
        return False
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return False
    head = name.split(".", 1)[0]
    bound: list[str] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom):
            where = "." * n.level + (n.module or "")
            bound += [f"{where}.{a.name}" for a in n.names if head == (a.asname or a.name)]
            bound += ["*" for a in n.names if a.name == "*"]
        elif isinstance(n, ast.Import):
            for a in n.names:
                if head == (a.asname or a.name.split(".", 1)[0]):
                    bound.append(a.name if a.asname else head)
        elif isinstance(n, ast.Name):
            bound += ["*"] if n.id == head and not isinstance(n.ctx, ast.Load) else []
        elif isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load):
            cur = n.value
            while isinstance(cur, ast.Attribute):
                cur = cur.value
            if isinstance(cur, ast.Name) and cur.id == head:
                bound.append("*")
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
            if n.func.id in ("globals", "locals", "exec") or (
                n.func.id == "setattr"
                and n.args
                and isinstance(n.args[0], ast.Name)
                and n.args[0].id == head
            ):
                bound.append("*")
        elif not isinstance(n, ast.alias) and head in (
            getattr(n, "name", None),
            getattr(n, "arg", None),
        ):
            bound.append("*")
    if len(bound) != 1:
        return False
    target = bound[0] + name[len(head) :]
    return target in LIBRARY_LOGINS and target.split(".", 1)[0] not in shadowed_roots


def _extract_class_auth_map(
    controllers: Mapping[str, str],
    pack: RoutePack,
    repo_root: Path,
    conn: sqlite3.Connection,
) -> dict[str, list[str]]:
    if not controllers or (not pack.auth_decorators and not pack.auth_kwargs):
        return {}
    kw_set = set(pack.auth_kwargs)
    out: dict[str, list[str]] = {}
    for fq, fp, sl, el, dec_raw in conn.execute(
        "SELECT s.fqname, s.file_path, s.start_line, s.end_line, s.decorators_json "
        "FROM symbols s JOIN files f ON f.path = s.file_path "
        "WHERE s.kind = 'class' AND f.language = ?",
        (pack.language,),
    ):
        fq_s = str(fq)
        if fq_s not in controllers:
            continue
        syms = _extract_decorator_auth(
            _decode_decorators(dec_raw), pack.auth_decorators, pack.auth_kwargs
        )
        if kw_set and (repo_root / str(fp)).is_file():
            try:
                lines = (
                    (repo_root / str(fp)).read_text(encoding="utf-8", errors="replace").splitlines()
                )
                mod = ast.parse(textwrap.dedent("\n".join(lines[max(0, int(sl) - 1) : int(el)])))
                cls_node = next((n for n in mod.body if isinstance(n, ast.ClassDef)), None)
            except (OSError, SyntaxError, RecursionError):
                cls_node = None
            if cls_node is not None:
                for stmt in cls_node.body:
                    targets = (
                        stmt.targets
                        if isinstance(stmt, ast.Assign)
                        else [stmt.target]
                        if isinstance(stmt, ast.AnnAssign) and stmt.value is not None
                        else ()
                    )
                    for t in targets:
                        if isinstance(t, ast.Name) and t.id.lower() in kw_set:
                            syms.extend(_ast_auth_values(stmt.value, t.id.lower()))
        if syms:
            out[fq_s] = list(dict.fromkeys(syms))
    return out


def _collect_rust_mount_prefixes(
    pack: RoutePack, repo_root: Path, conn: sqlite3.Connection, imported_files: set[str]
) -> dict[str, list[str]]:
    """Collect Rocket ``.mount("/api", routes![...])`` prefixes keyed by handler name/path."""
    if pack.language != "rust" or not pack.mount_methods or not imported_files:
        return {}
    ts_lang = _get_language("rust")
    if ts_lang is None:
        return {}
    parser = Parser(ts_lang)
    mounts: dict[str, list[str]] = {}
    mount_names = set(pack.mount_methods)

    def _walk_mounts(root: Node, src: bytes) -> None:
        pending: list[Node] = [root]
        while pending:
            node = pending.pop()
            if _is_rust_cfg_test_node(node, src):
                continue
            if node.type == "call_expression":
                fn = node.child_by_field_name("function")
                if fn is not None and fn.type in _MEMBER_NODE_TYPES:
                    _recv, prop = _member_parts(fn, src)
                    if prop in mount_names:
                        args = _ts_args(node)
                        if len(args) >= 2:
                            pref = _ts_str(args[0], src)
                            if pref is not None and args[1].type == "macro_invocation":
                                m_node = args[1].child_by_field_name("macro")
                                if (
                                    m_node is not None
                                    and _ts_text(m_node, src).strip().rsplit("::", 1)[-1]
                                    == "routes"
                                ):
                                    for ch in args[1].named_children:
                                        if ch.type == "token_tree":
                                            inner = _ts_text(ch, src)[1:-1]
                                            inner = re.sub(
                                                r"//[^\n]*|/\*.*?\*/", "", inner, flags=re.S
                                            )
                                            for item in inner.split(","):
                                                raw = re.sub(
                                                    r"\s*::\s*", "::", item.strip()
                                                ).lstrip(":")
                                                raw = raw.replace("::", ".")
                                                while raw.startswith(("crate.", "self.", "super.")):
                                                    raw = raw.split(".", 1)[1]
                                                if raw and re.fullmatch(
                                                    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*",
                                                    raw,
                                                ):
                                                    mounts.setdefault(raw, []).append(pref)
            pending.extend(reversed(node.named_children))

    for fp in sorted(imported_files):
        if is_test_path(fp) or is_vendor_path(fp):
            continue
        fpath = repo_root / fp
        if not fpath.is_file():
            continue
        try:
            src = fpath.read_bytes()
        except OSError:
            continue
        if b"routes!" not in src:
            continue
        _walk_mounts(parser.parse(src).root_node, src)
    return mounts


def _extract_controller_decorator_pack(
    pack: RoutePack,
    repo_root: Path,
    conn: sqlite3.Connection,
    excluded_files: set[str] | frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    controllers = _resolve_controller_classes(pack, repo_root, conn)
    imported_files = (
        _files_importing_pack(pack, conn) - excluded_files if pack.function_decorators else set()
    )
    if not controllers and not imported_files:
        return []
    class_auth = _extract_class_auth_map(controllers, pack, repo_root, conn)
    logins = LitestarLogins(conn, repo_root) if pack.framework == "litestar" else None
    rust_mounts = _collect_rust_mount_prefixes(pack, repo_root, conn, imported_files)
    rust_cfg_test_spans: dict[str, list[tuple[int, int]]] = {}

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
        if fp_s in excluded_files or is_test_path(fp_s) or is_vendor_path(fp_s):
            continue
        owner = ""
        if kind == "method":
            owner = str(fq).rsplit(".", 1)[0] if "." in str(fq) else ""
            if owner not in controllers:
                continue
            prefixes = [controllers[owner]]
        elif fp_s in imported_files:
            matched_mounts: list[str] = []
            fq_s = str(fq)
            for mkey, mprefs in rust_mounts.items():
                if fq_s == mkey or fq_s.endswith("." + mkey) or str(name) == mkey:
                    matched_mounts.extend(mprefs)
            prefixes = list(dict.fromkeys(matched_mounts)) or [""]
        else:
            continue
        decs = _decode_decorators(dec_raw)
        if pack.language == "rust":
            if any("cfg(test)" in "".join(d.split()) for d in decs):
                continue
            spans = rust_cfg_test_spans.get(fp_s)
            if spans is None:
                spans = _rust_cfg_test_line_spans(repo_root / fp_s)
                rust_cfg_test_spans[fp_s] = spans
            line_no = int(sl)
            if any(s <= line_no <= e for s, e in spans):
                continue
        base_auth = list(class_auth.get(owner, ()))
        base_auth.extend(_extract_decorator_auth(decs, pack.auth_decorators, ()))
        for dec in decs:
            parsed = _parse_decorator_routes(
                dec, pack.method_decorators, pack.import_prefixes, allow_bare=True
            )
            if not parsed:
                continue
            dec_auth = _extract_decorator_auth([dec], (), pack.auth_kwargs)
            auth_syms = list(dict.fromkeys([*base_auth, *dec_auth]))
            auth_json = json.dumps(auth_syms)
            status: dict[str, Any] = {}
            if logins is not None and (base_auth or dec_auth):
                # A guard's name says nothing about what it does: only its code is proof.
                proven, ev_map = logins.route_with_evidence(fp_s, dec, owner, int(sl))
                status["auth_status"] = (
                    AUTH_STATUS_PROTECTED if proven else AUTH_STATUS_NOT_DETERMINED
                )
                status["auth_status_reason"] = None if proven else AUTH_REASON_UNRESOLVED_GUARD
                if proven:
                    status["auth_evidence"] = json.dumps([ev_map.get(s, "") for s in auth_syms])
            for prefix in prefixes:
                for method, sub_path in parsed:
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
                            "auth_symbols_json": auth_json,
                            "confidence": "exact",
                            "rule_id": pack.id,
                            **status,
                        }
                    )
    return routes


def _ts_text(node: Node | None, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace") if node else ""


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


_CALL_NODE_TYPES = ("new_expression", "call_expression", "call", "method_invocation")
_MEMBER_NODE_TYPES = (
    "field_expression",
    "member_expression",
    "selector_expression",
    "attribute",
)
_MIDDLEWARE_METHODS = frozenset(
    {"use", "layer", "with", "around", "middleware", "onbeforehandle", "derive"}
)
_WRAPPING_MIDDLEWARE_METHODS = frozenset({"layer", "with"})


def _is_wildcard_path(path: str) -> bool:
    return path.strip() in ("*", "/*", "/**")


def _strip_route_prefix(route_path: str, prefix: str) -> str:
    p = _join_route_path("", prefix)
    rp = _join_route_path("", route_path)
    if p == "/":
        return rp
    if rp == p:
        return "/"
    if rp.startswith(p + "/"):
        return rp[len(p) :]
    return rp


def _split_handler_and_mw(route_args: list[Node]) -> tuple[Node | None, list[Node]]:
    args = (
        route_args[:-1] if len(route_args) >= 2 and route_args[-1].type == "object" else route_args
    )
    if not args:
        return None, []
    return args[-1], args[:-1]


def _member_parts(fn: Node, src: bytes) -> tuple[Node | None, str | None]:
    recv = (
        fn.child_by_field_name("value")
        or fn.child_by_field_name("object")
        or fn.child_by_field_name("operand")
    )
    prop = (
        fn.child_by_field_name("field")
        or fn.child_by_field_name("property")
        or fn.child_by_field_name("attribute")
    )
    return recv, (_ts_text(prop, src) if prop is not None else None)


def _extract_kwarg_node(args: Sequence[Node], names: tuple[str, ...], src: bytes) -> Node | None:
    for arg in args:
        if arg.type != "keyword_argument":
            continue
        k = arg.child_by_field_name("name")
        if k is not None and _ts_text(k, src) in names:
            return arg.child_by_field_name("value")
    return None


def _extract_auth_middleware(
    nodes: Sequence[Node], patterns: tuple[str, ...], src: bytes
) -> list[str]:
    if not patterns or not nodes:
        return []
    found: list[str] = []

    def _visit(node: Node) -> None:
        if node.type in ("call_expression", "call", "new_expression"):
            fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            if fn is not None:
                _visit(fn)
            return
        if node.type in (
            "identifier",
            "scoped_identifier",
            "member_expression",
            "selector_expression",
            "field_expression",
            "attribute",
        ):
            raw = _ts_text(node, src).strip()
            low = raw.lower()
            if any(pat in low for pat in patterns):
                found.append(raw)
        elif node.type in ("array", "array_expression", "list", "tuple"):
            for child in node.named_children:
                _visit(child)

    for n in nodes:
        if n.type == "keyword_argument":
            continue
        _visit(n)
    return list(dict.fromkeys(found))


def _ts_str_or_list(node: Node | None, src: bytes) -> list[str]:
    if node is None:
        return []
    single = _ts_str(node, src)
    if single is not None:
        return [single]
    if node.type in ("array", "array_expression", "list", "tuple", "set"):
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
    while cur.type in ("call_expression", "call", "method_invocation"):
        if cur.type == "method_invocation":
            obj = cur.child_by_field_name("object")
            name_n = cur.child_by_field_name("name")
            if name_n is None:
                break
            prop_name = _ts_text(name_n, src)
            full_name = f"{_ts_text(obj, src)}.{prop_name}" if obj is not None else prop_name
            if constructors and _matches_ctor(full_name, constructors):
                break
            if obj is None:
                break
            steps.append((cur, prop_name, _ts_args(cur)))
            cur = obj
            continue
        fn = cur.child_by_field_name("function")
        if fn is None or fn.type not in _MEMBER_NODE_TYPES:
            break
        if constructors and _matches_ctor(_ts_text(fn, src), constructors):
            break
        recv, prop_name = _member_parts(fn, src)
        if recv is None or prop_name is None:
            break
        if recv.type in _MEMBER_NODE_TYPES:
            r_recv, r_prop = _member_parts(recv, src)
            if r_recv is not None and r_prop == "router":
                recv = r_recv
        steps.append((cur, prop_name, _ts_args(cur)))
        cur = recv
    steps.reverse()
    return cur, steps


def _matches_ctor(name: str, constructors: tuple[str, ...]) -> bool:
    return any(name == c or name.endswith("::" + c) or name.endswith("." + c) for c in constructors)


def _mounted_routes_receiver(arg: Node, src: bytes) -> Node | None:
    if arg.type not in ("call_expression", "call") or _ts_args(arg):
        return None
    fn_n = arg.child_by_field_name("function")
    if fn_n is None or fn_n.type not in _MEMBER_NODE_TYPES:
        return None
    recv, prop_name = _member_parts(fn_n, src)
    if prop_name != "routes":
        return None
    return recv


def _extract_ctor_prefix(root: Node, src: bytes) -> str:
    for arg in _ts_args(root):
        if arg.type == "keyword_argument":
            k = arg.child_by_field_name("name")
            if k is not None and _ts_text(k, src) in ("prefix", "url_prefix"):
                p = _ts_str(arg.child_by_field_name("value"), src)
                if p is not None:
                    return p
        elif arg.type == "object":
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
    elif root.type in ("call_expression", "call"):
        fn = root.child_by_field_name("function")
        if fn is not None and _matches_ctor(_ts_text(fn, src), constructors):
            return _extract_ctor_prefix(root, src)
    elif root.type == "method_invocation":
        obj = root.child_by_field_name("object")
        name_n = root.child_by_field_name("name")
        if name_n is not None:
            prop_name = _ts_text(name_n, src)
            full_name = f"{_ts_text(obj, src)}.{prop_name}" if obj is not None else prop_name
            if _matches_ctor(full_name, constructors):
                return _extract_ctor_prefix(root, src)
    return None


def _resolve_handler_symbol(
    handler_node: Node | None, file_symbols: Mapping[str, str], src: bytes
) -> tuple[str | None, str | None]:
    if handler_node is None or handler_node.type == "keyword_argument":
        return None, None
    if handler_node.type in (
        "identifier",
        "scoped_identifier",
        "member_expression",
        "selector_expression",
        "attribute",
        "method_reference",
    ):
        raw = _ts_text(handler_node, src).strip()
        short = raw.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
        fq = file_symbols.get(short)
        return short, fq
    return None, None


_TS_WRAPPER_TYPES = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "type_assertion",
        "satisfies_expression",
        "non_null_expression",
    }
)
_TS_INLINE_FN_TYPES = frozenset({"arrow_function", "function_expression", "function"})


def _unwrap_ts_expr(node: Node | None) -> Node | None:
    while node is not None and node.type in _TS_WRAPPER_TYPES:
        inner = node.child_by_field_name("expression")
        if inner is None:
            inner = next(
                (c for c in node.named_children if c.type not in ("comment", "type_arguments")),
                None,
            )
        if inner is None:
            break
        node = inner
    return node


def _ts_inline_callback(node: Node | None) -> Node | None:
    """Return an inline TS/JS function node directly or inside a wrapper call."""
    unwrapped = _unwrap_ts_expr(node)
    if unwrapped is None:
        return None
    if unwrapped.type in _TS_INLINE_FN_TYPES:
        return unwrapped
    if unwrapped.type == "call_expression":
        for arg in _ts_args(unwrapped):
            inner = _unwrap_ts_expr(arg)
            if inner is not None and inner.type in _TS_INLINE_FN_TYPES:
                return inner
    return None


def _resolve_fluent_handler(
    handler_node: Node | None,
    file_symbols: Mapping[str, str],
    src: bytes,
    module_fqname: str | None,
    call_node: Node,
    language: str,
    shared_suffix: str = "",
) -> tuple[str | None, str | None, Node]:
    """Resolve a fluent route handler to ``(name, symbol_fqname, span_node)``."""
    hn, hfq = _resolve_handler_symbol(handler_node, file_symbols, src)
    if hfq is not None or language not in ("typescript", "javascript"):
        return hn, hfq, call_node
    cb = _ts_inline_callback(handler_node)
    if cb is None:
        return hn, hfq, call_node
    if not hn:
        cb_name_n = cb.child_by_field_name("name")
        if cb_name_n is not None:
            hn = _ts_text(cb_name_n, src).strip() or None
    cb_fq = f"{module_fqname}#L{cb.start_point[0] + 1}{shared_suffix}" if module_fqname else None
    return hn, cb_fq, cb


def _extract_spec_routes(
    spec_node: Node,
    handler_wrappers: Mapping[str, str],
    file_symbols: Mapping[str, str],
    src: bytes,
    auth_patterns: tuple[str, ...] = (),
) -> list[tuple[str, str | None, str | None, Node, list[str]]]:
    """Extract ``[(METHOD, h_name, h_fq, node, auth_syms)]`` from a chained MethodRouter."""
    root, steps = _unwrap_fluent_chain(spec_node, src)
    calls: list[tuple[Node, str, list[Node]]] = []
    if root.type in ("call_expression", "call"):
        fn = root.child_by_field_name("function")
        if fn is not None:
            calls.append((root, _ts_text(fn, src), _ts_args(root)))
    calls.extend(steps)
    spec_auth: list[str] = []
    pending: list[tuple[str, str | None, str | None, Node]] = []
    for call_node, mname, args in calls:
        short = mname.rsplit("::", 1)[-1].rsplit(".", 1)[-1].lower()
        if short in _MIDDLEWARE_METHODS:
            spec_auth.extend(_extract_auth_middleware(args, auth_patterns, src))
            continue
        method = handler_wrappers.get(short)
        if not method:
            continue
        h_name, h_fq = _resolve_handler_symbol(args[0] if args else None, file_symbols, src)
        pending.append((method, h_name, h_fq, call_node))
    dedup_auth = list(dict.fromkeys(spec_auth))
    return [(m, hn, hfq, cn, dedup_auth) for m, hn, hfq, cn in pending]


def _call_property(call: Node | None) -> Node | None:
    fn = call.child_by_field_name("function") if call is not None else None
    return fn.child_by_field_name("property") if fn is not None else None


def _extract_fluent_routes_from_bytes(
    pack: RoutePack,
    source_bytes: bytes,
    file_path: str,
    file_symbols: Mapping[str, str],
    module_fqname: str | None = None,
    shared_suffix: str = "",
    shadowed_roots: frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    lang_key = pack.language
    if lang_key == "typescript" and file_path.lower().endswith((".tsx", ".jsx")):
        lang_key = "tsx"
    ts_lang = _get_language(lang_key)
    if ts_lang is None:
        return []
    tree = Parser(ts_lang).parse(source_bytes)
    if pack.object_router:
        return _extract_object_router_routes(
            pack, tree.root_node, source_bytes, file_path, file_symbols
        )

    builder_vars: dict[str, str] = {}
    var_routes: dict[str, list[dict[str, Any]]] = {}
    var_auth: dict[str, list[str]] = {}
    top_routes: list[dict[str, Any]] = []
    mounted_vars: set[str] = set()

    def _make_route(
        method: str,
        full_path: str,
        h_name: str | None,
        h_fq: str | None,
        node: Node,
        auth_syms: Sequence[str] = (),
        call: Node | None = None,
    ) -> dict[str, Any]:
        dedup = list(dict.fromkeys(s for s in auth_syms if s))
        prop = _call_property(call) if pack.framework == "hono" else None
        route: dict[str, Any] = {
            **({"_at": prop.start_byte} if prop is not None else {}),
            "kind": pack.kind,
            "name": h_name or f"{method} {full_path}",
            "method": method,
            "route_or_trigger": full_path,
            "file_path": file_path,
            "line": node.start_point[0] + 1,
            "col": node.start_point[1],
            "block_end_line": node.end_point[0] + 1,
            "symbol_fqname": h_fq,
            "auth_symbols_json": json.dumps(dedup),
            "confidence": "exact",
            "rule_id": pack.id,
        }
        if pack.auth_name_not_proof:
            route["auth_status"] = AUTH_STATUS_NOT_DETERMINED
            route["auth_status_reason"] = (
                AUTH_REASON_UNRESOLVED_GUARD if dedup else AUTH_REASON_FRAMEWORK_NOT_READ
            )
        return route

    def _merge_route_auth(route: dict[str, Any], extra_auth: Sequence[str]) -> None:
        if not extra_auth:
            return
        try:
            cur = json.loads(route.get("auth_symbols_json") or "[]")
        except json.JSONDecodeError:
            cur = []
        merged = list(dict.fromkeys([*extra_auth, *cur]))
        route["auth_symbols_json"] = json.dumps(merged)
        if merged:
            if pack.auth_name_not_proof:
                route["auth_status"] = AUTH_STATUS_NOT_DETERMINED
                route["auth_status_reason"] = AUTH_REASON_UNRESOLVED_GUARD
            else:
                route["auth_status"] = combine_auth_statuses(
                    [route.get("auth_status"), AUTH_STATUS_PROTECTED]
                )
                route["auth_status_reason"] = None

    def _run_group_cb(cb: Node, group_prefix: str, cur_auth: list[str]) -> list[dict[str, Any]]:
        params_n = cb.child_by_field_name("parameters") or cb.child_by_field_name("parameter")
        pname: str | None = None
        if params_n is not None and params_n.type == "identifier":
            pname = _ts_text(params_n, source_bytes)
        elif params_n is not None:
            for ch in params_n.named_children:
                pat = ch.child_by_field_name("pattern") if ch.type != "identifier" else ch
                if pat is not None and pat.type == "identifier":
                    pname = _ts_text(pat, source_bytes)
                    break
        body_n = cb.child_by_field_name("body")
        if not pname or body_n is None:
            return []
        saved = (builder_vars.get(pname), var_routes.get(pname), var_auth.get(pname))
        builder_vars[pname], var_routes[pname], var_auth[pname] = group_prefix, [], list(cur_auth)
        _walk(body_n)
        out_cb = var_routes.pop(pname, [])
        for d, val in zip((builder_vars, var_routes, var_auth), saved, strict=True):
            if val is not None:
                d[pname] = val
            else:
                d.pop(pname, None)
        return out_cb

    def _eval_expr(
        expr: Node,
        target_var: str | None = None,
        out_dest: list[dict[str, Any]] | None = None,
    ) -> tuple[bool, str]:
        if expr.type in _CALL_NODE_TYPES:
            root, steps = _unwrap_fluent_chain(expr, source_bytes, pack.builder_constructors)
        else:
            return False, ""
        base_prefix = _builder_root_prefix(
            root, builder_vars, pack.builder_constructors, source_bytes
        )
        if base_prefix is None:
            return False, ""

        cur_prefix = base_prefix
        rname = _ts_text(root, source_bytes) if root.type == "identifier" else None
        cur_auth: list[str] = list(var_auth.get(rname, ())) if rname else []
        root_auth: list[str] = list(cur_auth)
        saw_prefix_step = False
        if out_dest is not None:
            dest = out_dest
        elif target_var:
            if rname != target_var:
                if target_var in var_routes and target_var not in mounted_vars:
                    top_routes.extend(var_routes[target_var])
                var_routes[target_var] = []
                var_auth[target_var] = list(cur_auth)
                mounted_vars.discard(target_var)
            dest = var_routes.setdefault(target_var, [])
        else:
            dest = top_routes
            if rname and rname in builder_vars:
                dest = var_routes.setdefault(rname, [])
        dest_start = len(dest)

        for call_node, mname, args in steps:
            if mname in pack.prefix_methods:
                p = _ts_str(args[0] if args else None, source_bytes)
                if (
                    p is not None
                    and len(args) >= 2
                    and args[1].type in ("arrow_function", "function_expression", "function")
                ):
                    dest.extend(_run_group_cb(args[1], _join_route_path(cur_prefix, p), cur_auth))
                elif p is not None:
                    cur_prefix = _join_route_path(cur_prefix, p)
                    saw_prefix_step = True
            elif mname in pack.mount_methods and args:
                mp = _ts_str(args[0], source_bytes)
                kw_p: str | None = None
                if mp is not None:
                    mount_base = _join_route_path(cur_prefix, mp)
                    mount_args = args[1:]
                else:
                    kw_p = _ts_str(
                        _extract_kwarg_node(args, ("url_prefix", "prefix"), source_bytes),
                        source_bytes,
                    )
                    mount_base = (
                        _join_route_path(cur_prefix, kw_p) if kw_p is not None else cur_prefix
                    )
                    mount_args = args
                scoped_mount = (mp is not None and not _is_wildcard_path(mp)) or (
                    kw_p is not None and not _is_wildcard_path(kw_p)
                )
                override_sub_prefix = pack.mount_overrides_prefix and (
                    mp is not None or kw_p is not None
                )
                sub_routes: list[tuple[dict[str, Any], str]] = []
                mount_auth: list[str] = []
                for arg in mount_args:
                    if arg.type == "keyword_argument":
                        continue
                    if arg.type == "identifier":
                        sub_var = _ts_text(arg, source_bytes)
                        if sub_var in var_routes or sub_var in builder_vars:
                            mounted_vars.add(sub_var)
                            sub_pref = builder_vars.get(sub_var, "")
                            sub_routes.extend(
                                (dict(r), sub_pref) for r in var_routes.get(sub_var, ())
                            )
                            continue
                    elif arg.type in _CALL_NODE_TYPES:
                        routes_recv = _mounted_routes_receiver(arg, source_bytes)
                        if routes_recv is not None:
                            if routes_recv.type == "identifier":
                                sub_var = _ts_text(routes_recv, source_bytes)
                                if sub_var in var_routes or sub_var in builder_vars:
                                    mounted_vars.add(sub_var)
                                    sub_pref = builder_vars.get(sub_var, "")
                                    sub_routes.extend(
                                        (dict(r), sub_pref) for r in var_routes.get(sub_var, ())
                                    )
                            else:
                                inline_routes: list[dict[str, Any]] = []
                                _, sub_pref = _eval_expr(routes_recv, out_dest=inline_routes)
                                sub_routes.extend((r, sub_pref) for r in inline_routes)
                            continue
                        inline_routes = []
                        matched_sub, sub_pref = _eval_expr(arg, out_dest=inline_routes)
                        if matched_sub:
                            sub_routes.extend((r, sub_pref) for r in inline_routes)
                            continue
                    mount_auth.extend(
                        _extract_auth_middleware([arg], pack.auth_middleware_patterns, source_bytes)
                    )
                if mount_auth and not scoped_mount:
                    cur_auth.extend(mount_auth)
                    if not saw_prefix_step:
                        root_auth.extend(mount_auth)
                for r, sub_pref in sub_routes:
                    rel_path = (
                        _strip_route_prefix(r["route_or_trigger"], sub_pref)
                        if override_sub_prefix and sub_pref
                        else r["route_or_trigger"]
                    )
                    r["route_or_trigger"] = _join_route_path(mount_base, rel_path)
                    _merge_route_auth(r, [*cur_auth, *mount_auth])
                    dest.append(r)
            elif mname.lower() in _MIDDLEWARE_METHODS:
                first_str = _ts_str(args[0], source_bytes) if args else None
                if first_str is not None and not _is_wildcard_path(first_str):
                    continue
                mw_args = args[1:] if first_str is not None else args
                mw_auth = _extract_auth_middleware(
                    mw_args, pack.auth_middleware_patterns, source_bytes
                )
                if not mw_auth:
                    continue
                cur_auth.extend(mw_auth)
                if not saw_prefix_step:
                    root_auth.extend(mw_auth)
                if mname.lower() in _WRAPPING_MIDDLEWARE_METHODS:
                    retro_start = (
                        0
                        if out_dest is None and dest is not top_routes and not saw_prefix_step
                        else dest_start
                    )
                    for r in dest[retro_start:]:
                        _merge_route_auth(r, mw_auth)
            elif mname.lower() in pack.route_methods:
                spec = pack.route_methods[mname.lower()]
                if spec == "SPEC_ARG" and len(args) >= 2:
                    sub_p = _ts_str(args[0], source_bytes)
                    if sub_p is None:
                        continue
                    full_p = _join_route_path(cur_prefix, sub_p)
                    for meth, hn, hfq, wnode, spec_auth in _extract_spec_routes(
                        args[1],
                        pack.handler_wrappers,
                        file_symbols,
                        source_bytes,
                        pack.auth_middleware_patterns,
                    ):
                        dest.append(
                            _make_route(meth, full_p, hn, hfq, wnode, [*cur_auth, *spec_auth])
                        )
                elif spec == "METHOD_ARG" and len(args) >= 2:
                    methods = [m.upper() for m in _ts_str_or_list(args[0], source_bytes) if m]
                    sub_p = _ts_str(args[1], source_bytes)
                    if sub_p is None or not methods:
                        continue
                    full_p = _join_route_path(cur_prefix, sub_p)
                    pos_args = [a for a in args[2:] if a.type != "keyword_argument"]
                    handler_node, mw_nodes = _split_handler_and_mw(pos_args)
                    mw_auth = _extract_auth_middleware(
                        mw_nodes, pack.auth_middleware_patterns, source_bytes
                    )
                    hn, hfq, span_node = _resolve_fluent_handler(
                        handler_node,
                        file_symbols,
                        source_bytes,
                        module_fqname,
                        call_node,
                        pack.language,
                        shared_suffix=shared_suffix,
                    )
                    for meth in methods:
                        dest.append(
                            _make_route(
                                meth, full_p, hn, hfq, span_node, [*cur_auth, *mw_auth], call_node
                            )
                        )
                elif args:
                    pos_args = [a for a in args if a.type != "keyword_argument"]
                    sub_p = _ts_str(pos_args[0] if pos_args else None, source_bytes)
                    handler_node, mw_nodes = _split_handler_and_mw(pos_args[1:])
                    if sub_p is None and len(pos_args) >= 2:
                        alt_p = _ts_str(pos_args[1], source_bytes)
                        if alt_p is not None:
                            sub_p = alt_p
                            handler_node = pos_args[0]
                            mw_nodes = pos_args[2:]
                    if sub_p is None:
                        continue
                    full_p = _join_route_path(cur_prefix, sub_p)
                    mw_auth = _extract_auth_middleware(
                        mw_nodes, pack.auth_middleware_patterns, source_bytes
                    )
                    hn, hfq, span_node = _resolve_fluent_handler(
                        handler_node,
                        file_symbols,
                        source_bytes,
                        module_fqname,
                        call_node,
                        pack.language,
                        shared_suffix=shared_suffix,
                    )
                    methods_kw = _extract_kwarg_node(args, ("methods",), source_bytes)
                    methods_list = (
                        [m.upper() for m in _ts_str_or_list(methods_kw, source_bytes) if m]
                        if spec == "ANY" and methods_kw is not None
                        else [spec]
                    ) or [spec]
                    for meth in methods_list:
                        dest.append(
                            _make_route(
                                meth, full_p, hn, hfq, span_node, [*cur_auth, *mw_auth], call_node
                            )
                        )
        if out_dest is None:
            if target_var:
                if cur_auth:
                    var_auth[target_var] = list(dict.fromkeys(cur_auth))
            elif rname and rname in builder_vars and root_auth:
                var_auth[rname] = list(dict.fromkeys(root_auth))
        if (
            pack.mutating_prefix
            and target_var is None
            and out_dest is None
            and expr.parent is not None
            and expr.parent.type == "expression_statement"
            and root.type == "identifier"
            and steps
            and all(mname in pack.prefix_methods for _, mname, _ in steps)
            and rname
            and rname in builder_vars
        ):
            builder_vars[rname] = cur_prefix
        return True, cur_prefix

    def _walk_py_decorated(node: Node) -> None:
        defn = node.child_by_field_name("definition")
        if defn is None or defn.type != "function_definition":
            return
        fn_name_n = defn.child_by_field_name("name")
        hn = _ts_text(fn_name_n, source_bytes) if fn_name_n is not None else None
        hfq = file_symbols.get(hn) if hn else None
        decs = [c for c in node.named_children if c.type == "decorator"]
        dec_texts = [_ts_text(d, source_bytes) for d in decs]

        def _route_dec_parts(d_node: Node) -> tuple[str, str, Node] | None:
            d_expr = d_node.named_children[0] if d_node.named_children else None
            if d_expr is None or d_expr.type != "call":
                return None
            fn_n = d_expr.child_by_field_name("function")
            if fn_n is None or fn_n.type != "attribute":
                return None
            recv, mname = _member_parts(fn_n, source_bytes)
            if recv is None or recv.type != "identifier" or mname is None:
                return None
            rname = _ts_text(recv, source_bytes)
            if rname not in builder_vars or mname.lower() not in pack.route_methods:
                return None
            return rname, mname, d_expr

        for i, d in enumerate(decs):
            parts = _route_dec_parts(d)
            if parts is None:
                continue
            rname, mname, d_expr = parts
            spec = pack.route_methods[mname.lower()]
            args = _ts_args(d_expr)
            pos_args = [a for a in args if a.type != "keyword_argument"]
            sub_p = _ts_str(
                _extract_kwarg_node(args, ("path", "rule"), source_bytes)
                or (pos_args[0] if pos_args else None),
                source_bytes,
            )
            if sub_p is None:
                continue
            methods_kw = _extract_kwarg_node(args, ("methods",), source_bytes)
            methods_list = (
                [m.upper() for m in _ts_str_or_list(methods_kw, source_bytes) if m]
                if spec == "ANY" and methods_kw is not None
                else [spec]
            ) or [spec]
            # A login decorator counts only from a library, and only below the route.
            below = list(zip(decs[i + 1 :], dec_texts[i + 1 :], strict=True))
            # The first one that is neither a sibling route nor such a decorator
            # may undo those below it.
            known = [
                t
                for dn, t in takewhile(
                    lambda pair: (
                        _route_dec_parts(pair[0]) is not None
                        or _library_login(pair[1], source_bytes, shadowed_roots)
                    ),
                    below,
                )
                if _route_dec_parts(dn) is None
            ]
            base_auth = _extract_decorator_auth(known, pack.auth_decorators, ())
            dec_auth = _extract_decorator_auth([_ts_text(d, source_bytes)], (), pack.auth_kwargs)
            full_p = _join_route_path(builder_vars[rname], sub_p)
            dest = var_routes.setdefault(rname, [])
            for meth in methods_list:
                dest.append(
                    _make_route(
                        meth,
                        full_p,
                        hn,
                        hfq,
                        defn,
                        [*var_auth.get(rname, ()), *base_auth, *dec_auth],
                    )
                )

    def _walk(root: Node) -> None:
        pending: list[Node] = [root]
        while pending:
            node = pending.pop()
            if pack.language == "rust" and _is_rust_cfg_test_node(node, source_bytes):
                continue
            if node.type == "decorated_definition" and pack.language == "python":
                _walk_py_decorated(node)
                continue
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
                        continue
            if node.type in (
                "assignment_expression",
                "assignment_statement",
                "short_var_declaration",
                "assignment",
            ):
                left_n = node.child_by_field_name("left")
                right_n = node.child_by_field_name("right")
                if left_n is not None and left_n.type == "expression_list":
                    left_n = left_n.named_children[0] if len(left_n.named_children) == 1 else None
                if right_n is not None and right_n.type == "expression_list":
                    right_n = (
                        right_n.named_children[0] if len(right_n.named_children) == 1 else None
                    )
                if left_n is not None and left_n.type == "identifier" and right_n is not None:
                    vname = _ts_text(left_n, source_bytes)
                    matched, pref = _eval_expr(right_n, target_var=vname)
                    if matched:
                        builder_vars[vname] = pref
                        continue
            if node.type in ("call_expression", "call", "method_invocation"):
                matched, _ = _eval_expr(node)
                if matched:
                    continue
            pending.extend(reversed(node.named_children))

    _walk(tree.root_node)
    out = list(top_routes)
    for vname, rlist in var_routes.items():
        if vname not in mounted_vars:
            out.extend(rlist)
    return out


def _extract_object_router_routes(
    pack: RoutePack,
    root_node: Node,
    source_bytes: bytes,
    file_path: str,
    file_symbols: Mapping[str, str],
) -> list[dict[str, Any]]:
    """Extract routes from object-literal procedure routers (e.g. tRPC ``router({...})``)."""
    routes: list[dict[str, Any]] = []
    visited_objs: set[tuple[int, int]] = set()

    def _walk_router_obj(obj_node: Node, proc_prefix: str) -> None:
        key_span = (obj_node.start_byte, obj_node.end_byte)
        if key_span in visited_objs:
            return
        visited_objs.add(key_span)
        for ch in obj_node.named_children:
            if ch.type != "pair":
                continue
            k_node = ch.child_by_field_name("key")
            v_node = ch.child_by_field_name("value")
            if k_node is None or v_node is None:
                continue
            key = _ts_text(k_node, source_bytes).strip("'\"")
            if not key:
                continue
            proc_name = f"{proc_prefix}.{key}" if proc_prefix else key
            if v_node.type == "call_expression":
                fn_node = v_node.child_by_field_name("function")
                fn_txt = _ts_text(fn_node, source_bytes) if fn_node is not None else ""
                v_args = _ts_args(v_node)
                if (
                    _matches_ctor(fn_txt, pack.builder_constructors)
                    and v_args
                    and v_args[0].type == "object"
                ):
                    _walk_router_obj(v_args[0], proc_name)
                    continue
                root_expr, steps = _unwrap_fluent_chain(v_node, source_bytes)
                auth_nodes: list[Node] = [root_expr]
                for _, step_m, step_args in steps:
                    step_low = step_m.lower()
                    if step_low in _MIDDLEWARE_METHODS:
                        auth_nodes.extend(step_args)
                        continue
                    http_m = pack.route_methods.get(step_low)
                    if not http_m:
                        continue
                    h_name: str | None = proc_name
                    h_fq: str | None = file_symbols.get(proc_name)
                    if step_args and step_args[0].type == "identifier":
                        arg_name = _ts_text(step_args[0], source_bytes)
                        h_fq = file_symbols.get(arg_name, h_fq)
                    auth_syms = _extract_auth_middleware(
                        auth_nodes, pack.auth_middleware_patterns, source_bytes
                    )
                    route_path = _join_route_path(pack.route_prefix, proc_name)
                    routes.append(
                        {
                            "kind": pack.kind,
                            "name": h_name,
                            "method": http_m,
                            "route_or_trigger": route_path,
                            "file_path": file_path,
                            "line": ch.start_point[0] + 1,
                            "col": ch.start_point[1],
                            "block_end_line": ch.end_point[0] + 1,
                            "symbol_fqname": h_fq,
                            "auth_symbols_json": json.dumps(auth_syms),
                            "confidence": "exact",
                            "rule_id": pack.id,
                        }
                    )
                    break

    pending: list[Node] = [root_node]
    while pending:
        node = pending.pop()
        if node.type == "call_expression":
            fn_node = node.child_by_field_name("function")
            fn_txt = _ts_text(fn_node, source_bytes) if fn_node is not None else ""
            args = _ts_args(node)
            if (
                _matches_ctor(fn_txt, pack.builder_constructors)
                and args
                and args[0].type == "object"
            ):
                _walk_router_obj(args[0], "")
                continue
        pending.extend(reversed(node.named_children))
    return routes


def _extract_fluent_builder_pack(
    pack: RoutePack,
    repo_root: Path,
    conn: sqlite3.Connection,
    excluded_files: set[str] | frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    imported_files = (
        _files_importing_pack(pack, conn) - excluded_files
        if pack.require_file_import and pack.import_prefixes
        else None
    )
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

    all_file_rows = [
        {"path": str(fp), "module": str(mod), "language": str(lang)}
        for fp, mod, lang in conn.execute("SELECT path, module, language FROM files")
    ]
    shared_mods = shared_module_names(all_file_rows)
    file_modules = {row["path"]: row["module"] for row in all_file_rows}
    py_modules = (
        frozenset(
            row["module"] for row in all_file_rows if row["language"] == "python" and row["module"]
        )
        if pack.language == "python"
        else frozenset()
    )

    routes: list[dict[str, Any]] = []
    for (fp,) in conn.execute(
        "SELECT path FROM files WHERE language = ? ORDER BY path",
        (pack.language,),
    ):
        fp_s = str(fp)
        if imported_files is not None and fp_s not in imported_files:
            continue
        if fp_s in excluded_files or _is_excluded_path(fp_s, pack.exclude_dir_segments):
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
        mod_name = file_modules.get(fp_s)
        module_fq = module_symbol_fqname(mod_name, fp_s, shared=False) if mod_name else None
        shared_suffix = f"@{fp_s}" if (mod_name and mod_name in shared_mods) else ""
        routes.extend(
            _extract_fluent_routes_from_bytes(
                pack,
                source_bytes,
                fp_s,
                file_symbols.get(fp_s, {}),
                module_fqname=module_fq,
                shared_suffix=shared_suffix,
                shadowed_roots=(
                    _shadowed_library_roots(repo_root, fp_s, mod_name, py_modules)
                    if pack.language == "python"
                    else frozenset()
                ),
            )
        )
    if pack.framework == "hono":
        logins: dict[tuple[str, int], list[dict[str, Any]]] = {}
        for fp, raw in conn.execute(
            "SELECT file_path, args_json FROM facts WHERE kind = 'route_login'"
        ):
            at, entries = json.loads(raw)
            logins[str(fp), at] = entries
        expanded: list[dict[str, Any]] = []
        matched_keys: set[tuple[str, int]] = set()
        for r in routes:
            key = (r["file_path"], r.pop("_at", -1))
            entries = logins.get(key)
            if not entries:
                r["auth_status"] = AUTH_STATUS_NOT_DETERMINED
                r["auth_status_reason"] = AUTH_REASON_UNRESOLVED_GUARD
                r["auth_symbols_json"] = "[]"
                expanded.append(r)
                continue
            matched_keys.add(key)
            matched_entries = [
                e for e in entries if not e.get("method") or e["method"] == r["method"]
            ] or entries
            for entry in matched_entries:
                item = dict(r)
                item["route_or_trigger"] = entry["path"]
                item["confidence"] = entry["confidence"]
                # The pack already names an inline callback; its name is unique across files.
                if entry.get("handler_fq") and "#L" not in (r.get("symbol_fqname") or ""):
                    item["symbol_fqname"] = entry["handler_fq"]
                if entry.get("handler_name"):
                    item["name"] = entry["handler_name"]
                elif item["name"] == f"{r['method']} {r['route_or_trigger']}":
                    item["name"] = f"{r['method']} {entry['path']}"
                item["auth_status"] = entry["auth_status"]
                item["auth_status_reason"] = entry["auth_status_reason"]
                item["auth_symbols_json"] = entry["auth_symbols_json"]
                item["auth_evidence"] = entry.get("auth_evidence")
                stubs = entry.get("_stubs") or []
                named = [s for s in json.loads(r["auth_symbols_json"]) if s in stubs]
                if named and item["auth_status"] != AUTH_STATUS_PROTECTED:
                    item["auth_status"] = AUTH_STATUS_PROTECTED
                    item["auth_status_reason"] = None
                    item["auth_symbols_json"] = json.dumps(named)
                    item["auth_evidence"] = json.dumps([""] * len(named))
                expanded.append(item)
        for (fp, _at), entries in logins.items():
            if (fp, _at) in matched_keys:
                continue
            if imported_files is not None and fp not in imported_files:
                continue
            if fp in excluded_files or _is_excluded_path(fp, pack.exclude_dir_segments):
                continue
            suffix = f"@{fp}" if file_modules.get(fp) in shared_mods else ""
            for entry in entries:
                if not entry.get("method") or not entry.get("verified"):
                    continue
                handler_fq = entry.get("handler_fq")
                if handler_fq and "#L" in handler_fq:
                    handler_fq += suffix
                expanded.append(
                    {
                        "kind": pack.kind,
                        "name": entry.get("handler_name") or f"{entry['method']} {entry['path']}",
                        "method": entry["method"],
                        "route_or_trigger": entry["path"],
                        "file_path": fp,
                        "line": entry["line"],
                        "col": entry.get("col", 0),
                        "block_end_line": entry.get("block_end_line", entry["line"]),
                        "symbol_fqname": handler_fq,
                        "auth_symbols_json": entry["auth_symbols_json"],
                        "auth_evidence": entry.get("auth_evidence"),
                        "auth_status": entry["auth_status"],
                        "auth_status_reason": entry["auth_status_reason"],
                        "confidence": entry["confidence"],
                        "rule_id": pack.id,
                    }
                )
        routes = expanded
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
        if pack.primitive == "event_listener":
            actual.extend(_evaluate_event_example(pack, target))
            continue
        if pack.primitive == "file_router":
            rel_path, _, code = target.partition("|")
            for r in _extract_file_router_from_bytes(
                pack, code.encode("utf-8"), rel_path.strip(), {}
            ):
                actual.append((r["method"], r["route_or_trigger"]))
            continue
        if pack.primitive == "fluent_builder":
            for r in _extract_fluent_routes_from_bytes(
                pack, target.encode("utf-8"), "<example>", {}
            ):
                actual.append((r["method"], r["route_or_trigger"]))
        elif cls_name:
            base_norm = base_name.lstrip("@").lower()
            if base_name not in pack.controller_bases and base_norm not in pack.class_decorators:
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


@lru_cache(maxsize=4)
def _ts_parser(language: str) -> Parser:
    langs = {"typescript": tstypescript.language_tsx, "rust": tsrust.language, "go": tsgo.language}
    if language not in langs:
        raise ValueError(f"Unsupported tree-sitter language: {language}")
    return Parser(Language(langs[language]()))


def _is_excluded_source_path(fp: str) -> bool:
    return is_test_path(fp) or is_vendor_path(fp) or "tests_cfg" in Path(fp).parts


class _SymbolResolver:
    """Fast per-pack symbol & reference resolver backed by SQLite."""

    def __init__(self, conn: sqlite3.Connection, language: str) -> None:
        self.by_file_name: dict[tuple[str, str], str] = {}
        self.by_file_line: dict[tuple[str, int], str] = {}
        self.by_file_spans: dict[str, list[tuple[int, int, str]]] = {}
        self.unique_by_name: dict[str, str] = {}
        self.refs_by_file: dict[str, dict[str, str]] = {}
        self.files_by_path: dict[str, str] = {
            str(fp): str(mod)
            for fp, mod in conn.execute(
                "SELECT path, module FROM files WHERE language = ? ORDER BY path",
                (language,),
            )
            if not _is_excluded_source_path(str(fp))
        }
        self.first_callable_by_file: dict[str, str] = {}
        counts: dict[str, int] = {}
        q = (
            "SELECT s.fqname, s.name, s.kind, s.file_path, s.start_line, s.end_line "
            "FROM symbols s JOIN files f ON f.path = s.file_path WHERE f.language = ? "
            "ORDER BY CASE WHEN s.kind IN ('function', 'method') THEN 0 ELSE 1 END, "
            "s.file_path, s.start_line, s.fqname"
        )
        for fq, name, kind, fp, sl, el in conn.execute(q, (language,)):
            fp_s, fq_s, nm = str(fp), str(fq), str(name)
            if _is_excluded_source_path(fp_s):
                continue
            self.by_file_name.setdefault((fp_s, nm), fq_s)
            self.by_file_line.setdefault((fp_s, int(sl)), fq_s)
            if kind in ("function", "method"):
                self.first_callable_by_file.setdefault(fp_s, fq_s)
                self.by_file_spans.setdefault(fp_s, []).append((int(sl), int(el), fq_s))
            counts[nm] = counts.get(nm, 0) + 1
            self.unique_by_name[nm] = fq_s if counts[nm] == 1 else self.unique_by_name.pop(nm, "")
            if counts[nm] > 1:
                self.unique_by_name.pop(nm, None)
        rq = (
            'SELECT r.file_path, r.symbol_fqname FROM "references" r '
            "JOIN files f ON f.path = r.file_path WHERE f.language = ? "
            "ORDER BY r.file_path, r.symbol_fqname"
        )
        for fp, sym_fq in conn.execute(rq, (language,)):
            self.refs_by_file.setdefault(str(fp), {}).setdefault(
                str(sym_fq).rsplit(".", 1)[-1], str(sym_fq)
            )

    def resolve(self, ident: str, file_path: str) -> str | None:
        short = ident.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        return (
            self.by_file_name.get((file_path, short))
            or self.refs_by_file.get(file_path, {}).get(short)
            or self.unique_by_name.get(short)
        )

    def enclosing_at(self, file_path: str, line: int) -> str | None:
        spans = [
            (el - sl, fq)
            for sl, el, fq in self.by_file_spans.get(file_path, ())
            if sl <= line <= el
        ]
        return min(spans)[1] if spans else None

    def resolve_bree_job(
        self,
        job_name: str,
        job_path: str | None,
        caller_fp: str,
        shared_modules: frozenset[str],
    ) -> str | None:
        exts = (
            "",
            ".js",
            ".ts",
            ".mjs",
            ".cjs",
            "/index.js",
            "/index.ts",
            "/index.mjs",
            "/index.cjs",
        )
        bases: list[str] = []
        if job_path:
            raw = job_path.strip()
            caller_dir = posixpath.dirname(caller_fp)
            if (raw.startswith("./") or raw.startswith("../")) and caller_dir:
                bases.append(posixpath.normpath(posixpath.join(caller_dir, raw)))
            bases.append(posixpath.normpath(raw.lstrip("/")))
        else:
            caller_dir = posixpath.dirname(caller_fp)
            if caller_dir:
                bases.append(f"{caller_dir}/jobs/{job_name}")
            bases.append(f"jobs/{job_name}")
        for base in bases:
            for ext in exts:
                cand = f"{base}{ext}"
                if cand in self.files_by_path:
                    mod = self.files_by_path[cand]
                    return self.first_callable_by_file.get(cand) or module_symbol_fqname(
                        mod, cand, shared=(mod in shared_modules)
                    )
        if not job_path:
            suffixes = tuple(f"/jobs/{job_name}{ext}" for ext in exts[1:])
            for fp, mod in self.files_by_path.items():
                if fp.endswith(suffixes):
                    return self.first_callable_by_file.get(fp) or module_symbol_fqname(
                        mod, fp, shared=(mod in shared_modules)
                    )
        return None


def _eval_trigger_spec(
    spec: Any, pos: Mapping[int, str], kw: Mapping[str, str], default: str
) -> str:
    for part in (p.strip() for p in str("" if spec is None else spec).split("|") if p.strip()):
        if part.startswith("const:"):
            return part[6:]
        if part.startswith("kw:") and (v := kw.get(part[3:])):
            return v
        if part.isdigit() and (v := pos.get(int(part))):
            return v
    return default


def _py_dotted_attr(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _py_ident_targets(
    node: ast.AST,
    consts: Mapping[str, list[tuple[str, str | None]]] | None = None,
    cur_fp: str | None = None,
) -> list[tuple[str, str | None]]:
    if isinstance(node, ast.Name):
        if consts is not None and node.id in consts:
            return list(consts[node.id])
        return [(node.id, cur_fp)]
    if isinstance(node, ast.Attribute):
        if consts is not None:
            key = _py_dotted_attr(node)
            if key is not None and key in consts:
                return list(consts[key])
        return [(node.attr, cur_fp)]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [t for elt in node.elts for t in _py_ident_targets(elt, consts, cur_fp)]
    if isinstance(node, ast.Starred):
        return _py_ident_targets(node.value, consts, cur_fp)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _py_ident_targets(node.left, consts, cur_fp) + _py_ident_targets(
            node.right, consts, cur_fp
        )
    if isinstance(node, ast.Call):
        _recv, callee = _py_call_name(node.func)
        if callee == "CronJob":
            for kw in node.keywords:
                if kw.arg == "function":
                    return _py_ident_targets(kw.value, consts, cur_fp)
            if node.args:
                return _py_ident_targets(node.args[0], consts, cur_fp)
    return []


def _collect_py_list_consts(
    tree: ast.Module,
    fp: str | None,
    initial_consts: Mapping[str, list[tuple[str, str | None]]] | None = None,
) -> dict[str, list[tuple[str, str | None]]]:
    consts: dict[str, list[tuple[str, str | None]]] = dict(initial_consts) if initial_consts else {}
    for stmt in tree.body:
        val: ast.AST | None = None
        names: list[str] = []
        if isinstance(stmt, ast.Assign):
            val = stmt.value
            names = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            val = stmt.value
            names = [stmt.target.id]
        if val is None or not names:
            continue
        if isinstance(val, (ast.List, ast.Tuple, ast.Set)) or (
            isinstance(val, ast.BinOp) and isinstance(val.op, ast.Add)
        ):
            targets = _py_ident_targets(val, consts, fp)
            for name in names:
                consts[name] = targets
    return consts


def _py_call_name(func: ast.AST) -> tuple[str | None, str | None]:
    if isinstance(func, ast.Name):
        return None, func.id
    if isinstance(func, ast.Attribute):
        return _root_attr_name(func.value), func.attr
    return None, None


def _ev_row(
    pack: RoutePack,
    name: str,
    trig: str,
    fp: str,
    line: int,
    fq: str | None,
    end: int | None = None,
) -> dict[str, Any]:
    row = {
        "kind": pack.kind,
        "name": name,
        "method": None,
        "route_or_trigger": trig,
        "file_path": fp,
        "line": line,
        "col": 0,
        "symbol_fqname": fq,
        "auth_symbols_json": "[]",
        "confidence": "exact",
        "rule_id": pack.id,
    }
    return {**row, "block_end_line": end} if end is not None else row


def _py_str(n: ast.AST) -> str | None:
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value else None


def _match_py_call_spec(
    call: ast.Call,
    spec: Mapping[str, Any],
    consts: Mapping[str, list[tuple[str, str | None]]] | None = None,
    cur_fp: str | None = None,
) -> tuple[str, list[tuple[str, str | None]]] | None:
    recv, callee = _py_call_name(call.func)
    hints = tuple(spec.get("receiver_hints") or ())
    if callee not in spec.get("callees", ()) or (hints and recv not in hints):
        return None
    pos = {i: s for i, a in enumerate(call.args) if (s := _py_str(a)) is not None}
    kw = {k.arg: s for k in call.keywords if k.arg and (s := _py_str(k.value)) is not None}
    trig = _eval_trigger_spec(spec.get("trigger_arg"), pos, kw, callee)
    handlers: list[tuple[str, str | None]] = []
    h_raw = spec.get("handler_arg")
    for part in (p.strip() for p in str("" if h_raw is None else h_raw).split("|")):
        if part.startswith("kw:"):
            keys = set(part[3:].split(","))
            for k in call.keywords:
                if k.arg in keys:
                    handlers.extend(_py_ident_targets(k.value, consts, cur_fp))
        elif part.isdigit() and int(part) < len(call.args):
            handlers.extend(_py_ident_targets(call.args[int(part)], consts, cur_fp))
        elif part == "last" and call.args:
            handlers.extend(_py_ident_targets(call.args[-1], consts, cur_fp))
    return (trig, handlers) if handlers else None


def _parse_py_event_decorator(dec: ast.AST, pack: RoutePack) -> str | None:
    call = dec if isinstance(dec, ast.Call) else None
    _recv, name = _py_call_name(call.func if call is not None else dec)
    if not name or name.lower() not in pack.method_decorators:
        return None
    if call is not None:
        for kw in call.keywords:
            if kw.arg in ("name", "trigger") and (s := _py_str(kw.value)):
                return s
        if call.args and (s := _py_str(call.args[0])):
            return s
    return name


def _scan_py_source(
    pack: RoutePack,
    src: str,
    fp: str,
    res: _SymbolResolver | None,
    *,
    tree: ast.Module | None = None,
    consts: Mapping[str, list[tuple[str, str | None]]] | None = None,
) -> list[dict[str, Any]]:
    if tree is None:
        try:
            tree = ast.parse(src)
        except (SyntaxError, RecursionError):
            return []
    local_consts = _collect_py_list_consts(tree, fp) if consts is None else consts
    routes: list[dict[str, Any]] = []
    cls_tgts = set(pack.class_names)
    attr_tgts = set(pack.class_attrs)
    base_tgts = set(pack.controller_bases)

    def emit(name: str, trig: str, ln: int, fq: str | None) -> None:
        routes.append(_ev_row(pack, name, trig, fp, ln, fq))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and pack.method_decorators:
            for dec in node.decorator_list:
                if trig := _parse_py_event_decorator(dec, pack):
                    fq = res.by_file_line.get((fp, node.lineno)) if res else None
                    emit(
                        node.name,
                        trig,
                        node.lineno,
                        fq or (res.resolve(node.name, fp) if res else None),
                    )
        elif isinstance(node, ast.ClassDef):
            bases = {getattr(b, "id", None) or getattr(b, "attr", None) for b in node.bases}
            if base_tgts & bases:
                for s in node.body:
                    if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == "run":
                        fq = res.by_file_line.get((fp, s.lineno)) if res else None
                        emit(f"{node.name}.run", node.name, s.lineno, fq)
            if node.name in cls_tgts and attr_tgts:
                for s in node.body:
                    if isinstance(s, ast.Assign) and any(
                        isinstance(t, ast.Name) and t.id in attr_tgts for t in s.targets
                    ):
                        for h, target_fp in _py_ident_targets(s.value, local_consts, fp):
                            emit(
                                h,
                                node.name,
                                s.lineno,
                                res.resolve(h, target_fp or fp) if res else None,
                            )
        elif isinstance(node, ast.Call):
            for spec in pack.listener_calls:
                if matched := _match_py_call_spec(node, spec, local_consts, fp):
                    for h, target_fp in matched[1]:
                        emit(
                            h,
                            matched[0],
                            node.lineno,
                            res.resolve(h, target_fp or fp) if res else None,
                        )
    return routes


def _ts_unquote(text: str) -> str | None:
    s = text.strip()
    return (
        s[1:-1]
        if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`") and "${" not in s
        else None
    )


def _ts_call_parts(node: Node, src: bytes) -> tuple[str | None, str | None, str | None, list[Node]]:
    args_n = node.child_by_field_name("arguments")
    args = [c for c in args_n.named_children if c.type != "comment"] if args_n else []
    if node.type == "new_expression":
        txt = _ts_text(node.child_by_field_name("constructor"), src)
        recv_full = txt.rsplit(".", 1)[0] if "." in txt else None
        return (
            (recv_full.rsplit(".", 1)[-1] if recv_full else None),
            recv_full,
            (txt.rsplit(".", 1)[-1] or None),
            args,
        )
    fn = node.child_by_field_name("function")
    if fn and fn.type in ("member_expression", "selector_expression"):
        obj = fn.child_by_field_name("object") or fn.child_by_field_name("operand")
        prop = fn.child_by_field_name("property") or fn.child_by_field_name("field")
        recv_full = _ts_text(obj, src)
        return recv_full.rsplit(".", 1)[-1], recv_full, _ts_text(prop, src), args
    return None, None, (_ts_text(fn, src) if fn else None), args


def _has_rust_cfg_test_attr(node: Node, src: bytes) -> bool:
    """Return True if *node* has a preceding ``#[cfg(test)]`` attribute."""
    cur = node.prev_named_sibling
    while cur is not None:
        if cur.type == "attribute_item":
            if "cfg(test)" in "".join(_ts_text(cur, src).split()):
                return True
        elif cur.type not in ("line_comment", "block_comment"):
            break
        cur = cur.prev_named_sibling
    return False


def _is_rust_cfg_test_node(node: Node, src: bytes) -> bool:
    return node.type in ("mod_item", "function_item", "impl_item") and _has_rust_cfg_test_attr(
        node, src
    )


def _rust_cfg_test_line_spans(fpath: Path) -> list[tuple[int, int]]:
    if not fpath.is_file():
        return []
    try:
        src = fpath.read_bytes()
    except OSError:
        return []
    if b"cfg" not in src:
        return []
    spans: list[tuple[int, int]] = []
    stack = [_ts_parser("rust").parse(src).root_node]
    while stack:
        cur = stack.pop()
        if _is_rust_cfg_test_node(cur, src):
            spans.append((cur.start_point[0] + 1, cur.end_point[0] + 1))
            continue
        stack.extend(reversed(cur.named_children))
    return spans


def _walk_ts_nodes(
    root: Node, types: tuple[str, ...], skip: Callable[[Node], bool] | None = None
) -> list[Node]:
    out, stack = [], [root]
    while stack:
        cur = stack.pop()
        if skip is not None and skip(cur):
            continue
        if cur.type in types:
            out.append(cur)
        stack.extend(reversed(cur.children))
    return out


def _ts_bree_jobs(arg: Node, src: bytes) -> list[tuple[str, str | None]]:
    jobs: list[tuple[str, str | None]] = []
    for obj in _walk_ts_nodes(arg, ("pair",)):
        if _ts_text(obj.child_by_field_name("key"), src).strip("'\"") != "jobs":
            continue
        val = obj.child_by_field_name("value")
        for elt in val.named_children if val and val.type == "array" else ():
            if elt.type == "string" and (uq := _ts_unquote(_ts_text(elt, src))):
                jobs.append((uq, None))
            elif elt.type == "object":
                jname: str | None = None
                jpath: str | None = None
                for p in elt.named_children:
                    if p.type != "pair":
                        continue
                    k = _ts_text(p.child_by_field_name("key"), src).strip("'\"")
                    uq = _ts_unquote(_ts_text(p.child_by_field_name("value"), src))
                    if k == "name" and uq:
                        jname = uq
                    elif k == "path" and uq:
                        jpath = uq
                if jname:
                    jobs.append((jname, jpath))
                elif jpath:
                    jobs.append((Path(jpath).stem, jpath))
    return jobs


def _scan_call_source(
    pack: RoutePack,
    src: bytes,
    fp: str,
    mod_name: str,
    res: _SymbolResolver | None,
    *,
    shared_modules: frozenset[str] = frozenset(),
    spec_imports: Mapping[tuple[str, ...], set[str]] | None = None,
) -> list[dict[str, Any]]:
    is_go = pack.language == "go"
    tree = _ts_parser(pack.language).parse(src)
    base_mod_fq = "" if is_go else module_symbol_fqname(mod_name, fp, shared=False)
    shared_suffix = f"@{fp}" if (not is_go and mod_name in shared_modules) else ""
    node_types = ("call_expression",) if is_go else ("call_expression", "new_expression")
    routes: list[dict[str, Any]] = []

    def emit(name: str, trig: str, ln: int, fq: str | None, end: int | None = None) -> None:
        routes.append(_ev_row(pack, name, trig, fp, ln, fq, end))

    for node in _walk_ts_nodes(tree.root_node, node_types):
        recv, recv_full, callee, args = _ts_call_parts(node, src)
        if not callee:
            continue
        for spec in pack.listener_calls:
            req_imports = tuple(spec.get("import_prefixes") or ())
            if (
                spec_imports is not None
                and req_imports
                and fp not in spec_imports.get(req_imports, ())
            ):
                continue
            hints = tuple(spec.get("receiver_hints") or ())
            chain_hints = tuple(spec.get("receiver_chain_hints") or ())
            if (
                callee not in spec.get("callees", ())
                or (hints and recv not in hints)
                or (chain_hints and not any(ch in (recv_full or "") for ch in chain_hints))
            ):
                continue
            pos = {
                i: uq
                for i, a in enumerate(args)
                if (uq := _ts_unquote(_ts_text(a, src))) is not None
            }
            trig = _eval_trigger_spec(spec.get("trigger_arg"), pos, {}, callee)
            h_raw = spec.get("handler_arg")
            h_spec = str("" if h_raw is None else h_raw)
            line = node.start_point[0] + 1
            if h_spec == "jobs_array" and args:
                for jname, jpath in _ts_bree_jobs(args[0], src):
                    fq = res.resolve_bree_job(jname, jpath, fp, shared_modules) if res else None
                    emit(jname, jname, line, fq)
                continue
            h_node = (
                args[int(h_spec)]
                if h_spec.isdigit() and int(h_spec) < len(args)
                else (args[-1] if h_spec == "last" and args else None)
            )
            if h_node is None:
                continue
            if h_node.type in ("arrow_function", "function_expression", "function"):
                emit(
                    f"{pack.kind}:{trig}",
                    trig,
                    line,
                    f"{base_mod_fq}#L{line}{shared_suffix}",
                    h_node.end_point[0] + 1,
                )
            elif h_node.type == "func_literal":
                emit(f"cron@{line}", trig, line, res.enclosing_at(fp, line) if res else None)
            elif h_node.type in ("identifier", "member_expression", "selector_expression"):
                h_name = _ts_text(h_node, src).rsplit(".", 1)[-1]
                emit(h_name, trig, line, res.resolve(h_name, fp) if res else None)
    return routes


def _scan_rust_source(
    pack: RoutePack, src: bytes, fp: str, res: _SymbolResolver | None
) -> list[dict[str, Any]]:
    tree = _ts_parser("rust").parse(src)
    routes: list[dict[str, Any]] = []
    impls = _walk_ts_nodes(
        tree.root_node,
        ("impl_item",),
        skip=lambda n: _is_rust_cfg_test_node(n, src),
    )
    for impl in impls:
        tr_n, ty_n, body_n = (
            impl.child_by_field_name("trait"),
            impl.child_by_field_name("type"),
            impl.child_by_field_name("body"),
        )
        if not tr_n or not ty_n or not body_n:
            continue
        tr_s = _ts_text(tr_n, src).split("<", 1)[0].rsplit("::", 1)[-1].strip()
        ty_s = _ts_text(ty_n, src).split("<", 1)[0].rsplit("::", 1)[-1].strip()
        methods = {
            m
            for sp in pack.trait_impls
            if tr_s in sp.get("traits", ())
            for m in sp.get("methods", ())
        }
        for child in body_n.named_children if methods else ():
            if (
                child.type == "function_item"
                and not _has_rust_cfg_test_attr(child, src)
                and (mn := _ts_text(child.child_by_field_name("name"), src)) in methods
            ):
                ln = child.start_point[0] + 1
                fq = (res.by_file_line.get((fp, ln)) if res else None) or f"{ty_s}.{mn}"
                routes.append(_ev_row(pack, f"{ty_s}.{mn}", f"{tr_s}:{ty_s}", fp, ln, fq))
    return routes


def _evaluate_event_example(pack: RoutePack, target: str) -> list[tuple[str, str]]:
    kind_lbl = pack.kind.upper()
    rows: list[dict[str, Any]] = []
    if pack.language == "python":
        rows = _scan_py_source(
            pack,
            f"{target}\ndef _(): pass" if target.startswith("@") else target,
            "<example>",
            None,
        )
    elif pack.language in ("typescript", "go"):
        src = f"package main\nfunc _() {{\n{target}\n}}" if pack.language == "go" else target
        rows = _scan_call_source(pack, src.encode("utf-8"), "<example>", "example", None)
    elif pack.language == "rust" and "::" in target and target.startswith("impl "):
        head, method = target.rsplit("::", 1)
        rows = _scan_rust_source(
            pack, f"{head} {{ fn {method.strip()}() {{}} }}".encode(), "<example>", None
        )
        return [(kind_lbl, r["name"]) for r in rows]
    return [(kind_lbl, r["route_or_trigger"]) for r in rows]


def _extract_event_listener_pack(
    pack: RoutePack, repo_root: Path, conn: sqlite3.Connection
) -> list[dict[str, Any]]:
    rows = [
        (str(fp), str(mod))
        for fp, mod in conn.execute(
            "SELECT path, module FROM files WHERE language = ? ORDER BY path",
            (pack.language,),
        )
        if not _is_excluded_source_path(str(fp))
    ]
    if not rows:
        return []
    res = _SymbolResolver(conn, pack.language)
    shared_modules = shared_module_names(
        [
            {"module": str(m), "language": str(lang)}
            for m, lang in conn.execute("SELECT module, language FROM files")
        ]
    )
    spec_imports: dict[tuple[str, ...], set[str]] = {}
    for spec in pack.listener_calls:
        if (prefixes := tuple(spec.get("import_prefixes") or ())) and prefixes not in spec_imports:
            spec_imports[prefixes] = _files_importing_prefixes(pack.language, prefixes, conn)
    routes: list[dict[str, Any]] = []
    if pack.language == "python":
        py_trees: dict[str, ast.Module] = {}
        py_consts_by_fp: dict[str, dict[str, list[tuple[str, str | None]]]] = {}
        mod_to_fp = {mod: fp for fp, mod in rows if mod}
        for fp, _mod in rows:
            try:
                raw_src = (repo_root / fp).read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(raw_src)
            except (OSError, SyntaxError, RecursionError):
                continue
            py_trees[fp] = tree
            py_consts_by_fp[fp] = _collect_py_list_consts(tree, fp)

        def _resolve_py_from_module(
            cur_fp: str, cur_mod: str, level: int, stmt_mod: str | None
        ) -> str | None:
            if level <= 0:
                return stmt_mod
            is_pkg = cur_fp.endswith("/__init__.py") or cur_fp == "__init__.py"
            mod_parts = cur_mod.split(".") if cur_mod else []
            pkg_parts = mod_parts if is_pkg else mod_parts[:-1]
            drop = level - 1
            if drop > len(pkg_parts):
                return None
            base_parts = pkg_parts[: len(pkg_parts) - drop]
            if stmt_mod:
                return ".".join([*base_parts, stmt_mod])
            return ".".join(base_parts)

        for fp, mod in rows:
            tree = py_trees.get(fp)
            if tree is None:
                continue
            merged_consts: dict[str, list[tuple[str, str | None]]] = {}
            for stmt in tree.body:
                if isinstance(stmt, ast.ImportFrom):
                    resolved_mod = _resolve_py_from_module(fp, mod, stmt.level, stmt.module)
                    if resolved_mod is None:
                        continue
                    tgt_fp = mod_to_fp.get(resolved_mod) if resolved_mod else None
                    tgt_consts = py_consts_by_fp.get(tgt_fp) if tgt_fp else None
                    for alias in stmt.names:
                        if alias.name == "*":
                            if tgt_consts:
                                merged_consts.update(tgt_consts)
                            continue
                        if tgt_consts and alias.name in tgt_consts:
                            merged_consts[alias.asname or alias.name] = tgt_consts[alias.name]
                            continue
                        sub_mod = f"{resolved_mod}.{alias.name}" if resolved_mod else alias.name
                        sub_fp = mod_to_fp.get(sub_mod)
                        sub_consts = py_consts_by_fp.get(sub_fp) if sub_fp else None
                        if sub_consts:
                            local_mod = alias.asname or alias.name
                            for k, v in sub_consts.items():
                                merged_consts[f"{local_mod}.{k}"] = v
                elif isinstance(stmt, ast.Import):
                    for alias in stmt.names:
                        tgt_fp = mod_to_fp.get(alias.name)
                        tgt_consts = py_consts_by_fp.get(tgt_fp) if tgt_fp else None
                        if tgt_consts:
                            local_mod = alias.asname or alias.name
                            for k, v in tgt_consts.items():
                                merged_consts[f"{local_mod}.{k}"] = v
            merged_consts = _collect_py_list_consts(tree, fp, initial_consts=merged_consts)
            routes.extend(_scan_py_source(pack, "", fp, res, tree=tree, consts=merged_consts))
        return routes
    for fp, mod in rows:
        try:
            raw = (repo_root / fp).read_bytes()
        except OSError:
            continue
        if pack.language in ("typescript", "go"):
            routes.extend(
                _scan_call_source(
                    pack,
                    raw,
                    fp,
                    mod,
                    res,
                    shared_modules=shared_modules,
                    spec_imports=spec_imports,
                )
            )
        elif pack.language == "rust":
            routes.extend(_scan_rust_source(pack, raw, fp, res))
    return routes


_HTTP_SUFFIX_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_BRACE_RE = re.compile(r"\{([^}]+)\}")


def _expand_brace_glob(pattern: str) -> list[str]:
    m = _BRACE_RE.search(pattern)
    if not m:
        return [pattern]
    opts = [o.strip() for o in m.group(1).split(",") if o.strip()]
    prefix, suffix = pattern[: m.start()], pattern[m.end() :]
    return [f"{prefix}{opt}{suffix}" for opt in opts]


def _normalize_route_segment(seg: str, param_syntax: str) -> str | None:
    if param_syntax == "dollar":
        if seg.startswith("_"):
            return None
        if seg == "$":
            return "*splat"
        if seg.startswith("($") and seg.endswith(")"):
            return f"{{{seg[2:-1]}}}"
        if seg.startswith("$") and len(seg) > 1:
            return f"{{{seg[1:]}}}"
        return seg
    if seg.startswith("(") and seg.endswith(")"):
        return None
    if seg.startswith("[[...") and seg.endswith("]]"):
        return f"*{seg[5:-2].split('=', 1)[0]}"
    if seg.startswith("[...") and seg.endswith("]"):
        return f"*{seg[4:-1].split('=', 1)[0]}"
    if seg.startswith("[[") and seg.endswith("]]"):
        inner = seg[2:-2].split("=", 1)[0]
        return f"{{{inner}}}"
    if seg.startswith("[") and seg.endswith("]"):
        inner = seg[1:-1].split("=", 1)[0]
        return f"{{{inner}}}"
    return seg


def _file_path_to_route(pack: RoutePack, file_path: str) -> tuple[str, str | None] | None:
    fp = file_path.replace("\\", "/").lstrip("./")
    rel: str | None = None
    mount_prefix = "/"
    for raw_root in pack.route_root_dirs:
        root_dir, _, prefix_part = raw_root.partition("=")
        root_dir = root_dir.strip("/")
        if not root_dir:
            continue
        if fp.startswith(root_dir + "/"):
            rel = fp[len(root_dir) + 1 :]
        elif f"/{root_dir}/" in fp:
            rel = fp.split(f"/{root_dir}/", 1)[1]
        else:
            continue
        mount_prefix = prefix_part.strip() or "/"
        break
    if rel is None:
        return None
    if pack.file_pattern:
        pats = _expand_brace_glob(pack.file_pattern)
        fname = PurePosixPath(rel).name
        if not any(fnmatch.fnmatchcase(fname, p) for p in pats):
            return None

    stem = rel.rsplit(".", 1)[0] if "." in PurePosixPath(rel).name else rel
    file_method: str | None = None
    if pack.filename_method_suffix and "." in PurePosixPath(stem).name:
        base_stem, maybe_m = stem.rsplit(".", 1)
        if maybe_m.lower() in _HTTP_SUFFIX_METHODS:
            file_method = maybe_m.upper()
            stem = base_stem

    if stem == "+server" or stem.endswith("/+server"):
        stem = stem[: -len("+server")].rstrip("/")

    raw_segs = stem.split("/") if stem else []
    if pack.param_syntax == "dollar":
        expanded: list[str] = []
        for s in raw_segs:
            expanded.extend(s.split("."))
        raw_segs = expanded

    norm_segs: list[str] = []
    for idx, seg in enumerate(raw_segs):
        if not seg:
            continue
        if idx == len(raw_segs) - 1 and seg in ("index", "_index"):
            continue
        norm = _normalize_route_segment(seg, pack.param_syntax)
        if norm is not None:
            norm_segs.append(norm)
    return _join_route_path(mount_prefix, "/".join(norm_segs)), file_method


def _extract_file_router_exports(
    pack: RoutePack, source_bytes: bytes, file_path: str
) -> list[tuple[str, str, Node]]:
    lang_key = pack.language
    if lang_key == "typescript" and file_path.lower().endswith((".tsx", ".jsx")):
        lang_key = "tsx"
    ts_lang = _get_language(lang_key)
    if ts_lang is None:
        return []
    tree = Parser(ts_lang).parse(source_bytes)
    found: list[tuple[str, str, Node]] = []
    for stmt in tree.root_node.named_children:
        if stmt.type != "export_statement":
            continue
        stmt_txt = _ts_text(stmt, source_bytes)
        if stmt_txt.lstrip().startswith("export default"):
            if "default" in pack.export_methods:
                found.append(("default", pack.export_methods["default"], stmt))
            continue
        decl = stmt.child_by_field_name("declaration")
        if decl is not None:
            if decl.type in ("function_declaration", "generator_function_declaration"):
                n_node = decl.child_by_field_name("name")
                name = _ts_text(n_node, source_bytes) if n_node else ""
                if name in pack.export_methods:
                    found.append((name, pack.export_methods[name], decl))
            elif decl.type in ("lexical_declaration", "variable_declaration"):
                for ch in decl.named_children:
                    if ch.type == "variable_declarator":
                        n_node = ch.child_by_field_name("name")
                        name = _ts_text(n_node, source_bytes) if n_node else ""
                        if name in pack.export_methods:
                            found.append((name, pack.export_methods[name], ch))
            continue
        for ch in stmt.named_children:
            if ch.type == "export_clause":
                for spec in ch.named_children:
                    if spec.type != "export_specifier":
                        continue
                    alias = spec.child_by_field_name("alias") or spec.child_by_field_name("name")
                    name = _ts_text(alias, source_bytes) if alias else ""
                    if name in pack.export_methods:
                        found.append((name, pack.export_methods[name], spec))
    return found


def _extract_file_router_from_bytes(
    pack: RoutePack,
    source_bytes: bytes,
    file_path: str,
    file_symbols: Mapping[str, str],
) -> list[dict[str, Any]]:
    resolved = _file_path_to_route(pack, file_path)
    if resolved is None:
        return []
    route_path, file_method = resolved
    routes: list[dict[str, Any]] = []
    for exp_name, exp_method, node in _extract_file_router_exports(pack, source_bytes, file_path):
        method = file_method if (file_method and exp_method == "ANY") else exp_method
        h_fq = file_symbols.get(exp_name)
        routes.append(
            {
                "kind": pack.kind,
                "name": exp_name,
                "method": method,
                "route_or_trigger": route_path,
                "file_path": file_path,
                "line": node.start_point[0] + 1,
                "col": node.start_point[1],
                "block_end_line": node.end_point[0] + 1,
                "symbol_fqname": h_fq,
                "auth_symbols_json": "[]",
                "confidence": "exact",
                "rule_id": pack.id,
            }
        )
    return routes


def _extract_file_router_pack(
    pack: RoutePack,
    repo_root: Path,
    conn: sqlite3.Connection,
    excluded_files: set[str] | frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    file_symbols: dict[str, dict[str, str]] = {}
    for fq, name, fp in conn.execute(
        "SELECT s.fqname, s.name, s.file_path FROM symbols s "
        "JOIN files f ON f.path = s.file_path "
        "WHERE s.kind IN ('function', 'method', 'variable', 'constant') AND f.language = ?",
        (pack.language,),
    ):
        file_symbols.setdefault(str(fp), {})[str(name)] = str(fq)

    routes: list[dict[str, Any]] = []
    for (fp,) in conn.execute(
        "SELECT path FROM files WHERE language = ? ORDER BY path",
        (pack.language,),
    ):
        fp_s = str(fp)
        if fp_s in excluded_files or _is_excluded_path(fp_s, pack.exclude_dir_segments):
            continue
        if _file_path_to_route(pack, fp_s) is None:
            continue
        full_path = repo_root / fp_s
        if not full_path.is_file():
            continue
        try:
            source_bytes = full_path.read_bytes()
        except OSError:
            continue
        routes.extend(
            _extract_file_router_from_bytes(pack, source_bytes, fp_s, file_symbols.get(fp_s, {}))
        )
    return routes


class DeclarativeRouteSource:
    """Post-merge RouteSource evaluating declarative framework packs from ``routes.toml``."""

    def __init__(self, packs: Sequence[RoutePack] | None = None) -> None:
        self._packs = tuple(packs) if packs is not None else load_builtin_route_packs()

    def extract_routes(
        self, repo_root: Path, conn: sqlite3.Connection, units: list[IndexUnit]
    ) -> list[dict[str, Any]]:
        resolved_root = repo_root.resolve()
        excluded_unit_files: set[str] = set()
        for unit in units:
            if unit.metadata.get("non_workspace_nested_pkg"):
                for f in unit.files:
                    try:
                        excluded_unit_files.add(f.resolve().relative_to(resolved_root).as_posix())
                    except ValueError:
                        excluded_unit_files.add(f.as_posix())

        tokens_by_lang: dict[str, set[str]] = {}
        for sql in (
            "SELECT DISTINCT u.raw_symbol, f.language FROM unresolved_refs u "
            "JOIN files f ON f.path = u.file_path WHERE u.ref_kind = 'import'",
            'SELECT DISTINCT r.symbol_fqname, f.language FROM "references" r '
            "JOIN files f ON f.path = r.file_path",
            "SELECT DISTINCT sr.target_fqname, f.language FROM symbol_relations sr "
            "JOIN files f ON f.path = sr.file_path",
        ):
            for tok, lang in conn.execute(sql):
                if tok and lang:
                    tokens_by_lang.setdefault(str(lang), set()).add(str(tok))

        roots = [repo_root]
        for u in units:
            if u.root_dir not in roots:
                roots.append(u.root_dir)
        manifest_texts: list[str] = []
        for root in roots:
            for name in _MANIFEST_NAMES:
                mpath = root / name
                if not mpath.is_file():
                    continue
                try:
                    manifest_texts.append(
                        mpath.read_text(encoding="utf-8", errors="replace").lower()
                    )
                except OSError:
                    continue

        routes: list[dict[str, Any]] = []
        for pack in self._packs:
            lang_tokens = tokens_by_lang.get(pack.language, ())
            active = any(_matches_prefix(t, pack.import_prefixes) for t in lang_tokens) or any(
                _manifest_has_package(text, pkg)
                for text in manifest_texts
                for pkg in pack.manifest_packages
            )
            if not active:
                continue
            excluded = excluded_unit_files if pack.kind == "http" else frozenset()
            if pack.primitive == "controller_decorator":
                routes.extend(_extract_controller_decorator_pack(pack, repo_root, conn, excluded))
            elif pack.primitive == "fluent_builder":
                routes.extend(_extract_fluent_builder_pack(pack, repo_root, conn, excluded))
            elif pack.primitive == "event_listener":
                routes.extend(_extract_event_listener_pack(pack, repo_root, conn))
            elif pack.primitive == "file_router":
                routes.extend(_extract_file_router_pack(pack, repo_root, conn, excluded))
        return routes
