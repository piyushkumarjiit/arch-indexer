from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import itertools
import json
import math
import os
import posixpath
import re
import shutil
import subprocess
import threading
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser

from arch_indexer.core.ast_roles import RefRole, classify_ast_node
from arch_indexer.core.auth_resolver import (
    EXPRESS_SEMANTICS,
    HONO_SEMANTICS,
    NEST_GUARD_SEMANTICS,
    NEXT_API_SEMANTICS,
    NEXT_MIDDLEWARE_SEMANTICS,
    NEXT_ROUTE_SEMANTICS,
    NON_LOGIN_LIBRARIES,
    FrameworkSemantics,
    GuardRef,
    HonoProject,
    ResolvedTarget,
    TypeScriptReader,
    _find_decl,
    _literal_string_list,
    _ResolveContext,
    _root,
    _walk,
    match_next_matcher,
    resolve_guards,
)
from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    parse_auth_symbols,
)
from arch_indexer.core.config import (
    DEFAULT_CHUNK_FILES,
    DEFAULT_UNIT_TIMEOUT_SEC,
    get_cache_dir,
    get_node_heap_mb,
)
from arch_indexer.core.fastify_files import ProjectFiles
from arch_indexer.core.fastify_login import FastifyLogin
from arch_indexer.core.fastify_unit import FastifyUnit, Unrecognised
from arch_indexer.core.js_url import _is_valid_http_url_or_route
from arch_indexer.core.mount_graph import MountGraph
from arch_indexer.core.source_scope import (
    in_scope,
    is_excluded_by_scope,
    is_minified_or_bundled_js,
    is_test_path,
    is_test_path_for_entrypoints,
)
from arch_indexer.core.toolchain import (
    EXCLUDED_DIR_NAMES,
    check_tool_status,
    get_repo_files,
    is_gateway_config_file,
)
from arch_indexer.core.tsconfig import TsConfigResolver
from arch_indexer.facts import extract_facts
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras, parse_with_error_line
from arch_indexer.facts.extract import callee_token_node
from arch_indexer.plugins.base import (
    FallbackSignal,
    IndexingTier,
    IndexResult,
    IndexUnit,
    LanguagePlugin,
    build_name_table,
    ecosystem_for_language,
    relations_from_inherits_facts,
)
from arch_indexer.plugins.ts_value_types import TsValueTypes, ts_api_signature_hash

TS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")

# Only the global fetch callees are HTTP calls; other ``*.fetch`` methods are unrelated.
GLOBAL_FETCH_CALLEES = ("fetch", "window.fetch", "globalThis.fetch", "self.fetch")
_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_HTTP_CLIENT_CALL_RE = re.compile(
    r"(?:[\w$.]+\.)?(axios|got|ky)(?:\.(get|post|put|delete|patch|head|request))?"
)
_ABS_HTTP_HOST_RE = re.compile(r"^https?://([A-Za-z0-9][A-Za-z0-9._-]*)(?::\d{1,5})?(?:[/?#{}]|$)")
_LOCAL_HTTP_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})


def _is_non_local_http_url(value: str) -> bool:
    """Return True when ``value`` is an absolute ``http(s)://`` URL with a non-local host."""
    m = _ABS_HTTP_HOST_RE.match(value.strip())
    return bool(m) and m.group(1).lower() not in _LOCAL_HTTP_HOSTS


# Calls that build an Express app/router; their bound names register routes.
EXPRESS_FACTORY_CALLEES = ("express", "express.Router", "Router")
EXPRESS_ROUTE_CALLEE = re.compile(r"^([\w$.]+)\.(get|post|put|delete|patch|options|all|use)$")

FASTIFY_ROUTE_CALLEE = re.compile(r"^([\w$.]+)\.(get|post|put|delete|patch|head|options|all)$")
_SCRIPT = re.compile(r"(?<!\.d)\.[cm]?[jt]s$").search
_FASTIFY_CODE = re.compile(
    rb"[Ff]astify|\.\s*(?:addHook|register|decorate|route|get|post|put|delete|patch|head|options|all)"
    rb"\s*[(<]"
)
_FASTIFY_PLUGIN_TYPE_PREFIXES = ("FastifyPluginAsync", "FastifyPluginCallback")
# ``app: FastifyInstance`` and the names projects give a typed instance (``FastifyZod``).
_FASTIFY_INSTANCE_TYPE = re.compile(
    r"\bFastify(?!Request|Reply|Schema|Error|Plugin|Register|Context|BaseLogger)\w+"
)
_FASTIFY_CHAINED = re.compile(r"get|post|put|delete|patch|head|options|all|route|register|after")
_EXPRESS_MOUNT_MARKER = re.compile(
    rb"""(?<![\w$])(?:express\s*\(|(?:express\.)?Router\s*\()|\.use\s*\(""",
)
_EXPRESS_MODULE_MARKER = re.compile(rb"""['"]express['"]""")
_EXPRESS_ROUTE_MARKER = re.compile(
    rb"""\.(?:get|post|put|delete|patch|options|all|use|route)\s*\("""
)
_NEXT_ROUTE_ENDS = ("/route.ts", "/route.js", "/route.tsx", "/route.jsx")
_HONO_MODULE_MARKER = re.compile(rb"""['"]hono(?:/|['"])|\bnew\s+Hono\b""")
_KOA_MODULE_MARKER = re.compile(rb"""['"](?:@koa/router|koa-router|koa)(?:/|['"])""")
_FASTIFY_AUTOLOAD_MARKERS = (b"@fastify/autoload", b"fastify-autoload")
_FASTIFY_ROUTE_MARKERS = (b"astify",)

_REACT_WRAPPER_COMPONENTS = frozenset(
    {"StrictMode", "React.StrictMode", "Fragment", "React.Fragment", "Suspense", "React.Suspense"}
)
_CREATE_ROOT_CALLEES = frozenset({"createRoot", "ReactDOM.createRoot", "ReactDOMClient.createRoot"})
_RENDER_ROOT_CALLEES = frozenset(
    {
        "ReactDOM.render",
        "ReactDOM.hydrate",
        "hydrateRoot",
        "ReactDOM.hydrateRoot",
        "ReactDOMClient.hydrateRoot",
    }
)
_NEXT_PAGES_RE = re.compile(r"^(?:src/)?pages/(.+)\.(?:tsx?|jsx?|mjs|cjs)$")
_NEXT_APP_PAGE_RE = re.compile(r"^(?:src/)?app/(?:(.+)/)?page\.(?:tsx?|jsx?|mjs|cjs)$")
_NEXT_APP_ROUTE_RE = re.compile(r"^(?:src/)?app(?:/(.*))?/route\.(?:[tj]sx?)$")
_NEXT_PAGES_API_RE = re.compile(r"^(?:src/)?pages/api(?:/(.*))?\.(?:[tj]sx?)$")
_NEXT_MIDDLEWARE_RE = re.compile(r"^(?:src/)?middleware\.(?:[tj]sx?|mjs|cjs)$")
_NEXT_EXCLUDED_SEGMENTS = frozenset({"_app", "_document", "_error", "_middleware"})


_CALLABLE_VALUE_TYPES = frozenset(
    {
        "arrow_function",
        "function",
        "function_expression",
        "generator_function",
    }
)


def _collect_local_callable_lines(root_node: Node, source_bytes: bytes) -> dict[str, int]:
    """Map top-level callable function and variable names in a module to their 1-based line."""
    lines: dict[str, int] = {}
    for child in root_node.children:
        nodes = [child]
        if child.type == "export_statement":
            nodes = [c for c in child.children]
        for sub in nodes:
            if sub.type in (
                "function_declaration",
                "generator_function_declaration",
                "class_declaration",
                "abstract_class_declaration",
            ):
                name_node = sub.child_by_field_name("name")
                if name_node is not None:
                    lines.setdefault(
                        _get_node_text(name_node, source_bytes), sub.start_point[0] + 1
                    )
            elif sub.type in ("lexical_declaration", "variable_declaration"):
                for decl in sub.children:
                    if decl.type != "variable_declarator":
                        continue
                    name_node = decl.child_by_field_name("name")
                    val_node = _unwrap_ts_value(decl.child_by_field_name("value"))
                    if (
                        name_node is not None
                        and name_node.type == "identifier"
                        and val_node is not None
                        and val_node.type in _CALLABLE_VALUE_TYPES
                    ):
                        lines.setdefault(
                            _get_node_text(name_node, source_bytes), decl.start_point[0] + 1
                        )
    return lines


def _unwrap_wrapped_handler(
    expr_node: Node | None,
    local_lines: dict[str, int],
    source_bytes: bytes,
    _depth: int = 0,
) -> tuple[str, int] | None:
    """Unwrap wrapper calls like ``withAxiom(getHandler, ...)`` to a local handler symbol."""
    if _depth >= 8:
        return None
    curr = _unwrap_ts_value(expr_node)
    if curr is None:
        return None
    if curr.type == "identifier":
        name = _get_node_text(curr, source_bytes)
        if name in local_lines:
            return name, local_lines[name]
        return None
    if curr.type != "call_expression":
        return None
    args_node = curr.child_by_field_name("arguments")
    if args_node is None:
        return None
    for arg in args_node.named_children:
        if arg.type == "comment":
            continue
        resolved = _unwrap_wrapped_handler(arg, local_lines, source_bytes, _depth + 1)
        if resolved is not None:
            return resolved
    return None


def _default_export_fqname(
    root_node: Node,
    module_name: str,
    source_bytes: bytes,
    *,
    allow_anonymous: bool = False,
) -> tuple[str | None, int]:
    """Return ``(fqname, line)`` for the module's ``export default`` symbol, if any."""
    local_lines: dict[str, int] | None = None
    for child in root_node.children:
        if child.type != "export_statement":
            continue
        if not any(
            c.type == "default" or _get_node_text(c, source_bytes) == "default"
            for c in child.children
        ):
            continue
        line = child.start_point[0] + 1
        for sub in child.children:
            if sub.type in (
                "function_declaration",
                "generator_function_declaration",
                "class_declaration",
                "abstract_class_declaration",
            ):
                name_node = sub.child_by_field_name("name")
                if name_node is not None:
                    return f"{module_name}.{_get_node_text(name_node, source_bytes)}", line
                if allow_anonymous:
                    return f"{module_name}.default#L{line}", line
            elif sub.type in ("function", "function_expression", "arrow_function"):
                if allow_anonymous:
                    return f"{module_name}.default#L{line}", line
            elif sub.type == "call_expression":
                if local_lines is None:
                    local_lines = _collect_local_callable_lines(root_node, source_bytes)
                unwrapped = _unwrap_wrapped_handler(sub, local_lines, source_bytes)
                if unwrapped is not None:
                    return f"{module_name}.{unwrapped[0]}", unwrapped[1]
                if allow_anonymous:
                    return f"{module_name}.default#L{line}", line
            elif sub.type == "identifier":
                name = _get_node_text(sub, source_bytes)
                if local_lines is None:
                    local_lines = _collect_local_callable_lines(root_node, source_bytes)
                return f"{module_name}.{name}", local_lines.get(name, line)
    return None, 1


def _nextjs_project_root(
    repo_root: Path, rel_path: str, cache: dict[Path, Path | None]
) -> Path | None:
    """Return the nearest package/project dir of ``rel_path`` if it has Next.js markers."""
    root_resolved = repo_root.resolve()
    cur = (repo_root / rel_path).parent.resolve()
    visited: list[Path] = []
    result: Path | None = None
    while True:
        if cur in cache:
            result = cache[cur]
            break
        visited.append(cur)
        try:
            has_next_cfg = any(
                p.name.startswith("next.config.") and p.is_file() for p in cur.iterdir()
            )
        except OSError:
            has_next_cfg = False
        if has_next_cfg:
            result = cur
            break
        pkg_path = cur / "package.json"
        if pkg_path.is_file():
            try:
                data = json.loads(pkg_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = None
            if isinstance(data, dict) and any(
                isinstance(data.get(k), dict) and "next" in data[k]
                for k in (
                    "dependencies",
                    "devDependencies",
                    "peerDependencies",
                    "optionalDependencies",
                )
            ):
                result = cur
            break
        if cur == root_resolved or cur.parent == cur:
            break
        cur = cur.parent
    for d in visited:
        cache[d] = result
    return result


def _nextjs_project_rel_path(
    repo_root: Path, rel_path: str, cache: dict[Path, Path | None] | None
) -> str | None:
    """Return ``rel_path`` relative to its Next.js project root, or None outside Next.js."""
    parts = rel_path.replace("\\", "/").split("/")
    if "app" not in parts and "pages" not in parts:
        return None
    project_root = _nextjs_project_root(repo_root, rel_path, cache if cache is not None else {})
    if project_root is None:
        return None
    try:
        return (repo_root / rel_path).resolve().relative_to(project_root).as_posix()
    except ValueError:
        return None


def _nextjs_spa_route(
    rel_path: str,
    root_node: Node,
    module_name: str,
    source_bytes: bytes,
    repo_root: Path,
    nextjs_cache: dict[Path, Path | None] | None = None,
) -> dict[str, Any] | None:
    """Emit a ``spa_route`` entrypoint for Next.js ``pages/`` or ``app/**/page.*`` files."""
    norm = _nextjs_project_rel_path(repo_root, rel_path, nextjs_cache)
    if norm is None:
        return None
    app_m = _NEXT_APP_PAGE_RE.match(norm)
    if app_m:
        sub = app_m.group(1) or ""
        segs = [s for s in sub.split("/") if s and not (s.startswith("(") and s.endswith(")"))]
        if any(s.startswith("_") for s in segs):
            return None
        route_path = "/" + "/".join(segs) if segs else "/"
    else:
        pages_m = _NEXT_PAGES_RE.match(norm)
        if not pages_m:
            return None
        sub = pages_m.group(1)
        segs = [s for s in sub.split("/") if s]
        if not segs or segs[0] == "api" or any(s in _NEXT_EXCLUDED_SEGMENTS for s in segs):
            return None
        if segs[-1] == "index":
            segs.pop()
        route_path = "/" + "/".join(segs) if segs else "/"

    fqname, line = _default_export_fqname(root_node, module_name, source_bytes)
    if fqname is None:
        return None
    return {
        "kind": "spa_route",
        "name": route_path,
        "method": None,
        "route_or_trigger": route_path,
        "file_path": rel_path,
        "line": line,
        "symbol_fqname": fqname,
        "auth_symbols_json": "[]",
    }


def _normalize_nextjs_route_segments(sub: str) -> list[str]:
    """Strip Next.js route groups/parallel slots and normalize dynamic segments."""
    segs: list[str] = []
    for seg in sub.split("/"):
        if not seg:
            continue
        if (seg.startswith("(") and seg.endswith(")")) or seg.startswith("@"):
            continue
        if seg.startswith("[[...") and seg.endswith("]]"):
            segs.append(f"{{{seg[5:-2]}}}")
        elif seg.startswith("[...") and seg.endswith("]"):
            segs.append(f"{{{seg[4:-1]}}}")
        elif seg.startswith("[") and seg.endswith("]"):
            segs.append(f"{{{seg[1:-1]}}}")
        else:
            segs.append(seg)
    return segs


def _exported_top_level_decl(root_node: Node, source_bytes: bytes, sym_name: str) -> Node | None:
    """Return the top-level declaration/value node for an exported value binding ``sym_name``."""
    needed_locals: set[str] = set()
    for child in root_node.children:
        if child.type != "export_statement" or child.child_by_field_name("source") is not None:
            continue
        if any(c.type == "type" for c in child.children):
            continue
        decl = child.child_by_field_name("declaration")
        if decl is not None:
            if decl.type in ("lexical_declaration", "variable_declaration"):
                for d in decl.named_children:
                    if d.type != "variable_declarator":
                        continue
                    n_node = d.child_by_field_name("name")
                    if (
                        n_node is not None
                        and _get_node_text(n_node, source_bytes).strip() == sym_name
                    ):
                        return d.child_by_field_name("value") or d
            elif decl.type in (
                "function_declaration",
                "generator_function_declaration",
                "class_declaration",
            ):
                n_node = decl.child_by_field_name("name")
                if n_node is not None and _get_node_text(n_node, source_bytes).strip() == sym_name:
                    return decl
        for sc in child.children:
            if sc.type != "export_clause":
                continue
            for sp in sc.children:
                if sp.type != "export_specifier":
                    continue
                n_node = sp.child_by_field_name("name")
                a_node = sp.child_by_field_name("alias")
                exp_name = _get_node_text(a_node or n_node or sp, source_bytes).strip()
                if exp_name == sym_name and n_node is not None:
                    needed_locals.add(_get_node_text(n_node, source_bytes).strip())
    if not needed_locals:
        return None
    for child in root_node.children:
        if child.type in ("lexical_declaration", "variable_declaration"):
            for d in child.named_children:
                if d.type != "variable_declarator":
                    continue
                n_node = d.child_by_field_name("name")
                if (
                    n_node is not None
                    and _get_node_text(n_node, source_bytes).strip() in needed_locals
                ):
                    return d.child_by_field_name("value") or d
        elif child.type in (
            "function_declaration",
            "generator_function_declaration",
            "class_declaration",
        ):
            n_node = child.child_by_field_name("name")
            if n_node is not None and _get_node_text(n_node, source_bytes).strip() in needed_locals:
                return child
    return None


def _nextjs_middleware_info(
    rel_path: str,
    root_node: Node,
    source_bytes: bytes,
    repo_root: Path,
    nextjs_cache: dict[Path, Path | None] | None = None,
) -> tuple[Path, str, str, tuple[str, ...]] | None:
    """Return ``(project_root, rel_path, export_sym, matchers)`` for literal-matcher middleware."""
    project_root = _nextjs_project_root(
        repo_root, rel_path, nextjs_cache if nextjs_cache is not None else {}
    )
    if project_root is None:
        return None
    try:
        norm = (repo_root / rel_path).resolve().relative_to(project_root).as_posix()
    except ValueError:
        return None
    if not _NEXT_MIDDLEWARE_RE.match(norm):
        return None

    # Require an exported `config` object with a literal `matcher` string or string array.
    cfg_node = _exported_top_level_decl(root_node, source_bytes, "config")
    while cfg_node is not None and cfg_node.type in (
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
    ):
        cfg_node = next((c for c in cfg_node.named_children if c.type != "comment"), None)
    if cfg_node is None or cfg_node.type != "object":
        return None

    matcher_val: Node | None = None
    for prop in cfg_node.named_children:
        if prop.type == "pair":
            key = prop.child_by_field_name("key")
            if key is not None and _get_node_text(key, source_bytes).strip("'\"") == "matcher":
                matcher_val = prop.child_by_field_name("value")
                break
    matchers = _literal_string_list(matcher_val)
    if not matchers or match_next_matcher("/", matchers) is None:
        return None

    if _exported_top_level_decl(root_node, source_bytes, "middleware") is not None:
        sym = "middleware"
    elif any(
        c.type == "export_statement" and any(k.type == "default" for k in c.children)
        for c in root_node.children
    ):
        sym = "default"
    else:
        return None
    return project_root, rel_path, sym, matchers


def _nextjs_app_api_routes(
    rel_path: str,
    root_node: Node,
    module_name: str,
    source_bytes: bytes,
    repo_root: Path,
    nextjs_cache: dict[Path, Path | None] | None = None,
) -> list[dict[str, Any]]:
    """Emit ``http`` entrypoints for Next.js App Router ``route.*`` and ``pages/api/*`` files."""
    norm = _nextjs_project_rel_path(repo_root, rel_path, nextjs_cache)
    if norm is None:
        return []
    app_m = _NEXT_APP_ROUTE_RE.match(norm)
    pages_api_m = None if app_m else _NEXT_PAGES_API_RE.match(norm)
    if not app_m and not pages_api_m:
        return []

    if pages_api_m:
        sub = pages_api_m.group(1) or ""
        segs = _normalize_nextjs_route_segments(sub)
        if segs and segs[-1] == "index":
            segs.pop()
        route_path = "/api/" + "/".join(segs) if segs else "/api"
        fqname, line = _default_export_fqname(
            root_node, module_name, source_bytes, allow_anonymous=True
        )
        if fqname is None:
            return []
        handler_name = fqname.rsplit(".", 1)[-1]
        return [
            {
                "kind": "http",
                "name": handler_name or route_path,
                "method": "ANY",
                "route_or_trigger": route_path,
                "file_path": rel_path,
                "line": line,
                "symbol_fqname": fqname,
                "auth_symbols_json": "[]",
                "_next_handler": "default",
            }
        ]

    assert app_m is not None
    sub = app_m.group(1) or ""
    if any(s.startswith("_") for s in sub.split("/")):
        return []
    segs = _normalize_nextjs_route_segments(sub)
    route_path = "/" + "/".join(segs) if segs else "/"

    out: list[dict[str, Any]] = []
    seen_methods: set[str] = set()

    def _emit(method: str, local_name: str, line: int, auth_handler: str | None = None) -> None:
        if method not in _HTTP_VERBS or method in seen_methods:
            return
        seen_methods.add(method)
        out.append(
            {
                "kind": "http",
                "name": local_name or route_path,
                "method": method,
                "route_or_trigger": route_path,
                "file_path": rel_path,
                "line": line,
                "symbol_fqname": f"{module_name}.{local_name}",
                "auth_symbols_json": "[]",
                "_next_handler": auth_handler or local_name,
            }
        )

    local_lines: dict[str, int] | None = None
    for child in root_node.children:
        if child.type != "export_statement":
            continue
        if any(c.type == "type" for c in child.children):
            continue
        line = child.start_point[0] + 1
        for sub_node in child.children:
            if sub_node.type in ("function_declaration", "generator_function_declaration"):
                name_node = sub_node.child_by_field_name("name")
                if name_node is not None:
                    name = _get_node_text(name_node, source_bytes)
                    _emit(name, name, line)
            elif sub_node.type in ("lexical_declaration", "variable_declaration"):
                for decl in sub_node.children:
                    if decl.type != "variable_declarator":
                        continue
                    name_node = decl.child_by_field_name("name")
                    if name_node is None:
                        continue
                    if name_node.type == "identifier":
                        name = _get_node_text(name_node, source_bytes)
                        if local_lines is None:
                            local_lines = _collect_local_callable_lines(root_node, source_bytes)
                        unwrapped = _unwrap_wrapped_handler(
                            decl.child_by_field_name("value"), local_lines, source_bytes
                        )
                        if unwrapped is not None and name in _HTTP_VERBS:
                            _emit(name, unwrapped[0], unwrapped[1], auth_handler=name)
                        else:
                            _emit(name, name, line)
                    elif name_node.type == "object_pattern":
                        for prop in name_node.children:
                            target = prop
                            if prop.type == "pair_pattern":
                                target = prop.child_by_field_name("value")
                            elif prop.type == "object_assignment_pattern":
                                target = prop.child_by_field_name("left")
                            if target is not None and target.type in (
                                "identifier",
                                "shorthand_property_identifier_pattern",
                            ):
                                name = _get_node_text(target, source_bytes)
                                _emit(name, name, line)
            elif sub_node.type == "export_clause":
                for spec in sub_node.children:
                    if spec.type != "export_specifier":
                        continue
                    name_node = spec.child_by_field_name("name")
                    if name_node is None:
                        continue
                    alias_node = spec.child_by_field_name("alias")
                    local = _get_node_text(name_node, source_bytes)
                    exported = _get_node_text(alias_node, source_bytes) if alias_node else local
                    _emit(exported, local, line)
    return out


_NESTJS_HTTP_DECORATORS = {
    "Get": "GET",
    "Post": "POST",
    "Put": "PUT",
    "Patch": "PATCH",
    "Delete": "DELETE",
    "All": "ALL",
    "Head": "HEAD",
    "Options": "OPTIONS",
}


@dataclass(frozen=True)
class _NestBootstrapConfig:
    global_prefix: str | None = ""
    exclude_paths: frozenset[str] = frozenset()
    exclude_path_methods: frozenset[tuple[str, str]] = frozenset()
    uri_versioning: bool | None = False
    version_prefix: str | None = "v"
    default_version: tuple[str | None, ...] = ("",)
    has_global_guards: bool = False


def _normalize_route_path(*parts: str) -> str:
    """Join route path segments into a normalized leading-slash path."""
    cleaned: list[str] = []
    for part in parts:
        for seg in part.replace("\\", "/").split("/"):
            if seg:
                cleaned.append(seg)
    return "/" + "/".join(cleaned) if cleaned else "/"


def _extract_literal_or_default_string(
    node: Node | None,
    const_values: dict[str, str],
    source_bytes: bytes,
    _depth: int = 0,
) -> str | None:
    """Extract a literal string, local const string, or ``||``/``??`` fallback literal."""
    if _depth > 32:
        return None
    node = _unwrap_ts_value(node)
    if node is None:
        return None
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.children):
            parts: list[str] = []
            for c in node.children:
                if c.type == "string_fragment":
                    parts.append(_get_node_text(c, source_bytes))
                elif c.type == "template_substitution":
                    expr = c.named_children[0] if c.named_children else None
                    sub = _extract_literal_or_default_string(
                        expr, const_values, source_bytes, _depth + 1
                    )
                    if sub is None:
                        return None
                    parts.append(sub)
                elif c.type != "`":
                    return None
            return "".join(parts)
        return _string_value(node, source_bytes)
    val = _string_value(node, source_bytes)
    if val is not None:
        return val
    if node.type in ("identifier", "shorthand_property_identifier"):
        return const_values.get(_get_node_text(node, source_bytes))
    if node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        op_text = _get_node_text(op, source_bytes) if op is not None else ""
        if op_text in ("||", "??"):
            return _extract_literal_or_default_string(
                node.child_by_field_name("right"), const_values, source_bytes, _depth + 1
            )
        if op_text == "+":
            left = _extract_literal_or_default_string(
                node.child_by_field_name("left"), const_values, source_bytes, _depth + 1
            )
            right = _extract_literal_or_default_string(
                node.child_by_field_name("right"), const_values, source_bytes, _depth + 1
            )
            if left is not None and right is not None:
                return left + right
    return None


# Byte markers for files whose content shapes every NestJS controller route in a unit:
# the bootstrap calls themselves, plus the NestFactory/config imports that stay behind
# when such a call is removed from a file.
_NEST_BOOTSTRAP_MARKERS = (
    b"setGlobalPrefix",
    b"enableVersioning",
    b"registerAs",
    b"@nestjs/core",
    b"@nestjs/config",
    b"@Module",
    b"APP_GUARD",
    b"useGlobalGuards",
)


def _extract_nestjs_register_as_defaults(
    parsed_files: list[tuple[str, str, bytes, Any]],
) -> dict[str, str]:
    """Collect ``namespace.key -> default`` strings from ``@nestjs/config`` ``registerAs(...)``."""
    defaults: dict[str, str] = {}
    for _rel_path, _module_name, source_bytes, tree in parsed_files:
        if b"registerAs" not in source_bytes:
            continue
        const_values: dict[str, str] = {}
        stack: list[Node] = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node is not None and name_node.type == "identifier":
                    lit = _extract_literal_or_default_string(val_node, const_values, source_bytes)
                    if lit is not None:
                        const_values[_get_node_text(name_node, source_bytes)] = lit
            elif node.type == "call_expression":
                fn_node = node.child_by_field_name("function")
                fn_name = (
                    _get_node_text(fn_node, source_bytes).rsplit(".", 1)[-1].strip()
                    if fn_node is not None
                    else ""
                )
                if fn_name == "registerAs":
                    args = _arg_nodes(node.child_by_field_name("arguments"))
                    if len(args) >= 2:
                        ns = _string_value(args[0], source_bytes)
                        factory = _unwrap_ts_value(args[1])
                        if (
                            ns
                            and factory is not None
                            and factory.type
                            in (
                                "arrow_function",
                                "function_expression",
                            )
                        ):
                            body = _unwrap_ts_value(factory.child_by_field_name("body"))
                            obj_nodes: list[Node] = []
                            if body is not None and body.type == "object":
                                obj_nodes.append(body)
                            elif body is not None and body.type == "statement_block":
                                for stmt in body.children:
                                    if stmt.type == "return_statement":
                                        for c in stmt.children:
                                            u = _unwrap_ts_value(c)
                                            if u is not None and u.type == "object":
                                                obj_nodes.append(u)
                            for obj in obj_nodes:
                                for pair in obj.children:
                                    if pair.type != "pair":
                                        continue
                                    key_node = pair.child_by_field_name("key")
                                    val_node = pair.child_by_field_name("value")
                                    if key_node is None or val_node is None:
                                        continue
                                    key = _get_node_text(key_node, source_bytes).strip("'\"`")
                                    val = _extract_literal_or_default_string(
                                        val_node, const_values, source_bytes
                                    )
                                    if key and val is not None:
                                        defaults[f"{ns}.{key}"] = val
            for child in reversed(node.children):
                stack.append(child)
    return defaults


def _resolve_nestjs_global_prefix_arg(
    node: Node | None,
    const_values: dict[str, str],
    config_defaults: dict[str, str],
    source_bytes: bytes,
) -> str | None:
    """Resolve ``setGlobalPrefix`` arg from literals, consts, fallbacks, or ``config.get*``."""
    lit = _extract_literal_or_default_string(node, const_values, source_bytes)
    if lit is not None:
        return lit
    node = _unwrap_ts_value(node)
    if node is not None and node.type == "call_expression":
        fn_node = node.child_by_field_name("function")
        if fn_node is not None and fn_node.type == "member_expression":
            prop = fn_node.child_by_field_name("property")
            if prop is not None and _get_node_text(prop, source_bytes) in ("get", "getOrThrow"):
                args = _arg_nodes(node.child_by_field_name("arguments"))
                if args:
                    key = _string_value(args[0], source_bytes)
                    if key and key in config_defaults:
                        return config_defaults[key]
                    if len(args) >= 2:
                        fallback = _extract_literal_or_default_string(
                            args[1], const_values, source_bytes
                        )
                        if fallback is not None:
                            return fallback
    return None


def _extract_nestjs_bootstrap_config(
    parsed_files: list[tuple[str, str, bytes, Any]],
    *,
    include_tests: bool = False,
) -> _NestBootstrapConfig:
    """Scan bootstrap files in a unit for ``setGlobalPrefix`` and ``enableVersioning``."""
    parsed_files = [
        entry
        for entry in parsed_files
        if include_tests or not is_test_path_for_entrypoints(entry[0])
    ]
    config_defaults = _extract_nestjs_register_as_defaults(parsed_files)
    global_prefix: str | None = ""
    exclude_paths: set[str] = set()
    exclude_path_methods: set[tuple[str, str]] = set()
    uri_versioning: bool | None = False
    version_prefix: str | None = "v"
    default_version: tuple[str | None, ...] = ("",)
    has_global_guards: bool = False

    for _rel_path, _module_name, source_bytes, tree in parsed_files:
        if b"APP_GUARD" in source_bytes or b"useGlobalGuards" in source_bytes:
            has_global_guards = True
        if b"setGlobalPrefix" not in source_bytes and b"enableVersioning" not in source_bytes:
            continue
        const_values: dict[str, str] = {}
        const_symbols: dict[str, str] = {}
        stack: list[Node] = [tree.root_node]
        calls: list[tuple[str, list[Node]]] = []
        while stack:
            node = stack.pop()
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node is not None and name_node.type == "identifier":
                    var_name = _get_node_text(name_node, source_bytes)
                    lit = _extract_literal_or_default_string(val_node, const_values, source_bytes)
                    if lit is not None:
                        const_values[var_name] = lit
                    sym = _unwrap_ts_value(val_node)
                    if sym is not None and sym.type == "member_expression":
                        const_symbols[var_name] = _get_node_text(sym, source_bytes)
            elif node.type == "call_expression":
                fn_node = node.child_by_field_name("function")
                if fn_node is not None and fn_node.type == "member_expression":
                    prop = fn_node.child_by_field_name("property")
                    if prop is not None:
                        prop_name = _get_node_text(prop, source_bytes)
                        if prop_name in ("setGlobalPrefix", "enableVersioning"):
                            args = _arg_nodes(node.child_by_field_name("arguments"))
                            calls.append((prop_name, args))
            for child in reversed(node.children):
                stack.append(child)

        for prop_name, args in calls:
            if prop_name == "setGlobalPrefix" and args:
                prefix = _resolve_nestjs_global_prefix_arg(
                    args[0], const_values, config_defaults, source_bytes
                )
                global_prefix = prefix.strip("/") if prefix is not None else None
                if len(args) > 1 and args[1].type == "object":
                    excl = _object_property(args[1], "exclude", source_bytes)
                    if excl is not None and excl.type == "array":
                        for elem in excl.children:
                            if elem.type in ("[", "]", ",", "comment"):
                                continue
                            s_val = _extract_literal_or_default_string(
                                elem, const_values, source_bytes
                            )
                            if s_val is not None:
                                exclude_paths.add(_normalize_route_path(s_val))
                            elif elem.type == "object":
                                p_val = _extract_literal_or_default_string(
                                    _object_property(elem, "path", source_bytes),
                                    const_values,
                                    source_bytes,
                                )
                                if p_val is None:
                                    continue
                                norm_p = _normalize_route_path(p_val)
                                m_node = _object_property(elem, "method", source_bytes)
                                if m_node is None:
                                    exclude_paths.add(norm_p)
                                else:
                                    m_text = _nest_symbol_text(
                                        m_node, const_symbols, source_bytes
                                    ).rsplit(".", 1)[-1]
                                    if m_text == "ALL":
                                        exclude_paths.add(norm_p)
                                    elif m_text.isupper():
                                        exclude_path_methods.add((m_text, norm_p))
            elif prop_name == "enableVersioning":
                if not args:
                    uri_versioning = True
                    continue
                opts = _unwrap_ts_value(args[0])
                if opts is not None and opts.type == "object":
                    type_node = _object_property(opts, "type", source_bytes)
                    if type_node is None:
                        uri_versioning = True
                    else:
                        type_text = _extract_literal_or_default_string(
                            type_node, const_values, source_bytes
                        ) or _nest_symbol_text(type_node, const_symbols, source_bytes)
                        type_kind = type_text.rsplit(".", 1)[-1].upper()
                        if type_kind == "URI":
                            uri_versioning = True
                        elif type_kind in ("HEADER", "MEDIA_TYPE", "CUSTOM"):
                            uri_versioning = False
                        else:
                            uri_versioning = None
                    vp_node = _object_property(opts, "prefix", source_bytes)
                    if vp_node is not None:
                        version_prefix = (
                            ""
                            if vp_node.type == "false"
                            else _extract_literal_or_default_string(
                                vp_node, const_values, source_bytes
                            )
                        )
                    dv_node = _object_property(opts, "defaultVersion", source_bytes)
                    if dv_node is not None:
                        dv_vals = _extract_version_values(dv_node, const_values, source_bytes)
                        default_version = tuple(dv_vals or [""]) if dv_vals is not None else (None,)

    return _NestBootstrapConfig(
        global_prefix=global_prefix,
        exclude_paths=frozenset(exclude_paths),
        exclude_path_methods=frozenset(exclude_path_methods),
        uri_versioning=uri_versioning,
        version_prefix=version_prefix,
        default_version=default_version,
        has_global_guards=has_global_guards,
    )


def _nest_symbol_text(node: Node, const_symbols: dict[str, str], source_bytes: bytes) -> str:
    """Return enum-member text for ``node``, following same-file ``const`` aliases."""
    node = _unwrap_ts_value(node) or node
    text = _get_node_text(node, source_bytes).strip()
    if node.type in ("identifier", "shorthand_property_identifier"):
        return const_symbols.get(text, "")
    return text if node.type == "member_expression" else ""


def _decorator_name_and_args(dec_node: Node, source_bytes: bytes) -> tuple[str, list[Node]]:
    """Return ``(decorator_name, arg_nodes)`` for a TS ``decorator`` node."""
    expr = next(
        (c for c in dec_node.children if c.type not in ("@", "comment")),
        None,
    )
    if expr is None:
        return "", []
    if expr.type == "call_expression":
        fn_node = expr.child_by_field_name("function")
        args = _arg_nodes(expr.child_by_field_name("arguments"))
        if fn_node is None:
            return "", args
        name = _get_node_text(fn_node, source_bytes).rsplit(".", 1)[-1].strip()
        return name, args
    name = _get_node_text(expr, source_bytes).rsplit(".", 1)[-1].strip()
    return name, []


def _collect_module_const_strings(
    root_node: Node,
    source_bytes: bytes,
    initial_consts: dict[str, str] | None = None,
) -> dict[str, str]:
    """Collect module-scope ``const NAME = <string>`` bindings."""
    const_values: dict[str, str] = dict(initial_consts) if initial_consts else {}
    for child in root_node.children:
        decl = child
        if child.type == "export_statement":
            decl = next((c for c in child.children if c.type == "lexical_declaration"), child)
        if decl.type != "lexical_declaration" or not decl.children:
            continue
        if decl.children[0].type != "const":
            continue
        for declarator in decl.children:
            if declarator.type != "variable_declarator":
                continue
            name_node = declarator.child_by_field_name("name")
            if name_node is None or name_node.type != "identifier":
                continue
            lit = _extract_literal_or_default_string(
                declarator.child_by_field_name("value"), const_values, source_bytes
            )
            if lit is not None:
                const_values[_get_node_text(name_node, source_bytes)] = lit
    return const_values


def _extract_string_or_list(
    node: Node | None, const_values: dict[str, str], source_bytes: bytes
) -> list[str]:
    """Extract route path(s) from a string, module const, or array of them.

    A missing node means the root path; an unresolvable node yields ``[]``.
    """
    node = _unwrap_ts_value(node)
    if node is None:
        return [""]
    val = _extract_literal_or_default_string(node, const_values, source_bytes)
    if val is not None:
        return [val]
    if node.type == "array":
        out: list[str] = []
        for elem in node.children:
            if elem.type in ("[", "]", ",", "comment"):
                continue
            s_val = _extract_literal_or_default_string(elem, const_values, source_bytes)
            if s_val is not None:
                out.append(s_val)
        return out
    return []


def _extract_version_values(
    node: Node | None, const_values: dict[str, str], source_bytes: bytes
) -> list[str] | None:
    """Extract NestJS version string(s), mapping ``VERSION_NEUTRAL`` to ``""``.

    Returns None when the version cannot be resolved.
    """
    node = _unwrap_ts_value(node)
    if node is None:
        return None
    val = _extract_literal_or_default_string(node, const_values, source_bytes)
    if val is not None:
        return [val]
    if (
        node.type in ("identifier", "member_expression")
        and _get_node_text(node, source_bytes).rsplit(".", 1)[-1] == "VERSION_NEUTRAL"
    ):
        return [""]
    if node.type == "array":
        out: list[str] = []
        for elem in node.children:
            if elem.type in ("[", "]", ",", "comment"):
                continue
            elem_vals = _extract_version_values(elem, const_values, source_bytes)
            if elem_vals is None:
                return None
            out.extend(elem_vals)
        return out
    return None


def _extract_nestjs_controller_meta(
    dec_nodes: list[Node], const_values: dict[str, str], source_bytes: bytes
) -> tuple[list[str], list[str | None] | None] | None:
    """Return ``(paths, versions)`` if ``dec_nodes`` includes ``@Controller``, else None.

    An unresolvable version is reported as ``[None]``.
    """
    found = False
    paths: list[str] = [""]
    versions: list[str | None] | None = None
    for dec in dec_nodes:
        name, args = _decorator_name_and_args(dec, source_bytes)
        if name == "Controller":
            found = True
            if not args:
                paths = [""]
            else:
                first = _unwrap_ts_value(args[0])
                if first is not None and first.type == "object":
                    path_node = _object_property(first, "path", source_bytes)
                    paths = _extract_string_or_list(path_node, const_values, source_bytes)
                    ver_node = _object_property(first, "version", source_bytes)
                    if ver_node is not None:
                        versions = _version_list_or_unknown(ver_node, const_values, source_bytes)
                else:
                    paths = _extract_string_or_list(first, const_values, source_bytes)
        elif name == "Version" and args:
            versions = _version_list_or_unknown(args[0], const_values, source_bytes)
    if not found:
        return None
    return paths, versions


def _version_list_or_unknown(
    node: Node, const_values: dict[str, str], source_bytes: bytes
) -> list[str | None]:
    """Return resolved version values, or ``[None]`` when the version is unresolvable."""
    vals = _extract_version_values(node, const_values, source_bytes)
    return [None] if vals is None else list(vals)


_NESTJS_KNOWN_NON_GUARD_DECORATORS: frozenset[str] = frozenset(
    {
        "Controller",
        "Version",
        "HttpCode",
        "Header",
        "Redirect",
        "Render",
        "UseGuards",
        "UsePipes",
        "UseInterceptors",
        "UseFilters",
        "ApiTags",
        "ApiOperation",
        "ApiResponse",
        "ApiOkResponse",
        "ApiCreatedResponse",
        "ApiNoContentResponse",
        "ApiBadRequestResponse",
        "ApiUnauthorizedResponse",
        "ApiForbiddenResponse",
        "ApiNotFoundResponse",
        "ApiBearerAuth",
        "ApiBasicAuth",
        "ApiOAuth2",
        "ApiSecurity",
        "ApiCookieAuth",
        "ApiHeader",
        "ApiHeaders",
        "ApiQuery",
        "ApiParam",
        "ApiBody",
        "ApiConsumes",
        "ApiProduces",
        "ApiExcludeEndpoint",
        "ApiExcludeController",
        "ApiExtraModels",
        "SerializeOptions",
        "SetMetadata",
        *_NESTJS_HTTP_DECORATORS,
    }
)


def _collect_nestjs_passport_guards(root_node: Node, source_bytes: bytes) -> set[str]:
    """Return local names bound to ``AuthGuard`` imported from ``@nestjs/passport``."""
    guards: set[str] = set()
    for child in root_node.children:
        if child.type != "import_statement":
            continue
        src_node = child.child_by_field_name("source")
        if src_node is None:
            continue
        mod = _get_node_text(src_node, source_bytes).strip().strip("'\"")
        if mod != "@nestjs/passport":
            continue
        spec_nodes, _ = _import_specifiers(child, source_bytes)
        for spec in spec_nodes:
            if spec.type != "import_specifier":
                continue
            orig = spec.child_by_field_name("name")
            alias = spec.child_by_field_name("alias")
            orig_name = _get_node_text(orig, source_bytes).strip() if orig else ""
            if orig_name == "AuthGuard":
                local = _get_node_text(alias, source_bytes).strip() if alias else orig_name
                if local:
                    guards.add(local)
    return guards


def _nestjs_base_class_name(class_node: Node, source_bytes: bytes) -> str | None:
    """Return the single identifier base class name, ``""`` if unreadable, or ``None``."""
    for child in class_node.children:
        if child.type != "class_heritage":
            continue
        for sub in child.children:
            if sub.type != "extends_clause":
                continue
            val = sub.child_by_field_name("value")
            if val is None:
                val = next(
                    (c for c in sub.named_children if c.type != "type_arguments"),
                    None,
                )
            if val is not None and val.type == "identifier":
                return _get_node_text(val, source_bytes).strip()
            return ""
    return None


def _nestjs_class_has_extends(class_node: Node) -> bool:
    """Return True when a NestJS controller class extends a base class."""
    return _nestjs_base_class_name(class_node, b"") is not None


def _extract_ts_string_literal(node: Node, source_bytes: bytes) -> str | None:
    if node.type == "string":
        raw = _get_node_text(node, source_bytes).strip()
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
            return raw[1:-1]
    elif node.type == "template_string" and not any(
        c.type == "template_substitution" for c in node.children
    ):
        raw = _get_node_text(node, source_bytes).strip()
        if len(raw) >= 2 and raw[0] == raw[-1] == "`":
            return raw[1:-1]
    return None


def _is_proven_nestjs_passport_guard(
    arg: Node,
    source_bytes: bytes,
    passport_guards: set[str],
) -> bool:
    if arg.type != "call_expression":
        return False
    target = arg.child_by_field_name("function")
    callee = _get_node_text(target, source_bytes).strip() if target else ""
    if not callee or callee not in passport_guards:
        return False
    args_node = arg.child_by_field_name("arguments")
    if args_node is None:
        return False
    call_args = [c for c in args_node.named_children if c.type != "comment"]
    if len(call_args) != 1:
        return False
    only_arg = call_args[0]
    if (lit := _extract_ts_string_literal(only_arg, source_bytes)) is not None:
        return bool(lit) and lit != "anonymous"
    if only_arg.type == "array":
        elems = [c for c in only_arg.children if c.type not in ("[", "]", ",", "comment")]
        if not elems:
            return False
        for elem in elems:
            lit = _extract_ts_string_literal(elem, source_bytes)
            if lit is None or not lit or lit == "anonymous":
                return False
        return True
    return False


def _inspect_nestjs_use_guards_args(
    args: list[Node],
    source_bytes: bytes,
    passport_guards: set[str],
    refuses: Callable[[str], bool],
    use_guards_valid: bool,
    param_names: set[str] | None = None,
) -> tuple[bool, bool]:
    """Return ``(has_proven, has_unproven)`` for arguments of ``UseGuards(...)``."""
    if not use_guards_valid or not args:
        return False, True
    has_proven = False
    has_unproven = False
    for arg in args:
        if _is_proven_nestjs_passport_guard(arg, source_bytes, passport_guards):
            has_proven = True
        elif arg.type == "identifier":
            arg_name = _get_node_text(arg, source_bytes).strip()
            if (param_names is None or arg_name not in param_names) and refuses(arg_name):
                has_proven = True
            else:
                has_unproven = True
        else:
            has_unproven = True
    return has_proven, has_unproven


_META_UNKNOWN = object()
_META_UNDEFINED = object()


@dataclass(frozen=True)
class _NestRouteMeta:
    """Resolved NestJS metadata on a route (method overrides class)."""

    class_meta: dict[str, Any]
    method_meta: dict[str, Any]
    tainted: bool = False

    def lookup(self, key: str, allow_class: bool) -> Any:
        if self.tainted:
            return _META_UNKNOWN
        if key in self.method_meta:
            return self.method_meta[key]
        if allow_class and key in self.class_meta:
            return self.class_meta[key]
        return _META_UNDEFINED


def _extract_ts_literal(node: Node | None, source_bytes: bytes) -> Any:
    """Extract a literal ``bool``, ``str``, or ``int``/``float``, or ``_META_UNKNOWN``."""
    node = _unwrap_ts_value(node)
    if node is None:
        return _META_UNKNOWN
    if node.type == "true":
        return True
    if node.type == "false":
        return False
    if (s := _extract_ts_string_literal(node, source_bytes)) is not None:
        return s
    if node.type == "number":
        raw = _get_node_text(node, source_bytes).strip().replace("_", "")
        try:
            return float(raw) if any(c in raw for c in ".eE") else int(raw, 0)
        except ValueError:
            return _META_UNKNOWN
    if node.type == "unary_expression":
        op = next((c for c in node.children if not c.is_named), None)
        op_txt = _get_node_text(op, source_bytes).strip() if op else ""
        arg = _unwrap_ts_value(node.child_by_field_name("argument"))
        if op_txt in ("-", "+") and arg is not None and arg.type == "number":
            val = _extract_ts_literal(arg, source_bytes)
            if val is not _META_UNKNOWN:
                return -val if op_txt == "-" else val
    return _META_UNKNOWN


def _resolve_nest_const_str(
    node: Node | None,
    fp: str,
    root: Node,
    src: bytes,
    guards: _GuardNames | None,
    local_consts: dict[str, str],
) -> str | None:
    """Resolve a constant string literal or local/imported module ``const``."""
    node = _unwrap_ts_value(node)
    if node is None:
        return None
    if (lit := _extract_ts_string_literal(node, src)) is not None:
        return lit
    if node.type == "identifier":
        name = _get_node_text(node, src).strip()
        if name in local_consts:
            return local_consts[name]
        if guards is not None:
            made = guards._names(name, fp)
            if made is not None and made.kind == "function" and made.file_path:
                loaded = guards._names._load(made.file_path)
                if loaded is not None:
                    t_src, t_root = loaded
                    t_consts = _collect_module_const_strings(t_root, t_src)
                    sym = made.symbol or name
                    if sym in t_consts:
                        return t_consts[sym]
    return None


def _merge_meta_entry(meta: dict[str, Any], key: str | None, val: Any) -> bool:
    """Merge ``key -> val`` into ``meta``; return True when ``key`` is unknown (tainted)."""
    if key is None:
        return True
    if key in meta and meta[key] != val:
        meta[key] = _META_UNKNOWN
    else:
        meta[key] = val
    return False


def _is_known_nestjs_non_guard(name: str, fp: str, guards: _NestGuards | None) -> bool:
    """Return whether ``name`` is a known non-guard NestJS/Swagger decorator."""
    if name not in _NESTJS_KNOWN_NON_GUARD_DECORATORS:
        return False
    if guards is None:
        return True
    return any(
        guards._is_library(name, fp, f"{pkg}.{name}")
        for pkg in ("@nestjs/common", "@nestjs/swagger")
    )


def _resolve_set_metadata(
    args: list[Node],
    fp: str,
    root: Node,
    src: bytes,
    guards: _GuardNames | None,
    local_consts: dict[str, str],
    param_vals: dict[str, Any] | None = None,
    param_names: set[str] | None = None,
) -> tuple[str | None, Any]:
    """Resolve ``SetMetadata(KEY, value)`` into ``(resolved_key_or_None, value)``."""
    if len(args) < 2 or any(a.type == "spread_element" for a in args):
        return None, _META_UNKNOWN
    k_node = _unwrap_ts_value(args[0])
    if (
        param_names
        and k_node is not None
        and k_node.type == "identifier"
        and _get_node_text(k_node, src).strip() in param_names
    ):
        return None, _META_UNKNOWN
    key = _resolve_nest_const_str(args[0], fp, root, src, guards, local_consts)
    if key is None:
        return None, _META_UNKNOWN
    val_node = _unwrap_ts_value(args[1])
    if val_node is not None and val_node.type == "identifier" and param_vals is not None:
        p_name = _get_node_text(val_node, src).strip()
        if p_name in param_vals:
            return key, param_vals[p_name]
    return key, _extract_ts_literal(val_node, src)


def _bind_nestjs_decorator_params(
    decl: Node,
    dec_src: bytes,
    call_args: list[Node],
    caller_src: bytes,
) -> tuple[set[str], dict[str, Any]]:
    """Bind decorator parameters to literal call arguments or literal defaults."""
    param_names: set[str] = set()
    param_vals: dict[str, Any] = {}
    has_spread = any(a.type == "spread_element" for a in call_args)
    arg_vals = [] if has_spread else [_extract_ts_literal(a, caller_src) for a in call_args]
    if params := decl.child_by_field_name("parameters"):
        idx = 0
        for p in params.named_children:
            if p.type == "comment":
                continue
            _collect_pattern_names(p, dec_src, param_names)
            if has_spread:
                continue
            if p.type in ("required_parameter", "optional_parameter"):
                pat = p.child_by_field_name("pattern")
                if pat is not None and pat.type == "identifier":
                    pname = _get_node_text(pat, dec_src).strip()
                    if idx < len(arg_vals):
                        param_vals[pname] = arg_vals[idx]
                    else:
                        default_node = p.child_by_field_name("value")
                        param_vals[pname] = (
                            _extract_ts_literal(default_node, dec_src)
                            if default_node is not None
                            else _META_UNKNOWN
                        )
            elif p.type == "identifier":
                pname = _get_node_text(p, dec_src).strip()
                param_vals[pname] = arg_vals[idx] if idx < len(arg_vals) else _META_UNKNOWN
            idx += 1
    elif param := decl.child_by_field_name("parameter"):
        _collect_pattern_names(param, dec_src, param_names)
        if not has_spread and param.type == "identifier":
            pname = _get_node_text(param, dec_src).strip()
            param_vals[pname] = arg_vals[0] if arg_vals else _META_UNKNOWN
    if has_spread:
        for pname in param_names:
            param_vals[pname] = _META_UNKNOWN
    return param_names, param_vals


def _pick_nestjs_ternary(node: Node, dec_src: bytes, param_vals: dict[str, Any]) -> Node | None:
    """Pick the branch of ``param ? A : B`` or ``!param ? A : B`` when ``param`` is known."""
    cond = _unwrap_ts_value(node.child_by_field_name("condition"))
    neg = False
    if cond is not None and cond.type == "unary_expression":
        op = next((c for c in cond.children if not c.is_named), None)
        if op is not None and _get_node_text(op, dec_src).strip() == "!":
            neg = True
            cond = _unwrap_ts_value(cond.child_by_field_name("argument"))
    if cond is None or cond.type != "identifier":
        return None
    cname = _get_node_text(cond, dec_src).strip()
    cval = param_vals.get(cname, _META_UNKNOWN)
    if cval is _META_UNKNOWN:
        return None
    take_true = (not bool(cval)) if neg else bool(cval)
    return _unwrap_ts_value(node.child_by_field_name("consequence" if take_true else "alternative"))


def _expand_nestjs_decorator(
    guards: _NestGuards,
    dec_name: str,
    dec_args: list[Node],
    is_call: bool,
    rel_path: str,
    caller_src: bytes,
    route_meta: _NestRouteMeta | None = None,
    *,
    allow_args: bool = True,
    depth: int = 0,
) -> tuple[bool, bool, bool, dict[str, Any], bool] | None:
    """Expand a decorator returning ``applyDecorators``, ``SetMetadata``, or ``UseGuards``."""
    if not is_call:
        return None
    made = guards._names(dec_name, rel_path)
    if made is None or made.kind != "function" or not made.file_path:
        return None
    dec_fp = made.file_path
    dec_src, dec_root = guards._names._load(dec_fp) or (b"", None)
    if dec_root is None:
        return None
    guards._names._file_imports(dec_fp)
    sym = made.symbol or dec_name
    if guards._names._bound[dec_fp][sym] > 1:
        return None
    decl = _unwrap_ts_value(_find_decl(dec_root, sym))
    if decl is None or decl.type not in (
        "function_declaration",
        "function_expression",
        "arrow_function",
    ):
        return None
    param_names, param_vals = _bind_nestjs_decorator_params(decl, dec_src, dec_args, caller_src)
    body = decl.child_by_field_name("body")
    if body is None:
        return None
    if body.type == "statement_block":
        stmts = [c for c in body.named_children if c.type != "comment"]
        if len(stmts) != 1 or stmts[0].type != "return_statement":
            return None
        ret_expr = next((c for c in stmts[0].named_children if c.type != "comment"), None)
    else:
        ret_expr = body
    ret_expr = _unwrap_ts_value(ret_expr)
    if ret_expr is None or ret_expr.type != "call_expression":
        return None
    fn_node = ret_expr.child_by_field_name("function")
    if fn_node is None or fn_node.type != "identifier":
        return None
    apply_name = _get_node_text(fn_node, dec_src).strip()
    direct = allow_args and any(
        guards._is_library(apply_name, dec_fp, f"@nestjs/common.{w}")
        for w in ("SetMetadata", "UseGuards")
    )
    if direct:
        inner_calls = [ret_expr]
    elif not guards._is_library(apply_name, dec_fp, "@nestjs/common.applyDecorators"):
        return None
    else:
        args_node = ret_expr.child_by_field_name("arguments")
        if args_node is None:
            return None
        inner_calls = [c for c in args_node.named_children if c.type != "comment"]
    dec_passport_guards = _collect_nestjs_passport_guards(dec_root, dec_src)
    use_guards_ok = guards._is_library("UseGuards", dec_fp, "@nestjs/common.UseGuards")
    dec_consts = _collect_module_const_strings(dec_root, dec_src)
    has_proven = False
    has_unproven = False
    has_unknown = False
    dec_meta: dict[str, Any] = {}
    dec_tainted = False
    for raw_c in inner_calls:
        c = _unwrap_ts_value(raw_c)
        if c is not None and c.type == "ternary_expression":
            if not allow_args:
                return False, False, True, {}, True
            c = _pick_nestjs_ternary(c, dec_src, param_vals)
        if c is None or c.type != "call_expression":
            return False, False, True, {}, True
        c_fn = c.child_by_field_name("function")
        if c_fn is None or c_fn.type != "identifier":
            return False, False, True, {}, True
        c_name = _get_node_text(c_fn, dec_src).strip()
        c_args = _arg_nodes(c.child_by_field_name("arguments"))
        if c_name == "UseGuards":
            if not use_guards_ok:
                return False, False, True, {}, True
            p, u = _inspect_nestjs_use_guards_args(
                c_args,
                dec_src,
                dec_passport_guards,
                lambda n: guards.refuses(n, dec_fp, route_meta),
                use_guards_ok,
                param_names,
            )
            has_proven = has_proven or p
            has_unproven = has_unproven or u
        elif c_name == "SetMetadata" and allow_args:
            if not guards._is_library(c_name, dec_fp, "@nestjs/common.SetMetadata"):
                return False, False, True, {}, True
            m_key, m_val = _resolve_set_metadata(
                c_args, dec_fp, dec_root, dec_src, guards, dec_consts, param_vals, param_names
            )
            if _merge_meta_entry(dec_meta, m_key, m_val):
                dec_tainted = True
        elif not _is_known_nestjs_non_guard(c_name, dec_fp, guards):
            inner = (
                _expand_nestjs_decorator(
                    guards, c_name, c_args, True, dec_fp, dec_src, route_meta, depth=depth + 1
                )
                if allow_args and depth < 3
                else None
            )
            if inner is None or inner[4]:
                return False, False, True, {}, True
            has_proven = has_proven or inner[0]
            has_unproven = has_unproven or inner[1]
            has_unknown = has_unknown or inner[2]
            for mk, mv in inner[3].items():
                if _merge_meta_entry(dec_meta, mk, mv):
                    dec_tainted = True
    only_meta = has_unknown or (
        (direct or bool(dec_meta) or dec_tainted) and not (has_proven or has_unproven)
    )
    return has_proven, has_unproven, only_meta, dec_meta, dec_tainted


def _inspect_nestjs_decorators(
    dec_nodes: list[Node],
    source_bytes: bytes,
    passport_guards: set[str],
    refuses: Callable[[str], bool],
    expand_decorator: (
        Callable[[str, list[Node], bool], tuple[bool, bool, bool, dict[str, Any], bool] | None]
        | None
    ) = None,
    use_guards_valid: bool = True,
    *,
    root_node: Node | None = None,
    rel_path: str = "",
    guards: _NestGuards | None = None,
    local_consts: dict[str, str] | None = None,
    allow_args: bool = True,
) -> tuple[bool, bool, bool, dict[str, Any], bool]:
    """Return ``(has_proven, has_unproven, has_unknown, meta, meta_tainted)``."""
    has_proven = False
    has_unproven = False
    has_unknown = False
    meta: dict[str, Any] = {}
    tainted = False
    for dec in dec_nodes:
        name, args = _decorator_name_and_args(dec, source_bytes)
        expr = next((c for c in dec.children if c.type not in ("@", "comment")), None)
        is_call = expr is not None and expr.type == "call_expression"
        if name == "UseGuards":
            if not use_guards_valid:
                has_unknown, tainted = True, True
            p, u = _inspect_nestjs_use_guards_args(
                args, source_bytes, passport_guards, refuses, use_guards_valid
            )
            has_proven = has_proven or p
            has_unproven = has_unproven or u
        elif name == "SetMetadata" and allow_args and root_node is not None:
            if guards is not None and not guards._is_library(
                name, rel_path, "@nestjs/common.SetMetadata"
            ):
                has_unknown = True
                tainted = True
            else:
                m_key, m_val = _resolve_set_metadata(
                    args, rel_path, root_node, source_bytes, guards, local_consts or {}
                )
                if _merge_meta_entry(meta, m_key, m_val):
                    tainted = True
        elif not _is_known_nestjs_non_guard(name, rel_path, guards):
            expanded = (
                expand_decorator(name, args, is_call) if expand_decorator is not None else None
            )
            if expanded is not None:
                ep, eu, ex, em, et = expanded
                has_proven = has_proven or ep
                has_unproven = has_unproven or eu
                has_unknown = has_unknown or ex
                if et:
                    tainted = True
                for mk, mv in em.items():
                    if _merge_meta_entry(meta, mk, mv):
                        tainted = True
            else:
                has_unknown = True
                tainted = True
    return has_proven, has_unproven, has_unknown, meta, tainted


def _extract_nestjs_auth_symbols(dec_nodes: list[Node], source_bytes: bytes) -> list[str]:
    """Extract guard and bearer-auth symbols from ``@UseGuards`` / ``@ApiBearerAuth``."""
    out: list[str] = []
    seen: set[str] = set()
    for dec in dec_nodes:
        name, args = _decorator_name_and_args(dec, source_bytes)
        if name == "UseGuards":
            for arg in args:
                text = _get_node_text(arg, source_bytes).strip()
                if text and text not in seen:
                    seen.add(text)
                    out.append(text)
        elif name == "ApiBearerAuth" and "ApiBearerAuth" not in seen:
            seen.add("ApiBearerAuth")
            out.append("ApiBearerAuth")
    return out


def _collect_nestjs_classes(root_node: Node) -> list[tuple[Node, list[Node]]]:
    """Collect ``(class_node, decorator_nodes)`` pairs at module scope."""
    results: list[tuple[Node, list[Node]]] = []
    for child in root_node.children:
        if child.type == "export_statement":
            export_decs: list[Node] = []
            for sub in child.children:
                if sub.type == "decorator":
                    export_decs.append(sub)
                elif sub.type in ("class_declaration", "abstract_class_declaration"):
                    class_decs = export_decs + [c for c in sub.children if c.type == "decorator"]
                    results.append((sub, class_decs))
        elif child.type in ("class_declaration", "abstract_class_declaration"):
            class_decs = [c for c in child.children if c.type == "decorator"]
            results.append((child, class_decs))
    return results


def _resolve_base_controller_guards(
    class_node: Node,
    class_name: str,
    rel_path: str,
    source_bytes: bytes,
    guards: _NestGuards | None,
    *,
    allow_args: bool = True,
) -> tuple[
    tuple[list[Node], bytes, set[str], str, Node] | None,
    bool,
    list[str],
    dict[str, Any],
    bool,
]:
    """Walk base controllers to find nearest guard site and accumulate inherited metadata."""
    base_name = _nestjs_base_class_name(class_node, source_bytes)
    if base_name is None:
        return None, False, [], {}, False
    if base_name == "" or guards is None:
        return None, True, [], {}, True
    visited: set[tuple[str, str]] = {(rel_path, class_name)}
    cur_base, cur_fp = base_name, rel_path
    base_site: tuple[list[Node], bytes, set[str], str, Node] | None = None
    has_unreadable = False
    base_auth: list[str] = []
    acc_meta: dict[str, Any] = {}
    acc_tainted = False
    while True:
        made = guards._names(cur_base, cur_fp)
        if made is None or made.kind != "function" or not made.file_path:
            has_unreadable = True
            acc_tainted = True
            break
        base_fp = made.file_path
        base_sym = made.symbol or cur_base
        if (base_fp, base_sym) in visited:
            has_unreadable = True
            acc_tainted = True
            break
        visited.add((base_fp, base_sym))
        base_src, base_root = guards._names._load(base_fp) or (b"", None)
        if base_root is None:
            has_unreadable = True
            acc_tainted = True
            break
        guards._names._file_imports(base_fp)
        found = [
            (n, decs)
            for n, decs in _collect_nestjs_classes(base_root)
            if (name_n := n.child_by_field_name("name")) is not None
            and _get_node_text(name_n, base_src) == base_sym
        ]
        if len(found) != 1:
            has_unreadable = True
            acc_tainted = True
            break
        base_node, base_decs = found[0]
        # The class's own declaration counts as one binding; any other binding shadows it.
        own = 1 if base_node.type == "class_declaration" else 0
        if guards._names._bound[base_fp][base_sym] > own:
            has_unreadable = True
            acc_tainted = True
            break
        base_pg = _collect_nestjs_passport_guards(base_root, base_src)
        base_consts = _collect_module_const_strings(base_root, base_src)
        b_proven, b_unproven, b_unknown, b_meta, b_tainted = _inspect_nestjs_decorators(
            base_decs,
            base_src,
            base_pg,
            lambda n, fp=base_fp: guards.refuses(n, fp),
            lambda n, a, ic, fp=base_fp, s=base_src: _expand_nestjs_decorator(
                guards, n, a, ic, fp, s, allow_args=allow_args
            ),
            use_guards_valid=guards._is_library("UseGuards", base_fp, "@nestjs/common.UseGuards"),
            root_node=base_root,
            rel_path=base_fp,
            guards=guards,
            local_consts=base_consts,
            allow_args=allow_args,
        )
        for mk, mv in b_meta.items():
            if _merge_meta_entry(acc_meta, mk, mv):
                acc_tainted = True
        acc_tainted = acc_tainted or b_tainted
        if base_site is None and (b_proven or b_unproven or b_unknown):
            base_site = (base_decs, base_src, base_pg, base_fp, base_root)
            base_auth = _extract_nestjs_auth_symbols(base_decs, base_src)
        next_base = _nestjs_base_class_name(base_node, base_src)
        if next_base is None:
            break
        if next_base == "":
            has_unreadable = True
            acc_tainted = True
            break
        cur_base, cur_fp = next_base, base_fp
    return base_site, has_unreadable, base_auth, acc_meta, acc_tainted


def _extract_nestjs_routes(
    rel_path: str,
    root_node: Node,
    module_name: str,
    source_bytes: bytes,
    bootstrap: _NestBootstrapConfig,
    guards: _NestGuards | None = None,
) -> list[dict[str, Any]]:
    """Emit ``http`` entrypoints for NestJS ``@Controller`` classes and route decorators."""
    if b"Controller" not in source_bytes:
        return []
    out: list[dict[str, Any]] = []
    const_values = _collect_module_const_strings(root_node, source_bytes)
    passport_guards = _collect_nestjs_passport_guards(root_node, source_bytes)
    allow_args = not bootstrap.has_global_guards

    def make_refuses(fp: str, route_meta: _NestRouteMeta | None) -> Callable[[str], bool]:
        return lambda name: (
            guards is not None and guards.refuses(name, fp, route_meta if allow_args else None)
        )

    def make_expand(
        fp: str, src: bytes, route_meta: _NestRouteMeta | None
    ) -> (
        Callable[[str, list[Node], bool], tuple[bool, bool, bool, dict[str, Any], bool] | None]
        | None
    ):
        if guards is None:
            return None
        return lambda n, a, ic: _expand_nestjs_decorator(
            guards, n, a, ic, fp, src, route_meta if allow_args else None, allow_args=allow_args
        )

    use_guards_ok = (
        guards._is_library("UseGuards", rel_path, "@nestjs/common.UseGuards") if guards else True
    )

    for class_node, class_decs in _collect_nestjs_classes(root_node):
        meta = _extract_nestjs_controller_meta(class_decs, const_values, source_bytes)
        if meta is None:
            continue
        ctrl_paths, ctrl_versions = meta
        name_node = class_node.child_by_field_name("name")
        class_name = _get_node_text(name_node, source_bytes) if name_node else ""
        class_auth = _extract_nestjs_auth_symbols(class_decs, source_bytes)
        c_p, c_u, c_x, cls_meta, cls_tainted = _inspect_nestjs_decorators(
            class_decs,
            source_bytes,
            passport_guards,
            make_refuses(rel_path, None),
            make_expand(rel_path, source_bytes, None),
            use_guards_valid=use_guards_ok,
            root_node=root_node,
            rel_path=rel_path,
            guards=guards,
            local_consts=const_values,
            allow_args=allow_args,
        )
        base_site, has_unreadable_base, base_auth, base_meta, base_tainted = (
            _resolve_base_controller_guards(
                class_node, class_name, rel_path, source_bytes, guards, allow_args=allow_args
            )
        )
        if c_p or c_u or c_x:
            base_site = None
            base_auth = []
        if base_auth:
            class_auth = list(dict.fromkeys(class_auth + base_auth))
        merged_cls_meta = dict(base_meta)
        for mk, mv in cls_meta.items():
            if _merge_meta_entry(merged_cls_meta, mk, mv):
                cls_tainted = True
        cls_meta = merged_cls_meta
        cls_tainted = cls_tainted or base_tainted
        body = class_node.child_by_field_name("body")
        if body is None:
            continue

        pending_decs: list[Node] = []
        for member in body.children:
            if member.type == "comment":
                continue
            if member.type == "decorator":
                pending_decs.append(member)
                continue
            if member.type == "method_definition" and pending_decs:
                method_decs = pending_decs
                pending_decs = []
                m_name_node = member.child_by_field_name("name")
                if m_name_node is None:
                    continue
                handler_name = _get_node_text(m_name_node, source_bytes)
                fqname = (
                    f"{module_name}.{class_name}.{handler_name}"
                    if class_name
                    else f"{module_name}.{handler_name}"
                )
                line = member.start_point[0] + 1

                method_versions: list[str | None] | None = None
                route_specs: list[tuple[str, str]] = []
                for dec in method_decs:
                    d_name, d_args = _decorator_name_and_args(dec, source_bytes)
                    if d_name in _NESTJS_HTTP_DECORATORS:
                        http_method = _NESTJS_HTTP_DECORATORS[d_name]
                        m_paths = _extract_string_or_list(
                            d_args[0] if d_args else None, const_values, source_bytes
                        )
                        for mp in m_paths:
                            route_specs.append((http_method, mp))
                    elif d_name == "Version" and d_args:
                        method_versions = _version_list_or_unknown(
                            d_args[0], const_values, source_bytes
                        )

                if not route_specs:
                    continue

                method_auth = _extract_nestjs_auth_symbols(method_decs, source_bytes)
                _, _, _, m_meta, m_tainted = _inspect_nestjs_decorators(
                    method_decs,
                    source_bytes,
                    passport_guards,
                    lambda _: False,
                    make_expand(rel_path, source_bytes, None),
                    use_guards_valid=use_guards_ok,
                    root_node=root_node,
                    rel_path=rel_path,
                    guards=guards,
                    local_consts=const_values,
                    allow_args=allow_args,
                )
                route_meta = (
                    _NestRouteMeta(
                        cls_meta,
                        m_meta,
                        cls_tainted or m_tainted or has_unreadable_base,
                    )
                    if allow_args
                    else None
                )
                if base_site is not None:
                    b_decs, b_src, b_pg, b_fp, b_root = base_site
                    b_consts = _collect_module_const_strings(b_root, b_src)
                    cls_proven, cls_unproven, cls_unknown, _, _ = _inspect_nestjs_decorators(
                        b_decs,
                        b_src,
                        b_pg,
                        make_refuses(b_fp, route_meta),
                        make_expand(b_fp, b_src, route_meta),
                        use_guards_valid=(
                            guards._is_library("UseGuards", b_fp, "@nestjs/common.UseGuards")
                            if guards
                            else True
                        ),
                        root_node=b_root,
                        rel_path=b_fp,
                        guards=guards,
                        local_consts=b_consts,
                        allow_args=allow_args,
                    )
                else:
                    cls_proven, cls_unproven, cls_unknown, _, _ = _inspect_nestjs_decorators(
                        class_decs,
                        source_bytes,
                        passport_guards,
                        make_refuses(rel_path, route_meta),
                        make_expand(rel_path, source_bytes, route_meta),
                        use_guards_valid=use_guards_ok,
                        root_node=root_node,
                        rel_path=rel_path,
                        guards=guards,
                        local_consts=const_values,
                        allow_args=allow_args,
                    )
                m_proven, m_unproven, m_unknown, _, _ = _inspect_nestjs_decorators(
                    method_decs,
                    source_bytes,
                    passport_guards,
                    make_refuses(rel_path, route_meta),
                    make_expand(rel_path, source_bytes, route_meta),
                    use_guards_valid=use_guards_ok,
                    root_node=root_node,
                    rel_path=rel_path,
                    guards=guards,
                    local_consts=const_values,
                    allow_args=allow_args,
                )
                auth_symbols = list(dict.fromkeys(class_auth + method_auth))
                auth_json = json.dumps(auth_symbols)
                auth_evidence_json = json.dumps([""] * len(auth_symbols)) if auth_symbols else None
                if cls_proven or m_proven:
                    auth_status = AUTH_STATUS_PROTECTED
                    auth_status_reason: str | None = None
                elif (
                    cls_unproven
                    or m_unproven
                    or cls_unknown
                    or m_unknown
                    or has_unreadable_base
                    or bootstrap.has_global_guards
                ):
                    auth_status = AUTH_STATUS_NOT_DETERMINED
                    auth_status_reason = AUTH_REASON_UNRESOLVED_GUARD
                else:
                    auth_status = AUTH_STATUS_PUBLIC
                    auth_status_reason = AUTH_REASON_NO_GUARD_DECORATOR

                eff_versions: list[str | None]
                if method_versions is not None:
                    eff_versions = method_versions or [""]
                elif ctrl_versions is not None:
                    eff_versions = ctrl_versions or [""]
                else:
                    eff_versions = list(bootstrap.default_version)

                for http_method, mp in route_specs:
                    for cp in ctrl_paths:
                        base_route = _normalize_route_path(cp, mp)
                        excluded = (
                            base_route in bootstrap.exclude_paths
                            or (http_method, base_route) in bootstrap.exclude_path_methods
                        )
                        prefix = "" if excluded else bootstrap.global_prefix
                        if prefix is None:
                            continue
                        for ver in eff_versions:
                            ver_seg = ""
                            if ver != "" and bootstrap.uri_versioning is not False:
                                if ver is None or bootstrap.uri_versioning is None:
                                    continue
                                if bootstrap.version_prefix is None:
                                    continue
                                ver_seg = f"{bootstrap.version_prefix}{ver}"
                            full_route = _normalize_route_path(prefix, ver_seg, cp, mp)
                            out.append(
                                {
                                    "kind": "http",
                                    "name": handler_name or full_route,
                                    "method": http_method,
                                    "route_or_trigger": full_route,
                                    "file_path": rel_path,
                                    "line": line,
                                    "symbol_fqname": fqname,
                                    "auth_symbols_json": auth_json,
                                    "auth_evidence": auth_evidence_json,
                                    "auth_status": auth_status,
                                    "auth_status_reason": auth_status_reason,
                                }
                            )
            else:
                pending_decs = []
    return out


@dataclass(frozen=True)
class _FastifyAutoloadMount:
    base_dir: str
    register_prefix: str
    options_prefix: str
    dir_name_route_prefix: bool = True


@dataclass(frozen=True)
class _FastifyAutoloadConfig:
    mounts: tuple[_FastifyAutoloadMount, ...] = ()


def _normalize_rel_dir(path_str: str) -> str:
    norm = posixpath.normpath(path_str.replace("\\", "/")).lstrip("/")
    return "" if norm in (".", "") else norm.rstrip("/")


def _resolve_autoload_dir(
    dir_node: Node | None,
    file_dir: str,
    const_values: dict[str, str],
    source_bytes: bytes,
    sure: bool = False,
) -> str | None:
    """Resolve an ``@fastify/autoload`` ``dir`` option relative to ``file_dir``.

    A plain ``"routes"`` is read from where the program starts: with ``sure``, that is no answer.
    """
    dir_node = _unwrap_ts_value(dir_node)
    if dir_node is None:
        return None
    if dir_node.type == "call_expression":
        fn_node = dir_node.child_by_field_name("function")
        fn_text = _get_node_text(fn_node, source_bytes).strip() if fn_node else ""
        args = _arg_nodes(dir_node.child_by_field_name("arguments"))
        if fn_text.endswith("fileURLToPath") and len(args) == 1:
            return _resolve_autoload_dir(args[0], file_dir, const_values, source_bytes, sure)
        if (
            fn_text.rsplit(".", 1)[-1] in ("join", "resolve")
            and args
            and _get_node_text(args[0], source_bytes).strip()
            in (
                "__dirname",
                "import.meta.dirname",
            )
        ):
            segs = [file_dir] if file_dir else []
            for arg in args[1:]:
                val = _extract_literal_or_default_string(arg, const_values, source_bytes)
                if val is None or (val[:1] in {"/", "\\"} and not fn_text.endswith("join")):
                    return None
                segs.append(val.lstrip("/"))  # ``join`` keeps the folder before a ``/routes``
            if not segs:
                return ""
            norm = posixpath.normpath(posixpath.join(*segs).replace("\\", "/"))
            if norm == ".." or norm.startswith(("../", "/")):
                return None
            return "" if norm == "." else norm.rstrip("/")
    if dir_node.type == "new_expression":
        ctor = dir_node.child_by_field_name("constructor")
        args = _arg_nodes(dir_node.child_by_field_name("arguments"))
        if (
            ctor is not None
            and _get_node_text(ctor, source_bytes).strip() == "URL"
            and len(args) >= 2
            and _get_node_text(args[1], source_bytes).strip() == "import.meta.url"
        ):
            rel = _extract_literal_or_default_string(args[0], const_values, source_bytes)
            rooted = rel is None or rel.startswith(("/", "\\")) or ":" in rel.split("/", 1)[0]
            if rel is not None and not rooted:
                joined = posixpath.join(file_dir, rel) if file_dir else rel
                norm = posixpath.normpath(joined.replace("\\", "/"))
                if norm != ".." and not norm.startswith(("../", "/")):
                    return "" if norm == "." else norm.rstrip("/")
    literal = _extract_literal_or_default_string(dir_node, const_values, source_bytes)
    if literal is not None and not sure:
        return _normalize_rel_dir(posixpath.join(file_dir, literal) if file_dir else literal)
    return None


def _collect_pkg_bindings(root: Node, pkg_names: tuple[str, ...], source_bytes: bytes) -> set[str]:
    """Collect local identifiers imported or required from any package in ``pkg_names``."""
    bound: set[str] = set()
    stack: list[Node] = [root]
    while stack:
        cur = stack.pop()
        if cur.type == "import_statement":
            src = cur.child_by_field_name("source")
            if src and _string_value(src, source_bytes) in pkg_names:
                specs, ns = _import_specifiers(cur, source_bytes)
                for spec in specs:
                    target = (
                        (
                            spec.child_by_field_name("alias")
                            or spec.child_by_field_name("name")
                            or spec
                        )
                        if spec.type == "import_specifier"
                        else spec
                    )
                    bound.add(_get_node_text(target, source_bytes))
                if ns:
                    bound.add(ns)
        elif cur.type == "variable_declarator":
            val = cur.child_by_field_name("value")
            args = _arg_nodes(val.child_by_field_name("arguments")) if val else []
            if args and _string_value(args[0], source_bytes) in pkg_names:
                bound.update(_require_bound_names(cur, source_bytes))
        else:
            stack.extend(reversed(cur.children))
    return bound


def _extract_fastify_autoload_config(
    parsed_files: list[tuple[str, str, bytes, Any]], *, include_tests: bool = False
) -> _FastifyAutoloadConfig:
    """Scan a unit's parsed files for ``@fastify/autoload`` directory mounts."""
    mounts: list[_FastifyAutoloadMount] = []
    for rel_path, _mod, source_bytes, tree in parsed_files:
        if (not include_tests and is_test_path_for_entrypoints(rel_path)) or not any(
            m in source_bytes for m in _FASTIFY_AUTOLOAD_MARKERS
        ):
            continue
        root = tree.root_node
        autoload_names = _collect_pkg_bindings(
            root, ("@fastify/autoload", "fastify-autoload"), source_bytes
        )
        if not autoload_names:
            continue
        const_values = _collect_module_const_strings(root, source_bytes)
        file_dir = _normalize_rel_dir(posixpath.dirname(rel_path))
        stack: list[Node] = [root]
        while stack:
            cur = stack.pop()
            stack.extend(reversed(cur.children))
            if cur.type != "call_expression":
                continue
            fn_node = cur.child_by_field_name("function")
            args = _arg_nodes(cur.child_by_field_name("arguments"))
            if fn_node is None or fn_node.type != "member_expression" or len(args) < 2:
                continue
            prop = fn_node.child_by_field_name("property")
            if prop is None or _get_node_text(prop, source_bytes) != "register":
                continue
            plugin_arg = _unwrap_ts_value(args[0])
            plugin_name = (
                _get_node_text(plugin_arg, source_bytes).split(".", 1)[0] if plugin_arg else ""
            )
            opts = _unwrap_ts_value(args[1])
            if plugin_name not in autoload_names or opts is None or opts.type != "object":
                continue
            base_dir = _resolve_autoload_dir(
                _object_property(opts, "dir", source_bytes), file_dir, const_values, source_bytes
            )
            if base_dir is None:
                continue
            dir_prefix_n = _unwrap_ts_value(
                _object_property(opts, "dirNameRoutePrefix", source_bytes)
            )
            use_dir_prefix = not (dir_prefix_n is not None and dir_prefix_n.type == "false")
            register_prefix = (
                _extract_literal_or_default_string(
                    _object_property(opts, "prefix", source_bytes), const_values, source_bytes
                )
                or ""
            )
            options_prefix = (
                _extract_literal_or_default_string(
                    _object_property(
                        _object_property(opts, "options", source_bytes), "prefix", source_bytes
                    ),
                    const_values,
                    source_bytes,
                )
                or ""
            )
            mounts.append(
                _FastifyAutoloadMount(base_dir, register_prefix, options_prefix, use_dir_prefix)
            )
    return _FastifyAutoloadConfig(mounts=tuple(mounts))


def _collect_fastify_exported_strings(
    root: Node, names: tuple[str, ...], const_values: dict[str, str], source_bytes: bytes
) -> dict[str, str]:
    """Collect exported string values (ESM ``export const`` or CommonJS ``exports.X``)."""
    found: dict[str, str] = {}
    for child in root.children:
        if child.type == "export_statement":
            decl = next((c for c in child.children if c.type == "lexical_declaration"), None)
            for declarator in decl.children if decl is not None else ():
                name_n = declarator.child_by_field_name("name")
                name = _get_node_text(name_n, source_bytes) if name_n is not None else ""
                if declarator.type == "variable_declarator" and name in names:
                    val = _extract_literal_or_default_string(
                        declarator.child_by_field_name("value"), const_values, source_bytes
                    )
                    if val is not None:
                        found[name] = val
        elif child.type == "expression_statement" and child.children:
            expr = child.children[0]
            is_assign = expr.type == "assignment_expression"
            left = expr.child_by_field_name("left") if is_assign else None
            left_text = _get_node_text(left, source_bytes).strip() if left is not None else ""
            for name in names:
                if left_text in (f"module.exports.{name}", f"exports.{name}"):
                    val = _extract_literal_or_default_string(
                        expr.child_by_field_name("right"), const_values, source_bytes
                    )
                    if val is not None:
                        found[name] = val
    return found


def _resolve_fastify_file_prefix(
    rel_path: str,
    autoload_config: _FastifyAutoloadConfig | None,
    root: Node,
    const_values: dict[str, str],
    source_bytes: bytes,
) -> str:
    """Resolve the effective Fastify route prefix for ``rel_path``."""
    file_dir = _normalize_rel_dir(posixpath.dirname(rel_path))
    best: _FastifyAutoloadMount | None = None
    if autoload_config is not None:
        for m in autoload_config.mounts:
            if (
                m.base_dir == "" or file_dir == m.base_dir or file_dir.startswith(m.base_dir + "/")
            ) and (best is None or len(m.base_dir) > len(best.base_dir)):
                best = m
    if best is None:
        return ""
    exported = _collect_fastify_exported_strings(
        root, ("autoPrefix", "prefixOverride"), const_values, source_bytes
    )
    if "prefixOverride" in exported:
        parts = [best.register_prefix, exported["prefixOverride"]]
    else:
        rel_sub = (
            (file_dir[len(best.base_dir) :].lstrip("/") if best.base_dir else file_dir)
            if best.dir_name_route_prefix
            else ""
        )
        parts = [best.register_prefix, best.options_prefix, rel_sub, exported.get("autoPrefix", "")]
    parts = [p for p in parts if p]
    return _normalize_route_path(*parts) if parts else ""


def _collect_factory_object_methods(
    fn_node: Node,
    fn_fq: str,
    source_bytes: bytes,
    rel_path: str,
    symbols: list[dict[str, Any]],
    extras: Callable[[Node], dict[str, Any]],
) -> None:
    """Emit ``method`` symbols for object-literal properties returned by a factory function."""
    body_node = fn_node.child_by_field_name("body")
    if body_node is None:
        return

    obj_nodes: list[Node] = []
    unwrapped_body = _unwrap_ts_value(body_node)
    if unwrapped_body is not None and unwrapped_body.type == "object":
        obj_nodes.append(unwrapped_body)
    elif body_node.type == "statement_block":
        for stmt in body_node.children:
            if stmt.type == "return_statement" and stmt.named_children:
                ret_val = _unwrap_ts_value(stmt.named_children[0])
                if ret_val is not None and ret_val.type == "object":
                    obj_nodes.append(ret_val)

    for obj_node in obj_nodes:
        for prop in obj_node.named_children:
            prop_name: str | None = None
            prop_body: Node | None = None
            if prop.type == "method_definition":
                name_n = prop.child_by_field_name("name")
                if name_n is not None:
                    prop_name = _get_node_text(name_n, source_bytes).strip("'\"`")
                    prop_body = prop.child_by_field_name("body") or prop
            elif prop.type == "pair":
                key_n = prop.child_by_field_name("key")
                val_n = _unwrap_ts_value(prop.child_by_field_name("value"))
                if (
                    key_n is not None
                    and val_n is not None
                    and val_n.type
                    in ("arrow_function", "function_expression", "generator_function")
                ):
                    prop_name = _get_node_text(key_n, source_bytes).strip("'\"`")
                    prop_body = val_n.child_by_field_name("body") or val_n
            if not prop_name or prop_body is None:
                continue
            body_hash = hashlib.sha256(
                source_bytes[prop_body.start_byte : prop_body.end_byte]
            ).hexdigest()
            symbols.append(
                {
                    "fqname": f"{fn_fq}.{prop_name}",
                    "name": prop_name,
                    "kind": "method",
                    "file_path": rel_path,
                    "start_line": prop.start_point[0] + 1,
                    "end_line": prop.end_point[0] + 1,
                    "body_sha256": body_hash,
                    "visibility": "private" if prop_name.startswith("#") else "public",
                    "decorators_json": "[]",
                    **extras(prop),
                }
            )


def _collect_fastify_decorated_factories(
    parsed_files: list[tuple[str, str, bytes, Any]],
    known_fqnames: set[str],
    known_names: dict[str, str],
    known_files: set[str],
    ts_resolver: TsConfigResolver | None,
    barrel_resolver: Callable[[str, str, str], str | None] | None,
    cjs_defaults: _CjsDefaultResolver | None,
    singleton_classes: dict[str, str] | None,
    *,
    include_tests: bool = False,
) -> dict[str, str]:
    """Scan unit files for ``fastify.decorate('<prop>', factoryFn(...))`` and
    ``interface FastifyInstance { <prop>: ReturnType<typeof factoryFn>; }``.
    """
    decorated: dict[str, str] = {}
    for rel_path, module_name, source_bytes, tree in parsed_files:
        if not include_tests and is_test_path_for_entrypoints(rel_path):
            continue
        if b"decorate" not in source_bytes and b"FastifyInstance" not in source_bytes:
            continue
        curr_dir = os.path.dirname(rel_path)
        local_imports: dict[str, str] = {}
        local_factory_vars: dict[str, str] = {}
        root = tree.root_node

        def _resolve_factory_name(
            raw_name: str,
            _local_imports: dict[str, str] = local_imports,
            _module_name: str = module_name,
        ) -> str | None:
            cand = _local_imports.get(raw_name)
            if cand and cand in known_fqnames:
                return cand
            mod_cand = f"{_module_name}.{raw_name}"
            if mod_cand in known_fqnames:
                return mod_cand
            known_cand = known_names.get(raw_name)
            if known_cand and known_cand in known_fqnames:
                return known_cand
            return None

        stack: list[Node] = [root]
        while stack:
            cur = stack.pop()
            stack.extend(reversed(cur.children))
            if cur.type == "import_statement":
                src_n = cur.child_by_field_name("source")
                if src_n is None:
                    continue
                imp_p = _get_node_text(src_n, source_bytes).strip("'\"`")
                ok, r_path, mod_key = _resolve_ts_import(imp_p, curr_dir, known_files, ts_resolver)
                if not ok:
                    continue
                spec_nodes, _ = _import_specifiers(cur, source_bytes)
                for sp in spec_nodes:
                    name_n = sp.child_by_field_name("name")
                    alias_n = sp.child_by_field_name("alias")
                    sym_name = _get_node_text(name_n or sp, source_bytes)
                    local_name = _get_node_text(alias_n, source_bytes) if alias_n else sym_name
                    fq = f"{mod_key}.{sym_name}"
                    if fq not in known_fqnames and barrel_resolver is not None:
                        fq = barrel_resolver(r_path, mod_key, sym_name) or fq
                    if local_name and fq in known_fqnames:
                        local_imports[local_name] = fq
            elif cur.type == "variable_declarator":
                req_info = _require_import_info(cur, source_bytes)
                if req_info is not None:
                    imp_p, bindings, _ = req_info
                    ok, r_path, mod_key = _resolve_ts_import(
                        imp_p, curr_dir, known_files, ts_resolver
                    )
                    if ok:
                        for sym_name, local_name in bindings:
                            if sym_name is None:
                                fq = (cjs_defaults or _CjsDefaultResolver(known_fqnames)).resolve(
                                    mod_key, r_path, local_name, singleton_classes
                                )
                            else:
                                fq = f"{mod_key}.{sym_name}"
                                if fq not in known_fqnames and barrel_resolver is not None:
                                    fq = barrel_resolver(r_path, mod_key, sym_name) or fq
                            if fq in known_fqnames:
                                local_imports[local_name] = fq
                    continue
                name_n = cur.child_by_field_name("name")
                val_n = _unwrap_ts_value(cur.child_by_field_name("value"))
                if (
                    name_n is not None
                    and name_n.type == "identifier"
                    and val_n is not None
                    and val_n.type == "call_expression"
                ):
                    fn_n = val_n.child_by_field_name("function")
                    if fn_n is not None:
                        fn_txt = _get_node_text(fn_n, source_bytes).strip()
                        fq = _resolve_factory_name(fn_txt)
                        if fq:
                            local_factory_vars[_get_node_text(name_n, source_bytes)] = fq
            elif cur.type == "call_expression":
                fn_n = cur.child_by_field_name("function")
                if fn_n is None or fn_n.type != "member_expression":
                    continue
                prop_n = fn_n.child_by_field_name("property")
                if prop_n is None or _get_node_text(prop_n, source_bytes) != "decorate":
                    continue
                args = _arg_nodes(cur.child_by_field_name("arguments"))
                if len(args) < 2 or args[0].type != "string":
                    continue
                prop_name = _get_node_text(args[0], source_bytes).strip("'\"`")
                if not prop_name:
                    continue
                arg1 = _unwrap_ts_value(args[1])
                factory_fq: str | None = None
                if arg1 is not None and arg1.type == "call_expression":
                    inner_fn = arg1.child_by_field_name("function")
                    if inner_fn is not None:
                        factory_fq = _resolve_factory_name(
                            _get_node_text(inner_fn, source_bytes).strip()
                        )
                elif arg1 is not None and arg1.type == "identifier":
                    ident = _get_node_text(arg1, source_bytes).strip()
                    factory_fq = local_factory_vars.get(ident) or _resolve_factory_name(ident)
                if factory_fq:
                    decorated[prop_name] = factory_fq
            elif cur.type == "interface_declaration":
                iname_n = cur.child_by_field_name("name")
                if iname_n is None or _get_node_text(iname_n, source_bytes) != "FastifyInstance":
                    continue
                ibody = cur.child_by_field_name("body")
                if ibody is None:
                    continue
                for member in ibody.named_children:
                    if member.type != "property_signature":
                        continue
                    pname_n = member.child_by_field_name("name")
                    ptype_n = member.child_by_field_name("type")
                    if pname_n is None or ptype_n is None:
                        continue
                    prop_name = _get_node_text(pname_n, source_bytes).strip("'\"`")
                    if not prop_name:
                        continue
                    # Match ReturnType<typeof factoryFn>
                    for gt in ptype_n.named_children:
                        if gt.type != "generic_type":
                            continue
                        gname_n = gt.child_by_field_name("name")
                        if gname_n is None or _get_node_text(gname_n, source_bytes) != "ReturnType":
                            continue
                        targs = gt.child_by_field_name("type_arguments")
                        if targs is None:
                            continue
                        for targ in targs.named_children:
                            if targ.type == "type_query":
                                q_expr = targ.named_children[0] if targ.named_children else None
                                if q_expr is not None:
                                    factory_fq = _resolve_factory_name(
                                        _get_node_text(q_expr, source_bytes).strip()
                                    )
                                    if factory_fq:
                                        decorated[prop_name] = factory_fq
    return decorated


def _collect_fastify_file_context(
    root: Node, source_bytes: bytes
) -> tuple[set[str], set[tuple[int, int]]]:
    """Collect ``fastify()`` receiver names and ``fp(...)`` wrapped function spans."""
    fastify_imports = _collect_pkg_bindings(root, ("fastify",), source_bytes)
    fp_imports = _collect_pkg_bindings(root, ("fastify-plugin",), source_bytes)
    receivers: set[str] = set()
    fp_fn_spans: set[tuple[int, int]] = set()
    stack: list[Node] = [root]
    while stack:
        cur = stack.pop()
        stack.extend(reversed(cur.children))
        if cur.type == "variable_declarator":
            name_n = cur.child_by_field_name("name")
            val = _unwrap_fastify_chain_call(
                _unwrap_ts_value(cur.child_by_field_name("value")), source_bytes
            )
            if name_n and name_n.type == "identifier" and val and val.type == "call_expression":
                fn_n = val.child_by_field_name("function")
                fn_text = _get_node_text(fn_n, source_bytes).strip() if fn_n else ""
                if fn_text.split(".", 1)[0] in fastify_imports or (
                    fn_n
                    and fn_n.type == "call_expression"
                    and _get_node_text(fn_n, source_bytes).startswith("require(")
                    and "'fastify'" in _get_node_text(fn_n, source_bytes).replace('"', "'")
                ):
                    receivers.add(_get_node_text(name_n, source_bytes))
        elif cur.type == "call_expression":
            fn_n = cur.child_by_field_name("function")
            if fn_n and _get_node_text(fn_n, source_bytes).strip() in fp_imports:
                args = _arg_nodes(cur.child_by_field_name("arguments"))
                inner = _unwrap_ts_value(args[0]) if args else None
                if inner and inner.type in ("arrow_function", "function_expression", "function"):
                    fp_fn_spans.add((inner.start_byte, inner.end_byte))
    return receivers, fp_fn_spans


def _param_name(param_node: Node, source_bytes: bytes) -> str | None:
    if param_node.type == "identifier":
        return _get_node_text(param_node, source_bytes)
    pattern = param_node.child_by_field_name("pattern")
    if pattern is not None and pattern.type == "identifier":
        return _get_node_text(pattern, source_bytes)
    return next(
        (_get_node_text(c, source_bytes) for c in param_node.children if c.type == "identifier"),
        None,
    )


def _unwrap_fastify_chain_call(node: Node | None, source_bytes: bytes) -> Node | None:
    """Unwrap trailing ``.withTypeProvider()`` and fluent Fastify calls from ``node``."""
    cur = node
    while cur is not None and cur.type == "call_expression":
        inner = cur.child_by_field_name("function")
        prop = inner.child_by_field_name("property") if inner is not None else None
        name = _get_node_text(prop, source_bytes) if prop is not None else ""
        if name != "withTypeProvider" and not _FASTIFY_CHAINED.fullmatch(name):
            break
        cur = inner.child_by_field_name("object") if inner is not None else None
    return cur


def _fastify_chain_root(fn_node: Node | None, source_bytes: bytes) -> str | None:
    """``app`` in ``app.withTypeProvider().route({...}).get``; None when no chain is there."""
    obj = fn_node.child_by_field_name("object") if fn_node is not None else None
    if obj is None or obj.type != "call_expression":
        return None
    root = _unwrap_fastify_chain_call(obj, source_bytes)
    if root is None or root.type == "call_expression":
        return None
    return _get_node_text(root, source_bytes)


def _is_untyped_fastify_plugin(fn_node: Node, param: str, source_bytes: bytes) -> bool:
    """A plugin without types: the module's export, or registered by name in this file."""
    if _EXPRESS_MODULE_MARKER.search(source_bytes):
        return False
    up = fn_node.parent
    if up is None:
        return False
    if up.type == "assignment_expression":
        left = up.child_by_field_name("left")
        return left is not None and _get_node_text(left, source_bytes) == "module.exports"
    if up.type == "export_statement" and any(c.type == "default" for c in up.children):
        return True
    named = fn_node if fn_node.type == "function_declaration" else up
    name_n = named.child_by_field_name("name")
    if name_n is None or named.type not in ("function_declaration", "variable_declarator"):
        return False
    name = re.escape(_get_node_text(name_n, source_bytes))
    call = r"(?:[\w$]+\(\s*)?"
    used = rf"(?:module\.exports\s*=|export\s+default|\.register\()\s*{call}{name}\b(?!\s*\.)"
    exported = rf"exports\.\w+\s*=\s*{name}\b|module\.exports\s*=\s*{{[^}}]*\b{name}\b"
    shared = rf"|{exported}|export\s+(?:async\s+)?(?:function|const)\s+{name}\b"
    pattern = used + (shared if param == "fastify" else "")
    return re.search(pattern.encode(), source_bytes) is not None


def _resolve_with_type_provider_alias(call_node: Node, receiver: str, source_bytes: bytes) -> str:
    """Return ``app`` if ``receiver`` is declared as ``app.withTypeProvider(...)`` in scope."""
    cur = call_node.parent
    while cur is not None:
        if cur.type in ("statement_block", "program"):
            for child in cur.children:
                if child.start_byte >= call_node.start_byte:
                    break
                decl = (
                    next(
                        (
                            c
                            for c in child.children
                            if c.type in ("lexical_declaration", "variable_declaration")
                        ),
                        None,
                    )
                    if child.type == "export_statement"
                    else child
                )
                if decl is None or decl.type not in ("lexical_declaration", "variable_declaration"):
                    continue
                for d in decl.children:
                    if d.type != "variable_declarator":
                        continue
                    name_n = d.child_by_field_name("name")
                    if name_n is None or _get_node_text(name_n, source_bytes) != receiver:
                        continue
                    val = _unwrap_ts_value(d.child_by_field_name("value"))
                    if val is not None and val.type == "call_expression":
                        fn_n = val.child_by_field_name("function")
                        if fn_n is not None and fn_n.type == "member_expression":
                            prop = fn_n.child_by_field_name("property")
                            if (
                                prop is not None
                                and _get_node_text(prop, source_bytes) == "withTypeProvider"
                            ):
                                obj = fn_n.child_by_field_name("object")
                                base = _fastify_chain_root(fn_n, source_bytes) or (
                                    _get_node_text(obj, source_bytes).strip()
                                    if obj is not None and obj.type != "call_expression"
                                    else None
                                )
                                if base and base != receiver:
                                    return base
                    return receiver
        cur = cur.parent
    return receiver


def _fastify_route_node(
    call_node: Node,
    receiver: str,
    rel_path: str,
    file_receivers: set[str],
    fp_fn_spans: set[tuple[int, int]],
    source_bytes: bytes,
) -> tuple[str, str, str | int] | None:
    """Return the ``MountGraph`` node ID for ``call_node`` if ``receiver`` is Fastify."""
    cur = call_node.parent
    receiver = _resolve_with_type_provider_alias(call_node, receiver, source_bytes)
    fn_types = (
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "function",
    )
    while cur is not None:
        if cur.type in fn_types:
            params = cur.child_by_field_name("parameters")
            param_nodes = (
                [
                    p
                    for p in params.children
                    if p.type in ("required_parameter", "optional_parameter", "identifier")
                ]
                if params is not None
                else ([p] if (p := cur.child_by_field_name("parameter")) is not None else [])
            )
            typed = any(
                _param_name(p, source_bytes) == receiver
                and (t_ann := p.child_by_field_name("type")) is not None
                and _FASTIFY_INSTANCE_TYPE.search(_get_node_text(t_ann, source_bytes))
                for p in param_nodes
            )
            first = bool(param_nodes) and _param_name(param_nodes[0], source_bytes) == receiver
            if first:
                args_n = cur.parent
                reg_call = (
                    args_n.parent if args_n is not None and args_n.type == "arguments" else None
                )
                if reg_call is not None and reg_call.type == "call_expression":
                    args = _arg_nodes(args_n)
                    reg_fn = reg_call.child_by_field_name("function")
                    reg_prop = reg_fn.child_by_field_name("property") if reg_fn else None
                    if (
                        args
                        and args[0].start_byte == cur.start_byte
                        and reg_fn is not None
                        and reg_fn.type == "member_expression"
                        and reg_prop is not None
                        and _get_node_text(reg_prop, source_bytes) == "register"
                    ):
                        return ("fastify_fn", rel_path, cur.start_byte)
            if typed:
                return ("fastify_fn", rel_path, cur.start_byte)
            if first:
                if (cur.start_byte, cur.end_byte) in fp_fn_spans:
                    return ("fastify_fn", rel_path, cur.start_byte)
                parent = cur.parent
                if parent and parent.type == "variable_declarator":
                    t_ann = parent.child_by_field_name("type")
                    if t_ann and any(
                        pfx in _get_node_text(t_ann, source_bytes)
                        for pfx in _FASTIFY_PLUGIN_TYPE_PREFIXES
                    ):
                        return ("fastify_fn", rel_path, cur.start_byte)
                if _is_untyped_fastify_plugin(cur, receiver, source_bytes):
                    return ("fastify_fn", rel_path, cur.start_byte)
        cur = cur.parent
    return ("fastify", rel_path, receiver) if receiver in file_receivers else None


def _collect_fastify_plugins(
    root: Node,
    fp_imports: set[str],
    source_bytes: bytes,
) -> tuple[dict[str | None, int], dict[str, int]]:
    """Map exported/local Fastify plugin functions in a file to their ``start_byte``."""
    exported: dict[str | None, int] = {}
    local_fns: dict[str, int] = {}
    fn_types = ("arrow_function", "function_expression", "function", "function_declaration")

    def _unwrap_fp_node(node: Node | None) -> Node | None:
        u = _unwrap_ts_value(node)
        if u is not None and u.type == "call_expression":
            fn_n = u.child_by_field_name("function")
            if fn_n is not None and _get_node_text(fn_n, source_bytes).strip() in fp_imports:
                args = _arg_nodes(u.child_by_field_name("arguments"))
                if args:
                    u = _unwrap_ts_value(args[0])
        return u

    def _resolve_fn_byte(node: Node | None) -> int | None:
        u = _unwrap_fp_node(node)
        if u is None:
            return None
        if u.type in fn_types:
            return u.start_byte
        if u.type == "identifier":
            return local_fns.get(_get_node_text(u, source_bytes))
        return None

    for child in root.children:
        if child.type in ("function_declaration", "generator_function_declaration"):
            name_n = child.child_by_field_name("name")
            if name_n is not None:
                local_fns[_get_node_text(name_n, source_bytes)] = child.start_byte

    for child in root.children:
        if child.type in ("function_declaration", "generator_function_declaration"):
            continue
        elif child.type in ("lexical_declaration", "variable_declaration"):
            for d in child.children:
                if d.type != "variable_declarator":
                    continue
                name_n = d.child_by_field_name("name")
                fn_byte = _resolve_fn_byte(d.child_by_field_name("value"))
                if name_n is not None and fn_byte is not None:
                    local_fns[_get_node_text(name_n, source_bytes)] = fn_byte
        elif child.type == "export_statement":
            if child.child_by_field_name("source") is not None:
                continue
            is_default = any(c.type == "default" for c in child.children)
            export_clause = next(
                (c for c in child.named_children if c.type == "export_clause"), None
            )
            if export_clause is not None:
                for spec in export_clause.named_children:
                    if spec.type != "export_specifier":
                        continue
                    loc_n = spec.child_by_field_name("name")
                    if loc_n is None:
                        continue
                    loc_nm = _get_node_text(loc_n, source_bytes)
                    if loc_nm not in local_fns:
                        continue
                    alias_n = spec.child_by_field_name("alias")
                    exp_nm = (
                        _get_node_text(alias_n, source_bytes) if alias_n is not None else loc_nm
                    )
                    exported[None if exp_nm == "default" else exp_nm] = local_fns[loc_nm]
                continue
            decl = child.child_by_field_name("declaration") or child.child_by_field_name("value")
            if decl is None:
                for c in child.named_children:
                    if c.type in (
                        *fn_types,
                        "identifier",
                        "call_expression",
                        "lexical_declaration",
                    ):
                        decl = c
                        break
            if decl is not None and decl.type in ("lexical_declaration", "variable_declaration"):
                for d in decl.children:
                    if d.type != "variable_declarator":
                        continue
                    name_n = d.child_by_field_name("name")
                    fn_byte = _resolve_fn_byte(d.child_by_field_name("value"))
                    if name_n is not None and fn_byte is not None:
                        nm = _get_node_text(name_n, source_bytes)
                        local_fns[nm] = fn_byte
                        exported[nm] = fn_byte
            elif decl is not None:
                u_decl = _unwrap_fp_node(decl)
                fn_byte = _resolve_fn_byte(decl)
                if fn_byte is not None:
                    if is_default:
                        exported[None] = fn_byte
                    if u_decl is not None and u_decl.type in fn_types:
                        name_n = u_decl.child_by_field_name("name")
                        if name_n is not None:
                            nm = _get_node_text(name_n, source_bytes)
                            local_fns[nm] = fn_byte
                            if not is_default:
                                exported[nm] = fn_byte
        elif child.type == "expression_statement":
            expr = _unwrap_ts_value(child.named_children[0] if child.named_children else None)
            if expr is not None and expr.type == "assignment_expression":
                left = expr.child_by_field_name("left")
                right = expr.child_by_field_name("right")
                if left is not None:
                    left_txt = _get_node_text(left, source_bytes)
                    fn_byte = _resolve_fn_byte(right)
                    if fn_byte is not None:
                        if left_txt == "module.exports":
                            exported[None] = fn_byte
                        elif left_txt.startswith("module.exports."):
                            exported[left_txt.removeprefix("module.exports.")] = fn_byte
                        elif left_txt.startswith("exports."):
                            exported[left_txt.removeprefix("exports.")] = fn_byte
    return exported, local_fns


def _compose_fastify_mounts(
    entrypoints: list[dict[str, Any]],
    fastify_mounts: list[tuple[Any, ...]],
    fastify_plugins: dict[str, dict[str | None, int]],
) -> None:
    """Compose Fastify ``register()`` prefixes via ``MountGraph``."""
    graph: MountGraph[None] = MountGraph()
    for parent_node, child_ref, prefix, prefix_known, order_pos, is_fp in fastify_mounts:
        if child_ref[0] == "inline":
            child_node = child_ref[1]
        else:
            _, t_file, t_sym = child_ref
            fn_map = fastify_plugins.get(t_file, {})
            fn_byte = fn_map.get(t_sym) if t_sym is not None else fn_map.get(None)
            if fn_byte is None:
                continue
            child_node = ("fastify_fn", t_file, fn_byte)
        graph.add_mount(
            parent_node,
            child_node,
            prefix=prefix,
            prefix_known=prefix_known,
            order_pos=order_pos,
            escape_guards=is_fp,
        )

    out_eps: list[dict[str, Any]] = []
    for ep in entrypoints:
        fnode = ep.pop("_fastify_node", None)
        if fnode is None:
            out_eps.append(ep)
            continue
        raw_path = ep.pop("_fastify_raw_path")
        spot_pos = ep.pop("_fastify_spot")
        autoload_pfx = ep.pop("_fastify_autoload_prefix", "")
        composed = graph.compose_route(fnode, path=raw_path, order_pos=spot_pos)
        for cp in composed:
            item = dict(ep)
            root_in_file = bool(
                cp.node_path
                and isinstance(cp.node_path[0], tuple)
                and len(cp.node_path[0]) >= 2
                and cp.node_path[0][1] == ep["file_path"]
            )
            full = (
                _normalize_route_path(autoload_pfx, cp.full_path)
                if (autoload_pfx and root_in_file)
                else cp.full_path
            )
            item["route_or_trigger"] = full
            if item["name"] == ep["route_or_trigger"]:
                item["name"] = full
            if cp.prefix_unknown or not cp.login_decidable:
                item["confidence"] = "partial"
                item["auth_status"] = AUTH_STATUS_NOT_DETERMINED
                item["auth_status_reason"] = AUTH_REASON_UNRESOLVED_GUARD
                item["auth_symbols_json"] = "[]"
                item.pop("_fastify_at", None)
            out_eps.append(item)
    entrypoints[:] = out_eps


def _fastify_enclosing_handler(
    call_node: Node, module_name: str, source_bytes: bytes
) -> tuple[str, str | None]:
    """Return ``(handler_name, symbol_fqname)`` for an inline Fastify route handler."""
    cur = call_node.parent
    while cur is not None:
        if cur.type in ("function_declaration", "generator_function_declaration"):
            name_n = cur.child_by_field_name("name")
            if name_n is not None:
                name = _get_node_text(name_n, source_bytes)
                return name, f"{module_name}.{name}"
            if cur.parent is not None and cur.parent.type == "export_statement":
                return "default", f"{module_name}.default"
        elif cur.type in ("arrow_function", "function_expression", "function"):
            name_n = cur.child_by_field_name("name")
            if name_n is not None:
                name = _get_node_text(name_n, source_bytes)
                return name, f"{module_name}.{name}"
            parent = cur.parent
            while parent is not None and parent.type in ("arguments", "call_expression"):
                parent = parent.parent
            if parent is not None and parent.type == "variable_declarator":
                var_n = parent.child_by_field_name("name")
                if var_n is not None:
                    name = _get_node_text(var_n, source_bytes)
                    return name, f"{module_name}.{name}"
            if parent is not None and parent.type == "export_statement":
                return "default", f"{module_name}.default"
        elif cur.type == "method_definition":
            name_n = cur.child_by_field_name("name")
            if name_n is not None:
                name = _get_node_text(name_n, source_bytes)
                cls_fq = _enclosing_class_fqname(cur, module_name, source_bytes)
                return name, (f"{cls_fq}.{name}" if cls_fq else f"{module_name}.{name}")
        cur = cur.parent
    return "", None


def _resolve_fastify_handler_ref(
    handler_node: Node | None,
    call_node: Node,
    module_name: str,
    file_imports: dict[str, str],
    singleton_classes: dict[str, str] | None,
    source_bytes: bytes,
) -> tuple[str, str | None]:
    """Resolve explicit identifier/member handler or fall back to enclosing plugin fn."""
    handler_node = _unwrap_ts_value(handler_node)
    if handler_node is not None and handler_node.type == "identifier":
        h_name = _get_node_text(handler_node, source_bytes)
        return h_name, file_imports.get(h_name, f"{module_name}.{h_name}")
    if handler_node is not None and handler_node.type == "member_expression":
        parts = _get_node_text(handler_node, source_bytes).strip().split(".", 1)
        if len(parts) == 2 and parts[0] != "this":
            base = file_imports.get(parts[0], f"{module_name}.{parts[0]}")
            if singleton_classes and base in singleton_classes:
                base = singleton_classes[base]
            return parts[1], f"{base}.{parts[1]}"
    return _fastify_enclosing_handler(call_node, module_name, source_bytes)


def _extract_fastify_routes_from_call(
    call_node: Node,
    fn_text: str,
    args_node: Node,
    rel_path: str,
    module_name: str,
    line: int,
    prefix: str,
    file_imports: dict[str, str],
    singleton_classes: dict[str, str] | None,
    const_values: dict[str, str],
    file_receivers: set[str],
    fp_fn_spans: set[tuple[int, int]],
    source_bytes: bytes,
) -> list[dict[str, Any]] | None:
    """Extract Fastify HTTP route entrypoints if ``call_node`` targets a Fastify receiver."""
    root = _fastify_chain_root(call_node.child_by_field_name("function"), source_bytes)
    fn_text = f"{root}.{fn_text.rsplit('.', 1)[-1]}" if root else fn_text
    is_route_obj = fn_text.endswith(".route") and "." in fn_text
    shorthand = FASTIFY_ROUTE_CALLEE.match(fn_text)
    if not is_route_obj and not shorthand:
        return None
    receiver = fn_text.rsplit(".", 1)[0] if is_route_obj else shorthand.group(1)  # type: ignore[union-attr]
    fastify_node = _fastify_route_node(
        call_node, receiver, rel_path, file_receivers, fp_fn_spans, source_bytes
    )
    if fastify_node is None:
        return None
    arg_nodes = _arg_nodes(args_node)
    if is_route_obj:
        opts = _unwrap_ts_value(arg_nodes[0]) if arg_nodes else None
        if opts is None or opts.type != "object":
            return []
        url_node = _object_property(opts, "url", source_bytes) or _object_property(
            opts, "path", source_bytes
        )
        raw_path = _extract_literal_or_default_string(url_node, const_values, source_bytes)
        method_node = _object_property(opts, "method", source_bytes)
        if raw_path is None or method_node is None:
            return []
        methods = [
            m.upper()
            for m in _extract_string_or_list(method_node, const_values, source_bytes)
            if m and m.upper() in (_HTTP_VERBS | {"ALL"})
        ]
        handler_node = _object_property(opts, "handler", source_bytes)
    else:
        if len(arg_nodes) < 2:
            return []
        raw_path = _extract_literal_or_default_string(arg_nodes[0], const_values, source_bytes)
        if raw_path is None:
            return []
        methods = [shorthand.group(2).upper()]  # type: ignore[union-attr]
        last_arg = _unwrap_ts_value(arg_nodes[-1])
        handler_node = (
            _object_property(last_arg, "handler", source_bytes)
            if last_arg is not None and last_arg.type == "object"
            else last_arg
        )
    if not methods:
        return []
    h_name, h_fq = _resolve_fastify_handler_ref(
        handler_node, call_node, module_name, file_imports, singleton_classes, source_bytes
    )
    full_route = _normalize_route_path(prefix, raw_path)
    return [
        {
            "kind": "http",
            "name": h_name or full_route,
            "method": m,
            "route_or_trigger": full_route,
            "file_path": rel_path,
            "line": line,
            "symbol_fqname": h_fq,
            "auth_symbols_json": "[]",
            "_fastify_at": call_node.start_byte,
            "_fastify_node": fastify_node,
            "_fastify_raw_path": raw_path,
            "_fastify_spot": call_node.start_byte,
            "_fastify_autoload_prefix": prefix,
        }
        for m in methods
    ]


def _first_jsx_component(node: Node, source_bytes: bytes) -> str | None:
    """Return the first non-wrapper JSX component name inside ``node``."""
    stack: list[Node] = [node]
    while stack:
        cur = stack.pop()
        if cur.type in ("jsx_opening_element", "jsx_self_closing_element"):
            name_node = cur.child_by_field_name("name")
            if name_node is not None and name_node.type != "jsx_namespace_name":
                name = _get_node_text(name_node, source_bytes).strip()
                if (
                    name
                    and name not in _REACT_WRAPPER_COMPONENTS
                    and not ("." not in name and name[0].islower())
                ):
                    return name
        stack.extend(c for c in reversed(cur.children) if c.type != "jsx_attribute")
    return None


def _extract_react_router_route(
    jsx_node: Node,
    rel_path: str,
    module_name: str,
    source_bytes: bytes,
    file_imports: dict[str, str],
    bound_names: set[str],
    known_fqnames: set[str],
    known_names: dict[str, set[str]],
    scope_cache: dict[int, frozenset[str]],
) -> dict[str, Any] | None:
    """Extract a ``spa_route`` entrypoint from a React Router ``<Route ...>`` element."""
    path_val: str | None = None
    has_index = False
    comp_name: str | None = None
    for child in jsx_node.children:
        if child.type != "jsx_attribute":
            continue
        named = [c for c in child.children if c.is_named]
        if not named:
            continue
        attr_name = _get_node_text(named[0], source_bytes).strip()
        val_node = named[1] if len(named) > 1 else None
        if attr_name == "index" and val_node is None:
            has_index = True
        elif attr_name == "path" and val_node is not None:
            if val_node.type == "string":
                path_val = _string_value(val_node, source_bytes)
            elif val_node.type == "jsx_expression":
                expr = next((c for c in val_node.children if c.is_named), None)
                path_val = _string_value(expr, source_bytes)
        elif attr_name == "element" and val_node is not None:
            comp_name = _first_jsx_component(val_node, source_bytes)
        elif attr_name in ("component", "Component") and val_node is not None:
            expr = next((c for c in val_node.children if c.is_named), None)
            if expr is not None and expr.type in ("identifier", "member_expression"):
                comp_name = _get_node_text(expr, source_bytes).strip()

    if not comp_name:
        return None
    head = comp_name.split(".", 1)[0]
    shadowed = _is_locally_shadowed(jsx_node, head, scope_cache, source_bytes)
    comp_fq = _resolve_symbol_ref(
        comp_name,
        module_name,
        file_imports,
        bound_names,
        known_fqnames,
        known_names,
        shadowed=shadowed,
    )
    if comp_fq == comp_name and f"{module_name}.{comp_name}" not in known_fqnames:
        return None
    route_path = path_val or ("/" if has_index else comp_name)
    return {
        "kind": "spa_route",
        "name": route_path,
        "method": None,
        "route_or_trigger": route_path,
        "file_path": rel_path,
        "line": jsx_node.start_point[0] + 1,
        "symbol_fqname": comp_fq,
        "auth_symbols_json": "[]",
    }


def _extract_ui_root_components(
    arg_node: Node,
    module_name: str,
    source_bytes: bytes,
    file_imports: dict[str, str],
    bound_names: set[str],
    known_fqnames: set[str],
    known_names: dict[str, set[str]],
    scope_cache: dict[int, frozenset[str]],
) -> list[tuple[str, str]]:
    """Return ``(component_name, fqname)`` for top-level in-repo components inside a render call."""
    roots: list[tuple[str, str]] = []
    stack: list[Node] = [arg_node]
    while stack:
        cur = stack.pop()
        tag_node = cur
        if cur.type == "jsx_element":
            tag_node = cur.child_by_field_name("open_tag") or next(
                (c for c in cur.children if c.type == "jsx_opening_element"), cur
            )
        if cur.type in ("jsx_element", "jsx_self_closing_element"):
            name_node = tag_node.child_by_field_name("name")
            jsx_text = (
                _get_node_text(name_node, source_bytes).strip()
                if name_node is not None and name_node.type != "jsx_namespace_name"
                else ""
            )
            if (
                jsx_text
                and jsx_text not in _REACT_WRAPPER_COMPONENTS
                and not ("." not in jsx_text and jsx_text[0].islower())
            ):
                head = jsx_text.split(".", 1)[0]
                shadowed = _is_locally_shadowed(cur, head, scope_cache, source_bytes)
                fq = _resolve_symbol_ref(
                    jsx_text,
                    module_name,
                    file_imports,
                    bound_names,
                    known_fqnames,
                    known_names,
                    shadowed=shadowed,
                )
                if fq != jsx_text or f"{module_name}.{jsx_text}" in known_fqnames:
                    roots.append((jsx_text, fq))
                    continue
        stack.extend(
            c
            for c in reversed(cur.children)
            if c.type not in ("jsx_attribute", "jsx_opening_element", "jsx_closing_element")
        )
    return roots


def _get_node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _module_name(rel_path: str) -> str:
    """Derive the module key for a TypeScript/JavaScript file path."""
    mod_path = rel_path
    for ext in TS_EXTENSIONS:
        if mod_path.endswith(ext):
            mod_path = mod_path[: -len(ext)]
            break
    if mod_path.endswith("/index"):
        mod_path = mod_path[:-6]
    return mod_path.replace("/", ".")


def _arg_nodes(args_node: Node | None) -> list[Node]:
    """Return the argument expressions of a call's argument list."""
    if args_node is None:
        return []
    return [c for c in args_node.children if c.type not in ("(", ")", ",", "comment")]


def _resolve_relative_import(
    import_path: str,
    curr_dir: str,
    known_files: set[str],
) -> tuple[bool, str, str]:
    """Resolve a relative TS/JS import path against ``known_files``."""
    resolved_path = os.path.normpath(os.path.join(curr_dir, import_path)).replace("\\", "/")
    candidates = [resolved_path]
    for esm_ext in (".js", ".jsx", ".mjs", ".cjs"):
        if resolved_path.endswith(esm_ext):
            stem = resolved_path[: -len(esm_ext)]
            candidates.extend([f"{stem}.ts", f"{stem}.tsx"])
            break
    for ext in (
        "",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".cjs",
        ".mjs",
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.cjs",
        "/index.mjs",
    ):
        candidates.append(f"{resolved_path}{ext}")

    target_matched = False
    for candidate in candidates:
        if candidate in known_files:
            target_matched = True
            resolved_path = candidate
            break

    return target_matched, resolved_path, _module_name(resolved_path)


def _resolve_ts_import(
    import_path: str,
    curr_dir: str,
    known_files: set[str],
    ts_resolver: TsConfigResolver | None = None,
) -> tuple[bool, str, str]:
    """Resolve a relative or tsconfig-aliased TS/JS import path against ``known_files``."""
    if import_path.startswith("."):
        return _resolve_relative_import(import_path, curr_dir, known_files)
    if ts_resolver is not None:
        return ts_resolver.resolve(import_path, known_files)
    return False, "", ""


_BarrelReexports = tuple[dict[str, tuple[str, str, str]], list[tuple[str, str]]]


def _cjs_export_ident_pairs(expr: Node, source_bytes: bytes) -> list[tuple[str, str]]:
    """Return ``(exported_name, local_ident)`` pairs from CJS exports."""
    if expr.type != "assignment_expression":
        return []
    lhs = expr.child_by_field_name("left")
    rhs = _unwrap_ts_value(expr.child_by_field_name("right"))
    lhs_text = _get_node_text(lhs, source_bytes).strip() if lhs is not None else ""
    if rhs is None:
        return []
    pairs: list[tuple[str, str]] = []
    if lhs_text == "module.exports":
        if rhs.type == "identifier":
            pairs.append(("default", _get_node_text(rhs, source_bytes)))
        elif rhs.type == "object":
            for prop in rhs.named_children:
                if prop.type == "shorthand_property_identifier":
                    k = _get_node_text(prop, source_bytes)
                    pairs.append((k, k))
                elif prop.type == "pair":
                    kn = prop.child_by_field_name("key")
                    vn = _unwrap_ts_value(prop.child_by_field_name("value"))
                    if kn is not None and vn is not None and vn.type == "identifier":
                        k = _get_node_text(kn, source_bytes).strip("'\"")
                        if k:
                            pairs.append((k, _get_node_text(vn, source_bytes)))
    elif lhs_text.startswith("exports.") and rhs.type == "identifier":
        exp_k = lhs_text.split(".", 1)[1].strip()
        if exp_k:
            pairs.append((exp_k, _get_node_text(rhs, source_bytes)))
    return pairs


def _collect_barrel_reexports(
    root: Node,
    source_bytes: bytes,
    rel_path: str,
    known_files: set[str],
    ts_resolver: TsConfigResolver | None = None,
) -> _BarrelReexports:
    """Collect relative or aliased named, star, and import+export re-exports."""
    named: dict[str, tuple[str, str, str]] = {}
    stars: list[tuple[str, str]] = []
    local_imports: dict[str, tuple[str, str, str]] = {}
    curr_dir = os.path.dirname(rel_path)

    for child in root.children:
        if child.type == "import_statement":
            source_node = child.child_by_field_name("source")
            if source_node is None:
                continue
            imp_path = _get_node_text(source_node, source_bytes).strip("'\"`")
            matched, target_rel, target_mod = _resolve_ts_import(
                imp_path, curr_dir, known_files, ts_resolver
            )
            if not matched:
                continue
            spec_nodes, ns_alias = _import_specifiers(child, source_bytes)
            for sp in spec_nodes:
                if sp.type == "import_specifier":
                    n_node = sp.child_by_field_name("name")
                    a_node = sp.child_by_field_name("alias")
                    sym = _get_node_text(n_node or sp, source_bytes)
                    loc = _get_node_text(a_node, source_bytes) if a_node else sym
                    if loc and sym:
                        local_imports[loc] = (target_rel, target_mod, sym)
                else:
                    loc = _get_node_text(sp, source_bytes)
                    if loc:
                        local_imports[loc] = (target_rel, target_mod, "default")
            if ns_alias:
                local_imports[ns_alias] = (target_rel, target_mod, "")
            continue

        if child.type in ("lexical_declaration", "variable_declaration"):
            for decl in child.children:
                if decl.type != "variable_declarator":
                    continue
                req_info = _require_import_info(decl, source_bytes)
                if req_info is None:
                    continue
                imp_path, bindings, _ = req_info
                matched, target_rel, target_mod = _resolve_ts_import(
                    imp_path, curr_dir, known_files, ts_resolver
                )
                if matched:
                    for sym_name, local_name in bindings:
                        local_imports[local_name] = (target_rel, target_mod, sym_name or "default")
            continue

        if child.type == "expression_statement" and child.named_children:
            for exp_k, local_v in _cjs_export_ident_pairs(child.named_children[0], source_bytes):
                if local_v in local_imports:
                    named.setdefault(exp_k, local_imports[local_v])
            continue

        if child.type != "export_statement":
            continue
        source_node = child.child_by_field_name("source")
        if source_node is None:
            is_default = any(c.type == "default" for c in child.children)
            for sc in child.children:
                if sc.type == "export_clause":
                    for sp in sc.children:
                        if sp.type != "export_specifier":
                            continue
                        n_node = sp.child_by_field_name("name")
                        a_node = sp.child_by_field_name("alias")
                        orig_name = _get_node_text(n_node or sp, source_bytes)
                        exp_name = _get_node_text(a_node, source_bytes) if a_node else orig_name
                        if exp_name and orig_name in local_imports:
                            named.setdefault(exp_name, local_imports[orig_name])
                elif is_default and sc.type == "identifier":
                    ident = _get_node_text(sc, source_bytes)
                    if ident in local_imports:
                        named.setdefault("default", local_imports[ident])
            continue
        reexport_path = _get_node_text(source_node, source_bytes).strip("'\"`")
        matched, target_rel, target_mod = _resolve_ts_import(
            reexport_path, curr_dir, known_files, ts_resolver
        )
        if not matched:
            continue

        has_clause = False
        for sc in child.children:
            if sc.type == "export_clause":
                has_clause = True
                for sp in sc.children:
                    if sp.type != "export_specifier":
                        continue
                    n_node = sp.child_by_field_name("name")
                    a_node = sp.child_by_field_name("alias")
                    orig_name = _get_node_text(n_node or sp, source_bytes)
                    exp_name = _get_node_text(a_node, source_bytes) if a_node else orig_name
                    if exp_name and orig_name:
                        named.setdefault(exp_name, (target_rel, target_mod, orig_name))
            elif sc.type == "namespace_export":
                has_clause = True
                ident = next((c for c in sc.children if c.type == "identifier"), None)
                if ident is not None:
                    ns_name = _get_node_text(ident, source_bytes)
                    if ns_name:
                        named.setdefault(ns_name, (target_rel, target_mod, ""))
        if not has_clause and any(sc.type == "*" for sc in child.children):
            stars.append((target_rel, target_mod))

    return named, stars


def _is_module_exported_symbol(root: Node, source_bytes: bytes, sym_name: str) -> bool:
    """Return True when ``root`` exports ``sym_name`` at module level."""
    for child in root.children:
        if child.type == "export_statement" and child.child_by_field_name("source") is None:
            decl = child.child_by_field_name("declaration")
            if decl is not None:
                if decl.type in ("lexical_declaration", "variable_declaration"):
                    for d in decl.named_children:
                        if d.type != "variable_declarator":
                            continue
                        n_node = d.child_by_field_name("name")
                        if (
                            n_node is not None
                            and _get_node_text(n_node, source_bytes).strip() == sym_name
                        ):
                            return True
                else:
                    n_node = decl.child_by_field_name("name")
                    if (
                        n_node is not None
                        and _get_node_text(n_node, source_bytes).strip() == sym_name
                    ):
                        return True
            for sc in child.children:
                if sc.type != "export_clause":
                    continue
                for sp in sc.children:
                    if sp.type != "export_specifier":
                        continue
                    n_node = sp.child_by_field_name("name")
                    a_node = sp.child_by_field_name("alias")
                    exp_name = _get_node_text(a_node or n_node or sp, source_bytes).strip()
                    if exp_name == sym_name:
                        return True
        elif child.type == "expression_statement" and child.named_children:
            expr = _unwrap_ts_value(child.named_children[0])
            if expr is not None and expr.type == "assignment_expression":
                left = _unwrap_ts_value(expr.child_by_field_name("left"))
                left_txt = _get_node_text(left, source_bytes).strip() if left is not None else ""
                if left_txt in (f"exports.{sym_name}", f"module.exports.{sym_name}"):
                    return True
                if left_txt == "module.exports":
                    right = _unwrap_ts_value(expr.child_by_field_name("right"))
                    if right is not None and right.type == "object":
                        for prop in right.named_children:
                            if prop.type == "shorthand_property_identifier":
                                if _get_node_text(prop, source_bytes).strip() == sym_name:
                                    return True
                            elif prop.type == "pair":
                                key = prop.child_by_field_name("key")
                                if (
                                    key is not None
                                    and _get_node_text(key, source_bytes).strip("\"'` ") == sym_name
                                ):
                                    return True
    return False


def _resolve_barrel_target(
    start_rel: str,
    sym_name: str | None,
    get_reexports: Callable[[str], _BarrelReexports],
    *,
    max_hops: int = 4,
    defines_symbol: Callable[[str, str], bool] | None = None,
) -> tuple[str, str | None]:
    """Follow barrel re-exports (named and ``export *``) to the defining ``(file_path, symbol)``."""
    curr_rel = start_rel
    curr_sym = sym_name or "default"
    visited: set[tuple[str, str]] = {(curr_rel, curr_sym)}
    for _ in range(max_hops):
        named, stars = get_reexports(curr_rel)
        hit = named.get(curr_sym)
        if hit is not None:
            t_rel, _t_mod, orig_sym = hit
            next_sym = orig_sym or "default"
            if (t_rel, next_sym) in visited:
                break
            visited.add((t_rel, next_sym))
            curr_rel = t_rel
            curr_sym = next_sym
            continue
        if stars and defines_symbol is not None and curr_sym != "default":
            if defines_symbol(curr_rel, curr_sym):
                return curr_rel, curr_sym
            queue: deque[tuple[str, int]] = deque([(t_rel, 1) for t_rel, _ in stars])
            star_seen: set[str] = {curr_rel}
            found_rel: str | None = None
            while queue:
                s_rel, depth = queue.popleft()
                if s_rel in star_seen:
                    continue
                star_seen.add(s_rel)
                s_named, s_stars = get_reexports(s_rel)
                if curr_sym in s_named:
                    t_rel, _t_mod, orig_sym = s_named[curr_sym]
                    next_sym = orig_sym or "default"
                    if (t_rel, next_sym) in visited:
                        break
                    visited.add((t_rel, next_sym))
                    curr_rel = t_rel
                    curr_sym = next_sym
                    found_rel = ""
                    break
                if defines_symbol(s_rel, curr_sym):
                    found_rel = s_rel
                    break
                if depth < max_hops:
                    for nxt_rel, _ in s_stars:
                        if nxt_rel not in star_seen:
                            queue.append((nxt_rel, depth + 1))
            if found_rel:
                return found_rel, curr_sym
            if found_rel == "":
                continue
        break
    return curr_rel, (None if curr_sym == "default" else curr_sym)


def _resolve_barrel_symbol(
    start_rel: str,
    start_mod: str,
    sym_name: str,
    known_fqnames: set[str],
    get_reexports: Callable[[str], _BarrelReexports],
    *,
    max_hops: int = 3,
) -> str | None:
    """Follow up to ``max_hops`` barrel re-exports to a known fqname."""
    queue: deque[tuple[str, str, str, int]] = deque([(start_rel, start_mod, sym_name, 0)])
    visited: set[tuple[str, str]] = {(start_rel, sym_name)}

    while queue:
        curr_rel, _curr_mod, curr_sym, depth = queue.popleft()
        if depth >= max_hops:
            continue
        named, stars = get_reexports(curr_rel)

        named_hit = named.get(curr_sym)
        if named_hit is not None:
            t_rel, t_mod, orig_sym = named_hit
            if orig_sym == "":
                return t_mod
            cand = f"{t_mod}.{orig_sym}"
            if cand in known_fqnames:
                return cand
            if (t_rel, orig_sym) not in visited:
                visited.add((t_rel, orig_sym))
                queue.append((t_rel, t_mod, orig_sym, depth + 1))
            continue

        for t_rel, t_mod in stars:
            cand = f"{t_mod}.{curr_sym}"
            if cand in known_fqnames:
                return cand
            if (t_rel, curr_sym) not in visited:
                visited.add((t_rel, curr_sym))
                queue.append((t_rel, t_mod, curr_sym, depth + 1))

    return None


def _enclosing_class_fqname(
    node: Node,
    module_name: str,
    source_bytes: bytes,
) -> str | None:
    """Return ``{module_name}.{ClassName}`` if ``node`` is bound to a class ``this``."""
    cur = node.parent
    while cur is not None:
        if cur.type in (
            "function_declaration",
            "function_expression",
            "generator_function_declaration",
            "generator_function",
        ):
            return None
        if cur.type == "arrow_function":
            cur = cur.parent
            continue
        if cur.type in ("method_definition", "public_field_definition"):
            body = cur.parent
            if body is None or body.type != "class_body":
                return None
            cls = body.parent
            if cls is None or cls.type not in (
                "class_declaration",
                "abstract_class_declaration",
                "class",
            ):
                return None
            name_node = cls.child_by_field_name("name")
            if name_node is None:
                return None
            cls_name = _get_node_text(name_node, source_bytes).strip()
            return f"{module_name}.{cls_name}" if cls_name else None
        cur = cur.parent
    return None


_FN_SCOPE_TYPES = frozenset(
    {
        "function_declaration",
        "function_expression",
        "generator_function_declaration",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_BLOCK_SCOPE_TYPES = frozenset(
    {"statement_block", "switch_body", "for_statement", "for_in_statement", "catch_clause"}
)
_SCOPE_TYPES = _FN_SCOPE_TYPES | _BLOCK_SCOPE_TYPES


def _collect_pattern_names(node: Node | None, source_bytes: bytes, out: set[str]) -> None:
    """Collect bound identifier names from a TS/JS destructuring or parameter pattern."""
    if node is None:
        return
    ntype = node.type
    if ntype in ("identifier", "type_identifier", "shorthand_property_identifier_pattern"):
        name = _get_node_text(node, source_bytes).strip()
        if name:
            out.add(name)
        return
    if ntype == "pair_pattern":
        _collect_pattern_names(node.child_by_field_name("value"), source_bytes, out)
        return
    if ntype in ("assignment_pattern", "object_assignment_pattern"):
        _collect_pattern_names(node.child_by_field_name("left"), source_bytes, out)
        return
    if ntype in ("required_parameter", "optional_parameter"):
        _collect_pattern_names(node.child_by_field_name("pattern"), source_bytes, out)
        return
    if ntype in ("rest_pattern", "object_pattern", "array_pattern"):
        for child in node.children:
            _collect_pattern_names(child, source_bytes, out)


def _collect_declarators(decl_node: Node, source_bytes: bytes, out: set[str]) -> None:
    """Collect bound names from all ``variable_declarator`` children of a declaration."""
    for child in decl_node.children:
        if child.type == "variable_declarator":
            _collect_pattern_names(child.child_by_field_name("name"), source_bytes, out)


def _collect_block_decls(children: list[Node], source_bytes: bytes, out: set[str]) -> None:
    """Collect block-scoped and function/class declaration names from direct statement children."""
    for child in children:
        if child.type in ("lexical_declaration", "variable_declaration"):
            _collect_declarators(child, source_bytes, out)
        elif child.type in (
            "function_declaration",
            "generator_function_declaration",
            "class_declaration",
            "abstract_class_declaration",
        ):
            name_node = child.child_by_field_name("name")
            if name_node is not None:
                name = _get_node_text(name_node, source_bytes).strip()
                if name:
                    out.add(name)


def _collect_hoisted_var_names(body: Node, source_bytes: bytes, out: set[str]) -> None:
    """Collect ``var`` bindings hoisted to the enclosing function without entering nested scopes."""
    stack: list[Node] = [body]
    while stack:
        cur = stack.pop()
        if cur.type == "variable_declaration":
            _collect_declarators(cur, source_bytes, out)
            continue
        if cur.type == "for_in_statement":
            kind = cur.child_by_field_name("kind")
            if kind is not None and kind.type == "var":
                _collect_pattern_names(cur.child_by_field_name("left"), source_bytes, out)
        for child in cur.children:
            if child.type not in _FN_SCOPE_TYPES and child.type not in (
                "class_declaration",
                "abstract_class_declaration",
                "class",
            ):
                stack.append(child)


def _collect_scope_names(scope_node: Node, source_bytes: bytes) -> frozenset[str]:
    """Collect locally declared identifiers directly owned by ``scope_node``."""
    names: set[str] = set()
    stype = scope_node.type

    if stype in _FN_SCOPE_TYPES:
        params = scope_node.child_by_field_name("parameters")
        if params is not None:
            for child in params.children:
                _collect_pattern_names(child, source_bytes, names)
        else:
            _collect_pattern_names(scope_node.child_by_field_name("parameter"), source_bytes, names)
        body = scope_node.child_by_field_name("body")
        if body is not None:
            _collect_hoisted_var_names(body, source_bytes, names)
    elif stype == "statement_block":
        _collect_block_decls(scope_node.children, source_bytes, names)
    elif stype == "switch_body":
        for clause in scope_node.children:
            if clause.type in ("switch_case", "switch_default"):
                _collect_block_decls(clause.children, source_bytes, names)
    elif stype == "for_statement":
        init = scope_node.child_by_field_name("initializer")
        if init is not None and init.type in ("lexical_declaration", "variable_declaration"):
            _collect_declarators(init, source_bytes, names)
    elif stype == "for_in_statement":
        if scope_node.child_by_field_name("kind") is not None:
            _collect_pattern_names(scope_node.child_by_field_name("left"), source_bytes, names)
    elif stype == "catch_clause":
        _collect_pattern_names(scope_node.child_by_field_name("parameter"), source_bytes, names)

    return frozenset(names)


def _is_locally_shadowed(
    node: Node,
    ident: str,
    scope_cache: dict[int, frozenset[str]],
    source_bytes: bytes,
) -> bool:
    """Return True if ``ident`` is declared in an enclosing local scope of ``node``."""
    cur = node.parent
    while cur is not None and cur.type != "program":
        if cur.type in _SCOPE_TYPES:
            names = scope_cache.get(cur.id)
            if names is None:
                names = _collect_scope_names(cur, source_bytes)
                scope_cache[cur.id] = names
            if ident in names:
                return True
        cur = cur.parent
    return False


def _resolve_symbol_ref(
    text: str,
    module_name: str,
    file_imports: dict[str, str],
    bound_names: set[str],
    known_fqnames: set[str],
    known_names: dict[str, str],
    *,
    case_insensitive_import: bool = False,
    shadowed: bool = False,
) -> str:
    """Resolve a callee or JSX component name against imports and known symbols."""
    if not shadowed:
        for alias in sorted(file_imports, key=len, reverse=True):
            if text == alias or text.startswith(f"{alias}."):
                return file_imports[alias] + text[len(alias) :]

        local_fqname = f"{module_name}.{text}"
        if local_fqname in known_fqnames:
            return local_fqname
        if text.split(".", 1)[0] not in bound_names and text in known_names:
            return known_names[text]
    if case_insensitive_import and not shadowed and "." in text:
        head, rest = text.split(".", 1)
        if head not in bound_names:
            hl = head.lower()
            for alias in sorted(file_imports, key=len, reverse=True):
                if alias.lower() == hl:
                    cand = f"{file_imports[alias]}.{rest}"
                    if cand in known_fqnames:
                        return cand
    return text


def _string_value(node: Node | None, source_bytes: bytes) -> str | None:
    """Return the text of a string or template literal node, without quotes."""
    if node is None or node.type not in ("string", "template_string"):
        return None
    return _get_node_text(node, source_bytes)[1:-1]


def _unwrap_ts_value(node: Node | None) -> Node | None:
    """Unwrap TypeScript type assertions and parentheses around an expression."""
    while node is not None and node.type in (
        "as_expression",
        "satisfies_expression",
        "type_assertion",
        "parenthesized_expression",
    ):
        expr = node.child_by_field_name("expression")
        if expr is not None:
            node = expr
        elif node.named_children:
            node = node.named_children[0]
        else:
            break
    return node


def _resolve_ts_field_type(
    ftext: str,
    module_name: str,
    file_imports: dict[str, str],
    external_type_imports: dict[str, str],
    known_fqnames: set[str],
) -> str | None:
    """Resolve a TS type annotation (unwrapping generics/unions) to a class/interface fqname."""
    _trivial = {"null", "undefined", "void", "never", "unknown", "any", ""}
    for branch in ftext.lstrip(":").split("|"):
        fbase = branch.strip().split("<", 1)[0].rstrip("[]").strip()
        if fbase in _trivial:
            continue
        resolved = file_imports.get(fbase) or external_type_imports.get(fbase)
        if resolved is not None:
            return resolved
        local_fq = f"{module_name}.{fbase}"
        if local_fq in known_fqnames:
            return local_fq
    return None


def _unwrap_inline_iife_fn(fn_node: Node) -> Node | None:
    """Return the inner function node if ``fn_node`` is an inline arrow/function expression."""
    cur: Node | None = fn_node
    while cur is not None and cur.type == "parenthesized_expression":
        named = [c for c in cur.named_children if c.type != "comment"]
        cur = named[0] if len(named) == 1 else None
    if cur is not None and cur.type in (
        "arrow_function",
        "function_expression",
        "generator_function",
    ):
        return cur
    return None


def _is_top_level_iife(call_node: Node) -> bool:
    """Return True if ``call_node`` is executed directly at module top level."""
    prev = call_node
    cur = call_node.parent
    while cur is not None:
        if cur.type == "program":
            return True
        if cur.type in (
            "expression_statement",
            "await_expression",
            "unary_expression",
            "parenthesized_expression",
        ):
            prev = cur
            cur = cur.parent
            continue
        if cur.type == "member_expression":
            obj_n = cur.child_by_field_name("object")
            if obj_n is not None and obj_n.id == prev.id:
                prev = cur
                cur = cur.parent
                continue
        if cur.type == "call_expression" and prev.type == "member_expression":
            fn_n = cur.child_by_field_name("function")
            if fn_n is not None and fn_n.id == prev.id:
                prev = cur
                cur = cur.parent
                continue
        return False
    return False


def _collect_class_this_field_specs(
    root: Node,
    module_name: str,
    source_bytes: bytes,
) -> list[tuple[str, str, str]]:
    """Collect (class_fqname, field_name, raw_type_text) specs for all classes in a file."""
    specs: list[tuple[str, str, str]] = []
    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        if node.type == "public_field_definition":
            fname_node = node.child_by_field_name("name")
            ftype_node = node.child_by_field_name("type")
            if fname_node is not None and ftype_node is not None:
                cls_fq = _enclosing_class_fqname(fname_node, module_name, source_bytes)
                fname = _get_node_text(fname_node, source_bytes).strip()
                ftext = _get_node_text(ftype_node, source_bytes)
                if cls_fq is not None and fname and ftext:
                    specs.append((cls_fq, fname, ftext))
        elif node.type == "method_definition":
            mname_node = node.child_by_field_name("name")
            if (
                mname_node is not None
                and _get_node_text(mname_node, source_bytes).strip() == "constructor"
            ):
                cls_fq = _enclosing_class_fqname(mname_node, module_name, source_bytes)
                if cls_fq is not None:
                    ctor_param_raw: dict[str, str] = {}
                    params_node = node.child_by_field_name("parameters")
                    if params_node is not None:
                        for param in params_node.named_children:
                            if param.type not in ("required_parameter", "optional_parameter"):
                                continue
                            p_pat = param.child_by_field_name("pattern")
                            if p_pat is None:
                                p_pat = next(
                                    (c for c in param.named_children if c.type == "identifier"),
                                    None,
                                )
                            p_type = param.child_by_field_name("type")
                            if (
                                p_pat is not None
                                and p_pat.type == "identifier"
                                and p_type is not None
                            ):
                                pname = _get_node_text(p_pat, source_bytes).strip()
                                ptext = _get_node_text(p_type, source_bytes)
                                if pname and ptext:
                                    ctor_param_raw[pname] = ptext
                                    if any(
                                        c.type in ("accessibility_modifier", "readonly")
                                        for c in param.children
                                    ):
                                        specs.append((cls_fq, pname, ptext))
                    ctor_body = node.child_by_field_name("body")
                    if ctor_body is not None and ctor_param_raw:
                        b_stack: list[Node] = [ctor_body]
                        while b_stack:
                            cur_b = b_stack.pop()
                            if cur_b.type == "assignment_expression":
                                lhs = cur_b.child_by_field_name("left")
                                rhs = _unwrap_ts_value(cur_b.child_by_field_name("right"))
                                if (
                                    lhs is not None
                                    and lhs.type == "member_expression"
                                    and rhs is not None
                                    and rhs.type == "identifier"
                                ):
                                    obj_n = lhs.child_by_field_name("object")
                                    prop_n = lhs.child_by_field_name("property")
                                    if (
                                        obj_n is not None
                                        and _get_node_text(obj_n, source_bytes).strip() == "this"
                                        and prop_n is not None
                                    ):
                                        f_name = _get_node_text(prop_n, source_bytes).strip()
                                        r_name = _get_node_text(rhs, source_bytes).strip()
                                        if f_name and r_name in ctor_param_raw:
                                            specs.append((cls_fq, f_name, ctor_param_raw[r_name]))
                            elif cur_b.type in (
                                "class_declaration",
                                "abstract_class_declaration",
                                "function_declaration",
                                "function_expression",
                                "arrow_function",
                            ):
                                continue
                            b_stack.extend(reversed(cur_b.children))
        stack.extend(reversed(node.children))
    return specs


def _iife_is_boot_caller(
    fn_inner: Node,
    rel_path: str,
    source_bytes: bytes,
) -> bool:
    """Return True when a top-level async IIFE is a server/entry boot block."""
    is_async = any(c.type == "async" for c in fn_inner.children) or source_bytes[
        fn_inner.start_byte : fn_inner.end_byte
    ].lstrip().startswith(b"async")
    if not is_async:
        return False
    body_bytes = source_bytes[fn_inner.start_byte : fn_inner.end_byte]
    if b".listen(" in body_bytes:
        return True
    stem = posixpath.basename(rel_path).rsplit(".", 1)[0].lower()
    return stem in {"server", "main", "app", "boot", "start", "index"}


def _enclosing_for_in_iterable(node: Node, var_name: str, source_bytes: bytes) -> str | None:
    """Return the iterable identifier of the nearest ``for..of/in`` binding ``var_name``."""
    cur = node.parent
    while cur is not None:
        if cur.type == "for_in_statement":
            left, right = cur.child_by_field_name("left"), cur.child_by_field_name("right")
            if left is not None and right is not None and right.type == "identifier":
                l_id = next(
                    (
                        c
                        for c in ([left] if left.type == "identifier" else left.named_children)
                        if c.type == "identifier"
                    ),
                    None,
                )
                if l_id is not None and _get_node_text(l_id, source_bytes).strip() == var_name:
                    return _get_node_text(right, source_bytes).strip()
        cur = cur.parent
    return None


def _collect_registry_and_callback_tables(
    root: Node,
    module_name: str,
    file_imports: dict[str, str],
    bound_names: set[str],
    known_fqnames: set[str],
    known_names: dict[str, list[str]],
    source_bytes: bytes,
) -> tuple[dict[tuple[str, str], set[str]], dict[tuple[str, str], set[str]]]:
    """Collect dynamic class registries and callback-table mappings in a TS/JS file."""
    registries: dict[tuple[str, str], set[str]] = {}
    table_callables: dict[tuple[str, str], set[str]] = {}
    local_lists: dict[tuple[str, str], set[str]] = {}

    def _resolve_sym(raw: str) -> str | None:
        fq = _resolve_symbol_ref(
            raw,
            module_name,
            file_imports,
            bound_names,
            known_fqnames,
            known_names,
            case_insensitive_import=True,
        )
        return fq if fq in known_fqnames else None

    def _ctor_fqs(expr: Node | None) -> set[str]:
        found: set[str] = set()
        unwrapped = _unwrap_ts_value(expr)
        if unwrapped is None:
            return found
        if unwrapped.type == "new_expression":
            ctor = unwrapped.child_by_field_name("constructor")
            if ctor is not None:
                ctor_txt = _get_node_text(ctor, source_bytes).strip()
                if ctor_txt == "Map":
                    for a in _arg_nodes(unwrapped.child_by_field_name("arguments")):
                        found.update(_ctor_fqs(a))
                elif fq := _resolve_sym(ctor_txt):
                    found.add(fq)
        elif unwrapped.type == "array":
            for ch in unwrapped.named_children:
                found.update(_ctor_fqs(ch))
        elif unwrapped.type == "object":
            for ch in unwrapped.named_children:
                if ch.type == "pair":
                    found.update(_ctor_fqs(ch.child_by_field_name("value")))
        return found

    def _reg_key(target: Node | None, scope_fq: str) -> tuple[str, str] | None:
        if target is None:
            return None
        if target.type == "identifier":
            return (module_name, _get_node_text(target, source_bytes).strip())
        if target.type == "member_expression":
            obj_n = target.child_by_field_name("object")
            prop_n = target.child_by_field_name("property")
            if (
                obj_n is not None
                and prop_n is not None
                and _get_node_text(obj_n, source_bytes).strip() == "this"
            ):
                return (scope_fq, _get_node_text(prop_n, source_bytes).strip())
        return None

    def _record_reg_entry(
        target_n: Node | None, rhs: Node | None, scope_fq: str, ctx_node: Node
    ) -> None:
        if rk := _reg_key(target_n, scope_fq):
            if fqs := _ctor_fqs(rhs):
                registries.setdefault(rk, set()).update(fqs)
            elif rhs is not None and rhs.type == "identifier":
                r_txt = _get_node_text(rhs, source_bytes).strip()
                if iter_name := _enclosing_for_in_iterable(ctx_node, r_txt, source_bytes):
                    registries.setdefault(rk, set()).update(
                        local_lists.get((scope_fq, iter_name), ())
                    )

    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        if node.type == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = _unwrap_ts_value(node.child_by_field_name("value"))
            if name_n is not None and name_n.type == "identifier" and val_n is not None:
                vname = _get_node_text(name_n, source_bytes).strip()
                scope_fq = _enclosing_class_fqname(node, module_name, source_bytes) or module_name
                if fqs := _ctor_fqs(val_n):
                    dst = local_lists if val_n.type == "array" else registries
                    dst.setdefault(
                        (scope_fq if val_n.type == "array" else module_name, vname), set()
                    ).update(fqs)
                if val_n.type == "array":
                    for item in val_n.named_children:
                        if item.type == "object":
                            for p in item.named_children:
                                if p.type == "pair":
                                    kn = p.child_by_field_name("key")
                                    vn = _unwrap_ts_value(p.child_by_field_name("value"))
                                    if (
                                        kn is not None
                                        and vn is not None
                                        and vn.type in ("identifier", "member_expression")
                                        and (
                                            fq := _resolve_sym(
                                                _get_node_text(vn, source_bytes).strip()
                                            )
                                        )
                                    ):
                                        table_callables.setdefault(
                                            (vname, _get_node_text(kn, source_bytes).strip()),
                                            set(),
                                        ).add(fq)
        elif node.type == "assignment_expression":
            lhs = node.child_by_field_name("left")
            rhs = _unwrap_ts_value(node.child_by_field_name("right"))
            if lhs is not None and rhs is not None:
                scope_fq = _enclosing_class_fqname(node, module_name, source_bytes) or module_name
                target_n = (
                    lhs.child_by_field_name("object") if lhs.type == "subscript_expression" else lhs
                )
                _record_reg_entry(target_n, rhs, scope_fq, node)
        elif node.type == "call_expression":
            fn_n = node.child_by_field_name("function")
            if fn_n is not None and fn_n.type == "member_expression":
                prop_n = fn_n.child_by_field_name("property")
                if prop_n is not None and _get_node_text(prop_n, source_bytes).strip() == "set":
                    args = _arg_nodes(node.child_by_field_name("arguments"))
                    if len(args) >= 2:
                        scope_fq = (
                            _enclosing_class_fqname(node, module_name, source_bytes) or module_name
                        )
                        _record_reg_entry(
                            fn_n.child_by_field_name("object"),
                            _unwrap_ts_value(args[1]),
                            scope_fq,
                            node,
                        )
        stack.extend(reversed(node.children))
    return registries, table_callables


def _ancestor_classes(
    cls_fq: str,
    class_bases: dict[str, list[str]],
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
        for base_fq in class_bases.get(cur, ()):
            if base_fq in visited:
                continue
            visited.add(base_fq)
            ancestors.append(base_fq)
            queue.append((base_fq, depth + 1))
    return ancestors


def _collect_class_bases(
    root: Node,
    source_bytes: bytes,
    rel_path: str,
    module_name: str,
    known_fqnames: set[str],
    known_names: dict[str, str],
    known_files: set[str],
    out_bases: dict[str, list[str]],
    *,
    ts_resolver: TsConfigResolver | None = None,
) -> None:
    """Record ``class Sub extends Base`` relationships for Tier-2 ``this.<method>`` resolution."""
    curr_dir = os.path.dirname(rel_path)
    file_imports: dict[str, str] = {}
    bound_names: set[str] = set()
    for child in root.children:
        if child.type == "import_statement":
            bound_names.update(_imported_local_names(child, source_bytes))
            src_node = child.child_by_field_name("source")
            if src_node:
                imp_path = _get_node_text(src_node, source_bytes).strip("'\"`")
                matched, _resolved_path, mod_key = _resolve_ts_import(
                    imp_path, curr_dir, known_files, ts_resolver
                )
                if matched:
                    spec_nodes, _ns = _import_specifiers(child, source_bytes)
                    for sp in spec_nodes:
                        n_node = sp.child_by_field_name("name")
                        a_node = sp.child_by_field_name("alias")
                        sname = _get_node_text(n_node or sp, source_bytes)
                        lname = _get_node_text(a_node, source_bytes) if a_node else sname
                        file_imports[lname] = f"{mod_key}.{sname}"

    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        if node.type in ("class_declaration", "abstract_class_declaration", "class"):
            name_node = node.child_by_field_name("name")
            cls_name = _get_node_text(name_node, source_bytes).strip() if name_node else ""
            if cls_name:
                cls_fq = f"{module_name}.{cls_name}"
                for child in node.named_children:
                    if child.type != "class_heritage":
                        continue
                    for clause in child.named_children:
                        if clause.type == "implements_clause":
                            continue
                        items = (
                            clause.named_children if clause.type == "extends_clause" else [clause]
                        )
                        for item in items:
                            if item.type == "type_arguments":
                                continue
                            btxt = (
                                _get_node_text(item, source_bytes).strip().split("<", 1)[0].strip()
                            )
                            if not btxt:
                                continue
                            base_fq = _resolve_symbol_ref(
                                btxt,
                                module_name,
                                file_imports,
                                bound_names,
                                known_fqnames,
                                known_names,
                                case_insensitive_import=True,
                            )
                            if base_fq in known_fqnames and base_fq not in out_bases.get(
                                cls_fq, ()
                            ):
                                out_bases.setdefault(cls_fq, []).append(base_fq)
        stack.extend(reversed(node.named_children))


def _collect_module_singletons(
    root: Node,
    source_bytes: bytes,
    rel_path: str,
    module_name: str,
    known_fqnames: set[str],
    known_names: dict[str, str],
    known_files: set[str],
    out: dict[str, str],
    imported_files: set[str] | None = None,
    ts_resolver: TsConfigResolver | None = None,
    cjs_defaults: _CjsDefaultResolver | None = None,
) -> None:
    """Record top-level ``[export] const x = new ClassName(...)`` bindings."""
    curr_dir = os.path.dirname(rel_path)
    file_imports: dict[str, str] = {}
    bound_names: set[str] = set()
    for child in root.children:
        if child.type == "import_statement":
            bound_names.update(_imported_local_names(child, source_bytes))
            src_node = child.child_by_field_name("source")
            if src_node:
                imp_path = _get_node_text(src_node, source_bytes).strip("'\"`")
                matched, resolved_path, mod_key = _resolve_ts_import(
                    imp_path, curr_dir, known_files, ts_resolver
                )
                if matched:
                    if imported_files is not None:
                        imported_files.add(resolved_path)
                    spec_nodes, _ns = _import_specifiers(child, source_bytes)
                    for sp in spec_nodes:
                        n_node = sp.child_by_field_name("name")
                        a_node = sp.child_by_field_name("alias")
                        sname = _get_node_text(n_node or sp, source_bytes)
                        lname = _get_node_text(a_node, source_bytes) if a_node else sname
                        file_imports[lname] = f"{mod_key}.{sname}"
        elif child.type in ("lexical_declaration", "variable_declaration"):
            for decl in child.children:
                if decl.type != "variable_declarator":
                    continue
                req = _require_import_info(decl, source_bytes)
                if req is None:
                    bound_names.update(_require_bound_names(decl, source_bytes))
                    continue
                imp_path, bindings, _call = req
                for _, lname in bindings:
                    bound_names.add(lname)
                matched, resolved_path, mod_key = _resolve_ts_import(
                    imp_path, curr_dir, known_files, ts_resolver
                )
                if matched:
                    if imported_files is not None:
                        imported_files.add(resolved_path)
                    for sname, lname in bindings:
                        file_imports[lname] = (
                            f"{mod_key}.{sname}"
                            if sname is not None
                            else (cjs_defaults or _CjsDefaultResolver(known_fqnames)).resolve(
                                mod_key, resolved_path, lname, out
                            )
                        )

    mod_prefixes = (
        (module_name, module_name[: -len(".index")])
        if module_name.endswith(".index")
        else (module_name,)
    )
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
            val_node = _unwrap_ts_value(decl.child_by_field_name("value"))
            if (
                name_node is None
                or name_node.type != "identifier"
                or val_node is None
                or val_node.type != "new_expression"
            ):
                continue
            ctor_node = val_node.child_by_field_name("constructor")
            if ctor_node is None:
                continue
            ctor_text = _get_node_text(ctor_node, source_bytes).strip()
            if not ctor_text:
                continue
            ctor_fq = _resolve_symbol_ref(
                ctor_text,
                module_name,
                file_imports,
                bound_names,
                known_fqnames,
                known_names,
                case_insensitive_import=True,
            )
            if ctor_fq in known_fqnames:
                var_name = _get_node_text(name_node, source_bytes).strip()
                if var_name:
                    for mp in mod_prefixes:
                        out[f"{mp}.{var_name}"] = ctor_fq


def _unwrap_single_arg_call(node: Node | None) -> Node | None:
    """Return the sole argument of ``ident(arg)`` or ``obj.method(arg)``, or ``None``."""
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    if fn is None or fn.type not in ("identifier", "member_expression"):
        return None
    args = _arg_nodes(node.child_by_field_name("arguments"))
    return args[0] if len(args) == 1 else None


def _extract_http_route_url(arg_node: Node | None, source_bytes: bytes) -> str | None:
    """Extract a route/URL string from a literal or 1-hop unwrapped helper call."""
    route_url = _string_value(arg_node, source_bytes)
    if route_url is not None:
        return route_url
    unwrapped = _string_value(_unwrap_single_arg_call(arg_node), source_bytes)
    if unwrapped and _is_valid_http_url_or_route(unwrapped):
        return unwrapped
    return None


_XHR_LEXICAL_SCOPES = frozenset(
    {
        "statement_block",
        "arrow_function",
        "function_expression",
        "function_declaration",
        "method_definition",
        "program",
    }
)
_XHR_NESTED_BOUNDARIES = frozenset(
    {
        "statement_block",
        "arrow_function",
        "function_expression",
        "function_declaration",
        "method_definition",
        "class_declaration",
        "abstract_class_declaration",
        "class",
    }
)


def _is_new_xhr_expr(node: Node | None, source_bytes: bytes) -> bool:
    """Return True if ``node`` is ``new XMLHttpRequest(...)``."""
    expr = _unwrap_ts_value(node)
    if expr is None or expr.type != "new_expression":
        return False
    ctor = expr.child_by_field_name("constructor")
    if ctor is None:
        return False
    ctor_text = _get_node_text(ctor, source_bytes).strip()
    return ctor_text == "XMLHttpRequest" or ctor_text.endswith(".XMLHttpRequest")


def _type_refs_xhr(type_node: Node | None, source_bytes: bytes) -> bool:
    """Return True if a TypeScript type annotation references ``XMLHttpRequest``."""
    if type_node is None:
        return False
    return re.search(r"\bXMLHttpRequest\b", _get_node_text(type_node, source_bytes)) is not None


def _is_xhr_receiver(call_node: Node, recv_name: str, source_bytes: bytes) -> bool:
    """Return True if ``recv_name`` is bound to ``XMLHttpRequest`` in an enclosing lexical scope."""
    cur = call_node.parent
    while cur is not None:
        if cur.type in _XHR_LEXICAL_SCOPES:
            shadowed = False
            if cur.type in (
                "arrow_function",
                "function_expression",
                "function_declaration",
                "method_definition",
            ):
                params = cur.child_by_field_name("parameters")
                if params is not None:
                    for p in params.named_children:
                        if p.type not in ("required_parameter", "optional_parameter"):
                            continue
                        pat = p.child_by_field_name("pattern") or p.child_by_field_name("name")
                        if pat is None:
                            for ch in p.named_children:
                                if ch.type == "identifier":
                                    pat = ch
                                    break
                        if pat is not None and _get_node_text(pat, source_bytes) == recv_name:
                            if _type_refs_xhr(p.child_by_field_name("type"), source_bytes):
                                return True
                            shadowed = True
                single_param = cur.child_by_field_name("parameter")
                if (
                    single_param is not None
                    and single_param.type == "identifier"
                    and _get_node_text(single_param, source_bytes) == recv_name
                ):
                    shadowed = True

            # Scan declarations/assignments in this scope without entering nested functions/classes.
            scan_root = (
                cur.child_by_field_name("body")
                if cur.type
                in (
                    "arrow_function",
                    "function_expression",
                    "function_declaration",
                    "method_definition",
                )
                else cur
            )
            if scan_root is not None:
                stack: list[Node] = list(reversed(scan_root.named_children))
                while stack:
                    n = stack.pop()
                    if n.type in _XHR_NESTED_BOUNDARIES:
                        continue
                    if n.type == "variable_declarator":
                        name_node = n.child_by_field_name("name")
                        if (
                            name_node is not None
                            and _get_node_text(name_node, source_bytes) == recv_name
                        ):
                            val_node = n.child_by_field_name("value")
                            type_node = n.child_by_field_name("type")
                            if _is_new_xhr_expr(val_node, source_bytes) or _type_refs_xhr(
                                type_node, source_bytes
                            ):
                                return True
                            shadowed = True
                    elif n.type == "assignment_expression":
                        left_node = n.child_by_field_name("left")
                        if (
                            left_node is not None
                            and _get_node_text(left_node, source_bytes) == recv_name
                            and _is_new_xhr_expr(n.child_by_field_name("right"), source_bytes)
                        ):
                            return True
                    stack.extend(reversed(n.named_children))

            if shadowed:
                return False
        cur = cur.parent
    return False


def _object_property(node: Node | None, key: str, source_bytes: bytes) -> Node | None:
    """Return the value node of ``key`` in an object literal, if present."""
    if node is None or node.type != "object":
        return None
    for pair in node.children:
        if pair.type == "shorthand_property_identifier":
            if _get_node_text(pair, source_bytes) == key:
                return pair
            continue
        if pair.type != "pair":
            continue
        key_node = pair.child_by_field_name("key")
        if key_node is None:
            continue
        key_text = _get_node_text(key_node, source_bytes).strip("'\"`")
        if key_text == key:
            return pair.child_by_field_name("value")
    return None


def _collect_cjs_bindings(target: Node, source_bytes: bytes) -> list[tuple[str | None, str]]:
    """Extract ``(exported_name_or_None, local_name)`` bindings from a CJS LHS target."""
    if target.type == "identifier":
        return [(None, _get_node_text(target, source_bytes))]
    bindings: list[tuple[str | None, str]] = []
    if target.type == "object_pattern":
        for child in target.children:
            if child.type == "shorthand_property_identifier_pattern":
                name = _get_node_text(child, source_bytes)
                bindings.append((name, name))
            elif child.type == "pair_pattern":
                key = child.child_by_field_name("key")
                bound = child.child_by_field_name("value")
                if key is not None and bound is not None and bound.type == "identifier":
                    sym = _get_node_text(key, source_bytes).strip("'\"`")
                    bindings.append((sym, _get_node_text(bound, source_bytes)))
            elif child.type == "object_assignment_pattern":
                left = child.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    name = _get_node_text(left, source_bytes)
                    bindings.append((name, name))
    return bindings


def _require_call_path(node: Node | None, source_bytes: bytes) -> str | None:
    """Return the string literal path of a ``require("...")`` call, or None."""
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    if fn is None or fn.type != "identifier" or _get_node_text(fn, source_bytes) != "require":
        return None
    args = _arg_nodes(node.child_by_field_name("arguments"))
    return _string_value(args[0], source_bytes) if args else None


def _require_import_info(
    declarator: Node, source_bytes: bytes
) -> tuple[str, list[tuple[str | None, str]], Node] | None:
    """Parse ``const x = require("...")`` or ``const x = require("...").prop``."""
    target = declarator.child_by_field_name("name")
    value = _unwrap_ts_value(declarator.child_by_field_name("value"))
    if target is None or value is None:
        return None
    import_path = _require_call_path(value, source_bytes)
    if import_path:
        return import_path, _collect_cjs_bindings(target, source_bytes), value
    if value.type == "member_expression" and target.type == "identifier":
        obj = _unwrap_ts_value(value.child_by_field_name("object"))
        prop = value.child_by_field_name("property")
        import_path = _require_call_path(obj, source_bytes)
        if import_path and obj is not None and prop is not None:
            prop_name = _get_node_text(prop, source_bytes)
            local_name = _get_node_text(target, source_bytes)
            return import_path, [(prop_name, local_name)], obj
    return None


def _is_require_call(node: Node | None, source_bytes: bytes) -> bool:
    """Return True for any ``require(...)`` call, whatever its argument."""
    if node is None or node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    return (
        fn is not None and fn.type == "identifier" and _get_node_text(fn, source_bytes) == "require"
    )


def _require_bound_names(declarator: Node, source_bytes: bytes) -> list[str]:
    """Return local names bound by ``const x = require(...)`` style declarations."""
    info = _require_import_info(declarator, source_bytes)
    if info is not None:
        return [local_name for _, local_name in info[1]]
    target = declarator.child_by_field_name("name")
    value = _unwrap_ts_value(declarator.child_by_field_name("value"))
    if target is None or value is None:
        return []
    if value.type == "member_expression":
        value = _unwrap_ts_value(value.child_by_field_name("object"))
    if not _is_require_call(value, source_bytes):
        return []
    return [local_name for _, local_name in _collect_cjs_bindings(target, source_bytes)]


def _cjs_default_export_name(root: Node, source_bytes: bytes) -> str | None:
    """Return the Tier-1 symbol name a top-level ``module.exports = ...`` points to."""
    name: str | None = None
    for child in root.children:
        if child.type != "expression_statement":
            continue
        for expr in child.children:
            if expr.type != "assignment_expression":
                continue
            left = expr.child_by_field_name("left")
            right = _unwrap_ts_value(expr.child_by_field_name("right"))
            if (
                left is None
                or right is None
                or _get_node_text(left, source_bytes).strip() != "module.exports"
            ):
                continue
            if right.type == "identifier":
                name = _get_node_text(right, source_bytes)
            elif right.type in ("class", "function_expression", "arrow_function"):
                name_node = right.child_by_field_name("name")
                name = _get_node_text(name_node, source_bytes) if name_node else "default"
            else:
                name = None
    return name


class _CjsDefaultResolver:
    """Resolve default ``const x = require("./mod")`` bindings to a class/function fqname."""

    def __init__(
        self,
        known_fqnames: set[str],
        default_export_name: Callable[[str], str | None] | None = None,
    ) -> None:
        self._known_fqnames = known_fqnames
        self._default_export_name = default_export_name
        self._index: dict[str, dict[str, str]] | None = None

    def _top_level(self, mod_key: str, name: str) -> str | None:
        if self._index is None:
            index: dict[str, dict[str, str]] = {}
            for fq in self._known_fqnames:
                key, sep, top = fq.rpartition(".")
                if sep:
                    names = index.setdefault(key, {})
                    lowered = top.lower()
                    prev = names.get(lowered)
                    if prev is None or fq < prev:
                        names[lowered] = fq
            self._index = index
        return self._index.get(mod_key, {}).get(name.lower())

    def resolve(
        self,
        mod_key: str,
        resolved_path: str,
        local_name: str,
        singleton_classes: dict[str, str] | None,
    ) -> str:
        def known(fq: str) -> bool:
            return fq in self._known_fqnames or bool(singleton_classes and fq in singleton_classes)

        if self._default_export_name is not None:
            exported = self._default_export_name(resolved_path)
            if exported and known(f"{mod_key}.{exported}"):
                return f"{mod_key}.{exported}"
        cand = f"{mod_key}.{local_name}"
        if known(cand):
            return cand
        return self._top_level(mod_key, local_name) or mod_key


def _namespace_alias(node: Node, source_bytes: bytes) -> str:
    """Return the local alias bound by an ``import * as x`` clause."""
    for child in node.children:
        if child.type == "identifier":
            return _get_node_text(child, source_bytes)
    return ""


def _import_specifiers(node: Node, source_bytes: bytes) -> tuple[list[Node], str]:
    """Return the named/default specifier nodes and namespace alias of an import."""
    specifiers: list[Node] = []
    namespace_alias = ""
    clause = node.child_by_field_name("clause") or node
    for child in clause.children:
        items = child.children if child.type == "import_clause" else (child,)
        for item in items:
            if item.type == "named_imports":
                specifiers.extend(x for x in item.children if x.type == "import_specifier")
            elif item.type == "identifier":
                specifiers.append(item)
            elif item.type == "namespace_import":
                namespace_alias = namespace_alias or _namespace_alias(item, source_bytes)
    return specifiers, namespace_alias


_EXPRESS_CHAIN_METHODS = frozenset(
    {"get", "post", "put", "delete", "patch", "options", "all", "use"}
)


def _is_require_express(node: Node | None, source_bytes: bytes) -> bool:
    """Return True if ``node`` is ``require('express')``."""
    node = _unwrap_ts_value(node)
    if node is None or node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    if fn is None or _get_node_text(fn, source_bytes).strip() != "require":
        return False
    args = _arg_nodes(node.child_by_field_name("arguments"))
    return bool(args and _string_value(args[0], source_bytes) == "express")


def _is_express_factory_call(node: Node | None, source_bytes: bytes) -> bool:
    """Return True if ``node`` invokes ``express()`` or ``Router()``."""
    node = _unwrap_ts_value(node)
    if node is None or node.type != "call_expression":
        return False
    fn_node = node.child_by_field_name("function")
    if fn_node is None:
        return False
    if _get_node_text(fn_node, source_bytes).strip() in EXPRESS_FACTORY_CALLEES:
        return True
    if _is_require_express(fn_node, source_bytes):
        return True
    if fn_node.type == "member_expression":
        prop = fn_node.child_by_field_name("property")
        obj = fn_node.child_by_field_name("object")
        if (
            prop is not None
            and _get_node_text(prop, source_bytes) == "Router"
            and _is_require_express(obj, source_bytes)
        ):
            return True
    return False


def _express_receiver_name(declarator: Node, source_bytes: bytes) -> str | None:
    """Return the name bound to an ``express()`` or ``Router()`` (or chained) result."""
    name_node = declarator.child_by_field_name("name")
    value = _unwrap_ts_value(declarator.child_by_field_name("value"))
    if name_node is None or name_node.type != "identifier" or value is None:
        return None
    cur: Node | None = value
    while cur is not None and cur.type == "call_expression":
        if _is_express_factory_call(cur, source_bytes):
            return _get_node_text(name_node, source_bytes)
        fn = cur.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            break
        prop = fn.child_by_field_name("property")
        if prop is None or _get_node_text(prop, source_bytes) not in _EXPRESS_CHAIN_METHODS:
            break
        cur = _unwrap_ts_value(fn.child_by_field_name("object"))
    return None


def _express_factory_binding_name(call_node: Node, source_bytes: bytes) -> str:
    """Return the variable name (or ``__default__``) receiving a chained ``Router()`` call."""
    cur = call_node.parent
    while cur is not None:
        if cur.type == "variable_declarator":
            name_node = cur.child_by_field_name("name")
            if name_node is not None and name_node.type == "identifier":
                return _get_node_text(name_node, source_bytes)
            return "__default__"
        if cur.type == "export_statement" and any(c.type == "default" for c in cur.children):
            return "__default__"
        if cur.type == "assignment_expression":
            lhs = cur.child_by_field_name("left")
            if lhs is not None and _get_node_text(lhs, source_bytes).strip() == "module.exports":
                return "__default__"
        if cur.type in ("program", "statement_block"):
            break
        cur = cur.parent
    return "__default__"


def _express_call_info(
    call_node: Node,
    fn_node: Node,
    module_consts: dict[str, str],
    source_bytes: bytes,
) -> tuple[str, str, str | None] | None:
    """Return ``(receiver_name, http_method, route_call_path)`` for an Express call or chain."""
    if fn_node.type != "member_expression":
        return None
    prop = fn_node.child_by_field_name("property")
    if prop is None:
        return None
    method = _get_node_text(prop, source_bytes)
    if method not in _EXPRESS_CHAIN_METHODS:
        return None
    route_call_path: str | None = None
    obj = _unwrap_ts_value(fn_node.child_by_field_name("object"))
    while obj is not None and obj.type == "call_expression":
        if _is_express_factory_call(obj, source_bytes):
            return (
                _express_factory_binding_name(call_node, source_bytes),
                method.upper(),
                route_call_path,
            )
        obj_fn = obj.child_by_field_name("function")
        if obj_fn is None or obj_fn.type != "member_expression":
            return None
        obj_prop = obj_fn.child_by_field_name("property")
        obj_prop_name = _get_node_text(obj_prop, source_bytes) if obj_prop is not None else ""
        if obj_prop_name == "route":
            r_args = _arg_nodes(obj.child_by_field_name("arguments"))
            if r_args:
                route_call_path = _extract_literal_or_default_string(
                    r_args[0], module_consts, source_bytes
                )
        elif obj_prop_name not in _EXPRESS_CHAIN_METHODS:
            return None
        obj = _unwrap_ts_value(obj_fn.child_by_field_name("object"))
    if obj is None or obj.type not in ("identifier", "member_expression"):
        return None
    recv_text = _get_node_text(obj, source_bytes).strip()
    if not recv_text or "(" in recv_text:
        return None
    return recv_text, method.upper(), route_call_path


def _resolve_dir_expr(dir_node: Node | None, curr_dir: str, source_bytes: bytes) -> str | None:
    """Resolve ``path.join(__dirname, 'api')``, ``__dirname``, or ``'./api'``."""
    dir_node = _unwrap_ts_value(dir_node)
    if dir_node is None:
        return None
    if _get_node_text(dir_node, source_bytes).strip() == "__dirname":
        return _normalize_rel_dir(curr_dir)
    lit = _string_value(dir_node, source_bytes)
    if lit is not None:
        return _normalize_rel_dir(posixpath.join(curr_dir, lit))
    if dir_node.type == "call_expression":
        fn = dir_node.child_by_field_name("function")
        fn_text = _get_node_text(fn, source_bytes).strip() if fn is not None else ""
        if fn_text in ("path.join", "path.resolve", "join", "resolve"):
            args = _arg_nodes(dir_node.child_by_field_name("arguments"))
            parts: list[str] = []
            for a in args:
                a_text = _get_node_text(a, source_bytes).strip()
                if a_text == "__dirname":
                    parts.append(curr_dir)
                else:
                    s = _string_value(a, source_bytes)
                    if s is None:
                        return None
                    parts.append(s.lstrip("/") if parts else s)
            if parts:
                return _normalize_rel_dir(posixpath.join(*parts))
    return None


def _readdir_dir_from_call(node: Node | None, curr_dir: str, source_bytes: bytes) -> str | None:
    """Return resolved directory if ``node`` is a ``readdirSync(dir)`` call."""
    node = _unwrap_ts_value(node)
    if node is None or node.type != "call_expression":
        return None
    r_fn = node.child_by_field_name("function")
    if (
        r_fn is None
        or _get_node_text(r_fn, source_bytes).strip().rsplit(".", 1)[-1] != "readdirSync"
    ):
        return None
    r_args = _arg_nodes(node.child_by_field_name("arguments"))
    return _resolve_dir_expr(r_args[0], curr_dir, source_bytes) if r_args else None


def _enclosing_readdir_mount_dir(call_node: Node, curr_dir: str, source_bytes: bytes) -> str | None:
    """Return dir if ``call_node`` is inside ``readdirSync(dir).forEach`` or ``for..of``."""
    cur = call_node.parent
    while cur is not None:
        if cur.type == "call_expression":
            fn = cur.child_by_field_name("function")
            prop = (
                fn.child_by_field_name("property")
                if fn is not None and fn.type == "member_expression"
                else None
            )
            if prop is not None and _get_node_text(prop, source_bytes) == "forEach":
                hit = _readdir_dir_from_call(
                    fn.child_by_field_name("object"), curr_dir, source_bytes
                )
                if hit is not None:
                    return hit
        elif cur.type == "for_in_statement":
            hit = _readdir_dir_from_call(cur.child_by_field_name("right"), curr_dir, source_bytes)
            if hit is not None:
                return hit
        cur = cur.parent
    return None


_INLINE_FN_TYPES = ("arrow_function", "function_expression", "function")
_LIBRARY_MEMBERS = {"passport.authenticate"} | {
    lib for lib in NON_LOGIN_LIBRARIES if lib.startswith("express.")
}


def _is_express_receiver(receiver: str, tracked: set[str]) -> bool:
    """Whether a call receiver is an Express app/router instance."""
    if receiver in tracked:
        return True
    local_name = receiver.rsplit(".", 1)[-1].lower()
    return local_name.endswith(("app", "router"))


def _inline_callback_node(node: Node | None) -> Node | None:
    """Return an inline function node directly or passed inside a wrapper call."""
    unwrapped = _unwrap_ts_value(node)
    if unwrapped is None:
        return None
    if unwrapped.type in ("arrow_function", "function_expression", "function"):
        return unwrapped
    if unwrapped.type == "call_expression":
        for arg in _arg_nodes(unwrapped.child_by_field_name("arguments")):
            inner = _unwrap_ts_value(arg)
            if inner is not None and inner.type in (
                "arrow_function",
                "function_expression",
                "function",
            ):
                return inner
    return None


def _express_handler_ref(
    target: Node | None,
    call_node: Node,
    module_name: str,
    file_imports: dict[str, str],
    singleton_classes: dict[str, str] | None,
    source_bytes: bytes,
) -> tuple[str, str] | None:
    """Resolve an identifier/member handler reference to ``(name, symbol_fqname)``."""
    if target is not None and target.type == "identifier":
        h_name = _get_node_text(target, source_bytes)
        return h_name, file_imports.get(h_name, f"{module_name}.{h_name}")
    if target is not None and target.type == "member_expression":
        parts = _get_node_text(target, source_bytes).strip().split(".", 1)
        if len(parts) == 2:
            if parts[0] == "this":
                cls_fq = _enclosing_class_fqname(call_node, module_name, source_bytes)
                if cls_fq:
                    return parts[1], f"{cls_fq}.{parts[1]}"
            else:
                base = file_imports.get(parts[0], f"{module_name}.{parts[0]}")
                if singleton_classes and base in singleton_classes:
                    base = singleton_classes[base]
                return parts[1], f"{base}.{parts[1]}"
    return None


def _resolve_express_handler_ref(
    handler_node: Node | None,
    call_node: Node,
    module_name: str,
    line: int,
    file_imports: dict[str, str],
    singleton_classes: dict[str, str] | None,
    source_bytes: bytes,
    callable_fqnames: set[str],
) -> tuple[str, str | None, int | None]:
    """Resolve Express handler to ``(name, symbol_fqname, block_end_line)``.

    A call-wrapped handler binds to the member before ``.bind``, or to the
    wrapper's first argument only when that resolves to a known function or
    method (``asyncHandler(getUser)``); classes, services, and other
    arguments leave the route unbound.
    """
    target = _unwrap_ts_value(handler_node)
    ref = _express_handler_ref(
        target, call_node, module_name, file_imports, singleton_classes, source_bytes
    )
    if ref is not None:
        return ref[0], ref[1], None
    cb = _inline_callback_node(target)
    if cb is not None:
        cb_name_node = cb.child_by_field_name("name")
        h_name = _get_node_text(cb_name_node, source_bytes) if cb_name_node is not None else ""
        return h_name, f"{module_name}.<module>#L{line}", cb.end_point[0] + 1
    if target is not None and target.type == "call_expression":
        fn = target.child_by_field_name("function")
        prop = fn.child_by_field_name("property") if fn is not None else None
        if (
            fn is not None
            and fn.type == "member_expression"
            and prop is not None
            and _get_node_text(prop, source_bytes) == "bind"
        ):
            bound = _unwrap_ts_value(fn.child_by_field_name("object"))
            if bound is not None and bound.type == "member_expression":
                ref = _express_handler_ref(
                    bound, call_node, module_name, file_imports, singleton_classes, source_bytes
                )
                if ref is not None:
                    return ref[0], ref[1], None
        else:
            args = _arg_nodes(target.child_by_field_name("arguments"))
            ref = (
                _express_handler_ref(
                    _unwrap_ts_value(args[0]),
                    call_node,
                    module_name,
                    file_imports,
                    singleton_classes,
                    source_bytes,
                )
                if args
                else None
            )
            if ref is not None and ref[1] in callable_fqnames:
                return ref[0], ref[1], None
    return "", None, None


_IMPORT_SPEC_RE = re.compile(rb"""(?:\bfrom|\brequire\s*\(|\bimport)\s*['"]([^'"\n]+)['"]""")


def _with_importers(
    changed: list[str], rels: Iterable[str], read: Callable[[str], bytes]
) -> set[str]:
    """Add every file that imports a changed file, directly or not, matched by module name."""

    def _stem(path: str) -> str:
        head, _, last = re.sub(r"\.[cm]?[jt]sx?$", "", path).rpartition("/")
        return head.rpartition("/")[2] if last == "index" else last

    importers: dict[str, set[str]] = {}
    for rel in rels:
        for spec in _IMPORT_SPEC_RE.findall(read(rel)):
            importers.setdefault(_stem(spec.decode("utf-8", "replace")), set()).add(rel)
    found, todo = set(changed), list(changed)
    while todo:
        new = importers.get(_stem(todo.pop()), set()) - found
        found |= new
        todo += new
    return found


class _GuardNames:
    """Resolve a guard's name the way the file using it would (the resolver's callback)."""

    def __init__(
        self,
        load: Callable[[str], tuple[bytes, Node] | None],
        resolve_import: Callable[[str, str], tuple[bool, str, str]],
        barrel_target: Callable[[str, str | None], tuple[str, str | None]],
    ) -> None:
        self._load, self._resolve_import, self._barrel = load, resolve_import, barrel_target
        self._imports: dict[str, dict[str, tuple[str, str | None]]] = {}
        self._bound: dict[str, Counter[str]] = {}
        self.inline: dict[str, tuple[str, str]] = {}
        self._known: dict[tuple[str, str], ResolvedTarget | None] = {}

    def _file_imports(self, rel: str) -> dict[str, tuple[str, str | None]]:
        """Map each imported local name to ``(module, exported name or None for default)``."""
        if rel in self._imports:
            return self._imports[rel]
        out = self._imports[rel] = {}
        if (loaded := self._load(rel)) is None:
            return out
        src, root = loaded
        bound = self._bound[rel] = Counter()
        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type == "variable_declarator" and (info := _require_import_info(n, src)):
                for sym, local in info[1]:
                    bound[local] += 1
                    entry = (info[0], sym)
                    # Two scopes binding one name to different modules: trust neither.
                    out[local] = entry if out.get(local, entry) == entry else ("", None)
                continue
            if n.type in (
                "variable_declarator",
                "function_declaration",
                "class_declaration",
                "assignment_expression",
            ):
                name = n.child_by_field_name("name") or n.child_by_field_name("left")
                if name is not None:
                    if name.type == "member_expression":
                        bound[_get_node_text(name, src)] += 1
                    else:
                        names: set[str] = set()
                        _collect_pattern_names(name, src, names)
                        for bname in names:
                            bound[bname] += 1
            elif n.type in ("required_parameter", "optional_parameter"):
                names = set()
                _collect_pattern_names(n, src, names)
                for bname in names:
                    bound[bname] += 1
            elif n.type == "formal_parameters":
                names = set()
                for c in n.named_children:
                    if c.type not in ("required_parameter", "optional_parameter"):
                        _collect_pattern_names(c, src, names)
                for bname in names:
                    bound[bname] += 1
            elif n.type == "arrow_function":
                names = set()
                _collect_pattern_names(n.child_by_field_name("parameter"), src, names)
                for bname in names:
                    bound[bname] += 1
            if n.type == "import_statement" and (s := n.child_by_field_name("source")):
                spec = _get_node_text(s, src).strip("'\"`")
                specifiers, namespace = _import_specifiers(n, src)
                if namespace:
                    bound[namespace] += 1
                    out[namespace] = (spec, "*")
                for sp in specifiers:
                    named = sp.child_by_field_name("name")
                    alias = sp.child_by_field_name("alias") or named or sp
                    sym = _get_node_text(named, src) if named else None
                    bound[_get_node_text(alias, src)] += 1
                    out[_get_node_text(alias, src)] = (spec, None if sym == "default" else sym)
        return out

    def __call__(
        self, name: str, from_file: str, _seen: set[tuple[str, str]] | None = None
    ) -> ResolvedTarget | None:
        if name in self.inline:
            fp, text = self.inline[name]
            return ResolvedTarget("function", file_path=fp, source=text, symbol=name)
        if _seen is None:
            if (name, from_file) not in self._known:
                self._known[name, from_file] = self._find(name, from_file, None)
            return self._known[name, from_file]
        return self._find(name, from_file, _seen)

    def _find(
        self, name: str, from_file: str, _seen: set[tuple[str, str]] | None
    ) -> ResolvedTarget | None:
        if name.startswith("require:"):
            return self.exported(name[8:], None, "", from_file, _seen)
        head, _, rest = name.partition(".")
        entry = self._file_imports(from_file).get(head)
        bound = self._bound.get(from_file, Counter())
        if bound[head] > 1 or (rest and bound[name] > 0):
            return None  # shadowed or reassigned: which one runs is not known
        if entry is None:
            if head != "module" and (loaded := self._load(from_file)):
                found = _find_decl(loaded[1], name) is not None
                src = loaded[0]
                return ResolvedTarget("function", None, from_file, src, name) if found else None
            return None
        return self.exported(*entry, rest, from_file, _seen)

    def exported(
        self,
        spec: str,
        sym: str | None,
        rest: str,
        from_file: str,
        _seen: set[tuple[str, str]] | None = None,
    ) -> ResolvedTarget | None:
        ok, target, _ = self._resolve_import(spec, posixpath.dirname(from_file))
        if sym == "*":
            sym, _, rest = rest.partition(".")
        if not ok:
            if spec.startswith(".") or not spec:
                return None
            member = f"{spec}.{rest or sym}"
            if member in _LIBRARY_MEMBERS:
                lib = member
            elif (
                rest
                or (spec == "express-jwt" and sym not in (None, "expressjwt"))
                or (spec == "express-basic-auth" and sym is not None)
            ):
                lib = ""
            else:
                lib = spec
            named = f"{spec}.{rest or sym or 'default'}"
            return ResolvedTarget("library", library_name=lib, symbol=named)
        target, sym = self._barrel(target, sym)
        if (loaded := self._load(target)) is None:
            return None
        self._file_imports(target)
        target_bound = self._bound.get(target, Counter())
        if sym is None:
            decl = _unwrap_ts_value(_find_decl(loaded[1], "default"))
            named = decl if decl is None or decl.type == "identifier" else None
            sym = _get_node_text(named, loaded[0]) if named else "default"
            if named and sym in self._file_imports(target):
                seen = set(_seen or ())
                if (target, sym) in seen:
                    return None
                seen.add((target, sym))
                return self(f"{sym}.{rest}" if rest else sym, target, seen)
        if target_bound[sym.partition(".")[0]] > 1:
            return None
        full = f"{sym}.{rest}" if rest else sym
        return ResolvedTarget("function", file_path=target, source=loaded[0], symbol=full)

    def is_bound(self, name: str, from_file: str) -> bool:
        self._file_imports(from_file)
        return self._bound.get(from_file, {}).get(name, 0) > 0


_NEST_CHECKS = (b"canActivate", b"handleRequest")
# Code that can replace a method of a guard class, or give every request a login header.
_NEST_PATCH = re.compile(
    rb"prototype|__proto__|PrototypeOf"
    rb"|(?:\.|\[\s*['\"])(?:canActivate|handleRequest)(?:['\"]\s*\])?\s*=[^=>]"
    rb"|(?:assign|definePropert\w+|Reflect\.set)\s*\([^;]{0,300}?(?:canActivate|handleRequest)"
)
_NEST_LOGIN_SET = re.compile(
    rb"(?:\breq(?:uest)?|getRequest(?:<[^<>()]*>)?\([^)]*\))\.headers(?:\.|\[\s*['\"])"
    rb"authorization(?:['\"]\s*\])?\s*(?:\|\||\?\?)?=[^=]",
    re.I,
)


def _simple_param_names(method: Node, src: bytes) -> list[str] | None:
    """Return simple identifier parameter names of a method, or None if any is complex."""
    params = method.child_by_field_name("parameters")
    if params is None:
        return []
    out: list[str] = []
    for p in params.named_children:
        if p.type == "comment":
            continue
        if p.type in ("required_parameter", "optional_parameter"):
            pat = p.child_by_field_name("pattern")
            if (
                pat is None
                or pat.type != "identifier"
                or p.child_by_field_name("value") is not None
            ):
                return None
            out.append(_get_node_text(pat, src).strip())
        elif p.type == "identifier":
            out.append(_get_node_text(p, src).strip())
        else:
            return None
    return out


def _is_ctx_call(node: Node, ctx_param: str, method_name: str, src: bytes) -> bool:
    """Return True when ``node`` is ``<ctx_param>.<method_name>()``."""
    node = _unwrap_ts_value(node)
    if node is None or node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    if fn is None or fn.type != "member_expression":
        return False
    obj = fn.child_by_field_name("object")
    prop = fn.child_by_field_name("property")
    if (
        obj is None
        or obj.type != "identifier"
        or _get_node_text(obj, src).strip() != ctx_param
        or prop is None
        or _get_node_text(prop, src).strip() != method_name
    ):
        return False
    return len(_arg_nodes(node.child_by_field_name("arguments"))) == 0


class _NestGuards:
    """Which guard classes surely refuse a caller with no login, judged from their code."""

    def __init__(self, names: _GuardNames, project: Callable[[], list[bytes]]) -> None:
        self._names, self._project = names, project
        self._known: dict[
            tuple[str, str, bool], tuple[bool, tuple[tuple[str | None, bool], ...]]
        ] = {}
        self._code: list[bytes] | None = None

    def _is_library(self, name: str, rel: str, symbol: str) -> bool:
        made = self._names(name, rel)
        return made is not None and made.kind == "library" and made.symbol == symbol

    def refuses(self, name: str, rel: str, route_meta: _NestRouteMeta | None = None) -> bool:
        """Whether ``@UseGuards(name)`` in file ``rel`` turns away every caller with no login."""
        made = self._names(name, rel)
        if made is None or made.kind != "function" or not made.file_path:
            return False
        key = (made.file_path, made.symbol or name, made.file_path == rel)
        if key not in self._known:
            ok, reqs, helpers = self._judge(*key)
            safe = ok and not self._changed(key[1].encode(), tuple(h.encode() for h in helpers))
            self._known[key] = (safe, reqs)
        safe, reqs = self._known[key]
        if not safe or not self._is_library("UseGuards", rel, "@nestjs/common.UseGuards"):
            return False
        if not reqs:
            return True
        if route_meta is None or route_meta.tainted:
            return False
        for m_key, is_override in reqs:
            if m_key is None:
                return False
            val = route_meta.lookup(m_key, is_override)
            if val is _META_UNKNOWN:
                return False
            if val is not _META_UNDEFINED and bool(val):
                return False
        return True

    def _changed(self, cls: bytes, helpers: tuple[bytes, ...] = ()) -> bool:
        """Whether some file may patch the class, swap it, or write the login header itself."""
        if self._code is None:
            self._code = self._project()
        swap = re.compile(rb"\bprovide\s*:\s*" + re.escape(cls) + rb"\b")
        sub = re.compile(rb"\bextends\s+" + re.escape(cls) + rb"\b")
        names = (cls, *_NEST_CHECKS, *helpers)
        helper_patch = (
            re.compile(
                rb"(?:\.|\[\s*['\"])(?:"
                + b"|".join(re.escape(h) for h in helpers)
                + rb")(?:['\"]\s*\])?\s*=[^=>]"
                rb"|(?:assign|definePropert\w+|Reflect\.set)\s*\([^;]{0,300}?(?:"
                + b"|".join(re.escape(h) for h in helpers)
                + rb")"
            )
            if helpers
            else None
        )
        return any(
            swap.search(t)
            or sub.search(t)
            or _NEST_LOGIN_SET.search(t)
            or (_NEST_PATCH.search(t) and any(w in t for w in names))
            or (helper_patch is not None and helper_patch.search(t))
            for t in self._code
        )

    def _judge(
        self, fp: str, cls: str, local: bool
    ) -> tuple[bool, tuple[tuple[str | None, bool], ...], tuple[str, ...]]:
        src, root = self._names._load(fp) or (b"", None)
        if root is None:
            return False, (), ()

        def text(n: Node | None) -> str:
            return _get_node_text(n, src) if n else ""

        self._names._file_imports(fp)
        named = [n for n in _walk(root) if n.type == "type_identifier" and text(n) == cls]
        named = [n for n in named if n.parent and n.parent.child_by_field_name("name") == n]
        found = [
            (n, decs)
            for n, decs in _collect_nestjs_classes(root)
            if named[:1] == [n.child_by_field_name("name")]
        ]
        if len(named) != 1 or not found:
            return False, (), ()
        node, decs = found[0]
        # The class's own declaration counts as one binding; any other binding shadows it.
        own = 1 if node.type == "class_declaration" else 0
        if self._names._bound[fp][cls] > own:
            return False, (), ()
        exported = node.parent is not None and node.parent.type == "export_statement"
        body = node.child_by_field_name("body")
        members = [c for c in body.named_children if c.type != "comment"] if body else []
        if not (local or exported) or any(
            _decorator_name_and_args(d, src)[0] != "Injectable"
            or not self._is_library("Injectable", fp, "@nestjs/common.Injectable")
            for d in decs
        ):
            return False, (), ()
        if _nestjs_class_has_extends(node):
            ok, reqs = self._judge_passport_subclass(node, members, fp, root, src)
            return ok, reqs, ()
        if self._is_library("Reflector", fp, "@nestjs/core.Reflector") and re.search(
            r"\bReflector\b", text(node)
        ):
            return False, (), ()
        checks = [m for m in members if text(m.child_by_field_name("name")) == "canActivate"]
        if (
            [m.type for m in checks] != ["method_definition"]
            or any(c.type in ("static", "get", "set", "*") for c in checks[0].children)
            or re.search(r"\b(arguments|eval)\b", text(checks[0]))
        ):
            return False, (), ()
        called_helpers = {
            text(fn.child_by_field_name("property"))
            for n in _walk(checks[0])
            if n.type == "call_expression"
            and (fn := n.child_by_field_name("function")) is not None
            and fn.type == "member_expression"
            and (obj := fn.child_by_field_name("object")) is not None
            and obj.type == "this"
        }
        helpers_seen: set[str] = set()
        for m in members:
            if m in checks:
                continue
            block = m.child_by_field_name("body")
            if text(m.child_by_field_name("name")) == "constructor" and block:
                if block.named_children or re.search(r"\bcanActivate\b", text(m)):
                    return False, (), ()
                continue
            h_name = text(m.child_by_field_name("name"))
            is_private = any(
                c.type == "accessibility_modifier" and text(c) == "private" for c in m.children
            )
            if (
                m.type != "method_definition"
                or not is_private
                or any(c.type in ("static", "get", "set", "*", "override") for c in m.children)
                or h_name not in called_helpers
                or h_name in helpers_seen
                or re.search(r"\b(arguments|eval)\b", text(m))
            ):
                return False, (), ()
            helpers_seen.add(h_name)
        target = ResolvedTarget("function", None, fp, src, f"{cls}.canActivate")
        ctx = _ResolveContext(self._names, NEST_GUARD_SEMANTICS)
        outs, _ = TypeScriptReader().analyze_function(target, GuardRef(cls, fp), ctx, 0)
        return outs == ["refused_auth"], (), tuple(sorted(helpers_seen))

    def _judge_passport_subclass(
        self, node: Node, members: list[Node], fp: str, root: Node, src: bytes
    ) -> tuple[bool, tuple[tuple[str | None, bool], ...]]:
        """Judge an ``AuthGuard('...')`` subclass with ``canActivate``/``handleRequest``."""
        text = lambda n: _get_node_text(n, src) if n else ""  # noqa: E731
        base = next(c for c in _walk(node) if c.type == "extends_clause")
        value = base.child_by_field_name("value") or base
        callee = text(value.child_by_field_name("function"))
        if not (
            _is_proven_nestjs_passport_guard(value, src, {callee})
            and self._is_library(callee, fp, "@nestjs/passport.AuthGuard")
        ):
            return False, ()
        if not members:
            return True, ()
        ctor: Node | None = None
        can_act: Node | None = None
        handle_req: Node | None = None
        for m in members:
            if m.type != "method_definition" or any(
                c.type in ("static", "get", "set", "*") for c in m.children
            ):
                return False, ()
            mname = text(m.child_by_field_name("name"))
            if mname == "constructor" and ctor is None:
                ctor = m
            elif mname == "canActivate" and can_act is None:
                can_act = m
            elif mname == "handleRequest" and handle_req is None:
                handle_req = m
            else:
                return False, ()
        if can_act is None and handle_req is None:
            return False, ()
        reflector_names: set[str] = set()
        if ctor is not None:
            c_body = ctor.child_by_field_name("body")
            stmts = [c for c in c_body.named_children if c.type != "comment"] if c_body else []
            if len(stmts) > 1 or (
                len(stmts) == 1
                and not (
                    stmts[0].type == "expression_statement"
                    and (expr := stmts[0].named_children[:1])
                    and expr[0].type == "call_expression"
                    and (fn := expr[0].child_by_field_name("function")) is not None
                    and fn.type == "super"
                )
            ):
                return False, ()
            if params := ctor.child_by_field_name("parameters"):
                for p in params.named_children:
                    if p.type not in ("required_parameter", "optional_parameter"):
                        continue
                    is_prop = any(
                        c.type == "accessibility_modifier" or text(c) == "readonly"
                        for c in p.children
                    )
                    pat = p.child_by_field_name("pattern")
                    ta = p.child_by_field_name("type") or next(
                        (c for c in p.children if c.type == "type_annotation"), None
                    )
                    t_id = (
                        next((n for n in _walk(ta) if n.type == "type_identifier"), None)
                        if ta
                        else None
                    )
                    if (
                        is_prop
                        and pat is not None
                        and pat.type == "identifier"
                        and t_id is not None
                        and self._is_library(text(t_id).strip(), fp, "@nestjs/core.Reflector")
                    ):
                        reflector_names.add(text(pat).strip())
        local_consts = _collect_module_const_strings(root, src)
        _rewrites = {
            "assignment_expression",
            "augmented_assignment_expression",
            "update_expression",
        }
        for body in (can_act, handle_req):
            if body is not None and any(n.type in _rewrites for n in _walk(body)):
                return False, ()
        reqs: list[tuple[str | None, bool]] = []
        if can_act is not None:
            if re.search(r"\b(arguments|eval)\b", text(can_act)):
                return False, ()
            c_params = _simple_param_names(can_act, src)
            if c_params is None or len(c_params) != 1:
                return False, ()
            if not self._analyze_passport_method(
                can_act, "canActivate", c_params, reflector_names, fp, root, src, local_consts, reqs
            ):
                return False, ()
        if handle_req is not None:
            if re.search(r"\b(arguments|eval)\b", text(handle_req)):
                return False, ()
            h_params = _simple_param_names(handle_req, src)
            if h_params is None or len(h_params) < 2:
                return False, ()
            if not self._analyze_passport_method(
                handle_req,
                "handleRequest",
                h_params,
                reflector_names,
                fp,
                root,
                src,
                local_consts,
                reqs,
            ):
                return False, ()
        return True, tuple(reqs)

    def _analyze_passport_method(
        self,
        method: Node,
        kind: str,
        params: list[str],
        reflector_names: set[str],
        fp: str,
        root: Node,
        src: bytes,
        local_consts: dict[str, str],
        reqs: list[tuple[str | None, bool]],
    ) -> bool:
        """Verify every non-bypassed path delegates to super."""
        body = method.child_by_field_name("body")
        if body is None or body.type != "statement_block":
            return False
        ctx_param = (
            params[0] if kind == "canActivate" else (params[3] if len(params) >= 4 else None)
        )

        def _is_super_return(ret_node: Node) -> bool:
            val = _unwrap_ts_value(
                next((c for c in ret_node.named_children if c.type != "comment"), None)
            )
            if val is None or val.type != "call_expression":
                return False
            fn = val.child_by_field_name("function")
            if fn is None or fn.type != "member_expression":
                return False
            obj = fn.child_by_field_name("object")
            prop = fn.child_by_field_name("property")
            if obj is None or obj.type != "super" or prop is None:
                return False
            if _get_node_text(prop, src).strip() != kind:
                return False
            args = _arg_nodes(val.child_by_field_name("arguments"))
            return len(args) == len(params) and all(
                a.type == "identifier" and _get_node_text(a, src).strip() == p
                for a, p in zip(args, params, strict=True)
            )

        def _is_built_guard(stmts: list[Node]) -> bool:
            if not params:
                return False
            m = re.fullmatch(
                r"const (\w+) = (\w+)\((['\"])([\w-]+)\3\);?"
                r" return new \1\(\)\.canActivate\((\w+)\);?",
                " ".join(" ".join(_get_node_text(x, src).split()) for x in stmts),
            )
            return bool(
                m
                and m[4].lower() != "anonymous"
                and m[2] != params[0]
                and m[5] == params[0]
                and self._is_library(m[2], fp, "@nestjs/passport.AuthGuard")
            )

        def _only_reads(cond: Node | None) -> bool:
            for n in _walk(cond) if cond is not None else ():
                if n.type in ("new_expression", "await_expression"):
                    return False
                if n.type == "call_expression" and not (
                    (ctx_param and _is_ctx_call(n, ctx_param, "switchToHttp", src))
                    or re.fullmatch(
                        rf"{re.escape(ctx_param or '-')}\.switchToHttp\(\)\.getRequest\(\)",
                        re.sub(r"\s+|<[^<>()]*>", "", _get_node_text(n, src)),
                    )
                ):
                    return False
            return True

        def _is_bypass_return(stmt: Node) -> bool:
            stmts = (
                [c for c in stmt.named_children if c.type != "comment"]
                if stmt.type == "statement_block"
                else [stmt]
            )
            if len(stmts) != 1 or stmts[0].type != "return_statement":
                return False
            val = _unwrap_ts_value(
                next((c for c in stmts[0].named_children if c.type != "comment"), None)
            )
            if val is None:
                return False
            if kind == "canActivate":
                return val.type == "true"
            return val.type == "identifier" and _get_node_text(val, src).strip() == params[1]

        def _check_block(
            stmts: list[Node], block_meta_vars: dict[str, tuple[str | None, bool]]
        ) -> bool:
            if kind == "canActivate" and len(stmts) == 2 and _is_built_guard(stmts):
                return True
            for st in stmts:
                if st.type == "return_statement":
                    return _is_super_return(st)
                if st.type == "throw_statement":
                    return True
                if st.type == "lexical_declaration":
                    if not st.children or st.children[0].type != "const":
                        return False
                    decls = [c for c in st.named_children if c.type == "variable_declarator"]
                    if len(decls) != 1:
                        return False
                    v_name = decls[0].child_by_field_name("name")
                    if v_name is None or v_name.type != "identifier":
                        return False
                    read = self._extract_reflector_read(
                        decls[0].child_by_field_name("value"),
                        reflector_names,
                        ctx_param,
                        fp,
                        root,
                        src,
                        local_consts,
                    )
                    if read is None:
                        return False
                    block_meta_vars[_get_node_text(v_name, src).strip()] = read
                    continue
                if st.type == "if_statement":
                    cond = _unwrap_ts_value(st.child_by_field_name("condition"))
                    cons = st.child_by_field_name("consequence")
                    alt = st.child_by_field_name("alternative")
                    if alt is None and cons is not None and _is_bypass_return(cons):
                        read = None
                        if cond is not None and cond.type == "identifier":
                            read = block_meta_vars.get(_get_node_text(cond, src).strip())
                        elif cond is not None:
                            read = self._extract_reflector_read(
                                cond, reflector_names, ctx_param, fp, root, src, local_consts
                            )
                        if read is None:
                            return False
                        reqs.append(read)
                        continue
                    if cons is None or not _only_reads(cond):
                        return False
                    cons_stmts = (
                        [c for c in cons.named_children if c.type != "comment"]
                        if cons.type == "statement_block"
                        else [cons]
                    )
                    kept = len(reqs)
                    if not _check_block(cons_stmts, dict(block_meta_vars)):
                        del reqs[kept:]
                        read = (
                            block_meta_vars.get(_get_node_text(cond, src).strip())
                            if cond is not None and cond.type == "identifier"
                            else None
                        )
                        if read is None:
                            return False
                        reqs.append(read)
                    if alt is not None:
                        alt_body = next(
                            (c for c in alt.named_children if c.type != "comment"), None
                        )
                        if alt_body is None:
                            return False
                        alt_stmts = (
                            [c for c in alt_body.named_children if c.type != "comment"]
                            if alt_body.type == "statement_block"
                            else [alt_body]
                        )
                        return _check_block(alt_stmts, dict(block_meta_vars))
                    continue
                return False
            return False

        top_stmts = [c for c in body.named_children if c.type != "comment"]
        return _check_block(top_stmts, {})

    def _extract_reflector_read(
        self,
        expr: Node | None,
        reflector_names: set[str],
        ctx_param: str | None,
        fp: str,
        root: Node,
        src: bytes,
        local_consts: dict[str, str],
    ) -> tuple[str | None, bool] | None:
        """Extract ``(resolved_key_or_None, is_getAllAndOverride)`` from a Reflector call."""
        expr = _unwrap_ts_value(expr)
        if expr is None or expr.type != "call_expression" or ctx_param is None:
            return None
        fn = expr.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            return None
        obj = fn.child_by_field_name("object")
        prop = fn.child_by_field_name("property")
        if obj is None or obj.type != "member_expression" or prop is None:
            return None
        this_n = obj.child_by_field_name("object")
        ref_prop = obj.child_by_field_name("property")
        if (
            this_n is None
            or this_n.type != "this"
            or ref_prop is None
            or _get_node_text(ref_prop, src).strip() not in reflector_names
        ):
            return None
        method = _get_node_text(prop, src).strip()
        args = _arg_nodes(expr.child_by_field_name("arguments"))
        if len(args) != 2:
            return None
        if method == "getAllAndOverride":
            target = _unwrap_ts_value(args[1])
            if target is None or target.type != "array":
                return None
            elems = [c for c in target.named_children if c.type != "comment"]
            if len(elems) != 2 or not (
                _is_ctx_call(elems[0], ctx_param, "getHandler", src)
                and _is_ctx_call(elems[1], ctx_param, "getClass", src)
            ):
                return None
        elif method == "get":
            if not _is_ctx_call(args[1], ctx_param, "getHandler", src):
                return None
        else:
            return None
        key = _resolve_nest_const_str(args[0], fp, root, src, self, local_consts)
        return key, method == "getAllAndOverride"


def _express_guard_refs(
    nodes: list[Node], rel_path: str, source_bytes: bytes, names: _GuardNames
) -> list[GuardRef]:
    """Turn the arguments before an Express handler into guards, in order."""
    refs: list[GuardRef] = []
    for node in nodes:
        u = _unwrap_ts_value(node) or node
        text = _get_node_text(u, source_bytes).strip()
        if u.type == "array":
            refs += _express_guard_refs(u.named_children, rel_path, source_bytes, names)
        elif u.type == "spread_element":
            made = names(text[3:], rel_path)
            held = (
                _unwrap_ts_value(_find_decl(_root(made.file_path or "", made.source), made.symbol))
                if made and made.source
                else None
            )
            if held is not None and held.type == "array":
                refs += _express_guard_refs([held], made.file_path, made.source, names)
            else:
                refs.append(GuardRef("?", rel_path))
        elif spec := _require_call_path(u, source_bytes):
            refs.append(GuardRef(f"require:{spec}", rel_path, symbol=spec))
        elif u.type in _INLINE_FN_TYPES:
            key = f"__guard_{rel_path}_{u.start_byte}"
            key = re.sub(r"\W", "_", key)
            names.inline[key] = (rel_path, f"const {key} = {text};")
            refs.append(GuardRef(key, rel_path, symbol=f"<inline>@L{u.start_point[0] + 1}"))
        elif u.type == "call_expression":
            fn = _unwrap_ts_value(u.child_by_field_name("function"))
            fn_text = _get_node_text(fn, source_bytes).strip() if fn else text
            refs.append(GuardRef(fn_text, rel_path, call_text=text))
        elif u.type != "comment":
            refs.append(GuardRef(text, rel_path))
    return refs


@dataclass(frozen=True)
class _Spot:
    """Where a call sits, so source order is trusted only when it is execution order."""

    pos: int
    fn: int
    block: tuple[int, int]

    @classmethod
    def of(cls, call: Node) -> _Spot:
        prop = (call.child_by_field_name("function") or call).child_by_field_name("property")
        block: Node | None = None
        prev = call
        cur = call.parent
        while cur is not None and cur.type not in _FN_SCOPE_TYPES and cur.parent is not None:
            if block is None and cur.type in _CONDITIONAL_TYPES:
                block = prev
            prev = cur
            cur = cur.parent
        block = block or cur or call
        start = cur.start_byte if cur else 0
        return cls((prop or call).start_byte, start, (block.start_byte, block.end_byte))

    def runs_before(self, other: _Spot) -> bool | None:
        """True or False when certain; None when another branch or function decides."""
        if self.fn != other.fn:
            return None
        if self.pos > other.pos:
            return False
        return True if self.block[0] <= other.pos < self.block[1] else None


# An Express path: ``(prefix, "path" | "exact" | "any", case_insensitive)``, or None if unreadable.
_Scope = tuple[str, str, bool] | None
_CONDITIONAL_TYPES = {
    "if_statement",
    "else_clause",
    "ternary_expression",
    "binary_expression",
    "for_statement",
    "for_in_statement",
    "while_statement",
    "switch_case",
    "try_statement",
    "catch_clause",
    "switch_default",
    "do_statement",
}
_PREFIX_REGEX = re.compile(
    r"\^(\\/(?:\\[/.-]|[\w/-]|\((?:\?:)?(?:\\[/.-]|[\w/|-])+\))*)(\.\*\$?|\(\.\*\)\$?|\$)?"
)


@dataclass
class _ExpressLayers:
    """What Express runs before a route, collected per ``(file, receiver)``."""

    uses: dict[tuple[str, str], list[tuple[_Spot, list[_Scope], list[GuardRef], bool]]] = field(
        default_factory=dict
    )
    mounts: dict[tuple[str, str, str, str, str | None], Any] = field(default_factory=dict)
    routers: dict[str, set[str]] = field(default_factory=dict)
    apps: set[tuple[str, str]] = field(default_factory=set)
    aliases: dict[tuple[str, str], str] = field(default_factory=dict)
    semantics: FrameworkSemantics = EXPRESS_SEMANTICS
    # Apps mounted somewhere, and whether a mount could not be read: then no path is complete.
    mounted: set[tuple[str, str]] = field(default_factory=set)
    loose: bool = False
    hono: HonoProject | None = None
    error_handlers: dict[
        tuple[str, str],
        list[tuple[_Spot, dict[tuple[str, str, str], int], set[tuple[str, str, str]]]],
    ] = field(default_factory=dict)

    def add_mount(self, key: tuple[str, str, str, str, str | None], spot: _Spot | str) -> None:
        """Record where a router is mounted; two spots for one key leave the order unknown."""
        self.mounts[key] = None if key in self.mounts else spot

    def guards(
        self, key: tuple[str, str], at: _Spot | None, path: str, names: _GuardNames
    ) -> list[GuardRef]:
        """Guards on ``key`` that cover ``path`` at ``at``; an uncertain one becomes unknown."""
        out: list[GuardRef] = []
        for spot, scopes, refs, bare in self.uses.get(key, ()):
            hits = {_scope_covers(sc, path) for sc in scopes}
            covers = True if True in hits else None if None in hits else False
            before = spot.runs_before(at) if at else None
            if covers is False or before is False:
                continue
            if bare and len(refs) > 1:
                # ``use(x, guard)``: ``x`` may be a path we could not read.
                first = resolve_guards(refs[:1], names, self.semantics, None, None, self.hono)
                covers = None if first.reason == AUTH_REASON_UNRESOLVED_GUARD else covers
            refs = [r for r in refs if not self.is_router(r, names)]
            if covers and before:
                out += refs
            elif None in scopes:
                out.append(GuardRef("?", key[0]))
            elif refs:
                got = resolve_guards(refs, names, self.semantics, None, None, self.hono)
                if got.status != AUTH_STATUS_PUBLIC or got.writes:
                    out.append(GuardRef("?", key[0]))
        return out

    def is_router(self, ref: GuardRef, names: _GuardNames) -> bool:
        if ref.call_text is not None:
            return False
        if ref.name in self.routers.get(ref.file_path, ()):
            return True
        target = names(ref.name, ref.file_path)
        if target is None or target.file_path in (None, ref.file_path):
            return False
        tfp = target.file_path
        routers = self.routers.get(tfp, ())
        if not routers:
            return False
        sym = self.aliases.get((tfp, target.symbol or ""), target.symbol or "")
        if sym in routers:
            return True
        return sym == "default" and ("default" in routers or "__default__" in routers)


def _regex_scopes(pattern: str, flags: str) -> list[_Scope]:
    """Expand a literal-prefix path regex; anything else is unreadable."""
    m = _PREFIX_REGEX.fullmatch(pattern)
    if m is None or set(flags) - {"i"}:
        return [None]
    parts = re.split(r"\((?:\?:)?(.*?)\)", m.group(1).replace("\\", ""))
    options = [p.split("|") if i % 2 else [p] for i, p in enumerate(parts)]
    if math.prod(map(len, options)) > 32:
        return [None]
    tail = m.group(2)
    ci = "i" in flags
    texts = ["".join(c) for c in itertools.product(*options)]
    return [
        (
            t,
            "any"
            if tail and tail != "$"
            else "exact"
            if tail == "$" or t.endswith("/")
            else "path",
            ci,
        )
        for t in texts
    ]


def _express_scopes(
    arg: Node | None, module_consts: dict[str, str], source_bytes: bytes
) -> list[_Scope] | None:
    """Read the path argument of ``use``, or None when ``arg`` is not a path."""
    u = _unwrap_ts_value(arg)
    if u is None:
        return None
    if (text := _extract_literal_or_default_string(u, module_consts, source_bytes)) is not None:
        return [(text, "path", True)]
    if u.type == "regex":
        pattern, _, flags = _get_node_text(u, source_bytes).strip()[1:].rpartition("/")
        return _regex_scopes(pattern, flags)
    if u.type == "array":
        items = [_express_scopes(c, module_consts, source_bytes) for c in u.named_children]
        if any(items):
            return [sc for item in items for sc in (item or [None])]
    return None


def _scope_covers(scope: _Scope, route: str) -> bool | None:
    if scope is None:
        return None
    prefix, mode, ci = scope
    if ci:
        prefix = prefix.lower()
        route = route.lower()
    route = "/" + route.lstrip("/")
    if mode != "path":
        if route.startswith(prefix) if mode == "any" else route == prefix:
            return True
        return None if re.search(r"[:*?(]", route) or re.search(r"[:*?(]", prefix) else False
    want = [p for p in prefix.removesuffix("/*").split("/") if p and prefix != "*"]
    have = [p for p in route.split("/") if p]
    for i, w in enumerate(want):
        if re.search(r"[*?+()]", w) or (i < len(have) and re.search(r"[:*?(]", have[i])):
            return None
        if i >= len(have) or (not w.startswith(":") and w != have[i]):
            return False
    if prefix.endswith("/*") and not (len(have) > len(want) or route.endswith("/")):
        # Express ``/x/*`` never matches bare ``/x``; Hono scopes never reach here with ``/*``.
        return None if re.search(r"[:*?(]", route) else False
    return True


def _fn_params_list(fn_node: Node, src: bytes) -> list[str] | None:
    params_node = fn_node.child_by_field_name("parameters")
    if params_node is None:
        return None
    out: list[str] = []
    for c in params_node.named_children:
        if c.type == "comment":
            continue
        pat = c.child_by_field_name("pattern") or c
        out.append(_get_node_text(pat, src).strip())
    return out


def _err_prop_of(node: Node | None, err_name: str, src: bytes) -> str | None:
    if node is None or node.type != "member_expression":
        return None
    obj = node.child_by_field_name("object")
    prop = node.child_by_field_name("property")
    if obj is None or prop is None or _get_node_text(obj, src).strip() != err_name:
        return None
    pname = _get_node_text(prop, src).strip()
    return pname if pname in {"type", "code", "name"} else None


def _calls_name(node: Node, name: str, src: bytes) -> bool:
    for sub in _walk(node):
        if sub.type == "call_expression":
            fn = sub.child_by_field_name("function")
            if fn is not None and _get_node_text(fn, src).strip() == name:
                return True
    return False


def _res_status_arg(sub: Node, res_name: str, src: bytes) -> Node | None:
    """Return arg when ``sub`` is ``res.sendStatus(x)`` or chained ``res.status(x).send(...)``."""
    if sub.type != "call_expression":
        return None
    fn = sub.child_by_field_name("function")
    if fn is None or fn.type != "member_expression":
        return None
    obj = fn.child_by_field_name("object")
    prop = fn.child_by_field_name("property")
    if obj is None or prop is None or _get_node_text(obj, src).strip() != res_name:
        return None
    pname = _get_node_text(prop, src).strip()
    if pname not in {"status", "sendStatus"}:
        return None
    if pname == "status":
        p = sub.parent
        pp = p.parent if p is not None else None
        if (
            p is None
            or p.type != "member_expression"
            or p.child_by_field_name("object") != sub
            or pp is None
            or pp.type != "call_expression"
            or pp.child_by_field_name("function") != p
        ):
            return None
        send_prop = p.child_by_field_name("property")
        if send_prop is None or _get_node_text(send_prop, src).strip() not in {
            "send",
            "json",
            "end",
            "jsonp",
            "sendFile",
            "redirect",
            "render",
        }:
            return None
    args = _arg_nodes(sub.child_by_field_name("arguments"))
    return _unwrap_ts_value(args[0]) if args else None


def _res_status_codes(node: Node, res_name: str, src: bytes) -> list[int]:
    """Return literal status codes from unconditional top-level status-sending calls in ``node``."""
    stmts = list(node.named_children) if node.type in {"statement_block", "switch_case"} else [node]
    skip = _CONDITIONAL_TYPES | _FN_SCOPE_TYPES
    codes: list[int] = []
    stack = [s for s in reversed(stmts) if s.type not in skip]
    while stack:
        sub = stack.pop()
        if sub.type in skip:
            continue
        lit = _res_status_arg(sub, res_name, src)
        if lit is not None and lit.type == "number":
            txt = _get_node_text(lit, src).strip()
            if txt.isdigit():
                codes.append(int(txt))
        stack.extend(c for c in reversed(sub.named_children) if c.type not in skip)
    return codes


def _collect_express_error_handler(
    arg: Node,
    rel_path: str,
    src: bytes,
    names: _GuardNames,
    layers: _ExpressLayers,
    *,
    key: tuple[str, str] | None = None,
    spot: _Spot | None = None,
    record: bool = True,
) -> bool:
    """If ``arg`` is a 4-param Express error handler, record its tag->status mappings."""
    u = _unwrap_ts_value(arg)
    if u is None:
        return False
    fn_node = _inline_callback_node(u)
    fn_fp, fn_src = rel_path, src
    if fn_node is None and u.type in {"identifier", "member_expression"}:
        target = names(_get_node_text(u, src).strip(), rel_path)
        if target is None or target.kind != "function" or not target.source:
            return False
        fn_fp = target.file_path or rel_path
        fn_src = target.source if isinstance(target.source, bytes) else target.source.encode()
        root = _root(fn_fp, fn_src)
        decl = _find_decl(root, target.symbol or "")
        fn_node = _inline_callback_node(_unwrap_ts_value(decl)) if decl is not None else None
    if fn_node is None:
        return False
    params = _fn_params_list(fn_node, fn_src)
    if params is None or len(params) != 4:
        return False
    if not record or key is None or spot is None:
        return True
    err_name, _, res_name, next_name = params
    body = fn_node.child_by_field_name("body")
    if body is None:
        return True

    err_map: dict[tuple[str, str, str], int] = {}
    err_conflicts: set[tuple[str, str, str]] = set()

    def _instanceof_base(node: Node) -> str | None:
        """Class id an enclosing ``if (err instanceof X)`` requires; "" if none, None if unsure."""
        base = ""
        child, cur = node, node.parent
        while cur is not None and child != body:
            if cur.type == "if_statement":
                cond = _unwrap_ts_value(cur.child_by_field_name("condition"))
                op_n = cond.child_by_field_name("operator") if cond is not None else None
                if (
                    cond is not None
                    and cond.type == "binary_expression"
                    and op_n is not None
                    and _get_node_text(op_n, fn_src).strip() == "instanceof"
                ):
                    left = cond.child_by_field_name("left")
                    right = cond.child_by_field_name("right")
                    if (
                        base
                        or child != cur.child_by_field_name("consequence")
                        or left is None
                        or right is None
                        or _get_node_text(left, fn_src).strip() != err_name
                    ):
                        return None
                    tgt = names(_get_node_text(right, fn_src).strip(), fn_fp)
                    if tgt is None or tgt.kind != "function" or not tgt.symbol:
                        return None
                    base = f"{tgt.file_path or fn_fp}::{tgt.symbol}"
            child, cur = cur, cur.parent
        return base

    def _record(prop: str, tag: str, code: int, at: Node) -> None:
        if tag not in {"UNAUTHORIZED", "UNAUTHENTICATED", "FORBIDDEN"}:
            return
        if (base := _instanceof_base(at)) is None:
            return
        k = (prop, tag, base)
        if k in err_conflicts:
            return
        if code not in (401, 403) or (k in err_map and err_map[k] != code):
            err_map.pop(k, None)
            err_conflicts.add(k)
        else:
            err_map[k] = code

    def _enclosing_block(node: Node) -> Node:
        cur = node.parent
        while cur is not None and cur != body:
            if cur.type in {"statement_block", "if_statement", "switch_case"}:
                return cur
            cur = cur.parent
        return body

    fn_root = _root(fn_fp, fn_src)
    for sub in _walk(body):
        if (arg0 := _res_status_arg(sub, res_name, fn_src)) is not None:
            if _calls_name(_enclosing_block(sub), next_name, fn_src):
                continue
            tbl_sub = arg0
            if tbl_sub.type == "binary_expression":
                op_n = tbl_sub.child_by_field_name("operator")
                if op_n is not None and _get_node_text(op_n, fn_src).strip() in {"||", "??"}:
                    tbl_sub = _unwrap_ts_value(tbl_sub.child_by_field_name("left")) or tbl_sub
            if tbl_sub.type != "subscript_expression":
                continue
            if (
                err_prop := _err_prop_of(tbl_sub.child_by_field_name("index"), err_name, fn_src)
            ) is None:
                continue
            obj = _unwrap_ts_value(tbl_sub.child_by_field_name("object"))
            obj_src = fn_src
            if obj is not None and obj.type == "identifier":
                tbl_name = _get_node_text(obj, fn_src).strip()
                local_decl = _find_decl(fn_root, tbl_name)
                if local_decl is not None:
                    obj = _unwrap_ts_value(local_decl)
                elif (tbl_tgt := names(tbl_name, fn_fp)) is not None and tbl_tgt.source:
                    obj_src = (
                        tbl_tgt.source
                        if isinstance(tbl_tgt.source, bytes)
                        else tbl_tgt.source.encode()
                    )
                    t_root = _root(tbl_tgt.file_path or fn_fp, obj_src)
                    obj = _unwrap_ts_value(_find_decl(t_root, tbl_tgt.symbol or tbl_name))
            if obj is not None and obj.type == "object":
                for pair in obj.named_children:
                    if pair.type != "pair":
                        continue
                    k_n = pair.child_by_field_name("key")
                    v_n = _unwrap_ts_value(pair.child_by_field_name("value"))
                    if k_n is None or v_n is None or v_n.type != "number":
                        continue
                    key_str = _get_node_text(k_n, obj_src).strip().strip("'\"`")
                    val_txt = _get_node_text(v_n, obj_src).strip()
                    if val_txt.isdigit():
                        _record(err_prop, key_str, int(val_txt), sub)
        elif sub.type == "if_statement":
            cond = _unwrap_ts_value(sub.child_by_field_name("condition"))
            if cond is not None and cond.type == "binary_expression":
                op_n = cond.child_by_field_name("operator")
                if op_n is not None and _get_node_text(op_n, fn_src).strip() in {"==", "==="}:
                    left = cond.child_by_field_name("left")
                    right = cond.child_by_field_name("right")
                    tag_n = None
                    if (err_prop := _err_prop_of(left, err_name, fn_src)) is not None:
                        tag_n = right
                    elif (err_prop := _err_prop_of(right, err_name, fn_src)) is not None:
                        tag_n = left
                    if tag_n is not None and err_prop is not None and tag_n.type == "string":
                        tag = _string_value(tag_n, fn_src)
                        cons = sub.child_by_field_name("consequence")
                        if tag and cons is not None and not _calls_name(cons, next_name, fn_src):
                            for code in _res_status_codes(cons, res_name, fn_src):
                                _record(err_prop, tag, code, sub)
        elif sub.type == "switch_statement":
            val = _unwrap_ts_value(sub.child_by_field_name("value"))
            if (err_prop := _err_prop_of(val, err_name, fn_src)) is None:
                continue
            sw_body = sub.child_by_field_name("body")
            for case in sw_body.named_children if sw_body else ():
                if case.type != "switch_case":
                    continue
                cval = case.child_by_field_name("value")
                tag = _string_value(cval, fn_src) if cval is not None else None
                if tag and not _calls_name(case, next_name, fn_src):
                    for code in _res_status_codes(case, res_name, fn_src):
                        _record(err_prop, tag, code, sub)
    if err_map or err_conflicts:
        layers.error_handlers.setdefault(key, []).append((spot, err_map, err_conflicts))
    return True


def _apply_express_login(
    ep: dict[str, Any],
    chain: list[tuple[tuple[str, str], _Spot | None, str]],
    layers: _ExpressLayers,
    names: _GuardNames,
    *,
    trailing_slash: bool = False,
    unsure_prefix: bool = False,
) -> None:
    """Resolve a route's login from the app down to its own guards."""
    refs: list[GuardRef] = []
    for key, spot, path in reversed(chain):
        guard_path = f"{path}?" if trailing_slash else path
        refs += layers.guards(key, spot, guard_path, names)
    top, _, full = chain[-1]
    if top not in layers.apps or (layers.hono and top in layers.mounted):
        # Hono: whatever runs first in an app we did not see created or mounted may store a user.
        at = 0 if layers.hono else len(refs)
        refs.insert(at, GuardRef("?", ep["file_path"]))
    unsure = unsure_prefix or layers.loose or top in layers.mounted or top not in layers.apps
    route = None if unsure else (f"{full}?" if trailing_slash else full)
    refs += ep.pop("_express_guards", [])
    error_status_map: dict[tuple[str, str, str], int] = {}
    error_conflicts: set[tuple[str, str, str]] = set()
    for key, spot, _path in chain:
        for err_spot, err_map, err_conflicts_item in layers.error_handlers.get(key, ()):
            if (
                spot is None
                or spot.fn != err_spot.fn
                or spot.pos >= err_spot.pos
                or not (err_spot.block[0] <= spot.pos < err_spot.block[1])
            ):
                continue
            for k in err_conflicts_item:
                error_status_map.pop(k, None)
                error_conflicts.add(k)
            for k, code in err_map.items():
                if k in error_conflicts:
                    continue
                if k in error_status_map and error_status_map[k] != code:
                    error_status_map.pop(k, None)
                    error_conflicts.add(k)
                else:
                    error_status_map[k] = code
    login = resolve_guards(
        refs,
        names,
        layers.semantics,
        None,
        route,
        layers.hono,
        error_status_map=error_status_map,
    )
    status, reason = login.status, login.reason
    if layers.hono:
        ep["_stubs"] = login.stubs
    if status == AUTH_STATUS_PUBLIC:
        # The handler may still check login itself; this PR does not read it.
        status, reason = AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD
    ep["auth_status"], ep["auth_status_reason"] = status, reason
    symbols = login.auth_symbols if status == AUTH_STATUS_PROTECTED else []
    evidence = login.auth_evidence if status == AUTH_STATUS_PROTECTED else []
    ep["auth_symbols_json"] = json.dumps(symbols)
    if evidence:
        ep["auth_evidence"] = json.dumps(evidence)


def _apply_express_mount_prefixes(
    entrypoints: list[dict[str, Any]],
    express_mounts: list[tuple[Any, ...]],
    express_export_aliases: dict[tuple[str, str], str] | None = None,
    layers: _ExpressLayers | None = None,
    guard_names: _GuardNames | None = None,
    express_export_bindings: dict[tuple[str, str | None], str] | None = None,
    unknown_parents: set[tuple[str, str]] | None = None,
) -> None:
    """Compose Express/Hono mount prefixes and ordered guards via ``MountGraph``."""
    aliases = express_export_aliases or {}
    export_bindings = express_export_bindings or {}
    layers = layers or _ExpressLayers()
    graph: MountGraph[None] = MountGraph()
    for node in unknown_parents or ():
        graph.mark_unknown_parent(node)

    mount_edges: dict[
        tuple[tuple[str, str], tuple[str, str]],
        list[tuple[str | None, bool, _Spot | str | None]],
    ] = {}
    for raw_mount in express_mounts:
        if len(raw_mount) == 6:
            parent_file, parent_recv, prefix, kind, target, binding = raw_mount
            prefix_known = True
            spot: _Spot | str | None = layers.mounts.get(
                (parent_file, parent_recv, prefix or "", target, binding)
            )
        else:
            parent_file, parent_recv, prefix, prefix_known, kind, target, binding, spot = raw_mount
        parent_node = (parent_file, parent_recv)
        if kind == "local":
            child_nodes = [(parent_file, target)]
        elif binding is None:
            bound = export_bindings.get((target, None))
            if bound is not None:
                child_nodes = [(target, bound)]
            else:
                routers = sorted(layers.routers.get(target, ()))
                child_nodes = [(target, r) for r in routers] or [(target, "default")]
        else:
            resolved_binding = aliases.get((target, binding), binding)
            actual_recv = export_bindings.get((target, resolved_binding), resolved_binding)
            child_nodes = [(target, actual_recv)]
        order_pos = spot.pos if isinstance(spot, _Spot) else 0
        for child_node in child_nodes:
            graph.add_mount(
                parent_node,
                child_node,
                prefix=prefix,
                prefix_known=prefix_known,
                order_pos=order_pos,
            )
            mount_edges.setdefault((parent_node, child_node), []).append(
                (prefix, prefix_known, spot)
            )

    composed_eps: list[dict[str, Any]] = []
    for ep in entrypoints:
        recv = ep.pop("_express_receiver", None)
        if recv is None:
            composed_eps.append(ep)
            continue
        ep_spot = ep.pop("_express_spot", None)
        ep_guards = ep.pop("_express_guards", [])
        trailing_slash = bool(ep.pop("_trailing_slash", False))
        node_id = (ep["file_path"], recv)
        ep_prefix_unknown = bool(ep.pop("_prefix_unknown", False))
        local_prefix_unknown = ep_prefix_unknown or (node_id in (unknown_parents or ()))
        order_pos = ep_spot.pos if isinstance(ep_spot, _Spot) else 0
        composed = graph.compose_route(node_id, path=ep["route_or_trigger"], order_pos=order_pos)
        if len(composed) > 1 and node_id in (unknown_parents or ()):
            mounted_only = [cp for cp in composed if len(cp.node_path) > 1]
            if mounted_only:
                composed = mounted_only
        for cp in composed:
            out = dict(ep)
            out["_express_guards"] = list(ep_guards)
            out["route_or_trigger"] = cp.full_path
            if out["name"] == ep["route_or_trigger"]:
                out["name"] = cp.full_path
            is_partial = cp.prefix_unknown or local_prefix_unknown or not cp.login_decidable
            if is_partial:
                out["confidence"] = "partial"
            if guard_names is not None:
                chain: list[tuple[tuple[str, str], _Spot | None, str]] = []
                prev_spot: _Spot | None = ep_spot if isinstance(ep_spot, _Spot) else None
                cur_path: str = (
                    _normalize_route_path("?", ep["route_or_trigger"])
                    if ep_prefix_unknown
                    else ep["route_or_trigger"]
                )
                for idx in range(len(cp.node_path) - 1, -1, -1):
                    cur_node = cp.node_path[idx]
                    if idx == len(cp.node_path) - 1:
                        node_spot = prev_spot
                    else:
                        child_n = cp.node_path[idx + 1]
                        cands = mount_edges.get((cur_node, child_n), ())
                        chosen_pfx: str | None = ""
                        chosen_known = True
                        raw_spot: _Spot | str | None = None
                        if len(cands) == 1:
                            chosen_pfx, chosen_known, raw_spot = cands[0]
                        elif cands:
                            for e_pfx, e_known, e_spot in cands:
                                if e_known and e_pfx is not None:
                                    cand_path = _normalize_route_path(e_pfx, cur_path)
                                    if idx == 0 and cand_path == cp.full_path:
                                        chosen_pfx, chosen_known, raw_spot = e_pfx, e_known, e_spot
                                        break
                                    if idx > 0 and (
                                        cp.full_path == cand_path
                                        or cp.full_path.endswith(cand_path)
                                    ):
                                        chosen_pfx, chosen_known, raw_spot = e_pfx, e_known, e_spot
                                        break
                            else:
                                chosen_pfx, chosen_known, raw_spot = next(
                                    (
                                        c
                                        for c in cands
                                        if cp.prefix_unknown and (not c[1] or c[0] is None)
                                    ),
                                    cands[0],
                                )
                        if chosen_known and chosen_pfx is not None:
                            cur_path = _normalize_route_path(chosen_pfx, cur_path)
                        else:
                            cur_path = _normalize_route_path("?", cur_path)
                        if raw_spot == "same":
                            node_spot = prev_spot
                        elif isinstance(raw_spot, _Spot):
                            node_spot = raw_spot
                        else:
                            node_spot = None
                    prev_spot = node_spot
                    chain.append((cur_node, node_spot, cur_path))
                if len(composed) > 1:
                    chain = [chain[0]]
                _apply_express_login(
                    out,
                    chain,
                    layers,
                    guard_names,
                    trailing_slash=trailing_slash,
                    unsure_prefix=is_partial,
                )
            composed_eps.append(out)
    entrypoints[:] = composed_eps


_HONO_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "all", "on"}
_HONO_NEW = re.compile(r"(new\s+)?(\w*Hono)\b")
_HONO_MADE = re.compile(r"new\s+\w*Hono\b")
_HONO_TYPE = re.compile(r"\b\w*Hono\b")


def _literal_path(node: Node, src: bytes) -> str | None:
    """A path given as plain text; None when any part of it is computed."""
    if any(c.type == "template_substitution" for c in node.named_children):
        return None
    return _string_value(node, src)


def _resolve_hono_handler(
    handler_node: Node | None,
    rel: str,
    src: bytes,
    names: _GuardNames,
    module_names: dict[str, str],
) -> tuple[str | None, str | None]:
    """Resolve a Hono route handler to ``(name, exact_symbol_fqname)``."""
    target = _unwrap_ts_value(handler_node)
    if target is None:
        return None, None
    mod_name = module_names.get(rel) or _module_name(rel)
    if target.type == "identifier":
        h_name = _get_node_text(target, src)
        entry = names._file_imports(rel).get(h_name)
        if entry is not None:
            ok, imp_file, _ = names._resolve_import(entry[0], posixpath.dirname(rel))
            if ok:
                t_file, t_sym = names._barrel(imp_file, entry[1])
                t_mod = module_names.get(t_file) or _module_name(t_file)
                return h_name, f"{t_mod}.{t_sym}" if t_sym else t_mod
        return h_name, f"{mod_name}.{h_name}"
    if target.type == "member_expression":
        raw = _get_node_text(target, src).strip()
        parts = raw.split(".", 1)
        if len(parts) == 2 and parts[0] != "this":
            head, prop = parts
            entry = names._file_imports(rel).get(head)
            if entry is not None:
                ok, imp_file, _ = names._resolve_import(entry[0], posixpath.dirname(rel))
                if ok:
                    if entry[1] == "*":
                        prop_head, _, prop_rest = prop.partition(".")
                        t_file, t_sym = names._barrel(imp_file, prop_head)
                        t_mod = module_names.get(t_file) or _module_name(t_file)
                        sym = t_sym or prop_head
                        fq = f"{t_mod}.{sym}.{prop_rest}" if prop_rest else f"{t_mod}.{sym}"
                        return (prop_rest.rsplit(".", 1)[-1] if prop_rest else prop_head), fq
                    t_file, t_sym = names._barrel(imp_file, entry[1])
                    t_mod = module_names.get(t_file) or _module_name(t_file)
                    base = f"{t_mod}.{t_sym}" if t_sym else t_mod
                    return prop, f"{base}.{prop}"
            return prop, f"{mod_name}.{head}.{prop}"
    cb = _inline_callback_node(target)
    if cb is not None:
        cb_name_node = cb.child_by_field_name("name")
        h_name = _get_node_text(cb_name_node, src) if cb_name_node is not None else ""
        return h_name or None, f"{mod_name}.<module>#L{cb.start_point[0] + 1}"
    return None, None


@dataclass
class _HonoApps:
    """Every Hono app of the unit: what runs before each route, and where apps are mounted."""

    layers: _ExpressLayers
    # Each mount: file, parent app, prefix, prefix_known, child app's name in that file, position.
    mounts: list[tuple[str, str, str | None, bool, str, _Spot | str]] = field(default_factory=list)
    routes: list[dict[str, Any]] = field(default_factory=list)
    bases: dict[tuple[str, str], tuple[str, bool]] = field(default_factory=dict)
    # Other names of an app: ``const b = a``, ``export { a as b }``, ``export default a``.
    alias: dict[tuple[str, str], str] = field(default_factory=dict)
    module_names: dict[str, str] = field(default_factory=dict)
    fn_locals: dict[tuple[str, int], set[str]] = field(default_factory=dict)
    fn_params: set[tuple[str, str]] = field(default_factory=set)
    hono_params: set[tuple[str, str]] = field(default_factory=set)
    factory_vars: set[tuple[str, str]] = field(default_factory=set)

    @staticmethod
    def _is_create_factory_call(node: Node | None, src: bytes) -> bool:
        u = _unwrap_ts_value(node)
        if u is None or u.type != "call_expression":
            return False
        fn_n = u.child_by_field_name("function")
        if fn_n is None:
            return False
        txt = _get_node_text(fn_n, src).strip()
        return txt == "createFactory" or txt.endswith(".createFactory")

    def _is_hono_create_app_call(self, node: Node | None, rel: str, src: bytes) -> bool:
        u = _unwrap_ts_value(node)
        if u is None or u.type != "call_expression":
            return False
        fn_n = u.child_by_field_name("function")
        if fn_n is None or fn_n.type != "member_expression":
            return False
        prop_n = fn_n.child_by_field_name("property")
        if prop_n is None or _get_node_text(prop_n, src) != "createApp":
            return False
        obj_n = _unwrap_ts_value(fn_n.child_by_field_name("object"))
        if obj_n is None:
            return False
        if self._is_create_factory_call(obj_n, src):
            return True
        if obj_n.type == "identifier":
            obj_name = self._scoped_name(rel, obj_n, _get_node_text(obj_n, src))
            return (rel, obj_name) in self.factory_vars
        return False

    def _scoped_name(self, rel: str, node: Node, name: str) -> str:
        """Scope Hono app names by enclosing function when declared/bound in that function."""
        cur = node.parent
        while cur is not None:
            if cur.type in _FN_SCOPE_TYPES and name in self.fn_locals.get(
                (rel, cur.start_byte), ()
            ):
                return f"{name}@{cur.start_byte}"
            cur = cur.parent
        return name

    def collect(
        self,
        root: Node,
        rel: str,
        src: bytes,
        names: _GuardNames,
        named: bool = True,
        module_name: str | None = None,
    ) -> None:
        """Read one file; a file that never names Hono is read only for its ``c.set`` calls."""
        if module_name:
            self.module_names[rel] = module_name
        # Pre-collect local variable/parameter names per function scope.
        for fn_n in _walk(root):
            if fn_n.type in _FN_SCOPE_TYPES:
                p_n = fn_n.child_by_field_name("parameters") or fn_n.child_by_field_name(
                    "parameter"
                )
                if p_n is not None:
                    locs = self.fn_locals.setdefault((rel, fn_n.start_byte), set())
                    p_children = p_n.named_children if p_n.type == "formal_parameters" else [p_n]
                    for param in p_children:
                        type_ann = param.child_by_field_name("type")
                        is_hono_typed = type_ann is not None and bool(
                            _HONO_TYPE.search(_get_node_text(type_ann, src))
                        )
                        pat = (
                            param.child_by_field_name("pattern")
                            or param.child_by_field_name("name")
                            or param
                        )
                        for ident in _walk(pat):
                            if ident.type == "identifier":
                                pname = _get_node_text(ident, src)
                                locs.add(pname)
                                scoped_p = (rel, f"{pname}@{fn_n.start_byte}")
                                self.fn_params.add(scoped_p)
                                if is_hono_typed:
                                    self.hono_params.add(scoped_p)
            elif fn_n.type == "variable_declarator":
                vn = fn_n.child_by_field_name("name")
                if vn is not None and vn.type == "identifier":
                    cur = fn_n.parent
                    while cur is not None:
                        if cur.type in _FN_SCOPE_TYPES:
                            self.fn_locals.setdefault((rel, cur.start_byte), set()).add(
                                _get_node_text(vn, src)
                            )
                            break
                        cur = cur.parent
        stack, calls = [root], []
        create_app_decls: list[tuple[str, Node]] = []
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type == "call_expression":
                calls.append(n)
            elif n.type == "variable_declarator" and (made := n.child_by_field_name("value")):
                raw_name = _get_node_text(n.child_by_field_name("name"), src)
                name = self._scoped_name(rel, n, raw_name)
                made = _unwrap_ts_value(made) or made
                if made.type == "identifier":
                    self.alias[rel, name] = self._scoped_name(rel, n, _get_node_text(made, src))
                elif _HONO_MADE.match(_get_node_text(made, src)):
                    self.layers.apps.add((rel, name))
                elif self._is_create_factory_call(made, src):
                    self.factory_vars.add((rel, name))
                elif made.type == "call_expression":
                    create_app_decls.append((name, made))
            elif n.type == "export_specifier" and (alias := n.child_by_field_name("alias")):
                name = _get_node_text(n.child_by_field_name("name"), src)
                self.alias.setdefault((rel, _get_node_text(alias, src)), name)
        for name, made in create_app_decls:
            if self._is_hono_create_app_call(made, rel, src):
                self.layers.apps.add((rel, name))
        if (found := _find_decl(root, "default")) is not None and found.type == "identifier":
            self.alias[rel, "default"] = _get_node_text(found, src)
        elif found is not None and (
            _HONO_MADE.match(_get_node_text(found, src))
            or self._is_hono_create_app_call(found, rel, src)
        ):
            self.layers.apps.add((rel, "default"))
        # Outer calls of a chain come first, so the full ``basePath`` of an app is kept.
        for only_base in (True, False):
            for n in calls:
                self._call(n, rel, src, names, only_base, named)

    def _receiver(self, call: Node, rel: str, src: bytes) -> tuple[str, str, bool] | None:
        """The app a call belongs to, its ``basePath``, and whether that prefix is known."""
        base = ""
        base_known = True
        n = (call.child_by_field_name("function") or call).child_by_field_name("object")
        while n is not None and n.type == "call_expression":
            if self._is_hono_create_app_call(n, rel, src):
                break
            fn = n.child_by_field_name("function")
            if fn is None or fn.type != "member_expression":
                break
            if _get_node_text(fn.child_by_field_name("property"), src) == "basePath":
                args = _arg_nodes(n.child_by_field_name("arguments"))
                if args:
                    lit = _literal_path(args[0], src)
                    if lit is None:
                        base_known = False
                    else:
                        base = _normalize_route_path(lit, base)
            n = fn.child_by_field_name("object")
        if n is None:
            return None
        if n.type == "identifier":
            name = self._scoped_name(rel, n, _get_node_text(n, src))
            own, own_known = self.bases.get((rel, name), ("", True))
            full_base = _normalize_route_path(own, base) if own else base
            return name, full_base, own_known and base_known
        if not _HONO_NEW.match(_get_node_text(n, src)) and not self._is_hono_create_app_call(
            n, rel, src
        ):
            return None
        top = n
        while (up := top.parent) and up.type in {"member_expression", "call_expression"}:
            if up.type == "call_expression" and up.child_by_field_name("function") != top:
                break
            top = up
        holder = top.parent
        if holder and holder.type == "variable_declarator":
            h_name = self._scoped_name(
                rel, holder, _get_node_text(holder.child_by_field_name("name"), src)
            )
            self.layers.apps.add((rel, h_name))
            return h_name, base, base_known
        if holder and holder.type == "export_statement":
            self.layers.apps.add((rel, "default"))
            return "default", base, base_known
        app_id = f"<app>@{n.start_byte}"
        self.layers.apps.add((rel, app_id))
        return app_id, base, base_known

    def _call(
        self, n: Node, rel: str, src: bytes, names: _GuardNames, only_base: bool, named: bool
    ) -> None:
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            return
        prop = _get_node_text(fn.child_by_field_name("property"), src)
        if prop not in _HONO_VERBS | {"use", "route", "basePath", "set"}:
            return
        if only_base is not (prop == "basePath"):
            return
        args = _arg_nodes(n.child_by_field_name("arguments"))
        if prop == "set" and len(args) == 2 and self.layers.hono:
            if (key := _string_value(args[0], src)) and self._own_value(args[1], rel, src, names):
                self.layers.hono.guests.add(key)
            return
        if not named or not args or (got := self._receiver(n, rel, src)) is None:
            return
        app, base, base_known = got
        first = _literal_path(args[0], src)
        spot = _Spot.of(n)
        if prop == "basePath":
            holder = n.parent
            if holder and holder.type == "variable_declarator":
                child = self._scoped_name(
                    rel, holder, _get_node_text(holder.child_by_field_name("name"), src)
                )
                if child != app:
                    pfx_known = base_known and first is not None
                    prefix = _normalize_route_path(base, first) if pfx_known else None
                    self.mounts.append((rel, app, prefix, pfx_known, child, "same"))
            root = fn.child_by_field_name("object")
            while root is not None and root.type in {"call_expression", "member_expression"}:
                root = root.child_by_field_name("function") or root.child_by_field_name("object")
            if root is None or root.type != "identifier":
                if (rel, app) not in self.bases:
                    pfx_known = base_known and first is not None
                    prefix = _normalize_route_path(base, first) if pfx_known else base
                    self.bases[rel, app] = (prefix, pfx_known)
                self.layers.loose |= first is None
        elif prop == "use":
            path = _normalize_route_path(base, first) if first is not None else f"{base}/*"
            refs = _express_guard_refs(args[1:] if first is not None else args, rel, src, names)
            mode = "path" if path.endswith("*") else "exact"
            slash = first is not None and len(first) > 1 and first.endswith("/")
            bad = not base_known or slash or "{" in path or "?" in path or "*" in path[:-1]
            scope = None if bad else (path.rstrip("*").rstrip("/") or "/", mode, False)
            self.layers.uses.setdefault((rel, app), []).append((spot, [scope], refs, first is None))
        elif prop == "route" and len(args) > 1:
            pfx_known = base_known and first is not None
            prefix = _normalize_route_path(base, first) if pfx_known else None
            sub = _unwrap_ts_value(args[1]) or args[1]
            if sub.type == "identifier":
                self.mounts.append(
                    (
                        rel,
                        app,
                        prefix,
                        pfx_known,
                        self._scoped_name(rel, sub, _get_node_text(sub, src)),
                        spot,
                    )
                )
                return
            if sub.type == "member_expression":
                self.mounts.append((rel, app, prefix, pfx_known, _get_node_text(sub, src), spot))
                return
            inline_news = [
                nd
                for nd in _walk(sub)
                if nd.type == "new_expression" and _HONO_NEW.match(_get_node_text(nd, src))
            ]
            if inline_news:
                for nd in inline_news:
                    app_id = f"<app>@{nd.start_byte}"
                    self.layers.apps.add((rel, app_id))
                    self.mounts.append((rel, app, prefix, pfx_known, app_id, spot))
                return
            self.layers.loose = True
            for name in {_get_node_text(i, src) for i in _walk(sub) if i.type == "identifier"}:
                self.mounts.append(
                    (rel, app, prefix, pfx_known, self._scoped_name(rel, sub, name), spot)
                )
        elif prop in _HONO_VERBS:
            at = 1 if prop == "on" else 0
            if len(args) < at + 2:
                return
            path = _literal_path(args[at], src)
            if path is None:
                return
            trailing_slash = len(path) > 1 and path.endswith("/")
            h_name, h_fq = _resolve_hono_handler(args[-1], rel, src, names, self.module_names)
            cb = _inline_callback_node(_unwrap_ts_value(args[-1]))
            span = cb if cb is not None else n
            if prop == "on":
                u0 = _unwrap_ts_value(args[0]) or args[0]
                if u0.type == "array":
                    methods = [
                        m.strip().upper()
                        for c in u0.named_children
                        if (m := _string_value(c, src)) and m.strip()
                    ]
                elif (m := _string_value(u0, src)) and m.strip():
                    methods = [m.strip().upper()]
                else:
                    methods = ["ALL"]
                if not methods:
                    methods = ["ALL"]
            else:
                methods = ["ALL" if prop == "all" else prop.upper()]
            guards = _express_guard_refs(args[at + 1 : -1], rel, src, names)
            norm_path = _normalize_route_path(base, path)
            for method in methods:
                self.routes.append(
                    {
                        "file_path": rel,
                        "line": span.start_point[0] + 1,
                        "col": span.start_point[1],
                        "block_end_line": span.end_point[0] + 1,
                        "method": method,
                        "name": h_name or "",
                        "symbol_fqname": h_fq,
                        "route_or_trigger": norm_path,
                        "_at": spot.pos,
                        "_express_receiver": app,
                        "_express_spot": spot,
                        "_trailing_slash": trailing_slash,
                        "_prefix_unknown": not base_known,
                        "_express_guards": list(guards),
                    }
                )

    def _own_value(self, node: Node, rel: str, src: bytes, names: _GuardNames) -> bool:
        """Whether a stored value may be one the code makes up, not one it looked up."""
        u = _unwrap_ts_value(node) or node
        if u.type in {"binary_expression", "ternary_expression"}:
            kids = [u.child_by_field_name(k) for k in ("left", "right", "consequence")]
            kids.append(u.child_by_field_name("alternative"))
            return any(self._own_value(k, rel, src, names) for k in kids if k is not None)
        if u.type == "identifier":
            made = names(_get_node_text(u, src), rel)
            if made and made.kind == "function" and made.source:
                decl = _find_decl(_root(made.file_path or rel, made.source), made.symbol or "")
                u = _unwrap_ts_value(decl) or u
        return u.type in {"object", "string", "template_string", "number", "true", "array"}

    def _app(self, rel: str, name: str, names: _GuardNames) -> tuple[str, str]:
        """The file and name an app was created under, through aliases and imports."""
        for _ in range(8):
            head, _, rest = name.partition(".")
            if (rel, name) in self.layers.apps:
                break
            if (rel, name) in self.alias:
                name = self.alias[rel, name]
            elif (entry := names._file_imports(rel).get(head)) is not None:
                ok, target, _ = names._resolve_import(entry[0], posixpath.dirname(rel))
                sym = rest if entry[1] == "*" else entry[1]
                if not ok or (rest and entry[1] != "*"):
                    break
                rel, found = names._barrel(target, sym)
                name = found or "default"
            else:
                break
        return rel, name

    def facts(self, names: _GuardNames) -> list[dict[str, Any]]:
        """One ``route_login`` fact per route call, read by the Hono route pack."""
        for uses in self.layers.uses.values():
            uses.sort(key=lambda use: use[0].pos)  # the order decides what ``c.get`` returns
        mounts: list[tuple[Any, ...]] = []
        unknown_parents: set[tuple[str, str]] = set()
        for rel, app, prefix, prefix_known, name, spot in self.mounts:
            child = self._app(rel, name, names)
            self.layers.mounted.add(child)
            self.layers.loose |= not prefix_known or (
                spot != "same" and child not in self.layers.apps
            )
            if spot != "same" and child not in self.layers.apps:
                unknown_parents.add(child)
            mounts.append((rel, app, prefix, prefix_known, "file", *child, spot))
            self.layers.add_mount((rel, app, prefix or "", *child), spot)
        verified: set[tuple[str, str]] = set(self.layers.apps) | set(self.hono_params)
        changed = True
        while changed:
            changed = False
            for (a_rel, a_name), target_name in self.alias.items():
                if (a_rel, target_name) in verified and (a_rel, a_name) not in verified:
                    verified.add((a_rel, a_name))
                    changed = True
                elif (a_rel, a_name) in verified and (a_rel, target_name) not in verified:
                    verified.add((a_rel, target_name))
                    changed = True
            for m_rel, m_app, _pfx, _pk, m_name, _spot in self.mounts:
                parent_key = (m_rel, m_app)
                child_key = self._app(m_rel, m_name, names)
                if parent_key in verified and child_key not in verified:
                    verified.add(child_key)
                    changed = True
                if parent_key in verified and (m_rel, m_name) not in verified:
                    verified.add((m_rel, m_name))
                    changed = True
        for r in self.routes:
            recv_key = (r["file_path"], r["_express_receiver"])
            resolved_key = self._app(r["file_path"], r["_express_receiver"], names)
            r["_hono_verified"] = recv_key in verified or resolved_key in verified
            if recv_key in self.fn_params or (
                "@" in r["_express_receiver"]
                and recv_key not in self.layers.apps
                and recv_key not in self.layers.mounted
            ):
                unknown_parents.add(recv_key)
        _apply_express_mount_prefixes(
            self.routes,
            mounts,
            {},
            self.layers,
            names,
            unknown_parents=unknown_parents,
        )
        grouped: dict[tuple[str, int], list[dict[str, Any]]] = {}
        for r in self.routes:
            key = (r["file_path"], r["_at"])
            grouped.setdefault(key, []).append(
                {
                    "path": r["route_or_trigger"],
                    "confidence": r.get("confidence", "exact"),
                    "handler_name": r.get("name") or None,
                    "handler_fq": r.get("symbol_fqname"),
                    "auth_status": r.get("auth_status", AUTH_STATUS_NOT_DETERMINED),
                    "auth_status_reason": r.get("auth_status_reason"),
                    "auth_symbols_json": r.get("auth_symbols_json", "[]"),
                    "auth_evidence": r.get("auth_evidence"),
                    "_stubs": r.get("_stubs", []),
                    "method": r.get("method"),
                    "verified": bool(r.get("_hono_verified", False)),
                    "line": r["line"],
                    "col": r.get("col", 0),
                    "block_end_line": r.get("block_end_line", r["line"]),
                }
            )
        return [
            {
                "kind": "route_login",
                "file_path": fp,
                "line": entries[0]["line"],
                "args_json": json.dumps([at, entries]),
            }
            for (fp, at), entries in grouped.items()
        ]


def _collect_express_export_aliases(
    root: Node,
    rel_path: str,
    express_receivers: set[str],
    source_bytes: bytes,
    out_aliases: dict[tuple[str, str], str],
) -> None:
    """Record ``(rel_path, exported_name) -> local_receiver`` for aliased Express exports."""
    for child in root.children:
        if child.type == "export_statement" and child.child_by_field_name("source") is None:
            for sc in child.children:
                if sc.type == "export_clause":
                    for sp in sc.children:
                        if sp.type != "export_specifier":
                            continue
                        nn = sp.child_by_field_name("name")
                        an = sp.child_by_field_name("alias")
                        orig = _get_node_text(nn or sp, source_bytes)
                        exp = _get_node_text(an, source_bytes) if an else orig
                        if exp and orig in express_receivers and exp != orig:
                            out_aliases[(rel_path, exp)] = orig
        elif child.type == "expression_statement" and child.named_children:
            for k, v in _cjs_export_ident_pairs(child.named_children[0], source_bytes):
                if v in express_receivers and k != v:
                    out_aliases[(rel_path, k)] = v


def _imported_local_names(node: Node, source_bytes: bytes) -> list[str]:
    """Return the local names bound by a TypeScript/JavaScript import statement."""
    specifiers, namespace_alias = _import_specifiers(node, source_bytes)
    names: list[str] = []
    for spec in specifiers:
        if spec.type == "import_specifier":
            name_node = spec.child_by_field_name("name")
            alias_node = spec.child_by_field_name("alias")
            names.append(_get_node_text(alias_node or name_node or spec, source_bytes))
        else:
            names.append(_get_node_text(spec, source_bytes))
    if namespace_alias:
        names.append(namespace_alias)
    return names


def _has_node_modules(unit: IndexUnit) -> bool:
    tsconfig_rel = unit.metadata.get("tsconfig")
    start_dirs = [(unit.root_dir / tsconfig_rel).parent if tsconfig_rel else unit.root_dir]
    start_dirs.extend(f.parent for f in unit.files)
    root_resolved = unit.root_dir.resolve()
    checked: set[Path] = set()
    for d in start_dirs:
        cur = d.resolve()
        while True:
            if cur in checked:
                break
            checked.add(cur)
            if (cur / "node_modules").is_dir():
                return True
            if cur == root_resolved or not cur.is_relative_to(root_resolved):
                break
            cur = cur.parent
    return False


def _is_ts_config_or_syntax_error(out: str) -> bool:
    lowered = out.lower()
    if "tsconfig" in lowered or "syntaxerror" in lowered:
        return True
    return bool(re.search(r"\berror TS(?:1\d{3}|5\d{3}|18003)\b", out))


def _resolve_bin_target(
    pkg_dir_rel: str,
    raw_target: str,
    files_by_path: dict[str, dict[str, Any]],
) -> tuple[str, str | None] | None:
    """Resolve a ``package.json`` ``bin`` path to an indexed source file and module name."""
    cleaned = raw_target.strip().lstrip("./")
    rel_candidate = f"{pkg_dir_rel}/{cleaned}" if pkg_dir_rel and pkg_dir_rel != "." else cleaned
    rel_candidate = os.path.normpath(rel_candidate).replace("\\", "/")
    if rel_candidate in files_by_path:
        return rel_candidate, files_by_path[rel_candidate].get("module")

    # Map compiled dist/build JS targets back to TS/JS source files when present.
    stripped = re.sub(r"^(?:dist|build|out)/", "", cleaned)
    stem = re.sub(r"\.[cm]?[jt]sx?$", "", stripped)
    prefixes = [pkg_dir_rel] if pkg_dir_rel and pkg_dir_rel != "." else []
    for base in (*prefixes, ""):
        for sub in ("src/", ""):
            for ext in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"):
                probe = f"{base}/{sub}{stem}{ext}" if base else f"{sub}{stem}{ext}"
                probe = os.path.normpath(probe).replace("\\", "/")
                if probe in files_by_path:
                    return probe, files_by_path[probe].get("module")

    return None


def _extract_package_json_bins(
    repo_root: Path,
    file_records: list[dict[str, Any]],
    *,
    include_tests: bool,
) -> list[dict[str, Any]]:
    """Extract ``package.json`` ``bin`` entries as ``cli`` entrypoints."""
    if not any(in_scope(f["path"], include_tests) for f in file_records if f.get("path")):
        return []

    root_pkg = repo_root / "package.json"
    if not root_pkg.is_file():
        return []

    files_by_path = {f["path"]: f for f in file_records if f.get("path")}
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    try:
        data = json.loads(root_pkg.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return results
    if not isinstance(data, dict):
        return results
    bin_val = data.get("bin")
    if isinstance(bin_val, str):
        pkg_name = str(data.get("name") or "").strip().rsplit("/", 1)[-1]
        bin_map = {pkg_name or Path(bin_val).stem: bin_val}
    elif isinstance(bin_val, dict):
        bin_map = {str(k): str(v) for k, v in bin_val.items() if isinstance(v, str)}
    else:
        return results

    try:
        pkg_dir_rel = root_pkg.parent.relative_to(repo_root).as_posix()
    except ValueError:
        pkg_dir_rel = "."

    for bin_name, raw_target in sorted(bin_map.items()):
        bin_name = bin_name.strip()
        raw_target = raw_target.strip()
        if not bin_name or not raw_target:
            continue
        resolved = _resolve_bin_target(pkg_dir_rel, raw_target, files_by_path)
        if resolved is None:
            continue
        target_path, mod_name = resolved
        if not in_scope(target_path, include_tests):
            continue
        key = (bin_name, target_path)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {
                "kind": "cli",
                "name": bin_name,
                "method": None,
                "route_or_trigger": bin_name,
                "file_path": target_path,
                "line": 1,
                "symbol_fqname": mod_name,
                "auth_symbols_json": "[]",
            }
        )
    return results


class TypeScriptPlugin(LanguagePlugin):
    """Tier 2 tree-sitter plugin for TypeScript / JavaScript per spec section 4."""

    def __init__(self) -> None:
        self.ts_lang = Language(tstypescript.language_typescript())
        self.tsx_lang = Language(tstypescript.language_tsx())
        self._parser_local = threading.local()

    @property
    def ts_parser(self) -> Parser:
        p = getattr(self._parser_local, "ts_parser", None)
        if p is None:
            p = Parser(self.ts_lang)
            self._parser_local.ts_parser = p
        return p

    @property
    def tsx_parser(self) -> Parser:
        p = getattr(self._parser_local, "tsx_parser", None)
        if p is None:
            p = Parser(self.tsx_lang)
            self._parser_local.tsx_parser = p
        return p

    @property
    def name(self) -> str:
        return "typescript"

    def api_signature_hash(self, rel: str, data: bytes) -> str | None:
        """Return a hash of a TypeScript file's cross-file type surface."""
        tree = self._get_parser_for_path(rel).parse(data)
        return ts_api_signature_hash(tree.root_node)

    def importers_of(
        self,
        rels: Iterable[str],
        path_by_rel: dict[str, Path],
        *,
        cache: dict[str, bytes] | None = None,
    ) -> set[str]:
        """Return direct and indirect importers of ``rels`` matched by module name."""
        seed = list(rels)
        if not seed:
            return set()
        local_cache = cache if cache is not None else {}

        def _read(rel: str) -> bytes:
            if rel not in local_cache:
                path = path_by_rel.get(rel)
                if path is None:
                    local_cache[rel] = b""
                else:
                    try:
                        local_cache[rel] = path.read_bytes()
                    except OSError:
                        local_cache[rel] = b""
            return local_cache[rel]

        return _with_importers(seed, path_by_rel, _read)

    def partial_reindex_paths(
        self,
        path_by_rel: dict[str, Path],
        changed_rels: list[str],
        *,
        api_changed_rels: list[str] | None = None,
    ) -> list[str]:
        """Widen a partial re-index so NestJS routes see the unit's bootstrap config.

        Controller routes depend on ``setGlobalPrefix``/``enableVersioning`` (and
        ``registerAs`` defaults) in other files of the unit. A changed controller needs
        those bootstrap files re-parsed; a changed bootstrap file needs every controller
        re-extracted so their stored routes do not go stale. Express sub-router
        prefixes likewise span the files that create, mount, and are mounted as routers.
        """
        cache: dict[str, bytes] = {}

        def _read(rel: str) -> bytes:
            if rel not in cache:
                try:
                    cache[rel] = path_by_rel[rel].read_bytes()
                except OSError:
                    cache[rel] = b""
            return cache[rel]

        def _is_bootstrap(data: bytes) -> bool:
            return any(marker in data for marker in _NEST_BOOTSTRAP_MARKERS)

        def _is_autoload(data: bytes) -> bool:
            return any(marker in data for marker in _FASTIFY_AUTOLOAD_MARKERS)

        def _is_fastify_route(data: bytes) -> bool:
            return any(marker in data for marker in _FASTIFY_ROUTE_MARKERS)

        def _is_express(data: bytes) -> bool:
            return bool(_EXPRESS_MODULE_MARKER.search(data) and _EXPRESS_MOUNT_MARKER.search(data))

        def _is_login_route(rel: str) -> bool:
            data = _read(rel)
            hono = _HONO_MODULE_MARKER.search(data) or b"@hono/" in data
            return bool(hono) or rel.endswith(_NEXT_ROUTE_ENDS) or "pages/api/" in rel

        changed_bootstrap = any(_is_bootstrap(_read(rel)) for rel in changed_rels)
        changed_controller = any(b"Controller" in _read(rel) for rel in changed_rels)
        # A guard, or code that patches one, may sit in any file: read guarded controllers again.
        guarded = {rel for rel in path_by_rel if b"UseGuards" in _read(rel)}
        changed_controller = changed_controller or bool(guarded)
        changed_autoload = any(_is_autoload(_read(rel)) for rel in changed_rels)
        changed_fastify = any(_is_fastify_route(_read(rel)) for rel in changed_rels)
        importers = self.importers_of(changed_rels, path_by_rel, cache=cache)
        api_rels = changed_rels if api_changed_rels is None else api_changed_rels
        api_importers = self.importers_of(api_rels, path_by_rel, cache=cache) if api_rels else set()
        changed_express = any(_is_express(_read(rel)) for rel in importers) or (
            any(_is_express(_read(rel)) for rel in path_by_rel)
            and any(_EXPRESS_ROUTE_MARKER.search(_read(rel)) for rel in importers)
        )
        changed_login = any(_is_login_route(rel) for rel in importers)
        # Any file may hold a hook that decides the login rule of a Fastify route.
        fastify_files = {rel for rel in path_by_rel if _FASTIFY_CODE.search(_read(rel))}
        if not any(_is_fastify_route(_read(rel)) for rel in fastify_files):
            fastify_files = set()
        if (
            not changed_bootstrap
            and not changed_controller
            and not changed_autoload
            and not changed_fastify
            and not changed_express
            and not changed_login
            and not fastify_files
        ):
            return sorted(set(changed_rels) | api_importers)
        widened = set(changed_rels) | api_importers | fastify_files | guarded
        if changed_express or changed_login:
            widened |= importers
            hono_files = {
                rel
                for rel in path_by_rel
                if _HONO_MODULE_MARKER.search(_read(rel)) or b"@hono/" in _read(rel)
            }
            widened |= hono_files
            if hono_files:
                widened |= {rel for rel in path_by_rel if b".set(" in _read(rel)}
        for rel in path_by_rel:
            data = _read(rel)
            if (
                (
                    (changed_bootstrap or changed_controller)
                    and (_is_bootstrap(data) or (changed_bootstrap and b"Controller" in data))
                )
                or (
                    (changed_autoload or changed_fastify)
                    and (_is_autoload(data) or (changed_autoload and _is_fastify_route(data)))
                )
                or (changed_express and _is_express(data))
            ):
                widened.add(rel)
        return sorted(widened)

    def _get_parser_for_path(self, path_str: str) -> Parser:
        if path_str.endswith((".tsx", ".jsx", ".js", ".mjs", ".cjs")):
            return self.tsx_parser
        return self.ts_parser

    def detect(
        self,
        repo: Path,
        chunk_files: int = DEFAULT_CHUNK_FILES,
        *,
        include_tests: bool = False,
    ) -> list[IndexUnit]:
        """Discover TypeScript/JavaScript projects per tsconfig.json workspace/package."""
        repo_path = repo.resolve()
        files = get_repo_files(repo_path, include_tests=include_tests)
        all_ts_files = [
            repo_path / f
            for f in files
            if f.endswith(TS_EXTENSIONS) and not is_gateway_config_file(f)
        ]

        if not all_ts_files:
            return []

        # Find all tsconfig*.json files
        tsconfig_files: list[Path] = []
        for rel in files:
            basename = os.path.basename(rel)
            # Exclusions apply to repo-relative parts, never the checkout path.
            if fnmatch.fnmatch(basename, "tsconfig*.json") and not any(
                excluded in Path(rel).parts for excluded in EXCLUDED_DIR_NAMES
            ):
                tsconfig_files.append(repo_path / rel)

        tsconfig_files.sort(key=lambda p: (-len(p.parts), p.as_posix()))

        assigned_files: set[Path] = set()
        units: list[IndexUnit] = []

        # 1. Units for each tsconfig.json directory
        for tsconf in tsconfig_files:
            conf_dir = tsconf.parent
            rel_dir = conf_dir.relative_to(repo_path).as_posix()
            unit_name = rel_dir if rel_dir != "." else "root"
            unit_id = f"typescript:{unit_name}"

            # Files under this directory that have not been assigned
            unit_files = [
                f for f in all_ts_files if f not in assigned_files and f.is_relative_to(conf_dir)
            ]
            if unit_files:
                for uf in unit_files:
                    assigned_files.add(uf)
                units.append(
                    IndexUnit(
                        unit_id=unit_id,
                        name=unit_name,
                        language="typescript",
                        root_dir=repo_path,
                        files=sorted(unit_files),
                        metadata={"tsconfig": str(tsconf.relative_to(repo_path))},
                    )
                )

        # 2. Remaining files not covered by tsconfig
        remaining = [f for f in all_ts_files if f not in assigned_files]
        if remaining:
            # Group by package.json or root
            units.append(
                IndexUnit(
                    unit_id="typescript:root",
                    name="root",
                    language="typescript",
                    root_dir=repo_path,
                    files=sorted(remaining),
                    metadata={"no_manifest": True},
                )
            )

        return sorted(units, key=lambda u: u.unit_id)

    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        """Attempt precise Tier 1 (SCIP) indexing within memory/timeout limits."""
        from arch_indexer.plugins.scip import scip_output_path

        if unit.metadata.get("no_manifest"):
            return FallbackSignal(
                reason="no_manifest",
                message=f"No tsconfig*.json manifest for unit {unit.unit_id}; using Tier 2",
            )

        cache_dir = get_cache_dir(limits.get("cache_dir"))
        tool_status = check_tool_status("scip-typescript", cache_dir=cache_dir)
        if not tool_status.installed or not tool_status.install_path:
            return FallbackSignal(
                reason="tool_unavailable",
                message="scip-typescript is not installed in the cache",
            )
        node_cmd = shutil.which("node")
        if not node_cmd:
            return FallbackSignal(
                reason="tool_unavailable",
                message="node executable not found in PATH",
            )

        scip_file = scip_output_path(limits.get("scip_tmp_dir"), unit, cache_dir)
        scip_file.unlink(missing_ok=True)

        node_heap_mb = get_node_heap_mb(limits.get("node_max_heap_mb"))
        env = dict(os.environ)
        env["NODE_OPTIONS"] = f"--max-old-space-size={node_heap_mb}"
        timeout = limits.get("unit_timeout_sec", DEFAULT_UNIT_TIMEOUT_SEC)

        cmd = [
            str(tool_status.install_path),
            "index",
            "--no-progress-bar",
            "--cwd",
            str(unit.root_dir),
            "--output",
            str(scip_file),
        ]
        if unit.metadata.get("tsconfig"):
            cmd.append(unit.metadata["tsconfig"])

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(unit.root_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="timeout", message=f"Timeout after {timeout}s")
        except OSError as e:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="tool_unavailable", message=str(e))

        if proc.returncode != 0:
            scip_file.unlink(missing_ok=True)
            out = (proc.stderr or "") + (proc.stdout or "")
            if proc.returncode in (137, -9) or "JavaScript heap out of memory" in out:
                return FallbackSignal(reason="oom_limit", message=out)

            missing_dep_output = (
                "Cannot find module" in out
                or "Cannot find type definition" in out
                or "Could not find a declaration file" in out
            )
            if missing_dep_output or (
                not _has_node_modules(unit) and not _is_ts_config_or_syntax_error(out)
            ):
                return FallbackSignal(reason="missing_node_modules", message=out)

            return FallbackSignal(reason="build_failure", message=out)

        if not scip_file.is_file():
            return FallbackSignal(
                reason="build_failure",
                message=f"scip-typescript exited 0 but did not produce {scip_file}",
            )

        tier2_result = self.index_unit_tier2(
            unit,
            symbol_context=symbol_context,
            definitions=definitions,
            include_tests=bool(limits.get("include_tests")),
        )
        try:
            from arch_indexer.plugins.scip import ingest_scip

            return ingest_scip(
                scip_file,
                unit,
                tier2_result=tier2_result,
                symbol_context=symbol_context,
            )
        except Exception as e:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="build_failure", message=f"SCIP ingest failed: {e}")

    def extract_definitions(
        self, unit: IndexUnit
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Pre-extract all definitions and file records across unit files."""
        repo_root = unit.root_dir
        file_records: list[dict[str, Any]] = []
        symbol_records: list[dict[str, Any]] = []

        for full_path in unit.files:
            try:
                rel_path = full_path.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = str(full_path)

            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue

            content_str = source_bytes.decode("utf-8", errors="replace")
            lines = content_str.splitlines()
            line_count = len(lines)
            sha256 = hashlib.sha256(source_bytes).hexdigest()

            module_name = _module_name(rel_path)

            parser = self._get_parser_for_path(rel_path)
            tree, error_line = parse_with_error_line(parser, source_bytes)
            file_rec: dict[str, Any] = {
                "path": rel_path,
                "language": "typescript",
                "sha256": sha256,
                "line_count": line_count,
                "module": module_name,
                "tier": IndexingTier.TIER2.value,
                "fallback_reason": "tool_unavailable",
                "ecosystem": ecosystem_for_language("typescript"),
                "api_hash": ts_api_signature_hash(tree.root_node),
            }
            if error_line is not None:
                file_rec["syntax_error_line"] = error_line
            file_records.append(file_rec)

            self._collect_definitions(
                tree.root_node,
                source_bytes,
                rel_path,
                module_name,
                symbol_records,
                columns=LineColumns(source_bytes),
            )

        return file_records, symbol_records

    def _collect_definitions(
        self,
        node: Node,
        source_bytes: bytes,
        rel_path: str,
        scope: str,
        symbols: list[dict[str, Any]],
        is_exported: bool = False,
        columns: LineColumns | None = None,
    ) -> None:
        """Iteratively collect classes, interfaces, methods, and functions in TS AST."""

        def extras(node: Node) -> dict[str, Any]:
            if columns is None:
                return {}
            return definition_extras("typescript", node, source_bytes, columns)

        stack: list[tuple[Node, str, bool]] = [(node, scope, is_exported)]
        while stack:
            current, scope, is_exported = stack.pop()
            for child in current.children:
                if child.type == "export_statement":
                    stack.append((child, scope, True))

                elif child.type in ("class_declaration", "abstract_class_declaration"):
                    name_node = child.child_by_field_name("name")
                    if name_node:
                        name = _get_node_text(name_node, source_bytes)
                        fqname = f"{scope}.{name}" if scope else name
                        body = child.child_by_field_name("body")
                        body_node = body or child
                        body_hash = hashlib.sha256(
                            source_bytes[body_node.start_byte : body_node.end_byte]
                        ).hexdigest()
                        visibility = "public" if is_exported else "package"
                        symbols.append(
                            {
                                "fqname": fqname,
                                "name": name,
                                "kind": "class",
                                "file_path": rel_path,
                                "start_line": child.start_point[0] + 1,
                                "end_line": child.end_point[0] + 1,
                                "body_sha256": body_hash,
                                "visibility": visibility,
                                "decorators_json": "[]",
                                **extras(child),
                            }
                        )
                        if body is not None:
                            stack.append((body, fqname, False))

                elif child.type == "interface_declaration":
                    name_node = child.child_by_field_name("name")
                    if name_node:
                        name = _get_node_text(name_node, source_bytes)
                        fqname = f"{scope}.{name}" if scope else name
                        body = child.child_by_field_name("body")
                        body_node = body or child
                        body_hash = hashlib.sha256(
                            source_bytes[body_node.start_byte : body_node.end_byte]
                        ).hexdigest()
                        symbols.append(
                            {
                                "fqname": fqname,
                                "name": name,
                                "kind": "interface",
                                "file_path": rel_path,
                                "start_line": child.start_point[0] + 1,
                                "end_line": child.end_point[0] + 1,
                                "body_sha256": body_hash,
                                "visibility": "public" if is_exported else "package",
                                "decorators_json": "[]",
                                **extras(child),
                            }
                        )
                        if body is not None:
                            stack.append((body, fqname, False))

                elif child.type in ("function_declaration", "generator_function_declaration"):
                    name_node = child.child_by_field_name("name")
                    if name_node:
                        name = _get_node_text(name_node, source_bytes)
                        fqname = f"{scope}.{name}" if scope else name
                        body_node = child.child_by_field_name("body") or child
                        body_hash = hashlib.sha256(
                            source_bytes[body_node.start_byte : body_node.end_byte]
                        ).hexdigest()
                        symbols.append(
                            {
                                "fqname": fqname,
                                "name": name,
                                "kind": "function",
                                "file_path": rel_path,
                                "start_line": child.start_point[0] + 1,
                                "end_line": child.end_point[0] + 1,
                                "body_sha256": body_hash,
                                "visibility": "public" if is_exported else "package",
                                "decorators_json": "[]",
                                **extras(child),
                            }
                        )
                        _collect_factory_object_methods(
                            child, fqname, source_bytes, rel_path, symbols, extras
                        )

                elif child.type in (
                    "method_definition",
                    "abstract_method_signature",
                    "method_signature",
                ):
                    name_node = child.child_by_field_name("name")
                    if name_node:
                        name = _get_node_text(name_node, source_bytes)
                        fqname = f"{scope}.{name}" if scope else name
                        body_node = child.child_by_field_name("body") or child
                        body_hash = hashlib.sha256(
                            source_bytes[body_node.start_byte : body_node.end_byte]
                        ).hexdigest()
                        visibility = "private" if name.startswith("#") else "public"
                        symbols.append(
                            {
                                "fqname": fqname,
                                "name": name,
                                "kind": "method",
                                "file_path": rel_path,
                                "start_line": child.start_point[0] + 1,
                                "end_line": child.end_point[0] + 1,
                                "body_sha256": body_hash,
                                "visibility": visibility,
                                "decorators_json": "[]",
                                **extras(child),
                            }
                        )

                elif child.type in ("lexical_declaration", "variable_declaration"):
                    # Handle `export const foo = () => ...` and module-level singleton
                    # call/constructor bindings (`export const db = new Database(...)`).
                    is_module_scope = current.type in ("program", "export_statement")
                    for decl in child.children:
                        if decl.type == "variable_declarator":
                            name_node = decl.child_by_field_name("name")
                            val_node = decl.child_by_field_name("value")
                            if (
                                name_node
                                and val_node
                                and val_node.type
                                in (
                                    "arrow_function",
                                    "function_expression",
                                )
                            ):
                                name = _get_node_text(name_node, source_bytes)
                                fqname = f"{scope}.{name}" if scope else name
                                body_hash = hashlib.sha256(
                                    source_bytes[val_node.start_byte : val_node.end_byte]
                                ).hexdigest()
                                symbols.append(
                                    {
                                        "fqname": fqname,
                                        "name": name,
                                        "kind": "function",
                                        "file_path": rel_path,
                                        "start_line": decl.start_point[0] + 1,
                                        "end_line": decl.end_point[0] + 1,
                                        "body_sha256": body_hash,
                                        "visibility": "public" if is_exported else "package",
                                        "decorators_json": "[]",
                                        **extras(decl),
                                    }
                                )
                                _collect_factory_object_methods(
                                    val_node, fqname, source_bytes, rel_path, symbols, extras
                                )
                            elif (
                                is_module_scope
                                and name_node is not None
                                and name_node.type == "identifier"
                                and val_node is not None
                                and _require_import_info(decl, source_bytes) is None
                            ):
                                unwrapped = _unwrap_ts_value(val_node)
                                if unwrapped is not None and unwrapped.type == "await_expression":
                                    inner = unwrapped.child_by_field_name("argument") or (
                                        unwrapped.named_children[0]
                                        if unwrapped.named_children
                                        else None
                                    )
                                    unwrapped = _unwrap_ts_value(inner)
                                if (
                                    unwrapped is not None
                                    and unwrapped.type in ("call_expression", "new_expression")
                                    and not _is_require_call(unwrapped, source_bytes)
                                ):
                                    name = _get_node_text(name_node, source_bytes)
                                    fqname = f"{scope}.{name}" if scope else name
                                    body_hash = hashlib.sha256(
                                        source_bytes[decl.start_byte : decl.end_byte]
                                    ).hexdigest()
                                    symbols.append(
                                        {
                                            "fqname": fqname,
                                            "name": name,
                                            "kind": "variable",
                                            "file_path": rel_path,
                                            "start_line": decl.start_point[0] + 1,
                                            "end_line": decl.end_point[0] + 1,
                                            "body_sha256": body_hash,
                                            "visibility": "public" if is_exported else "package",
                                            "decorators_json": "[]",
                                            **extras(decl),
                                        }
                                    )

                elif child.type == "expression_statement":
                    self._collect_cjs_export_definitions(
                        child, source_bytes, rel_path, scope, symbols, stack, extras
                    )

                elif child.type in ("program", "statement_block", "class_body"):
                    stack.append((child, scope, is_exported))

    def _collect_cjs_export_definitions(
        self,
        stmt: Node,
        source_bytes: bytes,
        rel_path: str,
        scope: str,
        symbols: list[dict[str, Any]],
        stack: list[tuple[Node, str, bool]],
        extras: Callable[[Node], dict[str, Any]],
    ) -> None:
        """Extract symbols from ``exports.<fn> = ...`` and ``module.exports = ...``."""

        def emit_fn_or_class(name: str, val_node: Node, span_node: Node) -> None:
            fqname = f"{scope}.{name}" if scope else name
            if val_node.type in ("arrow_function", "function_expression"):
                body_node = val_node.child_by_field_name("body") or val_node
                body_hash = hashlib.sha256(
                    source_bytes[body_node.start_byte : body_node.end_byte]
                ).hexdigest()
                symbols.append(
                    {
                        "fqname": fqname,
                        "name": name,
                        "kind": "function",
                        "file_path": rel_path,
                        "start_line": span_node.start_point[0] + 1,
                        "end_line": span_node.end_point[0] + 1,
                        "body_sha256": body_hash,
                        "visibility": "public",
                        "decorators_json": "[]",
                        **extras(span_node),
                    }
                )
            elif val_node.type == "class":
                body = val_node.child_by_field_name("body")
                body_node = body or val_node
                body_hash = hashlib.sha256(
                    source_bytes[body_node.start_byte : body_node.end_byte]
                ).hexdigest()
                symbols.append(
                    {
                        "fqname": fqname,
                        "name": name,
                        "kind": "class",
                        "file_path": rel_path,
                        "start_line": span_node.start_point[0] + 1,
                        "end_line": span_node.end_point[0] + 1,
                        "body_sha256": body_hash,
                        "visibility": "public",
                        "decorators_json": "[]",
                        **extras(span_node),
                    }
                )
                if body is not None:
                    stack.append((body, fqname, False))

        for expr in stmt.children:
            if expr.type != "assignment_expression":
                continue
            left = expr.child_by_field_name("left")
            right = _unwrap_ts_value(expr.child_by_field_name("right"))
            if left is None or right is None:
                continue
            left_text = _get_node_text(left, source_bytes).strip()
            if left_text == "module.exports":
                if right.type == "object":
                    for pair in right.children:
                        if pair.type != "pair":
                            continue
                        key_node = pair.child_by_field_name("key")
                        pair_val = _unwrap_ts_value(pair.child_by_field_name("value"))
                        if key_node is None or pair_val is None:
                            continue
                        prop_name = _get_node_text(key_node, source_bytes).strip("'\"`")
                        if prop_name:
                            emit_fn_or_class(prop_name, pair_val, pair)
                elif right.type in ("class", "function_expression", "arrow_function"):
                    name_node = (
                        right.child_by_field_name("name")
                        if right.type in ("class", "function_expression")
                        else None
                    )
                    sym_name = _get_node_text(name_node, source_bytes) if name_node else "default"
                    emit_fn_or_class(sym_name, right, expr)
            else:
                prop_name: str | None = None
                if left_text.startswith("exports."):
                    prop_name = left_text[len("exports.") :]
                elif left_text.startswith("module.exports."):
                    prop_name = left_text[len("module.exports.") :]
                if prop_name and "." not in prop_name:
                    emit_fn_or_class(prop_name, right, expr)

    def index_unit_tier2(
        self,
        unit: IndexUnit,
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
        *,
        include_tests: bool = False,
    ) -> IndexResult:
        """Extract definitions, imports, calls, unresolved refs, and entrypoints."""
        repo_root = unit.root_dir
        file_records, symbol_records = (
            definitions if definitions is not None else self.extract_definitions(unit)
        )

        known_fqnames: set[str] = set()
        known_names: dict[str, str] = {}
        known_files: set[str] = set()
        scope_options = symbol_context.get("scope_options") if symbol_context else None

        if symbol_context:
            known_fqnames = symbol_context.get("fqnames", {}).get(self.name, set())
            known_names = symbol_context.get("names", {}).get(self.name, {})
            known_files = symbol_context.get("files", set())
        else:
            for s in symbol_records:
                known_fqnames.add(s["fqname"])
            known_names = build_name_table(symbol_records, file_records)
            for f in file_records:
                known_files.add(f["path"])

        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        entrypoints: list[dict[str, Any]] = []
        facts: list[dict[str, Any]] = []
        nextjs_cache: dict[Path, Path | None] = {}
        unit_file_entries: list[tuple[str, str, Path]] = []
        nest_bootstrap_files: list[tuple[str, str, bytes, Any]] = []
        fastify_autoload_files: list[tuple[str, str, bytes, Any]] = []
        fastify_decorated_files: list[tuple[str, str, bytes, Any]] = []
        next_middlewares: dict[Path, tuple[str, str, tuple[str, ...]]] = {}
        root_middlewares: set[Path] = set()
        uses_hono = False
        uses_express = False
        hono_named_files: set[str] = set()
        exported_consts_by_file: dict[str, dict[str, str]] = {}
        _LOADED_LRU_MAX = 64
        loaded: OrderedDict[str, tuple[bytes, Node] | None] = OrderedDict()

        def _cache_loaded(rel: str, val: tuple[bytes, Node] | None) -> None:
            loaded[rel] = val
            loaded.move_to_end(rel)
            while len(loaded) > _LOADED_LRU_MAX:
                loaded.popitem(last=False)

        singleton_classes: dict[str, str] = {}
        class_bases: dict[str, list[str]] = {}
        callable_fqnames = {
            s["fqname"] for s in symbol_records if s.get("kind") in ("function", "method")
        }
        scanned_singletons: set[str] = set()
        imported_targets: set[str] = set()
        reexport_cache: dict[str, _BarrelReexports] = {}
        cjs_default_cache: dict[str, str | None] = {}
        tsconfig_rel = unit.metadata.get("tsconfig")
        unit_dir = (repo_root / tsconfig_rel).parent if tsconfig_rel else unit.root_dir
        ts_resolver = TsConfigResolver.from_unit_dir(unit_dir, repo_root)

        def _get_cjs_default(target_rel: str) -> str | None:
            if target_rel in cjs_default_cache:
                return cjs_default_cache[target_rel]
            cjs_default_cache[target_rel] = None
            if (
                not target_rel.endswith(TS_EXTENSIONS)
                or is_excluded_by_scope(target_rel, scope_options)
                or is_minified_or_bundled_js(target_rel)
            ):
                return None
            try:
                target_bytes = (repo_root / target_rel).read_bytes()
            except OSError:
                return None
            if is_minified_or_bundled_js(target_rel, target_bytes):
                return None
            target_tree = self._get_parser_for_path(target_rel).parse(target_bytes)
            cjs_default_cache[target_rel] = _cjs_default_export_name(
                target_tree.root_node, target_bytes
            )
            return cjs_default_cache[target_rel]

        cjs_defaults = _CjsDefaultResolver(known_fqnames, _get_cjs_default)

        for full_path in unit.files:
            try:
                rel_path = full_path.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = str(full_path)

            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue

            module_name = _module_name(rel_path)

            parser = self._get_parser_for_path(rel_path)
            tree = parser.parse(source_bytes)
            unit_file_entries.append((rel_path, module_name, full_path))
            _cache_loaded(rel_path, (source_bytes, tree.root_node))
            exported_consts_by_file[rel_path] = _collect_module_const_strings(
                tree.root_node, source_bytes
            )
            if (
                b"APP_GUARD" in source_bytes
                or b"useGlobalGuards" in source_bytes
                or b"setGlobalPrefix" in source_bytes
                or b"enableVersioning" in source_bytes
                or b"registerAs" in source_bytes
            ):
                nest_bootstrap_files.append((rel_path, module_name, source_bytes, tree))
            if any(m in source_bytes for m in _FASTIFY_AUTOLOAD_MARKERS):
                fastify_autoload_files.append((rel_path, module_name, source_bytes, tree))
            if b"decorate" in source_bytes or b"FastifyInstance" in source_bytes:
                fastify_decorated_files.append((rel_path, module_name, source_bytes, tree))
            if _HONO_MODULE_MARKER.search(source_bytes) or b"@hono/" in source_bytes:
                uses_hono = True
                hono_named_files.add(rel_path)
            if not uses_express and _EXPRESS_MODULE_MARKER.search(source_bytes):
                uses_express = True
            if not is_test_path_for_entrypoints(rel_path) and posixpath.basename(
                rel_path
            ).startswith("middleware."):
                proj_root = _nextjs_project_root(repo_root, rel_path, nextjs_cache)
                if proj_root is not None:
                    with contextlib.suppress(ValueError):
                        norm = (repo_root / rel_path).resolve().relative_to(proj_root).as_posix()
                        if _NEXT_MIDDLEWARE_RE.match(norm):
                            if not norm.startswith("src/"):
                                root_middlewares.add(proj_root)
                                next_middlewares.pop(proj_root, None)
                                mw = _nextjs_middleware_info(
                                    rel_path, tree.root_node, source_bytes, repo_root, nextjs_cache
                                )
                                if mw is not None:
                                    _, mw_rel, mw_sym, mw_matchers = mw
                                    next_middlewares[proj_root] = (mw_rel, mw_sym, mw_matchers)
                            elif proj_root not in root_middlewares:
                                mw = _nextjs_middleware_info(
                                    rel_path, tree.root_node, source_bytes, repo_root, nextjs_cache
                                )
                                if mw is not None:
                                    _, mw_rel, mw_sym, mw_matchers = mw
                                    next_middlewares[proj_root] = (mw_rel, mw_sym, mw_matchers)
            cjs_default_cache[rel_path] = _cjs_default_export_name(tree.root_node, source_bytes)
            reexport_cache[rel_path] = _collect_barrel_reexports(
                tree.root_node, source_bytes, rel_path, known_files, ts_resolver=ts_resolver
            )
            scanned_singletons.add(rel_path)
            _collect_module_singletons(
                tree.root_node,
                source_bytes,
                rel_path,
                module_name,
                known_fqnames,
                known_names,
                known_files,
                singleton_classes,
                imported_targets,
                ts_resolver=ts_resolver,
                cjs_defaults=cjs_defaults,
            )
            _collect_class_bases(
                tree.root_node,
                source_bytes,
                rel_path,
                module_name,
                known_fqnames,
                known_names,
                known_files,
                class_bases,
                ts_resolver=ts_resolver,
            )

        for target_rel in sorted(imported_targets - scanned_singletons):
            if not target_rel.endswith(TS_EXTENSIONS):
                continue
            if is_excluded_by_scope(target_rel, scope_options) or is_minified_or_bundled_js(
                target_rel
            ):
                continue
            try:
                target_bytes = (repo_root / target_rel).read_bytes()
            except OSError:
                continue
            if is_minified_or_bundled_js(target_rel, target_bytes):
                continue
            target_tree = self._get_parser_for_path(target_rel).parse(target_bytes)
            _collect_module_singletons(
                target_tree.root_node,
                target_bytes,
                target_rel,
                _module_name(target_rel),
                known_fqnames,
                known_names,
                known_files,
                singleton_classes,
                ts_resolver=ts_resolver,
                cjs_defaults=cjs_defaults,
            )
            _collect_class_bases(
                target_tree.root_node,
                target_bytes,
                target_rel,
                _module_name(target_rel),
                known_fqnames,
                known_names,
                known_files,
                class_bases,
                ts_resolver=ts_resolver,
            )

        def _get_reexports(target_rel: str) -> _BarrelReexports:
            cached = reexport_cache.get(target_rel)
            if cached is not None:
                return cached
            if (
                not target_rel.endswith(TS_EXTENSIONS)
                or is_excluded_by_scope(target_rel, scope_options)
                or is_minified_or_bundled_js(target_rel)
            ):
                reexport_cache[target_rel] = ({}, [])
                return reexport_cache[target_rel]
            try:
                target_bytes = (repo_root / target_rel).read_bytes()
            except OSError:
                reexport_cache[target_rel] = ({}, [])
                return reexport_cache[target_rel]
            if is_minified_or_bundled_js(target_rel, target_bytes):
                reexport_cache[target_rel] = ({}, [])
                return reexport_cache[target_rel]
            target_tree = self._get_parser_for_path(target_rel).parse(target_bytes)
            reexport_cache[target_rel] = _collect_barrel_reexports(
                target_tree.root_node,
                target_bytes,
                target_rel,
                known_files,
                ts_resolver=ts_resolver,
            )
            return reexport_cache[target_rel]

        barrel_known = known_fqnames | set(singleton_classes)

        def _barrel_resolver(r_path: str, m_key: str, s_name: str) -> str | None:
            return _resolve_barrel_symbol(r_path, m_key, s_name, barrel_known, _get_reexports)

        def _defines_symbol(target_rel: str, s_name: str) -> bool:
            loaded_target = _load(target_rel)
            return loaded_target is not None and _is_module_exported_symbol(
                loaded_target[1], loaded_target[0], s_name
            )

        def _barrel_target_resolver(r_path: str, s_name: str | None) -> tuple[str, str | None]:
            return _resolve_barrel_target(
                r_path, s_name, _get_reexports, defines_symbol=_defines_symbol
            )

        def _get_exported_consts(target_rel: str) -> dict[str, str]:
            cached = exported_consts_by_file.get(target_rel)
            if cached is not None:
                return cached
            exported_consts_by_file[target_rel] = {}
            if (
                not target_rel.endswith(TS_EXTENSIONS)
                or is_excluded_by_scope(target_rel, scope_options)
                or is_minified_or_bundled_js(target_rel)
            ):
                return exported_consts_by_file[target_rel]
            try:
                target_bytes = (repo_root / target_rel).read_bytes()
            except OSError:
                return exported_consts_by_file[target_rel]
            if is_minified_or_bundled_js(target_rel, target_bytes):
                return exported_consts_by_file[target_rel]
            target_tree = self._get_parser_for_path(target_rel).parse(target_bytes)
            exported_consts_by_file[target_rel] = _collect_module_const_strings(
                target_tree.root_node, target_bytes
            )
            return exported_consts_by_file[target_rel]

        nest_bootstrap = _extract_nestjs_bootstrap_config(
            nest_bootstrap_files, include_tests=include_tests
        )
        nest_bootstrap_files.clear()
        fastify_autoload = _extract_fastify_autoload_config(
            fastify_autoload_files, include_tests=include_tests
        )
        fastify_autoload_files.clear()
        decorated_factories = _collect_fastify_decorated_factories(
            fastify_decorated_files,
            known_fqnames,
            known_names,
            known_files,
            ts_resolver,
            _barrel_resolver,
            cjs_defaults,
            singleton_classes,
            include_tests=include_tests,
        )
        fastify_decorated_files.clear()
        express_mounts: list[tuple[Any, ...]] = []
        express_export_aliases: dict[tuple[str, str], str] = {}
        express_export_bindings: dict[tuple[str, str | None], str] = {}
        express_unknown_parents: set[tuple[str, str]] = set()
        fastify_mounts: list[tuple[Any, ...]] = []
        fastify_plugins: dict[str, dict[str | None, int]] = {}

        def _load(rel: str) -> tuple[bytes, Node] | None:
            if rel in loaded:
                loaded.move_to_end(rel)
                return loaded[rel]
            val: tuple[bytes, Node] | None = None
            if rel.endswith(TS_EXTENSIONS) and not is_excluded_by_scope(rel, scope_options):
                with contextlib.suppress(OSError):
                    data = (repo_root / rel).read_bytes()
                    root = self._get_parser_for_path(rel).parse(data).root_node
                    val = (data, root)
            _cache_loaded(rel, val)
            return val

        guard_names = _GuardNames(
            _load,
            lambda spec, cur: _resolve_ts_import(spec, cur, known_files, ts_resolver),
            _barrel_target_resolver,
        )
        express_layers = _ExpressLayers(aliases=express_export_aliases)
        value_types = TsValueTypes(
            _load,
            lambda spec, cur: _resolve_ts_import(spec, cur, known_files, ts_resolver),
            _barrel_target_resolver,
            _module_name,
            known_fqnames,
            _import_specifiers,
            _collect_scope_names,
        )

        def _project_code() -> list[bytes]:
            return [
                path.read_bytes()
                for rel in sorted(known_files | loaded.keys())
                if rel.endswith(TS_EXTENSIONS) and not is_test_path_for_entrypoints(rel)
                if (path := repo_root / rel).is_file()
            ]

        nest_guards = _NestGuards(guard_names, _project_code)

        hono = _HonoApps(_ExpressLayers(semantics=HONO_SEMANTICS, hono=HonoProject()))
        for rel_path, module_name, _full_path in unit_file_entries:
            loaded_entry = _load(rel_path)
            if loaded_entry is None:
                continue
            source_bytes, root_node = loaded_entry
            self._analyze_file(
                root_node,
                source_bytes,
                rel_path,
                module_name,
                repo_root,
                known_fqnames,
                known_names,
                known_files,
                references,
                unresolved_refs,
                entrypoints,
                facts,
                include_tests=include_tests,
                nextjs_cache=nextjs_cache,
                nest_bootstrap=nest_bootstrap,
                fastify_autoload=fastify_autoload,
                decorated_factories=decorated_factories,
                singleton_classes=singleton_classes,
                class_bases=class_bases,
                barrel_resolver=_barrel_resolver,
                barrel_target_resolver=_barrel_target_resolver,
                exported_consts_resolver=_get_exported_consts,
                ts_resolver=ts_resolver,
                cjs_defaults=cjs_defaults,
                express_mounts=express_mounts,
                express_export_aliases=express_export_aliases,
                express_export_bindings=express_export_bindings,
                express_unknown_parents=express_unknown_parents,
                fastify_mounts=fastify_mounts,
                fastify_plugins=fastify_plugins,
                guard_names=guard_names,
                nest_guards=nest_guards,
                express_layers=express_layers,
                callable_fqnames=callable_fqnames,
                value_types=value_types,
            )

            if uses_hono:
                hono.collect(
                    root_node,
                    rel_path,
                    source_bytes,
                    guard_names,
                    rel_path in hono_named_files,
                    module_name=module_name,
                )

        if uses_hono and not uses_express:
            # ``app.get(...)`` in a file that never names Hono: ``app`` came from elsewhere, so
            # only the route's own guards count, read by Hono's rules.
            express_layers = _ExpressLayers(semantics=HONO_SEMANTICS, hono=hono.layers.hono)
        _apply_express_mount_prefixes(
            entrypoints,
            express_mounts,
            express_export_aliases,
            express_layers,
            guard_names,
            express_export_bindings=express_export_bindings,
            unknown_parents=express_unknown_parents,
        )
        facts.extend(hono.facts(guard_names))
        if fastify_mounts or any("_fastify_node" in ep for ep in entrypoints):
            _compose_fastify_mounts(entrypoints, fastify_mounts, fastify_plugins)

        if any("_fastify_at" in ep for ep in entrypoints):

            def _text_of(rel: str) -> bytes:
                with contextlib.suppress(OSError):
                    return (repo_root / rel).read_bytes()
                return b""

            texts = {
                rel: _text_of(rel)
                for rel in sorted(known_files | {rel for rel, *_ in unit_file_entries})
                if rel.endswith(TS_EXTENSIONS) and not rel.endswith(".d.ts")
            }

            def _autoloaded(opts: Node, rel: str) -> list[str]:
                src, root = _load(rel) or (b"", opts)
                consts = _collect_module_const_strings(root, src)
                here = _normalize_rel_dir(posixpath.dirname(rel))
                at = _resolve_autoload_dir(
                    _object_property(opts, "dir", src), here, consts, src, True
                )
                found = [] if not at else [f for f in texts if f.startswith(f"{at}/")]
                repo_resolved = repo_root.resolve()
                target_dir = (repo_root / at).resolve() if found and at else None
                if not found or target_dir is None or not target_dir.is_relative_to(repo_resolved):
                    raise Unrecognised("autoload folder")
                scripts: set[str] = set()
                for f in target_dir.rglob("*.[cmjt]*"):
                    if _SCRIPT(f.name):
                        resolved = f.resolve()
                        if not resolved.is_relative_to(repo_resolved):
                            raise Unrecognised("autoload folder")
                        scripts.add(resolved.relative_to(repo_resolved).as_posix())
                if scripts - texts.keys():
                    raise Unrecognised("autoload folder")
                # The paths of these routes show the folder only when its mount was read as well.
                if all(at != m.base_dir for m in fastify_autoload.mounts):
                    fastify_unit.prefixed = True
                return found

            shipped = [
                rel
                for rel in texts
                if (include_tests or not is_test_path_for_entrypoints(rel))
                and not is_excluded_by_scope(rel, scope_options)
            ]
            target = ProjectFiles(
                repo_root,
                known_files,
                lambda spec, cur: _resolve_ts_import(spec, cur, known_files, ts_resolver),
            )
            fastify_unit = FastifyUnit(
                guard_names, _load, texts.__getitem__, shipped, target, _autoloaded
            )
            fastify = FastifyLogin(fastify_unit)
            for ep in entrypoints:
                if (at := ep.pop("_fastify_at", None)) is not None:
                    if hooks := fastify.login(
                        ep["file_path"], at, ep["route_or_trigger"], ep["method"]
                    ):
                        ep["auth_status"] = AUTH_STATUS_PROTECTED
                        ep["auth_symbols_json"] = json.dumps(hooks)
                        ep["auth_evidence"] = json.dumps([""] * len(hooks))
                    else:
                        ep["auth_status"] = AUTH_STATUS_NOT_DETERMINED
                        ep["auth_status_reason"] = AUTH_REASON_FRAMEWORK_NOT_READ

        for ep in entrypoints:
            if (handler := ep.pop("_next_handler", None)) is not None:
                sem = NEXT_ROUTE_SEMANTICS if ep["method"] != "ANY" else NEXT_API_SEMANTICS
                ref = GuardRef(handler, ep["file_path"], in_handler=True)
                login = resolve_guards([ref], guard_names, sem)
                status, reason = login.status, login.reason
                if status == AUTH_STATUS_PUBLIC:
                    status, reason = AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD
                if status != AUTH_STATUS_PROTECTED and next_middlewares:
                    proj_root = _nextjs_project_root(repo_root, ep["file_path"], nextjs_cache)
                    if proj_root is not None and proj_root in next_middlewares:
                        mw_rel, mw_sym, mw_matchers = next_middlewares[proj_root]
                        if match_next_matcher(ep["route_or_trigger"], mw_matchers) is True:
                            mw_login = resolve_guards(
                                [GuardRef(mw_sym, mw_rel)],
                                guard_names,
                                NEXT_MIDDLEWARE_SEMANTICS,
                                route=ep["route_or_trigger"],
                            )
                            if mw_login.status == AUTH_STATUS_PROTECTED:
                                status, reason, login = AUTH_STATUS_PROTECTED, None, mw_login
                ep["auth_status"], ep["auth_status_reason"] = status, reason
                if status == AUTH_STATUS_PROTECTED:
                    ep["auth_symbols_json"] = json.dumps(login.auth_symbols)
                    ep["auth_evidence"] = json.dumps(login.auth_evidence)

        for ep in entrypoints:
            if ep.get("kind") != "http":
                continue
            status = ep.get("auth_status")
            if not status:
                ep["auth_status"] = AUTH_STATUS_NOT_DETERMINED
                status = AUTH_STATUS_NOT_DETERMINED
            if status == AUTH_STATUS_NOT_DETERMINED and not ep.get("auth_status_reason"):
                has_syms = bool(parse_auth_symbols(ep.get("auth_symbols_json")))
                ep["auth_status_reason"] = (
                    AUTH_REASON_UNRESOLVED_GUARD if has_syms else AUTH_REASON_NO_GUARD_DECORATOR
                )

        entrypoints.extend(
            _extract_package_json_bins(
                repo_root,
                file_records,
                include_tests=include_tests,
            )
        )

        return IndexResult(
            unit_id=unit.unit_id,
            tier=IndexingTier.TIER2,
            success=True,
            symbols_count=len(symbol_records),
            files_indexed=unit.files,
            unresolved_refs=unresolved_refs,
            fallback_reason="tool_unavailable",
            files=file_records,
            symbols=symbol_records,
            references=references,
            entrypoints=entrypoints,
            infra_artifacts=[],
            facts=facts,
            symbol_relations=relations_from_inherits_facts(facts),
        )

    def _analyze_file(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        repo_root: Path,
        known_fqnames: set[str],
        known_names: dict[str, str],
        known_files: set[str],
        references: list[dict[str, Any]],
        unresolved_refs: list[dict[str, Any]],
        entrypoints: list[dict[str, Any]],
        facts: list[dict[str, Any]] | None = None,
        *,
        include_tests: bool = False,
        nextjs_cache: dict[Path, Path | None] | None = None,
        nest_bootstrap: _NestBootstrapConfig | None = None,
        fastify_autoload: _FastifyAutoloadConfig | None = None,
        decorated_factories: dict[str, str] | None = None,
        singleton_classes: dict[str, str] | None = None,
        class_bases: dict[str, list[str]] | None = None,
        barrel_resolver: Callable[[str, str, str], str | None] | None = None,
        barrel_target_resolver: Callable[[str, str | None], tuple[str, str | None]] | None = None,
        exported_consts_resolver: Callable[[str], dict[str, str]] | None = None,
        ts_resolver: TsConfigResolver | None = None,
        cjs_defaults: _CjsDefaultResolver | None = None,
        express_mounts: list[tuple[Any, ...]] | None = None,
        express_export_aliases: dict[tuple[str, str], str] | None = None,
        express_export_bindings: dict[tuple[str, str | None], str] | None = None,
        express_unknown_parents: set[tuple[str, str]] | None = None,
        fastify_mounts: list[tuple[Any, ...]] | None = None,
        fastify_plugins: dict[str, dict[str | None, int]] | None = None,
        guard_names: _GuardNames | None = None,
        nest_guards: _NestGuards | None = None,
        express_layers: _ExpressLayers | None = None,
        callable_fqnames: set[str] | None = None,
        value_types: TsValueTypes | None = None,
    ) -> None:
        """Extract imports, call refs, Express/Fastify entrypoints, and fetch/axios callers."""
        columns = LineColumns(source_bytes)
        file_imports: dict[str, str] = {}
        import_file_targets: dict[str, tuple[str, str | None]] = {}
        internal_specifiers: set[str] = set()
        external_type_imports: dict[str, str] = {}
        bound_names: set[str] = set()
        express_receivers: set[str] = set()
        express_bindings: dict[str, str] = {}
        local_call_vars: dict[str, int] = {}
        wrapper_router_vars: set[str] = set()
        create_root_vars: set[str] = set()
        class_this_fields: dict[str, dict[str, str]] = {}
        pending_class_field_specs = _collect_class_this_field_specs(root, module_name, source_bytes)
        reg_state: (
            tuple[
                dict[tuple[str, str], set[str]],
                dict[tuple[str, str], set[str]],
            ]
            | None
        ) = None
        reg_state_key: tuple[int, int] | None = None

        def _get_reg_state() -> tuple[
            dict[tuple[str, str], set[str]],
            dict[tuple[str, str], set[str]],
        ]:
            nonlocal reg_state, reg_state_key
            key = (len(file_imports), len(bound_names))
            if reg_state is None or reg_state_key != key:
                reg_state = _collect_registry_and_callback_tables(
                    root,
                    module_name,
                    file_imports,
                    bound_names,
                    known_fqnames,
                    known_names,
                    source_bytes,
                )
                reg_state_key = key
            return reg_state

        def _record_callback_table_args(args_n: Node | None) -> None:
            if args_n is None:
                return
            candidates: list[tuple[Node, str, str]] = []
            for arg in _arg_nodes(args_n):
                if arg.type != "member_expression":
                    continue
                obj_n = arg.child_by_field_name("object")
                prop_n = arg.child_by_field_name("property")
                if obj_n is None or obj_n.type != "identifier" or prop_n is None:
                    continue
                candidates.append(
                    (
                        arg,
                        _get_node_text(obj_n, source_bytes).strip(),
                        _get_node_text(prop_n, source_bytes).strip(),
                    )
                )
            if not candidates:
                return
            _, table_callables = _get_reg_state()
            if not table_callables:
                return
            for arg, obj_name, prop_name in candidates:
                table_name = _enclosing_for_in_iterable(arg, obj_name, source_bytes) or obj_name
                for target_fq in sorted(table_callables.get((table_name, prop_name), ())):
                    references.append(
                        {
                            "symbol_fqname": target_fq,
                            "file_path": rel_path,
                            "line": arg.start_point[0] + 1,
                            "col": columns.col(arg.start_point[0], arg.start_point[1]),
                            "ref_kind": "call",
                            "ref_role": classify_ast_node(arg, "typescript").value,
                        }
                    )

        iife_boot_count = 0
        fastify_decorated_vars: dict[str, str] = {}
        scope_cache: dict[int, frozenset[str]] = {}
        handled_require_calls: set[tuple[int, int]] = set()
        curr_dir = os.path.dirname(rel_path)
        is_test = not include_tests and is_test_path_for_entrypoints(rel_path)
        is_legacy_test_only = is_test and not is_test_path(rel_path)
        has_express_module = bool(_EXPRESS_MODULE_MARKER.search(source_bytes))
        is_hono_only = bool(_HONO_MODULE_MARKER.search(source_bytes) and not has_express_module)
        is_koa_only = bool(_KOA_MODULE_MARKER.search(source_bytes) and not has_express_module)
        scan_fastify = not is_test and b"astify" in source_bytes
        imported_consts: dict[str, str] = {}
        if exported_consts_resolver is not None and (scan_fastify or not is_test):
            for child in root.children:
                if child.type == "import_statement":
                    s_node = child.child_by_field_name("source")
                    if s_node is None:
                        continue
                    imp_p = _get_node_text(s_node, source_bytes).strip("'\"`")
                    ok, r_path, _ = _resolve_ts_import(imp_p, curr_dir, known_files, ts_resolver)
                    if not ok:
                        continue
                    sp_nodes, _ = _import_specifiers(child, source_bytes)
                    for sp in sp_nodes:
                        if sp.type == "import_specifier":
                            nn = sp.child_by_field_name("name")
                            an = sp.child_by_field_name("alias")
                            sn = _get_node_text(nn or sp, source_bytes)
                            ln = _get_node_text(an, source_bytes) if an else sn
                            target_rel, target_sym = (
                                barrel_target_resolver(r_path, sn)
                                if barrel_target_resolver is not None
                                else (r_path, sn)
                            )
                            resolved_sym = target_sym or sn
                            file_c = exported_consts_resolver(target_rel)
                            if resolved_sym in file_c:
                                imported_consts[ln] = file_c[resolved_sym]
        module_consts = (
            _collect_module_const_strings(root, source_bytes, initial_consts=imported_consts)
            if (scan_fastify or not is_test)
            else {}
        )
        fastify_prefix = (
            _resolve_fastify_file_prefix(
                rel_path, fastify_autoload, root, module_consts, source_bytes
            )
            if scan_fastify
            else ""
        )
        fastify_receivers, fastify_fp_ids = (
            _collect_fastify_file_context(root, source_bytes) if scan_fastify else (set(), set())
        )
        fp_imports = (
            _collect_pkg_bindings(root, ("fastify-plugin",), source_bytes)
            if scan_fastify
            else set()
        )
        exported_fastify_fns, local_fastify_fns = (
            _collect_fastify_plugins(root, fp_imports, source_bytes) if scan_fastify else ({}, {})
        )
        if fastify_plugins is not None and exported_fastify_fns:
            fastify_plugins[rel_path] = exported_fastify_fns
        if not is_hono_only and not is_koa_only and not is_test:
            _use_targets: set[str] = set()
            _router_method_receivers: set[str] = set()
            _router_methods = {
                "get",
                "post",
                "put",
                "patch",
                "delete",
                "head",
                "options",
                "all",
                "use",
                "route",
            }
            for _n in _walk(root):
                if _n.type == "variable_declarator":
                    _nn = _n.child_by_field_name("name")
                    _nv = _unwrap_ts_value(_n.child_by_field_name("value"))
                    if (
                        _nn is not None
                        and _nn.type == "identifier"
                        and _nv is not None
                        and _nv.type == "call_expression"
                        and not _express_receiver_name(_n, source_bytes)
                        and not _require_call_path(
                            _nv.child_by_field_name("function"), source_bytes
                        )
                    ):
                        _fn_n = _nv.child_by_field_name("function")
                        _fn_txt = _get_node_text(_fn_n, source_bytes).strip() if _fn_n else ""
                        if _fn_txt != "require":
                            local_call_vars[_get_node_text(_nn, source_bytes)] = _n.start_byte
                elif _n.type == "call_expression":
                    _fn = _n.child_by_field_name("function")
                    _prop = (
                        _fn.child_by_field_name("property")
                        if _fn and _fn.type == "member_expression"
                        else None
                    )
                    if _prop is not None:
                        _prop_txt = _get_node_text(_prop, source_bytes)
                        if _prop_txt in _router_methods:
                            _obj = _unwrap_ts_value(_fn.child_by_field_name("object"))
                            while _obj is not None and _obj.type == "call_expression":
                                _ofn = _obj.child_by_field_name("function")
                                if _ofn is None or _ofn.type != "member_expression":
                                    break
                                _obj = _unwrap_ts_value(_ofn.child_by_field_name("object"))
                            if _obj is not None and _obj.type == "identifier":
                                _router_method_receivers.add(_get_node_text(_obj, source_bytes))
                        if _prop_txt == "use":
                            _args = _arg_nodes(_n.child_by_field_name("arguments"))
                            _last = _unwrap_ts_value(_args[-1]) if _args else None
                            if _last is not None and _last.type == "identifier":
                                _use_targets.add(_get_node_text(_last, source_bytes))
            for _vt in _use_targets:
                if (
                    _vt in local_call_vars
                    and _vt in _router_method_receivers
                    and _vt not in import_file_targets
                ):
                    wrapper_router_vars.add(_vt)

        def record_ts_call(call_site: Node, fn_node: Node) -> str:
            if _unwrap_inline_iife_fn(fn_node) is not None:
                return ""
            cur_fn = fn_node
            while cur_fn.type == "member_expression":
                obj_n = cur_fn.child_by_field_name("object")
                if obj_n is None or obj_n.type != "call_expression":
                    break
                inner_fn = obj_n.child_by_field_name("function")
                if inner_fn is None:
                    break
                if _unwrap_inline_iife_fn(inner_fn) is not None:
                    return ""
                cur_fn = inner_fn
            fn_text = _get_node_text(fn_node, source_bytes).strip()
            head = fn_text.split(".", 1)[0]
            shadowed = head != "this" and _is_locally_shadowed(
                call_site, head, scope_cache, source_bytes
            )
            target_fqname = _resolve_symbol_ref(
                fn_text,
                module_name,
                file_imports,
                bound_names,
                known_fqnames,
                known_names,
                case_insensitive_import=True,
                shadowed=shadowed,
            )

            if not shadowed and target_fqname == fn_text and external_type_imports:
                for alias in sorted(external_type_imports, key=len, reverse=True):
                    if fn_text == alias or fn_text.startswith(f"{alias}."):
                        target_fqname = external_type_imports[alias] + fn_text[len(alias) :]
                        break

            if target_fqname == fn_text and fn_text.startswith("this."):
                if pending_class_field_specs:
                    for spec_cls_fq, spec_fname, spec_ftext in pending_class_field_specs:
                        resolved_field = _resolve_ts_field_type(
                            spec_ftext,
                            module_name,
                            file_imports,
                            external_type_imports,
                            known_fqnames,
                        )
                        if resolved_field:
                            class_this_fields.setdefault(spec_cls_fq, {})[spec_fname] = (
                                resolved_field
                            )
                    pending_class_field_specs.clear()
                parts = fn_text.split(".", 2)
                cls_fq = _enclosing_class_fqname(call_site, module_name, source_bytes)
                member_name = parts[1].rstrip("?!") if len(parts) >= 2 else ""
                if len(parts) == 2 and cls_fq is not None and member_name:
                    cand = f"{cls_fq}.{member_name}"
                    if cand in known_fqnames:
                        target_fqname = cand
                    elif class_bases:
                        for anc_fq in _ancestor_classes(cls_fq, class_bases):
                            anc_cand = f"{anc_fq}.{member_name}"
                            if anc_cand in known_fqnames:
                                target_fqname = anc_cand
                                break
                if (
                    target_fqname == fn_text
                    and len(parts) >= 2
                    and cls_fq is not None
                    and member_name
                ):
                    rest = f".{parts[2].rstrip('?!')}" if len(parts) > 2 else ""
                    field_type = class_this_fields.get(cls_fq, {}).get(member_name)
                    if field_type is None and class_bases:
                        for anc_fq in _ancestor_classes(cls_fq, class_bases):
                            field_type = class_this_fields.get(anc_fq, {}).get(member_name)
                            if field_type is not None:
                                break
                    if field_type is not None:
                        target_fqname = field_type + rest

            if target_fqname not in known_fqnames and singleton_classes and "." in fn_text:
                m_head, m_rest = fn_text.split(".", 1)
                if not shadowed and f"{module_name}.{m_head}" in singleton_classes:
                    cand = f"{singleton_classes[f'{module_name}.{m_head}']}.{m_rest}"
                    if cand in known_fqnames:
                        target_fqname = cand
                if target_fqname not in known_fqnames and target_fqname.endswith(f".{m_rest}"):
                    base_fq = target_fqname[: -(len(m_rest) + 1)]
                    if base_fq in singleton_classes:
                        cand = f"{singleton_classes[base_fq]}.{m_rest}"
                        if cand in known_fqnames:
                            target_fqname = cand

            if target_fqname not in known_fqnames and decorated_factories and "." in fn_text:
                d_parts = fn_text.split(".")
                if len(d_parts) >= 3 and d_parts[-2] in decorated_factories:
                    cand = f"{decorated_factories[d_parts[-2]]}.{d_parts[-1]}"
                    if cand in known_fqnames:
                        target_fqname = cand
                elif len(d_parts) == 2 and d_parts[0] in fastify_decorated_vars:
                    cand = f"{fastify_decorated_vars[d_parts[0]]}.{d_parts[1]}"
                    if cand in known_fqnames:
                        target_fqname = cand

            if value_types is not None and target_fqname not in known_fqnames and "." in fn_text:
                vt_target = value_types.target(rel_path, fn_node)
                if vt_target is not None:
                    target_fqname = vt_target

            tok = callee_token_node(fn_node)
            references.append(
                {
                    "symbol_fqname": target_fqname,
                    "file_path": rel_path,
                    "line": tok.start_point[0] + 1,
                    "col": columns.col(tok.start_point[0], tok.start_point[1]),
                    "ref_kind": "call",
                    "ref_role": classify_ast_node(tok, "typescript").value,
                }
            )
            if fn_node.type == "member_expression":
                sub_n = fn_node.child_by_field_name("object")
                meth_n = fn_node.child_by_field_name("property")
                reg_obj: Node | None = None
                if sub_n is not None and meth_n is not None:
                    if sub_n.type == "subscript_expression":
                        reg_obj = sub_n.child_by_field_name("object")
                    elif sub_n.type == "call_expression":
                        g_fn = sub_n.child_by_field_name("function")
                        if g_fn is not None and g_fn.type == "member_expression":
                            g_prop = g_fn.child_by_field_name("property")
                            if (
                                g_prop is not None
                                and _get_node_text(g_prop, source_bytes).strip() == "get"
                            ):
                                reg_obj = g_fn.child_by_field_name("object")
                if reg_obj is not None and meth_n is not None:
                    meth_name = _get_node_text(meth_n, source_bytes).strip()
                    if meth_name:
                        registries, _ = _get_reg_state()
                        cls_fq = _enclosing_class_fqname(call_site, module_name, source_bytes)
                        reg_classes: set[str] = set()
                        if reg_obj.type == "identifier":
                            reg_classes.update(
                                registries.get(
                                    (module_name, _get_node_text(reg_obj, source_bytes).strip()), ()
                                )
                            )
                        elif reg_obj.type == "member_expression":
                            ro = reg_obj.child_by_field_name("object")
                            rp = reg_obj.child_by_field_name("property")
                            if (
                                ro is not None
                                and rp is not None
                                and _get_node_text(ro, source_bytes).strip() == "this"
                                and cls_fq
                            ):
                                reg_classes.update(
                                    registries.get(
                                        (cls_fq, _get_node_text(rp, source_bytes).strip()), ()
                                    )
                                )
                        for r_cls in sorted(reg_classes):
                            cand = f"{r_cls}.{meth_name}"
                            if cand not in known_fqnames and class_bases:
                                cand = next(
                                    (
                                        f"{anc}.{meth_name}"
                                        for anc in _ancestor_classes(r_cls, class_bases)
                                        if f"{anc}.{meth_name}" in known_fqnames
                                    ),
                                    cand,
                                )
                            if cand in known_fqnames:
                                references.append(
                                    {
                                        "symbol_fqname": cand,
                                        "file_path": rel_path,
                                        "line": tok.start_point[0] + 1,
                                        "col": columns.col(tok.start_point[0], tok.start_point[1]),
                                        "ref_kind": "call",
                                        "ref_role": classify_ast_node(tok, "typescript").value,
                                    }
                                )
            return fn_text

        if not is_test:
            next_ep = _nextjs_spa_route(
                rel_path,
                root,
                module_name,
                source_bytes,
                repo_root=repo_root,
                nextjs_cache=nextjs_cache,
            )
            if next_ep is not None:
                entrypoints.append(next_ep)
            entrypoints.extend(
                _nextjs_app_api_routes(
                    rel_path,
                    root,
                    module_name,
                    source_bytes,
                    repo_root=repo_root,
                    nextjs_cache=nextjs_cache,
                )
            )
            entrypoints.extend(
                _extract_nestjs_routes(
                    rel_path,
                    root,
                    module_name,
                    source_bytes,
                    bootstrap=nest_bootstrap or _NestBootstrapConfig(),
                    guards=nest_guards,
                )
            )

        stack: list[Node] = [root]
        while stack:
            node = stack.pop()

            # 1. Imports
            if node.type == "import_statement":
                line = node.start_point[0] + 1
                col = node.start_point[1]
                bound_names.update(_imported_local_names(node, source_bytes))
                source_node = node.child_by_field_name("source")
                if source_node:
                    import_path = _get_node_text(source_node, source_bytes).strip("'\"`")
                    target_matched, _resolved_path, mod_key = _resolve_ts_import(
                        import_path, curr_dir, known_files, ts_resolver
                    )
                    if import_path.startswith(".") or target_matched:
                        if target_matched and not import_path.startswith("."):
                            internal_specifiers.add(import_path)

                        spec_nodes, namespace_alias = _import_specifiers(node, source_bytes)

                        for sp in spec_nodes:
                            name_node = sp.child_by_field_name("name")
                            alias_node = sp.child_by_field_name("alias")
                            sym_name = _get_node_text(name_node or sp, source_bytes)
                            local_name = (
                                _get_node_text(alias_node, source_bytes) if alias_node else sym_name
                            )
                            fq = f"{mod_key}.{sym_name}"
                            if target_matched:
                                if (
                                    fq not in known_fqnames
                                    and (not singleton_classes or fq not in singleton_classes)
                                    and barrel_resolver is not None
                                ):
                                    resolved_fq = barrel_resolver(_resolved_path, mod_key, sym_name)
                                    if resolved_fq is not None:
                                        fq = resolved_fq
                                references.append(
                                    {
                                        "symbol_fqname": fq,
                                        "file_path": rel_path,
                                        "line": line,
                                        "col": col,
                                        "ref_kind": "import",
                                        "ref_role": RefRole.IMPORT.value,
                                    }
                                )
                                file_imports[local_name] = fq
                                raw_target_sym = (
                                    sym_name
                                    if sp.type == "import_specifier" and sym_name != "default"
                                    else None
                                )
                                import_file_targets[local_name] = (
                                    barrel_target_resolver(_resolved_path, raw_target_sym)
                                    if barrel_target_resolver is not None
                                    else (_resolved_path, raw_target_sym)
                                )
                            else:
                                unresolved_refs.append(
                                    {
                                        "file_path": rel_path,
                                        "line": line,
                                        "raw_symbol": fq,
                                        "language": "typescript",
                                        "ref_kind": "import",
                                        "ref_role": RefRole.IMPORT.value,
                                    }
                                )

                        if not spec_nodes:
                            if target_matched:
                                references.append(
                                    {
                                        "symbol_fqname": mod_key,
                                        "file_path": rel_path,
                                        "line": line,
                                        "col": col,
                                        "ref_kind": "import",
                                        "ref_role": RefRole.IMPORT.value,
                                    }
                                )
                            else:
                                unresolved_refs.append(
                                    {
                                        "file_path": rel_path,
                                        "line": line,
                                        "raw_symbol": import_path,
                                        "language": "typescript",
                                        "ref_kind": "import",
                                        "ref_role": RefRole.IMPORT.value,
                                    }
                                )

                        if namespace_alias and target_matched:
                            file_imports[namespace_alias] = mod_key
                    else:
                        # Third-party external import (kept separate from repo file_imports
                        # so package-qualified calls and class fields resolve without
                        # colliding with internal module paths).
                        spec_nodes, namespace_alias = _import_specifiers(node, source_bytes)
                        for sp in spec_nodes:
                            name_node = sp.child_by_field_name("name")
                            alias_node = sp.child_by_field_name("alias")
                            sym_name = _get_node_text(name_node or sp, source_bytes)
                            local_name = (
                                _get_node_text(alias_node, source_bytes) if alias_node else sym_name
                            )
                            if local_name:
                                external_type_imports[local_name] = f"{import_path}.{sym_name}"
                        if namespace_alias:
                            external_type_imports[namespace_alias] = import_path
                        unresolved_refs.append(
                            {
                                "file_path": rel_path,
                                "line": line,
                                "raw_symbol": import_path,
                                "language": "typescript",
                                "ref_kind": "import",
                                "ref_role": RefRole.IMPORT.value,
                            }
                        )

            elif node.type == "variable_declarator":
                # CommonJS bindings shadow repo-level names just like ES imports.
                req_info = _require_import_info(node, source_bytes)
                if req_info is not None:
                    import_path, bindings, req_call = req_info
                    handled_require_calls.add((req_call.start_byte, req_call.end_byte))
                    bound_names.update(local_name for _, local_name in bindings)
                    line = req_call.start_point[0] + 1
                    col = columns.col(req_call.start_point[0], req_call.start_point[1])
                    target_matched, _resolved_path, mod_key = _resolve_ts_import(
                        import_path, curr_dir, known_files, ts_resolver
                    )
                    if import_path.startswith(".") or target_matched:
                        if target_matched and not import_path.startswith("."):
                            internal_specifiers.add(import_path)
                        for sym_name, local_name in bindings:
                            if sym_name is None:
                                fq = (
                                    (cjs_defaults or _CjsDefaultResolver(known_fqnames)).resolve(
                                        mod_key, _resolved_path, local_name, singleton_classes
                                    )
                                    if target_matched
                                    else import_path
                                )
                            else:
                                fq = f"{mod_key}.{sym_name}"
                                if (
                                    target_matched
                                    and fq not in known_fqnames
                                    and (not singleton_classes or fq not in singleton_classes)
                                    and barrel_resolver is not None
                                ):
                                    fq = barrel_resolver(_resolved_path, mod_key, sym_name) or fq
                            if target_matched:
                                references.append(
                                    {
                                        "symbol_fqname": fq,
                                        "file_path": rel_path,
                                        "line": line,
                                        "col": col,
                                        "ref_kind": "import",
                                        "ref_role": RefRole.IMPORT.value,
                                    }
                                )
                                file_imports[local_name] = fq
                                import_file_targets[local_name] = (
                                    barrel_target_resolver(_resolved_path, sym_name)
                                    if barrel_target_resolver is not None
                                    else (_resolved_path, sym_name)
                                )
                            else:
                                unresolved_refs.append(
                                    {
                                        "file_path": rel_path,
                                        "line": line,
                                        "raw_symbol": fq,
                                        "language": "typescript",
                                        "ref_kind": "import",
                                        "ref_role": RefRole.IMPORT.value,
                                    }
                                )
                    else:
                        for sym_name, local_name in bindings:
                            external_type_imports[local_name] = (
                                f"{import_path}.{sym_name}" if sym_name else import_path
                            )
                        unresolved_refs.append(
                            {
                                "file_path": rel_path,
                                "line": line,
                                "raw_symbol": import_path,
                                "language": "typescript",
                                "ref_kind": "import",
                                "ref_role": RefRole.IMPORT.value,
                            }
                        )
                else:
                    bound_names.update(_require_bound_names(node, source_bytes))
                if not is_hono_only and not is_koa_only:
                    name_n = node.child_by_field_name("name")
                    raw_name = (
                        _get_node_text(name_n, source_bytes)
                        if name_n is not None and name_n.type == "identifier"
                        else ""
                    )
                    express_receiver = _express_receiver_name(node, source_bytes)
                    if not express_receiver and raw_name in wrapper_router_vars:
                        express_receiver = raw_name
                    if express_receiver:
                        r_bind = f"{express_receiver}@{node.start_byte}"
                        express_receivers.add(express_receiver)
                        express_receivers.add(r_bind)
                        express_bindings[express_receiver] = r_bind
                        if raw_name in wrapper_router_vars and express_unknown_parents is not None:
                            express_unknown_parents.add((rel_path, r_bind))
                        if express_layers is not None:
                            made = _unwrap_ts_value(node.child_by_field_name("value"))
                            fn = made.child_by_field_name("function") if made else None
                            if fn and (
                                _get_node_text(fn, source_bytes) == "express"
                                or _require_call_path(fn, source_bytes) == "express"
                            ):
                                express_layers.apps.add((rel_path, r_bind))
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if (
                    decorated_factories
                    and name_node is not None
                    and name_node.type == "object_pattern"
                    and val_node is not None
                ):
                    for pat in name_node.named_children:
                        if pat.type == "shorthand_property_identifier_pattern":
                            prop_name = _get_node_text(pat, source_bytes)
                            if prop_name in decorated_factories:
                                fastify_decorated_vars[prop_name] = decorated_factories[prop_name]
                        elif pat.type == "pair_pattern":
                            k_n = pat.child_by_field_name("key")
                            v_n = pat.child_by_field_name("value")
                            if k_n is not None and v_n is not None and v_n.type == "identifier":
                                prop_name = _get_node_text(k_n, source_bytes)
                                local_v = _get_node_text(v_n, source_bytes)
                                if prop_name in decorated_factories:
                                    fastify_decorated_vars[local_v] = decorated_factories[prop_name]
                if (
                    name_node is not None
                    and name_node.type == "identifier"
                    and val_node is not None
                    and val_node.type == "call_expression"
                ):
                    call_fn = val_node.child_by_field_name("function")
                    if (
                        call_fn is not None
                        and _get_node_text(call_fn, source_bytes).strip() in _CREATE_ROOT_CALLEES
                    ):
                        create_root_vars.add(_get_node_text(name_node, source_bytes))

            # 2. Calls, Dynamic Imports & Entrypoints
            elif node.type in ("jsx_opening_element", "jsx_self_closing_element"):
                name_node = node.child_by_field_name("name")
                if name_node is not None and name_node.type != "jsx_namespace_name":
                    jsx_text = _get_node_text(name_node, source_bytes).strip()
                    if (
                        jsx_text
                        and jsx_text not in ("Fragment", "React.Fragment")
                        and not ("." not in jsx_text and jsx_text[0].islower())
                    ):
                        head = jsx_text.split(".", 1)[0]
                        shadowed = _is_locally_shadowed(node, head, scope_cache, source_bytes)
                        target_fqname = _resolve_symbol_ref(
                            jsx_text,
                            module_name,
                            file_imports,
                            bound_names,
                            known_fqnames,
                            known_names,
                            shadowed=shadowed,
                        )
                        tok = callee_token_node(name_node)
                        references.append(
                            {
                                "symbol_fqname": target_fqname,
                                "file_path": rel_path,
                                "line": tok.start_point[0] + 1,
                                "col": columns.col(tok.start_point[0], tok.start_point[1]),
                                "ref_kind": "call",
                                "ref_role": classify_ast_node(tok, "typescript").value,
                            }
                        )
                        if not is_test and (jsx_text == "Route" or jsx_text.endswith(".Route")):
                            route_ep = _extract_react_router_route(
                                node,
                                rel_path,
                                module_name,
                                source_bytes,
                                file_imports,
                                bound_names,
                                known_fqnames,
                                known_names,
                                scope_cache,
                            )
                            if route_ep is not None:
                                entrypoints.append(route_ep)

            elif node.type == "call_expression":
                fn_node = node.child_by_field_name("function")
                # tree-sitter-typescript parses `await f<T>(x)` as `call(await(f), <T>, (x))`.
                while fn_node is not None and fn_node.type == "await_expression":
                    inner = [c for c in fn_node.named_children if c.type != "comment"]
                    if not inner:
                        break
                    fn_node = inner[-1]
                args_node = node.child_by_field_name("arguments")
                line = node.start_point[0] + 1

                if fn_node and fn_node.type == "import":
                    args = _arg_nodes(args_node)
                    first = args[0] if args else None
                    import_path = _string_value(first, source_bytes)
                    if import_path:
                        target_matched, _resolved_path, mod_key = _resolve_ts_import(
                            import_path, curr_dir, known_files, ts_resolver
                        )
                        if target_matched:
                            references.append(
                                {
                                    "symbol_fqname": mod_key,
                                    "file_path": rel_path,
                                    "line": line,
                                    "col": columns.col(node.start_point[0], node.start_point[1]),
                                    "ref_kind": "import",
                                    "ref_role": RefRole.IMPORT.value,
                                }
                            )
                        else:
                            unresolved_refs.append(
                                {
                                    "file_path": rel_path,
                                    "line": line,
                                    "raw_symbol": import_path,
                                    "language": "typescript",
                                    "ref_kind": "import",
                                    "ref_role": RefRole.IMPORT.value,
                                }
                            )
                elif fn_node:
                    if (
                        fn_node.type == "identifier"
                        and _get_node_text(fn_node, source_bytes) == "require"
                        and (node.start_byte, node.end_byte) not in handled_require_calls
                    ):
                        import_path = _require_call_path(node, source_bytes)
                        if import_path:
                            target_matched, _resolved_path, mod_key = _resolve_ts_import(
                                import_path, curr_dir, known_files, ts_resolver
                            )
                            if target_matched:
                                references.append(
                                    {
                                        "symbol_fqname": mod_key,
                                        "file_path": rel_path,
                                        "line": line,
                                        "col": columns.col(
                                            node.start_point[0], node.start_point[1]
                                        ),
                                        "ref_kind": "import",
                                        "ref_role": RefRole.IMPORT.value,
                                    }
                                )
                            else:
                                unresolved_refs.append(
                                    {
                                        "file_path": rel_path,
                                        "line": line,
                                        "raw_symbol": import_path,
                                        "language": "typescript",
                                        "ref_kind": "import",
                                        "ref_role": RefRole.IMPORT.value,
                                    }
                                )
                    fn_text = record_ts_call(node, fn_node)
                    _record_callback_table_args(args_node)
                    iife_fn = _unwrap_inline_iife_fn(fn_node)
                    if (
                        not is_test
                        and iife_fn is not None
                        and _is_top_level_iife(node)
                        and _iife_is_boot_caller(iife_fn, rel_path, source_bytes)
                    ):
                        iife_fq = (
                            f"{module_name}.<async IIFE>"
                            if iife_boot_count == 0
                            else f"{module_name}.<async IIFE>#L{line}"
                        )
                        iife_boot_count += 1
                        entrypoints.append(
                            {
                                "kind": "main",
                                "name": "<async IIFE>",
                                "method": None,
                                "route_or_trigger": "<async IIFE>",
                                "file_path": rel_path,
                                "line": line,
                                "col": columns.col(node.start_point[0], node.start_point[1]),
                                "block_end_line": node.end_point[0] + 1,
                                "symbol_fqname": iife_fq,
                                "auth_symbols_json": "[]",
                            }
                        )

                    # 3a. Fastify route entrypoint detection (shorthand & .route({...}))
                    fastify_eps = (
                        _extract_fastify_routes_from_call(
                            node,
                            fn_text,
                            args_node,
                            rel_path,
                            module_name,
                            line,
                            fastify_prefix,
                            file_imports,
                            singleton_classes,
                            module_consts,
                            fastify_receivers,
                            fastify_fp_ids,
                            source_bytes,
                        )
                        if scan_fastify and args_node is not None
                        else None
                    )
                    if fastify_eps is not None:
                        entrypoints.extend(fastify_eps)
                    elif (
                        scan_fastify
                        and fastify_mounts is not None
                        and args_node is not None
                        and fn_node.type == "member_expression"
                    ):
                        reg_prop = fn_node.child_by_field_name("property")
                        reg_obj = fn_node.child_by_field_name("object")
                        if (
                            reg_prop is not None
                            and reg_obj is not None
                            and _get_node_text(reg_prop, source_bytes) == "register"
                        ):
                            reg_recv = (
                                _fastify_chain_root(fn_node, source_bytes)
                                or _get_node_text(reg_obj, source_bytes).strip()
                            )
                            parent_node = _fastify_route_node(
                                node,
                                reg_recv,
                                rel_path,
                                fastify_receivers,
                                fastify_fp_ids,
                                source_bytes,
                            )
                            reg_args = _arg_nodes(args_node)
                            if parent_node is not None and reg_args:
                                opts_n = (
                                    _unwrap_ts_value(reg_args[1]) if len(reg_args) > 1 else None
                                )
                                if len(reg_args) <= 1:
                                    pfx, pfx_known = "", True
                                elif opts_n is not None and opts_n.type == "object":
                                    pfx_prop = _object_property(opts_n, "prefix", source_bytes)
                                    if pfx_prop is None:
                                        pfx, pfx_known = "", True
                                    else:
                                        pfx_val = _extract_literal_or_default_string(
                                            pfx_prop, module_consts, source_bytes
                                        )
                                        pfx, pfx_known = (
                                            (pfx_val, True)
                                            if pfx_val is not None
                                            else (None, False)
                                        )
                                else:
                                    pfx, pfx_known = None, False
                                tgt = _unwrap_ts_value(reg_args[0])
                                is_fp = False
                                if tgt is not None and tgt.type == "call_expression":
                                    tfn = tgt.child_by_field_name("function")
                                    if (
                                        tfn is not None
                                        and _get_node_text(tfn, source_bytes).strip() in fp_imports
                                    ):
                                        is_fp = True
                                        t_args = _arg_nodes(tgt.child_by_field_name("arguments"))
                                        tgt = _unwrap_ts_value(t_args[0]) if t_args else None
                                child_ref: tuple[Any, ...] | None = None
                                if tgt is not None and tgt.type in (
                                    "arrow_function",
                                    "function_expression",
                                    "function",
                                ):
                                    is_fp = (
                                        is_fp or (tgt.start_byte, tgt.end_byte) in fastify_fp_ids
                                    )
                                    child_ref = ("inline", ("fastify_fn", rel_path, tgt.start_byte))
                                elif tgt is not None and tgt.type == "call_expression":
                                    tfn = tgt.child_by_field_name("function")
                                    targs = _arg_nodes(tgt.child_by_field_name("arguments"))
                                    spec = _string_value(targs[0], source_bytes) if targs else None
                                    if (
                                        tfn is not None
                                        and spec
                                        and (
                                            tfn.type == "import"
                                            or _get_node_text(tfn, source_bytes).strip()
                                            == "require"
                                        )
                                    ):
                                        m_ok, m_res, _ = _resolve_ts_import(
                                            spec, curr_dir, known_files, ts_resolver
                                        )
                                        if m_ok:
                                            child_ref = ("file", m_res, None)
                                elif tgt is not None and tgt.type == "identifier":
                                    tname = _get_node_text(tgt, source_bytes)
                                    if tname in local_fastify_fns:
                                        child_ref = (
                                            "inline",
                                            ("fastify_fn", rel_path, local_fastify_fns[tname]),
                                        )
                                    elif tname in import_file_targets:
                                        child_ref = ("file", *import_file_targets[tname])
                                if child_ref is not None:
                                    fastify_mounts.append(
                                        (
                                            parent_node,
                                            child_ref,
                                            pfx,
                                            pfx_known,
                                            node.start_byte,
                                            is_fp,
                                        )
                                    )

                    # 3b. Express route entrypoint detection and sub-router mounting:
                    # app.get('/path', ...), router.post('/path', ...), app.use('/prefix', router),
                    # Router().get(...), app.route('/path').get(...)
                    express_info = (
                        _express_call_info(node, fn_node, module_consts, source_bytes)
                        if fastify_eps is None and not is_test and args_node is not None
                        else None
                    )
                    if express_info is not None and (
                        express_info[0] in express_receivers
                        or (
                            not is_hono_only
                            and not is_koa_only
                            and (
                                express_info[0] == "__default__"
                                or _is_express_receiver(express_info[0], express_receivers)
                            )
                        )
                    ):
                        express_recv, http_method, route_call_path = express_info
                        if express_recv == "__default__":
                            express_receivers.add(express_recv)
                        bound_recv = express_bindings.get(express_recv, express_recv)
                        arg_nodes = _arg_nodes(args_node)
                        first_arg = arg_nodes[0] if arg_nodes else None
                        route_path = (
                            route_call_path
                            if route_call_path is not None
                            else _extract_literal_or_default_string(
                                first_arg, module_consts, source_bytes
                            )
                        )

                        if http_method == "USE" and guard_names and express_layers:
                            scopes = _express_scopes(first_arg, module_consts, source_bytes)
                            used = arg_nodes if scopes is None else arg_nodes[1:]
                            use_spot = _Spot.of(node)
                            use_key = (rel_path, bound_recv)
                            non_err_used = [
                                u
                                for u in used
                                if not _collect_express_error_handler(
                                    u,
                                    rel_path,
                                    source_bytes,
                                    guard_names,
                                    express_layers,
                                    key=use_key,
                                    spot=use_spot,
                                    record=scopes is None,
                                )
                            ]
                            refs = _express_guard_refs(
                                non_err_used, rel_path, source_bytes, guard_names
                            )
                            express_layers.uses.setdefault(use_key, []).append(
                                (
                                    use_spot,
                                    scopes or [("/", "path", True)],
                                    refs,
                                    scopes is None,
                                )
                            )
                        mounts_before = len(express_mounts or ())
                        if http_method == "USE" and route_call_path is None:
                            mount_prefix: str | None = None
                            mount_prefix_known = True
                            mount_target: Node | None = None
                            if route_path is not None and len(arg_nodes) >= 2:
                                mount_prefix = route_path
                                mount_target = _unwrap_ts_value(arg_nodes[-1])
                            elif route_path is None and len(arg_nodes) == 1:
                                mount_prefix = "/"
                                mount_target = _unwrap_ts_value(arg_nodes[0])
                            elif route_path is None and len(arg_nodes) >= 2:
                                cand = _unwrap_ts_value(arg_nodes[-1])
                                is_router_cand = cand is not None and (
                                    (
                                        cand.type == "identifier"
                                        and _get_node_text(cand, source_bytes)
                                        in (
                                            express_receivers
                                            | import_file_targets.keys()
                                            | wrapper_router_vars
                                        )
                                    )
                                    or cand.type == "call_expression"
                                )
                                if is_router_cand:
                                    first_u = _unwrap_ts_value(arg_nodes[0])
                                    first_is_mw = False
                                    if first_u is not None:
                                        if (
                                            _inline_callback_node(first_u) is not None
                                            or first_u.type == "call_expression"
                                        ):
                                            first_is_mw = True
                                        elif first_u.type == "identifier" and guard_names:
                                            fn_sym = guard_names(
                                                _get_node_text(first_u, source_bytes), rel_path
                                            )
                                            if fn_sym is not None and fn_sym.kind == "function":
                                                first_is_mw = True
                                            elif express_layers is not None:
                                                g0 = resolve_guards(
                                                    _express_guard_refs(
                                                        [first_u],
                                                        rel_path,
                                                        source_bytes,
                                                        guard_names,
                                                    ),
                                                    guard_names,
                                                    express_layers.semantics,
                                                    None,
                                                    None,
                                                    None,
                                                )
                                                if g0.reason != AUTH_REASON_UNRESOLVED_GUARD:
                                                    first_is_mw = True
                                    if first_is_mw:
                                        mount_prefix = "/"
                                        mount_prefix_known = True
                                    else:
                                        mount_prefix = None
                                        mount_prefix_known = False
                                    mount_target = cand
                            if (
                                (mount_prefix is not None or not mount_prefix_known)
                                and mount_target is not None
                                and express_mounts is not None
                            ):
                                spot_n = _Spot.of(node)
                                if mount_target.type == "call_expression":
                                    req_fn = mount_target.child_by_field_name("function")
                                    req_args = _arg_nodes(
                                        mount_target.child_by_field_name("arguments")
                                    )
                                    req_path = (
                                        _string_value(req_args[0], source_bytes)
                                        if req_args
                                        else None
                                    )
                                    if (
                                        req_fn is not None
                                        and _get_node_text(req_fn, source_bytes).strip()
                                        == "require"
                                        and req_path
                                    ):
                                        m_ok, m_resolved, _ = _resolve_ts_import(
                                            req_path, curr_dir, known_files, ts_resolver
                                        )
                                        if m_ok:
                                            express_mounts.append(
                                                (
                                                    rel_path,
                                                    bound_recv,
                                                    mount_prefix,
                                                    mount_prefix_known,
                                                    "file",
                                                    m_resolved,
                                                    None,
                                                    spot_n,
                                                )
                                            )
                                elif mount_target.type == "identifier":
                                    target_name = _get_node_text(mount_target, source_bytes)
                                    if target_name in express_receivers:
                                        express_mounts.append(
                                            (
                                                rel_path,
                                                bound_recv,
                                                mount_prefix,
                                                mount_prefix_known,
                                                "local",
                                                express_bindings.get(target_name, target_name),
                                                None,
                                                spot_n,
                                            )
                                        )
                                    elif target_name in import_file_targets:
                                        express_mounts.append(
                                            (
                                                rel_path,
                                                bound_recv,
                                                mount_prefix,
                                                mount_prefix_known,
                                                "file",
                                                *import_file_targets[target_name],
                                                spot_n,
                                            )
                                        )
                                    else:
                                        readdir_dir = _enclosing_readdir_mount_dir(
                                            node, curr_dir, source_bytes
                                        )
                                        if readdir_dir is not None:
                                            for kf in sorted(known_files):
                                                if (
                                                    posixpath.dirname(kf) == readdir_dir
                                                    and kf != rel_path
                                                    and kf.endswith(TS_EXTENSIONS)
                                                    and not is_test_path(kf)
                                                ):
                                                    express_mounts.append(
                                                        (
                                                            rel_path,
                                                            bound_recv,
                                                            mount_prefix,
                                                            mount_prefix_known,
                                                            "file",
                                                            kf,
                                                            None,
                                                            spot_n,
                                                        )
                                                    )
                        elif route_path is not None and (
                            route_call_path is not None and arg_nodes or len(arg_nodes) >= 2
                        ):
                            handler_name, handler_fqname, block_end_line = (
                                _resolve_express_handler_ref(
                                    arg_nodes[-1],
                                    node,
                                    module_name,
                                    line,
                                    file_imports,
                                    singleton_classes,
                                    source_bytes,
                                    callable_fqnames or set(),
                                )
                            )
                            ep_dict: dict[str, Any] = {
                                "kind": "http",
                                "name": handler_name or route_path,
                                "method": http_method,
                                "route_or_trigger": route_path,
                                "file_path": rel_path,
                                "line": line,
                                "symbol_fqname": handler_fqname,
                                "auth_symbols_json": "[]",
                                "_express_receiver": bound_recv,
                            }
                            if block_end_line is not None:
                                ep_dict["block_end_line"] = block_end_line
                            guards = (
                                arg_nodes[:-1] if route_call_path is not None else arg_nodes[1:-1]
                            )
                            if guard_names is not None:
                                ep_dict["_express_guards"] = _express_guard_refs(
                                    guards, rel_path, source_bytes, guard_names
                                )
                                ep_dict["_express_spot"] = _Spot.of(node)
                            entrypoints.append(ep_dict)

                        for m in (express_mounts or ())[mounts_before:]:
                            if express_layers is not None:
                                m_pf, m_pr, m_pfx, _m_known, m_kind, m_tgt, m_bind, m_spot = m
                                child = rel_path if m_kind == "local" else m_tgt
                                child_binding = m_tgt if m_kind == "local" else m_bind
                                express_layers.add_mount(
                                    (m_pf, m_pr, m_pfx or "", child, child_binding), m_spot
                                )

                    # 4. Frontend API callers: fetch and axios. The URL comes from the
                    # URL argument (or a config object's ``url``), never later args.
                    args = _arg_nodes(args_node)
                    first = args[0] if args else None
                    second = args[1] if len(args) > 1 else None
                    api_call: tuple[str, str, str] | None = None
                    if fn_text in GLOBAL_FETCH_CALLEES:
                        route_url = _extract_http_route_url(first, source_bytes)
                        if route_url:
                            options_node = second
                            if options_node is not None and options_node.type == "call_expression":
                                options_node = _unwrap_single_arg_call(options_node)
                            method = (
                                _string_value(
                                    _object_property(options_node, "method", source_bytes),
                                    source_bytes,
                                )
                                or "GET"
                            )
                            api_call = ("fetch", method.upper(), route_url)
                    elif fn_node.type == "member_expression":
                        prop_node = fn_node.child_by_field_name("property")
                        obj_node = fn_node.child_by_field_name("object")
                        if (
                            prop_node is not None
                            and obj_node is not None
                            and obj_node.type == "identifier"
                            and _get_node_text(prop_node, source_bytes) == "open"
                        ):
                            recv_name = _get_node_text(obj_node, source_bytes)
                            verb = _string_value(first, source_bytes)
                            if (
                                verb
                                and verb.upper() in _HTTP_VERBS
                                and _is_xhr_receiver(node, recv_name, source_bytes)
                            ):
                                route_url = _extract_http_route_url(second, source_bytes)
                                if route_url:
                                    api_call = (f"{recv_name}.open", verb.upper(), route_url)
                    if api_call is None:
                        client_match = _HTTP_CLIENT_CALL_RE.fullmatch(fn_text)
                        if client_match:
                            client_method = (client_match.group(2) or "").upper()
                            if client_method in ("", "REQUEST"):
                                # client(url[, config]) / client(config) / axios.request(config)
                                url_value = _extract_http_route_url(first, source_bytes)
                                config = second if url_value is not None else first
                                if url_value is None:
                                    url_value = _extract_http_route_url(
                                        _object_property(config, "url", source_bytes),
                                        source_bytes,
                                    )
                                method = (
                                    _string_value(
                                        _object_property(config, "method", source_bytes),
                                        source_bytes,
                                    )
                                    or "GET"
                                )
                            else:
                                url_value = _extract_http_route_url(first, source_bytes)
                                method = client_method
                            if url_value:
                                api_call = (fn_text, method.upper(), url_value)

                    if (
                        api_call is not None
                        and not is_legacy_test_only
                        and not _is_non_local_http_url(api_call[2])
                    ):
                        entrypoints.append(
                            {
                                "kind": "api_call",
                                "name": api_call[0],
                                "method": api_call[1],
                                "route_or_trigger": api_call[2],
                                "file_path": rel_path,
                                "line": line,
                                "symbol_fqname": None,
                                "auth_symbols_json": "[]",
                            }
                        )

                    # 5. React render roots: createRoot(...).render(<App />) / ReactDOM.render
                    if not is_test and args:
                        render_arg: Node | None = None
                        if fn_text in _RENDER_ROOT_CALLEES:
                            render_arg = (
                                args[1] if "hydrateRoot" in fn_text and len(args) > 1 else args[0]
                            )
                        elif fn_node.type == "member_expression":
                            prop_node = fn_node.child_by_field_name("property")
                            obj_node = fn_node.child_by_field_name("object")
                            if (
                                prop_node is not None
                                and obj_node is not None
                                and _get_node_text(prop_node, source_bytes) == "render"
                            ):
                                is_root_obj = (
                                    obj_node.type == "identifier"
                                    and _get_node_text(obj_node, source_bytes) in create_root_vars
                                )
                                if not is_root_obj and obj_node.type == "call_expression":
                                    inner_fn = obj_node.child_by_field_name("function")
                                    is_root_obj = (
                                        inner_fn is not None
                                        and _get_node_text(inner_fn, source_bytes).strip()
                                        in _CREATE_ROOT_CALLEES
                                    )
                                if is_root_obj:
                                    render_arg = args[0]
                        if render_arg is not None:
                            for comp_name, comp_fq in _extract_ui_root_components(
                                render_arg,
                                module_name,
                                source_bytes,
                                file_imports,
                                bound_names,
                                known_fqnames,
                                known_names,
                                scope_cache,
                            ):
                                entrypoints.append(
                                    {
                                        "kind": "ui_root",
                                        "name": comp_name,
                                        "method": None,
                                        "route_or_trigger": comp_name,
                                        "file_path": rel_path,
                                        "line": line,
                                        "symbol_fqname": comp_fq,
                                        "auth_symbols_json": "[]",
                                    }
                                )

            elif node.type == "assignment_expression" and not is_hono_only and not is_koa_only:
                left_n = node.child_by_field_name("left")
                right_n = _unwrap_ts_value(node.child_by_field_name("right"))
                if (
                    left_n is not None
                    and _get_node_text(left_n, source_bytes) == "module.exports"
                    and right_n is not None
                    and right_n.type == "identifier"
                    and express_export_bindings is not None
                ):
                    dname = _get_node_text(right_n, source_bytes)
                    if dname in express_bindings:
                        express_export_bindings[(rel_path, None)] = express_bindings[dname]
                if (
                    left_n is not None
                    and left_n.type == "identifier"
                    and right_n is not None
                    and right_n.type == "call_expression"
                ):
                    lhs_name = _get_node_text(left_n, source_bytes)
                    if lhs_name in express_receivers:
                        r_bind = f"{lhs_name}@{node.start_byte}"
                        express_receivers.add(r_bind)
                        express_bindings[lhs_name] = r_bind

            elif node.type == "new_expression":
                ctor_node = node.child_by_field_name("constructor")
                if ctor_node is not None:
                    record_ts_call(node, ctor_node)
                _record_callback_table_args(node.child_by_field_name("arguments"))

            stack.extend(reversed(node.children))

        if express_layers is not None:
            express_layers.routers[rel_path] = express_receivers
        if express_export_bindings is not None and express_bindings:
            for k, v in express_bindings.items():
                express_export_bindings[(rel_path, k)] = v
            if (found := _find_decl(root, "default")) is not None and found.type == "identifier":
                dname = _get_node_text(found, source_bytes)
                if dname in express_bindings:
                    express_export_bindings[(rel_path, None)] = express_bindings[dname]
        if express_export_aliases is not None and express_receivers:
            _collect_express_export_aliases(
                root, rel_path, express_receivers, source_bytes, express_export_aliases
            )

        if facts is not None:
            facts.extend(
                extract_facts(
                    "typescript",
                    rel_path,
                    source_bytes,
                    root,
                    module_name,
                    imports=file_imports,
                    known_fqnames=known_fqnames,
                    known_names=known_names,
                    internal_specifiers=internal_specifiers,
                )
            )
