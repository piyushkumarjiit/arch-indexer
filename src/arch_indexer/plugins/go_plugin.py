# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import threading
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Set as AbstractSet
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

import tree_sitter_go as tsgo
from tree_sitter import Language, Node, Parser

from arch_indexer.core.ast_roles import (
    RefRole,
    classify_ast_node,
    collect_imported_packages,
    flat_children,
)
from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
)
from arch_indexer.core.config import (
    DEFAULT_CHUNK_FILES,
    DEFAULT_UNIT_TIMEOUT_SEC,
    get_cache_dir,
)
from arch_indexer.core.mount_graph import ComposedPath, MountGraph, NodeId
from arch_indexer.core.source_scope import is_test_path
from arch_indexer.core.spec_proto import _is_generated_or_excluded_file
from arch_indexer.core.toolchain import (
    EXCLUDED_DIR_NAMES,
    check_host_runtimes,
    check_tool_status,
    get_repo_files,
)
from arch_indexer.facts import extract_facts
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras, parse_with_error_line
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

_GO_LANGUAGE = Language(tsgo.language())
_PACKAGE_CLAUSE_RE = re.compile(r"^\s*package\s+([A-Za-z_]\w*)", re.MULTILINE)
_GO_MOD_MODULE_RE = re.compile(r"^\s*module\s+(\S+)", re.MULTILINE)
_HTTP_METHOD_PREFIX_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\s+(.+)$"
)
_FMT_VERB_RE = re.compile(r"%(%|[-+# 0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[a-zA-Z])")

_GIN_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"})
_CHI_VERBS = frozenset({"Get", "Post", "Put", "Delete", "Patch", "Options", "Head"})
_HTTP_METHOD_CONSTS = {
    "MethodGet": "GET",
    "MethodHead": "HEAD",
    "MethodPost": "POST",
    "MethodPut": "PUT",
    "MethodPatch": "PATCH",
    "MethodDelete": "DELETE",
    "MethodConnect": "CONNECT",
    "MethodOptions": "OPTIONS",
    "MethodTrace": "TRACE",
}
_HTTP_METHOD_VALUES = frozenset(_HTTP_METHOD_CONSTS.values())
Router = tuple[str, NodeId | None]  # (framework, MountGraph node ID)
_GIN_CHAIN = _GIN_VERBS | frozenset(
    {"Any", "Handle", "Match", "Static", "StaticFS", "StaticFile", "StaticFileFS"}
)
_EMBED_SHADOW_METHODS = (
    frozenset(
        {
            "Use",
            "Group",
            "With",
            "Route",
            "Mount",
            "PathPrefix",
            "Subrouter",
            "Methods",
        }
    )
    | _GIN_CHAIN
    | _CHI_VERBS
)
_HARMLESS_ROUTER_METHODS = _EMBED_SHADOW_METHODS | frozenset(
    {
        "HandleFunc",
        "Method",
        "MethodFunc",
        "Add",
        "Bind",
        "BindFunc",
        "Run",
        "RunTLS",
        "Start",
        "StartTLS",
        "StartAutoTLS",
        "ServeHTTP",
        "NotFound",
        "MethodNotAllowed",
        "NoRoute",
        "NoMethod",
    }
)
_NET_HTTP_SERVE = frozenset({"http.ListenAndServe", "http.ListenAndServeTLS", "http.Serve"})
GoGuard = tuple[tuple[str, bool], ...]  # (middleware_name, is_proven)
_GO_SCOPE_NODES = frozenset(
    {
        "block",
        "if_statement",
        "for_statement",
        "expression_switch_statement",
        "type_switch_statement",
        "select_statement",
        "expression_case",
        "type_case",
        "default_case",
        "communication_case",
        "func_literal",
    }
)
_AUTH_MIDDLEWARE_RE = re.compile(
    r"(?:auth|jwt|oauth|oidc|rbac|acl|perm|guard|require|verify|token|session|policy)",
    re.IGNORECASE,
)


def _get_node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _unquote_go_string(node: Node | None, source_bytes: bytes) -> str | None:
    if node is None:
        return None
    if node.type == "interpreted_string_literal":
        raw = _get_node_text(node, source_bytes)
        if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
            return raw[1:-1]
    elif node.type == "raw_string_literal":
        raw = _get_node_text(node, source_bytes)
        if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
            return raw[1:-1]
    return None


def _go_local_names(fn_node: Node, src: bytes) -> frozenset[str]:
    """Names bound inside a Go function (receiver, parameters, ``:=``, ``var``, ``const``)."""
    names: set[str] = set()
    stack = [fn_node]
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        bound = node
        if node.type in ("short_var_declaration", "range_clause"):
            bound = node.child_by_field_name("left")
        elif node.type not in (
            "parameter_declaration",
            "variadic_parameter_declaration",
            "var_spec",
            "const_spec",
        ):
            continue
        for c in bound.named_children if bound is not None else ():
            if c.type == "identifier":
                names.add(_get_node_text(c, src).strip())
    return frozenset(names)


def _eval_go_string_expr(
    node: Node | None,
    src: bytes,
    module: str,
    imports: dict[str, str],
    lookup: Any,
    local: frozenset[str] = frozenset(),
) -> str | None:
    """Evaluate a Go string literal, package ``const`` reference, or ``+`` concatenation.

    ``lookup`` maps a ``(package, const_name)`` key to its string value or ``None``. Names in
    ``local`` are bound in the enclosing function and never resolve to package consts.
    """
    if node is None:
        return None
    if (lit := _unquote_go_string(node, src)) is not None:
        return lit
    if node.type == "binary_expression":
        terms: list[Node | None] = []
        stack: list[Node | None] = [node]
        while stack:
            cur = stack.pop()
            if cur is not None and cur.type == "binary_expression":
                op = cur.child_by_field_name("operator")
                if op is None or _get_node_text(op, src).strip() != "+":
                    return None
                stack.append(cur.child_by_field_name("right"))
                stack.append(cur.child_by_field_name("left"))
            else:
                terms.append(cur)
        parts: list[str] = []
        for term in terms:
            val = _eval_go_string_expr(term, src, module, imports, lookup, local)
            if val is None:
                return None
            parts.append(val)
        return "".join(parts)
    if node.type == "identifier":
        name = _get_node_text(node, src).strip()
        return None if name in local else lookup((module, name))
    if node.type == "selector_expression":
        op, fld = node.child_by_field_name("operand"), node.child_by_field_name("field")
        op_txt = _get_node_text(op, src).strip() if op is not None else ""
        fld_txt = _get_node_text(fld, src).strip() if fld is not None else ""
        if fld is not None and op_txt not in local:
            if imports.get(op_txt) == "net/http" and fld_txt in _HTTP_METHOD_CONSTS:
                return _HTTP_METHOD_CONSTS[fld_txt]
            if pkg := imports.get(op_txt):
                return lookup((pkg, fld_txt))
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is not None and fn.type == "selector_expression":
            op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
            op_txt = _get_node_text(op, src).strip() if op is not None else ""
            fld_txt = _get_node_text(fld, src).strip() if fld is not None else ""
            if (
                fld_txt == "Join"
                and op_txt not in local
                and imports.get(op_txt) in ("path", "path/filepath")
            ):
                args = _arg_nodes(node.child_by_field_name("arguments"))
                if not args:
                    return None
                vals = [_eval_go_string_expr(a, src, module, imports, lookup, local) for a in args]
                if all(v is not None for v in vals):
                    parts = [v.strip("/") for v in vals if v and v.strip("/")]
                    leading = "/" if vals[0] and vals[0].startswith("/") else ""
                    return f"{leading}{'/'.join(parts)}" if parts else leading
                tail: list[str] = []
                for v in reversed(vals):
                    if v is None:
                        break
                    tail.append(v)
                tail.reverse()
                if tail and (any(s.startswith("/") for s in tail) or len(tail) >= 2):
                    parts = [s.strip("/") for s in tail if s.strip("/")]
                    return f"/{'/'.join(parts)}" if parts else "/"
            if fld_txt == "Sprintf" and op_txt not in local and imports.get(op_txt) == "fmt":
                args = _arg_nodes(node.child_by_field_name("arguments"))
                if not args:
                    return None
                fmt_str = _eval_go_string_expr(args[0], src, module, imports, lookup, local)
                if fmt_str is None:
                    return None
                arg_idx = 1

                def _sub_fmt(m: re.Match[str]) -> str:
                    nonlocal arg_idx
                    if m.group(1) == "%":
                        return "%"
                    if arg_idx >= len(args):
                        return m.group(0)
                    arg_node = args[arg_idx]
                    arg_idx += 1
                    val = _eval_go_string_expr(arg_node, src, module, imports, lookup, local)
                    if val is not None:
                        return val
                    raw_arg = re.sub(r"[^A-Za-z0-9_]", "", _get_node_text(arg_node, src))
                    return f"{{{raw_arg or f'param{arg_idx - 1}'}}}"

                return _FMT_VERB_RE.sub(_sub_fmt, fmt_str)
    return None


def _parse_go_mod_module(go_mod_path: Path) -> str:
    try:
        text = go_mod_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = _GO_MOD_MODULE_RE.search(text)
    return m.group(1).strip("\"'") if m else ""


def _extract_go_package(root: Node | None, source_bytes: bytes) -> str:
    if root is not None:
        for child in root.children:
            if child.type == "package_clause":
                for sub in child.named_children:
                    if sub.type == "package_identifier":
                        return _get_node_text(sub, source_bytes).strip()
    text = source_bytes.decode("utf-8", errors="replace")
    m = _PACKAGE_CLAUSE_RE.search(text)
    return m.group(1) if m else ""


def _module_for_go_file(
    repo_root: Path,
    rel_path: str,
    content_bytes: bytes | None,
    unit: IndexUnit | None = None,
    *,
    tree_root: Node | None = None,
) -> str:
    """Derive the Go package module identifier for ``rel_path``."""
    del repo_root, unit
    parent = PurePosixPath(rel_path).parent.as_posix()
    if parent not in ("", "."):
        return parent.replace("/", ".")
    if content_bytes is not None:
        pkg = _extract_go_package(tree_root, content_bytes)
        if pkg:
            return pkg
    return "main"


def _default_pkg_ident(import_path: str) -> str:
    parts = [p for p in import_path.strip("/").split("/") if p]
    if not parts:
        return ""
    # A module's major version starts at v2; a folder named v1 is a package of that name.
    major = len(parts) > 1 and re.fullmatch(r"v(?:[2-9]|[1-9]\d+)", parts[-1])
    last = parts[-2] if major else parts[-1]
    return re.sub(r"\.v\d+$", "", last).replace("-", "")


def _unwrap_type_name(node: Node | None, source_bytes: bytes) -> str:
    if node is None:
        return ""
    txt = re.sub(r"\s+", "", _get_node_text(node, source_bytes)).lstrip("*&")
    return re.sub(r"\[.*\]$", "", txt)


def _receiver_type_name(method_node: Node, source_bytes: bytes) -> str:
    recv_list = method_node.child_by_field_name("receiver")
    if recv_list is None:
        return ""
    for param in recv_list.named_children:
        if param.type == "parameter_declaration":
            t_node = param.child_by_field_name("type")
            if t_node is not None:
                return _unwrap_type_name(t_node, source_bytes).rsplit(".", 1)[-1]
    return ""


def _join_route(prefix: str, path: str) -> str:
    if not prefix:
        if not path:
            return "/"
        return path if path.startswith("/") else f"/{path}"
    if not path or path == "/":
        return prefix if prefix.startswith("/") else f"/{prefix}"
    joined = "/".join(part.strip("/") for part in (prefix, path) if part and part.strip("/"))
    return f"/{joined}" if joined else "/"


def _arg_nodes(args_node: Node | None) -> list[Node]:
    if args_node is None:
        return []
    return [c for c in args_node.named_children if c.type != "comment"]


def _strip_go_exact_suffix(path: str) -> str:
    """Strip Go 1.22 ServeMux trailing ``/{$}`` exact-match suffix."""
    if path.endswith("/{$}"):
        return "/" if len(path) == 4 else path[:-4]
    return path


def _split_http_pattern(pattern: str) -> tuple[str | None, str]:
    """Parse Go 1.22+ ``'METHOD /path'`` patterns, falling back to ``(None, pattern)``."""
    m = _HTTP_METHOD_PREFIX_RE.match(pattern.strip())
    if m:
        return m.group(1), _strip_go_exact_suffix(m.group(2).strip())
    return None, _strip_go_exact_suffix(pattern)


def _first_result_type(result_node: Node | None, source_bytes: bytes) -> str:
    """Return the first declared return type name for a Go function/method."""
    if result_node is None:
        return ""
    if result_node.type == "parameter_list":
        for pdecl in result_node.named_children:
            if pdecl.type == "parameter_declaration":
                return _unwrap_type_name(pdecl.child_by_field_name("type"), source_bytes)
        return ""
    return _unwrap_type_name(result_node, source_bytes)


_STDLIB_SINGLE_METHOD_IFACES = frozenset({"Error", "String", "Close", "Read", "Write", "ServeHTTP"})


def _is_mock_go_file(rel_path: str, source_bytes: bytes) -> bool:
    """Return True for generated mock files or files in mock directories."""
    parts = PurePosixPath(rel_path.lower()).parts
    if any(p in ("mock", "mocks") for p in parts[:-1]):
        return True
    fname = parts[-1] if parts else ""
    if fname.endswith("_mock.go") or fname.startswith("mock_"):
        return True
    header = source_bytes[:512].lower()
    return b"code generated" in header and (b"mockgen" in header or b"mockery" in header)


def _resolve_http_method_token(
    node: Node | None, source_bytes: bytes, raw_imports_by_local: dict[str, str]
) -> str | None:
    """Resolve a Go HTTP method string literal or ``http.Method*`` constant."""
    if node is None:
        return None
    if (lit := _unquote_go_string(node, source_bytes)) is not None:
        return lit.upper() if lit else None
    if node.type == "selector_expression":
        op, fld = node.child_by_field_name("operand"), node.child_by_field_name("field")
        op_txt = _get_node_text(op, source_bytes).strip() if op is not None else ""
        fld_txt = _get_node_text(fld, source_bytes).strip() if fld is not None else ""
        if (
            raw_imports_by_local.get(op_txt, op_txt) == "net/http"
            and fld_txt in _HTTP_METHOD_CONSTS
        ):
            return _HTTP_METHOD_CONSTS[fld_txt]
    return None


def _extract_match_methods(
    node: Node, source_bytes: bytes, raw_imports_by_local: dict[str, str]
) -> list[str]:
    """Extract HTTP method names from a Gin ``Match`` slice literal argument."""
    methods: list[str] = []
    body = node.child_by_field_name("body") if node.type == "composite_literal" else None
    for elem in body.named_children if body is not None else ():
        inner = (
            elem.named_children[0]
            if elem.type == "literal_element" and elem.named_children
            else elem
        )
        if (m := _resolve_http_method_token(inner, source_bytes, raw_imports_by_local)) is not None:
            methods.append(m)
    if not methods:
        methods = [
            m.upper() for m in re.findall(r'"([A-Za-z]+)"', _get_node_text(node, source_bytes))
        ]
    return methods


class _RouteCall(NamedTuple):
    method: str | None
    split_methods: bool
    path: Node
    suffix: str
    handler: Node | None
    mw: list[Node]


def _chained_bind_middleware(node: Node, src: bytes) -> list[Node]:
    """Collect middleware argument nodes from chained ``.BindFunc(...)`` / ``.Bind(...)`` calls."""
    mw_nodes: list[Node] = []
    cur = node
    while (
        cur.parent is not None
        and cur.parent.type == "selector_expression"
        and cur.parent.child_by_field_name("operand") == cur
        and cur.parent.parent is not None
        and cur.parent.parent.type == "call_expression"
    ):
        field = cur.parent.child_by_field_name("field")
        if field is None or _get_node_text(field, src) not in ("BindFunc", "Bind"):
            break
        grand = cur.parent.parent
        mw_nodes.extend(_arg_nodes(grand.child_by_field_name("arguments")))
        cur = grand
    return mw_nodes


def _decode_route_call(
    kind: str,
    method_name: str,
    args: list[Node],
    node: Node,
    src: bytes,
    raw_imps: dict[str, str],
    explicit: bool,
) -> _RouteCall | None:
    """Decode a route registration call's method, path, handler and middleware args."""
    n = len(args)
    if kind == "net_http":
        if method_name not in ("HandleFunc", "Handle") or n < 2:
            return None
        if (
            method_name == "Handle"
            and n >= 3
            and _resolve_http_method_token(args[0], src, raw_imps) in _HTTP_METHOD_VALUES
        ):
            return None
        override: str | None = None
        parent = node.parent
        if parent is not None and parent.type == "selector_expression":
            grand = parent.parent
            field = parent.child_by_field_name("field")
            if (
                grand is not None
                and grand.type == "call_expression"
                and field is not None
                and _get_node_text(field, src) == "Methods"
            ):
                m_args = _arg_nodes(grand.child_by_field_name("arguments"))
                methods = [m.upper() for a in m_args if (m := _unquote_go_string(a, src))]
                override = ",".join(methods) if methods else None
        _, wrappers = _unwrap_net_http_handler(args[1], src)
        return _RouteCall(override, False, args[0], "", args[1], wrappers)
    if kind == "gin":
        if method_name in _GIN_VERBS or method_name == "Any":
            if n < 2 and not explicit:
                return None
            return _RouteCall(
                "ANY" if method_name == "Any" else method_name,
                False,
                args[0],
                "",
                args[-1] if n >= 2 else None,
                args[1:-1] if n >= 3 else [],
            )
        if method_name == "Handle" and n >= 3:
            m_str = _resolve_http_method_token(args[0], src, raw_imps)
            return _RouteCall(m_str, False, args[1], "", args[-1], args[2:-1]) if m_str else None
        if method_name == "Match" and n >= 3:
            methods = _extract_match_methods(args[0], src, raw_imps)
            return _RouteCall(
                ",".join(methods) if methods else "ANY", True, args[1], "", args[-1], args[2:-1]
            )
        if method_name == "StaticFS" and n >= 2:
            return _RouteCall("GET,HEAD", True, args[0], "/*filepath", None, [])
        return None
    if kind == "echo":
        if (method_name in _GIN_VERBS or method_name == "Any") and n >= 2:
            return _RouteCall(
                "ANY" if method_name == "Any" else method_name,
                False,
                args[0],
                "",
                args[1],
                args[2:],
            )
        if method_name == "Add" and n >= 3:
            m_str = _unquote_go_string(args[0], src)
            return (
                _RouteCall(m_str.upper(), False, args[1], "", args[2], args[3:]) if m_str else None
            )
        return None
    if kind == "chi":
        if method_name in _CHI_VERBS and n >= 2:
            return _RouteCall(method_name.upper(), False, args[0], "", args[1], [])
        if method_name in ("Method", "MethodFunc") and n >= 3:
            m_str = _resolve_http_method_token(args[0], src, raw_imps)
            return _RouteCall(m_str, False, args[1], "", args[2], []) if m_str else None
    if kind == "pocketbase":
        chained_mw = _chained_bind_middleware(node, src)
        if (method_name in _GIN_VERBS or method_name == "Any") and n >= 2:
            return _RouteCall(
                "ANY" if method_name == "Any" else method_name,
                False,
                args[0],
                "",
                args[1],
                chained_mw,
            )
        if method_name == "Route" and n >= 3:
            m_str = _resolve_http_method_token(args[0], src, raw_imps)
            return _RouteCall(m_str, False, args[1], "", args[2], chained_mw) if m_str else None
    return None


def _visibility_for_go_name(name: str) -> str:
    return "public" if name and name[:1].isupper() else "package"


_PROVEN_GO_AUTH_MIDDLEWARE: frozenset[tuple[str, str]] = frozenset(
    {
        ("github.com/gin-gonic/gin", "BasicAuth"),
        ("github.com/gin-gonic/gin", "BasicAuthForRealm"),
        ("github.com/go-chi/chi/middleware", "BasicAuth"),
        ("github.com/go-chi/chi/v5/middleware", "BasicAuth"),
        ("github.com/go-chi/jwtauth", "Authenticator"),
        ("github.com/go-chi/jwtauth/v5", "Authenticator"),
        ("github.com/labstack/echo-jwt/v4", "JWT"),
        ("github.com/labstack/echo-jwt/v4", "WithConfig"),
        ("github.com/labstack/echo/v4/middleware", "JWT"),
        ("github.com/labstack/echo/v4/middleware", "JWTWithConfig"),
        ("github.com/labstack/echo/v4/middleware", "BasicAuth"),
        ("github.com/labstack/echo/v4/middleware", "BasicAuthWithConfig"),
        ("github.com/labstack/echo/v4/middleware", "KeyAuth"),
        ("github.com/labstack/echo/v4/middleware", "KeyAuthWithConfig"),
        ("github.com/pocketbase/pocketbase/apis", "RequireAuth"),
        ("github.com/pocketbase/pocketbase/apis", "RequireSuperuserAuth"),
        ("github.com/pocketbase/pocketbase/apis", "RequireAdminAuth"),
        ("ganigeorgiev.com/pocketbase/pocketbase/apis", "RequireAuth"),
        ("ganigeorgiev.com/pocketbase/pocketbase/apis", "RequireSuperuserAuth"),
        ("ganigeorgiev.com/pocketbase/pocketbase/apis", "RequireAdminAuth"),
        ("github.com/gofiber/contrib/jwt", "New"),
        ("github.com/gofiber/fiber/v2/middleware/basicauth", "New"),
        ("github.com/gofiber/fiber/v2/middleware/keyauth", "New"),
        ("github.com/gofiber/fiber/v3/middleware/basicauth", "New"),
        ("github.com/gofiber/fiber/v3/middleware/keyauth", "New"),
    }
)

_GO_CONFIG_DISABLING_KEYS: frozenset[str] = frozenset(
    {
        "Skipper",
        "Next",
        "ContinueOnIgnoredError",
        "ErrorHandler",
        "ErrorHandlerWithContext",
        "Unauthorized",
        "SuccessHandler",
    }
)


def _is_auth_middleware(name: str) -> bool:
    return bool(name and _AUTH_MIDDLEWARE_RE.search(name))


def _is_proven_go_middleware(name: str, raw_imports: Mapping[str, str] | None) -> bool:
    if not name or not raw_imports or "." not in name:
        return False
    pkg_alias, func_name = name.split(".", 1)
    import_path = raw_imports.get(pkg_alias, "")
    return bool(import_path and (import_path, func_name) in _PROVEN_GO_AUTH_MIDDLEWARE)


def _is_safe_go_with_config_call(node: Node, source_bytes: bytes) -> bool:
    if node.type != "call_expression":
        return False
    args = _arg_nodes(node.child_by_field_name("arguments"))
    if len(args) != 1 or args[0].type != "composite_literal":
        return False
    body = args[0].child_by_field_name("body")
    if body is None or body.type != "literal_value":
        return False
    for elem in body.named_children:
        if elem.type == "comment":
            continue
        if elem.type != "keyed_element":
            return False
        key_node = elem.named_children[0] if elem.named_children else None
        key_name = _get_node_text(key_node, source_bytes).strip() if key_node else ""
        if not key_name or key_name in _GO_CONFIG_DISABLING_KEYS:
            return False
    return True


def _is_safe_proven_go_middleware_call(func_name: str, node: Node, source_bytes: bytes) -> bool:
    if func_name.endswith("WithConfig"):
        return _is_safe_go_with_config_call(node, source_bytes)
    if func_name == "New":
        call_args = (
            _arg_nodes(node.child_by_field_name("arguments"))
            if node.type == "call_expression"
            else []
        )
        return not call_args or _is_safe_go_with_config_call(node, source_bytes)
    return True


def _proven_middleware_names(
    nodes: list[Node], source_bytes: bytes, raw_imports: Mapping[str, str] | None
) -> list[str]:
    if not raw_imports:
        return []
    proven: list[str] = []
    for node in nodes:
        txt = re.sub(r"\s+", "", _get_node_text(node, source_bytes))
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes)) if fn else txt
        if not txt or not _is_proven_go_middleware(txt, raw_imports) or txt in proven:
            continue
        _, func_name = txt.split(".", 1)
        if not _is_safe_proven_go_middleware_call(func_name, node, source_bytes):
            continue
        proven.append(txt)
    return proven


_GO_REFUSED = ("http.StatusUnauthorized", "http.StatusForbidden", "401", "403")
# Code that gives an incoming request a login header of its own.
_GO_LOGIN_SET = re.compile(
    rb"\b(?:Request|r)(?:\(\))?\.(?:"
    rb"Header(?:\.(?:Set|Add)\(\s*|\[\s*)[\"`](?![^\"`]*?(?:csrf|xsrf))"
    rb"[^\"`]*?(?:auth|token|jwt|session|api[-_]?key)[^\"`]*?[\"`]"
    rb"|AddCookie\("
    rb")",
    re.I,
)

# Every way to start a server, by name alone: ``cmd.Run`` also counts, which only loses proof.
_GO_SERVER_START = re.compile(
    rb"\b(?:ListenAndServe(?:TLS|TLSKeyPair)?|Serve(?:TLS)?|Run(?:TLS|Unix|Fd|Listener|QUIC)?"
    rb"|Start(?:TLS|AutoTLS|Server|H2CServer|WithContext)?)\b|\bhttp\.Server\b"
)


def _go_mw_alias(node: Node, src: bytes) -> Node:
    """Return the call a middleware variable stands for when set once, unconditionally."""
    if node.type != "identifier":
        return node
    name = node.text
    fn = node.parent
    while fn is not None and fn.type not in ("function_declaration", "method_declaration"):
        if fn.type == "func_literal":
            return node
        fn = fn.parent
    if fn is None:
        return node
    ps = fn.child_by_field_name("parameters")
    if any(
        c.type == "identifier" and c.text == name
        for pd in (ps.named_children if ps else ())
        for c in pd.named_children
    ):
        return node

    def at_top(st: Node) -> bool:
        blk = st.parent
        if blk is not None and blk.type == "statement_list":
            blk = blk.parent
        return blk is not None and blk.parent == fn

    sets: list[tuple[Node, Node | None]] = []
    declared = False  # ``var mw gin.HandlerFunc`` at the top of the function, without a value
    body = fn.child_by_field_name("body")
    stack = [body] if body is not None else []
    while stack:
        n = stack.pop()
        stack.extend(n.named_children)
        if n.type == "goto_statement":
            return node
        if n.type == "unary_expression":
            op = n.child_by_field_name("operator")
            if op is not None and op.text == b"&":
                operand = n.child_by_field_name("operand")
                while operand is not None and operand.type == "parenthesized_expression":
                    operand = operand.named_children[0] if operand.named_children else None
                if operand is not None and operand.text == name:
                    return node
        if n.type in ("short_var_declaration", "assignment_statement", "receive_statement"):
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            ls = left.named_children if left else []
            if any(x.type == "identifier" and x.text == name for x in ls):
                val_node = (
                    right.named_children[0]
                    if right is not None and len(ls) == 1 and len(right.named_children) == 1
                    else None
                )
                sets.append((n, val_node))
        elif n.type == "range_clause":
            left = n.child_by_field_name("left")
            if left is not None and any(
                x.type == "identifier" and x.text == name for x in left.named_children
            ):
                sets.append((n, None))
        elif n.type in ("type_switch_statement", "type_switch_guard"):
            alias = n.child_by_field_name("alias")
            if alias is not None:
                alias_nodes = alias.named_children if alias.type == "expression_list" else [alias]
            else:
                first_id = next((c for c in n.named_children if c.type == "identifier"), None)
                alias_nodes = [first_id] if first_id is not None else []
            if any(x.type == "identifier" and x.text == name for x in alias_nodes):
                sets.append((n, None))
        elif n.type == "var_spec" and any(
            x.type == "identifier" and x.text == name for x in n.named_children
        ):
            decl = n.parent
            if (
                n.child_by_field_name("value") is None
                and decl is not None
                and decl.type == "var_declaration"
                and at_top(decl)
            ):
                declared = True
            else:
                sets.append((n, None))
    if len(sets) != 1:
        return node
    st, val = sets[0]
    op = st.child_by_field_name("operator")
    plain = declared and st.type == "assignment_statement" and op is not None and op.text == b"="
    if (
        not (plain or st.type == "short_var_declaration")
        or val is None
        or val.type != "call_expression"
        or st.end_byte > node.start_byte
    ):
        return node
    return val if at_top(st) else node


def _go_steps(block: Node | None) -> list[Node]:
    return [c for c in flat_children(block) if c.is_named and c.type != "comment"] if block else []


def _go_params(plist: Node | None, src: bytes) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for pd in plist.named_children if plist else ():
        if pd.type != "parameter_declaration":
            continue
        t = re.sub(r"\s+", "", _get_node_text(pd.child_by_field_name("type"), src))
        for ch in pd.named_children:
            if ch.type == "identifier":
                out.append((_get_node_text(ch, src).strip(), t))
    return out


def _is_simple_go_literal(node: Node | None) -> bool:
    if node is None:
        return False
    return node.type in (
        "interpreted_string_literal",
        "raw_string_literal",
        "int_literal",
        "float_literal",
        "imaginary_literal",
        "rune_literal",
        "true",
        "false",
        "nil",
    )


def _unwrap_net_http_handler(node: Node | None, src: bytes) -> tuple[Node | None, list[Node]]:
    """Unwrap ``LoggedIn(http.HandlerFunc(h))`` or ``requireLogin(h, false)``."""
    wrappers: list[Node] = []
    cur = node
    while cur is not None and cur.type == "call_expression":
        fn = cur.child_by_field_name("function")
        fn_txt = re.sub(r"\s+", "", _get_node_text(fn, src)) if fn is not None else ""
        ca = _arg_nodes(cur.child_by_field_name("arguments"))
        if not ca:
            break
        if len(ca) > 1 and (
            _is_simple_go_literal(ca[0]) or not all(_is_simple_go_literal(a) for a in ca[1:])
        ):
            break
        if fn_txt not in ("http.HandlerFunc", "http.Handler"):
            wrappers.append(cur)
        cur = ca[0]
    return cur, wrappers


def _go_server_runs_always(call: Node) -> bool:
    """Whether a server call (e.g. ``http.ListenAndServe``) runs unconditionally."""
    if _go_runs_always(call):
        return True
    p = call.parent
    if p is not None and p.type == "expression_list":
        p = p.parent
    # Allow `if err := http.ListenAndServe(...); err != nil { ... }` when the `if` is top-level.
    if (
        p is not None
        and p.type == "short_var_declaration"
        and p.parent is not None
        and p.parent.type == "if_statement"
        and p.parent.child_by_field_name("initializer") == p
    ):
        block = p.parent.parent
        return (
            block is not None
            and block.parent is not None
            and block.parent.type in ("function_declaration", "method_declaration")
        )
    return False


def _go_header_var_copy(stmt: Node, hdrs: set[str], src: bytes) -> str | None:
    """Return ``tok`` if ``stmt`` is ``tok := <hdr>`` or ``var tok = <hdr>``."""

    def text(n: Node | None) -> str:
        return re.sub(r"\s+", "", _get_node_text(n, src)) if n else ""

    if stmt.type == "short_var_declaration":
        lhs, rhs = stmt.child_by_field_name("left"), stmt.child_by_field_name("right")
        l_ids = [c for c in lhs.named_children if c.type == "identifier"] if lhs else []
        r_exprs = list(rhs.named_children) if rhs else []
        if len(l_ids) == 1 and len(r_exprs) == 1 and text(r_exprs[0]) in hdrs:
            tok = _get_node_text(l_ids[0], src).strip()
            return tok if tok and tok != "_" else None
    elif stmt.type == "var_declaration":
        specs = [c for c in stmt.named_children if c.type == "var_spec"]
        if len(specs) == 1:
            spec = specs[0]
            l_ids = [c for c in spec.named_children if c.type == "identifier"]
            rhs = spec.child_by_field_name("value")
            r_exprs = list(rhs.named_children) if rhs else []
            if len(l_ids) == 1 and len(r_exprs) == 1 and text(r_exprs[0]) in hdrs:
                tok = _get_node_text(l_ids[0], src).strip()
                return tok if tok and tok != "_" else None
    return None


def _go_call_parts(stmt: Node, src: bytes) -> tuple[str, list[Node]] | None:
    if stmt.type == "expression_statement" and stmt.named_children:
        stmt = stmt.named_children[0]
    if stmt.type != "call_expression":
        return None
    fn = stmt.child_by_field_name("function")
    if fn is None:
        return None
    return re.sub(r"\s+", "", _get_node_text(fn, src)), _arg_nodes(
        stmt.child_by_field_name("arguments")
    )


def _go_refuses_strangers(decl: Node, src: bytes, imports: Mapping[str, str]) -> bool:
    """Whether a Go middleware (gin, chi, net/http, echo) surely refuses a missing login header."""

    def text(n: Node | None) -> str:
        return re.sub(r"\s+", "", _get_node_text(n, src)) if n else ""

    def single_return(fn_node: Node) -> Node | None:
        steps = _go_steps(fn_node.child_by_field_name("body"))
        if [s.type for s in steps] != ["return_statement"]:
            return None
        vals = [v for e in steps[0].named_children for v in e.named_children]
        return vals[0] if len(vals) == 1 else None

    fw = ""
    inner_fn: Node | None = None
    c_name = w_name = r_name = next_name = ""

    params = _go_params(decl.child_by_field_name("parameters"), src)
    ret_t = text(decl.child_by_field_name("result"))
    locals_outer = _go_local_names(decl, src)

    if ret_t == "gin.HandlerFunc":
        if imports.get("gin") != "github.com/gin-gonic/gin" or locals_outer & {"gin", "http"}:
            return False
        lit = single_return(decl)
        if lit is None or lit.type != "func_literal":
            return False
        lp = _go_params(lit.child_by_field_name("parameters"), src)
        if len(lp) != 1 or lp[0][1] != "*gin.Context":
            return False
        fw, inner_fn, c_name = "gin", lit, lp[0][0]
    elif not ret_t and len(params) == 1 and params[0][1] == "*gin.Context":
        if imports.get("gin") != "github.com/gin-gonic/gin" or locals_outer & {"gin", "http"}:
            return False
        fw, inner_fn, c_name = "gin", decl, params[0][0]
    elif ret_t in ("http.Handler", "func(http.Handler)http.Handler"):
        if imports.get("http") != "net/http" or locals_outer & {"http"}:
            return False
        mid = decl
        if ret_t == "func(http.Handler)http.Handler":
            mid = single_return(decl)
            if mid is None or mid.type != "func_literal":
                return False
            mp = _go_params(mid.child_by_field_name("parameters"), src)
            if len(mp) != 1 or mp[0][1] != "http.Handler":
                return False
            next_name = mp[0][0]
        else:
            if len(params) != 1 or params[0][1] != "http.Handler":
                return False
            next_name = params[0][0]
        ret = single_return(mid)
        if ret is None or ret.type != "call_expression":
            return False
        if text(ret.child_by_field_name("function")) != "http.HandlerFunc":
            return False
        args = _arg_nodes(ret.child_by_field_name("arguments"))
        if len(args) != 1 or args[0].type != "func_literal":
            return False
        lp = _go_params(args[0].child_by_field_name("parameters"), src)
        if len(lp) != 2 or lp[0][1] != "http.ResponseWriter" or lp[1][1] != "*http.Request":
            return False
        fw, inner_fn, w_name, r_name = "net_http", args[0], lp[0][0], lp[1][0]
    elif ret_t in (
        "echo.MiddlewareFunc",
        "echo.HandlerFunc",
        "func(echo.HandlerFunc)echo.HandlerFunc",
    ):
        if not imports.get("echo", "").startswith("github.com/labstack/echo") or locals_outer & {
            "echo",
            "http",
        }:
            return False
        mid = decl
        if ret_t in ("echo.MiddlewareFunc", "func(echo.HandlerFunc)echo.HandlerFunc"):
            mid = single_return(decl)
            if mid is None or mid.type != "func_literal":
                return False
            mp = _go_params(mid.child_by_field_name("parameters"), src)
            if len(mp) != 1 or mp[0][1] != "echo.HandlerFunc":
                return False
            next_name = mp[0][0]
        else:
            if len(params) != 1 or params[0][1] != "echo.HandlerFunc":
                return False
            next_name = params[0][0]
        lit = single_return(mid)
        if lit is None or lit.type != "func_literal":
            return False
        lp = _go_params(lit.child_by_field_name("parameters"), src)
        if len(lp) != 1 or lp[0][1] != "echo.Context":
            return False
        fw, inner_fn, c_name = "echo", lit, lp[0][0]
    else:
        return False

    inner = _go_steps(inner_fn.child_by_field_name("body"))
    if not inner:
        return False

    if fw == "gin":
        hdrs = {
            f'{c_name}.GetHeader("Authorization")',
            f'{c_name}.Request.Header.Get("Authorization")',
        }
        protected_names = {c_name, "gin", "http"}
    elif fw == "net_http":
        hdrs = {f'{r_name}.Header.Get("Authorization")'}
        protected_names = {w_name, r_name, next_name, "http"}
    else:
        hdrs = {f'{c_name}.Request().Header.Get("Authorization")'}
        protected_names = {c_name, next_name, "echo", "http"}

    body_locals = _go_local_names(inner_fn.child_by_field_name("body") or inner_fn, src)
    if body_locals & protected_names:
        return False

    if inner[0].type == "if_statement":
        if_node = inner[0]
        rest = inner[1:]
        init = if_node.child_by_field_name("initializer")
        if init is not None:
            tok = _go_header_var_copy(init, hdrs, src)
            if not tok or tok in protected_names:
                return False
            check_targets = {tok}
        else:
            check_targets = hdrs
    else:
        tok = _go_header_var_copy(inner[0], hdrs, src)
        if not tok or tok in protected_names or len(inner) < 2 or inner[1].type != "if_statement":
            return False
        if_node = inner[1]
        rest = inner[2:]
        if if_node.child_by_field_name("initializer") is not None:
            return False
        check_targets = {tok}

    alt = if_node.child_by_field_name("alternative")
    if alt is not None:
        alt_steps = [alt] if alt.type == "if_statement" else _go_steps(alt)
        rest = [*alt_steps, *rest]

    cond = text(if_node.child_by_field_name("condition"))
    if cond not in {f'{t}==""' for t in check_targets} | {f"len({t})==0" for t in check_targets}:
        return False

    then = _go_steps(if_node.child_by_field_name("consequence"))
    if not then:
        return False
    refused = _GO_REFUSED if imports.get("http") == "net/http" else ("401", "403")

    def _block_refuses(steps: list[Node]) -> bool:
        if not steps:
            return False
        if fw == "gin":
            if len(steps) == 2 and text(steps[1]) == "return":
                cp = _go_call_parts(steps[0], src)
                if cp is None:
                    return False
                fn_t, args = cp
                return (
                    fn_t
                    in (
                        f"{c_name}.AbortWithStatus",
                        f"{c_name}.AbortWithStatusJSON",
                        f"{c_name}.AbortWithError",
                    )
                    and bool(args)
                    and text(args[0]) in refused
                )
            if len(steps) == 3 and text(steps[2]) == "return":
                calls = [_go_call_parts(steps[0], src), _go_call_parts(steps[1], src)]
                if any(x is None for x in calls):
                    return False
                has_abort = any(x[0] == f"{c_name}.Abort" and not x[1] for x in calls if x)
                has_status = any(
                    x[0] in (f"{c_name}.JSON", f"{c_name}.String", f"{c_name}.Status")
                    and bool(x[1])
                    and text(x[1][0]) in refused
                    for x in calls
                    if x
                )
                return has_abort and has_status
            return False

        if fw == "net_http":
            if text(steps[-1]) != "return" or len(steps) not in (2, 3):
                return False
            cp0 = _go_call_parts(steps[0], src)
            if cp0 is None:
                return False
            if len(steps) == 2 and cp0[0] == "http.Error" and len(cp0[1]) == 3:
                return text(cp0[1][0]) == w_name and text(cp0[1][2]) in refused
            if (
                cp0[0] == f"{w_name}.WriteHeader"
                and len(cp0[1]) == 1
                and text(cp0[1][0]) in refused
            ):
                if len(steps) == 2:
                    return True
                return next_name not in _get_node_text(steps[1], src)
            return False

        # Echo
        if len(steps) == 1 and steps[0].type == "return_statement":
            vals = [v for e in steps[0].named_children for v in e.named_children]
            if len(vals) != 1 or vals[0].type != "call_expression":
                return False
            cp = _go_call_parts(vals[0], src)
            if cp is None or not cp[1]:
                return False
            return (
                cp[0]
                in (
                    "echo.NewHTTPError",
                    f"{c_name}.NoContent",
                    f"{c_name}.String",
                    f"{c_name}.JSON",
                )
                and text(cp[1][0]) in refused
            )
        if len(steps) == 2 and text(steps[1]) == "returnnil":
            cp = _go_call_parts(steps[0], src)
            return (
                cp is not None
                and bool(cp[1])
                and cp[0] in (f"{c_name}.NoContent", f"{c_name}.String", f"{c_name}.JSON")
                and text(cp[1][0]) in refused
            )
        return False

    def _has_further_refusal(steps: list[Node]) -> bool:
        if _block_refuses(steps):
            return True
        for st in steps:
            if st.type == "if_statement":
                if _has_further_refusal(_go_steps(st.child_by_field_name("consequence"))):
                    return True
                alt = st.child_by_field_name("alternative")
                if alt is not None:
                    alt_steps = [alt] if alt.type == "if_statement" else _go_steps(alt)
                    if _has_further_refusal(alt_steps):
                        return True
            elif st.type in ("expression_switch_statement", "type_switch_statement"):
                for case in st.named_children:
                    if case.type == "default_case":
                        case_steps = [c for c in case.named_children if c.type != "comment"]
                    elif case.type in ("expression_case", "type_case"):
                        case_steps = [c for c in case.named_children[1:] if c.type != "comment"]
                    else:
                        continue
                    if _has_further_refusal(case_steps):
                        return True
            elif st.type == "block" and _has_further_refusal(_go_steps(st)):
                return True
        return False

    def _has_call(node: Node | None) -> bool:
        if node is None:
            return False
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type == "call_expression":
                return True
            stack.extend(cur.named_children)
        return False

    def _rest_suspicious(steps: list[Node]) -> bool:
        stack = list(steps)
        while stack:
            cur = stack.pop()
            if cur.type in ("if_statement", "expression_switch_statement", "type_switch_statement"):
                return True
            if cur.type in ("assignment_statement", "short_var_declaration"):
                lhs = cur.child_by_field_name("left")
                rhs = cur.child_by_field_name("right")
                if (
                    lhs is not None
                    and any(c.type == "identifier" and c.text == b"_" for c in lhs.named_children)
                    and _has_call(rhs)
                ):
                    return True
            elif cur.type == "var_spec":
                names_n = cur.children_by_field_name("name")
                val_n = cur.child_by_field_name("value")
                if any(n.text == b"_" for n in names_n) and _has_call(val_n):
                    return True
            stack.extend(cur.named_children)
        return False

    if not _block_refuses(then):
        return False
    return _has_further_refusal(rest) or not _rest_suspicious(rest)


def _go_runs_always(call: Node) -> bool:
    """Whether a call is a plain statement of its function: no ``if``, loop, ``defer`` or ``go``."""
    block = call.parent.parent if call.parent else None
    if block is None or call.parent is None or call.parent.type != "expression_statement":
        return False
    parent = block.parent
    while parent is not None and parent.type == "block":
        parent = parent.parent
    if parent is None:
        return False
    if parent.type in ("function_declaration", "method_declaration"):
        return True
    if parent.type == "func_literal":
        # Allow `r.Group(func(r chi.Router) { ... })` / `r.Route(p, func(r chi.Router) { ... })`,
        # but not an arbitrary closure `f := func() { r.Use(...) }` that may never be called.
        arg_list = parent.parent
        outer_call = arg_list.parent if arg_list is not None else None
        if (
            arg_list is not None
            and arg_list.type == "argument_list"
            and outer_call is not None
            and outer_call.type == "call_expression"
        ):
            fn = outer_call.child_by_field_name("function")
            fld = fn.child_by_field_name("field") if fn is not None else None
            if fld is not None and fld.text in (b"Group", b"Route"):
                return _go_runs_always(outer_call)
            if (
                fld is not None
                and fld.text in (b"BindFunc", b"Bind")
                and fn.text
                and b"OnServe" in fn.text
            ):
                return _go_runs_always(outer_call)
    return False


def _go_auth_status_and_reason(
    auth_syms: list[str],
    proven_syms: list[str],
    *,
    framework: str | None = None,
) -> tuple[str, str | None]:
    if proven_syms:
        return AUTH_STATUS_PROTECTED, None
    if auth_syms or framework in ("gin", "echo", "chi"):
        return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD
    return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_FRAMEWORK_NOT_READ


def _middleware_names(
    nodes: list[Node],
    source_bytes: bytes,
    raw_imports: Mapping[str, str] | None = None,
) -> list[str]:
    names: list[str] = []
    for node in nodes:
        txt = re.sub(r"\s+", "", _get_node_text(node, source_bytes))
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes)) if fn else txt
        if (
            txt
            and (_is_auth_middleware(txt) or _is_proven_go_middleware(txt, raw_imports))
            and txt not in names
        ):
            names.append(txt)
    return names


class _RouteTmplEntry(NamedTuple):
    method: str
    split_methods: bool
    prefix_tmpls: tuple[tuple[str | int, ...], ...]
    path_tmpl: tuple[str | int, ...]
    handler_param: int | None
    handler_enclosing_fq: str
    handler_key: tuple[str, int, int] | None
    cond: tuple[int, bool] | None
    auth_mw: tuple[str, ...]
    variadic_param: int | None
    proven_mw: tuple[str, ...] = ()


class _RouteHelper(NamedTuple):
    fqname: str
    router_param: int | None
    entries: tuple[_RouteTmplEntry, ...]
    suppressed: frozenset[tuple[str, int, int]]


def _has_pocketbase_import(import_paths: Iterable[str]) -> bool:
    return any(
        "pocketbase/pocketbase" in p or "pocketbase/core" in p or "pocketbase/tools/router" in p
        for p in import_paths
    )


def _is_pocketbase_router_type(
    type_text: str,
    *,
    has_pocketbase: bool = False,
    raw_imports: dict[str, str] | None = None,
) -> bool:
    low = re.sub(r"/v\d+\.", ".", type_text).lower()
    if raw_imports:
        head, sep, tail = type_text.lstrip("*&").partition(".")
        if sep and head in raw_imports:
            resolved = raw_imports[head]
            tail_base = re.sub(r"\[.*\]$", "", tail.lower())
            return "pocketbase/tools/router" in resolved and tail_base in ("router", "routergroup")
    return has_pocketbase and any(k in low for k in ("router.router", "router.routergroup"))


def _is_router_type(
    type_text: str,
    *,
    has_pocketbase: bool = False,
    raw_imports: dict[str, str] | None = None,
) -> str | None:
    low = re.sub(r"/v\d+\.", ".", type_text).lower()
    for keys, fw in (
        (("gin.engine", "gin.routergroup", "gin.irouter", "gin.iroutes"), "gin"),
        (("echo.echo", "echo.group"), "echo"),
        (("chi.router", "chi.mux"), "chi"),
        (("http.servemux", "mux.router"), "net_http"),
    ):
        if any(k in low for k in keys):
            return fw
    if _is_pocketbase_router_type(
        type_text, has_pocketbase=has_pocketbase, raw_imports=raw_imports
    ):
        return "pocketbase"
    return None


_NON_ROUTER_PACKAGES = (
    "go.uber.org/zap",
    "github.com/rs/zerolog",
    "log/slog",
    "github.com/sirupsen/logrus",
)


def _is_root_router_type(type_text: str) -> bool:
    norm = re.sub(r"/v\d+\.", ".", type_text).lower()
    return any(k in norm for k in ("gin.engine", "echo.echo", "chi.mux", "http.servemux"))


def _router_info_from_ctor_call(
    node: Node | None,
    source_bytes: bytes,
    raw_imports_by_local: dict[str, str],
    *,
    has_pocketbase: bool = False,
) -> str | None:
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    if fn is None:
        return None
    fn_txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
    head, _, tail = fn_txt.rpartition(".")
    resolved_pkg = raw_imports_by_local.get(head, "")
    if fn_txt in ("gin.Default", "gin.New") or (
        "gin-gonic/gin" in resolved_pkg and tail in ("Default", "New")
    ):
        return "gin"
    if fn_txt == "echo.New" or ("labstack/echo" in resolved_pkg and tail == "New"):
        return "echo"
    if fn_txt == "chi.NewRouter" or ("go-chi/chi" in resolved_pkg and tail == "NewRouter"):
        return "chi"
    if fn_txt in ("http.NewServeMux", "mux.NewRouter") or (
        "gorilla/mux" in resolved_pkg and tail == "NewRouter"
    ):
        return "net_http"
    if ("pocketbase/tools/router" in resolved_pkg and tail == "NewRouter") or (
        has_pocketbase and not resolved_pkg and fn_txt == "router.NewRouter"
    ):
        return "pocketbase"
    return None


def _composite_literal_root_fields(
    lit_node: Node,
    source_bytes: bytes,
    raw_imports: dict[str, str],
    has_pocketbase: bool,
) -> tuple[bool, set[str]]:
    body = lit_node.child_by_field_name("body")
    if body is None:
        return False, set()
    has_unkeyed = False
    keyed_fields: set[str] = set()

    def _is_root_val(val_node: Node | None) -> bool:
        if val_node is not None and val_node.type == "literal_element" and val_node.named_children:
            val_node = val_node.named_children[0]
        return (
            _router_info_from_ctor_call(
                val_node, source_bytes, raw_imports, has_pocketbase=has_pocketbase
            )
            is not None
        )

    for elem in body.named_children:
        if elem.type == "keyed_element":
            knode = elem.child_by_field_name("key")
            vnode = elem.child_by_field_name("value")
            if (
                knode is not None
                and _is_root_val(vnode)
                and (ktxt := _get_node_text(knode, source_bytes).strip())
            ):
                keyed_fields.add(ktxt)
        elif elem.type == "literal_element" and _is_root_val(elem):
            has_unkeyed = True
    return has_unkeyed, keyed_fields


def _enclosing_composite_type_node(keyed_elem: Node) -> Node | None:
    lv = keyed_elem.parent
    cl = lv.parent if lv is not None else None
    if cl is None or cl.type != "composite_literal":
        return None
    return cl.child_by_field_name("type")


def _is_harmless_struct_use(
    node: Node,
    decl: Node,
    struct_fq: str,
    kfields: AbstractSet[str],
    has_emb: bool,
    src: bytes,
    raw_imps: dict[str, str],
    names: AbstractSet[str],
    struct_fields: dict[tuple[str, str], str],
    struct_embeds: dict[str, list[str]],
    resolve_type: Any,
    is_project_call: Any,
) -> bool:
    """Return True only when ``node`` is a harmless in-function router/serve use."""
    anc = node.parent
    while anc is not None and anc != decl:
        if anc.type == "func_literal":
            return False
        anc = anc.parent
    p = node.parent
    if p is None:
        return False
    if (
        p.type == "literal_element"
        and p.parent is not None
        and p.parent.type == "keyed_element"
        and p.parent.child_by_field_name("key") == p
    ):
        tnode = _enclosing_composite_type_node(p.parent)
        ttext = _unwrap_type_name(tnode, src) if tnode is not None else ""
        return bool(ttext and resolve_type(ttext) in struct_embeds)
    if p.type == "selector_expression" and p.child_by_field_name("operand") == node:
        fld = _get_node_text(p.child_by_field_name("field"), src).strip()
        emb_names = {b.rsplit(".", 1)[-1] for b in struct_embeds.get(struct_fq, ())}
        if fld not in kfields and fld not in emb_names and (struct_fq, fld) in struct_fields:
            return True
    is_kf = (
        p.type == "selector_expression"
        and p.child_by_field_name("operand") == node
        and _get_node_text(p.child_by_field_name("field"), src).strip() in kfields
    )
    tgt = p if is_kf else (node if has_emb else None)
    tp = tgt.parent if tgt is not None else None
    if tp is None:
        return False
    if (
        tp.type == "selector_expression"
        and tp.child_by_field_name("operand") == tgt
        and tp.parent is not None
        and tp.parent.type == "call_expression"
        and tp.parent.child_by_field_name("function") == tp
    ):
        m = _get_node_text(tp.child_by_field_name("field"), src).strip()
        return m in _HARMLESS_ROUTER_METHODS and not is_project_call(tp.parent)
    if tp.type == "argument_list" and tp.parent is not None and tp.parent.type == "call_expression":
        ft = re.sub(r"\s+", "", _get_node_text(tp.parent.child_by_field_name("function"), src))
        if "http" not in names and raw_imps.get("http") == "net/http" and ft in _NET_HTTP_SERVE:
            cargs = _arg_nodes(tp)
            idx = 3 if ft == "http.ListenAndServeTLS" else 1
            return len(cargs) > idx and cargs[idx] == tgt
    if (
        tp.type == "literal_element"
        and tp.parent is not None
        and tp.parent.type == "keyed_element"
        and tp.parent.child_by_field_name("value") == tp
        and _get_node_text(tp.parent.child_by_field_name("key"), src).strip() == "Handler"
    ):
        tnode = _enclosing_composite_type_node(tp.parent)
        ttext = re.sub(r"\s+", "", _get_node_text(tnode, src)) if tnode is not None else ""
        if "http" not in names and raw_imps.get("http") == "net/http" and ttext == "http.Server":
            return True
    return False


def _struct_field_router_info(
    expr_text: str,
    local_types: dict[str, str],
    recv_struct_fq: str | None,
    struct_fields: dict[tuple[str, str], str],
    *,
    has_pocketbase: bool,
    raw_imports: dict[str, str],
) -> tuple[str, bool] | None:
    """Return ``(framework, is_root)`` if ``expr_text`` names a router struct field."""
    if "." not in expr_text or not struct_fields:
        return None
    head, _, fld = expr_text.partition(".")
    base_type = local_types.get(head) or recv_struct_fq
    if not base_type or (base_type, fld) not in struct_fields:
        return None
    ftype = struct_fields[(base_type, fld)]
    fw = _is_router_type(
        ftype,
        has_pocketbase=has_pocketbase,
        raw_imports=raw_imports,
    )
    if fw is None:
        return None
    is_root = _is_root_router_type(ftype)
    return fw, is_root


def _eval_go_path_template(
    node: Node | None,
    src: bytes,
    mod: str,
    imports: dict[str, str],
    lookup: Any,
    local: frozenset[str],
    path_params: dict[str, tuple[int, bool]],
    loop_vars: dict[str, int],
) -> tuple[str | int, ...] | None:
    if node is None:
        return None
    if (lit := _unquote_go_string(node, src)) is not None:
        return (lit,)
    if node.type == "binary_expression":
        terms: list[Node | None] = []
        stack: list[Node | None] = [node]
        while stack:
            cur = stack.pop()
            if cur is not None and cur.type == "binary_expression":
                op = cur.child_by_field_name("operator")
                if op is None or _get_node_text(op, src).strip() != "+":
                    return None
                stack.append(cur.child_by_field_name("right"))
                stack.append(cur.child_by_field_name("left"))
            else:
                terms.append(cur)
        args = (src, mod, imports, lookup, local, path_params, loop_vars)
        out: list[str | int] = []
        for term in terms:
            part = _eval_go_path_template(term, *args)
            if part is None:
                return None
            out.extend(part)
        return tuple(out)
    if node.type == "identifier":
        nm = _get_node_text(node, src).strip()
        if nm in loop_vars:
            return (loop_vars[nm],)
        if nm in path_params:
            return (path_params[nm][0],)
        if nm not in local and (val := lookup((mod, nm))) is not None:
            return (val,)
        return None
    val = _eval_go_string_expr(node, src, mod, imports, lookup, local)
    return (val,) if val is not None else None


def _wrapped_param(node: Node | None, src: bytes, aliases: dict[str, int]) -> int | None:
    if node is None:
        return None
    if node.type == "identifier":
        return aliases.get(_get_node_text(node, src).strip())
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        fn_txt = re.sub(r"\s+", "", _get_node_text(fn, src)) if fn is not None else ""
        if (
            fn_txt in ("http.HandlerFunc", "http.Handler")
            or "." not in fn_txt
            or _is_auth_middleware(fn_txt)
        ):
            inner, _ = _unwrap_net_http_handler(node, src)
            if inner is not None and inner is not node:
                return _wrapped_param(inner, src, aliases)
        return None
    if node.type != "func_literal" or (body := node.child_by_field_name("body")) is None:
        return None
    found: set[int] = set()
    stack = [body]
    while stack:
        cur = stack.pop()
        if cur.type == "call_expression":
            fn = cur.child_by_field_name("function")
            if (
                fn is not None
                and fn.type == "identifier"
                and (idx := aliases.get(_get_node_text(fn, src).strip())) is not None
            ):
                found.add(idx)
        stack.extend(cur.named_children)
    return next(iter(found)) if len(found) == 1 else None


def _struct_field_names(struct_node: Node | None, src: bytes) -> list[str]:
    """Return ordered field names declared in a Go ``struct_type`` node."""
    if struct_node is None or struct_node.type != "struct_type":
        return []
    fdl = next((c for c in struct_node.named_children if c.type == "field_declaration_list"), None)
    if fdl is None:
        return []
    names: list[str] = []
    for fdecl in fdl.named_children:
        if fdecl.type != "field_declaration":
            continue
        fids = [c for c in fdecl.named_children if c.type == "field_identifier"]
        for fid in fids:
            nm = _get_node_text(fid, src).strip()
            if nm:
                names.append(nm)
    return names


def _unwrap_literal_elem(node: Node | None) -> Node | None:
    if node is not None and node.type == "literal_element" and node.named_children:
        return node.named_children[0]
    return node


def _parse_struct_literal(
    node: Node | None, src: bytes, field_order: list[str]
) -> dict[str, Node] | Node | None:
    """Parse a struct ``composite_literal`` or ``literal_value`` into ``{field: expr}``."""
    if node is None:
        return None
    target = node
    if target.type == "unary_expression":
        op = target.child_by_field_name("operator")
        if op is not None and op.text == b"&":
            target = target.child_by_field_name("operand")
    if target is None:
        return node
    val_node = (
        target.child_by_field_name("body")
        if target.type == "composite_literal"
        else (target if target.type == "literal_value" else None)
    )
    if val_node is None or val_node.type != "literal_value":
        return node
    fields: dict[str, Node] = {}
    pos = 0
    for elem in val_node.named_children:
        if elem.type == "keyed_element":
            ch = elem.named_children
            if len(ch) >= 2:
                k_node = _unwrap_literal_elem(ch[0])
                v_node = _unwrap_literal_elem(ch[1])
                if k_node is not None and v_node is not None:
                    fields[_get_node_text(k_node, src).strip()] = v_node
        elif elem.type == "literal_element":
            v_node = _unwrap_literal_elem(elem)
            if v_node is not None and pos < len(field_order):
                fields[field_order[pos]] = v_node
            pos += 1
    return fields if fields else node


def _dispatch_elem_fields(
    type_node: Node | None, src: bytes, struct_fields_by_type: dict[str, list[str]]
) -> list[str]:
    """Return ordered field names for a dispatch-table element or map-value type."""
    base = type_node
    while base is not None and base.type == "pointer_type" and base.named_children:
        base = base.named_children[0]
    if base is not None and base.type == "struct_type":
        return _struct_field_names(base, src)
    return struct_fields_by_type.get(_unwrap_type_name(type_node, src), [])


def _parse_dispatch_table(
    node: Node | None, src: bytes, struct_fields_by_type: dict[str, list[str]]
) -> tuple[str, list[tuple[Node | None, dict[str, Node] | Node]]] | None:
    """Parse a literal map or slice/array composite literal for ``for ... range`` dispatch."""
    if node is None or node.type != "composite_literal":
        return None
    tnode = node.child_by_field_name("type")
    body = node.child_by_field_name("body")
    if tnode is None or body is None or body.type != "literal_value":
        return None
    if tnode.type == "map_type":
        elem_fields = _dispatch_elem_fields(
            tnode.child_by_field_name("value"), src, struct_fields_by_type
        )
        entries: list[tuple[Node | None, dict[str, Node] | Node]] = []
        for elem in body.named_children:
            if elem.type != "keyed_element" or len(elem.named_children) < 2:
                continue
            k_node = _unwrap_literal_elem(elem.named_children[0])
            v_raw = _unwrap_literal_elem(elem.named_children[1])
            v_item = _parse_struct_literal(v_raw, src, elem_fields)
            if k_node is not None and v_item is not None:
                entries.append((k_node, v_item))
        return ("map", entries) if entries else None
    if tnode.type in ("slice_type", "array_type"):
        elem_fields = _dispatch_elem_fields(
            tnode.child_by_field_name("element"), src, struct_fields_by_type
        )
        entries = []
        for elem in body.named_children:
            if elem.type == "literal_element":
                v_raw = _unwrap_literal_elem(elem)
            elif elem.type == "keyed_element" and len(elem.named_children) >= 2:
                v_raw = _unwrap_literal_elem(elem.named_children[1])
            else:
                continue
            v_item = _parse_struct_literal(v_raw, src, elem_fields)
            if v_item is not None:
                entries.append((None, v_item))
        return ("slice", entries) if entries else None
    return None


def _is_env_call(node: Node | None, src: bytes, raw_imports: dict[str, str]) -> bool:
    """Return True for ``os.Getenv`` / ``os.LookupEnv`` call expressions."""
    if node is None or node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    if fn is None or fn.type != "selector_expression":
        return False
    op = fn.child_by_field_name("operand")
    fld = fn.child_by_field_name("field")
    if op is None or fld is None:
        return False
    pkg_local = _get_node_text(op, src).strip()
    fn_name = _get_node_text(fld, src).strip()
    return fn_name in ("Getenv", "LookupEnv") and (
        raw_imports.get(pkg_local) == "os" or pkg_local == "os"
    )


def _is_explicit_dynamic_path(
    node: Node | None,
    src: bytes,
    raw_imports: dict[str, str],
    env_vars: AbstractSet[str] | None = None,
) -> bool:
    """Return True only when an unresolved path comes from an explicit env lookup."""
    if node is None:
        return False
    if node.type == "parenthesized_expression" and node.named_children:
        return _is_explicit_dynamic_path(node.named_children[0], src, raw_imports, env_vars)
    if _is_env_call(node, src, raw_imports):
        return True
    if node.type == "identifier" and env_vars:
        return _get_node_text(node, src).strip() in env_vars
    return False


def _subst_tmpl(
    tmpl: tuple[str | int, ...], ca: list[Node], ev: Any
) -> tuple[str | int, ...] | None:
    out: list[str | int] = []
    for part in tmpl:
        if isinstance(part, int):
            if part >= len(ca) or (s := ev(ca[part])) is None:
                return None
            out.extend(s)
        else:
            out.append(part)
    return tuple(out)


def _extract_bool_cond(
    cnode: Node | None, src: bytes, bp: dict[str, int]
) -> tuple[int, bool] | None:
    if cnode is None:
        return None
    want = True
    if cnode.type == "unary_expression":
        op = cnode.child_by_field_name("operator")
        if op is None or _get_node_text(op, src).strip() != "!":
            return None
        cnode, want = cnode.child_by_field_name("operand"), False
    if (
        cnode is not None
        and cnode.type == "identifier"
        and (nm := _get_node_text(cnode, src).strip()) in bp
    ):
        return (bp[nm], want)
    return None


def _tmpl_has_param(tmpl: tuple[str | int, ...]) -> bool:
    return any(isinstance(p, int) for p in tmpl)


def _render_tmpl(tmpl: tuple[str | int, ...], subs: dict[int, str]) -> str:
    return "".join(subs[p] if isinstance(p, int) else p for p in tmpl)


class GoPlugin(LanguagePlugin):
    """Two-tier language plugin for Go (Tier 1: scip-go, Tier 2: tree-sitter-go)."""

    def __init__(self) -> None:
        self.language = _GO_LANGUAGE
        self._parser_local = threading.local()

    @property
    def parser(self) -> Parser:
        p = getattr(self._parser_local, "parser", None)
        if p is None:
            p = Parser(self.language)
            self._parser_local.parser = p
        return p

    @property
    def name(self) -> str:
        return "go"

    def partial_reindex_paths(
        self, path_by_rel: dict[str, Path], changed_rels: list[str]
    ) -> list[str]:
        """Widen partial Tier-2 to same-package siblings and reverse-importing Go files."""
        if not changed_rels or not path_by_rel:
            return changed_rels

        sample_rel, sample_path = next(iter(path_by_rel.items()))
        mod_path = ""
        mod_dir = "."
        for cur, rel_dir in zip(
            sample_path.parents, PurePosixPath(sample_rel).parents, strict=False
        ):
            gomod = cur / "go.mod"
            if gomod.is_file():
                mod_path = _parse_go_mod_module(gomod)
                mod_dir = rel_dir.as_posix()
                break

        def _import_to_dir(raw: str) -> str:
            if not mod_path:
                return ""
            if raw == mod_path:
                return mod_dir
            if raw.startswith(f"{mod_path}/"):
                return (PurePosixPath(mod_dir) / raw[len(mod_path) + 1 :]).as_posix()
            return ""

        def _dir_to_import(d: str) -> str:
            if not mod_path:
                return ""
            if d == mod_dir:
                return mod_path
            if mod_dir == ".":
                return f"{mod_path}/{d}"
            if d.startswith(f"{mod_dir}/"):
                return f"{mod_path}/{d[len(mod_dir) + 1 :]}"
            return ""

        changed_dirs: set[str] = set()
        exported_dirs: set[str] = set()
        for rel in changed_rels:
            pkg_dir = PurePosixPath(rel).parent.as_posix()
            changed_dirs.add(pkg_dir)
            p = path_by_rel.get(rel)
            if p is None:
                exported_dirs.add(pkg_dir)
                continue
            try:
                data = p.read_bytes()
            except OSError:
                exported_dirs.add(pkg_dir)
                continue
            if self._go_file_has_cross_file_surface(data):
                exported_dirs.add(pkg_dir)

        widened = set(changed_rels)
        exported_tokens = {
            tok.encode("utf-8")
            for d in exported_dirs
            for tok in (_dir_to_import(d), d if d != "." else "")
            if tok
        }

        for other_rel, other_path in path_by_rel.items():
            if other_rel in widened:
                continue
            other_dir = PurePosixPath(other_rel).parent.as_posix()
            if other_dir in changed_dirs:
                widened.add(other_rel)
                continue
            if not exported_dirs:
                continue
            try:
                data = other_path.read_bytes()
            except OSError:
                continue
            if b"import" not in data:
                continue
            if not any(tok in data for tok in exported_tokens):
                continue
            root = self.parser.parse(data).root_node
            for child in root.named_children:
                if child.type != "import_declaration":
                    continue
                for _spec, raw_path, _alias in self._collect_import_bindings(child, data, {}, {}):
                    imp_dir = _import_to_dir(raw_path)
                    if imp_dir and imp_dir in exported_dirs:
                        widened.add(other_rel)
                        break
                    if any(
                        d != "." and (raw_path == d or raw_path.endswith(f"/{d}"))
                        for d in exported_dirs
                    ):
                        widened.add(other_rel)
                        break
                if other_rel in widened:
                    break

        return sorted(widened)

    def _go_file_has_cross_file_surface(self, data: bytes) -> bool:
        """Return True if a Go file defines exported symbols or router/mount wrappers."""
        if b".Mount(" in data:
            return True
        root = self.parser.parse(data).root_node
        has_pb = False
        raw_imps: dict[str, str] = {}
        for child in root.named_children:
            if child.type == "import_declaration":
                for _, rp, alias in self._collect_import_bindings(child, data, {}, {}):
                    if _has_pocketbase_import((rp,)):
                        has_pb = True
                    if alias not in (".", "_") and (loc := alias or _default_pkg_ident(rp)):
                        raw_imps[loc] = rp
            elif child.type in ("function_declaration", "method_declaration"):
                name_node = child.child_by_field_name("name")
                if name_node is not None:
                    name = _get_node_text(name_node, data).strip()
                    if name[:1].isupper():
                        return True
                res_node = child.child_by_field_name("result")
                if res_node is not None and _is_router_type(
                    _get_node_text(res_node, data),
                    has_pocketbase=has_pb,
                    raw_imports=raw_imps,
                ):
                    return True
            elif child.type == "type_declaration":
                for spec in child.named_children:
                    if spec.type == "type_spec":
                        name_node = spec.child_by_field_name("name")
                        if (
                            name_node is not None
                            and _get_node_text(name_node, data).strip()[:1].isupper()
                        ):
                            return True
            elif child.type in ("const_declaration", "var_declaration"):
                for spec in child.named_children:
                    for sub in spec.named_children:
                        if (
                            sub.type == "identifier"
                            and _get_node_text(sub, data).strip()[:1].isupper()
                        ):
                            return True
        return False

    def detect(
        self,
        repo: Path,
        chunk_files: int = DEFAULT_CHUNK_FILES,
        *,
        include_tests: bool = False,
    ) -> list[IndexUnit]:
        """Discover Go module units per ``go.mod`` (and any standalone root ``*.go`` files)."""
        del chunk_files
        repo_path = repo.resolve()
        files = get_repo_files(repo_path, include_tests=include_tests)
        all_go_files = [
            repo_path / f for f in files if f.endswith(".go") and "vendor" not in Path(f).parts
        ]
        if not all_go_files:
            return []

        go_mods: list[Path] = []
        for rel in files:
            parts = Path(rel).parts
            if (
                os.path.basename(rel) == "go.mod"
                and "vendor" not in parts
                and not any(excluded in parts for excluded in EXCLUDED_DIR_NAMES)
            ):
                go_mods.append(repo_path / rel)

        go_mods.sort(key=lambda p: (-len(p.parts), p.as_posix()))
        go_mod_paths = {
            gomod.relative_to(repo_path).as_posix(): _parse_go_mod_module(gomod)
            for gomod in go_mods
        }
        module_roots = [
            [PurePosixPath(rel).parent.as_posix(), mod_path]
            for rel, mod_path in go_mod_paths.items()
        ]

        assigned: set[Path] = set()
        units: list[IndexUnit] = []
        for gomod in go_mods:
            mod_dir = gomod.parent
            rel_dir = mod_dir.relative_to(repo_path).as_posix()
            unit_key = rel_dir if rel_dir != "." else "root"
            mod_path = go_mod_paths[gomod.relative_to(repo_path).as_posix()]
            unit_name = mod_path or unit_key
            unit_id = f"go:{unit_key}"

            unit_files = [
                f for f in all_go_files if f not in assigned and f.is_relative_to(mod_dir)
            ]
            if unit_files:
                assigned.update(unit_files)
                meta: dict[str, Any] = {
                    "go_mod": gomod.relative_to(repo_path).as_posix(),
                    "module_roots": module_roots,
                }
                if mod_path:
                    meta["module_path"] = mod_path
                units.append(
                    IndexUnit(
                        unit_id=unit_id,
                        name=unit_name,
                        language="go",
                        root_dir=repo_path,
                        files=sorted(unit_files),
                        metadata=meta,
                    )
                )

        remaining = [f for f in all_go_files if f not in assigned]
        if remaining:
            units.append(
                IndexUnit(
                    unit_id="go:root",
                    name="root",
                    language="go",
                    root_dir=repo_path,
                    files=sorted(remaining),
                    metadata={"module_roots": module_roots, "no_manifest": True},
                )
            )

        return sorted(units, key=lambda u: u.unit_id)

    def extract_definitions(
        self, unit: IndexUnit
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Extract Go file and symbol definitions using tree-sitter-go."""
        repo_root = unit.root_dir.resolve()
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

            sha256 = hashlib.sha256(source_bytes).hexdigest()
            line_count = len(source_bytes.splitlines())
            tree, error_line = parse_with_error_line(self.parser, source_bytes)
            root = tree.root_node
            module_name = _module_for_go_file(
                repo_root, rel_path, source_bytes, unit, tree_root=root
            )
            columns = LineColumns(source_bytes)

            file_rec: dict[str, Any] = {
                "path": rel_path,
                "language": "go",
                "sha256": sha256,
                "line_count": line_count,
                "module": module_name,
                "tier": IndexingTier.TIER2.value,
                "fallback_reason": "tool_unavailable",
                "ecosystem": ecosystem_for_language("go"),
            }
            if error_line is not None:
                file_rec["syntax_error_line"] = error_line
            file_records.append(file_rec)

            self._extract_file_symbols(
                root, source_bytes, rel_path, module_name, columns, symbol_records
            )

        return file_records, symbol_records

    def _extract_file_symbols(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        columns: LineColumns,
        symbol_records: list[dict[str, Any]],
    ) -> None:
        for child in root.named_children:
            if child.type == "function_declaration":
                name_node = child.child_by_field_name("name")
                if name_node is None:
                    continue
                name = _get_node_text(name_node, source_bytes).strip()
                if not name:
                    continue
                fqname = f"{module_name}.{name}" if module_name else name
                body_sha = hashlib.sha256(
                    _get_node_text(child, source_bytes).encode("utf-8")
                ).hexdigest()
                symbol_records.append(
                    {
                        "fqname": fqname,
                        "name": name,
                        "kind": "function",
                        "file_path": rel_path,
                        "start_line": child.start_point[0] + 1,
                        "end_line": child.end_point[0] + 1,
                        "body_sha256": body_sha,
                        "visibility": _visibility_for_go_name(name),
                        "decorators_json": "[]",
                        **definition_extras("go", child, source_bytes, columns),
                    }
                )
            elif child.type == "method_declaration":
                name_node = child.child_by_field_name("name")
                if name_node is None:
                    continue
                name = _get_node_text(name_node, source_bytes).strip()
                recv_type = _receiver_type_name(child, source_bytes)
                if not name:
                    continue
                parts = [p for p in (module_name, recv_type, name) if p]
                fqname = ".".join(parts)
                body_sha = hashlib.sha256(
                    _get_node_text(child, source_bytes).encode("utf-8")
                ).hexdigest()
                symbol_records.append(
                    {
                        "fqname": fqname,
                        "name": name,
                        "kind": "method",
                        "file_path": rel_path,
                        "start_line": child.start_point[0] + 1,
                        "end_line": child.end_point[0] + 1,
                        "body_sha256": body_sha,
                        "visibility": _visibility_for_go_name(name),
                        "decorators_json": "[]",
                        **definition_extras("go", child, source_bytes, columns),
                    }
                )
            elif child.type == "type_declaration":
                for spec in child.named_children:
                    if spec.type not in ("type_spec", "type_alias"):
                        continue
                    name_node = spec.child_by_field_name("name")
                    if name_node is None:
                        continue
                    tname = _get_node_text(name_node, source_bytes).strip()
                    if not tname:
                        continue
                    type_node = spec.child_by_field_name("type")
                    kind = (
                        "interface"
                        if type_node is not None and type_node.type == "interface_type"
                        else "class"
                    )
                    tfq = f"{module_name}.{tname}" if module_name else tname
                    body_sha = hashlib.sha256(
                        _get_node_text(spec, source_bytes).encode("utf-8")
                    ).hexdigest()
                    extras = definition_extras("go", spec, source_bytes, columns)
                    if (
                        extras["docstring"] is None
                        and len(
                            [
                                c
                                for c in child.named_children
                                if c.type in ("type_spec", "type_alias")
                            ]
                        )
                        == 1
                    ):
                        extras["docstring"] = definition_extras("go", child, source_bytes, columns)[
                            "docstring"
                        ]
                    symbol_records.append(
                        {
                            "fqname": tfq,
                            "name": tname,
                            "kind": kind,
                            "file_path": rel_path,
                            "start_line": spec.start_point[0] + 1,
                            "end_line": spec.end_point[0] + 1,
                            "body_sha256": body_sha,
                            "visibility": _visibility_for_go_name(tname),
                            "decorators_json": "[]",
                            **extras,
                        }
                    )
                    if kind == "interface" and type_node is not None:
                        for elem in type_node.named_children:
                            if elem.type != "method_elem":
                                continue
                            mname_node = elem.child_by_field_name("name")
                            if mname_node is None:
                                continue
                            mname = _get_node_text(mname_node, source_bytes).strip()
                            if not mname:
                                continue
                            mfq = f"{tfq}.{mname}"
                            m_sha = hashlib.sha256(
                                _get_node_text(elem, source_bytes).encode("utf-8")
                            ).hexdigest()
                            symbol_records.append(
                                {
                                    "fqname": mfq,
                                    "name": mname,
                                    "kind": "method",
                                    "file_path": rel_path,
                                    "start_line": elem.start_point[0] + 1,
                                    "end_line": elem.end_point[0] + 1,
                                    "body_sha256": m_sha,
                                    "visibility": _visibility_for_go_name(mname),
                                    "decorators_json": "[]",
                                    **definition_extras("go", elem, source_bytes, columns),
                                }
                            )

    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        """Attempt precise Tier 1 indexing via ``scip-go`` (offline via GOPROXY=off)."""
        from arch_indexer.plugins.scip import ingest_scip, scip_output_path

        if unit.metadata.get("no_manifest"):
            return FallbackSignal(
                reason="no_manifest",
                message=f"No go.mod manifest for unit {unit.unit_id}; using Tier 2",
            )

        cache_dir = get_cache_dir(limits.get("cache_dir"))
        go_runtime = check_host_runtimes(unit.root_dir).get("go")
        if go_runtime is None or not go_runtime.available:
            msg = go_runtime.message if go_runtime else "go executable not found in PATH"
            return FallbackSignal(
                reason="tool_unavailable", message=f"Go runtime unavailable: {msg}"
            )

        tool_status = check_tool_status("scip-go", cache_dir=cache_dir)
        if not tool_status.installed or not tool_status.install_path:
            return FallbackSignal(
                reason="tool_unavailable",
                message="scip-go binary is not installed in the cache",
            )

        go_mod_rel = unit.metadata.get("go_mod")
        work_dir = (unit.root_dir / go_mod_rel).parent if go_mod_rel else unit.root_dir
        if not (work_dir / "go.mod").is_file():
            return FallbackSignal(
                reason="build_failure",
                message=f"No go.mod found in {work_dir} for scip-go",
            )

        scip_file = scip_output_path(limits.get("scip_tmp_dir"), unit, cache_dir)
        scip_file.unlink(missing_ok=True)
        timeout = limits.get("unit_timeout_sec", DEFAULT_UNIT_TIMEOUT_SEC)

        cmd = [
            str(tool_status.install_path),
            "index",
            "--module-root",
            ".",
            "--output",
            str(scip_file),
            "--quiet",
        ]
        if not limits.get("include_tests"):
            cmd.append("--skip-tests")

        env = dict(os.environ)
        env["GOPROXY"] = "off"
        env["GOSUMDB"] = "off"

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(
                reason="timeout",
                message=f"scip-go timed out after {timeout}s in {work_dir}",
            )
        except OSError as exc:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="build_failure", message=f"Failed to run scip-go: {exc}")

        if proc.returncode != 0 or not scip_file.is_file() or scip_file.stat().st_size == 0:
            scip_file.unlink(missing_ok=True)
            output = (proc.stderr or "") + "\n" + (proc.stdout or "")
            return FallbackSignal(
                reason="build_failure",
                message=output.strip() or f"scip-go exited with code {proc.returncode}",
            )

        tier2_result = self.index_unit_tier2(
            unit,
            symbol_context=symbol_context,
            definitions=definitions,
            include_tests=bool(limits.get("include_tests")),
        )
        try:
            return ingest_scip(
                scip_file,
                unit,
                work_dir=work_dir,
                tier2_result=tier2_result,
                symbol_context=symbol_context,
            )
        except Exception as exc:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="build_failure", message=f"SCIP ingest failed: {exc}")

    def _build_internal_import_map(
        self,
        unit: IndexUnit,
        file_records: list[dict[str, Any]],
        symbol_context: dict[str, Any] | None,
    ) -> dict[str, str]:
        """Map Go import paths belonging to this repo to internal stored module names."""
        import_map: dict[str, str] = {}
        mod_roots: dict[str, str] = {}
        for mod_dir, mod_path in unit.metadata.get("module_roots") or ():
            mod_roots[str(mod_dir)] = str(mod_path)
        if not mod_roots and unit.metadata.get("go_mod"):
            mod_dir = PurePosixPath(str(unit.metadata["go_mod"])).parent.as_posix()
            mod_roots[mod_dir] = str(unit.metadata.get("module_path") or "")

        all_go_files = list(file_records)
        if symbol_context:
            all_go_files.extend(symbol_context.get("file_records", {}).get("go", ()))

        dir_to_module: dict[str, str] = {}
        for f in all_go_files:
            parent = PurePosixPath(f["path"]).parent.as_posix()
            dir_to_module[parent] = f["module"]

        # A package directory belongs to the deepest enclosing go.mod; a parent module
        # must not claim import paths for packages owned by a nested module.
        deepest_first = sorted(mod_roots, key=lambda d: -len(PurePosixPath(d).parts))
        for file_dir, mod_name in dir_to_module.items():
            owner = next(
                (
                    mod_dir
                    for mod_dir in deepest_first
                    if mod_dir == "." or file_dir == mod_dir or file_dir.startswith(f"{mod_dir}/")
                ),
                None,
            )
            if owner is None:
                continue
            mod_path = mod_roots[owner]
            if not mod_path:
                continue
            if owner == ".":
                import_map[mod_path if file_dir == "." else f"{mod_path}/{file_dir}"] = mod_name
            elif file_dir == owner:
                import_map[mod_path] = mod_name
            else:
                import_map[f"{mod_path}/{file_dir[len(owner) + 1 :]}"] = mod_name

        return import_map

    def index_unit_tier2(
        self,
        unit: IndexUnit,
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
        *,
        include_tests: bool = False,
    ) -> IndexResult:
        """Fallback Tier 2 tree-sitter indexing for Go."""
        repo_root = unit.root_dir.resolve()
        if definitions is not None:
            file_records, symbol_records = definitions
        else:
            file_records, symbol_records = self.extract_definitions(unit)

        known_fqnames: set[str] = set()
        known_names: dict[str, str] = {}
        if symbol_context:
            known_fqnames.update(symbol_context.get("fqnames", {}).get("go", ()))
            known_names.update(symbol_context.get("names", {}).get("go", {}))
        else:
            known_fqnames.update(s["fqname"] for s in symbol_records)
            known_names.update(build_name_table(symbol_records, file_records))

        non_callable_fqnames = frozenset(
            s["fqname"] for s in symbol_records if s["kind"] not in ("function", "method")
        )
        internal_import_map = self._build_internal_import_map(unit, file_records, symbol_context)

        # Index struct field types per package module so `s.db.Query(...)` resolves across files.
        struct_fields: dict[tuple[str, str], str] = {}
        struct_embeds: dict[str, list[str]] = {}
        embeds_relations: list[dict[str, Any]] = []
        parsed_files: list[tuple[str, bytes, Node, str]] = []
        for full_path in unit.files:
            try:
                rel_path = full_path.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = str(full_path)
            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue
            tree = self.parser.parse(source_bytes)
            root = tree.root_node
            module_name = _module_for_go_file(
                repo_root, rel_path, source_bytes, unit, tree_root=root
            )
            parsed_files.append((rel_path, source_bytes, root, module_name))

        extra_context_files = self._collect_context_parsed_files(
            unit, repo_root, parsed_files, file_records, internal_import_map, symbol_context
        )
        context_parsed_files = parsed_files + extra_context_files
        parsed_rels = {rel for rel, _, _, _ in parsed_files}
        for rel, source_bytes, root, module_name in context_parsed_files:
            self._collect_struct_fields(
                root,
                source_bytes,
                rel,
                module_name,
                internal_import_map,
                struct_fields,
                struct_embeds,
                embeds_relations if rel in parsed_rels else None,
            )
        implements_relations = self._infer_interface_implements(
            context_parsed_files,
            struct_embeds,
            include_tests=include_tests,
            target_rels=parsed_rels,
        )
        pkg_consts = self._collect_pkg_consts(
            context_parsed_files, internal_import_map, include_tests
        )
        own_guards = self._collect_own_guards(context_parsed_files, internal_import_map)
        mount_graph, ret_types, fresh_roots, fresh_root_factories = self._collect_chi_mounts(
            context_parsed_files,
            internal_import_map,
            pkg_consts,
            include_tests,
            struct_fields=struct_fields,
            struct_embeds=struct_embeds,
            own_guards=own_guards,
        )
        route_helpers = self._collect_route_helpers(
            context_parsed_files, internal_import_map, pkg_consts, include_tests
        )
        dispatch_routers = self._collect_dispatch_routers(
            context_parsed_files, internal_import_map, include_tests
        )

        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        entrypoints: list[dict[str, Any]] = []
        facts: list[dict[str, Any]] = []
        helper_handlers: dict[tuple[str, int, int], tuple[str, str]] = {}
        pending_handlers: list[tuple[dict[str, Any], tuple[str, int, int]]] = []

        for rel_path, source_bytes, root, module_name in parsed_files:
            self._analyze_file(
                root,
                source_bytes,
                rel_path,
                module_name,
                known_fqnames,
                known_names,
                internal_import_map,
                struct_fields,
                references,
                unresolved_refs,
                entrypoints,
                facts,
                include_tests=include_tests,
                pkg_consts=pkg_consts,
                mount_graph=mount_graph,
                ret_types=ret_types,
                struct_embeds=struct_embeds,
                non_callable_fqnames=non_callable_fqnames,
                route_helpers=route_helpers,
                own_guards=own_guards,
                fresh_roots=fresh_roots,
                fresh_root_factories=fresh_root_factories,
                helper_handlers=helper_handlers,
                pending_handlers=pending_handlers,
                dispatch_routers=dispatch_routers,
            )
        if pending_handlers and extra_context_files:
            extra_by_rel = {item[0]: item for item in extra_context_files}
            needed_rels = {
                hk[0]
                for _ep, hk in pending_handlers
                if hk not in helper_handlers and hk[0] in extra_by_rel
            }
            for h_rel in sorted(needed_rels):
                _, source_bytes, root, module_name = extra_by_rel[h_rel]
                self._analyze_file(
                    root,
                    source_bytes,
                    h_rel,
                    module_name,
                    known_fqnames,
                    known_names,
                    internal_import_map,
                    struct_fields,
                    [],
                    [],
                    [],
                    [],
                    include_tests=include_tests,
                    pkg_consts=pkg_consts,
                    mount_graph=mount_graph,
                    ret_types=ret_types,
                    struct_embeds=struct_embeds,
                    non_callable_fqnames=non_callable_fqnames,
                    route_helpers=route_helpers,
                    fresh_roots=fresh_roots,
                    fresh_root_factories=fresh_root_factories,
                    helper_handlers=helper_handlers,
                    pending_handlers=[],
                )
        for ep, hk in pending_handlers:
            if (resolved := helper_handlers.get(hk)) is not None:
                ep["name"] = resolved[0] or ep["route_or_trigger"]
                ep["symbol_fqname"] = resolved[1]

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
            symbol_relations=self._merge_symbol_relations(
                relations_from_inherits_facts(facts), embeds_relations, implements_relations
            ),
        )

    def collect_own_guards_for_unit(self, unit: IndexUnit) -> frozenset[str]:
        """Return proven login-guard fqnames for all non-test Go files in ``unit``."""
        gomod = unit.root_dir / "go.mod"
        mod = _parse_go_mod_module(gomod) if gomod.is_file() else ""
        internal_imps: dict[str, str] = {}
        parsed: list[tuple[str, bytes, Node, str]] = []
        for path in unit.files:
            try:
                rel = path.relative_to(unit.root_dir).as_posix()
            except ValueError:
                rel = path.as_posix()
            if rel.endswith("_test.go") or not path.is_file():
                continue
            src = path.read_bytes()
            root = self.parser.parse(src).root_node
            rel_dir = Path(rel).parent.as_posix()
            pkg_mod = mod if rel_dir == "." else (f"{mod}/{rel_dir}" if mod else rel_dir)
            if pkg_mod:
                internal_imps[pkg_mod] = pkg_mod
            parsed.append((rel, src, root, pkg_mod))
        return self._collect_own_guards(parsed, internal_imps)

    def _collect_own_guards(
        self,
        parsed_files: list[tuple[str, bytes, Node, str]],
        internal_import_map: Mapping[str, str] | None = None,
    ) -> frozenset[str]:
        """Resolved fqnames of middleware functions/methods that surely refuse strangers."""
        from arch_indexer.plugins.go_login_guard import find_gin_guards, find_go_login_guards

        seen: Counter[str] = Counter()
        found: set[str] = set()
        eval_files: list[
            tuple[bytes, str, dict[str, str], dict[str, str], list[tuple[str, str, Node]]]
        ] = []
        has_login_set = False
        for rel, src, root, mod in parsed_files:
            if rel.endswith("_test.go") or is_test_path(rel):
                continue
            if _GO_LOGIN_SET.search(src):
                has_login_set = True
            imports: dict[str, str] = {}
            internal_imps: dict[str, str] = {}
            decls: list[tuple[str, str, Node]] = []
            for top in root.named_children:
                if top.type == "import_declaration":
                    for _spec, path, alias in self._collect_import_bindings(
                        top, src, internal_import_map or {}, internal_imps
                    ):
                        imports[alias or _default_pkg_ident(path)] = path
                elif top.type == "var_declaration":
                    seen.update(
                        f"{mod}.{name}" if mod else name for name in _go_local_names(top, src)
                    )
                elif top.type in ("function_declaration", "method_declaration"):
                    name_node = top.child_by_field_name("name")
                    name = _get_node_text(name_node or top, src).strip()
                    rtype = _receiver_type_name(top, src)
                    fq = ".".join(p for p in (mod, rtype, name) if p)
                    seen[fq] += 1
                    decls.append((fq, name, top))
                    if _go_refuses_strangers(top, src, imports):
                        found.add(fq)
            eval_files.append((src, mod, internal_imps, imports, decls))
        if has_login_set:
            return frozenset()
        ok, fwd = find_gin_guards(eval_files, max_depth=2)
        general_ok = find_go_login_guards(eval_files, max_depth=3)
        return frozenset(fq for fq in (found | ok | fwd | general_ok) if seen[fq] == 1)

    def _collect_dispatch_routers(
        self,
        parsed_files: list[tuple[str, bytes, Node, str]],
        internal_import_map: Mapping[str, str],
        include_tests: bool,
    ) -> dict[str, tuple[str | None, list[tuple[str, str, str, str, str, int, int]]]]:
        """Map dispatcher fqnames to ``(proven_guard_fq_or_none, entries)``."""
        from arch_indexer.plugins.go_login_guard import _param_pairs as _go_param_pairs
        from arch_indexer.plugins.go_login_guard import is_go_dispatcher_guard
        from arch_indexer.plugins.go_login_guard import walk as _walk_nodes

        tables: dict[
            tuple[str, str],
            tuple[
                str, bytes, str, list[tuple[Node | None, dict[str, Node] | Node]], dict[str, str]
            ],
        ] = {}
        eval_files: list[
            tuple[bytes, str, dict[str, str], dict[str, str], list[tuple[str, str, Node]]]
        ] = []
        fn_list: list[tuple[str, str, str, Node, bytes, str, dict[str, str]]] = []
        fn_by_fq: dict[str, tuple[str, str, Node, bytes, str, dict[str, str]]] = {}

        has_login_set = False
        for rel, src, root, mod in parsed_files:
            if not include_tests and (rel.endswith("_test.go") or is_test_path(rel)):
                continue
            if not (rel.endswith("_test.go") or is_test_path(rel)) and _GO_LOGIN_SET.search(src):
                has_login_set = True
            struct_field_order: dict[str, list[str]] = {}
            for top in root.named_children:
                if top.type == "type_declaration":
                    for tspec in top.named_children:
                        if tspec.type != "type_spec":
                            continue
                        tn = tspec.child_by_field_name("name")
                        tv = tspec.child_by_field_name("type")
                        if tn is not None and tv is not None and tv.type == "struct_type":
                            tname = _get_node_text(tn, src).strip()
                            fnames = _struct_field_names(tv, src)
                            if tname and fnames:
                                struct_field_order[tname] = fnames
                                if mod:
                                    struct_field_order[f"{mod}.{tname}"] = fnames
            imports: dict[str, str] = {}
            internal_imps: dict[str, str] = {}
            decls: list[tuple[str, str, Node]] = []
            for top in root.named_children:
                if top.type == "import_declaration":
                    for _spec, path, alias in self._collect_import_bindings(
                        top, src, internal_import_map, internal_imps
                    ):
                        imports[alias or _default_pkg_ident(path)] = path
                elif top.type == "var_declaration":
                    for vspec in top.named_children:
                        if vspec.type != "var_spec":
                            continue
                        vval = vspec.child_by_field_name("value")
                        if vval is None:
                            continue
                        val_nodes = (
                            list(vval.named_children) if vval.type == "expression_list" else [vval]
                        )
                        vnames = [
                            _get_node_text(c, src).strip()
                            for c in vspec.named_children
                            if c.type == "identifier"
                        ]
                        for vname, rnode in zip(vnames, val_nodes, strict=False):
                            if vname and vname != "_":
                                tbl = _parse_dispatch_table(rnode, src, struct_field_order)
                                if tbl is not None:
                                    tables[(mod, vname)] = (
                                        rel,
                                        src,
                                        tbl[0],
                                        tbl[1],
                                        internal_imps,
                                    )
                elif top.type in ("function_declaration", "method_declaration"):
                    name_node = top.child_by_field_name("name")
                    name = _get_node_text(name_node or top, src).strip()
                    rtype = _receiver_type_name(top, src)
                    fq = ".".join(p for p in (mod, rtype, name) if p)
                    decls.append((fq, name, top))
                    fn_list.append((fq, mod, name, top, src, rel, internal_imps))
                    fn_by_fq[fq] = (mod, name, top, src, rel, internal_imps)
            eval_files.append((src, mod, internal_imps, imports, decls))

        if not tables:
            return {}

        # Step 1: find lookup helpers `func getRouting(...)` that range over a table.
        lookup_to_table: dict[tuple[str, str], tuple[str, str]] = {}
        for _fq, mod, name, decl, src, _rel, _imps in fn_list:
            body = decl.child_by_field_name("body")
            if body is None:
                continue
            for n in _walk_nodes(body):
                if n.type != "range_clause":
                    continue
                r_right = n.child_by_field_name("right")
                if r_right is not None and r_right.type == "identifier":
                    tname = _get_node_text(r_right, src).strip()
                    if (mod, tname) in tables:
                        lookup_to_table[(mod, name)] = (mod, tname)
                        break

        # Step 2: find http.HandlerFunc dispatchers using a lookup helper or table range.
        _URL_FIELDS = ("Url", "URL", "Path", "Pattern", "Route", "Endpoint", "Uri", "URI")
        _METHOD_FIELDS = ("Method", "HTTPMethod", "Verb")
        _HANDLER_FIELDS = (
            "execution",
            "Handler",
            "Func",
            "Fn",
            "Action",
            "Callback",
            "Run",
            "Serve",
        )

        def _is_http_handler_sig(decl: Node, src: bytes) -> bool:
            ps = _go_param_pairs(decl.child_by_field_name("parameters"), src)
            return (
                len(ps) == 2
                and ps[0][1] == "http.ResponseWriter"
                and ps[1][1] == "*http.Request"
                and decl.child_by_field_name("result") is None
            )

        out: dict[str, tuple[str | None, list[tuple[str, str, str, str, str, int, int]]]] = {}
        for fq, mod, _name, decl, src, _rel, _imps in fn_list:
            body = decl.child_by_field_name("body")
            if body is None or not _is_http_handler_sig(decl, src):
                continue
            ps = _go_param_pairs(decl.child_by_field_name("parameters"), src)
            w_param = ps[0][0]
            tbl_key: tuple[str, str] | None = None
            route_vars: set[str] = set()
            unrecognised_dispatch = False
            for n in _walk_nodes(body):
                if n.type == "range_clause":
                    r_right = n.child_by_field_name("right")
                    if r_right is not None and r_right.type == "identifier":
                        tname = _get_node_text(r_right, src).strip()
                        if (mod, tname) in tables:
                            tbl_key = (mod, tname)
                            lhs = n.child_by_field_name("left")
                            ids = (
                                [c for c in lhs.named_children if c.type == "identifier"]
                                if lhs is not None and lhs.type == "expression_list"
                                else ([lhs] if lhs is not None and lhs.type == "identifier" else [])
                            )
                            val_name = _get_node_text(ids[1], src).strip() if len(ids) >= 2 else ""
                            if val_name and val_name != "_":
                                route_vars.add(val_name)
                            else:
                                unrecognised_dispatch = True
                elif n.type == "call_expression":
                    fn_txt = re.sub(
                        r"\s+", "", _get_node_text(n.child_by_field_name("function"), src)
                    )
                    if (mod, fn_txt) in lookup_to_table:
                        tbl_key = lookup_to_table[(mod, fn_txt)]
                        p = n.parent
                        added_var = False
                        if p is not None and p.type == "expression_list" and p.parent is not None:
                            lhs = p.parent.child_by_field_name("left")
                            if lhs is not None:
                                ids = [c for c in lhs.named_children if c.type == "identifier"]
                                if ids:
                                    rv = _get_node_text(ids[0], src).strip()
                                    if rv and rv != "_":
                                        route_vars.add(rv)
                                        added_var = True
                        if not added_var:
                            unrecognised_dispatch = True
            if tbl_key is None:
                continue

            tbl_name = tbl_key[1]
            if not unrecognised_dispatch:
                for n in _walk_nodes(body):
                    if n.type == "index_expression":
                        op = n.child_by_field_name("operand")
                        if op is not None and _get_node_text(op, src).strip() == tbl_name:
                            unrecognised_dispatch = True
                            break

            tbl_rel, tbl_src, _tbl_kind, tbl_entries, tbl_imps = tables[tbl_key]
            dispatch_calls: set[str] = set()
            if route_vars and not unrecognised_dispatch:
                for n in _walk_nodes(body):
                    if n.type == "call_expression":
                        fn_txt = re.sub(
                            r"\s+", "", _get_node_text(n.child_by_field_name("function"), src)
                        )
                        head, dot, _rest = fn_txt.partition(".")
                        if dot and head in route_vars:
                            args_node = n.child_by_field_name("arguments")
                            arg_txts = (
                                [
                                    _get_node_text(c, src).strip()
                                    for c in args_node.named_children
                                    if c.type != "comment"
                                ]
                                if args_node is not None
                                else []
                            )
                            if w_param and w_param in arg_txts:
                                dispatch_calls.add(fn_txt)

            guard_fq = (
                fq
                if not has_login_set
                and not unrecognised_dispatch
                and dispatch_calls
                and is_go_dispatcher_guard(eval_files, fq, dispatch_calls, max_depth=3)
                else None
            )
            parsed_entries: list[tuple[str, str, str, str, str, int, int]] = []
            for k_node, v_item in tbl_entries:
                if not isinstance(v_item, dict):
                    continue
                url_str: str | None = (
                    _unquote_go_string(k_node, tbl_src) if k_node is not None else None
                )
                for uf in _URL_FIELDS:
                    if uf in v_item:
                        url_str = _unquote_go_string(v_item[uf], tbl_src)
                        if url_str:
                            break
                if not url_str:
                    for val_n in v_item.values():
                        cand = _unquote_go_string(val_n, tbl_src)
                        if cand and cand.startswith("/"):
                            url_str = cand
                            break
                if not url_str:
                    continue
                method_str = "ANY"
                for mf in _METHOD_FIELDS:
                    if mf in v_item:
                        ms = _unquote_go_string(v_item[mf], tbl_src)
                        if ms and ms.upper() in _HTTP_METHOD_VALUES:
                            method_str = ms.upper()
                            break
                h_name = ""
                h_fq = ""
                entry_line = 1
                entry_col = 1
                for hf in _HANDLER_FIELDS:
                    if hf in v_item:
                        hn = v_item[hf]
                        h_txt = re.sub(r"\s+", "", _get_node_text(hn, tbl_src))
                        if h_txt:
                            h_name = h_txt.rsplit(".", 1)[-1]
                            head, dot, rest = h_txt.partition(".")
                            if dot and head in tbl_imps:
                                h_fq = f"{tbl_imps[head]}.{rest}"
                            elif not dot and tbl_key[0]:
                                h_fq = f"{tbl_key[0]}.{h_txt}"
                            else:
                                h_fq = h_txt
                            entry_line = hn.start_point[0] + 1
                            entry_col = hn.start_point[1] + 1
                            break
                if entry_line == 1 and v_item:
                    first_n = next(iter(v_item.values()))
                    entry_line = first_n.start_point[0] + 1
                    entry_col = first_n.start_point[1] + 1
                parsed_entries.append(
                    (url_str, method_str, h_name, h_fq, tbl_rel, entry_line, entry_col)
                )
            if parsed_entries:
                out[fq] = (guard_fq, parsed_entries)

        # Step 3: 1-hop forwarders `func processApi(w, r) { api.Process(w, r) }`
        for fq, mod, _name, decl, src, _rel, internal_imps in fn_list:
            if fq in out or not _is_http_handler_sig(decl, src):
                continue
            body = decl.child_by_field_name("body")
            if body is None:
                continue
            stmts = [c for c in body.named_children if c.type != "comment"]
            if len(stmts) != 1 or stmts[0].type != "expression_statement":
                continue
            exprs = [c for c in stmts[0].named_children if c.type != "comment"]
            if len(exprs) != 1 or exprs[0].type != "call_expression":
                continue
            fn_txt = re.sub(
                r"\s+", "", _get_node_text(exprs[0].child_by_field_name("function"), src)
            )
            head, dot, rest = fn_txt.partition(".")
            if dot and head in internal_imps:
                target_fq = f"{internal_imps[head]}.{rest}"
            elif not dot:
                target_fq = f"{mod}.{fn_txt}" if mod else fn_txt
            else:
                target_fq = ""
            if target_fq in out:
                out[fq] = out[target_fq]
        return out

    def _collect_context_parsed_files(
        self,
        unit: IndexUnit,
        repo_root: Path,
        parsed_files: list[tuple[str, bytes, Node, str]],
        file_records: list[dict[str, Any]],
        internal_import_map: dict[str, str],
        symbol_context: dict[str, Any] | None,
    ) -> list[tuple[str, bytes, Node, str]]:
        """Parse imported and same-package sibling Go files for partial Tier-2 context."""
        if not symbol_context:
            return []
        full_unit_files = symbol_context.get("unit_files", {}).get(unit.unit_id)
        if not full_unit_files:
            return []

        target_rels = {rel for rel, _, _, _ in parsed_files}
        full_by_rel: dict[str, Path] = {}
        dir_to_rels: dict[str, list[str]] = {}
        for full_path in full_unit_files:
            try:
                rel_path = full_path.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = str(full_path)
            if rel_path in target_rels:
                continue
            full_by_rel[rel_path] = full_path
            dir_to_rels.setdefault(PurePosixPath(rel_path).parent.as_posix(), []).append(rel_path)

        if not full_by_rel:
            return []

        mod_to_rels: dict[str, list[str]] = {}
        all_go_records = list(file_records) + list(
            symbol_context.get("file_records", {}).get("go", ())
        )
        for rec in all_go_records:
            r_path = rec.get("path")
            r_mod = rec.get("module")
            if r_path in full_by_rel and r_mod:
                mod_to_rels.setdefault(r_mod, []).append(r_path)

        visited = set(target_rels)
        extra: list[tuple[str, bytes, Node, str]] = []
        queue: list[tuple[str, bytes, Node, str]] = list(parsed_files)

        def _enqueue_rel(rel: str) -> None:
            if rel in visited or rel not in full_by_rel:
                return
            visited.add(rel)
            try:
                src = full_by_rel[rel].read_bytes()
            except OSError:
                return
            root = self.parser.parse(src).root_node
            mod = _module_for_go_file(repo_root, rel, src, unit, tree_root=root)
            item = (rel, src, root, mod)
            extra.append(item)
            queue.append(item)

        target_dirs = {PurePosixPath(rel).parent.as_posix() for rel in target_rels}
        for d in target_dirs:
            for rel in dir_to_rels.get(d, ()):
                _enqueue_rel(rel)

        # Also include any unit file that mounts a router, as fn_mounts flows from caller -> callee.
        for rel, full_path in full_by_rel.items():
            if rel in visited:
                continue
            try:
                src = full_path.read_bytes()
            except OSError:
                continue
            if b".Mount(" in src:
                _enqueue_rel(rel)

        idx = 0
        while idx < len(queue):
            _rel, src, root, _mod = queue[idx]
            idx += 1
            for child in root.named_children:
                if child.type != "import_declaration":
                    continue
                for _spec, raw_path, _alias in self._collect_import_bindings(
                    child, src, internal_import_map, {}
                ):
                    target_mod = internal_import_map.get(raw_path)
                    if not target_mod:
                        continue
                    for imp_rel in mod_to_rels.get(target_mod, ()):
                        _enqueue_rel(imp_rel)

        return extra

    @staticmethod
    def _merge_symbol_relations(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
        merged: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        for group in groups:
            for rel in group:
                key = (rel["source_fqname"], rel["kind"], rel["target_fqname"])
                if key not in seen:
                    seen.add(key)
                    merged.append(rel)
        return merged

    def _collect_struct_fields(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        internal_import_map: dict[str, str],
        struct_fields: dict[tuple[str, str], str],
        struct_embeds: dict[str, list[str]],
        embeds_relations: list[dict[str, Any]] | None,
    ) -> None:
        local_imports: dict[str, str] = {}
        for child in root.named_children:
            if child.type == "import_declaration":
                self._collect_import_bindings(
                    child, source_bytes, internal_import_map, local_imports
                )
            elif child.type == "type_declaration":
                for spec in child.named_children:
                    if spec.type != "type_spec":
                        continue
                    tname_node = spec.child_by_field_name("name")
                    type_node = spec.child_by_field_name("type")
                    if tname_node is None or type_node is None or type_node.type != "struct_type":
                        continue
                    sname = _get_node_text(tname_node, source_bytes).strip()
                    struct_fq = f"{module_name}.{sname}" if module_name else sname
                    struct_embeds.setdefault(struct_fq, [])
                    flist = next(
                        (c for c in type_node.named_children if c.type == "field_declaration_list"),
                        None,
                    )
                    if flist is None:
                        continue
                    for fdecl in flist.named_children:
                        if fdecl.type != "field_declaration":
                            continue
                        ftype = _unwrap_type_name(fdecl.child_by_field_name("type"), source_bytes)
                        if not ftype:
                            continue
                        resolved = self._resolve_type_fqname(ftype, module_name, local_imports)
                        field_ids = [
                            sub for sub in fdecl.named_children if sub.type == "field_identifier"
                        ]
                        if field_ids:
                            for sub in field_ids:
                                fname = _get_node_text(sub, source_bytes).strip()
                                if fname and resolved:
                                    struct_fields[(struct_fq, fname)] = resolved
                        elif resolved:
                            embeds = struct_embeds.setdefault(struct_fq, [])
                            if resolved not in embeds:
                                embeds.append(resolved)
                            simple = ftype.rsplit(".", 1)[-1]
                            if simple and (struct_fq, simple) not in struct_fields:
                                struct_fields[(struct_fq, simple)] = resolved
                            if embeds_relations is not None:
                                embeds_relations.append(
                                    {
                                        "source_fqname": struct_fq,
                                        "target_fqname": resolved,
                                        "kind": "embeds",
                                        "file_path": rel_path,
                                        "line": fdecl.start_point[0] + 1,
                                        "tier": "tree-sitter",
                                    }
                                )

    def _infer_interface_implements(
        self,
        parsed_files: list[tuple[str, bytes, Node, str]],
        struct_embeds: dict[str, list[str]],
        *,
        include_tests: bool,
        target_rels: set[str],
    ) -> list[dict[str, Any]]:
        """Infer structural Go ``implements`` relations with mock-file exclusion."""
        iface_methods: dict[str, set[str]] = {}
        direct_methods: dict[str, set[str]] = {}
        candidate_structs: dict[str, tuple[str, int]] = {}

        for rel_path, src, root, mod in parsed_files:
            if not include_tests and is_test_path(rel_path):
                continue
            is_mock = _is_mock_go_file(rel_path, src)
            for child in root.named_children:
                if child.type == "type_declaration":
                    for spec in child.named_children:
                        if spec.type != "type_spec":
                            continue
                        tname_node = spec.child_by_field_name("name")
                        type_node = spec.child_by_field_name("type")
                        if tname_node is None or type_node is None:
                            continue
                        tname = _get_node_text(tname_node, src).strip()
                        if not tname:
                            continue
                        tfq = f"{mod}.{tname}" if mod else tname
                        if type_node.type == "interface_type":
                            mset = iface_methods.setdefault(tfq, set())
                            for elem in type_node.named_children:
                                if elem.type != "method_elem":
                                    continue
                                mnode = elem.child_by_field_name("name")
                                if mnode is not None and (
                                    mname := _get_node_text(mnode, src).strip()
                                ):
                                    mset.add(mname)
                        elif type_node.type == "struct_type" and not is_mock:
                            candidate_structs.setdefault(tfq, (rel_path, spec.start_point[0] + 1))
                elif child.type == "method_declaration" and not is_mock:
                    rtype = _receiver_type_name(child, src)
                    mnode = child.child_by_field_name("name")
                    if (
                        rtype
                        and mnode is not None
                        and (mname := _get_node_text(mnode, src).strip())
                    ):
                        sfq = f"{mod}.{rtype}" if mod else rtype
                        direct_methods.setdefault(sfq, set()).add(mname)

        eff_cache: dict[str, set[str]] = {}
        visiting: set[str] = set()

        def effective_methods(struct_fq: str) -> set[str]:
            if struct_fq in eff_cache:
                return eff_cache[struct_fq]
            if struct_fq in visiting:
                return direct_methods.get(struct_fq, set())
            visiting.add(struct_fq)
            methods = set(direct_methods.get(struct_fq, ()))
            for emb in struct_embeds.get(struct_fq, ()):
                methods.update(effective_methods(emb))
            visiting.discard(struct_fq)
            eff_cache[struct_fq] = methods
            return methods

        by_method: dict[str, set[str]] = {}
        for struct_fq in candidate_structs:
            for mname in effective_methods(struct_fq):
                by_method.setdefault(mname, set()).add(struct_fq)

        relations: list[dict[str, Any]] = []
        for iface_fq, methods in sorted(iface_methods.items()):
            if not methods:
                continue
            if len(methods) == 1 and next(iter(methods)) in _STDLIB_SINGLE_METHOD_IFACES:
                continue
            rarest = min(methods, key=lambda m: len(by_method.get(m, ())))
            for struct_fq in sorted(by_method.get(rarest, ())):
                s_file, s_line = candidate_structs[struct_fq]
                if s_file not in target_rels:
                    continue
                if methods <= effective_methods(struct_fq):
                    relations.append(
                        {
                            "source_fqname": struct_fq,
                            "target_fqname": iface_fq,
                            "kind": "implements",
                            "file_path": s_file,
                            "line": s_line,
                            "tier": "tree-sitter",
                        }
                    )
        return relations

    def _collect_pkg_consts(
        self,
        parsed_files: list[tuple[str, bytes, Node, str]],
        internal_import_map: dict[str, str],
        include_tests: bool,
    ) -> dict[tuple[str, str], str]:
        """Resolve package-level Go string ``const`` declarations across the unit."""
        raw: dict[tuple[str, str], tuple[Node, bytes, str, dict[str, str]]] = {}
        for rel_path, src, root, mod in parsed_files:
            if not include_tests and is_test_path(rel_path):
                continue
            imports: dict[str, str] = {}
            for child in root.named_children:
                if child.type == "import_declaration":
                    self._collect_import_bindings(child, src, internal_import_map, imports)
                for spec in child.named_children if child.type == "const_declaration" else ():
                    names = [c for c in spec.named_children if c.type == "identifier"]
                    values = next(
                        (
                            c.named_children
                            for c in spec.named_children
                            if c.type == "expression_list"
                        ),
                        [],
                    )
                    for name_node, value in zip(names, values, strict=False):
                        raw[(mod, _get_node_text(name_node, src).strip())] = (
                            value,
                            src,
                            mod,
                            imports,
                        )

        resolved: dict[tuple[str, str], str | None] = {}

        def lookup(key: tuple[str, str]) -> str | None:
            if key not in resolved and key in raw:
                resolved[key] = None  # guards against const cycles
                value, src, mod, imports = raw[key]
                resolved[key] = _eval_go_string_expr(value, src, mod, imports, lookup)
            return resolved.get(key)

        for key in raw:
            lookup(key)
        return {k: v for k, v in resolved.items() if v is not None}

    def _collect_chi_mounts(
        self,
        parsed_files: list[tuple[str, bytes, Node, str]],
        internal_import_map: dict[str, str],
        pkg_consts: dict[tuple[str, str], str],
        include_tests: bool,
        *,
        struct_fields: dict[tuple[str, str], str] | None = None,
        struct_embeds: dict[str, list[str]] | None = None,
        own_guards: AbstractSet[str] = frozenset(),
    ) -> tuple[MountGraph[GoGuard], dict[str, str], frozenset[NodeId], frozenset[str]]:
        """Build a shared ``MountGraph`` for Go routers, mounts, groups, and ordered guards."""

        def is_root_router_or_embed(type_text: str) -> bool:
            return _is_root_router_type(type_text) or any(
                _is_root_router_type(b) for b in (struct_embeds or {}).get(type_text, ())
            )

        fresh_roots: set[NodeId] = set()
        non_root_struct_fields: set[NodeId] = set()
        struct_lit_roots: dict[NodeId, tuple[str, set[str], bool, list[NodeId]]] = {}
        non_root_struct_lits: set[NodeId] = set()
        unsafe_struct_nids: set[NodeId] = set()
        fns: list[tuple[str, str, Node, bytes, str, dict[str, str], dict[str, str], bool]] = []
        ret_types: dict[str, str] = {}
        # A login wrapped round one server proves nothing for a router another server may serve.
        server_starts = 0
        for rel_path, src, root, mod in parsed_files:
            if not include_tests and is_test_path(rel_path):
                continue
            server_starts += len(_GO_SERVER_START.findall(src))
            imports: dict[str, str] = {}
            raw_imps: dict[str, str] = {}
            has_pb = False
            for child in root.named_children:
                if child.type == "import_declaration":
                    for _, rp, alias in self._collect_import_bindings(
                        child, src, internal_import_map, imports
                    ):
                        if _has_pocketbase_import((rp,)):
                            has_pb = True
                        if alias not in (".", "_") and (loc := alias or _default_pkg_ident(rp)):
                            raw_imps[loc] = rp
                elif child.type in ("function_declaration", "method_declaration"):
                    rtype = _receiver_type_name(child, src)
                    name = _get_node_text(child.child_by_field_name("name"), src).strip()
                    fq = ".".join(p for p in (mod, rtype, name) if p)
                    fns.append((rel_path, fq, child, src, mod, imports, raw_imps, has_pb))
                elif child.type == "type_declaration":
                    for spec in child.named_children:
                        if spec.type != "type_spec":
                            continue
                        tname_node = spec.child_by_field_name("name")
                        type_node = spec.child_by_field_name("type")
                        if (
                            tname_node is None
                            or type_node is None
                            or type_node.type != "interface_type"
                        ):
                            continue
                        iname = _get_node_text(tname_node, src).strip()
                        if not iname:
                            continue
                        ifq = f"{mod}.{iname}" if mod else iname
                        for elem in type_node.named_children:
                            if elem.type != "method_elem":
                                continue
                            mnode = elem.child_by_field_name("name")
                            if mnode is None or not (mname := _get_node_text(mnode, src).strip()):
                                continue
                            if ttxt := _first_result_type(elem.child_by_field_name("result"), src):
                                ret_types[f"{ifq}.{mname}"] = self._resolve_type_fqname(
                                    ttxt, mod, imports
                                )

        def text(node: Node, src: bytes) -> str:
            return re.sub(r"\s+", "", _get_node_text(node, src))

        s_fields = struct_fields or {}
        s_embeds = struct_embeds or {}
        fn_fqs = {f[1] for f in fns}
        wrappers: dict[str, tuple[int, int]] = {}

        def _resolve_member(base_type: str, parts: list[str]) -> str:
            cur_type = base_type
            idx = 0
            while idx < len(parts) - 1 and (cur_type, parts[idx]) in s_fields:
                cur_type = s_fields[(cur_type, parts[idx])]
                idx += 1
            rest = ".".join(parts[idx:])
            cand = f"{cur_type}.{rest}" if rest else cur_type
            if not rest or cand in fn_fqs or not s_embeds:
                return cand
            seen_emb: set[str] = {cur_type}
            queue = list(s_embeds.get(cur_type, ()))
            while queue:
                emb = queue.pop(0)
                if emb in seen_emb:
                    continue
                seen_emb.add(emb)
                emb_cand = f"{emb}.{rest}"
                if emb_cand in fn_fqs:
                    return emb_cand
                queue.extend(s_embeds.get(emb, ()))
            return cand

        def callee(
            node: Node, src: bytes, mod: str, imports: dict[str, str], ltypes: dict[str, str]
        ) -> str | None:
            fn = node.child_by_field_name("function") if node.type == "call_expression" else None
            if fn is None:
                return None
            if fn.type == "selector_expression":
                op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
                if op is not None and fld is not None and op.type == "call_expression":
                    base = ret_types.get(callee(op, src, mod, imports, ltypes) or "")
                    return _resolve_member(base, [text(fld, src)]) if base else None
            parts = text(fn, src).split(".")
            head, tail = parts[0], parts[1:]
            if head in ltypes:
                return _resolve_member(ltypes[head], tail)
            if head in imports:
                return f"{imports[head]}.{'.'.join(tail)}" if tail else None
            return None if tail else ".".join(p for p in (mod, head) if p)

        # Pass 1: declared result types, 1-hop wrappers calling `x.Mount(prefixParam, h)`,
        # and formal router parameter nodes across all supported Go router frameworks.
        router_params: dict[str, set[int]] = {}
        fn_param_nodes: dict[tuple[str, int], NodeId] = {}
        for rel_path, fq, decl, src, mod, imports, raw_imps, has_pb in fns:
            if ttxt := _first_result_type(decl.child_by_field_name("result"), src):
                ret_types[fq] = self._resolve_type_fqname(ttxt, mod, imports)
            params_node = decl.child_by_field_name("parameters")
            params: list[str] = []
            for pdecl in params_node.named_children if params_node else ():
                ptxt_raw = _unwrap_type_name(pdecl.child_by_field_name("type"), src)
                is_router_param = (
                    _is_router_type(ptxt_raw, has_pocketbase=has_pb, raw_imports=raw_imps)
                    is not None
                )
                for c in pdecl.named_children:
                    if c.type == "identifier":
                        pidx = len(params)
                        if is_router_param:
                            router_params.setdefault(fq, set()).add(pidx)
                            fn_param_nodes[(fq, pidx)] = (rel_path, fq, c.start_byte)
                        params.append(text(c, src))
            stack = list(decl.named_children)
            while stack:
                cur = stack.pop()
                stack.extend(cur.named_children)
                fn = cur.child_by_field_name("function") if cur.type == "call_expression" else None
                if fn is not None and text(fn, src).endswith(".Mount"):
                    args = [text(a, src) for a in _arg_nodes(cur.child_by_field_name("arguments"))]
                    if len(args) >= 2 and args[0] in params and args[1] in params:
                        wrappers[fq] = (params.index(args[0]), params.index(args[1]))

        # Pass 2: walk each function and feed MountGraph with scope-unique NodeIds.
        graph: MountGraph[GoGuard] = MountGraph()
        returned_router: dict[str, list[NodeId]] = {}
        non_nil_returns: Counter[str] = Counter()
        heuristic_ret: set[tuple[str, NodeId]] = set()
        local_vars: dict[str, list[NodeId]] = {}
        has_parent: set[NodeId] = set()
        deferred_mounts: list[tuple[NodeId, str, str, bool, int]] = []
        deferred_ret_binds: list[tuple[NodeId, str]] = []

        tainted_nids: set[NodeId] = set()

        def guard_from_nodes(
            nodes: list[Node],
            src: bytes,
            mod: str,
            imports: dict[str, str],
            raw_imps: dict[str, str],
            ltypes: dict[str, str],
            recv_struct_fq: str | None,
            local_names: frozenset[str],
            *,
            allow_proven: bool = True,
        ) -> GoGuard | None:
            proven_set: set[str] = set()
            if allow_proven:
                aliased = [_go_mw_alias(n, src) for n in nodes]
                proven_set.update(_proven_middleware_names(aliased, src, raw_imps))
                for n in aliased:
                    fn = n.child_by_field_name("function") if n.type == "call_expression" else n
                    if fn is None or fn.type not in ("identifier", "selector_expression"):
                        continue
                    txt = text(fn, src)
                    if not txt:
                        continue
                    head, _, rest = txt.partition(".")
                    if head in local_names and (not rest or head not in ltypes):
                        continue
                    if head in ltypes:
                        cand = f"{ltypes[head]}.{rest}" if rest else ltypes[head]
                    elif (
                        recv_struct_fq and rest and (recv_struct_fq, head) in (struct_fields or {})
                    ):
                        cand = f"{struct_fields[(recv_struct_fq, head)]}.{rest}"  # type: ignore[index]
                    elif head in imports:
                        cand = f"{imports[head]}.{rest}" if rest else ""
                    else:
                        cand = "" if rest else ".".join(p for p in (mod, head) if p)
                    if cand and cand in own_guards:
                        proven_set.add(txt)
            names_out = _middleware_names(nodes, src, raw_imps)
            for p in sorted(proven_set):
                if p not in names_out:
                    names_out.append(p)
            return tuple((m, m in proven_set) for m in names_out) or None

        for rel_path, fq, decl, src, mod, imports, raw_imps, _has_pb in fns:
            names = _go_local_names(decl, src)
            rtype = _receiver_type_name(decl, src)
            recv_struct_fq = f"{mod}.{rtype}" if (mod and rtype) else (rtype or None)
            inits: dict[NodeId, str] = {}
            saw_return = False

            def ev(
                n: Node,
                src: bytes = src,
                mod: str = mod,
                imports: dict[str, str] = imports,
                names: frozenset[str] = names,
            ) -> str | None:
                return _eval_go_string_expr(n, src, mod, imports, pkg_consts.get, names)

            pending: list[tuple[str, Node, dict[str, NodeId], dict[str, str]]] = [
                ("visit", decl, {}, {})
            ]
            while pending:
                action, node, scope, ltypes = pending.pop()

                def bind(
                    ident: Node,
                    scope: dict[str, NodeId] = scope,
                    src: bytes = src,
                    rel_path: str = rel_path,
                    fq: str = fq,
                ) -> NodeId:
                    nid: NodeId = (rel_path, fq, ident.start_byte)
                    scope[text(ident, src)] = nid
                    return nid

                def router_of(
                    n: Node | None,
                    scope: dict[str, NodeId] = scope,
                    ltypes: dict[str, str] = ltypes,
                    src: bytes = src,
                    rel_path: str = rel_path,
                    fq: str = fq,
                    recv_struct_fq: str | None = recv_struct_fq,
                    _has_pb: bool = _has_pb,
                    raw_imps: dict[str, str] = raw_imps,
                    mod: str = mod,
                    imports: dict[str, str] = imports,
                ) -> NodeId | None:
                    has_gin_imp = any("gin-gonic/gin" in p for p in raw_imps.values())
                    while n is not None and n.type == "call_expression":
                        fn = n.child_by_field_name("function")
                        fld = fn.child_by_field_name("field") if fn is not None else None
                        if fld is None or text(fld, src) not in (
                            "With",
                            "Use",
                            "Group",
                            "PathPrefix",
                            "Subrouter",
                            "Methods",
                            "BindFunc",
                            "Bind",
                            *(_GIN_CHAIN if has_gin_imp else ()),
                        ):
                            return None
                        if callee(n, src, mod, imports, ltypes) in fn_fqs:
                            return None
                        n = fn.child_by_field_name("operand")
                    if n is None or n.type not in ("identifier", "selector_expression"):
                        return None
                    if (found := scope.get(text(n, src))) is not None:
                        return found
                    if n.type == "selector_expression":
                        txt = text(n, src)
                        nid: NodeId = (rel_path, fq, txt)
                        if (
                            sf := _struct_field_router_info(
                                txt,
                                ltypes,
                                recv_struct_fq,
                                struct_fields or {},
                                has_pocketbase=_has_pb,
                                raw_imports=raw_imps,
                            )
                        ) is not None and not sf[1]:
                            non_root_struct_fields.add(nid)
                        return nid
                    return (rel_path, fq, text(n, src))  # a package variable

                def group_prefix(
                    n: Node | None,
                    src: bytes = src,
                    mod: str = mod,
                    imports: dict[str, str] = imports,
                    ltypes: dict[str, str] = ltypes,
                ) -> tuple[str, bool]:
                    parts: list[tuple[str, bool]] = []
                    cur = n
                    all_known = True
                    while cur is not None and cur.type == "call_expression":
                        fn = cur.child_by_field_name("function")
                        fld = fn.child_by_field_name("field") if fn is not None else None
                        mname = text(fld, src) if fld is not None else ""
                        # The project's own method may do anything with its path: what
                        # comes before it is unknown, but its literal path stays readable.
                        stop = callee(cur, src, mod, imports, ltypes) in fn_fqs
                        if stop:
                            all_known = False
                        if mname in ("Group", "PathPrefix"):
                            ca = _arg_nodes(cur.child_by_field_name("arguments"))
                            if ca:
                                sub = ev(ca[0])
                                parts.append((sub or "", sub is not None))
                        if stop:
                            break
                        cur = fn.child_by_field_name("operand") if fn is not None else None
                    pfx = ""
                    known = all_known
                    for sub, sub_known in reversed(parts):
                        if not sub_known:
                            pfx, known = "", False
                        else:
                            pfx = _join_route(pfx, sub) if pfx else sub
                    return pfx, known

                def chain_guards(
                    n: Node | None,
                    src: bytes = src,
                    mod: str = mod,
                    imports: dict[str, str] = imports,
                    raw_imps: dict[str, str] = raw_imps,
                    ltypes: dict[str, str] = ltypes,
                    recv_struct_fq: str | None = recv_struct_fq,
                    names: frozenset[str] = names,
                ) -> list[GoGuard]:
                    out: list[GoGuard] = []
                    cur = n
                    while cur is not None and cur.type == "call_expression":
                        fn = cur.child_by_field_name("function")
                        fld = fn.child_by_field_name("field") if fn is not None else None
                        mname = text(fld, src) if fld is not None else ""
                        if callee(cur, src, mod, imports, ltypes) in fn_fqs:
                            return []
                        ca = _arg_nodes(cur.child_by_field_name("arguments"))
                        mw_nodes: list[Node] = []
                        if mname in ("Use", "With", "BindFunc", "Bind"):
                            mw_nodes = ca
                        elif mname == "Group" and len(ca) > 1:
                            mw_nodes = ca[1:]
                        if mw_nodes and (
                            g := guard_from_nodes(
                                mw_nodes, src, mod, imports, raw_imps, ltypes, recv_struct_fq, names
                            )
                        ):
                            out.append(g)
                        cur = fn.child_by_field_name("operand") if fn is not None else None
                    out.reverse()
                    return out

                if action == "bind_var":
                    is_var = node.type == "var_spec"
                    lhs = node if is_var else node.child_by_field_name("left")
                    rhs = node.child_by_field_name("value" if is_var else "right")
                    values = list(rhs.named_children) if rhs is not None else []
                    idents = (
                        [c for c in lhs.named_children if c.type == "identifier"] if lhs else []
                    )
                    for ln, rn in zip(idents, values + [None] * len(idents), strict=False):
                        if (old := scope.get(text(ln, src))) in struct_lit_roots:
                            unsafe_struct_nids.add(old)
                        alias_of = router_of(rn)
                        key = bind(ln)
                        local_vars.setdefault(fq, []).append(key)
                        if alias_of is not None:
                            has_parent.add(key)
                            gp_pfx, gp_known = group_prefix(rn)
                            graph.add_mount(
                                alias_of,
                                key,
                                prefix=gp_pfx,
                                prefix_known=gp_known,
                                order_pos=ln.start_byte,
                            )
                            for g in chain_guards(rn):
                                graph.add_guard(key, order_pos=ln.start_byte, guard=g)
                        elif (
                            rn is not None
                            and rn.type == "call_expression"
                            and (gp := group_prefix(rn))[0]
                            and not gp[1]
                        ):
                            # Built through the project's own Group: keep its literal path,
                            # but its beginning and its guards stay unknown.
                            synth_up: NodeId = (rel_path, fq, rn.start_byte)
                            graph.mark_unknown_parent(synth_up)
                            has_parent.add(key)
                            graph.add_mount(synth_up, key, prefix=gp[0], order_pos=ln.start_byte)
                        if (
                            rn is not None
                            and _router_info_from_ctor_call(
                                rn, src, raw_imps, has_pocketbase=_has_pb
                            )
                            is not None
                        ):
                            fresh_roots.add(key)
                        unwrapped = (
                            rn.child_by_field_name("operand")
                            if rn is not None and rn.type == "unary_expression"
                            else rn
                        )
                        if unwrapped is not None and unwrapped.type == "composite_literal":
                            if ttxt := _unwrap_type_name(
                                unwrapped.child_by_field_name("type"), src
                            ):
                                lit_fq = self._resolve_type_fqname(ttxt, mod, imports)
                                ln_txt = text(ln, src)
                                ltypes[ln_txt] = lit_fq
                                has_unkeyed, keyed_fields = _composite_literal_root_fields(
                                    unwrapped, src, raw_imps, _has_pb
                                )
                                lit_root_nids: list[NodeId] = []
                                for kf in keyed_fields:
                                    fnid: NodeId = (rel_path, fq, f"{ln_txt}.{kf}")
                                    fresh_roots.add(fnid)
                                    lit_root_nids.append(fnid)
                                emb_simple = {
                                    b.rsplit(".", 1)[-1]
                                    for b in (struct_embeds or {}).get(lit_fq, ())
                                }
                                has_embed_root = bool(has_unkeyed or (keyed_fields & emb_simple))
                                if has_embed_root:
                                    fresh_roots.add(key)
                                    lit_root_nids.append(key)
                                if lit_root_nids:
                                    struct_lit_roots[key] = (
                                        lit_fq,
                                        keyed_fields,
                                        has_embed_root,
                                        lit_root_nids,
                                    )
                                if (
                                    alias_of is None
                                    and key not in has_parent
                                    and not is_root_router_or_embed(lit_fq)
                                ):
                                    non_root_struct_lits.add(key)
                        elif rn is not None and (t := callee(rn, src, mod, imports, ltypes)):
                            ltypes[text(ln, src)] = ret_types.get(t, t)
                            if t in fn_fqs:
                                inits[key] = t
                                if alias_of is None and key not in has_parent:
                                    deferred_ret_binds.append((key, t))
                    continue

                if node.type in _GO_SCOPE_NODES:
                    scope, ltypes = dict(scope), dict(ltypes)

                if (
                    node.type == "identifier"
                    and (snid := scope.get(text(node, src))) is not None
                    and snid in struct_lit_roots
                ):
                    sfq, kf, emb, _ = struct_lit_roots[snid]
                    if not _is_harmless_struct_use(
                        node,
                        decl,
                        sfq,
                        kf,
                        emb,
                        src,
                        raw_imps,
                        names,
                        struct_fields or {},
                        struct_embeds or {},
                        lambda t, m=mod, i=imports: self._resolve_type_fqname(t, m, i),
                        lambda c, s=src, m=mod, i=imports, lt=ltypes: (
                            callee(c, s, m, i, lt) in fn_fqs
                        ),
                    ):
                        unsafe_struct_nids.add(snid)

                if node.type in ("assignment_statement", "range_clause"):
                    lhs = node.child_by_field_name("left") or node
                    for c in lhs.named_children:
                        if c.type in ("identifier", "selector_expression", "unary_expression"):
                            cname = _get_node_text(c, src).strip("*() ")
                            head_c = cname.split(".", 1)[0]
                            if (tnid := scope.get(head_c)) is not None:
                                tainted_nids.add(tnid)
                                graph.clear_guards_where(
                                    tnid, lambda g: tuple((m, False) for m, _ in g)
                                )
                if node.type in ("parameter_declaration", "variadic_parameter_declaration"):
                    ttxt = _unwrap_type_name(node.child_by_field_name("type"), src)
                    for c in node.named_children:
                        if c.type == "identifier":
                            scope[text(c, src)] = (rel_path, fq, c.start_byte)
                            if ttxt:
                                ltypes[text(c, src)] = self._resolve_type_fqname(ttxt, mod, imports)
                    continue
                if node.type in ("short_var_declaration", "var_spec"):
                    is_var = node.type == "var_spec"
                    rhs = node.child_by_field_name("value" if is_var else "right")
                    values = list(rhs.named_children) if rhs is not None else []
                    pending.append(("bind_var", node, scope, ltypes))
                    pending.extend(("visit", c, scope, ltypes) for c in reversed(values))
                    continue
                if node.type == "return_statement":
                    expr_list = [c for c in node.named_children]
                    p_ret = node.parent
                    while p_ret is not None and p_ret != decl and p_ret.type != "func_literal":
                        p_ret = p_ret.parent
                    if p_ret == decl:
                        saw_return = True
                        first = expr_list[0] if expr_list else None
                        if first is not None and first.type == "expression_list":
                            first = first.named_children[0] if first.named_children else first
                        # A bare return hands back a named result, whatever was last put in it.
                        if first is None or text(first, src) != "nil":
                            non_nil_returns[fq] += 1
                    if expr_list:
                        r0 = (
                            expr_list[0].named_children[0]
                            if expr_list[0].type == "expression_list"
                            and expr_list[0].named_children
                            else expr_list[0]
                        )
                        if (ret_nid := router_of(r0)) is not None:
                            gp_pfx, gp_known = group_prefix(r0)
                            if gp_pfx or not gp_known or r0.type == "call_expression":
                                synth: NodeId = (rel_path, fq, r0.start_byte)
                                has_parent.add(synth)
                                graph.add_mount(
                                    ret_nid,
                                    synth,
                                    prefix=gp_pfx,
                                    prefix_known=gp_known,
                                    order_pos=node.start_byte,
                                )
                                for g in chain_guards(r0):
                                    graph.add_guard(synth, order_pos=node.start_byte, guard=g)
                                returned_router.setdefault(fq, []).append(synth)
                            else:
                                returned_router.setdefault(fq, []).append(ret_nid)
                        elif r0.type == "call_expression":
                            if (
                                _router_info_from_ctor_call(
                                    r0, src, raw_imps, has_pocketbase=_has_pb
                                )
                                is not None
                            ):
                                synth_root: NodeId = (rel_path, fq, r0.start_byte)
                                fresh_roots.add(synth_root)
                                returned_router.setdefault(fq, []).append(synth_root)
                            else:
                                for r_arg in _arg_nodes(r0.child_by_field_name("arguments")):
                                    if (ret_nid := router_of(r_arg)) is not None:
                                        returned_router.setdefault(fq, []).append(ret_nid)
                                        heuristic_ret.add((fq, ret_nid))
                                        break
                if node.type == "call_expression":
                    fn_node = node.child_by_field_name("function")
                    recv, _, mname = text(fn_node, src).rpartition(".")
                    op_node = fn_node.child_by_field_name("operand")
                    up = router_of(op_node) or (rel_path, fq, node.start_byte)
                    op_gp, op_known = group_prefix(op_node)
                    args = _arg_nodes(node.child_by_field_name("arguments"))
                    if (
                        mname in ("Use", "BindFunc", "Bind")
                        and op_node is not None
                        and op_node.type in ("identifier", "selector_expression")
                        and (r_nid := router_of(op_node))
                        and (
                            g := guard_from_nodes(
                                args,
                                src,
                                mod,
                                imports,
                                raw_imps,
                                ltypes,
                                recv_struct_fq,
                                names,
                                allow_proven=(
                                    _go_runs_always(node)
                                    and not saw_return
                                    and r_nid not in tainted_nids
                                ),
                            )
                        )
                    ):
                        graph.add_guard(r_nid, order_pos=node.start_byte, guard=g)
                    ft_call = text(fn_node, src)
                    if (
                        "http" not in names
                        and raw_imps.get("http") == "net/http"
                        and ft_call
                        in ("http.ListenAndServe", "http.ListenAndServeTLS", "http.Serve")
                    ):
                        h_idx = 3 if ft_call == "http.ListenAndServeTLS" else 1
                        if len(args) > h_idx:
                            inner_h, srv_wrappers = _unwrap_net_http_handler(args[h_idx], src)
                            if (
                                srv_wrappers
                                and (mux_nid := router_of(inner_h)) is not None
                                and (
                                    g := guard_from_nodes(
                                        srv_wrappers,
                                        src,
                                        mod,
                                        imports,
                                        raw_imps,
                                        ltypes,
                                        recv_struct_fq,
                                        names,
                                        allow_proven=(
                                            not saw_return
                                            and _go_server_runs_always(node)
                                            and mux_nid not in tainted_nids
                                            and server_starts == 1
                                        ),
                                    )
                                )
                            ):
                                graph.add_guard(mux_nid, order_pos=-1, guard=g)
                    if (
                        (mname == "Route" and len(args) == 2)
                        or (mname == "Group" and len(args) == 1)
                    ) and args[-1].type == "func_literal":
                        if mname == "Route":
                            sub = ev(args[0])
                            sub_known = sub is not None
                        else:
                            sub, sub_known = "", True
                        if not op_known:
                            sub_p, sub_p_known = (sub or ""), False
                        elif not sub_known:
                            sub_p, sub_p_known = "", False
                        else:
                            sub_p = _join_route(op_gp, sub or "") if op_gp else (sub or "")
                            sub_p_known = True
                        params = args[-1].child_by_field_name("parameters")
                        pids = [
                            c
                            for pd in (params.named_children if params else ())
                            for c in pd.named_children
                            if c.type == "identifier"
                        ]
                        if pids:
                            child_nid: NodeId = (rel_path, fq, pids[0].start_byte)
                            graph.add_mount(
                                up,
                                child_nid,
                                prefix=sub_p,
                                prefix_known=sub_p_known,
                                order_pos=node.start_byte,
                            )
                            for g in chain_guards(op_node):
                                graph.add_guard(child_nid, order_pos=node.start_byte, guard=g)
                        pending.append(("visit", args[-1], scope, ltypes))
                        continue
                    if (
                        mname == "Handle"
                        and len(args) >= 2
                        and args[1].type == "call_expression"
                        and (sfn := args[1].child_by_field_name("function")) is not None
                        and text(sfn, src).endswith("StripPrefix")
                    ):
                        s_args = _arg_nodes(args[1].child_by_field_name("arguments"))
                        if len(s_args) >= 2:
                            sp = ev(s_args[0])
                            sp_known = sp is not None
                            if (sub_mux := router_of(s_args[1])) is not None:
                                graph.add_mount(
                                    up,
                                    sub_mux,
                                    prefix=sp or "",
                                    prefix_known=sp_known,
                                    order_pos=node.start_byte,
                                )
                            elif (st := callee(s_args[1], src, mod, imports, ltypes)) in fn_fqs:
                                deferred_mounts.append(
                                    (up, st, sp or "", sp_known, node.start_byte)
                                )
                    pair = (0, 1) if mname == "Mount" else None
                    pair = pair or wrappers.get(callee(node, src, mod, imports, ltypes) or "")
                    if pair and max(pair) < len(args):
                        p = ev(args[pair[0]])
                        p_known = p is not None
                        handler = args[pair[1]]
                        if mname == "Mount":
                            if not op_known:
                                mount_p, mount_known = (p or ""), False
                            elif not p_known:
                                mount_p, mount_known = "", False
                            else:
                                mount_p = _join_route(op_gp, p or "") if op_gp else (p or "")
                                mount_known = True
                        else:
                            mount_p, mount_known = (p or ""), p_known
                        if handler.type == "identifier" and (
                            h_nid := scope.get(text(handler, src))
                        ):
                            if h_nid in inits:
                                deferred_mounts.append(
                                    (up, inits[h_nid], mount_p, mount_known, node.start_byte)
                                )
                            graph.add_mount(
                                up,
                                h_nid,
                                prefix=mount_p,
                                prefix_known=mount_known,
                                order_pos=node.start_byte,
                            )
                        elif (
                            handler.type == "selector_expression"
                            and (h_nid := router_of(handler)) is not None
                        ):
                            graph.add_mount(
                                up,
                                h_nid,
                                prefix=mount_p,
                                prefix_known=mount_known,
                                order_pos=node.start_byte,
                            )
                        elif (t := callee(handler, src, mod, imports, ltypes)) in fn_fqs:
                            deferred_mounts.append((up, t, mount_p, mount_known, node.start_byte))
                    elif (target := callee(node, src, mod, imports, ltypes)) in router_params:
                        for pidx in router_params[target]:
                            if pidx < len(args) and (arg_r := router_of(args[pidx])) is not None:
                                gp_pfx, gp_known = group_prefix(args[pidx])
                                child_param = fn_param_nodes.get((target, pidx))
                                if child_param is not None:
                                    guards = chain_guards(args[pidx])
                                    if guards:
                                        call_nid: NodeId = (rel_path, fq, node.start_byte, pidx)
                                        graph.add_mount(
                                            arg_r,
                                            call_nid,
                                            prefix=gp_pfx,
                                            prefix_known=gp_known,
                                            order_pos=node.start_byte,
                                        )
                                        for g in guards:
                                            graph.add_guard(call_nid, order_pos=0, guard=g)
                                        graph.add_mount(
                                            call_nid,
                                            child_param,
                                            prefix="",
                                            prefix_known=True,
                                            order_pos=1,
                                        )
                                    else:
                                        graph.add_mount(
                                            arg_r,
                                            child_param,
                                            prefix=gp_pfx,
                                            prefix_known=gp_known,
                                            order_pos=node.start_byte,
                                        )
                pending.extend(("visit", c, scope, ltypes) for c in reversed(node.named_children))

        def factory_targets(t: str) -> list[NodeId]:
            """Routers built by factory ``t``, or by the ``Routes`` method of what it returns."""
            fqs = [t, *(f"{ret_types.get(t)}.{m}" for m in ("Routes", "routes"))]
            found = [n for f in fqs for n in returned_router.get(f, ())]
            # A router may be handed back inside a struct, wrapper or closure.
            found += [n for f in fqs for n in local_vars.get(f, ()) if n not in has_parent]
            return list(dict.fromkeys(found))

        for up_nid, t, mp, mk, pos in deferred_mounts:
            for tgt in factory_targets(t):
                graph.add_mount(up_nid, tgt, prefix=mp, prefix_known=mk, order_pos=pos)

        def _prune_fresh_roots() -> None:
            unsafe_root_nids: set[NodeId] = set()
            for struct_nid, (_, _, _, root_nids) in struct_lit_roots.items():
                if struct_nid in unsafe_struct_nids:
                    fresh_roots.difference_update(root_nids)
                    unsafe_root_nids.update(root_nids)
            fresh_roots.difference_update({nid for nid in fresh_roots if graph.has_incoming(nid)})
            for nid in non_root_struct_lits | non_root_struct_fields | unsafe_root_nids:
                if nid not in fresh_roots and not graph.has_incoming(nid):
                    graph.mark_unknown_parent(nid)

        _prune_fresh_roots()

        fresh_root_factories: set[str] = {
            fn_fq
            for fn_fq, rets in returned_router.items()
            if non_nil_returns[fn_fq] == 1
            and len(rets) == 1
            and rets[0] in fresh_roots
            and rets[0] not in has_parent
        }
        for key_nid, t in deferred_ret_binds:
            ambiguous = non_nil_returns[t] != 1 or len(returned_router.get(t, ())) != 1
            mounted = False
            is_fresh_root = False
            for tgt in returned_router.get(t, ()):
                if tgt in has_parent or graph.has_incoming(tgt):
                    if ambiguous:
                        graph.mark_unknown_parent(key_nid)
                    else:
                        graph.add_mount(tgt, key_nid, order_pos=sys.maxsize)
                    mounted = True
                    continue
                if not ambiguous and tgt in fresh_roots:
                    is_fresh_root = True
                    fresh_roots.add(key_nid)
                # A fresh router has no address of its own: ``key_nid`` is that same router.
                for g in graph.guards_on(tgt):
                    if ambiguous or (t, tgt) in heuristic_ret:
                        g = tuple((m, False) for m, _ in g)
                    graph.add_guard(key_nid, order_pos=0, guard=g)
            if (
                not mounted
                and not is_fresh_root
                and not is_root_router_or_embed(ret_types.get(t, ""))
            ):
                graph.mark_unknown_parent(key_nid)

        return graph, ret_types, frozenset(fresh_roots), frozenset(fresh_root_factories)

    def _collect_route_helpers(
        self,
        parsed_files: list[tuple[str, bytes, Node, str]],
        internal_import_map: dict[str, str],
        pkg_consts: dict[tuple[str, str], str],
        include_tests: bool,
    ) -> dict[str, _RouteHelper]:
        """Summarize intra-package parameterized route-registration helpers."""
        cands: list[tuple[Any, ...]] = []
        for rel_path, src, root, mod in parsed_files:
            if not include_tests and is_test_path(rel_path):
                continue
            if _is_generated_or_excluded_file(rel_path) and not (
                include_tests and is_test_path(rel_path)
            ):
                continue
            imps: dict[str, str] = {}
            raw_imps: dict[str, str] = {}
            has_pb = False
            for ch in root.named_children:
                if ch.type == "import_declaration":
                    for _, rp, alias in self._collect_import_bindings(
                        ch, src, internal_import_map, imps
                    ):
                        if _has_pocketbase_import((rp,)):
                            has_pb = True
                        if alias not in (".", "_") and (loc := alias or _default_pkg_ident(rp)):
                            raw_imps[loc] = rp
                elif ch.type in ("function_declaration", "method_declaration"):
                    if (nn := ch.child_by_field_name("name")) is None:
                        continue
                    fq = ".".join(
                        p
                        for p in (
                            mod,
                            _receiver_type_name(ch, src),
                            _get_node_text(nn, src).strip(),
                        )
                        if p
                    )
                    pn = ch.child_by_field_name("parameters")
                    r_idx, r_name, r_fw, pidx = None, "", "", 0
                    pp, bp, op = {}, {}, {}
                    for pd in pn.named_children if pn else ():
                        if pd.type not in (
                            "parameter_declaration",
                            "variadic_parameter_declaration",
                        ):
                            continue
                        is_v = pd.type == "variadic_parameter_declaration"
                        tt = _unwrap_type_name(pd.child_by_field_name("type"), src)
                        p_fw = _is_router_type(tt, has_pocketbase=has_pb, raw_imports=raw_imps)
                        for sub in pd.named_children:
                            if sub.type == "identifier":
                                nm = _get_node_text(sub, src).strip()
                                if nm and nm != "_":
                                    if p_fw is not None and r_idx is None:
                                        r_idx, r_name, r_fw = pidx, nm, p_fw
                                    elif tt == "string":
                                        pp[nm] = (pidx, is_v)
                                    elif tt == "bool" and not is_v:
                                        bp[nm] = pidx
                                    else:
                                        op[nm] = pidx
                                pidx += 1
                    if pp and ((r_idx is not None and r_name) or r_idx is None):
                        cands.append(
                            (
                                fq,
                                ch,
                                src,
                                mod,
                                imps,
                                raw_imps,
                                r_idx,
                                r_name,
                                r_fw,
                                pp,
                                bp,
                                op,
                                rel_path,
                                _go_local_names(ch, src),
                            )
                        )

        helpers: dict[str, _RouteHelper] = {}
        for _ in range(4):
            changed = False
            for (
                fq,
                decl,
                src,
                mod,
                imps,
                raw_imp,
                r_idx,
                r_name,
                r_fw,
                pp,
                bp,
                op,
                rel,
                loc,
            ) in cands:
                if (body := decl.child_by_field_name("body")) is None:
                    continue
                entries, suppressed = self._extract_helper_entries(
                    fq,
                    body,
                    src,
                    mod,
                    imps,
                    raw_imp,
                    r_name,
                    r_fw,
                    pp,
                    bp,
                    op,
                    rel,
                    loc,
                    pkg_consts,
                    helpers,
                )
                if entries:
                    nh = _RouteHelper(fq, r_idx, tuple(entries), frozenset(suppressed))
                    if helpers.get(fq) != nh:
                        helpers[fq], changed = nh, True
            if not changed:
                break
        return helpers

    def _extract_helper_entries(
        self,
        fq: str,
        body: Node,
        src: bytes,
        mod: str,
        imps: dict[str, str],
        raw_imp: dict[str, str],
        r_name: str,
        r_fw: str,
        pp: dict[str, tuple[int, bool]],
        bp: dict[str, int],
        op: dict[str, int],
        rel: str,
        loc: frozenset[str],
        pkg_consts: dict[tuple[str, str], str],
        helpers: dict[str, _RouteHelper],
    ) -> tuple[list[_RouteTmplEntry], set[tuple[str, int, int]]]:
        entries: list[_RouteTmplEntry] = []
        suppressed: set[tuple[str, int, int]] = set()

        def commit(start: int, call: Node) -> None:
            if any(
                _tmpl_has_param(e.path_tmpl) or any(_tmpl_has_param(pt) for pt in e.prefix_tmpls)
                for e in entries[start:]
            ):
                suppressed.add((rel, call.start_byte, call.end_byte))
            else:
                del entries[start:]

        def ev(n: Node | None, lv: dict[str, int]) -> tuple[str | int, ...] | None:
            return _eval_go_path_template(n, src, mod, imps, pkg_consts.get, loc, pp, lv)

        def hkey(hp: int | None, hn: Node | None) -> tuple[str, int, int] | None:
            return None if (hp is not None or hn is None) else (rel, hn.start_byte, hn.end_byte)

        def rchain(n: Node | None, ar: dict[str, Any], lv: dict[str, int]) -> Any:
            if n is None:
                return None
            if n.type != "call_expression":
                return ar.get(re.sub(r"\s+", "", _get_node_text(n, src)))
            fn = n.child_by_field_name("function")
            if fn is None or fn.type != "selector_expression":
                return None
            base = rchain(fn.child_by_field_name("operand"), ar, lv)
            mn = _get_node_text(fld, src) if (fld := fn.child_by_field_name("field")) else ""
            if base is None or (
                mn not in ("Group", "Use", "With")
                and not (r_fw == "pocketbase" and mn in ("BindFunc", "Bind"))
            ):
                return None
            pfxs, mws, pmws = base
            ca = _arg_nodes(n.child_by_field_name("arguments"))
            if mn == "Group":
                pfxs = (*pfxs, sub) if (ca and (sub := ev(ca[0], lv))) else pfxs
                ca = ca[1:]
            return (
                pfxs,
                mws + tuple(m for m in _middleware_names(ca, src, raw_imp) if m not in mws),
                pmws
                + tuple(m for m in _proven_middleware_names(ca, src, raw_imp) if m not in pmws),
            )

        pending: list[
            tuple[
                Node,
                dict[str, Any],
                dict[str, int],
                dict[str, int],
                tuple[int, bool] | None,
                int | None,
            ]
        ] = [(body, {r_name: ((), (), ())} if r_name else {}, {}, dict(op), None, None)]
        while pending:
            node, ar, lv, ha, cond, vp = pending.pop()
            if node.type in _GO_SCOPE_NODES:
                ar, lv, ha = dict(ar), dict(lv), dict(ha)
            if node.type == "short_var_declaration":
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if left and right:
                    for ln, rn in zip(
                        (c for c in left.named_children if c.type == "identifier"),
                        right.named_children,
                        strict=False,
                    ):
                        k = _get_node_text(ln, src).strip()
                        if (ch := rchain(rn, ar, lv)) is not None:
                            ar[k] = ch
                        elif (hp := _wrapped_param(rn, src, ha)) is not None:
                            ha[k] = hp
                continue
            if node.type == "for_statement":
                rc = next((c for c in node.named_children if c.type == "range_clause"), None)
                if rc and (fb := node.child_by_field_name("body")):
                    rn, ln = rc.child_by_field_name("right"), rc.child_by_field_name("left")
                    rnm = (
                        _get_node_text(rn, src).strip() if (rn and rn.type == "identifier") else ""
                    )
                    pids = [c for c in ln.named_children if c.type == "identifier"] if ln else []
                    if (
                        rnm in pp
                        and pp[rnm][1]
                        and pids
                        and (vn := _get_node_text(pids[-1], src).strip()) not in ("", "_")
                    ):
                        pending.append((fb, ar, {**lv, vn: pp[rnm][0]}, ha, cond, pp[rnm][0]))
                        continue
            if node.type == "if_statement" and cond is None:
                bc = _extract_bool_cond(node.child_by_field_name("condition"), src, bp)
                if bc is not None and (cq := node.child_by_field_name("consequence")):
                    if alt := node.child_by_field_name("alternative"):
                        pending.append((alt, ar, lv, ha, (bc[0], not bc[1]), vp))
                    pending.append((cq, ar, lv, ha, bc, vp))
                    continue
            if node.type == "call_expression" and (fn := node.child_by_field_name("function")):
                ft = re.sub(r"\s+", "", _get_node_text(fn, src))
                recv, _, mn = ft.rpartition(".")
                ca = _arg_nodes(node.child_by_field_name("arguments"))
                if (
                    mn == "Use" or (r_fw == "pocketbase" and mn in ("BindFunc", "Bind"))
                ) and recv in ar:
                    pfxs, mws, pmws = ar[recv]
                    pmw = (
                        _proven_middleware_names(ca, src, raw_imp) if _go_runs_always(node) else ()
                    )
                    ar[recv] = (
                        pfxs,
                        mws + tuple(m for m in _middleware_names(ca, src, raw_imp) if m not in mws),
                        pmws + tuple(m for m in pmw if m not in pmws),
                    )
                op_ch = rchain(fn.child_by_field_name("operand"), ar, lv) if recv else None
                if (
                    r_fw != "pocketbase"
                    and ((mn == "Route" and len(ca) == 2) or (mn == "Group" and len(ca) == 1))
                    and op_ch is not None
                    and ca[-1].type == "func_literal"
                ):
                    bpfxs, bmws, bpmws = op_ch
                    spfx = ev(ca[0], lv) if mn == "Route" and len(ca) >= 2 else None
                    sar = dict(ar)
                    sp = ca[-1].child_by_field_name("parameters")
                    for pd in sp.named_children if sp else ():
                        for s in pd.named_children:
                            if s.type == "identifier" and (sn := _get_node_text(s, src).strip()):
                                sar[sn] = ((*bpfxs, spfx) if spfx else bpfxs, bmws, bpmws)
                    if lb := ca[-1].child_by_field_name("body"):
                        pending.append((lb, sar, lv, ha, cond, vp))
                    continue
                cfq = f"{mod}.{ft}" if (mod and "." not in ft) else ft
                if (sh := helpers.get(cfq)) and (
                    (sh.router_param is None and (rch := ((), (), ())) is not None)
                    or (
                        sh.router_param is not None
                        and sh.router_param < len(ca)
                        and (rch := rchain(ca[sh.router_param], ar, lv))
                    )
                ):
                    cpfxs, cmws, cpmws = rch
                    start = len(entries)
                    for se in sh.entries:
                        nc = cond
                        if se.cond is not None:
                            bi, w = se.cond
                            if bi >= len(ca):
                                continue
                            bt = _get_node_text(ca[bi], src).strip()
                            if bt in ("true", "false"):
                                if (bt == "true") != w:
                                    continue
                            elif ca[bi].type == "identifier" and cond is None and bt in bp:
                                nc = (bp[bt], w)
                            else:
                                continue
                        mpfxs = [
                            _subst_tmpl(pt, ca, lambda n, lv=lv: ev(n, lv))
                            for pt in se.prefix_tmpls
                        ]
                        mp = _subst_tmpl(se.path_tmpl, ca, lambda n, lv=lv: ev(n, lv))
                        if mp is None or any(x is None for x in mpfxs):
                            continue
                        fpfxs = cpfxs + tuple(x for x in mpfxs if x is not None)
                        harg = (
                            ca[se.handler_param]
                            if (se.handler_param is not None and se.handler_param < len(ca))
                            else None
                        )
                        nhp = _wrapped_param(harg, src, ha)
                        _, h_wrappers = _unwrap_net_http_handler(harg, src)
                        hmw = _middleware_names(h_wrappers, src, raw_imp)
                        hpmw = _proven_middleware_names(h_wrappers, src, raw_imp)
                        has_vp = vp is not None and (vp in mp or any(vp in x for x in fpfxs))
                        entries.append(
                            _RouteTmplEntry(
                                se.method,
                                se.split_methods,
                                fpfxs,
                                mp,
                                nhp,
                                fq if se.handler_param is not None else se.handler_enclosing_fq,
                                hkey(nhp, harg) if se.handler_param is not None else se.handler_key,
                                nc,
                                cmws + tuple(m for m in (*se.auth_mw, *hmw) if m not in cmws),
                                vp if has_vp else None,
                                cpmws + tuple(m for m in (*se.proven_mw, *hpmw) if m not in cpmws),
                            )
                        )
                    commit(start, node)
                    continue
                if (
                    op_ch is None
                    and mn in ("HandleFunc", "Handle")
                    and recv
                    and (
                        "net/http" in raw_imp.get(recv, "")
                        or (
                            recv.lower().endswith(("mux", "router", "http"))
                            and (
                                "net/http" in raw_imp.values()
                                or any("gorilla/mux" in v for v in raw_imp.values())
                            )
                        )
                    )
                ):
                    op_ch = ((), (), ())
                if op_ch is not None and ca:
                    bpfxs, bmws, bpmws = op_ch
                    kind = (
                        "net_http"
                        if mn in ("HandleFunc", "Handle") and r_fw in ("", "net_http", "chi")
                        else r_fw
                    )
                    rc = _decode_route_call(kind, mn, ca, node, src, raw_imp, True)
                    ptmpl = ev(rc.path, lv) if rc is not None else None
                    if rc is not None and ptmpl is not None:
                        hm = rc.method
                        if kind == "net_http":
                            pm = None
                            if ptmpl and isinstance(ptmpl[0], str):
                                pm, head = _split_http_pattern(ptmpl[0])
                                ptmpl = (head, *ptmpl[1:])
                            hm = hm or pm or "ANY"
                        pfx_t, path_t = (
                            ((*bpfxs, ptmpl), (rc.suffix,)) if rc.suffix else (bpfxs, ptmpl)
                        )
                        hp = _wrapped_param(rc.handler, src, ha)
                        entries.append(
                            _RouteTmplEntry(
                                hm or "ANY",
                                rc.split_methods,
                                pfx_t,
                                path_t,
                                hp,
                                fq,
                                hkey(hp, rc.handler),
                                cond,
                                bmws
                                + tuple(
                                    m
                                    for m in _middleware_names(rc.mw, src, raw_imp)
                                    if m not in bmws
                                ),
                                vp,
                                bpmws
                                + tuple(
                                    m
                                    for m in _proven_middleware_names(rc.mw, src, raw_imp)
                                    if m not in bpmws
                                ),
                            )
                        )
                        commit(len(entries) - 1, node)
            pending.extend((c, ar, lv, ha, cond, vp) for c in reversed(node.named_children))
        return entries, suppressed

    def _collect_import_bindings(
        self,
        import_node: Node,
        source_bytes: bytes,
        internal_import_map: dict[str, str],
        local_imports: dict[str, str],
    ) -> list[tuple[Node, str, str]]:
        specs: list[Node] = []
        stack = [import_node]
        while stack:
            cur = stack.pop()
            if cur.type == "import_spec":
                specs.append(cur)
            else:
                stack.extend(reversed(cur.named_children))
        out: list[tuple[Node, str, str]] = []
        for spec in specs:
            raw_path = _unquote_go_string(spec.child_by_field_name("path"), source_bytes)
            if not raw_path:
                continue
            name_node = spec.child_by_field_name("name")
            alias = _get_node_text(name_node, source_bytes).strip() if name_node else ""
            if alias not in (".", "_"):
                local_name = alias or _default_pkg_ident(raw_path)
                if local_name:
                    local_imports[local_name] = internal_import_map.get(raw_path, raw_path)
            out.append((spec, raw_path, alias))
        return out

    def _resolve_type_fqname(
        self, type_text: str, module_name: str, local_imports: dict[str, str]
    ) -> str:
        if "." in type_text:
            head, rest = type_text.split(".", 1)
            if head in local_imports:
                return f"{local_imports[head]}.{rest}"
            return type_text
        return f"{module_name}.{type_text}" if module_name else type_text

    def _analyze_file(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        known_fqnames: set[str],
        known_names: dict[str, str],
        internal_import_map: dict[str, str],
        struct_fields: dict[tuple[str, str], str],
        references: list[dict[str, Any]],
        unresolved_refs: list[dict[str, Any]],
        entrypoints: list[dict[str, Any]],
        facts: list[dict[str, Any]],
        *,
        include_tests: bool = False,
        pkg_consts: dict[tuple[str, str], str] | None = None,
        mount_graph: MountGraph[GoGuard] | None = None,
        ret_types: dict[str, str] | None = None,
        struct_embeds: dict[str, list[str]] | None = None,
        non_callable_fqnames: frozenset[str] = frozenset(),
        route_helpers: dict[str, _RouteHelper] | None = None,
        own_guards: AbstractSet[str] = frozenset(),
        fresh_roots: AbstractSet[NodeId] = frozenset(),
        fresh_root_factories: AbstractSet[str] = frozenset(),
        helper_handlers: dict[tuple[str, int, int], tuple[str, str]] | None = None,
        pending_handlers: list[tuple[dict[str, Any], tuple[str, int, int]]] | None = None,
        dispatch_routers: dict[
            str, tuple[str | None, list[tuple[str, str, str, str, str, int, int]]]
        ]
        | None = None,
    ) -> None:
        mount_graph = mount_graph or MountGraph()
        ret_types = ret_types or {}
        struct_embeds = struct_embeds or {}
        route_helpers = route_helpers or {}
        helper_handlers = {} if helper_handlers is None else helper_handlers
        pending_handlers = [] if pending_handlers is None else pending_handlers
        suppressed_calls = {
            k for h in route_helpers.values() for k in h.suppressed if k[0] == rel_path
        }
        wanted_handler_keys = {
            e.handler_key
            for h in route_helpers.values()
            for e in h.entries
            if e.handler_key is not None and e.handler_key[0] == rel_path
        }
        fn_locals = [frozenset[str]()]  # names bound in the function being visited
        cur_loop_bindings: list[dict[str, Any]] = [{}]
        struct_field_order: dict[str, list[str]] = {}
        pkg_dispatch_tables: dict[
            str, tuple[str, list[tuple[Node | None, dict[str, Node] | Node]]]
        ] = {}
        for top in root.named_children:
            if top.type == "type_declaration":
                for tspec in top.named_children:
                    if tspec.type != "type_spec":
                        continue
                    tn_node = tspec.child_by_field_name("name")
                    tv_node = tspec.child_by_field_name("type")
                    if (
                        tn_node is not None
                        and tv_node is not None
                        and tv_node.type == "struct_type"
                    ):
                        tname = _get_node_text(tn_node, source_bytes).strip()
                        fnames = _struct_field_names(tv_node, source_bytes)
                        if tname and fnames:
                            struct_field_order[tname] = fnames
                            if module_name:
                                struct_field_order[f"{module_name}.{tname}"] = fnames
        for top in root.named_children:
            if top.type == "var_declaration":
                for vspec in top.named_children:
                    if vspec.type != "var_spec":
                        continue
                    vval = vspec.child_by_field_name("value")
                    if vval is None:
                        continue
                    val_nodes = (
                        list(vval.named_children) if vval.type == "expression_list" else [vval]
                    )
                    vnames = [
                        _get_node_text(c, source_bytes).strip()
                        for c in vspec.named_children
                        if c.type == "identifier"
                    ]
                    for vname, rnode in zip(vnames, val_nodes, strict=False):
                        if vname and vname != "_":
                            tbl = _parse_dispatch_table(rnode, source_bytes, struct_field_order)
                            if tbl is not None:
                                pkg_dispatch_tables[vname] = tbl
        pkg_name = _extract_go_package(root, source_bytes)
        imported_pkgs = collect_imported_packages(root, "go", source_bytes)
        is_test = not include_tests and is_test_path(rel_path)
        skip_http_routes = _is_generated_or_excluded_file(rel_path) and not (
            include_tests and is_test_path(rel_path)
        )
        file_imports: dict[str, str] = {}
        raw_imports_by_local: dict[str, str] = {}
        imported_paths: set[str] = set()

        for child in root.named_children:
            if child.type != "import_declaration":
                continue
            for spec, raw_path, alias in self._collect_import_bindings(
                child, source_bytes, internal_import_map, file_imports
            ):
                imported_paths.add(raw_path)
                if alias not in (".", "_"):
                    local_name = alias or _default_pkg_ident(raw_path)
                    if local_name:
                        raw_imports_by_local[local_name] = raw_path
                line = spec.start_point[0] + 1
                col = spec.start_point[1]
                if raw_path in internal_import_map:
                    references.append(
                        {
                            "symbol_fqname": internal_import_map[raw_path],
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
                            "raw_symbol": raw_path,
                            "language": "go",
                            "ref_kind": "import",
                            "ref_role": RefRole.IMPORT.value,
                        }
                    )

        # Check `func main()` in `package main`
        for child in root.named_children:
            if child.type == "function_declaration":
                fname_node = child.child_by_field_name("name")
                if (
                    not is_test
                    and pkg_name == "main"
                    and fname_node is not None
                    and _get_node_text(fname_node, source_bytes).strip() == "main"
                ):
                    main_fq = f"{module_name}.main" if module_name else "main"
                    entrypoints.append(
                        {
                            "kind": "main",
                            "name": "main",
                            "method": None,
                            "route_or_trigger": "package main",
                            "file_path": rel_path,
                            "line": child.start_point[0] + 1,
                            "col": child.start_point[1],
                            "symbol_fqname": main_fq,
                            "auth_symbols_json": "[]",
                            "confidence": "exact",
                        }
                    )

        has_gin = any("gin-gonic/gin" in p for p in imported_paths)
        has_echo = any("labstack/echo" in p for p in imported_paths)
        has_chi = any("go-chi/chi" in p for p in imported_paths)
        has_net_http = "net/http" in imported_paths
        has_gorilla_mux = any("gorilla/mux" in p for p in imported_paths)
        has_cobra = any("spf13/cobra" in p for p in imported_paths)
        has_pocketbase = _has_pocketbase_import(imported_paths)

        seen_refs: set[tuple[str, int, int, str, str]] = set()
        seen_unresolved: set[tuple[str, int, str]] = set()
        seen_eps: set[tuple[str, int, int, str, str]] = set()

        def add_ref(
            fqname: str, line: int, col: int, ref_kind: str, ref_role: str | None = None
        ) -> None:
            key = (rel_path, line, col, fqname, ref_kind)
            if key not in seen_refs:
                seen_refs.add(key)
                references.append(
                    {
                        "symbol_fqname": fqname,
                        "file_path": rel_path,
                        "line": line,
                        "col": col,
                        "ref_kind": ref_kind,
                        "ref_role": ref_role,
                    }
                )

        def add_unresolved(
            raw_symbol: str, line: int, ref_kind: str, ref_role: str | None = None
        ) -> None:
            key = (rel_path, line, raw_symbol)
            if key not in seen_unresolved:
                seen_unresolved.add(key)
                unresolved_refs.append(
                    {
                        "file_path": rel_path,
                        "line": line,
                        "raw_symbol": raw_symbol,
                        "language": "go",
                        "ref_kind": ref_kind,
                        "ref_role": ref_role,
                    }
                )

        def add_ep(ep: dict[str, Any]) -> None:
            if is_test:
                return
            if ep.get("kind") == "http" and skip_http_routes:
                return
            key = (
                ep["kind"],
                int(ep["line"]),
                int(ep.get("col") or 0),
                str(ep.get("method") or ""),
                str(ep["route_or_trigger"]),
            )
            if key not in seen_eps:
                seen_eps.add(key)
                entrypoints.append(ep)

        def resolve_bound_node(node: Node | None) -> Node | None:
            lb = cur_loop_bindings[0]
            if node is None or not lb:
                return node
            if node.type == "identifier":
                bound = lb.get(_get_node_text(node, source_bytes).strip())
                return bound if isinstance(bound, Node) else node
            if node.type == "selector_expression":
                op = node.child_by_field_name("operand")
                fld = node.child_by_field_name("field")
                if op is not None and op.type == "identifier" and fld is not None:
                    bound = lb.get(_get_node_text(op, source_bytes).strip())
                    fname = _get_node_text(fld, source_bytes).strip()
                    if isinstance(bound, dict) and fname in bound:
                        return bound[fname]
            return node

        def eval_str(node: Node | None, _depth: int = 0) -> str | None:
            if node is None or _depth > 8:
                return None
            if cur_loop_bindings[0]:
                resolved = resolve_bound_node(node)
                if resolved is not node:
                    return eval_str(resolved, _depth + 1)
                if node.type == "parenthesized_expression" and node.named_children:
                    return eval_str(node.named_children[0], _depth + 1)
                if node.type == "binary_expression":
                    op = node.child_by_field_name("operator")
                    if op is not None and _get_node_text(op, source_bytes).strip() == "+":
                        lhs = eval_str(node.child_by_field_name("left"), _depth + 1)
                        rhs = eval_str(node.child_by_field_name("right"), _depth + 1)
                        if lhs is not None and rhs is not None:
                            return lhs + rhs
                        return None
            consts = pkg_consts or {}
            return _eval_go_string_expr(
                node, source_bytes, module_name, file_imports, consts.get, fn_locals[0]
            )

        def compose_chain(
            node_id: NodeId | None,
            inline_pfx: str,
            inline_known: bool,
            route_path: str,
            order_pos: int,
        ) -> list[ComposedPath[GoGuard]]:
            if not inline_known:
                suffix = _join_route(inline_pfx, route_path)
                return [
                    ComposedPath(
                        full_path=suffix,
                        prefix_unknown=True,
                        guards=(),
                        login_decidable=False,
                    )
                ]
            joined = _join_route(inline_pfx, route_path)
            if node_id is None:
                return [
                    ComposedPath(
                        full_path=joined,
                        prefix_unknown=False,
                        guards=(),
                        login_decidable=True,
                    )
                ]
            return mount_graph.compose_route(node_id, path=joined, order_pos=order_pos)

        def proven_names(
            nodes: list[Node],
            ltypes: dict[str, str] | None = None,
            recv_struct: str | None = None,
        ) -> list[str]:
            """Middleware that surely refuses strangers: known libraries, and module's own."""
            aliased = [_go_mw_alias(n, source_bytes) for n in nodes]
            names = _proven_middleware_names(aliased, source_bytes, raw_imports_by_local)
            lt = ltypes or {}
            for n in aliased:
                fn = n.child_by_field_name("function") if n.type == "call_expression" else n
                if fn is None or fn.type not in ("identifier", "selector_expression"):
                    continue
                txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
                if not txt or txt in names:
                    continue
                head, _, rest = txt.partition(".")
                if head in fn_locals[0] and (not rest or head not in lt):
                    continue
                fq, is_int = resolve_callee(txt, lt, recv_struct, allow_known_names=False)
                if is_int and fq in own_guards:
                    names.append(txt)
            return names

        def forget(names: Node | None, router_auth: dict[str, tuple[list[str], list[str]]]) -> None:
            """Drop the proof of every router these names may now stand for."""
            for n in names.named_children if names else ():
                if n.type in ("identifier", "selector_expression", "unary_expression"):
                    name = _get_node_text(n, source_bytes).strip("*() ") + "."
                    for key, (_, proven) in router_auth.items():
                        if name.startswith(f"{key}.") or key.startswith(name):
                            proven.clear()

        def resolve_chain(
            node: Node | None,
            routers: dict[str, Router],
            auth: dict[str, tuple[list[str], list[str]]],
            local_types: dict[str, str] | None = None,
            recv_struct_fq: str | None = None,
            enclosing_fq: str | None = None,
        ) -> tuple[str, NodeId | None, str, bool, list[str], list[str]] | None:
            """Resolve a ``r.Group(p).Use(mw)`` chain to ``(fw, nid, pfx, known, auth, proven)``."""
            if node is None or node.type != "call_expression":
                txt = re.sub(r"\s+", "", _get_node_text(node, source_bytes)) if node else ""
                if txt in routers:
                    mws, pmws = auth.get(txt, ([], []))
                    fw, nid = routers[txt]
                    return (fw, nid, "", True, list(mws), list(pmws))
                if (
                    node is not None
                    and node.type == "selector_expression"
                    and (
                        sf := _struct_field_router_info(
                            txt,
                            local_types or {},
                            recv_struct_fq,
                            struct_fields,
                            has_pocketbase=has_pocketbase,
                            raw_imports=raw_imports_by_local,
                        )
                    )
                    is not None
                ):
                    fw, _ = sf
                    return (fw, (rel_path, enclosing_fq or "", txt), "", True, [], [])
                return None
            if (ctor_fw := router_info_from_rhs(node)) is not None:
                return (ctor_fw, None, "", True, [], [])
            fn = node.child_by_field_name("function")
            if fn is None or fn.type != "selector_expression":
                return None
            operand = fn.child_by_field_name("operand")
            mname = _get_node_text(fn.child_by_field_name("field"), source_bytes)
            args = _arg_nodes(node.child_by_field_name("arguments"))
            if operand is not None and operand.type != "call_expression":
                fn_txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
                fq, _ = resolve_callee(
                    fn_txt, local_types or {}, recv_struct_fq, allow_known_names=False
                )
                if fq in known_fqnames and fq not in non_callable_fqnames:
                    if mname not in (
                        "Group",
                        "Use",
                        "With",
                        "PathPrefix",
                        "Subrouter",
                        "Methods",
                        "BindFunc",
                        "Bind",
                    ):
                        return None
                    sub_pfx = ""
                    if mname in ("Group", "PathPrefix") and args:
                        sub_pfx = eval_str(args[0]) or ""
                    ret_type = re.sub(r"/v\d+\.", ".", ret_types.get(fq, ""))
                    ret_fw = router_info_from_type(ret_type) or ""
                    return (ret_fw, None, sub_pfx, False, [], [])
            base = resolve_chain(
                operand,
                routers,
                auth,
                local_types,
                recv_struct_fq,
                enclosing_fq,
            )
            if base is None or (
                mname not in ("Group", "Use", "With", "PathPrefix", "Subrouter", "Methods")
                and not (base[0] == "gin" and mname in _GIN_CHAIN)
                and not (base[0] == "pocketbase" and mname in ("BindFunc", "Bind"))
            ):
                return None
            fw, nid, pfx, known, mws, pmws = base
            if mname in ("Group", "PathPrefix"):
                sub = eval_str(args[0]) if args else ""
                if sub is None:
                    pfx, known = "", False
                else:
                    pfx = _join_route(pfx, sub) if pfx else sub
                args = args[1:] if mname == "Group" else []
            elif mname in ("Subrouter", "Methods") or (base[0] == "gin" and mname in _GIN_CHAIN):
                args = []
            return (
                fw,
                nid,
                pfx,
                known,
                mws
                + [
                    m
                    for m in _middleware_names(args, source_bytes, raw_imports_by_local)
                    if m not in mws
                ],
                pmws
                + [m for m in proven_names(args, local_types, recv_struct_fq) if m not in pmws],
            )

        def _resolve_promoted_method(base_type: str, rest: str) -> tuple[str, bool] | None:
            cand = f"{base_type}.{rest}"
            if cand in known_fqnames or not struct_embeds:
                return None
            seen_emb: set[str] = {base_type}
            queue = list(struct_embeds.get(base_type, ()))
            while queue:
                emb = queue.pop(0)
                if emb in seen_emb:
                    continue
                seen_emb.add(emb)
                emb_cand = f"{emb}.{rest}"
                if emb_cand in known_fqnames:
                    return emb_cand, True
                queue.extend(struct_embeds.get(emb, ()))
            return None

        def resolve_callee(
            fn_text: str,
            local_types: dict[str, str],
            recv_struct_fq: str | None,
            *,
            allow_known_names: bool = True,
        ) -> tuple[str, bool]:
            """Return ``(resolved_fqname, is_internal)``."""
            parts = fn_text.split(".")
            head = parts[0]
            # 1. Local variable / parameter type binding
            if head in local_types:
                cur_type = local_types[head]
                idx = 1
                while idx < len(parts) - 1 and (cur_type, parts[idx]) in struct_fields:
                    cur_type = struct_fields[(cur_type, parts[idx])]
                    idx += 1
                if idx < len(parts):
                    rest = ".".join(parts[idx:])
                    if (promoted := _resolve_promoted_method(cur_type, rest)) is not None:
                        return promoted
                    cand = f"{cur_type}.{rest}"
                    return cand, cand in known_fqnames
                return cur_type, cur_type in known_fqnames

            # 2. Method receiver field shortcut
            if recv_struct_fq and len(parts) >= 2 and (recv_struct_fq, head) in struct_fields:
                field_type = struct_fields[(recv_struct_fq, head)]
                rest = ".".join(parts[1:])
                if (promoted := _resolve_promoted_method(field_type, rest)) is not None:
                    return promoted
                cand = f"{field_type}.{rest}"
                return cand, cand in known_fqnames

            # 3. File imports (internal or external package)
            if head in file_imports:
                target_pkg = file_imports[head]
                rest = ".".join(parts[1:])
                cand = f"{target_pkg}.{rest}" if rest else target_pkg
                is_int = raw_imports_by_local.get(head) in internal_import_map
                return cand, is_int or cand in known_fqnames

            # 4. Same-package function call
            same_pkg = f"{module_name}.{fn_text}" if module_name else fn_text
            if same_pkg in known_fqnames:
                return same_pkg, True
            if allow_known_names and "." not in fn_text and fn_text in known_names:
                return known_names[fn_text], True
            return fn_text, False

        def _is_indexed_callable(fq: str, is_int: bool) -> bool:
            return is_int and fq in known_fqnames and fq not in non_callable_fqnames

        def _is_handler_adapter(fn_txt: str) -> bool:
            head, _, tail = fn_txt.rpartition(".")
            if not head:
                return tail == "HandlerFunc"
            pkg = raw_imports_by_local.get(head, "")
            if tail == "HandlerFunc":
                return pkg == "net/http"
            return tail in ("WrapF", "WrapH") and pkg.endswith("gin-gonic/gin")

        def _callee_head(node: Node | None) -> str:
            while node is not None:
                if node.type == "identifier":
                    return _get_node_text(node, source_bytes)
                if node.type in ("call_expression", "type_instantiation_expression"):
                    node = node.child_by_field_name("function")
                elif node.type == "selector_expression":
                    node = node.child_by_field_name("operand")
                else:
                    return ""
            return ""

        def resolve_fn_node(
            fn_node: Node,
            local_types: dict[str, str],
            recv_struct_fq: str | None,
        ) -> tuple[str, bool]:
            if fn_node.type == "type_instantiation_expression":
                inner = fn_node.child_by_field_name("function")
                if inner is not None:
                    fn_node = inner
            if fn_node.type == "selector_expression":
                op = fn_node.child_by_field_name("operand")
                fld = fn_node.child_by_field_name("field")
                if op is not None and fld is not None and op.type == "call_expression":
                    inner_fn = op.child_by_field_name("function")
                    if inner_fn is not None:
                        inner_fq, _ = resolve_fn_node(inner_fn, local_types, recv_struct_fq)
                        ret_type = ret_types.get(inner_fq)
                        if ret_type:
                            fld_txt = _get_node_text(fld, source_bytes).strip()
                            if (
                                promoted := _resolve_promoted_method(ret_type, fld_txt)
                            ) is not None:
                                return promoted
                            cand = f"{ret_type}.{fld_txt}"
                            return cand, cand in known_fqnames
            fn_txt = re.sub(r"\s+", "", _get_node_text(fn_node, source_bytes))
            return resolve_callee(fn_txt, local_types, recv_struct_fq)

        def _indexed_callee(
            call_node: Node, local_types: dict[str, str], recv_struct_fq: str | None
        ) -> tuple[str, str] | None:
            fn = call_node.child_by_field_name("function")
            if fn is not None and fn.type == "type_instantiation_expression":
                fn = fn.child_by_field_name("function")
            if fn is None or fn.type not in ("identifier", "selector_expression"):
                return None
            fn_txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
            fq, is_int = resolve_fn_node(fn, local_types, recv_struct_fq)
            if _is_indexed_callable(fq, is_int):
                return fn_txt.rsplit(".", 1)[-1], fq
            return None

        def _func_literal_param_names(func_lit: Node) -> set[str]:
            params_node = func_lit.child_by_field_name("parameters")
            if params_node is None:
                return set()
            return {
                _get_node_text(n, source_bytes)
                for decl in params_node.named_children
                for n in decl.children_by_field_name("name")
            }

        def _single_call_in_func_literal(
            func_lit: Node, local_types: dict[str, str], recv_struct_fq: str | None
        ) -> tuple[str, str] | None:
            body = func_lit.child_by_field_name("body")
            stmts = [c for c in body.named_children if c.type != "comment"] if body else []
            if len(stmts) != 1:
                return None
            expr: Node | None = None
            if stmts[0].type == "expression_statement" and stmts[0].named_children:
                expr = stmts[0].named_children[0]
            elif stmts[0].type == "return_statement":
                ret_exprs = [c for c in stmts[0].named_children if c.type != "comment"]
                if len(ret_exprs) == 1 and ret_exprs[0].type == "expression_list":
                    ret_exprs = [c for c in ret_exprs[0].named_children if c.type != "comment"]
                if len(ret_exprs) == 1:
                    expr = ret_exprs[0]
            if expr is not None and expr.type == "call_expression":
                param_names = _func_literal_param_names(func_lit)
                if _callee_head(expr.child_by_field_name("function")) in param_names:
                    return None
                inner_types = (
                    {k: v for k, v in local_types.items() if k not in param_names}
                    if param_names
                    else local_types
                )
                return _indexed_callee(expr, inner_types, recv_struct_fq)
            return None

        def wrapped_handler(
            call_node: Node, local_types: dict[str, str], recv_struct_fq: str | None
        ) -> tuple[str, str] | None:
            for raw_arg in _arg_nodes(call_node.child_by_field_name("arguments")):
                arg = resolve_bound_node(raw_arg) or raw_arg
                if arg.type in ("identifier", "selector_expression"):
                    txt = re.sub(r"\s+", "", _get_node_text(arg, source_bytes))
                    fq, is_int = resolve_fn_node(arg, local_types, recv_struct_fq)
                    if _is_indexed_callable(fq, is_int):
                        return txt.rsplit(".", 1)[-1], fq
                elif (
                    arg.type == "call_expression"
                    and (inner := wrapped_handler(arg, local_types, recv_struct_fq))
                ) or (
                    arg.type == "func_literal"
                    and (inner := _single_call_in_func_literal(arg, local_types, recv_struct_fq))
                ):
                    return inner
            return None

        def _nested_call_handler(
            call_node: Node, local_types: dict[str, str], recv_struct_fq: str | None
        ) -> tuple[str, str] | None:
            for arg in _arg_nodes(call_node.child_by_field_name("arguments")):
                if arg.type == "call_expression":
                    if (hit := _indexed_callee(arg, local_types, recv_struct_fq)) is not None:
                        return hit
                    if (hit := _nested_call_handler(arg, local_types, recv_struct_fq)) is not None:
                        return hit
            return None

        def resolve_handler(
            arg_node: Node | None,
            enclosing_fq: str | None,
            local_types: dict[str, str],
            recv_struct_fq: str | None,
        ) -> tuple[str, str | None]:
            arg_node = resolve_bound_node(arg_node)
            if arg_node is None:
                return "", enclosing_fq
            fallback = (
                enclosing_fq.rsplit(".", 1)[-1] if enclosing_fq else "handler",
                enclosing_fq,
            )
            if arg_node.type == "func_literal":
                body = arg_node.child_by_field_name("body")
                stmts = [c for c in body.named_children if c.type != "comment"] if body else []
                if len(stmts) != 1 or stmts[0].type != "expression_statement":
                    return fallback
                expr = stmts[0].named_children[0] if stmts[0].named_children else None
                if expr is None or expr.type != "call_expression":
                    return fallback
                param_names = _func_literal_param_names(arg_node)
                call_args = _arg_nodes(expr.child_by_field_name("arguments"))
                target = expr.child_by_field_name("function")
                if (
                    not param_names
                    or not call_args
                    or not all(
                        a.type == "identifier" and _get_node_text(a, source_bytes) in param_names
                        for a in call_args
                    )
                    or _callee_head(target) in param_names
                ):
                    return fallback
                inner = target if target is not None and target.type == "call_expression" else expr
                inner_types = (
                    {k: v for k, v in local_types.items() if k not in param_names}
                    if param_names
                    else local_types
                )
                return resolve_handler(inner, enclosing_fq, inner_types, recv_struct_fq)
            if arg_node.type == "call_expression":
                fn = arg_node.child_by_field_name("function")
                if fn is not None and fn.type == "type_instantiation_expression":
                    fn = fn.child_by_field_name("function")
                if fn is None or fn.type not in ("identifier", "selector_expression"):
                    return fallback
                fn_txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
                c_args = _arg_nodes(arg_node.child_by_field_name("arguments"))
                if _is_handler_adapter(fn_txt) and len(c_args) == 1:
                    return resolve_handler(c_args[0], enclosing_fq, local_types, recv_struct_fq)
                if (wrapped := wrapped_handler(arg_node, local_types, recv_struct_fq)) is not None:
                    return wrapped
                if (outer := _indexed_callee(arg_node, local_types, recv_struct_fq)) is not None:
                    return outer
                nested = _nested_call_handler(arg_node, local_types, recv_struct_fq)
                if nested is not None:
                    return nested
                return fallback
            if arg_node.type in ("identifier", "selector_expression"):
                txt = re.sub(r"\s+", "", _get_node_text(arg_node, source_bytes))
                fq, is_int = resolve_fn_node(arg_node, local_types, recv_struct_fq)
                if _is_indexed_callable(fq, is_int):
                    return txt.rsplit(".", 1)[-1], fq
            return fallback

        def router_info_from_type(type_text: str) -> str | None:
            return _is_router_type(
                type_text,
                has_pocketbase=has_pocketbase,
                raw_imports=raw_imports_by_local,
            )

        def embedded_gin_fw(resolved_type: str) -> str | None:
            if not resolved_type or any(
                f"{resolved_type}.{m}" in known_fqnames
                or (resolved_type, m) in (struct_fields or {})
                for m in _EMBED_SHADOW_METHODS
            ):
                return None
            return next(
                (
                    "gin"
                    for b in (struct_embeds or {}).get(resolved_type, ())
                    if router_info_from_type(re.sub(r"/v\d+\.", ".", b)) == "gin"
                ),
                None,
            )

        def router_info_from_rhs(node: Node | None) -> str | None:
            return _router_info_from_ctor_call(
                node, source_bytes, raw_imports_by_local, has_pocketbase=has_pocketbase
            )

        def is_proven_non_router_type(resolved_type: str) -> bool:
            if not resolved_type:
                return False
            if any(pkg in resolved_type for pkg in _NON_ROUTER_PACKAGES):
                return True
            return resolved_type in struct_embeds and not struct_embeds[resolved_type]

        def seed_param_types(
            params_node: Node | None,
            local_types: dict[str, str],
            routers: dict[str, Router],
            router_auth: dict[str, tuple[list[str], list[str]]] | None = None,
            cobra_cmd_runs: dict[str, str] | None = None,
            enclosing_fq: str | None = None,
            non_router_vars: set[str] | None = None,
            dispatch_tables: dict[str, tuple[str, list[tuple[Node | None, dict[str, Node] | Node]]]]
            | None = None,
            env_path_vars: set[str] | None = None,
        ) -> None:
            if params_node is None:
                return
            for pdecl in params_node.named_children:
                if pdecl.type not in ("parameter_declaration", "variadic_parameter_declaration"):
                    continue
                if env_path_vars is not None:
                    for sub in pdecl.named_children:
                        if sub.type == "identifier":
                            pname = _get_node_text(sub, source_bytes).strip()
                            if pname and pname != "_":
                                env_path_vars.discard(pname)
                tnode = pdecl.child_by_field_name("type")
                ttext = _unwrap_type_name(tnode, source_bytes)
                if not ttext:
                    continue
                resolved_type = self._resolve_type_fqname(ttext, module_name, file_imports)
                r_fw = router_info_from_type(ttext) or embedded_gin_fw(resolved_type)
                is_pb_serve_event = ttext.endswith(".ServeEvent") and (
                    has_pocketbase
                    or "pocketbase/core" in raw_imports_by_local.get(ttext.split(".", 1)[0], "")
                )
                for sub in pdecl.named_children:
                    if sub.type == "identifier":
                        pname = _get_node_text(sub, source_bytes).strip()
                        if pname and pname != "_":
                            local_types[pname] = resolved_type
                            if cobra_cmd_runs is not None:
                                cobra_cmd_runs.pop(pname, None)
                            if dispatch_tables is not None:
                                dispatch_tables.pop(pname, None)
                            if r_fw is not None:
                                routers[pname] = (
                                    r_fw,
                                    (rel_path, enclosing_fq or "", sub.start_byte),
                                )
                                if non_router_vars is not None:
                                    non_router_vars.discard(pname)
                                if router_auth is not None:
                                    router_auth.pop(pname, None)
                            else:
                                routers.pop(pname, None)
                                if (
                                    non_router_vars is not None
                                    and not is_pb_serve_event
                                    and is_proven_non_router_type(resolved_type)
                                ):
                                    non_router_vars.add(pname)
                                if router_auth is not None:
                                    router_auth.pop(pname, None)
                            if is_pb_serve_event:
                                routers[f"{pname}.Router"] = (
                                    "pocketbase",
                                    (rel_path, enclosing_fq or "", f"{pname}.Router"),
                                )
                                if router_auth is not None:
                                    router_auth[f"{pname}.Router"] = ([], [])

        def instantiate_route_helper(
            helper: _RouteHelper,
            call_node: Node,
            args: list[Node],
            enclosing_fq: str | None,
            local_types: dict[str, str],
            recv_struct_fq: str | None,
            routers: dict[str, Router],
            router_auth: dict[str, tuple[list[str], list[str]]],
            env_path_vars: AbstractSet[str] = frozenset(),
        ) -> None:
            if helper.router_param is None:
                fw, base_nid, inline_pfx, inline_known, base_auth, base_proven = (
                    "net_http",
                    None,
                    "",
                    True,
                    [],
                    [],
                )
            else:
                if helper.router_param >= len(args):
                    return
                chain = resolve_chain(
                    args[helper.router_param],
                    routers,
                    router_auth,
                    local_types,
                    recv_struct_fq,
                    enclosing_fq,
                )
                if chain is None:
                    return
                fw, base_nid, inline_pfx, inline_known, base_auth, base_proven = chain
            line, col = call_node.start_point[0] + 1, call_node.start_point[1]
            for e in helper.entries:
                if e.cond is not None:
                    b_i, want = e.cond
                    if b_i >= len(args):
                        continue
                    bt = _get_node_text(args[b_i], source_bytes).strip()
                    if bt not in ("true", "false") or (bt == "true") != want:
                        continue
                need = {
                    p
                    for pt in (*e.prefix_tmpls, e.path_tmpl)
                    for p in pt
                    if isinstance(p, int) and p != e.variadic_param
                }
                vals = {p: eval_str(args[p]) if p < len(args) else None for p in need}
                if any(
                    v is None
                    and not (
                        p < len(args)
                        and _is_explicit_dynamic_path(
                            args[p], source_bytes, raw_imports_by_local, env_path_vars
                        )
                    )
                    for p, v in vals.items()
                ):
                    continue
                fixed_unknown = any(v is None for v in vals.values())
                fixed = {p: (v if v is not None else "<unknown>") for p, v in vals.items()}
                if e.variadic_param is not None:
                    subs_list: list[tuple[dict[int, str], bool]] = []
                    for a in args[e.variadic_param :]:
                        s = eval_str(a)
                        if s is None:
                            if _is_explicit_dynamic_path(
                                a, source_bytes, raw_imports_by_local, env_path_vars
                            ):
                                subs_list.append(({**fixed, e.variadic_param: "<unknown>"}, True))
                        else:
                            subs_list.append(({**fixed, e.variadic_param: s}, fixed_unknown))
                else:
                    subs_list = [(fixed, fixed_unknown)]
                if not subs_list:
                    continue
                call_mw: list[str] = []
                call_pmw: list[str] = []
                if e.handler_param is not None and e.handler_param < len(args):
                    h_arg = resolve_bound_node(args[e.handler_param]) or args[e.handler_param]
                    h_name, h_fq = resolve_handler(h_arg, enclosing_fq, local_types, recv_struct_fq)
                    _, h_wrappers = _unwrap_net_http_handler(h_arg, source_bytes)
                    call_mw = _middleware_names(h_wrappers, source_bytes, raw_imports_by_local)
                    call_pmw = proven_names(h_wrappers, local_types, recv_struct_fq)
                elif _is_indexed_callable(e.handler_enclosing_fq, True):
                    h_fq = e.handler_enclosing_fq
                    h_name = h_fq.rsplit(".", 1)[-1]
                else:
                    h_fq = enclosing_fq
                    h_name = enclosing_fq.rsplit(".", 1)[-1] if enclosing_fq else "handler"
                for subs, entry_path_unknown in subs_list:
                    cur = ""
                    for pt in e.prefix_tmpls:
                        cur = _join_route(cur, _render_tmpl(pt, subs))
                    raw_sub = _render_tmpl(e.path_tmpl, subs)
                    entry_method = e.method
                    if fw == "net_http" and entry_method == "ANY":
                        pm, clean_sub = _split_http_pattern(raw_sub)
                        if pm:
                            entry_method = pm
                            raw_sub = clean_sub
                    methods = entry_method.split(",") if e.split_methods else [entry_method]
                    sub_route = _join_route(cur, raw_sub)
                    for cp in compose_chain(
                        base_nid, inline_pfx, inline_known, sub_route, call_node.start_byte
                    ):
                        route = cp.full_path
                        if entry_path_unknown or cp.prefix_unknown or not cp.login_decidable:
                            ep_auth_syms = []
                            ep_proven_syms = []
                            if not entry_path_unknown and not cp.cycle_detected:
                                for guard_entries in cp.guards:
                                    for m, is_p in guard_entries:
                                        if m not in ep_auth_syms:
                                            ep_auth_syms.append(m)
                                        if is_p and m not in ep_proven_syms:
                                            ep_proven_syms.append(m)
                                for m in call_pmw:
                                    if m not in ep_auth_syms:
                                        ep_auth_syms.append(m)
                                    if m not in ep_proven_syms:
                                        ep_proven_syms.append(m)
                            if ep_proven_syms:
                                ep_auth_status = AUTH_STATUS_PROTECTED
                                ep_auth_reason = None
                            else:
                                ep_auth_syms = []
                                ep_auth_status = AUTH_STATUS_NOT_DETERMINED
                                ep_auth_reason = AUTH_REASON_UNRESOLVED_GUARD
                            conf = "partial"
                        else:
                            ep_auth_syms = list(base_auth)
                            ep_proven_syms = list(base_proven)
                            for guard_entries in cp.guards:
                                for m, is_p in guard_entries:
                                    if m not in ep_auth_syms:
                                        ep_auth_syms.append(m)
                                    if is_p and m not in ep_proven_syms:
                                        ep_proven_syms.append(m)
                            for m in (
                                *ep_proven_syms,
                                *e.auth_mw,
                                *e.proven_mw,
                                *call_mw,
                                *call_pmw,
                            ):
                                if m not in ep_auth_syms:
                                    ep_auth_syms.append(m)
                            for m in (*e.proven_mw, *call_pmw):
                                if m not in ep_proven_syms:
                                    ep_proven_syms.append(m)
                            ep_auth_status, ep_auth_reason = _go_auth_status_and_reason(
                                ep_auth_syms, ep_proven_syms, framework=fw
                            )
                            conf = "exact"
                        for method in methods:
                            ep = {
                                "kind": "http",
                                "name": h_name or route,
                                "method": method,
                                "route_or_trigger": route,
                                "file_path": rel_path,
                                "line": line,
                                "col": col,
                                "symbol_fqname": h_fq,
                                "auth_symbols_json": json.dumps(ep_auth_syms),
                                "auth_status": ep_auth_status,
                                "auth_status_reason": ep_auth_reason,
                                "confidence": conf,
                            }
                            add_ep(ep)
                            if e.handler_param is None and e.handler_key is not None:
                                pending_handlers.append((ep, e.handler_key))

        def visit_block(
            node: Node,
            enclosing_fq: str | None,
            recv_struct_fq: str | None,
            local_types: dict[str, str],
            routers: dict[str, Router],
            router_auth: dict[str, tuple[list[str], list[str]]],
            cobra_cmd_runs: dict[str, str],
            non_router_vars: set[str] | None = None,
            dispatch_tables: dict[str, tuple[str, list[tuple[Node | None, dict[str, Node] | Node]]]]
            | None = None,
            env_path_vars: set[str] | None = None,
        ) -> None:
            # Statements in a block are visited in source order so `v1 := r.Group(...)`
            # and `r.Use(auth)` propagate sequentially.
            if non_router_vars is None:
                non_router_vars = set()
            if dispatch_tables is None:
                dispatch_tables = dict(pkg_dispatch_tables)
            if env_path_vars is None:
                env_path_vars = set()
            if node.type in _GO_SCOPE_NODES:
                routers, local_types = dict(routers), dict(local_types)
                cobra_cmd_runs = dict(cobra_cmd_runs)
                non_router_vars = set(non_router_vars)
                dispatch_tables = dict(dispatch_tables)
                env_path_vars = set(env_path_vars)
                # A name declared in here ends here; the lists inside stay shared.
                for name in routers:
                    router_auth.setdefault(name, ([], []))
                router_auth = dict(router_auth)
            if node.type in ("assignment_statement", "range_clause", "var_spec"):
                forget(node.child_by_field_name("left") or node, router_auth)
            if node.type == "func_literal":
                router_auth = {k: (list(m), list(p)) for k, (m, p) in router_auth.items()}
                seed_param_types(
                    node.child_by_field_name("parameters"),
                    local_types,
                    routers,
                    router_auth,
                    cobra_cmd_runs,
                    enclosing_fq=enclosing_fq,
                    non_router_vars=non_router_vars,
                    dispatch_tables=dispatch_tables,
                    env_path_vars=env_path_vars,
                )
                ps = node.child_by_field_name("parameters")
                for param in ps.named_children if ps else ():
                    forget(param, router_auth)
            if node.type == "short_var_declaration":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and right is not None:
                    lhs_nodes = [c for c in left.named_children if c.type == "identifier"]
                    rhs_nodes = list(right.named_children)
                    for idx, lnode in enumerate(lhs_nodes):
                        lname = _get_node_text(lnode, source_bytes).strip()
                        if not lname or lname == "_":
                            continue
                        cobra_cmd_runs.pop(lname, None)
                        rnode = (
                            rhs_nodes[idx]
                            if idx < len(rhs_nodes)
                            else (rhs_nodes[0] if len(rhs_nodes) == 1 else None)
                        )
                        if rnode is None:
                            continue
                        bound_router = False
                        if (
                            chain := resolve_chain(
                                rnode,
                                routers,
                                router_auth,
                                local_types,
                                recv_struct_fq,
                                enclosing_fq,
                            )
                        ) is not None and chain[0]:
                            routers[lname] = (
                                chain[0],
                                (rel_path, enclosing_fq or "", lnode.start_byte),
                            )
                            router_auth[lname] = (chain[4], chain[5])
                            bound_router = True
                        elif (r_fw := router_info_from_rhs(rnode)) is not None:
                            routers[lname] = (
                                r_fw,
                                (rel_path, enclosing_fq or "", lnode.start_byte),
                            )
                            router_auth.pop(lname, None)
                            bound_router = True
                        elif lname in router_auth:
                            router_auth[lname] = (router_auth[lname][0], [])
                        unwrapped = (
                            rnode.child_by_field_name("operand")
                            if rnode.type == "unary_expression"
                            else rnode
                        )
                        if unwrapped is not None and unwrapped.type == "call_expression":
                            fn = unwrapped.child_by_field_name("function")
                            if fn is not None:
                                fq, _ = resolve_fn_node(fn, local_types, recv_struct_fq)
                                resolved_ret = ret_types.get(fq, fq) if idx < len(rhs_nodes) else fq
                                local_types[lname] = resolved_ret
                                # ".../chi/v5.Mux" names the same type as ".../chi.Mux".
                                ret_type = re.sub(r"/v\d+\.", ".", resolved_ret)
                                ret_fw = router_info_from_type(ret_type) or embedded_gin_fw(
                                    resolved_ret
                                )
                                if not bound_router and ret_fw is not None:
                                    routers[lname] = (
                                        ret_fw,
                                        (rel_path, enclosing_fq or "", lnode.start_byte),
                                    )
                                    router_auth.pop(lname, None)
                                    non_router_vars.discard(lname)
                                    bound_router = True
                                elif not bound_router and (
                                    is_proven_non_router_type(resolved_ret)
                                    or any(pkg in fq for pkg in _NON_ROUTER_PACKAGES)
                                ):
                                    non_router_vars.add(lname)
                        elif unwrapped is not None and unwrapped.type == "composite_literal":
                            tnode = unwrapped.child_by_field_name("type")
                            ttext = _unwrap_type_name(tnode, source_bytes)
                            if ttext:
                                resolved_lit = self._resolve_type_fqname(
                                    ttext, module_name, file_imports
                                )
                                local_types[lname] = resolved_lit
                                lit_fw = router_info_from_type(ttext) or embedded_gin_fw(
                                    resolved_lit
                                )
                                lit_nid = (rel_path, enclosing_fq or "", lnode.start_byte)
                                if lit_fw is None and lit_nid in fresh_roots:
                                    lit_fw = next(
                                        (
                                            fw
                                            for b in struct_embeds.get(resolved_lit, ())
                                            if (fw := router_info_from_type(b)) is not None
                                        ),
                                        None,
                                    )
                                if not bound_router and lit_fw is not None:
                                    routers[lname] = (lit_fw, lit_nid)
                                    router_auth.pop(lname, None)
                                    non_router_vars.discard(lname)
                                    bound_router = True
                                elif not bound_router and is_proven_non_router_type(resolved_lit):
                                    non_router_vars.add(lname)
                        if not bound_router:
                            routers.pop(lname, None)
                            router_auth.pop(lname, None)
                        else:
                            non_router_vars.discard(lname)
                        tbl = _parse_dispatch_table(unwrapped, source_bytes, struct_field_order)
                        if tbl is not None:
                            dispatch_tables[lname] = tbl
                        else:
                            dispatch_tables.pop(lname, None)
                        if idx < len(rhs_nodes) and _is_env_call(
                            unwrapped, source_bytes, raw_imports_by_local
                        ):
                            env_path_vars.add(lname)
                        else:
                            env_path_vars.discard(lname)

            elif node.type == "var_spec":
                tnode = node.child_by_field_name("type")
                ttext = _unwrap_type_name(tnode, source_bytes)
                resolved = (
                    self._resolve_type_fqname(ttext, module_name, file_imports) if ttext else ""
                )
                r_fw = (
                    (router_info_from_type(ttext) or embedded_gin_fw(resolved)) if ttext else None
                )
                vval = node.child_by_field_name("value")
                val_nodes = (
                    list(vval.named_children)
                    if vval is not None and vval.type == "expression_list"
                    else ([vval] if vval is not None else [])
                )
                v_idx = 0
                for sub in node.named_children:
                    if sub.type == "identifier":
                        vname = _get_node_text(sub, source_bytes).strip()
                        rnode = val_nodes[v_idx] if v_idx < len(val_nodes) else None
                        v_idx += 1
                        if vname and vname != "_":
                            if resolved:
                                local_types[vname] = resolved
                            if r_fw is not None:
                                routers[vname] = (
                                    r_fw,
                                    (rel_path, enclosing_fq or "", sub.start_byte),
                                )
                                router_auth.pop(vname, None)
                                non_router_vars.discard(vname)
                            else:
                                routers.pop(vname, None)
                                router_auth.pop(vname, None)
                                if ttext and is_proven_non_router_type(resolved):
                                    non_router_vars.add(vname)
                            tbl = _parse_dispatch_table(rnode, source_bytes, struct_field_order)
                            if tbl is not None:
                                dispatch_tables[vname] = tbl
                            else:
                                dispatch_tables.pop(vname, None)
                            if _is_env_call(rnode, source_bytes, raw_imports_by_local):
                                env_path_vars.add(vname)
                            else:
                                env_path_vars.discard(vname)

            elif node.type == "assignment_statement":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                op = node.child_by_field_name("operator")
                if left is not None and op is not None and op.text == b"=":
                    rhs_nodes = list(right.named_children) if right is not None else []
                    for idx, lnode in enumerate(left.named_children):
                        if lnode.type == "identifier":
                            lname = _get_node_text(lnode, source_bytes).strip()
                            if lname and lname != "_":
                                rnode = rhs_nodes[idx] if idx < len(rhs_nodes) else None
                                if _is_env_call(rnode, source_bytes, raw_imports_by_local):
                                    env_path_vars.add(lname)
                                else:
                                    env_path_vars.discard(lname)

            elif node.type == "range_clause":
                r_left = node.child_by_field_name("left")
                if r_left is not None:
                    lhs_nodes = [r_left] if r_left.type == "identifier" else r_left.named_children
                    for c in lhs_nodes:
                        if c.type == "identifier":
                            lname = _get_node_text(c, source_bytes).strip()
                            if lname and lname != "_":
                                env_path_vars.discard(lname)

            elif node.type == "for_statement":
                rc_node = next((c for c in node.named_children if c.type == "range_clause"), None)
                fbody = node.child_by_field_name("body")
                if rc_node is not None and fbody is not None:
                    r_right = rc_node.child_by_field_name("right")
                    r_left = rc_node.child_by_field_name("left")
                    tbl = None
                    if r_right is not None and r_right.type == "identifier":
                        tbl = dispatch_tables.get(_get_node_text(r_right, source_bytes).strip())
                    elif r_right is not None and r_right.type == "composite_literal":
                        tbl = _parse_dispatch_table(r_right, source_bytes, struct_field_order)
                    if tbl is not None:
                        tbl_kind, tbl_entries = tbl
                        if r_left is not None and r_left.type == "identifier":
                            lhs_ids = [_get_node_text(r_left, source_bytes).strip()]
                        elif r_left is not None:
                            lhs_ids = [
                                _get_node_text(c, source_bytes).strip()
                                for c in r_left.named_children
                                if c.type == "identifier"
                            ]
                        else:
                            lhs_ids = []
                        for lid in lhs_ids:
                            if lid and lid != "_":
                                env_path_vars.discard(lid)
                        prev_lb = cur_loop_bindings[0]
                        try:
                            for k_node, v_item in tbl_entries:
                                entry_lb = dict(prev_lb)
                                if tbl_kind == "map":
                                    if (
                                        len(lhs_ids) >= 1
                                        and lhs_ids[0] not in ("", "_")
                                        and k_node is not None
                                    ):
                                        entry_lb[lhs_ids[0]] = k_node
                                    if len(lhs_ids) >= 2 and lhs_ids[1] not in ("", "_"):
                                        entry_lb[lhs_ids[1]] = v_item
                                elif (
                                    tbl_kind == "slice"
                                    and len(lhs_ids) >= 2
                                    and lhs_ids[1] not in ("", "_")
                                ):
                                    entry_lb[lhs_ids[1]] = v_item
                                cur_loop_bindings[0] = entry_lb
                                visit_block(
                                    fbody,
                                    enclosing_fq,
                                    recv_struct_fq,
                                    local_types,
                                    routers,
                                    router_auth,
                                    cobra_cmd_runs,
                                    non_router_vars,
                                    dispatch_tables,
                                    env_path_vars,
                                )
                        finally:
                            cur_loop_bindings[0] = prev_lb
                        return

            elif node.type == "composite_literal" and has_cobra:
                tnode = node.child_by_field_name("type")
                ttext = _unwrap_type_name(tnode, source_bytes)
                head = ttext.split(".", 1)[0]
                if ttext == "cobra.Command" or (
                    "spf13/cobra" in raw_imports_by_local.get(head, "")
                    and ttext.endswith(".Command")
                ):
                    use_val: str | None = None
                    run_node: Node | None = None
                    lit_val = node.child_by_field_name("body")
                    if lit_val is not None:
                        for elem in lit_val.named_children:
                            if elem.type != "keyed_element":
                                continue
                            children = elem.named_children
                            if len(children) < 2:
                                continue
                            ktext = _get_node_text(children[0], source_bytes).strip()
                            vnode = children[1]
                            if vnode.type == "literal_element" and vnode.named_children:
                                vnode = vnode.named_children[0]
                            if ktext == "Use":
                                use_val = _unquote_go_string(vnode, source_bytes)
                            elif ktext in ("Run", "RunE"):
                                run_node = vnode
                    if use_val:
                        h_name, h_fq = resolve_handler(
                            run_node, enclosing_fq, local_types, recv_struct_fq
                        )
                        if (
                            h_fq in (None, enclosing_fq)
                            and run_node is not None
                            and run_node.type == "func_literal"
                            and (
                                inner := _single_call_in_func_literal(
                                    run_node, local_types, recv_struct_fq
                                )
                            )
                            is not None
                        ):
                            h_name, h_fq = inner
                        cur = node.parent
                        while cur is not None and cur.type in (
                            "unary_expression",
                            "expression_list",
                        ):
                            cur = cur.parent
                        if cur is not None and cur.type in (
                            "var_spec",
                            "short_var_declaration",
                        ):
                            lhs = cur.child_by_field_name("name") or cur.child_by_field_name("left")
                            if lhs is not None:
                                var_name = _get_node_text(lhs, source_bytes).strip()
                                if var_name.isidentifier():
                                    if h_fq and h_fq != enclosing_fq:
                                        cobra_cmd_runs[var_name] = h_fq
                                    else:
                                        cobra_cmd_runs.pop(var_name, None)
                        add_ep(
                            {
                                "kind": "cli",
                                "name": h_name or use_val,
                                "method": None,
                                "route_or_trigger": use_val,
                                "file_path": rel_path,
                                "line": node.start_point[0] + 1,
                                "col": node.start_point[1],
                                "symbol_fqname": h_fq or enclosing_fq,
                                "auth_symbols_json": "[]",
                                "confidence": "exact",
                            }
                        )

            elif node.type == "call_expression":
                fn_node = node.child_by_field_name("function")
                args_node = node.child_by_field_name("arguments")
                if fn_node is not None:
                    fn_txt = re.sub(r"\s+", "", _get_node_text(fn_node, source_bytes))
                    line = node.start_point[0] + 1
                    col = node.start_point[1]
                    target_fq, is_internal = resolve_fn_node(fn_node, local_types, recv_struct_fq)
                    if (
                        enclosing_fq
                        and has_cobra
                        and fn_txt.endswith(".Execute")
                        and (cmd_var := fn_txt[:-8]) in cobra_cmd_runs
                    ):
                        add_ref(cobra_cmd_runs[cmd_var], line, col, "call", "call")
                    role_target = (
                        fn_node.child_by_field_name("field") or fn_node
                        if fn_node.type == "selector_expression"
                        else fn_node
                    )
                    ref_role = classify_ast_node(
                        role_target, "go", source_bytes, imported_pkgs
                    ).value
                    add_ref(target_fq, line, col, "call", ref_role)
                    if not is_internal and "." in fn_txt:
                        head = fn_txt.split(".", 1)[0]
                        if (
                            head in raw_imports_by_local
                            or head in local_types
                            or (recv_struct_fq and (recv_struct_fq, head) in struct_fields)
                        ):
                            add_unresolved(target_fq, line, "call", ref_role)

                    args = _arg_nodes(args_node)
                    recv, _, method_name = fn_txt.rpartition(".")

                    # Track `.Use(mw...)` and PocketBase `.BindFunc(mw...)` / `.Bind(mw...)`
                    if (
                        method_name == "Use"
                        or (
                            method_name in ("BindFunc", "Bind")
                            and routers.get(recv, ("", ()))[0] == "pocketbase"
                        )
                    ) and recv in routers:
                        mw = _middleware_names(args, source_bytes, raw_imports_by_local)
                        # Behind a condition it may never run.
                        pmw = (
                            proven_names(args, local_types, recv_struct_fq)
                            if _go_runs_always(node)
                            else []
                        )
                        if mw or pmw:
                            existing_mw, existing_pmw = router_auth.setdefault(recv, ([], []))
                            for m_item in mw:
                                if m_item not in existing_mw:
                                    existing_mw.append(m_item)
                            for p_item in pmw:
                                if p_item not in existing_pmw:
                                    existing_pmw.append(p_item)

                    # Handle chi `r.Route("/prefix", func(sub chi.Router) { ... })`
                    # and `r.Group(func(sub chi.Router) { ... })`
                    if (
                        (
                            (method_name == "Route" and len(args) == 2)
                            or (method_name == "Group" and len(args) == 1)
                        )
                        and routers.get(recv, ("", ()))[0] != "pocketbase"
                        and (recv in routers or has_chi)
                        and args[-1].type == "func_literal"
                    ):
                        fn_lit = args[-1]
                        base_chain = resolve_chain(
                            fn_node.child_by_field_name("operand"),
                            routers,
                            router_auth,
                            local_types,
                            recv_struct_fq,
                            enclosing_fq,
                        )
                        base_fw = (base_chain[0] if base_chain else "") or "chi"
                        base_auth = base_chain[4] if base_chain else []
                        base_proven = base_chain[5] if base_chain else []
                        sub_routers = dict(routers)
                        sub_auth = {k: (list(m), list(p)) for k, (m, p) in router_auth.items()}
                        sub_types = dict(local_types)
                        sub_cobra = dict(cobra_cmd_runs)
                        sub_dispatch = dict(dispatch_tables)
                        sub_env_vars = set(env_path_vars)
                        sub_params = fn_lit.child_by_field_name("parameters")
                        seed_param_types(
                            sub_params,
                            sub_types,
                            sub_routers,
                            cobra_cmd_runs=sub_cobra,
                            enclosing_fq=enclosing_fq,
                            dispatch_tables=sub_dispatch,
                            env_path_vars=sub_env_vars,
                        )
                        if sub_params is not None:
                            for pdecl in sub_params.named_children:
                                for sub in pdecl.named_children:
                                    if sub.type == "identifier":
                                        sub_name = _get_node_text(sub, source_bytes).strip()
                                        if sub_name:
                                            sub_routers[sub_name] = (
                                                base_fw,
                                                (rel_path, enclosing_fq or "", sub.start_byte),
                                            )
                                            sub_auth[sub_name] = (
                                                list(base_auth),
                                                list(base_proven),
                                            )
                        body = fn_lit.child_by_field_name("body")
                        if body is not None:
                            visit_block(
                                body,
                                enclosing_fq,
                                recv_struct_fq,
                                sub_types,
                                sub_routers,
                                sub_auth,
                                sub_cobra,
                                set(non_router_vars),
                                sub_dispatch,
                                sub_env_vars,
                            )
                        return

                    if (rel_path, node.start_byte, node.end_byte) in suppressed_calls:
                        for a in args:
                            hk = (rel_path, a.start_byte, a.end_byte)
                            if hk in wanted_handler_keys:
                                h_name, h_fq = resolve_handler(
                                    a, enclosing_fq, local_types, recv_struct_fq
                                )
                                if h_fq is not None and _is_indexed_callable(h_fq, True):
                                    helper_handlers[hk] = (h_name, h_fq)
                    else:
                        eff_args = (
                            [resolve_bound_node(a) or a for a in args]
                            if cur_loop_bindings[0]
                            else args
                        )
                        if (helper := route_helpers.get(target_fq)) is not None:
                            instantiate_route_helper(
                                helper,
                                node,
                                eff_args,
                                enclosing_fq,
                                local_types,
                                recv_struct_fq,
                                routers,
                                router_auth,
                                env_path_vars,
                            )
                        self._detect_http_route(
                            node=node,
                            fn_txt=fn_txt,
                            recv=recv,
                            method_name=method_name,
                            args=eff_args,
                            source_bytes=source_bytes,
                            rel_path=rel_path,
                            enclosing_fq=enclosing_fq,
                            local_types=local_types,
                            recv_struct_fq=recv_struct_fq,
                            routers=routers,
                            router_auth=router_auth,
                            has_gin=has_gin,
                            has_echo=has_echo,
                            has_chi=has_chi,
                            has_net_http=has_net_http,
                            has_gorilla_mux=has_gorilla_mux,
                            has_pocketbase=has_pocketbase,
                            raw_imports_by_local=raw_imports_by_local,
                            internal_import_map=internal_import_map,
                            proven_names=proven_names,
                            resolve_handler=resolve_handler,
                            eval_str=eval_str,
                            compose_chain=compose_chain,
                            resolve_chain=resolve_chain,
                            struct_fields=struct_fields,
                            known_fqnames=known_fqnames,
                            non_router_vars=non_router_vars,
                            env_path_vars=env_path_vars,
                            resolve_fn_node=resolve_fn_node,
                            ret_types=ret_types,
                            struct_embeds=struct_embeds,
                            fresh_root_factories=fresh_root_factories,
                            dispatch_routers=dispatch_routers,
                            add_ep=add_ep,
                        )

            for child in flat_children(node):
                if child.type in ("function_declaration", "method_declaration"):
                    fn_name_node = child.child_by_field_name("name")
                    fn_name = (
                        _get_node_text(fn_name_node, source_bytes).strip() if fn_name_node else ""
                    )
                    if child.type == "method_declaration":
                        rtype = _receiver_type_name(child, source_bytes)
                        child_struct = (
                            f"{module_name}.{rtype}" if (module_name and rtype) else rtype or None
                        )
                        parts = [p for p in (module_name, rtype, fn_name) if p]
                        child_fq = ".".join(parts) if parts else None
                    else:
                        child_struct = None
                        child_fq = (
                            f"{module_name}.{fn_name}"
                            if (module_name and fn_name)
                            else (fn_name or None)
                        )
                    fn_locals[0] = _go_local_names(child, source_bytes)
                    fn_types = dict(local_types)
                    fn_routers = dict(routers)
                    fn_auth = {k: (list(m), list(p)) for k, (m, p) in router_auth.items()}
                    fn_cobra = dict(cobra_cmd_runs)
                    fn_non_routers = set(non_router_vars)
                    fn_dispatch = dict(dispatch_tables)
                    fn_env_vars = set(env_path_vars)
                    seed_param_types(
                        child.child_by_field_name("receiver"),
                        fn_types,
                        fn_routers,
                        fn_auth,
                        fn_cobra,
                        enclosing_fq=child_fq,
                        non_router_vars=fn_non_routers,
                        dispatch_tables=fn_dispatch,
                        env_path_vars=fn_env_vars,
                    )
                    seed_param_types(
                        child.child_by_field_name("parameters"),
                        fn_types,
                        fn_routers,
                        fn_auth,
                        fn_cobra,
                        enclosing_fq=child_fq,
                        non_router_vars=fn_non_routers,
                        dispatch_tables=fn_dispatch,
                        env_path_vars=fn_env_vars,
                    )
                    body = child.child_by_field_name("body")
                    if body is not None:
                        visit_block(
                            body,
                            child_fq,
                            child_struct,
                            fn_types,
                            fn_routers,
                            fn_auth,
                            fn_cobra,
                            fn_non_routers,
                            fn_dispatch,
                            fn_env_vars,
                        )
                    fn_locals[0] = frozenset()
                else:
                    visit_block(
                        child,
                        enclosing_fq,
                        recv_struct_fq,
                        local_types,
                        routers,
                        router_auth,
                        cobra_cmd_runs,
                        non_router_vars,
                        dispatch_tables,
                        env_path_vars,
                    )

        visit_block(root, None, None, {}, {}, {}, {})

        facts.extend(
            extract_facts(
                "go",
                rel_path,
                source_bytes,
                root,
                module_name,
                imports=file_imports,
                known_fqnames=known_fqnames,
                known_names=known_names,
            )
        )

    def _detect_http_route(
        self,
        *,
        node: Node,
        fn_txt: str,
        recv: str,
        method_name: str,
        args: list[Node],
        source_bytes: bytes,
        rel_path: str,
        enclosing_fq: str | None,
        local_types: dict[str, str],
        recv_struct_fq: str | None,
        routers: dict[str, Router],
        router_auth: dict[str, tuple[list[str], list[str]]],
        has_gin: bool,
        has_echo: bool,
        has_chi: bool,
        has_net_http: bool,
        has_gorilla_mux: bool,
        has_pocketbase: bool = False,
        raw_imports_by_local: dict[str, str],
        internal_import_map: dict[str, str],
        proven_names: Callable[[list[Node]], list[str]],
        resolve_handler: Any,
        eval_str: Any,
        compose_chain: Any,
        resolve_chain: Any,
        struct_fields: dict[tuple[str, str], str],
        known_fqnames: set[str] | frozenset[str] = frozenset(),
        non_router_vars: AbstractSet[str] = frozenset(),
        env_path_vars: AbstractSet[str] = frozenset(),
        resolve_fn_node: Any = None,
        ret_types: dict[str, str] | None = None,
        struct_embeds: dict[str, list[str]] | None = None,
        fresh_root_factories: AbstractSet[str] = frozenset(),
        dispatch_routers: dict[
            str, tuple[str | None, list[tuple[str, str, str, str, str, int, int]]]
        ]
        | None = None,
        add_ep: Any,
    ) -> None:
        if not args:
            return
        line = node.start_point[0] + 1
        col = node.start_point[1]
        fn_node = node.child_by_field_name("function")
        operand = fn_node.child_by_field_name("operand") if fn_node is not None else None
        if recv in routers:
            fw, node_id = routers[recv]
            inline_pfx, inline_known = "", True
            base_mw, base_pmw = router_auth.get(recv, ([], []))
        elif (
            chain := resolve_chain(
                operand, routers, router_auth, local_types, recv_struct_fq, enclosing_fq
            )
        ) is not None:
            fw, node_id, inline_pfx, inline_known, base_mw, base_pmw = chain
        else:
            is_net_http_pkg = "net/http" in raw_imports_by_local.get(recv, "")
            is_internal_zero_arg_factory = False
            if (
                operand is not None
                and operand.type == "call_expression"
                and resolve_fn_node is not None
                and not _arg_nodes(operand.child_by_field_name("arguments"))
            ):
                op_fn = operand.child_by_field_name("function")
                if op_fn is not None:
                    op_fq, op_int = resolve_fn_node(op_fn, local_types, recv_struct_fq)
                    op_ret = (ret_types or {}).get(op_fq, "")
                    op_embeds = (struct_embeds or {}).get(op_ret)
                    is_internal_zero_arg_factory = (
                        op_int
                        and op_fq in known_fqnames
                        and (
                            op_fq in fresh_root_factories
                            or _is_root_router_type(op_ret)
                            or any(_is_root_router_type(b) for b in op_embeds or ())
                            # The project's own router struct, holding no router inside
                            # that could carry a prefix, is its own root.
                            or (
                                op_embeds is not None
                                and not op_embeds
                                and not any(sfq == op_ret for sfq, _ in struct_fields)
                            )
                        )
                    )
            fw, node_id, inline_pfx = "", None, ""
            inline_known = is_net_http_pkg or is_internal_zero_arg_factory
            base_mw, base_pmw = [], []

        def _untyped_recv_ok(fw_pkg: str) -> bool:
            if not recv:
                return False
            cur = operand
            while cur is not None:
                if cur.type == "selector_expression":
                    cur = cur.child_by_field_name("operand")
                elif cur.type == "call_expression":
                    cur = cur.child_by_field_name("function")
                elif cur.type == "identifier":
                    root = _get_node_text(cur, source_bytes).strip()
                    if root in raw_imports_by_local:
                        imp = raw_imports_by_local[root]
                        return fw_pkg in imp or imp in internal_import_map
                    return True
                else:
                    return True
            return True

        if (
            not fw
            and recv in local_types
            and (
                f"{local_types[recv]}.{method_name}" in known_fqnames
                or (local_types[recv], method_name) in struct_fields
            )
        ):
            return
        if method_name in ("HandleFunc", "Handle") and (
            fw in ("net_http", "chi")
            or "net/http" in raw_imports_by_local.get(recv, "")
            or (
                (has_net_http or has_gorilla_mux)
                and not fw
                and recv.lower().endswith(("mux", "router", "http"))
            )
        ):
            kind = "net_http"
        elif (fw == "gin" or (not fw and has_gin and _untyped_recv_ok("gin-gonic/gin"))) and (
            method_name in _GIN_VERBS or method_name in ("Any", "Handle", "Match", "StaticFS")
        ):
            kind = "gin"
        elif (fw == "echo" or (not fw and has_echo and _untyped_recv_ok("labstack/echo"))) and (
            method_name in _GIN_VERBS or method_name in ("Any", "Add")
        ):
            kind = "echo"
        elif (fw == "chi" or (not fw and has_chi and _untyped_recv_ok("go-chi/chi"))) and (
            method_name in _CHI_VERBS or method_name in ("Method", "MethodFunc")
        ):
            kind = "chi"
        elif (
            fw == "pocketbase" or (not fw and has_pocketbase and recv.lower().endswith("router"))
        ) and (method_name in _GIN_VERBS or method_name in ("Any", "Route")):
            kind = "pocketbase"
        else:
            return
        rc = _decode_route_call(
            kind, method_name, args, node, source_bytes, raw_imports_by_local, fw == "gin"
        )
        if rc is None:
            return
        raw_pat = eval_str(rc.path)
        path_unknown = raw_pat is None
        if path_unknown:
            if (
                not fw and "net/http" not in raw_imports_by_local.get(recv, "")
            ) or not _is_explicit_dynamic_path(
                rc.path, source_bytes, raw_imports_by_local, env_path_vars
            ):
                return
            raw_pat = "<unknown>"
        if (
            not path_unknown
            and not fw
            and "net/http" not in raw_imports_by_local.get(recv, "")
            and not raw_pat.startswith("/")
        ):
            if recv in non_router_vars:
                return
            hnode = rc.handler
            is_plausible_handler = hnode is not None and (
                hnode.type in ("func_literal", "selector_expression", "call_expression")
                or (
                    hnode.type == "identifier"
                    and resolve_fn_node is not None
                    and resolve_fn_node(hnode, local_types, recv_struct_fq)[1]
                )
            )
            if not is_plausible_handler:
                return
        http_method = rc.method
        if kind == "net_http":
            parsed_method, raw_pat = _split_http_pattern(raw_pat)
            http_method = http_method or parsed_method or "ANY"
        if http_method is None:
            return
        split_methods = rc.split_methods
        route_path = _join_route(raw_pat, rc.suffix) if rc.suffix else raw_pat
        handler_node = rc.handler
        extra_mw_nodes = rc.mw

        h_name, h_fq = resolve_handler(handler_node, enclosing_fq, local_types, recv_struct_fq)
        extra_mw = _middleware_names(extra_mw_nodes, source_bytes, raw_imports_by_local)
        extra_pmw = proven_names(extra_mw_nodes, local_types, recv_struct_fq)
        methods = http_method.split(",") if split_methods else [http_method]

        composed_paths = compose_chain(
            node_id, inline_pfx, inline_known, route_path, node.start_byte
        )
        for cp in composed_paths:
            route = cp.full_path
            if len(route_path) > 1 and route_path.endswith("/") and not route.endswith("/"):
                route += "/"
            if path_unknown or cp.prefix_unknown or not cp.login_decidable:
                auth_syms: list[str] = []
                proven_syms: list[str] = []
                if not path_unknown and not cp.cycle_detected:
                    for guard_entries in cp.guards:
                        for m, is_p in guard_entries:
                            if m not in auth_syms:
                                auth_syms.append(m)
                            if is_p and m not in proven_syms:
                                proven_syms.append(m)
                    for p_item in extra_pmw:
                        if p_item not in auth_syms:
                            auth_syms.append(p_item)
                        if p_item not in proven_syms:
                            proven_syms.append(p_item)
                if proven_syms:
                    ep_auth_status = AUTH_STATUS_PROTECTED
                    ep_auth_reason: str | None = None
                else:
                    auth_syms = []
                    ep_auth_status = AUTH_STATUS_NOT_DETERMINED
                    ep_auth_reason = AUTH_REASON_UNRESOLVED_GUARD
                conf = "partial"
            else:
                auth_syms = list(base_mw)
                proven_syms = list(base_pmw)
                for guard_entries in cp.guards:
                    for m, is_p in guard_entries:
                        if m not in auth_syms:
                            auth_syms.append(m)
                        if is_p and m not in proven_syms:
                            proven_syms.append(m)
                for m_item in extra_mw:
                    if m_item not in auth_syms:
                        auth_syms.append(m_item)
                for p_item in extra_pmw:
                    if p_item not in proven_syms:
                        proven_syms.append(p_item)
                auth_syms += [p for p in proven_syms if p not in auth_syms]
                ep_auth_status, ep_auth_reason = _go_auth_status_and_reason(
                    auth_syms, proven_syms, framework=kind
                )
                conf = "exact"
            if h_fq in (dispatch_routers or {}):
                disp_guard, disp_entries = dispatch_routers[h_fq]  # type: ignore[index]
                disp_auth_syms = list(auth_syms)
                disp_proven_syms = list(proven_syms)
                if disp_guard:
                    if disp_guard not in disp_auth_syms:
                        disp_auth_syms.append(disp_guard)
                    if disp_guard not in disp_proven_syms:
                        disp_proven_syms.append(disp_guard)
                if not path_unknown and not cp.prefix_unknown and cp.login_decidable:
                    disp_status, disp_reason = _go_auth_status_and_reason(
                        disp_auth_syms, disp_proven_syms, framework=kind
                    )
                elif disp_proven_syms:
                    disp_status, disp_reason = AUTH_STATUS_PROTECTED, None
                else:
                    disp_status, disp_reason = ep_auth_status, ep_auth_reason
                base_prefix = route.rstrip("/") or "/"
                for d_url, d_method, d_hname, d_hfq, d_rel, d_line, d_col in disp_entries:
                    d_route = _join_route(base_prefix, d_url)
                    if len(d_url) > 1 and d_url.endswith("/") and not d_route.endswith("/"):
                        d_route += "/"
                    add_ep(
                        {
                            "kind": "http",
                            "name": d_hname or d_route,
                            "method": d_method,
                            "route_or_trigger": d_route,
                            "file_path": d_rel,
                            "line": d_line,
                            "col": d_col,
                            "symbol_fqname": d_hfq,
                            "auth_symbols_json": json.dumps(disp_auth_syms),
                            "auth_status": disp_status,
                            "auth_status_reason": disp_reason,
                            "confidence": conf,
                        }
                    )
                continue
            for method in methods:
                add_ep(
                    {
                        "kind": "http",
                        "name": h_name or route,
                        "method": method,
                        "route_or_trigger": route,
                        "file_path": rel_path,
                        "line": line,
                        "col": col,
                        "symbol_fqname": h_fq,
                        "auth_symbols_json": json.dumps(auth_syms),
                        "auth_status": ep_auth_status,
                        "auth_status_reason": ep_auth_reason,
                        "confidence": conf,
                    }
                )
