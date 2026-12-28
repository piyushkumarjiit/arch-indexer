# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic OpenAPI 3.1.0 specification exporter from indexed routes."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from arch_indexer.checks.ai_audit import _is_infra_path
from arch_indexer.core.auth_status import AUTH_STATUS_PROTECTED, AUTH_STATUS_PUBLIC
from arch_indexer.inventory import build_inventory

_STANDARD_HTTP_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
)
_EXPORTABLE_KINDS = frozenset({"http", "rpc", "grpc"})
_CONNECT_RPC_RE = re.compile(
    r"^/[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*\.[A-Za-z_][A-Za-z0-9_]*/[A-Za-z0-9_]+$"
)

_PATH_PARAM_RE = re.compile(
    r"<(?P<angle_type>[A-Za-z_][A-Za-z0-9_]*):(?P<angle_tname>[A-Za-z_][A-Za-z0-9_]*)>"
    r"|<(?P<angle_name>[A-Za-z_][A-Za-z0-9_]*)>"
    r"|\{(?P<brace_name>[A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?P<brace_type>(?:[^{}]|\{[^{}]*\})+)\}"
    r"|\{(?P<brace_plain>[A-Za-z_][A-Za-z0-9_]*)\}"
    r"|\[(?:\.\.\.)?(?P<bracket_name>[A-Za-z_][A-Za-z0-9_]*)\]"
    r"|(?<=/):(?P<colon_name>[A-Za-z_][A-Za-z0-9_]*)"
)

_INT_TYPES = frozenset({"int", "integer", "long", "int32", "int64"})
_NUM_TYPES = frozenset({"float", "double", "decimal", "number"})
_BOOL_TYPES = frozenset({"bool", "boolean"})


def _param_schema(type_hint: str | None) -> dict[str, str]:
    if not type_hint:
        return {"type": "string"}
    low = type_hint.strip().lower()
    if low in _INT_TYPES:
        return {"type": "integer"}
    if low in _NUM_TYPES:
        return {"type": "number"}
    if low in _BOOL_TYPES:
        return {"type": "boolean"}
    if low == "uuid":
        return {"type": "string", "format": "uuid"}
    return {"type": "string"}


def normalize_openapi_path(raw_route: str) -> tuple[str, list[dict[str, Any]]]:
    """Convert framework route syntax to an OpenAPI path template and path parameters."""
    path = raw_route.split("?", 1)[0].strip()
    if not path:
        path = "/"
    elif not path.startswith("/"):
        path = "/" + path

    params_by_name: dict[str, dict[str, Any]] = {}

    def _replace(match: re.Match[str]) -> str:
        if match.group("angle_tname"):
            name = match.group("angle_tname")
            type_hint = match.group("angle_type")
        elif match.group("angle_name"):
            name = match.group("angle_name")
            type_hint = None
        elif match.group("brace_name"):
            name = match.group("brace_name")
            type_hint = match.group("brace_type")
        elif match.group("brace_plain"):
            name = match.group("brace_plain")
            type_hint = None
        elif match.group("bracket_name"):
            name = match.group("bracket_name")
            type_hint = None
        else:
            name = match.group("colon_name")
            type_hint = None

        if name not in params_by_name:
            params_by_name[name] = {
                "name": name,
                "in": "path",
                "required": True,
                "schema": _param_schema(type_hint),
            }
        return f"{{{name}}}"

    normalized = _PATH_PARAM_RE.sub(_replace, path)
    parameters = [params_by_name[name] for name in sorted(params_by_name)]
    return normalized, parameters


def _is_rpc_item(item: Mapping[str, Any]) -> bool:
    kind = str(item.get("kind") or "").lower()
    if kind in ("rpc", "grpc"):
        return True
    route = str(item.get("route_or_trigger") or "")
    if _CONNECT_RPC_RE.match(route):
        return True
    rule_id = str(item.get("rule_id") or "").lower()
    return any(tok in rule_id for tok in ("connect", "grpc"))


def _slugify_auth_symbol(raw: str, used_slugs: set[str]) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("_") or "auth"
    candidate = cleaned
    idx = 2
    while candidate in used_slugs:
        candidate = f"{cleaned}_{idx}"
        idx += 1
    used_slugs.add(candidate)
    return candidate


def _build_security_scheme(raw: str) -> dict[str, Any]:
    low = raw.lower()
    if "basic" in low:
        return {"type": "http", "scheme": "basic", "x-arch-auth-symbol": raw}
    if any(tok in low for tok in ("jwt", "bearer", "oauth", "oidc", "token")):
        scheme: dict[str, Any] = {"type": "http", "scheme": "bearer"}
        if "jwt" in low:
            scheme["bearerFormat"] = "JWT"
        scheme["x-arch-auth-symbol"] = raw
        return scheme
    if any(tok in low for tok in ("api_key", "apikey", "api-key", "x-api-key")):
        return {
            "type": "apiKey",
            "in": "header",
            "name": "X-API-Key",
            "x-arch-auth-symbol": raw,
        }
    return {
        "type": "apiKey",
        "in": "header",
        "name": "Authorization",
        "x-arch-auth-symbol": raw,
    }


def _make_operation_id(method: str, norm_path: str, used_ids: set[str]) -> str:
    tokens = [tok for tok in re.split(r"[^A-Za-z0-9]+", norm_path) if tok]
    base = f"{method.lower()}_{'_'.join(tokens)}" if tokens else f"{method.lower()}_root"
    candidate = base
    idx = 2
    while candidate in used_ids:
        candidate = f"{base}_{idx}"
        idx += 1
    used_ids.add(candidate)
    return candidate


def _resolve_commit(conn: sqlite3.Connection, graph: Mapping[str, Any] | None) -> str:
    if graph:
        commit = graph.get("generated_at_commit")
        if isinstance(commit, str) and commit.strip():
            return commit.strip()
    try:
        row = conn.execute(
            "SELECT indexed_at_commit FROM units "
            "WHERE indexed_at_commit IS NOT NULL AND indexed_at_commit != '' "
            "ORDER BY unit_id LIMIT 1"
        ).fetchone()
        if row and row[0]:
            return str(row[0])
    except sqlite3.DatabaseError:
        pass
    return "unknown"


def _build_operation(
    item: Mapping[str, Any],
    *,
    method_label: str,
    norm_path: str,
    parameters: list[dict[str, Any]],
    symbol_to_slug: Mapping[str, str],
    used_op_ids: set[str],
) -> dict[str, Any]:
    op: dict[str, Any] = {
        "operationId": _make_operation_id(method_label, norm_path, used_op_ids),
    }
    module_id = item.get("module_id")
    if isinstance(module_id, str) and module_id.strip():
        op["tags"] = [module_id.strip()]
    if parameters:
        op["parameters"] = parameters

    auth_symbols = [str(s) for s in (item.get("auth_symbols") or ()) if s]
    login_status = item.get("login_status")
    if login_status == AUTH_STATUS_PROTECTED and auth_symbols:
        slugs = sorted({symbol_to_slug[s] for s in auth_symbols if s in symbol_to_slug})
        if slugs:
            op["security"] = [{slug: []} for slug in slugs]
    elif login_status == AUTH_STATUS_PUBLIC:
        op["security"] = []

    op["responses"] = {"200": {"description": "Discovered response"}}

    if login_status:
        op["x-arch-login-status"] = str(login_status)

    if item.get("unprotected_mutating"):
        op["x-arch-unprotected-mutating"] = True
    if item.get("file_line"):
        op["x-arch-source"] = str(item["file_line"])
    if item.get("symbol_fqname"):
        op["x-arch-symbol"] = str(item["symbol_fqname"])
    if item.get("confidence"):
        op["x-arch-confidence"] = str(item["confidence"])
    if item.get("confidence") == "partial":
        op["x-arch-prefix-unknown"] = True
        op["description"] = "Route path beginning is unknown (partial prefix)."
    if item.get("rule_id"):
        op["x-arch-rule-id"] = str(item["rule_id"])
    if item.get("data_stores"):
        op["x-arch-datastores"] = list(item["data_stores"])
    if item.get("external_sinks"):
        op["x-arch-external-sinks"] = list(item["external_sinks"])
    return op


def build_openapi_spec(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any] | None = None,
    *,
    repo_root: Path | None = None,
    title: str | None = None,
    # Exported OpenAPI info.version default for user APIs, deliberately decoupled
    # from arch-indexer's own package version.
    api_version: str = "0.1.0",
    servers: Sequence[str] | None = None,
    include_internal: bool = False,
    include_rpc: bool = False,
    max_depth: int = 6,
) -> dict[str, Any]:
    """Build a deterministic OpenAPI 3.1.0 document from indexed routes."""
    inv = build_inventory(
        conn,
        graph,
        max_depth=max_depth,
        limit=100_000,
    )

    filtered_items: list[dict[str, Any]] = []
    for item in inv.get("items", ()):
        kind = str(item.get("kind") or "").lower()
        if kind not in _EXPORTABLE_KINDS:
            continue
        if _is_rpc_item(item) and not include_rpc:
            continue
        route = str(item.get("route_or_trigger") or "")
        if not include_internal and _is_infra_path(route):
            continue
        filtered_items.append(item)

    all_auth_symbols = sorted(
        {
            str(sym)
            for item in filtered_items
            if item.get("login_status") == AUTH_STATUS_PROTECTED
            for sym in (item.get("auth_symbols") or ())
            if isinstance(sym, str) and sym.strip()
        }
    )
    used_slugs: set[str] = set()
    symbol_to_slug: dict[str, str] = {}
    security_schemes: dict[str, dict[str, Any]] = {}
    for sym in all_auth_symbols:
        slug = _slugify_auth_symbol(sym, used_slugs)
        symbol_to_slug[sym] = slug
    for sym, slug in sorted(symbol_to_slug.items(), key=lambda pair: pair[1]):
        security_schemes[slug] = _build_security_scheme(sym)

    used_op_ids: set[str] = set()
    raw_paths: dict[str, dict[str, Any]] = {}
    any_ops_by_path: dict[str, list[dict[str, Any]]] = {}

    for item in filtered_items:
        norm_path, parameters = normalize_openapi_path(str(item.get("route_or_trigger") or "/"))
        raw_method = str(item.get("method") or "GET").strip().lower()
        path_item = raw_paths.setdefault(norm_path, {})

        if raw_method in _STANDARD_HTTP_METHODS:
            if raw_method in path_item:
                continue
            path_item[raw_method] = _build_operation(
                item,
                method_label=raw_method,
                norm_path=norm_path,
                parameters=parameters,
                symbol_to_slug=symbol_to_slug,
                used_op_ids=used_op_ids,
            )
        else:
            op = _build_operation(
                item,
                method_label="any",
                norm_path=norm_path,
                parameters=parameters,
                symbol_to_slug=symbol_to_slug,
                used_op_ids=used_op_ids,
            )
            op["x-arch-method"] = raw_method.upper() or "ANY"
            any_ops_by_path.setdefault(norm_path, []).append(op)

    ordered_paths: dict[str, dict[str, Any]] = {}
    for path in sorted(raw_paths):
        item_methods = raw_paths[path]
        ordered_item: dict[str, Any] = {
            method: item_methods[method] for method in sorted(item_methods)
        }
        if path in any_ops_by_path:
            ordered_item["x-arch-any-operations"] = sorted(
                any_ops_by_path[path], key=lambda o: str(o.get("operationId") or "")
            )
        ordered_paths[path] = ordered_item

    repo_name = repo_root.name if repo_root is not None else "unknown"
    resolved_title = (
        title.strip() if isinstance(title, str) and title.strip() else f"{repo_name} API"
    )
    resolved_version = (
        # Keep "0.1.0" fallback decoupled from arch-indexer's package version.
        api_version.strip() if isinstance(api_version, str) and api_version.strip() else "0.1.0"
    )

    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {
            "title": resolved_title,
            "version": resolved_version,
            "x-arch-commit": _resolve_commit(conn, graph),
            "x-arch-repo": repo_name,
        },
    }
    clean_servers = [s.strip() for s in (servers or ()) if isinstance(s, str) and s.strip()]
    if clean_servers:
        spec["servers"] = [{"url": url} for url in clean_servers]

    spec["paths"] = ordered_paths
    if security_schemes:
        spec["components"] = {"securitySchemes": security_schemes}
    return spec


def format_openapi(spec: Mapping[str, Any], fmt: str = "yaml") -> str:
    """Serialize an OpenAPI 3.1.0 specification as deterministic YAML or JSON."""
    if fmt == "json":
        return json.dumps(spec, indent=2) + "\n"
    return yaml.safe_dump(
        dict(spec),
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )
