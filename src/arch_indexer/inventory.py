# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic AppSec route, auth, data-store, and sink inventory engine."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any

from arch_indexer.blast_radius import (
    _BOUNDARY_PREFIXES,
    _bfs_call_edges,
    _build_graph_index,
    _collect_graph_impact,
    _GraphIndex,
)
from arch_indexer.checks.ai_audit import (
    _MUTATING_METHODS,
    _is_public_allowlisted_route,
    _load_allow_anonymous_routes,
)
from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    resolve_route_auth_status,
    split_http_methods,
)
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.source_scope import in_scope
from arch_indexer.dataflow.sarif import _entrypoint_id_for_row
from arch_indexer.query import DEFAULT_QUERY_LIMIT

_CSV_COLUMNS = (
    "kind",
    "method",
    "route_or_trigger",
    "file_path",
    "line",
    "symbol_fqname",
    "module_id",
    "authenticated",
    "unprotected_mutating",
    "login_status",
    "auth_symbols",
    "data_stores",
    "external_sinks",
    "sidecars",
    "shared_resources",
    "dataflow_taint_count",
    "confidence",
    "rule_id",
)


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _parse_auth_symbols(raw: Any) -> list[str]:
    if not raw or not isinstance(raw, str):
        return []
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(parsed, list):
        return []
    return [str(x).strip() for x in parsed if isinstance(x, str) and x.strip()]


def _parse_kind_filter(kind: str | Sequence[str] | None) -> set[str] | None:
    if kind is None:
        return None
    if isinstance(kind, str):
        parts = {p.strip().lower() for p in kind.split(",") if p.strip()}
        return parts or None
    parts = {str(p).strip().lower() for p in kind if isinstance(p, str) and p.strip()}
    return parts or None


def _load_file_modules(conn: sqlite3.Connection) -> dict[str, str]:
    if not _has_table(conn, "files"):
        return {}
    return {
        str(r["path"]): str(r["module"])
        for r in conn.execute("SELECT path, module FROM files WHERE module IS NOT NULL")
    }


def _load_file_languages(conn: sqlite3.Connection) -> dict[str, str]:
    if not _has_table(conn, "files"):
        return {}
    return {
        str(r["path"]): str(r["language"])
        for r in conn.execute("SELECT path, language FROM files WHERE language IS NOT NULL")
    }


def _load_symbol_files(conn: sqlite3.Connection) -> dict[str, str]:
    if not _has_table(conn, "symbols"):
        return {}
    return {
        str(r["fqname"]): str(r["file_path"])
        for r in conn.execute("SELECT fqname, file_path FROM symbols WHERE file_path IS NOT NULL")
    }


def _load_dataflow_counts(conn: sqlite3.Connection) -> dict[str, int]:
    if not _has_table(conn, "dataflow_edges"):
        return {}
    return {
        str(r["entry_id"]): int(r["cnt"])
        for r in conn.execute(
            "SELECT entry_id, COUNT(*) AS cnt FROM dataflow_edges GROUP BY entry_id"
        )
    }


def _partition_boundaries(
    boundaries: Sequence[Mapping[str, Any]],
    fqs: set[str],
) -> tuple[list[str], list[str], list[str], list[str]]:
    ids = {str(b["id"]) for b in boundaries if b.get("id")}
    for fq in fqs:
        if fq.startswith(_BOUNDARY_PREFIXES):
            ids.add(fq)
    data_stores = sorted(bid for bid in ids if bid.startswith("ds:"))
    external_sinks = sorted(bid for bid in ids if bid.startswith("ext:"))
    sidecars = sorted(bid for bid in ids if bid.startswith("svc:"))
    shared_resources = sorted(bid for bid in ids if bid.startswith("res:"))
    return data_stores, external_sinks, sidecars, shared_resources


def build_inventory(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any] | None = None,
    *,
    kind: str | Sequence[str] | None = None,
    unauthenticated_only: bool = False,
    mutating_only: bool = False,
    datastore: str | None = None,
    path_prefix: str | None = None,
    auth_status: set[str] | None = None,
    max_depth: int = 6,
    limit: int = DEFAULT_QUERY_LIMIT,
    offset: int = 0,
    include_tests: bool = False,
    graph_index: _GraphIndex | None = None,
    honest_unknowns: bool = False,
    return_unpaged: bool = False,
) -> dict[str, Any]:
    """Join in-scope entrypoints with auth, reachable boundaries, and taint counts."""
    graph_map: Mapping[str, Any] = graph if graph is not None else {}
    gidx = graph_index if graph_index is not None else _build_graph_index(graph_map)
    kinds = _parse_kind_filter(kind)
    ds_filter = datastore.strip() if isinstance(datastore, str) and datastore.strip() else None
    prefix_filter = (
        path_prefix.strip() if isinstance(path_prefix, str) and path_prefix.strip() else None
    )

    from arch_indexer.core.proof import decorator_guard_lines, login_proof, route_proof

    rows = (
        list_entrypoints(conn, order_by="file_path, line, kind, name")
        if _has_table(conn, "entrypoints")
        else []
    )
    file_modules = _load_file_modules(conn)
    file_languages = _load_file_languages(conn)
    guard_lines = decorator_guard_lines(conn, rows)
    sym_files = _load_symbol_files(conn)
    taint_counts = _load_dataflow_counts(conn)
    allow_anon_routes = _load_allow_anonymous_routes(conn)

    used_ids: set[str] = set()
    matched: list[dict[str, Any]] = []
    for row in rows:
        ep_id = _entrypoint_id_for_row(row, used_ids)
        if ep_id is None:
            continue
        ep_kind = str(row.get("kind") or "").strip().lower()
        if ep_kind == "api_call":
            continue
        if kinds is not None and ep_kind not in kinds:
            continue
        file_path = str(row.get("file_path") or "")
        if not file_path or not in_scope(file_path, include_tests):
            continue

        method = str(row.get("method") or "").strip().upper()
        route_or_trigger = str(row.get("route_or_trigger") or "")
        if prefix_filter is not None and not route_or_trigger.startswith(prefix_filter):
            continue
        line = int(row.get("line") or 0)
        sym_fq = row.get("symbol_fqname")
        auth_symbols = _parse_auth_symbols(row.get("auth_symbols_json"))
        login_status = resolve_route_auth_status(row, allow_anonymous_routes=allow_anon_routes)
        if auth_status is not None and login_status not in auth_status:
            continue
        authenticated = login_status == AUTH_STATUS_PROTECTED
        methods = split_http_methods(method)
        is_mutating = ep_kind == "http" and any(m in _MUTATING_METHODS for m in methods)
        is_allow_anon = (file_path, method, route_or_trigger) in allow_anon_routes or any(
            (file_path, m, route_or_trigger) in allow_anon_routes for m in methods
        )
        unprotected_mutating = (
            is_mutating
            and not authenticated
            and not is_allow_anon
            and not _is_public_allowlisted_route(route_or_trigger)
        )

        if unauthenticated_only and authenticated:
            continue
        if mutating_only and not is_mutating:
            continue

        seeds = [sym_fq] if isinstance(sym_fq, str) and sym_fq else []
        depths, _ = _bfs_call_edges(conn, seeds, "forward", max_depth, include_tests, 500)
        fqs = set(depths)
        impacted_files = {sym_files[fq] for fq in fqs if fq in sym_files}
        impacted_files.add(file_path)

        _, boundaries = _collect_graph_impact(
            conn,
            graph_map,
            fqs,
            impacted_files,
            set(),
            [{**row, "id": ep_id}],
            graph_index=gidx,
        )
        data_stores, external_sinks, sidecars, shared_resources = _partition_boundaries(
            boundaries, fqs
        )
        if ds_filter is not None and ds_filter not in data_stores:
            continue

        module_id = file_modules.get(file_path) or gidx.files_to_module.get(file_path)
        lang = file_languages.get(file_path, "")
        guard_at = guard_lines.get(row.get("id"), "")
        item_dict: dict[str, Any] = {
            "id": ep_id,
            "kind": ep_kind,
            "method": method,
            "route_or_trigger": route_or_trigger,
            "file_path": file_path,
            "line": line,
            "file_line": f"{file_path}:{line}",
            "symbol_fqname": sym_fq,
            "module_id": module_id,
            "confidence": row.get("confidence"),
            "rule_id": row.get("rule_id"),
            "auth_symbols": auth_symbols,
            "login_status": login_status,
            "data_stores": data_stores,
            "external_sinks": external_sinks,
            "sidecars": sidecars,
            "shared_resources": shared_resources,
            "dataflow_taint_count": taint_counts.get(ep_id, 0),
        }
        if honest_unknowns and login_status == AUTH_STATUS_NOT_DETERMINED:
            if unprotected_mutating:
                item_dict["review_login"] = True
        else:
            item_dict["authenticated"] = authenticated
            item_dict["unprotected_mutating"] = unprotected_mutating
        if ep_kind == "http":
            item_dict["login_proof"] = login_proof(
                {**row, "login_status": login_status},
                lang,
                guard_at=guard_at,
            )
        rp = route_proof(row, lang)
        if rp is not None:
            item_dict["route_proof"] = rp
        matched.append(item_dict)

    matched.sort(key=lambda r: (r["route_or_trigger"], r["method"], r["file_path"], r["line"]))

    by_kind: dict[str, int] = {}
    auth_count = 0
    unauth_count = 0
    not_determined_count = 0
    unprotected_mutating_count = 0
    review_login_count = 0
    distinct_ds: set[str] = set()
    distinct_ext: set[str] = set()
    for item in matched:
        k = item["kind"]
        by_kind[k] = by_kind.get(k, 0) + 1
        if honest_unknowns and item["login_status"] == AUTH_STATUS_NOT_DETERMINED:
            not_determined_count += 1
            if item.get("review_login") is True:
                review_login_count += 1
        elif item.get("authenticated"):
            auth_count += 1
        else:
            unauth_count += 1
            if item.get("unprotected_mutating"):
                unprotected_mutating_count += 1
        distinct_ds.update(item["data_stores"])
        distinct_ext.update(item["external_sinks"])

    raw_diags = graph_map.get("coverage_diagnostics")
    diag_count = (
        sum(1 for d in raw_diags if isinstance(d, Mapping)) if isinstance(raw_diags, list) else 0
    )

    summary: dict[str, Any] = {
        "by_kind": {k: by_kind[k] for k in sorted(by_kind)},
        "authenticated": auth_count,
        "unauthenticated": unauth_count,
    }
    if honest_unknowns:
        summary["login_not_determined"] = not_determined_count
    summary["unprotected_mutating_count"] = unprotected_mutating_count
    if honest_unknowns:
        summary["review_login_count"] = review_login_count
    summary["distinct_data_stores"] = sorted(distinct_ds)
    summary["distinct_external_sinks"] = sorted(distinct_ext)
    summary["coverage_diagnostics_count"] = diag_count

    start = max(0, offset)
    limited = matched[start : start + max(1, limit)]
    out: dict[str, Any] = {
        "total": len(matched),
        "returned": len(limited),
        "max_depth": max_depth,
        "summary": summary,
        "items": limited,
    }
    if return_unpaged:
        out["_all_items"] = matched
    return out


def format_inventory_json(payload: Mapping[str, Any]) -> str:
    """Serialize inventory payload as deterministic formatted JSON."""
    return json.dumps(payload, indent=2) + "\n"


def format_inventory_csv(payload: Mapping[str, Any]) -> str:
    """Serialize inventory items as RFC-4180 CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)
    for item in payload.get("items", ()):
        writer.writerow(
            [
                item.get("kind", ""),
                item.get("method", ""),
                item.get("route_or_trigger", ""),
                item.get("file_path", ""),
                item.get("line", 0),
                item.get("symbol_fqname") or "",
                item.get("module_id") or "",
                "true" if item.get("authenticated") else "false",
                "true" if item.get("unprotected_mutating") else "false",
                item.get("login_status") or "",
                ";".join(item.get("auth_symbols") or ()),
                ";".join(item.get("data_stores") or ()),
                ";".join(item.get("external_sinks") or ()),
                ";".join(item.get("sidecars") or ()),
                ";".join(item.get("shared_resources") or ()),
                item.get("dataflow_taint_count", 0),
                item.get("confidence") or "",
                item.get("rule_id") or "",
            ]
        )
    return buf.getvalue()


def format_inventory_text(payload: Mapping[str, Any]) -> str:
    """Render inventory payload as deterministic human-readable text."""
    summary = payload.get("summary", {})
    lines = [
        f"API Inventory: {payload.get('returned', 0)}/{payload.get('total', 0)} "
        f"(auth={summary.get('authenticated', 0)}, "
        f"unauth={summary.get('unauthenticated', 0)}, "
        f"unprotected_mutating={summary.get('unprotected_mutating_count', 0)}, "
        f"data_stores={len(summary.get('distinct_data_stores', ()))}, "
        f"external_sinks={len(summary.get('distinct_external_sinks', ()))}, "
        f"coverage_warnings={summary.get('coverage_diagnostics_count', 0)})"
    ]
    for item in payload.get("items", ()):
        auth_label = (
            ",".join(item.get("auth_symbols") or ())
            if item.get("login_status") == AUTH_STATUS_PROTECTED and item.get("auth_symbols")
            else (item.get("login_status") or "not_determined")
        )
        flag = " [UNPROTECTED-MUTATING]" if item.get("unprotected_mutating") else ""
        partial_flag = " [beginning unknown]" if item.get("confidence") == "partial" else ""
        ds = ",".join(item.get("data_stores") or ()) or "-"
        ext = ",".join(item.get("external_sinks") or ()) or "-"
        lines.append(
            f"{item.get('kind', '')} {item.get('method', '')} {item.get('route_or_trigger', '')} "
            f"({item.get('file_line', '')}) auth=[{auth_label}]{flag}{partial_flag} "
            f"ds=[{ds}] ext=[{ext}] taint={item.get('dataflow_taint_count', 0)}"
        )
    return "\n".join(lines) + "\n"
