# SPDX-License-Identifier: FSL-1.1-ALv2
"""Read-only MCP architecture_violations and dead_routes handlers."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from arch_indexer.checks.arch import check_arch
from arch_indexer.core.config import resolve_repo_config_path
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.route_link import normalise_route, score
from arch_indexer.core.source_scope import in_scope
from arch_indexer.query import QueryError

if TYPE_CHECKING:
    from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers

_INFRA_EXACT = frozenset({"/health", "/metrics", "/actuator"})
_INFRA_PREFIXES = ("/actuator/", "/swagger", "/openapi")
_ARCH_ZERO_KEYS = (
    "modules_checked",
    "entrypoints_checked",
    "forbid_rules_checked",
    "cycles",
    "dead_modules",
    "orphan_entrypoints",
    "rule_violations",
    "filtered_noise_violations",
    "total_violations",
)

ARCH_VIOLATIONS_SCHEMA: dict[str, Any] = {
    "name": "architecture_violations",
    "description": "Summarize deterministic architecture check violations over graph.json.",
    "inputSchema": {
        "type": "object",
        "properties": {"signal_only": {"type": "boolean", "default": True}},
        "required": [],
    },
}

DEAD_ROUTES_SCHEMA: dict[str, Any] = {
    "name": "dead_routes",
    "description": "Find dead frontend API calls and unwired backend HTTP routes.",
    "inputSchema": {
        "type": "object",
        "properties": {"include_infra": {"type": "boolean", "default": False}},
        "required": [],
    },
}


def _resolve_root(handlers: ReadOnlyMcpHandlers) -> Path:
    if handlers._resolved_root is not None:
        return handlers._resolved_root
    try:
        _, resolved_root = handlers.open_store()
        return resolved_root
    except QueryError:
        return handlers.repo_path


def _edge_key(m: Mapping[str, Any], s_k: str, t_k: str, k_k: str) -> tuple[str, str, str, str, int]:
    return (
        str(m.get(s_k) or ""),
        str(m.get(t_k) or ""),
        str(m.get(k_k) or "calls"),
        str(m.get("file") or ""),
        int(m.get("line") or 0),
    )


def _filter_noise_violations(
    viols: list[dict[str, Any]], graph: Mapping[str, Any]
) -> list[dict[str, Any]]:
    noise, arch = set(), set()
    for edge in graph.get("edges", ()):
        if isinstance(edge, Mapping):
            key = _edge_key(edge, "source", "target", "kind")
            meta = edge.get("metadata")
            (noise if isinstance(meta, Mapping) and meta.get("signal") == "noise" else arch).add(
                key
            )
    return [
        v
        for v in viols
        if v.get("edge_kind") == "evidence"
        or _edge_key(v, "source_node", "target_node", "edge_kind") not in (noise - arch)
    ]


def handle_architecture_violations(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Run or return cached ``check_arch`` results with optional noise filtering."""
    from arch_indexer.mcp.handlers import McpToolError, _opt_bool, _stat_key

    signal_only = _opt_bool(arguments, "signal_only", True)
    resolved_root = _resolve_root(handlers)
    docs_root = Path(handlers.docs_dir)
    if not docs_root.is_absolute():
        docs_root = resolved_root / docs_root
    graph_path = docs_root / "graph.json"
    if not graph_path.is_file():
        return {
            "found": False,
            "error": f"graph.json not found at {graph_path}",
            "signal_only": signal_only,
            "valid": True,
            "summary": dict.fromkeys(_ARCH_ZERO_KEYS, 0),
            "cycles": [],
            "sccs": [],
            "dead_modules": [],
            "orphan_entrypoints": [],
            "rule_violations": [],
            "notes": [],
        }

    cache_key = (_stat_key(graph_path), _stat_key(resolve_repo_config_path(resolved_root)))
    if handlers._arch_cache is not None and handlers._arch_cache[0] == cache_key:
        rep = handlers._arch_cache[1]
    else:
        try:
            rep = check_arch(
                resolved_root, docs_dir=handlers.docs_dir, cache_dir=handlers.cache_dir
            ).to_dict()
        except ValueError as exc:
            raise McpToolError(str(exc)) from exc
        handlers._arch_cache = (cache_key, rep)

    all_viols = list(rep["rule_violations"])
    kept = (
        _filter_noise_violations(all_viols, handlers.load_graph())
        if (signal_only and all_viols)
        else all_viols
    )
    cycles, dead_mods, orphan_eps = (
        list(rep["cycles"]),
        list(rep["dead_modules"]),
        list(rep["orphan_entrypoints"]),
    )
    total = len(cycles) + len(dead_mods) + len(orphan_eps) + len(kept)
    return {
        "found": True,
        "signal_only": signal_only,
        "valid": total == 0,
        "summary": {
            **rep["summary"],
            "rule_violations": len(kept),
            "filtered_noise_violations": len(all_viols) - len(kept),
            "total_violations": total,
        },
        "cycles": cycles,
        "sccs": list(rep["sccs"]),
        "dead_modules": dead_mods,
        "orphan_entrypoints": orphan_eps,
        "rule_violations": kept,
        "notes": list(rep["notes"]),
    }


def _is_infra_path(route: str) -> bool:
    path = route.split("?", 1)[0].strip().lower()
    if len(path) > 1:
        path = path.rstrip("/")
    return path in _INFRA_EXACT or any(path.startswith(p) for p in _INFRA_PREFIXES)


def _norm_method(method: Any) -> str:
    return str(method or "").strip().upper() or "ANY"


def _fetch_wired_be_symbols(conn: sqlite3.Connection, fqs: Sequence[str]) -> set[str]:
    from arch_indexer.mcp.handlers import _has_table

    unique = sorted({fq for fq in fqs if fq})
    if not unique:
        return set()
    ph = ", ".join("?" for _ in unique)
    wired: set[str] = set()
    if _has_table(conn, "call_edges"):
        rows = conn.execute(
            f"SELECT DISTINCT callee_fqname FROM call_edges WHERE callee_fqname IN ({ph})", unique
        )
        wired.update(str(r["callee_fqname"]) for r in rows)
    if _has_table(conn, "references"):
        rows = conn.execute(
            f'SELECT symbol_fqname, file_path FROM "references" WHERE symbol_fqname IN ({ph})',
            unique,
        )
        wired.update(
            str(r["symbol_fqname"])
            for r in rows
            if r["file_path"] and not in_scope(str(r["file_path"]), include_tests=False)
        )
    return wired


def _collect_be_http_entrypoints(
    conn: sqlite3.Connection, graph: Mapping[str, Any], has_ep_table: bool
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    by_loc: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    by_loc_noln: dict[tuple[str, str, str], dict[str, Any]] = {}

    def _add(eid: str, gid: str, method: str, route: str, fq: str, fp: str, ln: int) -> None:
        row = {
            "id": eid,
            "graph_id": gid,
            "method": method,
            "route": route,
            "symbol_fqname": fq,
            "file": fp,
            "line": ln,
        }
        if eid:
            seen_ids.add(eid)
        if fp and route:
            by_loc[(fp, method, route, ln)] = row
            by_loc_noln.setdefault((fp, method, route), row)
        candidates.append(row)

    if has_ep_table:
        for ep in list_entrypoints(conn, kind="http"):
            fp = str(ep.get("file_path") or "")
            if not (fp and not in_scope(fp, include_tests=False)):
                _add(
                    str(ep.get("id") or ""),
                    "",
                    _norm_method(ep.get("method")),
                    str(ep.get("route_or_trigger") or ""),
                    str(ep.get("symbol_fqname") or ""),
                    fp,
                    int(ep.get("line") or 0),
                )

    for node in graph.get("nodes", ()):
        if not isinstance(node, Mapping) or node.get("kind") != "entrypoint":
            continue
        meta = node.get("metadata") if isinstance(node.get("metadata"), Mapping) else {}
        if str(meta.get("kind") or "http") != "http":
            continue
        ep_id, fp = str(node.get("id") or ""), str(node.get("file") or "")
        if (ep_id and ep_id in seen_ids) or (fp and not in_scope(fp, include_tests=False)):
            continue
        method = _norm_method(meta.get("method"))
        route = str(meta.get("route") or node.get("symbol") or "")
        ln = int(node.get("line") or 0)
        existing = by_loc.get((fp, method, route, ln)) or (
            by_loc_noln.get((fp, method, route)) if ln == 0 else by_loc.get((fp, method, route, 0))
        )
        if existing is not None:
            if ep_id:
                existing["graph_id"] = ep_id
                seen_ids.add(ep_id)
            continue
        _add(
            ep_id,
            ep_id,
            method,
            route,
            str(meta.get("symbol_fqname") or node.get("symbol") or ""),
            fp,
            ln,
        )
    return candidates


def _route_matches(fe_method: str, fe_route: str, be_method: str, be_route: str) -> bool:
    if fe_method not in ("", "ANY") and be_method not in ("", "ANY") and fe_method != be_method:
        return False
    fe_stripped, be_stripped = fe_route.strip(), be_route.strip()
    if fe_stripped == "/" and be_stripped == "/":
        return True
    res = score(normalise_route(fe_stripped), normalise_route(be_stripped))
    return res is not None and not res.get("weak")


def handle_dead_routes(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Report dead frontend API calls and unwired backend HTTP routes."""
    from arch_indexer.mcp.handlers import _has_table, _opt_bool

    include_infra = _opt_bool(arguments, "include_infra", False)
    store, _ = handlers.open_store()
    graph = handlers.load_graph()
    cache_key = (handlers._graph_key, handlers._store_key)
    cached = handlers._dead_routes_cache.get(include_infra)
    if cached is not None and cached[0] == cache_key:
        return cached[1]
    has_ep_table = _has_table(store.conn, "entrypoints")
    nodes = [n for n in graph.get("nodes", ()) if isinstance(n, Mapping)]
    edges = [e for e in graph.get("edges", ()) if isinstance(e, Mapping)]
    has_graph = bool(nodes)
    fe_linked = {
        str(e["source"]) for e in edges if e.get("kind") == "http_request" and e.get("source")
    }
    be_linked = {
        str(e["target"]) for e in edges if e.get("kind") == "http_request" and e.get("target")
    }
    be_candidates = _collect_be_http_entrypoints(store.conn, graph, has_ep_table)

    dead_fe: list[dict[str, Any]] = []
    api_calls: list[tuple[str, str]] = []
    if has_graph:
        for node in nodes:
            if node.get("kind") != "frontend_caller" or str(node.get("id") or "") in fe_linked:
                continue
            fp = str(node.get("file") or "")
            if fp and not in_scope(fp, include_tests=False):
                continue
            meta = node.get("metadata") if isinstance(node.get("metadata"), Mapping) else {}
            dead_fe.append(
                {
                    "id": str(node.get("id") or ""),
                    "method": _norm_method(meta.get("method")),
                    "route": str(meta.get("route") or node.get("symbol") or ""),
                    "file": fp,
                    "line": int(node.get("line") or 0),
                }
            )
    elif has_ep_table:
        for ep in list_entrypoints(store.conn, kind="api_call"):
            fp = str(ep.get("file_path") or "")
            if fp and not in_scope(fp, include_tests=False):
                continue
            fe_m, fe_r = _norm_method(ep.get("method")), str(ep.get("route_or_trigger") or "")
            api_calls.append((fe_m, fe_r))
            if not any(_route_matches(fe_m, fe_r, b["method"], b["route"]) for b in be_candidates):
                dead_fe.append(
                    {
                        "id": str(ep.get("id") or ""),
                        "method": fe_m,
                        "route": fe_r,
                        "file": fp,
                        "line": int(ep.get("line") or 0),
                    }
                )

    wired = _fetch_wired_be_symbols(
        store.conn, [c["symbol_fqname"] for c in be_candidates if c["symbol_fqname"]]
    )
    unwired_be = [
        {k: ep[k] for k in ("id", "method", "route", "symbol_fqname", "file", "line")}
        for ep in be_candidates
        if (include_infra or not _is_infra_path(ep["route"]))
        and ep["id"] not in be_linked
        and not (ep["graph_id"] and ep["graph_id"] in be_linked)
        and not (
            not has_graph
            and api_calls
            and any(_route_matches(m, r, ep["method"], ep["route"]) for m, r in api_calls)
        )
        and not (ep["symbol_fqname"] and ep["symbol_fqname"] in wired)
    ]

    dead_fe.sort(key=lambda r: (r["file"], r["line"], r["method"], r["route"], r["id"]))
    unwired_be.sort(
        key=lambda r: (r["file"], r["line"], r["method"], r["route"], r["symbol_fqname"])
    )
    result = {
        "include_infra": include_infra,
        "dead_fe_routes": dead_fe,
        "unwired_be_routes": unwired_be,
        "summary": {
            "dead_fe_routes": len(dead_fe),
            "unwired_be_routes": len(unwired_be),
            "total_dead_routes": len(dead_fe) + len(unwired_be),
        },
    }
    handlers._dead_routes_cache[include_infra] = (cache_key, result)
    return result
