# SPDX-License-Identifier: FSL-1.1-ALv2
"""Read-only MCP flow_trace handler over persisted index.db and graph.json."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.route_link import normalise_route, score
from arch_indexer.core.source_scope import in_scope
from arch_indexer.query import resolve_symbol

if TYPE_CHECKING:
    from arch_indexer.mcp.handlers import ReadOnlyMcpHandlers, _GraphIndex

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"})
_METHOD_ROUTE_RE = re.compile(r"^([A-Za-z]+)\s+(/\S*)$")

FLOW_TRACE_SCHEMA: dict[str, Any] = {
    "name": "flow_trace",
    "description": (
        "Trace FE caller -> entrypoint -> services -> data-store/external flow for a route "
        "or symbol. Static call_edges and graph.json only; unindexed dynamic edges are omitted."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "route_or_symbol": {"type": "string"},
            "max_depth": {"type": "integer", "default": 6},
            "include_tests": {"type": "boolean", "default": False},
            "include_external": {"type": "boolean", "default": False},
            "limit": {"type": "integer", "default": 200},
        },
        "required": ["route_or_symbol"],
    },
}


def _parse_route_target(target: str) -> tuple[str | None, str] | None:
    match = _METHOD_ROUTE_RE.match(target)
    if match and match.group(1).upper() in _HTTP_METHODS:
        return match.group(1).upper(), match.group(2)
    return (None, target) if target.startswith("/") else None


def _norm_ep_method(kind: Any, method: Any) -> str:
    norm = str(method or "").upper()
    if not norm and str(kind or "http").lower() == "http":
        return "ANY"
    return norm


def _load_entrypoint_candidates(
    conn: sqlite3.Connection, graph: Mapping[str, Any], include_tests: bool, has_ep_table: bool
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    by_loc_route: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    by_loc_route_noln: dict[tuple[str, str, str], dict[str, Any]] = {}
    if has_ep_table:
        for ep in list_entrypoints(conn):
            if ep.get("kind") == "api_call":
                continue
            fp = str(ep.get("file_path") or "")
            if fp and not in_scope(fp, include_tests):
                continue
            row = dict(ep)
            if row.get("id") is not None:
                seen_ids.add(str(row["id"]))
            route = str(row.get("route_or_trigger") or "")
            if fp and route:
                norm_method = _norm_ep_method(row.get("kind"), row.get("method"))
                ln = int(row.get("line") or 0)
                by_loc_route[(fp, norm_method, route, ln)] = row
                by_loc_route_noln.setdefault((fp, norm_method, route), row)
            candidates.append(row)

    for node in graph.get("nodes", []):
        if not isinstance(node, Mapping) or node.get("kind") != "entrypoint":
            continue
        meta = node.get("metadata") if isinstance(node.get("metadata"), Mapping) else {}
        if meta.get("kind") == "api_call":
            continue
        ep_id, fp = str(node.get("id") or ""), str(node.get("file") or "")
        if (ep_id and ep_id in seen_ids) or (fp and not in_scope(fp, include_tests)):
            continue
        kind = str(meta.get("kind") or "http")
        norm_method = _norm_ep_method(kind, meta.get("method"))
        route = str(meta.get("route") or node.get("symbol") or "")
        ln = int(node.get("line") or 0)
        existing = by_loc_route.get((fp, norm_method, route, ln))
        if existing is None and ln == 0:
            existing = by_loc_route_noln.get((fp, norm_method, route))
        elif existing is None:
            existing = by_loc_route.get((fp, norm_method, route, 0))
        if existing is not None:
            if ep_id:
                existing["graph_id"] = ep_id
                seen_ids.add(ep_id)
            continue
        row = {
            "id": ep_id,
            "kind": kind,
            "method": meta.get("method"),
            "route_or_trigger": route,
            "symbol_fqname": node.get("symbol"),
            "file_path": fp,
            "line": ln,
            "name": node.get("symbol") or ep_id,
        }
        candidates.append(row)
        if ep_id:
            seen_ids.add(ep_id)
        if fp and route:
            by_loc_route[(fp, norm_method, route, ln)] = row
            by_loc_route_noln.setdefault((fp, norm_method, route), row)
    return candidates


def _match_route_entrypoints(
    candidates: list[dict[str, Any]], method_filter: str | None, route_path: str
) -> list[dict[str, Any]]:
    stripped = route_path.strip()
    call_segs, is_root = normalise_route(stripped), stripped == "/"
    if not call_segs and not is_root:
        return []
    scored: list[tuple[tuple[int, int, float], dict[str, Any]]] = []
    for ep in candidates:
        if str(ep.get("kind") or "http").lower() != "http":
            continue
        cand_route = str(ep.get("route_or_trigger") or "").strip()
        cand_method = str(ep.get("method") or "").upper()
        if not cand_route or (
            method_filter and cand_method and cand_method not in (method_filter, "ANY")
        ):
            continue
        if is_root:
            if cand_route == "/":
                scored.append(((1, 1, 3.0), ep))
            continue
        route_segs = normalise_route(cand_route)
        if len(route_segs) > len(call_segs):
            # A query that is only the tail of a route (``/orders`` vs ``/api/orders``)
            # must not match; prefixed queries (``/v2/api/orders``) still may.
            continue
        if (sc := score(call_segs, route_segs)) is not None:
            rank = (0 if sc["weak"] else 1, 1 if len(call_segs) == len(route_segs) else 0, sc["s"])
            scored.append((rank, ep))
    if not scored:
        return []
    best = max(rank for rank, _ in scored)
    matched = [ep for rank, ep in scored if rank == best]
    matched.sort(
        key=lambda e: (
            str(e.get("file_path") or ""),
            int(e.get("line") or 0),
            str(e.get("id") or ""),
        )
    )
    return matched


def _collect_graph_edges(
    graph: Mapping[str, Any],
    fqs: set[str],
    ep_ids: set[str],
    boundary_ids: set[str],
    include_tests: bool,
    graph_index: _GraphIndex | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    from arch_indexer.mcp.handlers import _build_graph_index

    idx = graph_index if graph_index is not None else _build_graph_index(graph)
    nodes_by_id = idx.nodes_by_id
    sym_node_ids = set(ep_ids)
    for fq in fqs:
        for node in idx.nodes_by_symbol.get(fq, ()):
            nid = node.get("id")
            if nid:
                sym_node_ids.add(str(nid))

    fe_callers: dict[str, dict[str, Any]] = {}
    fe_edges: list[dict[str, Any]] = []
    for tgt in sorted(ep_ids):
        for edge in idx.fe_to_be_edges.get(tgt, ()):
            src = str(edge.get("source") or "")
            node = nodes_by_id.get(src, {})
            meta = node.get("metadata") if isinstance(node.get("metadata"), Mapping) else {}
            emeta = edge.get("metadata") if isinstance(edge.get("metadata"), Mapping) else {}
            fp = str(node.get("file") or emeta.get("file_path") or edge.get("file") or "")
            if fp and not in_scope(fp, include_tests):
                continue
            ln = int(node.get("line") or emeta.get("line") or edge.get("line") or 0)
            fe_callers[src] = {
                "id": src,
                "label": str(node.get("label") or src),
                "file": fp,
                "line": ln,
                "method": meta.get("method") or emeta.get("method"),
                "route": meta.get("route") or emeta.get("call_path") or node.get("symbol"),
                "target_entrypoint": tgt,
            }
            fe_edges.append(
                {
                    "direction": "frontend",
                    "caller": src,
                    "callee": tgt,
                    "file_path": fp,
                    "line": ln,
                    "edge_kind": "http_request",
                    "depth": 0,
                }
            )

    b_edges: list[dict[str, Any]] = []
    seen_b: set[tuple[str, str, str]] = set()
    for src in sym_node_ids:
        for edge in idx.edges_by_source.get(src, ()):
            tgt = str(edge.get("target") or "")
            kind = str(edge.get("kind") or "boundary")
            if kind == "http_request" and tgt in ep_ids:
                continue
            if tgt in boundary_ids and (src, tgt, kind) not in seen_b:
                seen_b.add((src, tgt, kind))
                b_edges.append(
                    {
                        "direction": "boundary",
                        "caller": src,
                        "callee": tgt,
                        "file_path": str(edge.get("file") or ""),
                        "line": int(edge.get("line") or 0),
                        "edge_kind": kind,
                        "depth": None,
                    }
                )

    fe_edges.sort(key=lambda e: (e["caller"], e["callee"], e["file_path"], e["line"]))
    b_edges.sort(key=lambda e: (e["caller"], e["callee"], e["edge_kind"]))
    return [fe_callers[k] for k in sorted(fe_callers)], fe_edges, b_edges


def handle_flow_trace(
    handlers: ReadOnlyMcpHandlers, arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """Execute ``flow_trace(route_or_symbol)`` over persisted ``index.db`` and ``graph.json``."""
    from arch_indexer.mcp import handlers as _h

    target = _h._req_str(arguments, "route_or_symbol")
    if target.lstrip("-").isdigit():
        raise _h.McpToolError(
            "numeric entrypoint IDs are not supported; pass a route string or symbol fqname"
        )
    max_depth = _h._opt_int(arguments, "max_depth", 6, 0, 12)
    include_tests = _h._opt_bool(arguments, "include_tests", False)
    include_external = _h._opt_bool(arguments, "include_external", False)
    limit = _h._opt_int(arguments, "limit", 200, 1, 1000)

    store, resolved_root = handlers.open_store()
    graph = handlers.load_graph()
    graph_index = handlers.get_graph_index()
    parsed_route = _parse_route_target(target)
    mode = "route" if parsed_route is not None else "symbol"
    empty: dict[str, Any] = {
        "target": target,
        "mode": mode,
        "found": False,
        **{
            k: []
            for k in (
                "seeds",
                "frontend_callers",
                "entrypoints",
                "services",
                "modules",
                "boundaries",
                "edges",
            )
        },
    }

    back_depths: dict[str, int] = {}
    fwd_depths: dict[str, int] = {}
    trace_edges: list[dict[str, Any]] = []
    ep_cache_key = (handlers._store_key, handlers._graph_key)
    cached_eps = handlers._entrypoint_cache.get(include_tests)
    if cached_eps is not None and cached_eps[0] == ep_cache_key:
        candidates = cached_eps[1]
    else:
        candidates = _load_entrypoint_candidates(
            store.conn, graph, include_tests, _h._has_table(store.conn, "entrypoints")
        )
        handlers._entrypoint_cache[include_tests] = (ep_cache_key, candidates)

    if parsed_route is not None:
        matched_eps = _match_route_entrypoints(candidates, *parsed_route)
        if not matched_eps:
            return empty
        seeds = sorted({str(ep["symbol_fqname"]) for ep in matched_eps if ep.get("symbol_fqname")})
        fwd_depths, trace_edges = _h._bfs_call_edges(
            store.conn,
            seeds,
            "forward",
            max_depth,
            include_tests,
            limit,
            include_external=include_external,
        )
    else:
        res = resolve_symbol(store.conn, target, repo_root=resolved_root)
        if not res.fqnames:
            return empty
        seeds = list(res.fqnames)
        back_depths, back_edges = _h._bfs_call_edges(
            store.conn,
            seeds,
            "backward",
            max_depth,
            include_tests,
            limit,
            include_external=include_external,
        )
        fwd_depths, fwd_edges = _h._bfs_call_edges(
            store.conn,
            seeds,
            "forward",
            max_depth,
            include_tests,
            limit,
            include_external=include_external,
        )
        trace_edges = back_edges + fwd_edges
        upstream = set(back_depths) | set(seeds)
        matched_eps = sorted(
            [ep for ep in candidates if ep.get("symbol_fqname") in upstream],
            key=lambda e: (
                str(e.get("file_path") or ""),
                int(e.get("line") or 0),
                str(e.get("id") or ""),
            ),
        )

    all_depths: dict[str, int] = {fq: (-d if d > 0 else 0) for fq, d in back_depths.items()}
    for fq, d in fwd_depths.items():
        if fq not in all_depths or d < abs(all_depths[fq]):
            all_depths[fq] = d
    for fq in seeds:
        all_depths.setdefault(fq, 0)

    fqs = sorted(all_depths)
    sym_files: dict[str, str] = {}
    if fqs:
        ph = ", ".join("?" for _ in fqs)
        sym_files = {
            r["fqname"]: r["file_path"]
            for r in store.conn.execute(
                f"SELECT fqname, file_path FROM symbols WHERE fqname IN ({ph})", fqs
            )
        }
    if not include_external:
        ep_fqs = {str(ep["symbol_fqname"]) for ep in matched_eps if ep.get("symbol_fqname")}
        kept_fqs = {
            fq
            for fq in all_depths
            if fq in sym_files
            or fq in ep_fqs
            or fq in seeds
            # Backward-reached callers sit at indexed call sites, so they are in-repo
            # even without a ``symbols`` row (e.g. synthetic ``mod.<module>`` code).
            or fq in back_depths
            or fq.startswith(_h._BOUNDARY_PREFIXES)
        }
        all_depths = {fq: d for fq, d in all_depths.items() if fq in kept_fqs}
        fqs = sorted(all_depths)
        trace_edges = [
            e for e in trace_edges if e.get("caller") in kept_fqs and e.get("callee") in kept_fqs
        ]
    impacted_files = set(sym_files.values()) | {
        str(ep["file_path"]) for ep in matched_eps if ep.get("file_path")
    }
    modules, boundaries = _h._collect_graph_impact(
        store.conn, graph, set(fqs), impacted_files, set(), matched_eps, graph_index=graph_index
    )
    bound_map = {str(b["id"]): b for b in boundaries if b.get("id")}
    for fq in fqs:
        if fq.startswith(_h._BOUNDARY_PREFIXES) and fq not in bound_map:
            bound_map[fq] = {"id": fq}
    ep_ids = {
        str(v) for ep in matched_eps for v in (ep.get("id"), ep.get("graph_id")) if v is not None
    }
    fe_callers, fe_edges, b_edges = _collect_graph_edges(
        graph, set(fqs), ep_ids, set(bound_map), include_tests, graph_index=graph_index
    )
    roles = _h._fetch_symbol_roles(store.conn, fqs)

    return {
        "target": target,
        "mode": mode,
        "found": True,
        "seeds": seeds,
        "frontend_callers": fe_callers,
        "entrypoints": matched_eps,
        "services": [
            {
                "fqname": fq,
                "file_path": sym_files.get(fq),
                "depth": all_depths[fq],
                "symbol_role": roles[fq]["role"] if fq in roles else "other",
            }
            for fq in sorted(all_depths, key=lambda n: (all_depths[n], n))
            if not fq.startswith(_h._BOUNDARY_PREFIXES)
        ],
        "modules": modules,
        "boundaries": [bound_map[k] for k in sorted(bound_map)],
        "edges": fe_edges + trace_edges + b_edges,
    }
