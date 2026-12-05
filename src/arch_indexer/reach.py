# SPDX-License-Identifier: FSL-1.1-ALv2
"""Reverse reachability from a target symbol back to entrypoints (WP-09)."""

from __future__ import annotations

import sqlite3
from collections import deque
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from arch_indexer.callgraph import Edge, build_call_graph
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.query import (
    DEFAULT_REACH_MAX_CHAINS,
    DEFAULT_REACH_MAX_DEPTH,
    QueryError,
    SymbolNotFoundError,
    _parse_kinds,
    _suggest_symbols,
    resolve_symbol,
    staleness_warning,
)
from arch_indexer.source_scope import in_scope

_TYPE_KINDS = frozenset({"class", "interface", "enum"})


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _short_symbol(fqname: str) -> str:
    """Return ``Owner.method`` (or the bare name when unqualified)."""
    if "." not in fqname:
        return fqname
    return ".".join(fqname.rsplit(".", 2)[-2:])


def _symbol_or_ref_exists(conn: sqlite3.Connection, fqname: str) -> bool:
    return (
        conn.execute("SELECT 1 FROM symbols WHERE fqname = ? LIMIT 1", (fqname,)).fetchone()
        is not None
        or conn.execute(
            'SELECT 1 FROM "references" WHERE symbol_fqname = ? LIMIT 1', (fqname,)
        ).fetchone()
        is not None
    )


def _find_overridden_methods(
    conn: sqlite3.Connection,
    seed_fqnames: Sequence[str],
    *,
    tables: set[str],
) -> list[str]:
    """Transitively collect supertype/interface methods overridden by ``seed_fqnames``."""
    if "symbol_relations" not in tables:
        return []

    seen: set[str] = set(seed_fqnames)
    queue: deque[str] = deque(seed_fqnames)
    extra: list[str] = []

    while queue:
        fq = queue.popleft()
        direct_rows = conn.execute(
            "SELECT target_fqname FROM symbol_relations "
            "WHERE source_fqname = ? AND kind = 'overrides' ORDER BY target_fqname",
            (fq,),
        ).fetchall()
        for row in direct_rows:
            target = row[0]
            if target not in seen:
                seen.add(target)
                extra.append(target)
                queue.append(target)

        if "." in fq:
            owner_fq, member_name = fq.rsplit(".", 1)
            owner_rows = conn.execute(
                "SELECT target_fqname FROM symbol_relations "
                "WHERE source_fqname = ? AND kind IN ('implements', 'extends') "
                "ORDER BY kind, target_fqname",
                (owner_fq,),
            ).fetchall()
            for row in owner_rows:
                candidate = f"{row[0]}.{member_name}"
                if candidate not in seen and _symbol_or_ref_exists(conn, candidate):
                    seen.add(candidate)
                    extra.append(candidate)
                    queue.append(candidate)

    return extra


def _expand_target_seeds(
    conn: sqlite3.Connection,
    fqnames: Sequence[str],
    definitions: Sequence[dict[str, Any]],
    *,
    include_tests: bool,
    tables: set[str],
) -> tuple[list[str], list[str]]:
    """Expand class/interface targets to methods and methods to overridden supertypes."""
    direct_seeds: list[str] = []
    seen_direct: set[str] = set()

    def add_direct(fq: str) -> None:
        if fq not in seen_direct:
            seen_direct.add(fq)
            direct_seeds.append(fq)

    for fq in fqnames:
        add_direct(fq)

    for defn in definitions:
        if defn.get("kind") in _TYPE_KINDS:
            prefix = _escape_like(defn["fqname"]) + ".%"
            rows = conn.execute(
                "SELECT fqname, file_path FROM symbols "
                "WHERE fqname LIKE ? ESCAPE '\\' AND kind IN ('method', 'function') "
                "ORDER BY fqname",
                (prefix,),
            ).fetchall()
            for row in rows:
                if in_scope(row[1], include_tests):
                    add_direct(row[0])

    overridden = _find_overridden_methods(conn, direct_seeds, tables=tables)
    return direct_seeds, [*direct_seeds, *overridden]


def _collect_dispatch_dropped(
    conn: sqlite3.Connection,
    visited: set[str],
    cg_dropped: dict[str, int],
    entrypoint_fqnames: frozenset[str],
    *,
    tables: set[str],
) -> list[dict[str, Any]]:
    """Find ``CallGraph.dispatch_dropped`` entries encountered on the reverse frontier."""
    if not cg_dropped:
        return []

    dropped: dict[str, int] = {}
    for fq in visited:
        if fq in cg_dropped:
            dropped[fq] = cg_dropped[fq]

    # If a non-entrypoint node on the reverse frontier overrides an interface method whose
    # dispatch edges were dropped, report that interface method too because callers calling
    # through the interface could reach this node.
    non_entry_visited = sorted(fq for fq in visited if fq not in entrypoint_fqnames)
    if non_entry_visited and "symbol_relations" in tables:
        for fq in non_entry_visited:
            for super_fq in _find_overridden_methods(conn, [fq], tables=tables):
                if super_fq in cg_dropped:
                    dropped[super_fq] = cg_dropped[super_fq]

    return [{"symbol": fq, "implementations": dropped[fq]} for fq in sorted(dropped)]


def query_reach(
    conn: sqlite3.Connection,
    symbol: str,
    *,
    max_depth: int = DEFAULT_REACH_MAX_DEPTH,
    max_chains: int = DEFAULT_REACH_MAX_CHAINS,
    kinds: str | Sequence[str] | None = None,
    include_tests: bool = False,
    fanout_cap: int | None = None,
    repo: str | Path | None = None,
) -> dict[str, Any]:
    """Find all entrypoints reaching ``symbol`` via shortest-first backward BFS."""
    if max_depth < 0:
        raise QueryError("--max-depth must be zero or a positive integer")
    if max_chains < 1:
        raise QueryError("--max-chains must be a positive integer")

    kind_filter = _parse_kinds(kinds, flag="--kinds")

    prev_factory = conn.row_factory
    if prev_factory is None:
        conn.row_factory = sqlite3.Row
    try:
        resolution = resolve_symbol(conn, symbol)
        if not resolution.fqnames:
            raise SymbolNotFoundError(
                symbol, resolution.normalised, _suggest_symbols(conn, resolution.normalised)
            )
    finally:
        if prev_factory is None:
            conn.row_factory = prev_factory

    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    direct_seeds, all_seeds = _expand_target_seeds(
        conn,
        resolution.fqnames,
        resolution.definitions,
        include_tests=include_tests,
        tables=tables,
    )

    cg = build_call_graph(
        conn,
        include_tests=include_tests,
        fanout_cap=fanout_cap,
        repo=repo,
    )

    ep_rows = list_entrypoints(conn, order_by="id")
    entrypoints_by_fq: dict[str, list[dict[str, Any]]] = {}
    for row in ep_rows:
        fq = row["symbol_fqname"]
        file_path = row["file_path"]
        if not fq or not in_scope(file_path, include_tests):
            continue
        entrypoints_by_fq.setdefault(fq, []).append(
            {
                "id": row["id"],
                "kind": row["kind"],
                "method": row["method"],
                "route_or_trigger": row["route_or_trigger"],
                "symbol_fqname": fq,
                "file_path": file_path,
                "line": row["line"],
            }
        )
    all_entrypoint_fqnames = frozenset(entrypoints_by_fq)

    parent: dict[str, Edge | None] = {}
    depth_of: dict[str, int] = {}
    queue: deque[str] = deque()
    for seed in all_seeds:
        if seed not in parent:
            parent[seed] = None
            depth_of[seed] = 0
            queue.append(seed)

    while queue:
        current = queue.popleft()
        cur_depth = depth_of[current]
        if cur_depth >= max_depth:
            continue
        for edge in cg.reverse.get(current, ()):
            if edge.caller not in parent:
                parent[edge.caller] = edge
                depth_of[edge.caller] = cur_depth + 1
                queue.append(edge.caller)

    chains: list[dict[str, Any]] = []
    for fq, eps in entrypoints_by_fq.items():
        if fq not in parent:
            continue
        chain_edges: list[dict[str, Any]] = []
        node = fq
        while parent[node] is not None:
            edge = parent[node]
            assert edge is not None
            chain_edges.append(
                {
                    "caller": edge.caller,
                    "callee": edge.callee,
                    "file": edge.file,
                    "line": edge.line,
                    "kind": edge.kind,
                }
            )
            node = edge.callee

        for ep in eps:
            if kind_filter is not None and (ep["kind"] or "").lower() not in kind_filter:
                continue
            chains.append(
                {
                    "entrypoint": ep,
                    "edges": chain_edges,
                    "liveness": None,
                }
            )

    chains.sort(
        key=lambda chain: (
            len(chain["edges"]),
            chain["entrypoint"]["kind"] or "",
            chain["entrypoint"]["route_or_trigger"] or "",
            chain["entrypoint"]["id"],
        )
    )

    total = len(chains)
    returned_chains = chains[:max_chains]
    truncated = total > len(returned_chains)

    dispatch_dropped = _collect_dispatch_dropped(
        conn,
        set(parent),
        cg.dispatch_dropped,
        all_entrypoint_fqnames,
        tables=tables,
    )

    stale = staleness_warning(conn, Path(repo) if repo is not None else None)
    payload: dict[str, Any] = {
        "query": symbol,
        "target": resolution.normalised,
        "targets": sorted(direct_seeds),
        "count": total,
        "returned": len(returned_chains),
        "limit": max_chains,
        "truncated": truncated,
        "max_depth": max_depth,
        "chains": returned_chains,
        "dispatch_dropped": dispatch_dropped,
        "dead_ends": [],
    }
    if stale:
        payload["warnings"] = [stale]
    return payload


def format_reach_lines(result: dict[str, Any]) -> list[str]:
    """Render ``query_reach`` output as compact human/agent-readable text lines."""
    lines: list[str] = []
    for chain in result["chains"]:
        ep = chain["entrypoint"]
        tag_parts = [ep["kind"] or "entrypoint"]
        if ep.get("method"):
            tag_parts.append(str(ep["method"]))
        if ep.get("route_or_trigger"):
            tag_parts.append(str(ep["route_or_trigger"]))
        prefix = f"[{' '.join(tag_parts)}] id={ep['id']} {ep['symbol_fqname']}"
        edges = chain["edges"]
        if not edges:
            lines.append(prefix)
        else:
            hops = [
                f"{_short_symbol(edge['callee'])} ({Path(edge['file']).name}:{edge['line']})"
                for edge in edges
            ]
            lines.append(f"{prefix} -> {' -> '.join(hops)}")

    target_label = result.get("target") or result["query"]
    lines.append(
        f"# {result['count']} entrypoints reach {target_label} "
        f"(max depth {result['max_depth']}); "
        f"{len(result['dispatch_dropped'])} dispatch expansions dropped"
    )
    for dropped in result["dispatch_dropped"]:
        sym = dropped["symbol"]
        impls = dropped["implementations"]
        lines.append(f"# dispatch dropped: {sym} ({impls} implementations)")
    return lines
