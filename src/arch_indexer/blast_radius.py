# SPDX-License-Identifier: FSL-1.1-ALv2
"""Shared call-graph and architecture blast-radius computation."""

from __future__ import annotations

import json
import sqlite3
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arch_indexer.core.proof import (
    apply_proof_tier,
    def_proof,
    edge_proof,
    fetch_file_tiers,
    fetch_known_symbols,
    label,
    route_proof,
)
from arch_indexer.core.source_scope import in_scope
from arch_indexer.query import resolve_symbol

_BOUNDARY_PREFIXES = ("ds:", "ext:", "svc:", "res:", "sec:", "obs:")
DEFAULT_MAX_SEEDS = 50


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _fetch_symbol_roles(conn: sqlite3.Connection, fqs: Sequence[str]) -> dict[str, dict[str, str]]:
    unique = sorted({fq for fq in fqs if fq})
    if not unique or not _has_table(conn, "symbol_roles"):
        return {}
    rows = conn.execute(
        "SELECT fqname, role, reason FROM symbol_roles "
        "WHERE fqname IN (SELECT value FROM json_each(?))",
        (json.dumps(unique),),
    )
    return {r["fqname"]: {"role": r["role"], "reason": r["reason"]} for r in rows}


def _bfs_single_direction(
    conn: sqlite3.Connection,
    seeds: Sequence[str],
    direction: str,
    max_depth: int,
    include_tests: bool,
    limit: int,
    *,
    include_external: bool = True,
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    depths = {seed: 0 for seed in sorted(set(seeds))}
    frontier = sorted(depths)
    edges_out: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str, int]] = set()
    if direction == "forward":
        sql = (
            "SELECT caller_fqname, callee_fqname, file_path, line, edge_kind "
            "FROM call_edges WHERE caller_fqname IN (SELECT value FROM json_each(?))"
        )
    else:
        sql = (
            "SELECT caller_fqname, callee_fqname, file_path, line, edge_kind "
            "FROM call_edges WHERE callee_fqname IN (SELECT value FROM json_each(?))"
        )
    known_internal: set[str] = set(depths)
    # Only forward callees can be external: a backward caller is the code at an
    # indexed call site (including synthetic ``<module>``/``__main__`` anchors).
    filter_external = not include_external and direction == "forward"
    has_symbols = filter_external and _has_table(conn, "symbols")
    has_entrypoints = filter_external and _has_table(conn, "entrypoints")

    for depth in range(1, max_depth + 1):
        if not frontier or len(depths) >= limit:
            break
        candidates = sorted(
            (
                r["caller_fqname"],
                r["callee_fqname"],
                r["file_path"],
                int(r["line"]),
                r["edge_kind"] or "call",
            )
            for r in conn.execute(sql, (json.dumps(frontier),))
            if in_scope(r["file_path"], include_tests)
        )
        if filter_external and candidates:
            to_check = sorted(
                {
                    nb
                    for caller, callee, _, _, _ in candidates
                    for nb in (callee if direction == "forward" else caller,)
                    if nb not in known_internal and not nb.startswith(_BOUNDARY_PREFIXES)
                }
            )
            if to_check and has_symbols:
                known_internal.update(
                    r["fqname"]
                    for r in conn.execute(
                        "SELECT fqname FROM symbols "
                        "WHERE fqname IN (SELECT value FROM json_each(?))",
                        (json.dumps(to_check),),
                    )
                )
            # Entrypoint anchors (e.g. synthetic ``mod.__main__`` blocks) are in-repo
            # even without a ``symbols`` row; keep them so upstream traces reach them.
            to_check = [nb for nb in to_check if nb not in known_internal]
            if to_check and has_entrypoints:
                known_internal.update(
                    r["symbol_fqname"]
                    for r in conn.execute(
                        "SELECT DISTINCT symbol_fqname FROM entrypoints "
                        "WHERE symbol_fqname IN (SELECT value FROM json_each(?))",
                        (json.dumps(to_check),),
                    )
                )
        next_nodes: set[str] = set()
        for caller, callee, fp, ln, kind in candidates:
            nb = callee if direction == "forward" else caller
            if (
                filter_external
                and nb not in known_internal
                and not nb.startswith(_BOUNDARY_PREFIXES)
            ):
                continue
            if (caller, callee, fp, ln) not in seen_edges:
                seen_edges.add((caller, callee, fp, ln))
                edges_out.append(
                    {
                        "direction": direction,
                        "caller": caller,
                        "callee": callee,
                        "file_path": fp,
                        "line": ln,
                        "edge_kind": kind,
                        "depth": depth,
                    }
                )
            if nb not in depths and len(depths) < limit:
                depths[nb] = depth
                next_nodes.add(nb)
        frontier = sorted(next_nodes)
    return depths, edges_out


def _bfs_call_edges_with_truncated(
    conn: sqlite3.Connection,
    seeds: Sequence[str],
    direction: str,
    max_depth: int,
    include_tests: bool,
    limit: int,
    *,
    include_external: bool = True,
) -> tuple[dict[str, int], list[dict[str, Any]], bool]:
    base_depths = {seed: 0 for seed in sorted(set(seeds))}
    if not base_depths or not _has_table(conn, "call_edges"):
        return base_depths, [], False
    dirs = ("forward", "backward") if direction == "both" else (direction,)
    depths: dict[str, int] = {}
    edges_out: list[dict[str, Any]] = []
    for d in dirs:
        d_depths, d_edges = _bfs_single_direction(
            conn,
            list(base_depths),
            d,
            max_depth,
            include_tests,
            limit,
            include_external=include_external,
        )
        for fq, depth in d_depths.items():
            if fq not in depths or depth < depths[fq]:
                depths[fq] = depth
        edges_out.extend(d_edges)
    if len(depths) > limit:
        kept = sorted(depths, key=lambda n: (depths[n], n))[:limit]
        depths = {fq: depths[fq] for fq in kept}
    edges_out.sort(
        key=lambda e: (
            e["depth"],
            e["direction"],
            e["caller"],
            e["callee"],
            e["file_path"],
            e["line"],
        )
    )
    return depths, edges_out[:limit], len(edges_out) > limit


def _bfs_call_edges(
    conn: sqlite3.Connection,
    seeds: Sequence[str],
    direction: str,
    max_depth: int,
    include_tests: bool,
    limit: int,
    *,
    include_external: bool = True,
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    depths, edges, _ = _bfs_call_edges_with_truncated(
        conn,
        seeds,
        direction,
        max_depth,
        include_tests,
        limit,
        include_external=include_external,
    )
    return depths, edges


@dataclass(slots=True)
class _GraphIndex:
    """Precomputed lookup indexes over a loaded ``graph.json`` payload."""

    files_to_module: dict[str, str]
    bounds: dict[str, dict[str, Any]]
    nodes_by_id: dict[str, Mapping[str, Any]]
    nodes_by_symbol: dict[str, list[Mapping[str, Any]]]
    nodes_by_file: dict[str, list[Mapping[str, Any]]]
    nodes_by_loc: dict[tuple[str, int], list[Mapping[str, Any]]]
    edges_by_source: dict[str, list[Mapping[str, Any]]]
    edges_by_file: dict[str, list[Mapping[str, Any]]]
    fe_to_be_edges: dict[str, list[Mapping[str, Any]]]


def _build_graph_index(graph: Mapping[str, Any]) -> _GraphIndex:
    """Build lookup dictionaries once per ``graph.json`` load."""
    files_to_module: dict[str, str] = {}
    for f in graph.get("files", ()):
        if isinstance(f, Mapping):
            fp, mid = f.get("path"), f.get("module_id")
            if fp and mid:
                files_to_module[str(fp)] = str(mid)

    bounds: dict[str, dict[str, Any]] = {}
    for key in (
        "data_stores",
        "external_sinks",
        "unlinked_external_sinks",
        "resources",
        "sidecars",
    ):
        for rec in graph.get(key, ()):
            if isinstance(rec, Mapping) and rec.get("id"):
                bounds[str(rec["id"])] = dict(rec)

    nodes_by_id: dict[str, Mapping[str, Any]] = {}
    nodes_by_symbol: dict[str, list[Mapping[str, Any]]] = {}
    nodes_by_file: dict[str, list[Mapping[str, Any]]] = {}
    nodes_by_loc: dict[tuple[str, int], list[Mapping[str, Any]]] = {}
    for node in graph.get("nodes", ()):
        if not isinstance(node, Mapping):
            continue
        nid = node.get("id")
        if nid:
            nodes_by_id[str(nid)] = node
        sym = node.get("symbol")
        if isinstance(sym, str) and sym:
            nodes_by_symbol.setdefault(sym, []).append(node)
        nf = node.get("file")
        if isinstance(nf, str) and nf:
            nodes_by_file.setdefault(nf, []).append(node)
            n_line = node.get("line")
            if n_line is not None:
                nodes_by_loc.setdefault((nf, int(n_line)), []).append(node)

    edges_by_source: dict[str, list[Mapping[str, Any]]] = {}
    edges_by_file: dict[str, list[Mapping[str, Any]]] = {}
    fe_to_be_edges: dict[str, list[Mapping[str, Any]]] = {}
    for edge in graph.get("edges", ()):
        if not isinstance(edge, Mapping):
            continue
        src = str(edge.get("source") or "")
        tgt = str(edge.get("target") or "")
        edges_by_source.setdefault(src, []).append(edge)
        ef = edge.get("file")
        if isinstance(ef, str) and ef:
            edges_by_file.setdefault(ef, []).append(edge)
        if edge.get("kind") == "http_request":
            fe_to_be_edges.setdefault(tgt, []).append(edge)

    return _GraphIndex(
        files_to_module=files_to_module,
        bounds=bounds,
        nodes_by_id=nodes_by_id,
        nodes_by_symbol=nodes_by_symbol,
        nodes_by_file=nodes_by_file,
        nodes_by_loc=nodes_by_loc,
        edges_by_source=edges_by_source,
        edges_by_file=edges_by_file,
        fe_to_be_edges=fe_to_be_edges,
    )


def _collect_graph_impact(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any],
    fqs: set[str],
    impacted_files: set[str],
    match_files: set[str],
    eps: Sequence[Mapping[str, Any]] = (),
    graph_index: _GraphIndex | None = None,
) -> tuple[list[str], list[dict[str, Any]]]:
    idx = graph_index if graph_index is not None else _build_graph_index(graph)
    f2m = idx.files_to_module
    mods = {f2m[fp] for fp in impacted_files if fp in f2m}
    if not mods and impacted_files:
        mods = {
            r["module"]
            for r in conn.execute(
                "SELECT module FROM files "
                "WHERE path IN (SELECT value FROM json_each(?)) AND module IS NOT NULL",
                (json.dumps(sorted(impacted_files)),),
            )
        }

    bounds = idx.bounds
    ep_ids = {str(ep["id"]) for ep in eps if ep.get("id") is not None}
    ep_locs = {
        (str(ep["file_path"]), int(ep["line"]))
        for ep in eps
        if ep.get("file_path") and ep.get("line") is not None
    }
    node_ids: set[str] = set(ep_ids)
    matched_nodes: list[Mapping[str, Any]] = []
    for fq in fqs:
        matched_nodes.extend(idx.nodes_by_symbol.get(fq, ()))
    for fp in match_files:
        matched_nodes.extend(idx.nodes_by_file.get(fp, ()))
    for eid in ep_ids:
        node = idx.nodes_by_id.get(eid)
        if node is not None:
            matched_nodes.append(node)
    for loc in ep_locs:
        matched_nodes.extend(idx.nodes_by_loc.get(loc, ()))
    for node in matched_nodes:
        if node.get("id"):
            node_ids.add(str(node["id"]))
        if node.get("module_id"):
            mods.add(str(node["module_id"]))

    hits: dict[str, dict[str, Any]] = {}
    candidate_edges: list[Mapping[str, Any]] = []
    for nid in node_ids:
        candidate_edges.extend(idx.edges_by_source.get(nid, ()))
    for fp in match_files:
        candidate_edges.extend(idx.edges_by_file.get(fp, ()))
    for edge in candidate_edges:
        tgt = str(edge.get("target") or "")
        if tgt in bounds or tgt.startswith(_BOUNDARY_PREFIXES):
            hits[tgt] = dict(bounds[tgt]) if tgt in bounds else {"id": tgt}
    return sorted(mods), [hits[k] for k in sorted(hits)]


def _run_blast_radius_query(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any],
    seeds: Sequence[str],
    seed_files: set[str],
    match_files: set[str],
    *,
    max_depth: int,
    include_tests: bool,
    max_nodes: int,
    graph_index: _GraphIndex | None,
) -> tuple[
    dict[str, int],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[str],
    list[dict[str, Any]],
    list[dict[str, Any]],
    bool,
]:
    depths, edges, edges_truncated = _bfs_call_edges_with_truncated(
        conn, seeds, "backward", max_depth, include_tests, max_nodes
    )
    fqs = sorted(depths)
    sym_files: dict[str, str] = {}
    if fqs:
        sym_files = {
            r["fqname"]: r["file_path"]
            for r in conn.execute(
                "SELECT fqname, file_path FROM symbols "
                "WHERE fqname IN (SELECT value FROM json_each(?))",
                (json.dumps(fqs),),
            )
        }
    files = sorted(seed_files | set(sym_files.values()))
    fq_set, file_set = set(fqs), set(files)

    eps: list[dict[str, Any]] = []
    if _has_table(conn, "entrypoints"):
        eps = sorted(
            [
                dict(r)
                for r in conn.execute(
                    "SELECT id, kind, method, route_or_trigger, symbol_fqname, file_path, line "
                    "FROM entrypoints"
                )
                if (r["symbol_fqname"] in fq_set) or (r["file_path"] in match_files)
            ],
            key=lambda e: (
                e.get("file_path") or "",
                int(e.get("line") or 0),
                str(e.get("id") or ""),
            ),
        )
    mods, bounds = _collect_graph_impact(
        conn,
        graph,
        fq_set,
        file_set,
        match_files,
        eps,
        graph_index=graph_index,
    )
    roles = _fetch_symbol_roles(conn, fqs)
    impacted_symbols = [
        {
            "fqname": fq,
            "file_path": sym_files.get(fq),
            "depth": depths[fq],
            "symbol_role": roles[fq]["role"] if fq in roles else "other",
        }
        for fq in sorted(depths, key=lambda n: (depths[n], n))
    ]
    return depths, impacted_symbols, eps, mods, bounds, edges, edges_truncated


def compute_blast_radius(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any],
    seed_symbols: Sequence[str],
    seed_files: Sequence[str] | set[str],
    *,
    max_depth: int = 4,
    include_tests: bool = False,
    max_nodes: int = 1000,
    max_seeds: int = DEFAULT_MAX_SEEDS,
    match_files: set[str] | None = None,
    graph_index: _GraphIndex | None = None,
) -> dict[str, Any]:
    """Compute backward blast radius across multiple seed symbols and files."""
    unique_seeds = list(dict.fromkeys(s for s in seed_symbols if s))
    seeds_truncated = len(unique_seeds) > max_seeds
    capped_seeds = unique_seeds[:max_seeds]
    seed_file_set = {f for f in seed_files if f}
    resolved_match_files = (
        set(match_files)
        if match_files is not None
        else (seed_file_set if not capped_seeds else set())
    )

    depths, impacted_symbols, eps, mods, bounds, _, _ = _run_blast_radius_query(
        conn,
        graph,
        capped_seeds,
        seed_file_set,
        resolved_match_files,
        max_depth=max_depth,
        include_tests=include_tests,
        max_nodes=max_nodes,
        graph_index=graph_index,
    )
    enriched_eps = [{**ep, "min_depth": depths.get(ep.get("symbol_fqname") or "", 0)} for ep in eps]
    return {
        "seeds": capped_seeds,
        "truncated": seeds_truncated or len(depths) >= max_nodes,
        "impacted_symbols": impacted_symbols,
        "impacted_entrypoints": enriched_eps,
        "impacted_modules": mods,
        "impacted_boundaries": bounds,
    }


def compute_single_target_blast_radius(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any],
    file_or_symbol: str,
    *,
    max_depth: int = 4,
    include_tests: bool = False,
    max_nodes: int = 1000,
    graph_index: _GraphIndex | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Compute blast radius for a single file path or symbol query (MCP parity)."""
    fsyms = conn.execute(
        "SELECT fqname FROM symbols WHERE file_path = ? ORDER BY start_line, fqname",
        (file_or_symbol,),
    ).fetchall()
    is_file = bool(fsyms) or (
        conn.execute("SELECT 1 FROM files WHERE path = ? LIMIT 1", (file_or_symbol,)).fetchone()
        is not None
    )
    if is_file:
        seeds = [r["fqname"] for r in fsyms]
        seed_files = {file_or_symbol}
    else:
        res = resolve_symbol(conn, file_or_symbol, repo_root=repo_root)
        if not res.fqnames:
            return {
                "target": file_or_symbol,
                "found": False,
                "kind": "unknown",
                "impacted_symbols": [],
                "impacted_entrypoints": [],
                "impacted_modules": [],
                "impacted_boundaries": [],
            }
        seeds = list(res.fqnames)
        seed_files = {d["file_path"] for d in res.definitions if d.get("file_path")}

    _, impacted_symbols, eps, mods, bounds, edges, edges_truncated = _run_blast_radius_query(
        conn,
        graph,
        seeds,
        seed_files,
        seed_files if is_file else set(),
        max_depth=max_depth,
        include_tests=include_tests,
        max_nodes=max_nodes,
        graph_index=graph_index,
    )
    result: dict[str, Any] = {
        "target": file_or_symbol,
        "found": True,
        "kind": "file" if is_file else "symbol",
        "seeds": seeds,
        "impacted_symbols": impacted_symbols,
        "impacted_entrypoints": eps,
        "impacted_modules": mods,
        "impacted_boundaries": bounds,
    }
    _annotate_blast_radius_proofs(conn, result, edges=edges, edges_truncated=edges_truncated)
    return result


def _annotate_blast_radius_proofs(
    conn: sqlite3.Connection,
    result: dict[str, Any],
    *,
    edges: Sequence[Mapping[str, Any]] = (),
    edges_truncated: bool = False,
) -> None:
    impacted_symbols = result["impacted_symbols"]
    eps = result["impacted_entrypoints"]
    bounds = result["impacted_boundaries"]
    file_paths = [
        *(s.get("file_path") or "" for s in impacted_symbols),
        *(ep.get("file_path") or "" for ep in eps),
        *(e.get("file_path") or "" for e in edges),
    ]
    tiers = fetch_file_tiers(conn, file_paths)
    known = fetch_known_symbols(
        conn,
        [
            *(s.get("fqname") or "" for s in impacted_symbols),
            *(e.get("callee") or "" for e in edges),
        ],
    )

    compiler_parents: dict[str, list[str]] = {}
    first_edge_proof: dict[str, str] = {}
    for e in edges:
        caller = str(e.get("caller") or "")
        callee = str(e.get("callee") or "")
        tier, lang = tiers.get(e.get("file_path") or "", ("", ""))
        ek = str(e.get("edge_kind") or "call")
        ep_label = edge_proof(ek, tier, callee in known, lang)
        if caller and caller not in first_edge_proof:
            first_edge_proof[caller] = ep_label
        if ep_label.startswith("compiler:") and callee and caller:
            compiler_parents.setdefault(callee, []).append(caller)

    seed_set = {str(s) for s in result.get("seeds") or () if s}
    compiler_reached: set[str] = set(seed_set)
    queue = deque(sorted(seed_set))
    while queue:
        cur = queue.popleft()
        for caller in compiler_parents.get(cur, ()):
            if caller not in compiler_reached:
                compiler_reached.add(caller)
                queue.append(caller)

    ep_rule_ids: dict[str, str | None] = {}
    ep_ids = [str(ep["id"]) for ep in eps if ep.get("id") is not None]
    if ep_ids and _has_table(conn, "entrypoints"):
        cols = {r[1] for r in conn.execute("PRAGMA table_info(entrypoints)")}
        if "rule_id" in cols:
            ep_rule_ids = {
                str(r[0]): r[1]
                for r in conn.execute(
                    "SELECT id, rule_id FROM entrypoints "
                    "WHERE id IN (SELECT value FROM json_each(?))",
                    (json.dumps(ep_ids),),
                )
            }

    rows: list[dict[str, Any]] = []
    proofs: list[str] = []
    for sym in impacted_symbols:
        fq = str(sym.get("fqname") or "")
        rows.append(sym)
        if fq in compiler_reached:
            tier, lang = tiers.get(sym.get("file_path") or "", ("", ""))
            sym_kind = known.get(fq, "")
            proofs.append(def_proof(tier, sym_kind, lang))
        elif fq in first_edge_proof:
            proofs.append(first_edge_proof[fq])
        elif edges_truncated:
            proofs.append(label("unknown", "path_not_shown"))
        else:
            tier, lang = tiers.get(sym.get("file_path") or "", ("", ""))
            sym_kind = known.get(fq, "")
            proofs.append(def_proof(tier, sym_kind, lang))
    for ep in eps:
        _, lang = tiers.get(ep.get("file_path") or "", ("", ""))
        rid = ep_rule_ids.get(str(ep.get("id") or ""))
        rp = route_proof(
            {"file_path": ep.get("file_path"), "line": ep.get("line"), "rule_id": rid}, lang
        )
        if rp is None:
            rp = label("rule", f"{lang}.route" if lang else "route")
        rows.append(ep)
        proofs.append(rp)
    for b in bounds:
        rows.append(b)
        proofs.append(
            edge_proof(
                str(b.get("boundary") or "boundary"),
                "",
                False,
                "",
                rule_id=str(b.get("rule_id") or ""),
            )
        )
    apply_proof_tier(rows, proofs, result)
