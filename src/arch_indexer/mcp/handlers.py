# SPDX-License-Identifier: FSL-1.1-ALv2
"""Read-only <50 ms MCP core query handlers over persisted index.db and graph.json."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arch_indexer.core.graph_io import load_graph
from arch_indexer.core.source_scope import in_scope
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp.audit_handlers import (
    ARCH_VIOLATIONS_SCHEMA,
    DEAD_ROUTES_SCHEMA,
    handle_architecture_violations,
    handle_dead_routes,
)
from arch_indexer.mcp.flow_handler import FLOW_TRACE_SCHEMA, handle_flow_trace
from arch_indexer.query import (
    QueryError,
    SymbolNotFoundError,
    _query_refs_detail,
    _resolve_repo_index,
    build_distinct_ref_fqnames_by_leaf,
    query_def,
    resolve_symbol,
)

_BOUNDARY_PREFIXES = ("ds:", "ext:", "svc:", "res:", "sec:", "obs:")


class McpToolError(ValueError):
    """Base error for MCP tool validation or execution failures."""


class UnknownToolError(McpToolError):
    """Raised when dispatch() is called with an unregistered tool name."""


def _stat_key(path: Path) -> tuple[Path, int, int] | None:
    try:
        st = path.stat()
        return (path, st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _req_str(args: Mapping[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise McpToolError(f"missing or invalid required string argument: {key}")
    return val.strip()


def _opt_bool(args: Mapping[str, Any], key: str, default: bool) -> bool:
    val = args.get(key, default)
    if not isinstance(val, bool):
        raise McpToolError(f"argument '{key}' must be a boolean")
    return val


def _opt_int(args: Mapping[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    val = args.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
        raise McpToolError(f"argument '{key}' must be an integer between {lo} and {hi}")
    return val


def _parse_roles(raw: Any) -> set[str] | None:
    if raw is None:
        return None
    items = raw.split(",") if isinstance(raw, str) else raw if isinstance(raw, Sequence) else None
    if items is None:
        raise McpToolError("argument 'ref_role' must be a string or list of strings")
    parts = {str(p).strip().lower() for p in items if str(p).strip()}
    if not parts:
        raise McpToolError("argument 'ref_role' must not be empty")
    return parts


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _has_column(conn: sqlite3.Connection, table: str, column: str) -> bool:
    return any(r["name"] == column for r in conn.execute(f'PRAGMA table_info("{table}")'))


def _fetch_symbol_roles(conn: sqlite3.Connection, fqs: Sequence[str]) -> dict[str, dict[str, str]]:
    unique = sorted({fq for fq in fqs if fq})
    if not unique or not _has_table(conn, "symbol_roles"):
        return {}
    ph = ", ".join("?" for _ in unique)
    rows = conn.execute(
        f"SELECT fqname, role, reason FROM symbol_roles WHERE fqname IN ({ph})", unique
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
    cols = "caller_fqname, callee_fqname, file_path, line, edge_kind"
    key_col = "caller_fqname" if direction == "forward" else "callee_fqname"
    known_internal: set[str] = set(depths)
    # Only forward callees can be external: a backward caller is the code at an
    # indexed call site (including synthetic ``<module>``/``__main__`` anchors).
    filter_external = not include_external and direction == "forward"
    has_symbols = filter_external and _has_table(conn, "symbols")
    has_entrypoints = filter_external and _has_table(conn, "entrypoints")

    for depth in range(1, max_depth + 1):
        if not frontier or len(depths) >= limit:
            break
        ph = ", ".join("?" for _ in frontier)
        sql = f"SELECT {cols} FROM call_edges WHERE {key_col} IN ({ph})"
        candidates = sorted(
            (
                r["caller_fqname"],
                r["callee_fqname"],
                r["file_path"],
                int(r["line"]),
                r["edge_kind"] or "call",
            )
            for r in conn.execute(sql, frontier)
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
                sph = ", ".join("?" for _ in to_check)
                known_internal.update(
                    r["fqname"]
                    for r in conn.execute(
                        f"SELECT fqname FROM symbols WHERE fqname IN ({sph})", to_check
                    )
                )
            # Entrypoint anchors (e.g. synthetic ``mod.__main__`` blocks) are in-repo
            # even without a ``symbols`` row; keep them so upstream traces reach them.
            to_check = [nb for nb in to_check if nb not in known_internal]
            if to_check and has_entrypoints:
                eph = ", ".join("?" for _ in to_check)
                known_internal.update(
                    r["symbol_fqname"]
                    for r in conn.execute(
                        "SELECT DISTINCT symbol_fqname FROM entrypoints "
                        f"WHERE symbol_fqname IN ({eph})",
                        to_check,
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
    base_depths = {seed: 0 for seed in sorted(set(seeds))}
    if not base_depths or not _has_table(conn, "call_edges"):
        return base_depths, []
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
    return depths, edges_out[:limit]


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
        ph = ", ".join("?" for _ in impacted_files)
        mods = {
            r["module"]
            for r in conn.execute(
                f"SELECT module FROM files WHERE path IN ({ph}) AND module IS NOT NULL",
                sorted(impacted_files),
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
            hits[tgt] = bounds.get(tgt, {"id": tgt})
    return sorted(mods), [hits[k] for k in sorted(hits)]


_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "def",
        "description": "Look up symbol definitions with file:line and symbol_role.",
        "inputSchema": {
            "type": "object",
            "properties": {"symbol": {"type": "string"}},
            "required": ["symbol"],
        },
    },
    {
        "name": "refs",
        "description": "Find callers/references with optional ref_role filtering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "ref_role": {"type": ["string", "array"]},
                "kind": {"type": "string"},
                "include_tests": {"type": "boolean", "default": False},
                "via_dispatch": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "default": 50},
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "reach",
        "description": "Fast BFS reachability over persisted call_edges.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "direction": {
                    "type": "string",
                    "enum": ["forward", "backward", "both"],
                    "default": "both",
                },
                "max_depth": {"type": "integer", "default": 4},
                "include_tests": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 100},
            },
            "required": ["target"],
        },
    },
    {
        "name": "blast_radius",
        "description": "Compute impacted entrypoints, modules, and boundaries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_or_symbol": {"type": "string"},
                "max_depth": {"type": "integer", "default": 4},
                "include_tests": {"type": "boolean", "default": False},
            },
            "required": ["file_or_symbol"],
        },
    },
    FLOW_TRACE_SCHEMA,
    ARCH_VIOLATIONS_SCHEMA,
    DEAD_ROUTES_SCHEMA,
]


class ReadOnlyMcpHandlers:
    """Stateless, read-only MCP query handlers over persisted index.db and graph.json."""

    def __init__(
        self, repo_path: Path, cache_dir: Path | None = None, docs_dir: str = "docs"
    ) -> None:
        self.repo_path = Path(repo_path)
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.docs_dir = docs_dir
        self._store: IndexStore | None = None
        self._store_key: tuple[Path, int, int] | None = None
        self._resolved_root: Path | None = None
        self._graph_cache: dict[str, Any] | None = None
        self._graph_key: tuple[Path, int, int] | None = None
        self._graph_index: _GraphIndex | None = None
        self._graph_index_key: tuple[Path, int, int] | None = None
        self._graph_index_graph: Mapping[str, Any] | None = None
        self._arch_cache: tuple[tuple[Any, Any], dict[str, Any]] | None = None
        self._entrypoint_cache: dict[bool, tuple[tuple[Any, Any], list[dict[str, Any]]]] = {}
        self._dead_routes_cache: dict[bool, tuple[tuple[Any, Any], dict[str, Any]]] = {}
        self._ref_fqnames_by_leaf: dict[str, tuple[str, ...]] | None = None
        self._ref_fqnames_key: tuple[Path, int, int] | None = None
        self._handlers: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
            "def": self._handle_def,
            "refs": self._handle_refs,
            "reach": self._handle_reach,
            "blast_radius": self._handle_blast_radius,
            "flow_trace": lambda args: handle_flow_trace(self, args),
            "architecture_violations": lambda args: handle_architecture_violations(self, args),
            "dead_routes": lambda args: handle_dead_routes(self, args),
        }

    def close(self) -> None:
        if self._store is not None:
            self._store.close()
            self._store = self._store_key = None
        self._ref_fqnames_by_leaf = None
        self._ref_fqnames_key = None

    def open_store(self) -> tuple[IndexStore, Path]:
        """Return a cached strictly read-only IndexStore and resolved repo root."""
        resolved_root, db_path = _resolve_repo_index(self.repo_path, self.cache_dir)
        key = _stat_key(db_path)
        if self._store is not None and self._store_key == key and self._resolved_root is not None:
            return self._store, self._resolved_root
        self.close()
        try:
            store = IndexStore(db_path, read_only=True)
        except sqlite3.DatabaseError as exc:
            raise QueryError(f"index is unreadable: {db_path}: {exc}") from exc
        self._store, self._store_key, self._resolved_root = store, key, resolved_root
        return store, resolved_root

    def get_distinct_ref_fqnames_by_leaf(
        self,
        store: IndexStore | None = None,
        store_key: Any = None,
    ) -> dict[str, tuple[str, ...]]:
        """Return mtime-cached map of leaf name to unresolved reference fqnames."""
        if store is None:
            store, _ = self.open_store()
            store_key = self._store_key
        if (
            self._ref_fqnames_by_leaf is not None
            and store_key is not None
            and self._ref_fqnames_key == store_key
        ):
            return self._ref_fqnames_by_leaf
        by_leaf = build_distinct_ref_fqnames_by_leaf(store.conn)
        self._ref_fqnames_by_leaf = by_leaf
        self._ref_fqnames_key = store_key
        return by_leaf

    def load_graph(self) -> dict[str, Any]:
        """Return mtime/size-cached ``graph.json`` payload, or ``{}`` when absent."""
        root = self._resolved_root or self.repo_path
        graph_path = root / self.docs_dir / "graph.json"
        if not graph_path.is_file() and self._resolved_root is None:
            try:
                resolved_root, _ = _resolve_repo_index(self.repo_path, self.cache_dir)
                graph_path = resolved_root / self.docs_dir / "graph.json"
            except QueryError:
                pass
        key = _stat_key(graph_path)
        if key is None:
            self._graph_cache = self._graph_key = None
            self._graph_index = self._graph_index_key = self._graph_index_graph = None
            return {}
        if self._graph_cache is not None and self._graph_key == key:
            return self._graph_cache
        try:
            data = load_graph(graph_path)
        except (OSError, json.JSONDecodeError):
            data = {}
        self._graph_cache, self._graph_key = data, key
        self._graph_index = self._graph_index_key = self._graph_index_graph = None
        return data

    def get_graph_index(self) -> _GraphIndex:
        """Return precomputed lookup indexes for the current mtime-cached ``graph.json``."""
        graph = self.load_graph()
        if (
            self._graph_index is None
            or self._graph_index_key != self._graph_key
            or self._graph_index_graph is not graph
        ):
            self._graph_index = _build_graph_index(graph)
            self._graph_index_key = self._graph_key
            self._graph_index_graph = graph
        return self._graph_index

    def tool_schemas(self) -> list[dict[str, Any]]:
        return [dict(s) for s in _TOOL_SCHEMAS]

    def dispatch(self, tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        handler = self._handlers.get(tool_name)
        if handler is None:
            raise UnknownToolError(f"unknown tool: {tool_name}")
        if not isinstance(arguments, Mapping):
            raise McpToolError("arguments must be a mapping")
        return handler(arguments)

    def _handle_def(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        symbol = _req_str(arguments, "symbol")
        store, _ = self.open_store()
        try:
            defs = query_def(store.conn, symbol)
        except SymbolNotFoundError as exc:
            return {
                "symbol": symbol,
                "found": False,
                "definitions": [],
                "suggestions": list(exc.suggestions),
            }
        roles = _fetch_symbol_roles(store.conn, [d["fqname"] for d in defs])
        out = []
        for d in defs:
            item = dict(d)
            ri = roles.get(d["fqname"])
            item["symbol_role"] = ri["role"] if ri else "other"
            if ri and ri.get("reason"):
                item["role_reason"] = ri["reason"]
            item["file_line"] = f"{d['file_path']}:{d['start_line']}"
            out.append(item)
        return {"symbol": symbol, "found": True, "count": len(out), "definitions": out}

    def _handle_refs(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        symbol = _req_str(arguments, "symbol")
        ref_roles = _parse_roles(arguments.get("ref_role"))
        kind = arguments.get("kind")
        if kind is not None and not isinstance(kind, str):
            raise McpToolError("argument 'kind' must be a string")
        include_tests = _opt_bool(arguments, "include_tests", False)
        via_dispatch = _opt_bool(arguments, "via_dispatch", True)
        limit = _opt_int(arguments, "limit", 50, 1, 500)

        store, _ = self.open_store()
        store_key = self._store_key

        def _get_leaf_map() -> dict[str, tuple[str, ...]]:
            return self.get_distinct_ref_fqnames_by_leaf(store=store, store_key=store_key)

        fetch_lim = max(limit * 10, 500) if ref_roles is not None else limit
        eff_kind = kind if kind is not None else ("all" if ref_roles is not None else None)
        try:
            detail = _query_refs_detail(
                store.conn,
                symbol,
                limit=fetch_lim,
                include_tests=include_tests,
                kind=eff_kind,
                via_dispatch=via_dispatch,
                ref_fqnames_by_leaf=_get_leaf_map,
            )
            refs, total = detail["references"], detail["total"]
        except SymbolNotFoundError as exc:
            return {
                "symbol": symbol,
                "found": False,
                "total": 0,
                "references": [],
                "suggestions": list(exc.suggestions),
            }
        if (ref_roles is not None or via_dispatch) and total > len(refs):
            detail = _query_refs_detail(
                store.conn,
                symbol,
                limit=total,
                include_tests=include_tests,
                kind=eff_kind,
                via_dispatch=via_dispatch,
                ref_fqnames_by_leaf=_get_leaf_map,
            )
            refs, total = detail["references"], detail["total"]

        fqs = sorted({r["symbol_fqname"] for r in refs if r.get("symbol_fqname")})
        role_map: dict[tuple[str, str, int, int, str], str | None] = {}
        if fqs and _has_column(store.conn, "references", "ref_role"):
            ph = ", ".join("?" for _ in fqs)
            sql = (
                'SELECT symbol_fqname, file_path, line, col, ref_kind, ref_role FROM "references" '
                f"WHERE symbol_fqname IN ({ph})"
            )
            role_map = {
                (
                    r["symbol_fqname"],
                    r["file_path"],
                    int(r["line"]),
                    int(r["col"]),
                    r["ref_kind"],
                ): r["ref_role"]
                for r in store.conn.execute(sql, fqs)
            }

        enriched = []
        seen_locs: set[tuple[str, int]] = set()
        for ref in refs:
            item = dict(ref)
            item["ref_role"] = role_map.get(
                (
                    ref["symbol_fqname"],
                    ref["file_path"],
                    int(ref["line"]),
                    int(ref["col"]),
                    ref["ref_kind"],
                )
            )
            item["edge_kind"] = "dispatch" if item.get("via") else item["ref_kind"]
            if ref_roles is None or (item["ref_role"] or "").lower() in ref_roles:
                enriched.append(item)
                seen_locs.add((ref["file_path"], int(ref["line"])))
        if (
            via_dispatch
            and (
                eff_kind is None
                or any(p.strip().lower() in ("all", "call") for p in eff_kind.split(","))
            )
            and (ref_roles is None or "method_call" in ref_roles)
            and _has_table(store.conn, "call_edges")
        ):
            target_fqs = detail["resolution"].fqnames
            if target_fqs:
                t_ph = ", ".join("?" for _ in target_fqs)
                d_rows = store.conn.execute(
                    "SELECT caller_fqname, callee_fqname, file_path, line FROM call_edges "
                    f"WHERE callee_fqname IN ({t_ph}) AND edge_kind = 'dispatch' "
                    "ORDER BY file_path, line, caller_fqname",
                    target_fqs,
                ).fetchall()
                for d_row in d_rows:
                    fp, ln = str(d_row["file_path"]), int(d_row["line"])
                    if not in_scope(fp, include_tests) or (fp, ln) in seen_locs:
                        continue
                    seen_locs.add((fp, ln))
                    enriched.append(
                        {
                            "symbol_fqname": str(d_row["callee_fqname"]),
                            "caller": str(d_row["caller_fqname"]),
                            "file_path": fp,
                            "line": ln,
                            "col": 0,
                            "ref_kind": "call",
                            "ref_role": "method_call",
                            "edge_kind": "dispatch",
                        }
                    )
                    total += 1
        return {
            "symbol": symbol,
            "found": True,
            "total": len(enriched) if ref_roles is not None else total,
            "returned": min(len(enriched), limit),
            "references": enriched[:limit],
        }

    def _handle_reach(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        target = _req_str(arguments, "target")
        direction = arguments.get("direction", "both")
        if direction not in ("forward", "backward", "both"):
            raise McpToolError("argument 'direction' must be one of: forward, backward, both")
        max_depth = _opt_int(arguments, "max_depth", 4, 0, 12)
        include_tests = _opt_bool(arguments, "include_tests", False)
        limit = _opt_int(arguments, "limit", 100, 1, 1000)

        store, _ = self.open_store()
        res = resolve_symbol(store.conn, target)
        if not res.fqnames:
            return {
                "target": target,
                "found": False,
                "direction": direction,
                "seeds": [],
                "nodes": [],
                "edges": [],
            }

        depths, edges = _bfs_call_edges(
            store.conn, res.fqnames, direction, max_depth, include_tests, limit
        )
        roles = _fetch_symbol_roles(store.conn, list(depths))
        ep_by_fq: dict[str, list[dict[str, Any]]] = {}
        for r in store.conn.execute(
            "SELECT symbol_fqname, kind, route_or_trigger "
            "FROM entrypoints WHERE symbol_fqname IS NOT NULL"
        ):
            ep_by_fq.setdefault(r["symbol_fqname"], []).append(
                {"kind": r["kind"], "route_or_trigger": r["route_or_trigger"]}
            )

        nodes = [
            {
                "fqname": fq,
                "depth": depths[fq],
                "symbol_role": roles[fq]["role"] if fq in roles else "other",
                "entrypoints": ep_by_fq.get(fq, []),
            }
            for fq in sorted(depths, key=lambda n: (depths[n], n))
        ]
        return {
            "target": target,
            "found": True,
            "direction": direction,
            "max_depth": max_depth,
            "seeds": list(res.fqnames),
            "nodes": nodes,
            "edges": edges,
        }

    def _handle_blast_radius(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        target = _req_str(arguments, "file_or_symbol")
        max_depth = _opt_int(arguments, "max_depth", 4, 0, 12)
        include_tests = _opt_bool(arguments, "include_tests", False)

        store, _ = self.open_store()
        fsyms = store.conn.execute(
            "SELECT fqname FROM symbols WHERE file_path = ? ORDER BY start_line, fqname", (target,)
        ).fetchall()
        is_file = bool(fsyms) or (
            store.conn.execute("SELECT 1 FROM files WHERE path = ? LIMIT 1", (target,)).fetchone()
            is not None
        )
        if is_file:
            seeds, seed_files = [r["fqname"] for r in fsyms], {target}
        else:
            res = resolve_symbol(store.conn, target)
            if not res.fqnames:
                return {
                    "target": target,
                    "found": False,
                    "kind": "unknown",
                    "impacted_symbols": [],
                    "impacted_entrypoints": [],
                    "impacted_modules": [],
                    "impacted_boundaries": [],
                }
            seeds = list(res.fqnames)
            seed_files = {d["file_path"] for d in res.definitions if d.get("file_path")}

        depths, _ = _bfs_call_edges(store.conn, seeds, "backward", max_depth, include_tests, 1000)
        fqs = sorted(depths)
        sym_files: dict[str, str] = {}
        if fqs:
            ph = ", ".join("?" for _ in fqs)
            sym_files = {
                r["fqname"]: r["file_path"]
                for r in store.conn.execute(
                    f"SELECT fqname, file_path FROM symbols WHERE fqname IN ({ph})", fqs
                )
            }
        files = sorted(seed_files | set(sym_files.values()))

        fq_set, file_set = set(fqs), set(files)
        match_files = seed_files if is_file else set()
        eps = sorted(
            [
                dict(r)
                for r in store.conn.execute(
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
            store.conn,
            self.load_graph(),
            fq_set,
            file_set,
            match_files,
            eps,
            graph_index=self.get_graph_index(),
        )
        roles = _fetch_symbol_roles(store.conn, fqs)
        return {
            "target": target,
            "found": True,
            "kind": "file" if is_file else "symbol",
            "seeds": seeds,
            "impacted_symbols": [
                {
                    "fqname": fq,
                    "file_path": sym_files.get(fq),
                    "depth": depths[fq],
                    "symbol_role": roles[fq]["role"] if fq in roles else "other",
                }
                for fq in sorted(depths, key=lambda n: (depths[n], n))
            ],
            "impacted_entrypoints": eps,
            "impacted_modules": mods,
            "impacted_boundaries": bounds,
        }
