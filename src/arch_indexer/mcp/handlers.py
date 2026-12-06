# SPDX-License-Identifier: FSL-1.1-ALv2
"""Read-only <50 ms MCP core query handlers over persisted index.db and graph.json."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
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
    _resolve_repo_index,
    query_def,
    query_refs,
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
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    depths = {seed: 0 for seed in sorted(set(seeds))}
    frontier = sorted(depths)
    edges_out: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str, int]] = set()
    cols = "caller_fqname, callee_fqname, file_path, line, edge_kind"
    key_col = "caller_fqname" if direction == "forward" else "callee_fqname"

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
        next_nodes: set[str] = set()
        for caller, callee, fp, ln, kind in candidates:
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
            nb = callee if direction == "forward" else caller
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
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    base_depths = {seed: 0 for seed in sorted(set(seeds))}
    if not base_depths or not _has_table(conn, "call_edges"):
        return base_depths, []
    dirs = ("forward", "backward") if direction == "both" else (direction,)
    depths: dict[str, int] = {}
    edges_out: list[dict[str, Any]] = []
    for d in dirs:
        d_depths, d_edges = _bfs_single_direction(
            conn, list(base_depths), d, max_depth, include_tests, limit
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


def _collect_graph_impact(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any],
    fqs: set[str],
    impacted_files: set[str],
    match_files: set[str],
    eps: Sequence[Mapping[str, Any]] = (),
) -> tuple[list[str], list[dict[str, Any]]]:
    f2m = {
        str(f["path"]): str(f["module_id"])
        for f in graph.get("files", [])
        if isinstance(f, Mapping) and f.get("path") and f.get("module_id")
    }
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

    bounds = {
        str(rec["id"]): dict(rec)
        for key in (
            "data_stores",
            "external_sinks",
            "unlinked_external_sinks",
            "resources",
            "sidecars",
        )
        for rec in graph.get(key, [])
        if isinstance(rec, Mapping) and rec.get("id")
    }
    ep_ids = {str(ep["id"]) for ep in eps if ep.get("id") is not None}
    ep_locs = {
        (str(ep["file_path"]), int(ep["line"]))
        for ep in eps
        if ep.get("file_path") and ep.get("line") is not None
    }
    node_ids: set[str] = set(ep_ids)
    for node in graph.get("nodes", []):
        if not isinstance(node, Mapping):
            continue
        n_line = node.get("line")
        n_loc = (
            (str(node["file"]), int(n_line)) if node.get("file") and n_line is not None else None
        )
        if (
            node.get("symbol") in fqs
            or node.get("file") in match_files
            or node.get("id") in ep_ids
            or (n_loc is not None and n_loc in ep_locs)
        ):
            if node.get("id"):
                node_ids.add(str(node["id"]))
            if node.get("module_id"):
                mods.add(str(node["module_id"]))

    hits: dict[str, dict[str, Any]] = {}
    for edge in graph.get("edges", []):
        if isinstance(edge, Mapping):
            src, tgt = str(edge.get("source") or ""), str(edge.get("target") or "")
            if (src in node_ids or edge.get("file") in match_files) and (
                tgt in bounds or tgt.startswith(_BOUNDARY_PREFIXES)
            ):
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
        self._arch_cache: tuple[tuple[Any, Any], dict[str, Any]] | None = None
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
            return {}
        if self._graph_cache is not None and self._graph_key == key:
            return self._graph_cache
        try:
            data = load_graph(graph_path)
        except (OSError, json.JSONDecodeError):
            data = {}
        self._graph_cache, self._graph_key = data, key
        return data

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
        limit = _opt_int(arguments, "limit", 50, 1, 500)

        store, _ = self.open_store()
        fetch_lim = max(limit * 10, 500) if ref_roles is not None else limit
        eff_kind = kind if kind is not None else ("all" if ref_roles is not None else None)
        try:
            refs, total = query_refs(
                store.conn, symbol, limit=fetch_lim, include_tests=include_tests, kind=eff_kind
            )
        except SymbolNotFoundError as exc:
            return {
                "symbol": symbol,
                "found": False,
                "total": 0,
                "references": [],
                "suggestions": list(exc.suggestions),
            }
        if ref_roles is not None and total > len(refs):
            refs, total = query_refs(
                store.conn, symbol, limit=total, include_tests=include_tests, kind=eff_kind
            )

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
            if ref_roles is None or (item["ref_role"] or "").lower() in ref_roles:
                enriched.append(item)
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
            store.conn, self.load_graph(), fq_set, file_set, match_files, eps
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
