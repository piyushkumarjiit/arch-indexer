# SPDX-License-Identifier: FSL-1.1-ALv2
"""Read-only <50 ms MCP core query handlers over persisted index.db and graph.json."""

from __future__ import annotations

import copy
import json
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from arch_indexer.blast_radius import (
    _BOUNDARY_PREFIXES as _BOUNDARY_PREFIXES,
)
from arch_indexer.blast_radius import (
    _bfs_call_edges,
    _build_graph_index,
    _fetch_symbol_roles,
    _GraphIndex,
    compute_single_target_blast_radius,
)
from arch_indexer.blast_radius import (
    _collect_graph_impact as _collect_graph_impact,
)
from arch_indexer.core.auth_status import (
    load_allow_anonymous_routes,
    resolve_route_auth_status,
)
from arch_indexer.core.graph_io import load_graph
from arch_indexer.core.proof import (
    annotate_def_proof,
    annotate_edge_proofs,
    decorator_guard_lines,
    login_proof,
)
from arch_indexer.core.source_scope import in_scope
from arch_indexer.core.store import IndexStore
from arch_indexer.mcp.audit_handlers import (
    ARCH_VIOLATIONS_SCHEMA,
    DEAD_ROUTES_SCHEMA,
    handle_architecture_violations,
    handle_dead_routes,
)
from arch_indexer.mcp.compact_format import render_compact_reach
from arch_indexer.mcp.flow_handler import FLOW_TRACE_SCHEMA, handle_flow_trace
from arch_indexer.mcp.query_handlers import (
    API_INVENTORY_SCHEMA,
    ARCH_MAP_SCHEMA,
    COVERAGE_SCHEMA,
    ENTRYPOINTS_SCHEMA,
    FILE_SYMBOLS_SCHEMA,
    MODULE_SUMMARY_SCHEMA,
    UNITS_SCHEMA,
    handle_api_inventory,
    handle_arch_map,
    handle_coverage,
    handle_entrypoints,
    handle_file_symbols,
    handle_module_summary,
    handle_units,
)
from arch_indexer.mcp.runtime_handlers import (
    RUNTIME_TOOL_SCHEMAS,
    handle_runtime_spans,
    handle_runtime_summary,
)
from arch_indexer.query import (
    QueryError,
    SymbolNotFoundError,
    _query_refs_detail,
    _resolve_repo_index,
    build_distinct_ref_fqnames_by_leaf,
    query_def,
    resolve_symbol,
    staleness_warning,
)
from arch_indexer.runtime.collector import runtime_db_path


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


_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "def",
        "description": (
            "Look up indexed symbol definitions with file:line, symbol_role, and proof labels. "
            "Static definitions only; dynamic/unindexed symbols return found=false."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"symbol": {"type": "string"}},
            "required": ["symbol"],
        },
    },
    {
        "name": "refs",
        "description": (
            "Find indexed callers/references (including via_dispatch supertype edges) with "
            "file:line, ref_role, and proof labels. Static index edges only."
        ),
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
        "description": (
            "Find HTTP routes whose handlers transitively call a target symbol "
            "(direction='backward', full or short name). Returns method, file:line, "
            "login_status, login_proof, and shortest static call chain "
            "(pass format='compact' for concise text)."
        ),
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
                "format": {"type": "string", "enum": ["compact", "json"], "default": "json"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "blast_radius",
        "description": (
            "Compute impacted entrypoints, modules, and boundaries over static call_edges and "
            "graph.json. Unindexed dynamic call paths are not covered."
        ),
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
    ENTRYPOINTS_SCHEMA,
    FILE_SYMBOLS_SCHEMA,
    MODULE_SUMMARY_SCHEMA,
    UNITS_SCHEMA,
    COVERAGE_SCHEMA,
    ARCH_MAP_SCHEMA,
    API_INVENTORY_SCHEMA,
]


_CBV_METHOD_TO_HTTP_VERB: dict[str, str] = {
    "get": "GET",
    "post": "POST",
    "put": "PUT",
    "patch": "PATCH",
    "delete": "DELETE",
    "list": "GET",
    "create": "POST",
    "retrieve": "GET",
    "update": "PUT",
    "partial_update": "PATCH",
    "destroy": "DELETE",
}


def _inherited_subclasses_by_method(
    conn: sqlite3.Connection,
    cbv_candidates: Sequence[tuple[str, str, str, str]],
    *,
    max_depth: int = 16,
) -> dict[str, list[str]]:
    """Return subclasses that inherit each base CBV method without overriding it."""
    if not cbv_candidates or not _has_table(conn, "symbol_relations"):
        return {}

    children_by_base: dict[str, list[str]] = {}
    seen_bases: set[str] = {parent_fq for _, parent_fq, _, _ in cbv_candidates}
    frontier = sorted(seen_bases)
    for _ in range(max_depth):
        if not frontier:
            break
        next_frontier: list[str] = []
        for r in conn.execute(
            "SELECT source_fqname, target_fqname FROM symbol_relations "
            "WHERE kind IN ('extends', 'implements', 'inherits') "
            "AND target_fqname IN (SELECT value FROM json_each(?))",
            (json.dumps(frontier),),
        ):
            child_fq = str(r["source_fqname"] or "")
            base_fq = str(r["target_fqname"] or "")
            if not child_fq or not base_fq:
                continue
            children_by_base.setdefault(base_fq, []).append(child_fq)
            if child_fq not in seen_bases:
                seen_bases.add(child_fq)
                next_frontier.append(child_fq)
        frontier = sorted(next_frontier)

    if not children_by_base:
        return {}

    descendants_by_base: dict[str, list[str]] = {}
    override_probe_fqs: set[str] = set()
    for _, parent_fq, method_name, _ in cbv_candidates:
        if parent_fq not in descendants_by_base:
            seen_desc: set[str] = {parent_fq}
            queue = [parent_fq]
            descs: list[str] = []
            while queue:
                cur = queue.pop(0)
                for child_fq in children_by_base.get(cur, ()):
                    if child_fq not in seen_desc:
                        seen_desc.add(child_fq)
                        descs.append(child_fq)
                        queue.append(child_fq)
            descendants_by_base[parent_fq] = descs
        for child_fq in descendants_by_base[parent_fq]:
            override_probe_fqs.add(f"{child_fq}.{method_name}")

    overridden_fqs: set[str] = set()
    if override_probe_fqs:
        overridden_fqs = {
            str(r["fqname"])
            for r in conn.execute(
                "SELECT fqname FROM symbols WHERE fqname IN (SELECT value FROM json_each(?))",
                (json.dumps(sorted(override_probe_fqs)),),
            )
        }

    inherited_by_fq: dict[str, list[str]] = {}
    for fq, parent_fq, method_name, _ in cbv_candidates:
        if not descendants_by_base.get(parent_fq):
            continue
        seen_sub: set[str] = {parent_fq}
        queue = [parent_fq]
        inheriting: list[str] = []
        while queue:
            cur = queue.pop(0)
            for child_fq in children_by_base.get(cur, ()):
                if child_fq in seen_sub:
                    continue
                seen_sub.add(child_fq)
                if f"{child_fq}.{method_name}" in overridden_fqs:
                    continue
                inheriting.append(child_fq)
                queue.append(child_fq)
        if inheriting:
            inherited_by_fq[fq] = inheriting
    return inherited_by_fq


def _load_reach_entrypoints(
    conn: sqlite3.Connection, fqnames: Sequence[str]
) -> dict[str, list[dict[str, Any]]]:
    """Load entrypoints for reached ``fqnames`` enriched with method, auth status, and proof."""
    if not fqnames or not _has_table(conn, "entrypoints"):
        return {}
    ep_cols = {r["name"] for r in conn.execute("SELECT name FROM pragma_table_info('entrypoints')")}
    auth_syms_col = (
        "auth_symbols_json" if "auth_symbols_json" in ep_cols else "NULL AS auth_symbols_json"
    )
    status_col = "auth_status" if "auth_status" in ep_cols else "NULL AS auth_status"
    reason_col = (
        "auth_status_reason" if "auth_status_reason" in ep_cols else "NULL AS auth_status_reason"
    )
    evidence_col = "auth_evidence" if "auth_evidence" in ep_cols else "NULL AS auth_evidence"
    ep_select = (
        "SELECT id, kind, method, route_or_trigger, file_path, line, symbol_fqname, "
        f"{auth_syms_col}, {status_col}, {reason_col}, {evidence_col} "
        "FROM entrypoints "
    )
    ep_order = " ORDER BY route_or_trigger, method, file_path, line, id"
    exact_rows = [
        dict(r)
        for r in conn.execute(
            f"{ep_select}WHERE symbol_fqname IN (SELECT value FROM json_each(?)){ep_order}",
            (json.dumps(list(fqnames)),),
        )
    ]
    exact_fqs = {str(r["symbol_fqname"]) for r in exact_rows}
    ep_pairs: list[tuple[str, dict[str, Any]]] = [(str(r["symbol_fqname"]), r) for r in exact_rows]

    raw_cbv: list[tuple[str, str, str, str]] = []
    for fq in fqnames:
        if fq in exact_fqs:
            continue
        parent_fq, sep, method_name = fq.rpartition(".")
        verb = _CBV_METHOD_TO_HTTP_VERB.get(method_name.lower()) if sep and parent_fq else None
        if verb is not None:
            raw_cbv.append((fq, parent_fq, method_name, verb))

    if raw_cbv and _has_table(conn, "symbols"):
        sym_lookup = sorted({fq for fq, parent_fq, _, _ in raw_cbv} | {p for _, p, _, _ in raw_cbv})
        sym_kinds: dict[str, set[str]] = {}
        for r in conn.execute(
            "SELECT fqname, kind FROM symbols WHERE fqname IN (SELECT value FROM json_each(?))",
            (json.dumps(sym_lookup),),
        ):
            sym_kinds.setdefault(str(r["fqname"]), set()).add(str(r["kind"] or "").lower())
        cbv_candidates = [
            (fq, parent_fq, method_name, verb)
            for fq, parent_fq, method_name, verb in raw_cbv
            if "method" in sym_kinds.get(fq, ()) and "class" in sym_kinds.get(parent_fq, ())
        ]
        if cbv_candidates:
            inherited_by_fq = _inherited_subclasses_by_method(conn, cbv_candidates)
            parent_fqs = sorted(
                {p for _, p, _, _ in cbv_candidates}
                | {sub for subs in inherited_by_fq.values() for sub in subs}
            )
            parent_rows_by_fq: dict[str, list[dict[str, Any]]] = {}
            for r in conn.execute(
                f"{ep_select}WHERE lower(trim(kind)) = 'http' "
                f"AND symbol_fqname IN (SELECT value FROM json_each(?)){ep_order}",
                (json.dumps(parent_fqs),),
            ):
                row_d = dict(r)
                parent_rows_by_fq.setdefault(str(row_d["symbol_fqname"]), []).append(row_d)
            for fq, parent_fq, _, verb in cbv_candidates:
                seen_ep_ids: set[Any] = set()
                for cls_fq in (parent_fq, *inherited_by_fq.get(fq, ())):
                    for row_d in parent_rows_by_fq.get(cls_fq, ()):
                        ep_method = str(row_d.get("method") or "").strip().upper()
                        if ep_method in (verb, "ANY") and row_d["id"] not in seen_ep_ids:
                            seen_ep_ids.add(row_d["id"])
                            ep_pairs.append((fq, row_d))

    if not ep_pairs:
        return {}

    unique_rows = list({r["id"]: r for _, r in ep_pairs}.values())
    needs_allow_anon = any(not r.get("auth_status") for r in unique_rows)
    allow_anon_routes = load_allow_anonymous_routes(conn) if needs_allow_anon else set()
    http_rows = [r for r in unique_rows if str(r.get("kind") or "").strip().lower() == "http"]
    guard_lines = decorator_guard_lines(conn, http_rows) if http_rows else {}
    file_langs: dict[str, str] = {}
    if http_rows and _has_table(conn, "files"):
        fps = sorted({str(r["file_path"]) for r in http_rows if r.get("file_path")})
        if fps:
            file_langs = {
                str(r["path"]): str(r["language"])
                for r in conn.execute(
                    "SELECT path, language FROM files "
                    "WHERE language IS NOT NULL AND path IN (SELECT value FROM json_each(?))",
                    (json.dumps(fps),),
                )
            }

    entries_by_id: dict[Any, dict[str, Any]] = {}
    for row in unique_rows:
        ep_kind = str(row.get("kind") or "").strip().lower()
        method = str(row.get("method") or "").strip().upper()
        file_path = str(row.get("file_path") or "")
        line = int(row.get("line") or 0)
        login_status = resolve_route_auth_status(row, allow_anonymous_routes=allow_anon_routes)
        entry: dict[str, Any] = {
            "kind": row["kind"],
            "method": method,
            "route_or_trigger": row["route_or_trigger"],
            "file_line": f"{file_path}:{line}",
            "login_status": login_status,
        }
        if ep_kind == "http":
            lang = file_langs.get(file_path, "")
            guard_at = guard_lines.get(row.get("id"), "")
            entry["login_proof"] = login_proof(
                {**row, "login_status": login_status},
                lang,
                guard_at=guard_at,
            )
        entries_by_id[row["id"]] = entry

    ep_by_fq: dict[str, list[dict[str, Any]]] = {}
    for target_fq, row in ep_pairs:
        ep_by_fq.setdefault(target_fq, []).append(dict(entries_by_id[row["id"]]))
    return ep_by_fq


class ReadOnlyMcpHandlers:
    """Stateless, read-only MCP query handlers over persisted index.db and graph.json."""

    def __init__(
        self,
        repo_path: Path,
        cache_dir: Path | None = None,
        docs_dir: str = "docs",
        *,
        default_format: str = "json",
    ) -> None:
        if default_format not in ("json", "compact"):
            raise ValueError("default_format must be 'json' or 'compact'")
        self.repo_path = Path(repo_path)
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.docs_dir = docs_dir
        self.default_format = default_format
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
            "entrypoints": lambda args: handle_entrypoints(self, args),
            "file_symbols": lambda args: handle_file_symbols(self, args),
            "module_summary": lambda args: handle_module_summary(self, args),
            "units": lambda args: handle_units(self, args),
            "coverage": lambda args: handle_coverage(self, args),
            "arch_map": lambda args: handle_arch_map(self, args),
            "api_inventory": lambda args: handle_api_inventory(self, args),
            "runtime_spans": lambda args: handle_runtime_spans(self, args),
            "runtime_summary": lambda args: handle_runtime_summary(self, args),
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
        schemas: list[dict[str, Any]] = []
        for raw in _TOOL_SCHEMAS:
            if raw["name"] in ("api_inventory", "entrypoints"):
                schema = copy.deepcopy(raw)
                schema["inputSchema"]["properties"]["format"]["default"] = self.default_format
                schemas.append(schema)
            else:
                schemas.append(dict(raw))
        if runtime_db_path(self.repo_path, self.cache_dir).is_file():
            schemas.extend(dict(s) for s in RUNTIME_TOOL_SCHEMAS)
        return schemas

    def dispatch(self, tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        handler = self._handlers.get(tool_name)
        if handler is None:
            raise UnknownToolError(f"unknown tool: {tool_name}")
        if not isinstance(arguments, Mapping):
            raise McpToolError("arguments must be a mapping")
        return handler(arguments)

    def _handle_def(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        symbol = _req_str(arguments, "symbol")
        store, resolved_root = self.open_store()
        try:
            defs = query_def(store.conn, symbol, repo_root=resolved_root)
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
        payload: dict[str, Any] = {
            "symbol": symbol,
            "found": True,
            "count": len(out),
            "definitions": out,
        }
        annotate_def_proof(store.conn, out, payload)
        return payload

    def _handle_refs(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        symbol = _req_str(arguments, "symbol")
        ref_roles = _parse_roles(arguments.get("ref_role"))
        kind = arguments.get("kind")
        if kind is not None and not isinstance(kind, str):
            raise McpToolError("argument 'kind' must be a string")
        include_tests = _opt_bool(arguments, "include_tests", False)
        via_dispatch = _opt_bool(arguments, "via_dispatch", True)
        limit = _opt_int(arguments, "limit", 50, 1, 500)

        store, resolved_root = self.open_store()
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
                repo_root=resolved_root,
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
                repo_root=resolved_root,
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
        sliced = enriched[:limit]
        payload: dict[str, Any] = {
            "symbol": symbol,
            "found": True,
            "total": len(enriched) if ref_roles is not None else total,
            "returned": len(sliced),
            "references": sliced,
        }
        annotate_edge_proofs(
            store.conn,
            sliced,
            payload,
            file_key="file_path",
            callee_key="symbol_fqname",
            kind_keys=("edge_kind", "ref_kind"),
        )
        return payload

    def _handle_reach(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        target = _req_str(arguments, "target")
        direction = arguments.get("direction", "both")
        if direction not in ("forward", "backward", "both"):
            raise McpToolError("argument 'direction' must be one of: forward, backward, both")
        max_depth = _opt_int(arguments, "max_depth", 4, 0, 12)
        include_tests = _opt_bool(arguments, "include_tests", False)
        limit = _opt_int(arguments, "limit", 100, 1, 1000)
        fmt = arguments.get("format", "json")
        if fmt not in ("compact", "json"):
            raise McpToolError("argument 'format' must be 'compact' or 'json'")

        store, resolved_root = self.open_store()
        stale_warn = staleness_warning(store.conn, resolved_root)
        res = resolve_symbol(store.conn, target, repo_root=resolved_root)
        if not res.fqnames:
            empty_payload: dict[str, Any] = {
                "target": target,
                "found": False,
                "direction": direction,
                "seeds": [],
                "nodes": [],
                "edges": [],
            }
            if stale_warn is not None:
                empty_payload["staleness_warning"] = stale_warn
            if fmt == "compact":
                return render_compact_reach({**empty_payload, "max_depth": max_depth})
            return empty_payload

        depths, edges = _bfs_call_edges(
            store.conn, res.fqnames, direction, max_depth, include_tests, limit
        )
        roles = _fetch_symbol_roles(store.conn, list(depths))
        ep_by_fq = _load_reach_entrypoints(store.conn, sorted(depths))

        nodes = [
            {
                "fqname": fq,
                "depth": depths[fq],
                "symbol_role": roles[fq]["role"] if fq in roles else "other",
                "entrypoints": ep_by_fq.get(fq, []),
            }
            for fq in sorted(depths, key=lambda n: (depths[n], n))
        ]
        payload: dict[str, Any] = {
            "target": target,
            "found": True,
            "direction": direction,
            "max_depth": max_depth,
            "seeds": list(res.fqnames),
            "nodes": nodes,
            "edges": edges,
        }
        if stale_warn is not None:
            payload["staleness_warning"] = stale_warn
        annotate_edge_proofs(
            store.conn,
            edges,
            payload,
            file_key="file_path",
            callee_key="callee",
            kind_keys=("edge_kind", "kind"),
        )
        if fmt == "compact":
            return render_compact_reach(payload)
        return payload

    def _handle_blast_radius(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        target = _req_str(arguments, "file_or_symbol")
        max_depth = _opt_int(arguments, "max_depth", 4, 0, 12)
        include_tests = _opt_bool(arguments, "include_tests", False)

        store, resolved_root = self.open_store()
        return compute_single_target_blast_radius(
            store.conn,
            self.load_graph(),
            target,
            max_depth=max_depth,
            include_tests=include_tests,
            graph_index=self.get_graph_index(),
            repo_root=resolved_root,
        )
