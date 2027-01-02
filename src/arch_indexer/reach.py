# SPDX-License-Identifier: FSL-1.1-ALv2
"""Reverse reachability from a target symbol back to entrypoints (WP-09)."""

from __future__ import annotations

import json
import sqlite3
from collections import deque
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from arch_indexer.callgraph import Edge, build_call_graph, load_dispatch_fanout_cap
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.proof import annotate_edge_proofs
from arch_indexer.enclosing import build_caller_index, resolve_enclosing_caller
from arch_indexer.graph import (
    _BOOTED_KINDS,
    _CALLBACK_LANGUAGES,
    BOOT_CALLEES,
    CALLBACK_METHOD_PATTERNS,
    _matches_boot_callee,
    dispatch_over_cap,
    dispatch_unit_by_file,
    filter_registry_dispatch_targets,
    is_registry_registered,
)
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
from arch_indexer.route_link import link_calls
from arch_indexer.source_scope import in_scope

_SQL_CHUNK = 500

_TYPE_KINDS = frozenset({"class", "interface", "enum"})

CBV_METHOD_TO_HTTP_VERB: dict[str, str] = {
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


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table,),
        ).fetchone()
        is not None
    )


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
        for child_fq, base_fq in _in_query(
            conn,
            "SELECT source_fqname, target_fqname FROM symbol_relations "
            "WHERE kind IN ('extends', 'implements', 'inherits') "
            "AND target_fqname IN (SELECT value FROM json_each(?))",
            frontier,
        ):
            child_s = str(child_fq or "")
            base_s = str(base_fq or "")
            if not child_s or not base_s:
                continue
            children_by_base.setdefault(base_s, []).append(child_s)
            if child_s not in seen_bases:
                seen_bases.add(child_s)
                next_frontier.append(child_s)
        frontier = sorted(next_frontier)

    if not children_by_base:
        return {}

    descendants_by_base: dict[str, list[str]] = {}
    override_probe_fqs: set[str] = set()
    for _, parent_fq, method_name, _ in cbv_candidates:
        if parent_fq not in descendants_by_base:
            seen_desc: set[str] = {parent_fq}
            queue = deque([parent_fq])
            descs: list[str] = []
            while queue:
                cur = queue.popleft()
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
            str(r[0])
            for r in _in_query(
                conn,
                "SELECT fqname FROM symbols WHERE fqname IN (SELECT value FROM json_each(?))",
                sorted(override_probe_fqs),
            )
        }

    inherited_by_fq: dict[str, list[str]] = {}
    for fq, parent_fq, method_name, _ in cbv_candidates:
        if not descendants_by_base.get(parent_fq):
            continue
        seen_sub: set[str] = {parent_fq}
        queue = deque([parent_fq])
        inheriting: list[str] = []
        while queue:
            cur = queue.popleft()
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


def _entrypoint_select_clause(conn: sqlite3.Connection, *, include_auth: bool) -> tuple[str, str]:
    if include_auth:
        ep_cols = {
            str(r[1]) for r in conn.execute("SELECT * FROM pragma_table_info('entrypoints')")
        }
        auth_syms_col = (
            "auth_symbols_json" if "auth_symbols_json" in ep_cols else "NULL AS auth_symbols_json"
        )
        status_col = "auth_status" if "auth_status" in ep_cols else "NULL AS auth_status"
        reason_col = (
            "auth_status_reason"
            if "auth_status_reason" in ep_cols
            else "NULL AS auth_status_reason"
        )
        evidence_col = "auth_evidence" if "auth_evidence" in ep_cols else "NULL AS auth_evidence"
        ep_select = (
            "SELECT id, kind, method, route_or_trigger, file_path, line, symbol_fqname, "
            f"{auth_syms_col}, {status_col}, {reason_col}, {evidence_col} "
            "FROM entrypoints "
        )
    else:
        ep_select = (
            "SELECT id, kind, method, route_or_trigger, file_path, line, symbol_fqname "
            "FROM entrypoints "
        )
    return ep_select, " ORDER BY route_or_trigger, method, file_path, line, id"


def load_cbv_reach_entrypoints(
    conn: sqlite3.Connection,
    fqnames: Sequence[str],
    *,
    exact_fqs: frozenset[str] | set[str] = frozenset(),
    ep_select: str | None = None,
    ep_order: str | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Join CBV methods without own entrypoints to parent and inheriting-subclass HTTP routes."""
    if not fqnames or not _has_table(conn, "entrypoints") or not _has_table(conn, "symbols"):
        return []

    raw_cbv: list[tuple[str, str, str, str]] = []
    for fq in fqnames:
        if fq in exact_fqs:
            continue
        parent_fq, sep, method_name = fq.rpartition(".")
        verb = CBV_METHOD_TO_HTTP_VERB.get(method_name.lower()) if sep and parent_fq else None
        if verb is not None:
            raw_cbv.append((fq, parent_fq, method_name, verb))

    if not raw_cbv:
        return []

    sym_lookup = sorted({fq for fq, parent_fq, _, _ in raw_cbv} | {p for _, p, _, _ in raw_cbv})
    sym_kinds: dict[str, set[str]] = {}
    for fqname, kind in _in_query(
        conn,
        "SELECT fqname, kind FROM symbols WHERE fqname IN (SELECT value FROM json_each(?))",
        sym_lookup,
    ):
        sym_kinds.setdefault(str(fqname), set()).add(str(kind or "").lower())

    cbv_candidates = [
        (fq, parent_fq, method_name, verb)
        for fq, parent_fq, method_name, verb in raw_cbv
        if "method" in sym_kinds.get(fq, ()) and "class" in sym_kinds.get(parent_fq, ())
    ]
    if not cbv_candidates:
        return []

    if ep_select is None or ep_order is None:
        default_select, default_order = _entrypoint_select_clause(conn, include_auth=False)
        ep_select = ep_select or default_select
        ep_order = ep_order or default_order

    inherited_by_fq = _inherited_subclasses_by_method(conn, cbv_candidates)
    parent_fqs = sorted(
        {p for _, p, _, _ in cbv_candidates}
        | {sub for subs in inherited_by_fq.values() for sub in subs}
    )
    parent_rows_by_fq: dict[str, list[dict[str, Any]]] = {}
    for row_d in _in_query(
        conn,
        f"{ep_select}WHERE lower(trim(kind)) = 'http' "
        f"AND symbol_fqname IN (SELECT value FROM json_each(?)){ep_order}",
        parent_fqs,
        as_dicts=True,
    ):
        parent_rows_by_fq.setdefault(str(row_d["symbol_fqname"]), []).append(row_d)

    ep_pairs: list[tuple[str, dict[str, Any]]] = []
    for fq, parent_fq, _, verb in cbv_candidates:
        seen_ep_ids: set[Any] = set()
        for cls_fq in (parent_fq, *inherited_by_fq.get(fq, ())):
            for row_d in parent_rows_by_fq.get(cls_fq, ()):
                ep_method = str(row_d.get("method") or "").strip().upper()
                if (
                    any(m.strip() in (verb, "ANY") for m in ep_method.split(","))
                    and row_d["id"] not in seen_ep_ids
                ):
                    seen_ep_ids.add(row_d["id"])
                    ep_pairs.append((fq, row_d))
    return ep_pairs


def load_reach_entrypoint_rows(
    conn: sqlite3.Connection,
    fqnames: Sequence[str],
    *,
    include_auth: bool = False,
) -> list[tuple[str, dict[str, Any]]]:
    """Load exact and CBV/inherited HTTP entrypoint rows for reached ``fqnames``."""
    if not fqnames or not _has_table(conn, "entrypoints"):
        return []
    ep_select, ep_order = _entrypoint_select_clause(conn, include_auth=include_auth)
    exact_rows = _in_query(
        conn,
        f"{ep_select}WHERE symbol_fqname IN (SELECT value FROM json_each(?)){ep_order}",
        list(fqnames),
        as_dicts=True,
    )
    exact_fqs = {str(r["symbol_fqname"]) for r in exact_rows}
    ep_pairs: list[tuple[str, dict[str, Any]]] = [(str(r["symbol_fqname"]), r) for r in exact_rows]
    ep_pairs.extend(
        load_cbv_reach_entrypoints(
            conn,
            fqnames,
            exact_fqs=exact_fqs,
            ep_select=ep_select,
            ep_order=ep_order,
        )
    )
    return ep_pairs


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


def _is_excluded_by_registry_dispatch(
    conn: sqlite3.Connection,
    child_fq: str,
    super_fq: str,
    owner_registered_cache: dict[str, bool],
    sibling_owners_cache: dict[str, set[str]] | None = None,
    dispatch_idx: _SqlDispatchIndex | None = None,
) -> bool:
    """Return True when ``super_fq`` is a registry dispatch excluding ``child_fq``."""
    if "." not in child_fq or "." not in super_fq:
        return False
    child_owner = child_fq.rsplit(".", 1)[0]

    def owner_is_registered(owner_fq: str) -> bool:
        if owner_fq not in owner_registered_cache:
            row = conn.execute(
                "SELECT decorators_json FROM symbols WHERE fqname = ? LIMIT 1",
                (owner_fq,),
            ).fetchone()
            owner_registered_cache[owner_fq] = bool(
                row is not None and is_registry_registered({"decorators_json": row[0]})
            )
        return owner_registered_cache[owner_fq]

    if owner_is_registered(child_owner):
        return False

    if sibling_owners_cache is not None and super_fq in sibling_owners_cache:
        sibling_owners = sibling_owners_cache[super_fq]
    elif dispatch_idx is not None:
        super_owner = super_fq.rsplit(".", 1)[0]
        sibling_owners = {
            s.rsplit(".", 1)[0] for s in dispatch_idx._ovr_cache.get(super_fq, ()) if "." in s
        }
        sibling_owners.update(dispatch_idx._impls_cache.get(super_owner, ()))
        if sibling_owners_cache is not None:
            sibling_owners_cache[super_fq] = sibling_owners
    else:
        super_owner = super_fq.rsplit(".", 1)[0]
        sibling_owners = {
            r[0].rsplit(".", 1)[0]
            for r in conn.execute(
                "SELECT source_fqname FROM symbol_relations "
                "WHERE target_fqname = ? AND kind = 'overrides'",
                (super_fq,),
            ).fetchall()
            if "." in r[0]
        }
        sibling_owners.update(
            r[0]
            for r in conn.execute(
                "SELECT source_fqname FROM symbol_relations "
                "WHERE target_fqname = ? AND kind IN ('implements', 'extends')",
                (super_owner,),
            ).fetchall()
        )
        if sibling_owners_cache is not None:
            sibling_owners_cache[super_fq] = sibling_owners
    return any(owner_is_registered(owner_fq) for owner_fq in sibling_owners)


def _existing_symbols_or_refs(conn: sqlite3.Connection, fqnames: Sequence[str]) -> set[str]:
    if not fqnames:
        return set()
    found = {
        r[0]
        for r in _in_query(
            conn,
            "SELECT fqname FROM symbols WHERE fqname IN (SELECT value FROM json_each(?))",
            fqnames,
        )
    }
    remaining = [fq for fq in fqnames if fq not in found]
    if remaining:
        found.update(
            r[0]
            for r in _in_query(
                conn,
                'SELECT symbol_fqname FROM "references" '
                "WHERE symbol_fqname IN (SELECT value FROM json_each(?))",
                remaining,
            )
        )
    return found


def _find_overridden_methods(
    conn: sqlite3.Connection,
    seed_fqnames: Sequence[str],
    *,
    tables: set[str],
    dispatch_idx: _SqlDispatchIndex | None = None,
) -> list[str]:
    """Transitively collect supertype/interface methods overridden by ``seed_fqnames``."""
    if "symbol_relations" not in tables or not seed_fqnames:
        return []

    seen: set[str] = set(seed_fqnames)
    frontier: list[str] = list(dict.fromkeys(seed_fqnames))
    extra: list[str] = []
    owner_registered_cache: dict[str, bool] = {}
    sibling_owners_cache: dict[str, set[str]] = {}

    while frontier:
        next_frontier: list[str] = []
        direct_by_src: dict[str, list[str]] = {}
        if dispatch_idx is not None:
            for src in frontier:
                if tgts := dispatch_idx._ovr_by_src.get(src):
                    direct_by_src[src] = tgts
        else:
            for src, tgt in _in_query(
                conn,
                "SELECT source_fqname, target_fqname FROM symbol_relations "
                "WHERE source_fqname IN (SELECT value FROM json_each(?)) "
                "AND kind = 'overrides' ORDER BY target_fqname",
                frontier,
            ):
                direct_by_src.setdefault(src, []).append(tgt)

        owner_map: dict[str, list[tuple[str, str]]] = {}
        for fq in frontier:
            if "." in fq:
                owner_fq, member_name = fq.rsplit(".", 1)
                owner_map.setdefault(owner_fq, []).append((fq, member_name))

        super_by_owner: dict[str, list[str]] = {}
        cand_checks: list[tuple[str, str]] = []
        if owner_map:
            if dispatch_idx is not None:
                for src_owner in owner_map:
                    if supers := dispatch_idx._supers_by_src.get(src_owner):
                        super_by_owner[src_owner] = supers
            else:
                for src_owner, tgt_owner in _in_query(
                    conn,
                    "SELECT source_fqname, target_fqname FROM symbol_relations "
                    "WHERE source_fqname IN (SELECT value FROM json_each(?)) "
                    "AND kind IN ('implements', 'extends') ORDER BY kind, target_fqname",
                    sorted(owner_map),
                ):
                    super_by_owner.setdefault(src_owner, []).append(tgt_owner)
            for owner_fq, items in owner_map.items():
                for fq, member_name in items:
                    for tgt_owner in super_by_owner.get(owner_fq, ()):
                        candidate = f"{tgt_owner}.{member_name}"
                        if candidate not in seen:
                            cand_checks.append((fq, candidate))

        existing_cands = _existing_symbols_or_refs(conn, sorted({cand for _, cand in cand_checks}))

        for fq in frontier:
            for target in direct_by_src.get(fq, ()):
                if target not in seen and not _is_excluded_by_registry_dispatch(
                    conn, fq, target, owner_registered_cache, sibling_owners_cache, dispatch_idx
                ):
                    seen.add(target)
                    extra.append(target)
                    next_frontier.append(target)
            if "." in fq:
                owner_fq, member_name = fq.rsplit(".", 1)
                for tgt_owner in super_by_owner.get(owner_fq, ()):
                    candidate = f"{tgt_owner}.{member_name}"
                    if (
                        candidate not in seen
                        and candidate in existing_cands
                        and not _is_excluded_by_registry_dispatch(
                            conn,
                            fq,
                            candidate,
                            owner_registered_cache,
                            sibling_owners_cache,
                            dispatch_idx,
                        )
                    ):
                        seen.add(candidate)
                        extra.append(candidate)
                        next_frontier.append(candidate)
        frontier = next_frontier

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


def _in_query(
    conn: sqlite3.Connection, sql: str, items: Sequence[str], *, as_dicts: bool = False
) -> list[Any]:
    """Execute ``sql`` once per ``_SQL_CHUNK``-sized batch bound as one JSON array parameter."""
    rows: list[Any] = []
    for i in range(0, len(items), _SQL_CHUNK):
        chunk = items[i : i + _SQL_CHUNK]
        cur = conn.execute(sql, (json.dumps(list(chunk)),))
        if as_dicts:
            cols = [d[0] for d in cur.description or ()]
            rows.extend(dict(zip(cols, r, strict=True)) for r in cur.fetchall())
        else:
            rows.extend(cur.fetchall())
    return rows


def _has_persisted_call_edges(conn: sqlite3.Connection, tables: set[str]) -> bool:
    return (
        "call_edges" in tables
        and conn.execute("SELECT 1 FROM call_edges LIMIT 1").fetchone() is not None
    )


class _LazyFactReverseIndex:
    """Lazy reverse-edge lookup for ``registers``, ``boots``, and ``http_request``."""

    def __init__(self, conn: sqlite3.Connection, *, include_tests: bool, tables: set[str]) -> None:
        self.conn, self.include_tests = conn, include_tests
        self.has_facts, self.has_synth = "facts" in tables, "synthetic_symbols" in tables
        self.has_infra = "infra_artifacts" in tables
        self._callers: dict[str, Any] = {}
        self._reg_by_ref: dict[str, list[tuple[int, str, int, str]]] | None = None
        self._http_rev: dict[str, list[Edge]] | None = None
        self._trigs: dict[str, list[dict[str, Any]]] = {}
        self._api_eps, self._http_eps, self._http_fqs = [], [], set()
        meta_row = (
            conn.execute("SELECT value FROM meta WHERE key = 'call_edges_has_registers'").fetchone()
            if "meta" in tables
            else None
        )
        self._has_persisted_registers = meta_row is not None and meta_row[0] == "1"
        if not self.has_facts:
            return
        for ep in list_entrypoints(conn, order_by="file_path, line"):
            fq = ep.get("symbol_fqname")
            if ep["kind"] == "api_call" and ep.get("route_or_trigger"):
                self._api_eps.append(ep)
            elif ep["kind"] == "http" and fq:
                self._http_eps.append(ep)
                self._http_fqs.add(fq)
            if fq and (
                ep["kind"] in _BOOTED_KINDS
                or (ep["kind"] == "process" and "main(" not in (ep["route_or_trigger"] or ""))
            ):
                self._trigs.setdefault(fq, []).append(ep)

    def _ensure_callers(self, file_paths: Iterable[str]) -> None:
        missing = sorted({fp for fp in file_paths if fp not in self._callers})
        if not missing:
            return
        sym_sql = (
            "SELECT fqname, name, kind, file_path, start_line, end_line, start_col, end_col, "
            "visibility FROM symbols WHERE file_path IN (SELECT value FROM json_each(?)) "
            "ORDER BY file_path, start_line"
        )
        syn_sql = (
            "SELECT fqname, fqname AS name, kind, file_path, start_line, end_line, "
            "start_col, end_col FROM synthetic_symbols "
            "WHERE file_path IN (SELECT value FROM json_each(?)) "
            "ORDER BY file_path, start_line"
        )
        syms = _in_query(self.conn, sym_sql, missing, as_dicts=True)
        synths = _in_query(self.conn, syn_sql, missing, as_dicts=True) if self.has_synth else []
        built = build_caller_index(syms, synths, include_variables=True)
        for fp in missing:
            self._callers[fp] = built.get(fp, [])

    def _register_edges_for(self, frontier: Sequence[str]) -> dict[str, list[Edge]]:
        if self._has_persisted_registers:
            return {}
        if self._reg_by_ref is None:
            by_ref: dict[str, list[tuple[int, str, int, str]]] = {}
            q = (
                "SELECT file_path, line, args_json FROM facts "
                "WHERE kind = 'register' AND args_json LIKE '%ref_fqname%' ORDER BY file_path, line"
            )
            for seq, (fp, ln, raw) in enumerate(self.conn.execute(q).fetchall()):
                try:
                    args = json.loads(raw or "[]")
                except json.JSONDecodeError:
                    continue
                refs = {
                    a["ref_fqname"]
                    for a in (args if isinstance(args, list) else ())
                    if isinstance(a, dict) and isinstance(a.get("ref_fqname"), str)
                }
                for ref_fq in sorted(refs):
                    by_ref.setdefault(ref_fq, []).append((seq, fp, ln, raw))
            self._reg_by_ref = by_ref
        if not self._reg_by_ref:
            return {}
        fset = set(frontier)
        needles = list(fset) + [
            fq.rsplit(".", 1)[0]
            for fq in fset
            if "." in fq and CALLBACK_METHOD_PATTERNS.match(fq.rsplit(".", 1)[1])
        ]
        matched = sorted(
            {
                r
                for n in needles
                for r in self._reg_by_ref.get(n, ())
                if in_scope(r[1], self.include_tests)
            }
        )
        if not matched:
            return {}
        self._ensure_callers(fp for _, fp, _, _ in matched)
        parsed, ref_fqs = [], set()
        for _, fp, ln, raw in matched:
            try:
                args = json.loads(raw or "[]")
            except json.JSONDecodeError:
                args = []
            dicts = [a for a in (args if isinstance(args, list) else ()) if isinstance(a, dict)]
            parsed.append((fp, ln, dicts))
            ref_fqs.update(a["ref_fqname"] for a in dicts if a.get("ref_fqname"))
        sym_sql = (
            "SELECT fqname, name, kind FROM symbols "
            "WHERE fqname IN (SELECT value FROM json_each(?)) "
            "ORDER BY file_path, start_line, end_line, fqname"
        )
        sym_by_fq = {fq: (nm, k) for fq, nm, k in _in_query(self.conn, sym_sql, sorted(ref_fqs))}
        langs = dict(
            _in_query(
                self.conn,
                "SELECT path, language FROM files WHERE path IN (SELECT value FROM json_each(?))",
                sorted({fp for fp, _, _ in parsed}),
            )
        )
        out: dict[str, list[Edge]] = {}
        for fp, ln, dicts in parsed:
            if not (caller := resolve_enclosing_caller(self._callers, fp, ln)):
                continue
            for arg in dicts:
                rfq = arg.get("ref_fqname") or ""
                if (tgt := sym_by_fq.get(rfq)) is None:
                    continue
                if tgt[1] in ("function", "method") and not arg.get("alias"):
                    if rfq in fset and caller != rfq:
                        out.setdefault(rfq, []).append(Edge(caller, rfq, fp, ln, "registers"))
                elif tgt[1] == "class" and langs.get(fp) in _CALLBACK_LANGUAGES:
                    m_sql = (
                        "SELECT fqname, name FROM symbols "
                        "WHERE fqname >= ? AND fqname < ? AND kind = 'method' ORDER BY fqname"
                    )
                    for m_fq, m_nm in self.conn.execute(m_sql, (f"{rfq}.", f"{rfq}/")).fetchall():
                        if (
                            m_fq in fset
                            and caller != m_fq
                            and m_fq.rsplit(".", 1)[0] == rfq
                            and CALLBACK_METHOD_PATTERNS.match(m_nm)
                        ):
                            out.setdefault(m_fq, []).append(Edge(caller, m_fq, fp, ln, "registers"))
        return out

    def _boot_edges_for(self, frontier: Sequence[str]) -> dict[str, list[Edge]]:
        hit_trigs = [t for fq in frontier for t in self._trigs.get(fq, ())]
        if not hit_trigs:
            return {}
        t_files = sorted({t["file_path"] for t in hit_trigs})
        u_by_f = dict(
            _in_query(
                self.conn,
                "SELECT path, unit_id FROM files WHERE path IN (SELECT value FROM json_each(?))",
                t_files,
            )
        )
        cand_files: dict[str, str | None] = {}
        for uid in {u_by_f.get(fp) for fp in t_files}:
            if uid is None:
                cur = self.conn.execute("SELECT path FROM files WHERE unit_id IS NULL")
            else:
                cur = self.conn.execute("SELECT path FROM files WHERE unit_id = ?", (uid,))
            for (path,) in cur.fetchall():
                b_dir = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
                if any(
                    u_by_f.get(t["file_path"]) == uid and t["file_path"].startswith(b_dir)
                    for t in hit_trigs
                ):
                    cand_files[path] = uid
        if not cand_files:
            return {}
        clauses = " OR ".join(
            f"name_text LIKE '%{'.'.join(c.split('.')[-2:])}' "
            f"OR name_fqname LIKE '%{'.'.join(c.split('.')[-2:])}'"
            for c in BOOT_CALLEES
        )
        b_sql = (
            f"SELECT file_path, line, name_text, name_fqname FROM facts "
            f"WHERE file_path IN (SELECT value FROM json_each(?)) "
            f"AND +kind = 'call' AND ({clauses}) "
            f"ORDER BY file_path, line"
        )
        b_rows = [
            br
            for br in _in_query(self.conn, b_sql, sorted(cand_files), as_dicts=True)
            if _matches_boot_callee(br) and in_scope(br["file_path"], self.include_tests)
        ]
        if not b_rows:
            return {}
        self._ensure_callers(br["file_path"] for br in b_rows)
        out: dict[str, list[Edge]] = {}
        for br in b_rows:
            if not (caller := resolve_enclosing_caller(self._callers, br["file_path"], br["line"])):
                continue
            b_dir = br["file_path"].rsplit("/", 1)[0] + "/" if "/" in br["file_path"] else ""
            b_uid = cand_files.get(br["file_path"])
            for trig in hit_trigs:
                tgt = trig.get("symbol_fqname")
                if (
                    tgt
                    and caller != tgt
                    and trig["file_path"].startswith(b_dir)
                    and u_by_f.get(trig["file_path"]) == b_uid
                ):
                    out.setdefault(tgt, []).append(
                        Edge(caller, tgt, br["file_path"], br["line"], "boots")
                    )
        return out

    def _http_edges_for(self, frontier: Sequence[str]) -> dict[str, list[Edge]]:
        if not (self._api_eps and self._http_eps):
            return {}
        if self._http_rev is None:
            if not (set(frontier) & self._http_fqs):
                return {}
            self._ensure_callers(
                e["file_path"] for e in self._api_eps if not e.get("symbol_fqname")
            )
            api_calls = [
                {
                    "id": f"fe:{ep['file_path']}:{ep['line']}",
                    "source_id": ep.get("symbol_fqname")
                    or resolve_enclosing_caller(self._callers, ep["file_path"], ep["line"]),
                    "file": ep["file_path"],
                    "line": ep["line"],
                    "method": ep.get("method"),
                    "path": ep.get("route_or_trigger"),
                }
                for ep in self._api_eps
            ]
            http_entries = [
                {
                    "id": ep["symbol_fqname"],
                    "kind": "http",
                    "file": ep["file_path"],
                    "line": ep["line"],
                    "method": ep.get("method"),
                    "path": ep.get("route_or_trigger"),
                }
                for ep in self._http_eps
            ]
            gateway_routes = (
                [
                    {"summary_json": summary_json}
                    for file_path, summary_json in self.conn.execute(
                        "SELECT file_path, summary_json FROM infra_artifacts "
                        "WHERE kind = 'gateway_route' ORDER BY file_path, line"
                    ).fetchall()
                    if in_scope(file_path, self.include_tests)
                ]
                if self.has_infra
                else ()
            )
            rev: dict[str, list[Edge]] = {}
            for lk in link_calls(api_calls, http_entries, gateway_routes=gateway_routes):
                src, tgt = lk["source"], lk["target"]
                fp, ln = lk["metadata"]["file_path"], lk["metadata"]["line"]
                if src and src != tgt and in_scope(fp, self.include_tests):
                    rev.setdefault(tgt, []).append(Edge(src, tgt, fp, ln, "http_request"))
            self._http_rev = rev
        return {fq: self._http_rev[fq] for fq in frontier if fq in self._http_rev}

    def edges_for_frontier(self, frontier: Sequence[str]) -> dict[str, list[Edge]]:
        if not self.has_facts or not frontier:
            return {}
        out: dict[str, list[Edge]] = {}
        for fn in (self._register_edges_for, self._boot_edges_for, self._http_edges_for):
            for fq, edges in fn(frontier).items():
                out.setdefault(fq, []).extend(edges)
        return out


class _SqlDispatchIndex:
    """Lazy, indexed lookup of polymorphic dispatch edges over ``symbol_relations``."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        include_tests: bool,
        cap: int,
        tables: set[str],
    ) -> None:
        self.conn, self.include_tests, self.cap = conn, include_tests, cap
        self.has_relations = "symbol_relations" in tables
        self._sym_cache: dict[str, tuple[str, str, str, str | None] | None] = {}
        self._unit_by_file: dict[str, str | None] = {}
        try:
            file_rows = [
                {"path": p, "module": m, "unit_id": u}
                for p, m, u in conn.execute("SELECT path, module, unit_id FROM files").fetchall()
            ]
            self._unit_by_file.update(dispatch_unit_by_file(file_rows))
        except sqlite3.OperationalError:
            pass
        self._dispatch_cache: dict[str, tuple[tuple[str, ...], int | None]] = {}
        self._impls_cache: dict[str, list[str]] = {}
        self._impl_methods_cache: dict[str, dict[str, str]] = {}
        self._ovr_cache: dict[str, list[str]] = {}
        self._ovr_by_src: dict[str, list[str]] = {}
        self._supers_by_src: dict[str, list[str]] = {}
        if self.has_relations:
            for src_fq, tgt_fq, kind in conn.execute(
                "SELECT source_fqname, target_fqname, kind FROM symbol_relations "
                "WHERE kind IN ('overrides', 'implements', 'extends') "
                "ORDER BY source_fqname, target_fqname"
            ).fetchall():
                if kind == "overrides":
                    self._ovr_cache.setdefault(tgt_fq, []).append(src_fq)
                    self._ovr_by_src.setdefault(src_fq, []).append(tgt_fq)
                else:
                    self._impls_cache.setdefault(tgt_fq, []).append(src_fq)
                    self._supers_by_src.setdefault(src_fq, []).append(tgt_fq)
            for k in self._ovr_cache:
                self._ovr_cache[k] = list(dict.fromkeys(self._ovr_cache[k]))
            for k in self._impls_cache:
                self._impls_cache[k] = list(dict.fromkeys(self._impls_cache[k]))

    def _get_symbols(self, fqnames: Iterable[str]) -> dict[str, tuple[str, str, str, str | None]]:
        missing = sorted({fq for fq in fqnames if fq not in self._sym_cache})
        if missing:
            sql = (
                "SELECT fqname, name, kind, file_path, decorators_json FROM symbols "
                "WHERE fqname IN (SELECT value FROM json_each(?)) "
                "ORDER BY file_path, start_line, end_line, fqname"
            )
            found = {
                fq: (nm, k, fp, dec) for fq, nm, k, fp, dec in _in_query(self.conn, sql, missing)
            }
            for fq in missing:
                self._sym_cache[fq] = found.get(fq)
        return {fq: s for fq in fqnames if (s := self._sym_cache.get(fq)) is not None}

    def resolve_dispatch(self, callee_fq: str) -> tuple[tuple[str, ...], int | None]:
        """Return ``(targets, dropped_count)`` for ``callee_fq`` matching ``build_call_graph``."""
        if callee_fq in self._dispatch_cache:
            return self._dispatch_cache[callee_fq]
        if not self.has_relations or "." not in callee_fq:
            return self._dispatch_cache.setdefault(callee_fq, ((), None))
        owner_fq = callee_fq.rsplit(".", 1)[0]
        if callee_fq not in self._sym_cache or owner_fq not in self._sym_cache:
            self._get_symbols((callee_fq, owner_fq))
        callee_sym, owner_sym = self._sym_cache.get(callee_fq), self._sym_cache.get(owner_fq)
        if callee_sym is None or owner_sym is None:
            return self._dispatch_cache.setdefault(callee_fq, ((), None))
        impls = self._impls_cache.get(owner_fq, [])
        if owner_sym[1] != "interface" and not impls:
            return self._dispatch_cache.setdefault(callee_fq, ((), None))
        targets = list(self._ovr_cache.get(callee_fq, ()))
        if not targets and impls:
            method_name = callee_sym[0]
            for impl_fq in impls:
                methods = self._impl_methods_cache.get(impl_fq)
                if methods is None:
                    m_sql = (
                        "SELECT fqname, name, kind, file_path, decorators_json FROM symbols "
                        "WHERE fqname >= ? AND fqname < ? "
                        "AND kind IN ('method', 'function') ORDER BY fqname"
                    )
                    methods = {}
                    for m_fq, m_name, m_kind, m_fp, m_dec in self.conn.execute(
                        m_sql, (f"{impl_fq}.", f"{impl_fq}/")
                    ).fetchall():
                        self._sym_cache.setdefault(m_fq, (m_name, m_kind, m_fp, m_dec))
                        if m_fq.rsplit(".", 1)[0] == impl_fq and m_name not in methods:
                            methods[m_name] = m_fq
                    self._impl_methods_cache[impl_fq] = methods
                if (m_fq := methods.get(method_name)) is not None:
                    targets.append(m_fq)
        if not targets:
            return self._dispatch_cache.setdefault(callee_fq, ((), None))
        target_owners = [t.rsplit(".", 1)[0] for t in targets if "." in t]
        need_syms = [fq for fq in (owner_fq, *targets, *target_owners) if fq not in self._sym_cache]
        if need_syms:
            self._get_symbols(need_syms)
        targets, is_registry = filter_registry_dispatch_targets(
            targets,
            {
                fq: {"decorators_json": s[3]}
                for fq in (owner_fq, *targets, *target_owners)
                if (s := self._sym_cache.get(fq)) is not None
            },
        )
        owner_s = self._sym_cache.get(owner_fq)
        owner_u = self._unit_by_file.get(owner_s[2]) if owner_s is not None else None
        tgt_us = (
            self._unit_by_file.get(s[2]) if (s := self._sym_cache.get(t)) is not None else None
            for t in targets
        )
        over = dispatch_over_cap(owner_u, tgt_us, len(targets), self.cap, is_registry=is_registry)
        return self._dispatch_cache.setdefault(
            callee_fq, ((), len(targets)) if over else (tuple(targets), None)
        )

    def candidate_sources_for_frontier(self, frontier: Sequence[str]) -> dict[str, list[str]]:
        if not self.has_relations or not frontier:
            return {}
        fset = set(frontier)
        cands: dict[str, set[str]] = {}
        for src in frontier:
            for tgt in self._ovr_by_src.get(src, ()):
                cands.setdefault(tgt, set()).add(src)
        for tgt in frontier:
            if "." in tgt:
                impl_fq, mname = tgt.rsplit(".", 1)
                for super_fq in self._supers_by_src.get(impl_fq, ()):
                    cands.setdefault(f"{super_fq}.{mname}", set()).add(tgt)
        if cands:
            prefetch = [
                x
                for src_fq in cands
                if src_fq not in self._dispatch_cache and "." in src_fq
                for x in (src_fq, src_fq.rsplit(".", 1)[0])
                if x not in self._sym_cache
            ]
            if prefetch:
                self._get_symbols(prefetch)
        active: dict[str, list[str]] = {}
        for src_fq in sorted(cands):
            if src_fq not in self._dispatch_cache and (
                "." not in src_fq
                or self._sym_cache.get(src_fq) is None
                or self._sym_cache.get(src_fq.rsplit(".", 1)[0]) is None
            ):
                self._dispatch_cache[src_fq] = ((), None)
                continue
            targets, dropped = self.resolve_dispatch(src_fq)
            if dropped is None and targets and (matched := [t for t in targets if t in fset]):
                active[src_fq] = matched
        return active

    def has_incoming_edge(self, callee_fq: str) -> bool:
        for caller_fq, fp in self.conn.execute(
            "SELECT caller_fqname, file_path FROM call_edges "
            "WHERE callee_fqname = ? AND edge_kind NOT IN ('dispatch', 'registers')",
            (callee_fq,),
        ).fetchall():
            if caller_fq and caller_fq != callee_fq and in_scope(fp, self.include_tests):
                return True
        return False


def _sql_backward_bfs(
    conn: sqlite3.Connection,
    all_seeds: Sequence[str],
    *,
    max_depth: int,
    include_tests: bool,
    fanout_cap: int | None,
    repo: str | Path | None,
    tables: set[str],
    all_entrypoint_fqnames: frozenset[str],
) -> tuple[dict[str, Edge | None], list[dict[str, Any]]]:
    """Run shortest-first backward BFS in SQL over ``call_edges`` and ``symbol_relations``."""
    cap = fanout_cap if fanout_cap is not None else load_dispatch_fanout_cap(repo)
    fact_idx = _LazyFactReverseIndex(conn, include_tests=include_tests, tables=tables)
    dispatch_idx = _SqlDispatchIndex(conn, include_tests=include_tests, cap=cap, tables=tables)
    parent: dict[str, Edge | None] = {}
    frontier: list[str] = []
    for seed in all_seeds:
        if seed not in parent:
            parent[seed] = None
            frontier.append(seed)
    edge_sql = (
        "SELECT rowid, caller_fqname, callee_fqname, file_path, line, edge_kind "
        "FROM call_edges WHERE callee_fqname IN (SELECT value FROM json_each(?)) "
        "AND edge_kind != 'dispatch'"
    )
    for _depth in range(max_depth):
        if not frontier:
            break
        by_callee: dict[str, list[tuple[str, int, int, Edge]]] = {}
        for rowid, caller_fq, callee_fq, fp, ln, kind in _in_query(conn, edge_sql, frontier):
            if caller_fq and caller_fq != callee_fq and in_scope(fp, include_tests):
                prio = 2 if kind == "registers" else 0
                by_callee.setdefault(callee_fq, []).append(
                    (caller_fq, prio, rowid, Edge(caller_fq, callee_fq, fp, ln, kind or "call"))
                )
        if active := dispatch_idx.candidate_sources_for_frontier(frontier):
            for rowid, caller_fq, src_fq, fp, ln, kind in _in_query(conn, edge_sql, sorted(active)):
                if kind == "registers":
                    continue
                if caller_fq and caller_fq != src_fq and in_scope(fp, include_tests):
                    for tgt in active[src_fq]:
                        if caller_fq != tgt:
                            by_callee.setdefault(tgt, []).append(
                                (caller_fq, 1, rowid, Edge(caller_fq, tgt, fp, ln, "dispatch"))
                            )
        for current, edges in fact_idx.edges_for_frontier(frontier).items():
            for idx, edge in enumerate(edges):
                by_callee.setdefault(current, []).append((edge.caller, 2, idx, edge))
        next_frontier: list[str] = []
        for current in frontier:
            if cands := by_callee.get(current):
                cands.sort(key=lambda item: (item[0], item[1], item[2]))
                for _, _, _, edge in cands:
                    if edge.caller not in parent:
                        parent[edge.caller] = edge
                        next_frontier.append(edge.caller)
        frontier = next_frontier
    visited = set(parent)
    check_fqs = set(visited)
    if "symbol_relations" in tables:
        seeds = sorted(v for v in visited if v not in all_entrypoint_fqnames)
        check_fqs.update(
            _find_overridden_methods(conn, seeds, tables=tables, dispatch_idx=dispatch_idx)
        )
    check_prefetch = [
        x
        for fq in check_fqs
        if fq not in dispatch_idx._dispatch_cache and "." in fq
        for x in (fq, fq.rsplit(".", 1)[0])
        if x not in dispatch_idx._sym_cache
    ]
    if check_prefetch:
        dispatch_idx._get_symbols(check_prefetch)
    dropped = {
        fq: cnt
        for fq in sorted(check_fqs)
        if (cnt := dispatch_idx.resolve_dispatch(fq)[1]) is not None
        and dispatch_idx.has_incoming_edge(fq)
    }
    return parent, [{"symbol": fq, "implementations": dropped[fq]} for fq in sorted(dropped)]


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
        resolution = resolve_symbol(
            conn, symbol, repo_root=Path(repo) if repo is not None else None
        )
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

    if _has_persisted_call_edges(conn, tables):
        parent, dispatch_dropped = _sql_backward_bfs(
            conn,
            all_seeds,
            max_depth=max_depth,
            include_tests=include_tests,
            fanout_cap=fanout_cap,
            repo=repo,
            tables=tables,
            all_entrypoint_fqnames=all_entrypoint_fqnames,
        )
    else:
        cg = build_call_graph(
            conn,
            include_tests=include_tests,
            fanout_cap=fanout_cap,
            repo=repo,
        )
        parent = {}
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

        dispatch_dropped = _collect_dispatch_dropped(
            conn,
            set(parent),
            cg.dispatch_dropped,
            all_entrypoint_fqnames,
            tables=tables,
        )

    for target_fq, ep_row in load_cbv_reach_entrypoints(
        conn, sorted(parent), exact_fqs=all_entrypoint_fqnames
    ):
        file_path = str(ep_row.get("file_path") or "")
        if not in_scope(file_path, include_tests):
            continue
        entrypoints_by_fq.setdefault(target_fq, []).append(
            {
                "id": ep_row["id"],
                "kind": ep_row["kind"],
                "method": ep_row["method"],
                "route_or_trigger": ep_row["route_or_trigger"],
                "symbol_fqname": ep_row["symbol_fqname"],
                "file_path": file_path,
                "line": ep_row["line"],
            }
        )

    chains: list[dict[str, Any]] = []
    seen_chains: set[tuple[Any, tuple[tuple[str, str, str, int, str], ...]]] = set()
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

        edge_signature = tuple(
            (e["caller"], e["callee"], e["file"], e["line"], e["kind"]) for e in chain_edges
        )
        for ep in eps:
            if kind_filter is not None and (ep["kind"] or "").lower() not in kind_filter:
                continue
            chain_key = (ep["id"], edge_signature)
            if chain_key in seen_chains:
                continue
            seen_chains.add(chain_key)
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
    unique_edges = list(
        {id(edge): edge for chain in returned_chains for edge in chain["edges"]}.values()
    )
    annotate_edge_proofs(
        conn,
        unique_edges,
        payload,
        file_key="file",
        callee_key="callee",
        kind_keys=("kind",),
    )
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
