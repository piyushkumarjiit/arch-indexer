# SPDX-License-Identifier: FSL-1.1-ALv2
"""Shared call-graph builder for query and reachability commands."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.enclosing import (
    CALLER_SYMBOL_KINDS,
    build_caller_index,
    resolve_enclosing_caller,
    resolve_enclosing_symbol,
)
from arch_indexer.graph import (
    _BOOTED_KINDS,
    _CALLBACK_LANGUAGES,
    BOOT_CALLEES,
    CALLBACK_METHOD_PATTERNS,
    DEFAULT_DISPATCH_FANOUT_CAP,
    _matches_boot_callee,
    dispatch_over_cap,
    dispatch_unit_by_file,
    filter_registry_dispatch_targets,
)
from arch_indexer.known_symbols import classify_sink
from arch_indexer.route_link import link_calls
from arch_indexer.rule_engine import load_rule_overrides
from arch_indexer.source_scope import in_scope
from arch_indexer.synthetic import module_boot_edges

__all__ = [
    "CALLER_SYMBOL_KINDS",
    "CallGraph",
    "Edge",
    "build_call_graph",
    "build_caller_index",
    "load_dispatch_fanout_cap",
    "resolve_enclosing_caller",
    "resolve_enclosing_symbol",
]

_SYMBOL_QUERY = (
    "SELECT fqname, name, kind, file_path, start_line, end_line, start_col, end_col, visibility, "
    "decorators_json FROM symbols ORDER BY file_path, start_line, end_line, fqname"
)

_CALL_EDGE_SQL = """
SELECT r.symbol_fqname AS callee, r.file_path AS ref_file, r.line AS ref_line, r.col AS ref_col
FROM "references" r
WHERE r.ref_kind = 'call'
ORDER BY r.file_path, r.line, r.col, r.symbol_fqname
"""


@dataclass(frozen=True)
class Edge:
    """A directed call-graph edge between two symbols or external targets."""

    caller: str
    callee: str
    file: str
    line: int
    kind: str  # call|dispatch|registers|boots|http_request
    sink: str | None = None


@dataclass
class CallGraph:
    """In-memory forward and reverse call adjacency plus dispatch-drop counts."""

    forward: dict[str, list[Edge]]
    reverse: dict[str, list[Edge]]
    dispatch_dropped: dict[str, int]
    defined: frozenset[str]


def _rows_as_dicts(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
    cols = [desc[0] for desc in cursor.description or ()]
    return [dict(zip(cols, row, strict=True)) for row in cursor.fetchall()]


def load_dispatch_fanout_cap(repo: str | Path | None) -> int:
    """Read ``[graph] dispatch_fanout_cap`` from ``repo``, falling back to default."""
    if repo is None:
        return DEFAULT_DISPATCH_FANOUT_CAP
    try:
        return load_rule_overrides(repo).graph_options.dispatch_fanout_cap
    except (OSError, ValueError):
        return DEFAULT_DISPATCH_FANOUT_CAP


def build_call_graph(
    conn: sqlite3.Connection,
    *,
    include_tests: bool = False,
    fanout_cap: int | None = None,
    repo: str | Path | None = None,
) -> CallGraph:
    """Build deterministic forward/reverse call adjacency from ``index.db``."""
    cap = fanout_cap if fanout_cap is not None else load_dispatch_fanout_cap(repo)

    sym_rows = _rows_as_dicts(conn.execute(_SYMBOL_QUERY))
    defined = frozenset(r["fqname"] for r in sym_rows)
    sym_by_fq = {r["fqname"]: r for r in sym_rows}
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    synth_rows: list[dict[str, Any]] = []
    if "synthetic_symbols" in tables:
        synth_rows = _rows_as_dicts(
            conn.execute(
                "SELECT fqname, fqname AS name, kind, file_path, start_line, end_line, "
                "start_col, end_col FROM synthetic_symbols "
                "ORDER BY file_path, start_line, fqname"
            )
        )
    callers_by_file = build_caller_index(sym_rows, synth_rows, include_variables=True)

    forward: dict[str, list[Edge]] = {}

    def add_edge(caller: str | None, callee: str, file_path: str, line: int, kind: str) -> None:
        if not caller or not in_scope(file_path, include_tests) or caller == callee:
            return
        forward.setdefault(caller, []).append(
            Edge(
                caller=caller,
                callee=callee,
                file=file_path,
                line=line,
                kind=kind,
                sink=None if callee in defined else classify_sink(callee),
            )
        )

    use_persisted_edges = False
    if "call_edges" in tables:
        use_persisted_edges = (
            conn.execute("SELECT 1 FROM call_edges LIMIT 1").fetchone() is not None
        )

    if use_persisted_edges:
        for row in _rows_as_dicts(
            conn.execute(
                "SELECT caller_fqname, callee_fqname, file_path, line, edge_kind "
                "FROM call_edges ORDER BY rowid"
            )
        ):
            if row["edge_kind"] == "dispatch":
                continue
            add_edge(
                row["caller_fqname"],
                row["callee_fqname"],
                row["file_path"],
                row["line"],
                row["edge_kind"] or "call",
            )
    else:
        for row in _rows_as_dicts(conn.execute(_CALL_EDGE_SQL)):
            caller = resolve_enclosing_caller(
                callers_by_file, row["ref_file"], row["ref_line"], row.get("ref_col")
            )
            add_edge(caller, row["callee"], row["ref_file"], row["ref_line"], "call")

    dispatch_dropped: dict[str, int] = {}

    # Follow polymorphic dispatch targets (implements/overrides) under the
    # interface-role fan-out policy (dispatch_over_cap).
    if "symbol_relations" in tables:
        rels = _rows_as_dicts(
            conn.execute(
                "SELECT source_fqname, target_fqname, kind FROM symbol_relations "
                "ORDER BY source_fqname, kind, target_fqname"
            )
        )
        impls_of: dict[str, set[str]] = {}
        overrides_of: dict[str, list[str]] = {}
        methods_by_class: dict[str, dict[str, str]] = {}
        for s in sym_rows:
            if s["kind"] in ("method", "function") and "." in s["fqname"]:
                cls_fq = s["fqname"].rsplit(".", 1)[0]
                methods_by_class.setdefault(cls_fq, {})[s["name"]] = s["fqname"]
        unit_by_file = dispatch_unit_by_file(
            _rows_as_dicts(conn.execute("SELECT path, module, unit_id FROM files"))
        )

        def unit_of(fqname: str) -> str | None:
            sym = sym_by_fq.get(fqname)
            return unit_by_file.get(sym["file_path"]) if sym is not None else None

        for r in rels:
            if r["kind"] in ("implements", "extends"):
                impls_of.setdefault(r["target_fqname"], set()).add(r["source_fqname"])
            elif r["kind"] == "overrides":
                overrides_of.setdefault(r["target_fqname"], []).append(r["source_fqname"])
        for caller_fq, edges in list(forward.items()):
            for edge in list(edges):
                if edge.kind == "registers":
                    continue
                callee_fq = edge.callee
                callee_sym = sym_by_fq.get(callee_fq)
                if callee_sym is None or "." not in callee_fq:
                    continue
                owner_fq = callee_fq.rsplit(".", 1)[0]
                owner_sym = sym_by_fq.get(owner_fq)
                if owner_sym is None or (
                    owner_sym["kind"] != "interface" and owner_fq not in impls_of
                ):
                    continue
                targets = sorted(set(overrides_of.get(callee_fq, ())))
                if not targets:
                    mname = callee_sym["name"]
                    for impl_fq in sorted(impls_of.get(owner_fq, ())):
                        m_fq = methods_by_class.get(impl_fq, {}).get(mname)
                        if m_fq:
                            targets.append(m_fq)
                if not targets:
                    continue
                targets, is_registry = filter_registry_dispatch_targets(targets, sym_by_fq)
                if dispatch_over_cap(
                    unit_of(owner_fq),
                    (unit_of(t) for t in targets),
                    len(targets),
                    cap,
                    caller_unit=unit_of(caller_fq),
                    is_registry=is_registry,
                ):
                    dispatch_dropped[callee_fq] = len(targets)
                    continue
                for tgt in targets:
                    add_edge(caller_fq, tgt, edge.file, edge.line, "dispatch")

    ep_rows: list[dict[str, Any]] = (
        list_entrypoints(conn, order_by="file_path, line") if "entrypoints" in tables else []
    )

    # Follow registers and boot-fact edges when facts exist.
    if "facts" in tables:
        file_info = {
            r["path"]: r
            for r in _rows_as_dicts(
                conn.execute("SELECT path, language, module, unit_id FROM files")
            )
        }
        methods_by_class_list: dict[str, list[dict[str, Any]]] = {}
        for s in sym_rows:
            if s["kind"] == "method" and "." in s["fqname"]:
                methods_by_class_list.setdefault(s["fqname"].rsplit(".", 1)[0], []).append(s)

        meta_row = (
            conn.execute("SELECT value FROM meta WHERE key = 'call_edges_has_registers'").fetchone()
            if use_persisted_edges and "meta" in tables
            else None
        )
        has_persisted_registers = meta_row is not None and meta_row[0] == "1"
        if not has_persisted_registers:
            reg_rows = _rows_as_dicts(
                conn.execute(
                    "SELECT file_path, line, name_text, name_fqname, args_json FROM facts "
                    "WHERE kind = 'register' ORDER BY file_path, line"
                )
            )
            for r in reg_rows:
                caller = resolve_enclosing_caller(callers_by_file, r["file_path"], r["line"])
                if not caller:
                    continue
                try:
                    args = json.loads(r["args_json"] or "[]")
                except json.JSONDecodeError:
                    args = []
                for arg in args if isinstance(args, list) else ():
                    tgt = (
                        sym_by_fq.get(arg.get("ref_fqname") or "")
                        if isinstance(arg, dict)
                        else None
                    )
                    if tgt is None:
                        continue
                    if tgt["kind"] in ("function", "method") and not arg.get("alias"):
                        add_edge(caller, tgt["fqname"], r["file_path"], r["line"], "registers")
                    elif tgt["kind"] == "class" and (
                        file_info.get(r["file_path"], {}).get("language") in _CALLBACK_LANGUAGES
                    ):
                        for m in sorted(
                            methods_by_class_list.get(tgt["fqname"], ()),
                            key=lambda x: x["fqname"],
                        ):
                            if CALLBACK_METHOD_PATTERNS.match(m["name"]):
                                add_edge(
                                    caller, m["fqname"], r["file_path"], r["line"], "registers"
                                )

        # Boot facts -> trigger entrypoints
        triggers = [
            ep
            for ep in ep_rows
            if ep["kind"] in _BOOTED_KINDS
            or (ep["kind"] == "process" and "main(" not in (ep["route_or_trigger"] or ""))
        ]
        boot_clauses = " OR ".join(
            f"name_text LIKE '%{'.'.join(c.split('.')[-2:])}' "
            f"OR name_fqname LIKE '%{'.'.join(c.split('.')[-2:])}'"
            for c in BOOT_CALLEES
        )
        boot_rows = _rows_as_dicts(
            conn.execute(
                f"SELECT file_path, line, name_text, name_fqname FROM facts "
                f"WHERE kind = 'call' AND ({boot_clauses}) ORDER BY file_path, line"
            )
        )
        for br in boot_rows:
            if not _matches_boot_callee(br):
                continue
            caller = resolve_enclosing_caller(callers_by_file, br["file_path"], br["line"])
            if not caller:
                continue
            b_info = file_info.get(br["file_path"], {})
            b_dir = br["file_path"].rsplit("/", 1)[0] + "/" if "/" in br["file_path"] else ""
            for trig in triggers:
                t_info = file_info.get(trig["file_path"], {})
                if trig["file_path"].startswith(b_dir) and t_info.get("unit_id") == b_info.get(
                    "unit_id"
                ):
                    tgt_sym = trig.get("symbol_fqname")
                    if tgt_sym:
                        add_edge(caller, tgt_sym, br["file_path"], br["line"], "boots")

    if "entrypoints" in tables:
        for mb in module_boot_edges(ep_rows, synth_rows, set(forward)):
            if not any(
                e.callee == mb["callee_fqname"] and e.kind == "boots"
                for e in forward.get(mb["caller_fqname"], ())
            ):
                add_edge(
                    mb["caller_fqname"],
                    mb["callee_fqname"],
                    mb["file_path"],
                    mb["line"],
                    mb["edge_kind"],
                )

        # Frontend api_call -> HTTP ep:* symbol
        api_calls = [
            {
                "id": f"fe:{ep['file_path']}:{ep['line']}",
                "source_id": ep.get("symbol_fqname")
                or resolve_enclosing_caller(callers_by_file, ep["file_path"], ep["line"]),
                "file": ep["file_path"],
                "line": ep["line"],
                "method": ep.get("method"),
                "path": ep.get("route_or_trigger"),
            }
            for ep in ep_rows
            if ep["kind"] == "api_call" and ep.get("route_or_trigger")
        ]
        http_entries = [
            {
                "id": ep.get("symbol_fqname")
                or f"ep:{ep['method'] or 'ANY'}:{ep['route_or_trigger']}",
                "kind": "http",
                "file": ep["file_path"],
                "line": ep["line"],
                "method": ep.get("method"),
                "path": ep.get("route_or_trigger"),
            }
            for ep in ep_rows
            if ep["kind"] == "http" and ep.get("symbol_fqname")
        ]
        if api_calls and http_entries:
            gateway_routes = (
                [
                    r
                    for r in _rows_as_dicts(
                        conn.execute(
                            "SELECT kind, file_path, line, summary_json FROM infra_artifacts "
                            "WHERE kind = 'gateway_route' ORDER BY file_path, line"
                        )
                    )
                    if in_scope(r["file_path"], include_tests)
                ]
                if "infra_artifacts" in tables
                else ()
            )
            for link in link_calls(api_calls, http_entries, gateway_routes=gateway_routes):
                add_edge(
                    link["source"],
                    link["target"],
                    link["metadata"]["file_path"],
                    link["metadata"]["line"],
                    "http_request",
                )

    reverse: dict[str, list[Edge]] = {}
    for caller in sorted(forward):
        for edge in forward[caller]:
            reverse.setdefault(edge.callee, []).append(edge)

    return CallGraph(
        forward=forward,
        reverse=reverse,
        dispatch_dropped=dict(sorted(dispatch_dropped.items())),
        defined=defined,
    )
