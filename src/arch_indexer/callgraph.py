# SPDX-License-Identifier: FSL-1.1-ALv2
"""Shared call-graph builder for query and reachability commands."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arch_indexer.graph import (
    _BOOTED_KINDS,
    _CALLBACK_LANGUAGES,
    BOOT_CALLEES,
    CALLBACK_METHOD_PATTERNS,
    DEFAULT_DISPATCH_FANOUT_CAP,
    _matches_boot_callee,
)
from arch_indexer.known_symbols import classify_sink
from arch_indexer.route_link import link_calls
from arch_indexer.rule_engine import load_rule_overrides
from arch_indexer.source_scope import in_scope

_SYMBOL_QUERY = (
    "SELECT fqname, name, kind, file_path, start_line, end_line, visibility "
    "FROM symbols ORDER BY file_path, start_line, end_line, fqname"
)

_CALL_EDGE_SQL = """
SELECT r.symbol_fqname AS callee, r.file_path AS ref_file, r.line AS ref_line,
       (
           SELECT s.fqname
           FROM symbols s
           WHERE s.file_path = r.file_path
             AND s.start_line <= r.line
             AND r.line <= s.end_line
           ORDER BY (s.end_line - s.start_line) ASC, s.start_line DESC, s.fqname ASC
           LIMIT 1
       ) AS caller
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
                "SELECT fqname, fqname AS name, kind, file_path, start_line, end_line "
                "FROM synthetic_symbols ORDER BY file_path, start_line, fqname"
            )
        )
    callers_by_file: dict[str, list[dict[str, Any]]] = {}
    for s in sym_rows:
        if s["kind"] in ("function", "method", "class"):
            callers_by_file.setdefault(s["file_path"], []).append({**s, "synthetic": False})
    for s in synth_rows:
        callers_by_file.setdefault(s["file_path"], []).append({**s, "synthetic": True})

    def enclosing_fq(file_path: str, line: int) -> str | None:
        best: dict[str, Any] | None = None
        best_key: tuple[int, int, int] | None = None
        for sym in callers_by_file.get(file_path, ()):
            if not (sym["start_line"] <= line <= sym["end_line"]):
                continue
            rank = 2 if sym["kind"] == "module" else 0
            key = (rank, sym["end_line"] - sym["start_line"], 1 if sym.get("synthetic") else 0)
            if best is None or key < best_key:  # type: ignore[operator]
                best = sym
                best_key = key
        return best["fqname"] if best else None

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

    for row in _rows_as_dicts(conn.execute(_CALL_EDGE_SQL)):
        caller = row["caller"] or enclosing_fq(row["ref_file"], row["ref_line"])
        add_edge(caller, row["callee"], row["ref_file"], row["ref_line"], "call")

    dispatch_dropped: dict[str, int] = {}

    # Follow polymorphic dispatch targets (implements/overrides) within fan-out cap.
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
        for r in rels:
            if r["kind"] in ("implements", "extends"):
                impls_of.setdefault(r["target_fqname"], set()).add(r["source_fqname"])
            elif r["kind"] == "overrides":
                overrides_of.setdefault(r["target_fqname"], []).append(r["source_fqname"])
        for caller_fq, edges in list(forward.items()):
            for edge in list(edges):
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
                if len(targets) > cap:
                    dispatch_dropped[callee_fq] = len(targets)
                    continue
                for tgt in targets:
                    add_edge(caller_fq, tgt, edge.file, edge.line, "dispatch")

    # Follow registers, boots, and http_request edges when facts exist.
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

        reg_rows = _rows_as_dicts(
            conn.execute(
                "SELECT file_path, line, name_text, name_fqname, args_json FROM facts "
                "WHERE kind = 'register' ORDER BY file_path, line"
            )
        )
        for r in reg_rows:
            caller = enclosing_fq(r["file_path"], r["line"])
            if not caller:
                continue
            try:
                args = json.loads(r["args_json"] or "[]")
            except json.JSONDecodeError:
                args = []
            for arg in args if isinstance(args, list) else ():
                tgt = sym_by_fq.get(arg.get("ref_fqname") or "") if isinstance(arg, dict) else None
                if tgt is None:
                    continue
                if tgt["kind"] in ("function", "method") and not arg.get("alias"):
                    add_edge(caller, tgt["fqname"], r["file_path"], r["line"], "registers")
                elif tgt["kind"] == "class" and (
                    file_info.get(r["file_path"], {}).get("language") in _CALLBACK_LANGUAGES
                ):
                    for m in sorted(
                        methods_by_class_list.get(tgt["fqname"], ()), key=lambda x: x["fqname"]
                    ):
                        if CALLBACK_METHOD_PATTERNS.match(m["name"]):
                            add_edge(caller, m["fqname"], r["file_path"], r["line"], "registers")

        # Boot facts -> trigger entrypoints
        ep_rows = _rows_as_dicts(
            conn.execute(
                "SELECT id, kind, name, method, route_or_trigger, file_path, line, symbol_fqname "
                "FROM entrypoints ORDER BY file_path, line"
            )
        )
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
            caller = enclosing_fq(br["file_path"], br["line"])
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

        # Frontend api_call -> HTTP ep:* symbol
        api_calls = [
            {
                "id": f"fe:{ep['file_path']}:{ep['line']}",
                "source_id": ep.get("symbol_fqname") or enclosing_fq(ep["file_path"], ep["line"]),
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
            for link in link_calls(api_calls, http_entries):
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
