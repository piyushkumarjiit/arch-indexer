"""Deterministic proof labels for routes and login status from stored facts."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any

from arch_indexer.core.auth_status import (
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_STATUS_OPTIONAL,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    parse_auth_symbols,
)


def label(kind: str, id: str = "", where: str = "", row_at: str = "") -> str:
    """Format ``<kind>[:<id>] [<file>:<line>]``, omitting location if equal to ``row_at``."""
    head = f"{kind}:{id}" if id else kind
    if where and where != row_at:
        return f"{head} {where}"
    return head


def _row_location(row: Mapping[str, Any]) -> str:
    fp = row.get("file_path")
    line = row.get("line")
    if isinstance(fp, str) and fp and line is not None:
        return f"{fp}:{line}"
    return ""


def _first_auth_evidence(raw: Any) -> str:
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return ""
        if s.startswith("["):
            try:
                parsed = json.loads(s)
            except (TypeError, ValueError):
                return ""
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, str) and item.strip():
                        return item.strip()
            return ""
        return s
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str) and item.strip():
                return item.strip()
    return ""


def route_proof(row: Mapping[str, Any], lang: str = "") -> str | None:
    """Build a route proof label, or ``None`` when it is only the generic language rule."""
    raw_rule_id = row.get("rule_id")
    rule_id = raw_rule_id.strip() if isinstance(raw_rule_id, str) else ""
    if not rule_id:
        return None
    row_at = _row_location(row)
    if rule_id.startswith("repo:"):
        human_id = rule_id[len("repo:") :].strip()
        return label("human", human_id, where=row_at, row_at=row_at)
    if rule_id.startswith("builtin:"):
        rule_id = rule_id[len("builtin:") :].strip()
    lang_norm = (lang or "").strip().lower()
    if not rule_id or rule_id == "route" or (lang_norm and rule_id == f"{lang_norm}.route"):
        return None
    return label("rule", rule_id, where=row_at, row_at=row_at)


def login_proof(row: Mapping[str, Any], lang: str = "", guard_at: str = "") -> str:
    """Build a login-status proof label from stored status, reason, and guard location."""
    status = row.get("login_status") or row.get("auth_status")
    lang_norm = (lang or "").strip().lower()
    rule_name = f"{lang_norm}.login" if lang_norm else "login"

    if status in (AUTH_STATUS_PROTECTED, AUTH_STATUS_OPTIONAL):
        ev = _first_auth_evidence(row.get("auth_evidence"))
        guard = guard_at.strip() if isinstance(guard_at, str) else ""
        where = ev or guard or "line_not_recorded"
        return label("rule", rule_name, where=where)

    if status == AUTH_STATUS_PUBLIC:
        reason = row.get("auth_status_reason")
        if row.get("auth_status") != AUTH_STATUS_PUBLIC:
            where = "marked_anonymous"
        elif reason == AUTH_REASON_NO_GUARD_DECORATOR:
            where = "no_guard_decorator_found"
        else:
            where = "no_guard_found"
        return label("rule", rule_name, where=where)

    reason = row.get("auth_status_reason")
    reason_str = reason.strip() if isinstance(reason, str) and reason.strip() else ""
    if not reason_str:
        reason_str = "reason_not_recorded"
    return label("unknown", reason_str)


def _has_tables(conn: sqlite3.Connection, *names: str) -> bool:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' "
        "AND name IN (SELECT value FROM json_each(?))",
        (json.dumps(list(names)),),
    ).fetchall()
    return len(rows) == len(names)


def _match_guard_fact_for_file(
    file_path: str,
    candidates: Sequence[tuple[int, str, str]],
    auth_syms: Sequence[str],
) -> str:
    """Return ``file:line`` if exactly one candidate matches ``auth_syms``, else ``""``."""
    if not candidates or not auth_syms:
        return ""
    auth_set = set(auth_syms)
    exact_hits = {
        f"{file_path}:{line}"
        for line, name_text, name_fq in candidates
        if name_text in auth_set or (name_fq and name_fq in auth_set)
    }
    if exact_hits:
        return next(iter(exact_hits)) if len(exact_hits) == 1 else ""

    suffix_set = {s.rsplit(".", 1)[-1] for s in auth_syms}
    suffix_hits = {
        f"{file_path}:{line}"
        for line, name_text, _ in candidates
        if name_text and name_text.rsplit(".", 1)[-1] in suffix_set
    }
    if len(suffix_hits) == 1:
        return next(iter(suffix_hits))
    return ""


def decorator_guard_lines(
    conn: sqlite3.Connection,
    rows: Sequence[Mapping[str, Any]],
) -> dict[Any, str]:
    """Resolve decorator guard ``file:line`` for entrypoint rows in one query per table.

    Joins ``entrypoints.symbol_fqname`` -> ``symbols`` -> ``facts(kind='decorator')``
    strictly on ``target_line == sym.start_line AND target_name == sym.name``.
    Returns ``{row['id']: 'file:line'}`` for rows with exactly one matching guard line.
    """
    if not rows or not _has_tables(conn, "symbols", "facts"):
        return {}

    candidates_by_row: list[tuple[Any, str, list[str]]] = []
    fqnames: set[str] = set()
    for row in rows:
        row_id = row.get("id")
        if row_id is None:
            continue
        sym_fq = row.get("symbol_fqname")
        if not isinstance(sym_fq, str) or not sym_fq:
            continue
        auth_syms = parse_auth_symbols(row.get("auth_symbols_json") or row.get("auth_symbols"))
        if not auth_syms:
            continue
        candidates_by_row.append((row_id, sym_fq, auth_syms))
        fqnames.add(sym_fq)

    if not fqnames:
        return {}

    fq_list = sorted(fqnames)
    sym_rows = conn.execute(
        "SELECT fqname, name, file_path, start_line FROM symbols "
        "WHERE fqname IN (SELECT value FROM json_each(?))",
        (json.dumps(fq_list),),
    ).fetchall()
    if not sym_rows:
        return {}

    syms_by_fq: dict[str, list[tuple[str, str, int]]] = {}
    file_paths: set[str] = set()
    for srow in sym_rows:
        fq = str(srow[0])
        sname = str(srow[1] or "")
        sfp = str(srow[2] or "")
        sline = int(srow[3] or 0)
        if sname and sfp and sline > 0:
            syms_by_fq.setdefault(fq, []).append((sname, sfp, sline))
            file_paths.add(sfp)

    if not file_paths:
        return {}

    fp_list = sorted(file_paths)
    fact_rows = conn.execute(
        "SELECT file_path, line, name_text, name_fqname, extra_json "
        "FROM facts WHERE kind = 'decorator' "
        "AND file_path IN (SELECT value FROM json_each(?))",
        (json.dumps(fp_list),),
    ).fetchall()
    if not fact_rows:
        return {}

    # Index by (file_path, target_line, target_name) -> [(line, name_text, name_fqname)]
    decs_by_target: dict[tuple[str, int, str], list[tuple[int, str, str]]] = {}
    for frow in fact_rows:
        ffp = str(frow[0] or "")
        fline = int(frow[1] or 0)
        name_text = str(frow[2] or "")
        name_fq = str(frow[3] or "")
        raw_extra = frow[4]
        if not raw_extra or not isinstance(raw_extra, str):
            continue
        try:
            extra = json.loads(raw_extra)
        except (TypeError, ValueError):
            continue
        if not isinstance(extra, dict):
            continue
        tline = extra.get("target_line")
        tname = extra.get("target_name")
        if not isinstance(tline, int) or not isinstance(tname, str) or not tname:
            continue
        decs_by_target.setdefault((ffp, tline, tname), []).append((fline, name_text, name_fq))

    out: dict[Any, str] = {}
    for row_id, sym_fq, auth_syms in candidates_by_row:
        sym_matches = syms_by_fq.get(sym_fq)
        if not sym_matches:
            continue
        # Collect all candidate decorator facts matching target_line == sym.start_line
        # AND target_name == sym.name.
        hits: set[str] = set()
        for sname, sfp, sline in sym_matches:
            decs = decs_by_target.get((sfp, sline, sname))
            if not decs:
                continue
            matched = _match_guard_fact_for_file(sfp, decs, auth_syms)
            if matched:
                hits.add(matched)
        if len(hits) == 1:
            out[row_id] = next(iter(hits))
    return out
