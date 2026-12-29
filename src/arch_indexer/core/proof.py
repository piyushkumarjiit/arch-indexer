"""Deterministic proof labels for routes and login status from stored facts."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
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


def _rule_label_from_id(rule_id: str) -> str:
    rid = rule_id.strip()
    if rid.startswith("repo:"):
        return label("human", rid[len("repo:") :].strip())
    if rid.startswith("builtin:"):
        rid = rid[len("builtin:") :].strip()
    return label("rule", rid)


def edge_proof(
    edge_kind: str,
    tier: str,
    callee_known: bool,
    lang: str = "",
    *,
    rule_id: str = "",
) -> str:
    """Build a proof label for a call, reference, or boundary edge."""
    if rule_id and rule_id.strip():
        return _rule_label_from_id(rule_id)
    ek = (edge_kind or "").strip().lower()
    t = (tier or "").strip().lower()
    lang_norm = (lang or "").strip().lower()
    if ek in ("call", "calls") and t == "scip" and callee_known:
        return label("compiler", "scip")
    rule_name = (
        f"{lang_norm}.{ek}"
        if lang_norm and ek
        else (ek or (f"{lang_norm}.edge" if lang_norm else "edge"))
    )
    return label("rule", rule_name)


def def_proof(tier: str, symbol_kind: str = "", lang: str = "") -> str:
    """Build a proof label for a symbol definition."""
    t = (tier or "").strip().lower()
    sk = (symbol_kind or "").strip().lower()
    lang_norm = (lang or "").strip().lower()
    if t == "scip" and not (lang_norm == "typescript" and sk == "variable"):
        return label("compiler", "scip")
    rule_name = f"{lang_norm}.def" if lang_norm else "def"
    return label("rule", rule_name)


def fetch_file_tiers(
    conn: sqlite3.Connection, file_paths: Iterable[str]
) -> dict[str, tuple[str, str]]:
    """Return ``{path: (tier, language)}`` for the given file paths in one query."""
    paths = sorted({fp for fp in file_paths if isinstance(fp, str) and fp})
    if not paths or not _has_tables(conn, "files"):
        return {}
    rows = conn.execute(
        "SELECT path, tier, language FROM files WHERE path IN (SELECT value FROM json_each(?))",
        (json.dumps(paths),),
    ).fetchall()
    return {str(r[0]): (str(r[1] or ""), str(r[2] or "")) for r in rows}


def fetch_known_symbols(conn: sqlite3.Connection, fqnames: Iterable[str]) -> dict[str, str]:
    """Return ``{fqname: kind}`` for known symbols in one query."""
    names = sorted({fq for fq in fqnames if isinstance(fq, str) and fq})
    if not names or not _has_tables(conn, "symbols"):
        return {}
    rows = conn.execute(
        "SELECT fqname, kind FROM symbols WHERE fqname IN (SELECT value FROM json_each(?))",
        (json.dumps(names),),
    ).fetchall()
    return {str(r[0]): str(r[1] or "") for r in rows}


def apply_proof_tier(
    rows: Sequence[dict[str, Any]],
    row_proofs: Sequence[str],
    payload: dict[str, Any],
) -> None:
    """Set top-level ``proof_tier`` to the mode and ``row['proof']`` only on exceptions."""
    if not rows or not row_proofs:
        return
    counts = Counter(row_proofs)
    top = min(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0]
    payload["proof_tier"] = top
    for row, p in zip(rows, row_proofs, strict=True):
        if p != top:
            row["proof"] = p


def annotate_def_proof(
    conn: sqlite3.Connection,
    definitions: Sequence[dict[str, Any]],
    payload: dict[str, Any],
) -> None:
    """Attach ``proof_tier`` and exception ``proof`` labels to ``def`` results."""
    if not definitions:
        return
    tiers = fetch_file_tiers(conn, (d.get("file_path") or "" for d in definitions))
    proofs = []
    for d in definitions:
        tier, lang = tiers.get(d.get("file_path") or "", ("", ""))
        proofs.append(def_proof(tier, str(d.get("kind") or ""), lang))
    apply_proof_tier(definitions, proofs, payload)


def annotate_edge_proofs(
    conn: sqlite3.Connection,
    edges: Sequence[dict[str, Any]],
    payload: dict[str, Any],
    *,
    file_key: str = "file_path",
    callee_key: str = "symbol_fqname",
    kind_keys: tuple[str, ...] = ("edge_kind", "ref_kind", "kind"),
) -> None:
    """Attach ``proof_tier`` and exception ``proof`` labels to edge/ref rows."""
    if not edges:
        return
    tiers = fetch_file_tiers(conn, (e.get(file_key) or "" for e in edges))
    known = fetch_known_symbols(conn, (e.get(callee_key) or "" for e in edges))
    proofs = []
    for e in edges:
        tier, lang = tiers.get(e.get(file_key) or "", ("", ""))
        ek = ""
        if e.get("via"):
            ek = "dispatch"
        else:
            for kk in kind_keys:
                val = e.get(kk)
                if isinstance(val, str) and val:
                    ek = val
                    break
        callee = e.get(callee_key) or ""
        proofs.append(edge_proof(ek, tier, callee in known, lang))
    apply_proof_tier(edges, proofs, payload)
