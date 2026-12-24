# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic, zero-LLM, token-budgeted architecture map generator."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    has_column,
    resolve_route_auth_status,
)
from arch_indexer.core.source_scope import in_scope
from arch_indexer.query import QueryError, staleness_warning

MIN_ARCH_MAP_TOKENS = 200
MAX_ARCH_MAP_TOKENS = 16000
DEFAULT_ARCH_MAP_TOKENS = 2000
_BOUNDARY_PREFIXES = ("ds:", "ext:", "svc:", "res:")
_MAX_SYMBOLS_PER_MODULE = 5


def estimate_tokens(text: str) -> int:
    """Estimate token count deterministically as ceil(chars / 4) with min 1."""
    return max(1, (len(text) + 3) // 4)


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _parse_auth_badge(
    raw_json: str | None, *, login_status: str = AUTH_STATUS_NOT_DETERMINED
) -> str:
    if raw_json:
        try:
            parsed = json.loads(raw_json)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, list):
            syms = sorted({str(s).strip() for s in parsed if isinstance(s, str) and s.strip()})
            if syms:
                if len(syms) <= 2:
                    return f"[auth:{','.join(syms)}]"
                return f"[auth:{syms[0]},+{len(syms) - 1}]"
    return f"[{login_status}]"


def _strip_mod_prefix(mod_id: str) -> str:
    return mod_id[4:] if mod_id.startswith("mod:") else mod_id


def _build_part_map(overview: Mapping[str, Any] | None) -> dict[str, str]:
    if not overview:
        return {}
    parts = overview.get("parts")
    if not isinstance(parts, list):
        return {}
    mod_to_part: dict[str, str] = {}
    for part in parts:
        if not isinstance(part, Mapping):
            continue
        pid = str(part.get("id") or "").strip()
        if not pid:
            continue
        for key in ("group_ids", "modules"):
            raw_mods = part.get(key)
            if isinstance(raw_mods, list):
                for mod in raw_mods:
                    if isinstance(mod, str) and mod.strip():
                        mod_to_part[_strip_mod_prefix(mod)] = pid
    return mod_to_part


def _load_coverage_warnings(graph: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if not graph:
        return []
    raw = graph.get("coverage_diagnostics")
    if not isinstance(raw, list):
        return []
    return [dict(item) for item in raw if isinstance(item, Mapping)]


def _read_meta(conn: sqlite3.Connection) -> dict[str, str]:
    if not _has_table(conn, "meta"):
        return {}
    rows = conn.execute("SELECT key, value FROM meta").fetchall()
    return {str(r["key"]): str(r["value"] or "") for r in rows}


def _load_degraded_units(conn: sqlite3.Connection) -> list[dict[str, str]]:
    if not _has_table(conn, "units"):
        return []
    rows = conn.execute(
        "SELECT unit_id, fallback_reason FROM units "
        "WHERE fallback_reason IS NOT NULL AND TRIM(fallback_reason) != '' "
        "ORDER BY unit_id"
    ).fetchall()
    return [
        {"unit_id": str(r["unit_id"]), "fallback_reason": str(r["fallback_reason"]).strip()}
        for r in rows
    ]


def _compute_symbol_degrees(conn: sqlite3.Connection) -> dict[str, int]:
    degrees: dict[str, int] = {}
    if not _has_table(conn, "call_edges"):
        return degrees
    for col in ("caller_fqname", "callee_fqname"):
        rows = conn.execute(
            f"SELECT {col}, COUNT(*) AS cnt FROM call_edges GROUP BY {col}"
        ).fetchall()
        for row in rows:
            fq = str(row[0] or "")
            if fq:
                degrees[fq] = degrees.get(fq, 0) + int(row[1])
    return degrees


def _format_coverage_warning(w: Mapping[str, Any]) -> str:
    fw = w.get("framework")
    if fw:
        detail = str(fw)
    else:
        phase = str(w.get("phase") or "")
        file_path = str(w.get("file") or "")
        detail = f"{phase}:{file_path}" if phase and file_path else phase or file_path or "?"
    return f"{w.get('unit_id', '?')}:{w.get('reason', '?')}({detail})"


def _build_header(
    *,
    repo_name: str,
    commit: str,
    stale_warn: str | None,
    scip_files: int,
    treesitter_files: int,
    coverage_warnings: list[dict[str, Any]],
    degraded_units: list[dict[str, str]],
    focus: str | None,
) -> list[str]:
    commit_short = commit[:12] if commit else "unknown"
    lines = [
        f"# arch_map repo={repo_name} commit={commit_short} "
        f"tiers=scip:{scip_files},tree-sitter:{treesitter_files}"
    ]
    if focus:
        lines.append(f"# focus={focus}")
    if stale_warn:
        lines.append(f"! stale: {stale_warn}")
    if degraded_units:
        sample = ", ".join(f"{u['unit_id']}({u['fallback_reason']})" for u in degraded_units[:3])
        extra = f" (+{len(degraded_units) - 3} more)" if len(degraded_units) > 3 else ""
        lines.append(f"! degraded_units={len(degraded_units)}: {sample}{extra}")
    if coverage_warnings:
        sample = ", ".join(_format_coverage_warning(w) for w in coverage_warnings[:3])
        extra = f" (+{len(coverage_warnings) - 3} more)" if len(coverage_warnings) > 3 else ""
        lines.append(f"! coverage_warnings={len(coverage_warnings)}: {sample}{extra}")
    return lines


def _format_module_lines(
    mod: Mapping[str, Any],
) -> tuple[str, list[str], list[str], list[str]]:
    part_tag = f" part={mod['part_id']}" if mod.get("part_id") else ""
    header = (
        f"## {mod['module_id']}{part_tag} "
        f"[score={mod['score']} files={mod['file_count']} eps={mod['entrypoint_count']} "
        f"boundaries={mod['boundary_edge_count']} in={mod['in_degree']}]"
    )
    ep_lines = [
        f"  EP {ep['method']} {ep['route_or_trigger']} "
        f"{ep['auth_badge']} ({ep['file_path']}:{ep['line']})"
        for ep in mod["entrypoints"]
    ]
    boundary_lines = [f"  BOUNDARIES {', '.join(mod['boundaries'])}"] if mod["boundaries"] else []
    sym_lines = [
        f"  SYM {sym['fqname']} ({sym['file_path']}:{sym['start_line']})" for sym in mod["symbols"]
    ]
    return header, ep_lines, boundary_lines, sym_lines


def build_arch_map(
    conn: sqlite3.Connection,
    *,
    repo_root: Path | None = None,
    graph: Mapping[str, Any] | None = None,
    overview: Mapping[str, Any] | None = None,
    max_tokens: int = DEFAULT_ARCH_MAP_TOKENS,
    focus: str | None = None,
    include_tests: bool = False,
    fmt: str = "compact",
) -> dict[str, Any]:
    """Build a deterministic, token-budgeted architecture map from read-only index data."""
    if fmt not in ("compact", "json"):
        raise QueryError("format must be 'compact' or 'json'")
    if (
        isinstance(max_tokens, bool)
        or not isinstance(max_tokens, int)
        or not (MIN_ARCH_MAP_TOKENS <= max_tokens <= MAX_ARCH_MAP_TOKENS)
    ):
        raise QueryError(
            f"max_tokens must be an integer between {MIN_ARCH_MAP_TOKENS} and {MAX_ARCH_MAP_TOKENS}"
        )

    focus_norm = focus.strip() if isinstance(focus, str) and focus.strip() else None
    meta = _read_meta(conn)
    graph_map = graph or {}
    mod_to_part = _build_part_map(overview)
    coverage_warnings = _load_coverage_warnings(graph_map)
    degraded_units = _load_degraded_units(conn)
    stale_warn = staleness_warning(conn, repo_root)

    file_rows = conn.execute("SELECT path, module, tier FROM files ORDER BY path").fetchall()
    file_to_mod: dict[str, str] = {}
    mod_files: dict[str, list[str]] = {}
    scip_files = 0
    treesitter_files = 0
    for row in file_rows:
        fp = str(row["path"])
        if not in_scope(fp, include_tests=include_tests):
            continue
        mod_id = str(row["module"] or "root")
        file_to_mod[fp] = mod_id
        mod_files.setdefault(mod_id, []).append(fp)
        if str(row["tier"] or "") == "scip":
            scip_files += 1
        else:
            treesitter_files += 1

    has_status = has_column(conn, "entrypoints", "auth_status")
    has_reason = has_column(conn, "entrypoints", "auth_status_reason")
    status_col = "auth_status" if has_status else "NULL AS auth_status"
    reason_col = "auth_status_reason" if has_reason else "NULL AS auth_status_reason"
    ep_rows = conn.execute(
        f"SELECT id, kind, name, method, route_or_trigger, file_path, line, "
        f"symbol_fqname, auth_symbols_json, {status_col}, {reason_col} "
        f"FROM entrypoints ORDER BY route_or_trigger, method, file_path, line, id"
    ).fetchall()
    allow_anon_routes: set[tuple[str, str, str]] = set()
    if _has_table(conn, "infra_artifacts"):
        for fp, raw_json in conn.execute(
            "SELECT file_path, summary_json FROM infra_artifacts "
            "WHERE kind = 'allow_anonymous_route'"
        ).fetchall():
            try:
                summary = json.loads(raw_json)
            except (TypeError, ValueError):
                continue
            if isinstance(summary, dict) and summary.get("route"):
                allow_anon_routes.add(
                    (
                        str(fp or ""),
                        str(summary.get("method") or "").strip().upper(),
                        str(summary.get("route") or ""),
                    )
                )
    mod_eps: dict[str, list[dict[str, Any]]] = {}
    total_eps = 0
    for row in ep_rows:
        fp = str(row["file_path"])
        if not in_scope(fp, include_tests=include_tests):
            continue
        mod_id = file_to_mod.get(fp) or (fp.split("/", 1)[0] if "/" in fp else "root")
        mod_files.setdefault(mod_id, [])
        method = str(row["method"] or row["kind"] or "EP").upper()
        login_status = resolve_route_auth_status(
            dict(row), allow_anonymous_routes=allow_anon_routes
        )
        ep_item = {
            "method": method,
            "route_or_trigger": str(row["route_or_trigger"] or row["name"] or ""),
            "auth_badge": _parse_auth_badge(row["auth_symbols_json"], login_status=login_status),
            "file_path": fp,
            "line": int(row["line"] or 1),
        }
        mod_eps.setdefault(mod_id, []).append(ep_item)
        total_eps += 1

    degrees = _compute_symbol_degrees(conn)
    sym_rows = conn.execute(
        "SELECT fqname, file_path, start_line FROM symbols ORDER BY file_path, start_line, fqname"
    ).fetchall()
    mod_syms: dict[str, list[dict[str, Any]]] = {}
    for row in sym_rows:
        fp = str(row["file_path"])
        if not in_scope(fp, include_tests=include_tests):
            continue
        mod_id = file_to_mod.get(fp)
        if mod_id is None:
            continue
        fq = str(row["fqname"])
        mod_syms.setdefault(mod_id, []).append(
            {
                "fqname": fq,
                "file_path": fp,
                "start_line": int(row["start_line"] or 1),
                "degree": degrees.get(fq, 0),
            }
        )

    node_to_mod: dict[str, str] = {}
    raw_nodes = graph_map.get("nodes")
    if isinstance(raw_nodes, list):
        for node in raw_nodes:
            if not isinstance(node, Mapping):
                continue
            nf = str(node.get("file") or "")
            if nf and not in_scope(nf, include_tests=include_tests):
                continue
            nid = str(node.get("id") or "")
            mid = str(node.get("module_id") or "")
            if nid and mid:
                node_to_mod[nid] = _strip_mod_prefix(mid)

    mod_boundaries: dict[str, set[str]] = {}
    mod_boundary_edges: dict[str, int] = {}
    mod_in_degree: dict[str, int] = {}
    edges = graph_map.get("edges")
    if isinstance(edges, list) and edges:
        for edge in edges:
            if not isinstance(edge, Mapping):
                continue
            ef = str(edge.get("file") or "")
            if ef and not in_scope(ef, include_tests=include_tests):
                continue
            src = str(edge.get("source") or "")
            tgt = str(edge.get("target") or "")
            src_mod = node_to_mod.get(src) or (file_to_mod.get(ef) if ef else None)
            if tgt.startswith(_BOUNDARY_PREFIXES):
                if src_mod:
                    mod_boundaries.setdefault(src_mod, set()).add(tgt)
                    mod_boundary_edges[src_mod] = mod_boundary_edges.get(src_mod, 0) + 1
                continue
            tgt_mod = node_to_mod.get(tgt)
            if src_mod and tgt_mod and src_mod != tgt_mod:
                mod_in_degree[tgt_mod] = mod_in_degree.get(tgt_mod, 0) + 1
    elif _has_table(conn, "call_edges"):
        sym_to_mod: dict[str, str] = {}
        for mod_id, syms in mod_syms.items():
            for s in syms:
                sym_to_mod[s["fqname"]] = mod_id
        for row in conn.execute("SELECT caller_fqname, callee_fqname FROM call_edges"):
            c_mod = sym_to_mod.get(str(row["caller_fqname"]))
            t_mod = sym_to_mod.get(str(row["callee_fqname"]))
            if c_mod and t_mod and c_mod != t_mod:
                mod_in_degree[t_mod] = mod_in_degree.get(t_mod, 0) + 1

    ranked_modules: list[dict[str, Any]] = []
    for mod_id in sorted(mod_files):
        part_id = mod_to_part.get(mod_id)
        files_in_mod = mod_files[mod_id]
        if focus_norm is not None:
            matches = (
                mod_id.startswith(focus_norm)
                or (part_id is not None and part_id.startswith(focus_norm))
                or any(fp.startswith(focus_norm) for fp in files_in_mod)
            )
            if not matches:
                continue
        eps = mod_eps.get(mod_id, [])
        ep_count = len(eps)
        b_edge_count = mod_boundary_edges.get(mod_id, 0)
        in_deg = mod_in_degree.get(mod_id, 0)
        file_count = len(files_in_mod)
        score = ep_count * 10 + b_edge_count * 5 + in_deg * 2 + file_count
        top_syms = sorted(
            mod_syms.get(mod_id, []),
            key=lambda s: (-s["degree"], s["file_path"], s["start_line"], s["fqname"]),
        )[:_MAX_SYMBOLS_PER_MODULE]
        ranked_modules.append(
            {
                "module_id": mod_id,
                "part_id": part_id,
                "score": score,
                "file_count": file_count,
                "entrypoint_count": ep_count,
                "boundary_edge_count": b_edge_count,
                "in_degree": in_deg,
                "entrypoints": eps,
                "boundaries": sorted(mod_boundaries.get(mod_id, set())),
                "symbols": top_syms,
            }
        )

    ranked_modules.sort(key=lambda m: (-m["score"], m["module_id"]))

    repo_name = str(graph_map.get("repo_name") or (repo_root.name if repo_root else "") or "repo")
    commit = meta.get("created_at_commit") or str(graph_map.get("generated_at_commit") or "")
    truncated, included_modules, omitted_modules, omitted_entrypoints = False, 0, 0, 0
    if fmt == "json":
        included_mods: list[dict[str, Any]] = []
        base_map: dict[str, Any] = {
            "repo": repo_name,
            "commit": commit[:12] if commit else "unknown",
            "focus": focus_norm,
        }
        for idx, mod in enumerate(ranked_modules):
            cand = json.dumps({**base_map, "modules": [*included_mods, mod]}, separators=(",", ":"))
            if estimate_tokens(cand) <= max_tokens:
                included_mods.append(mod)
                continue
            omitted_modules = len(ranked_modules) - idx
            omitted_entrypoints = sum(m["entrypoint_count"] for m in ranked_modules[idx:])
            truncated = True
            break
        included_modules = len(included_mods)
        body_key, body_val = "map", {**base_map, "modules": included_mods}
        est_tokens = estimate_tokens(json.dumps(body_val, separators=(",", ":")))
    else:
        lines = _build_header(
            repo_name=repo_name,
            commit=commit,
            stale_warn=stale_warn,
            scip_files=scip_files,
            treesitter_files=treesitter_files,
            coverage_warnings=coverage_warnings,
            degraded_units=degraded_units,
            focus=focus_norm,
        )
        if not ranked_modules:
            lines.append("(no matching modules)")
        else:
            for idx, mod in enumerate(ranked_modules):
                header_line, ep_lines, boundary_lines, sym_lines = _format_module_lines(mod)
                full_block = [header_line, *ep_lines, *boundary_lines, *sym_lines]
                if estimate_tokens("\n".join([*lines, *full_block])) <= max_tokens:
                    lines.extend(full_block)
                    included_modules += 1
                    continue
                rem_start = idx
                if estimate_tokens("\n".join([*lines, header_line])) <= max_tokens:
                    lines.append(header_line)
                    included_modules += 1
                    rem_start = idx + 1
                    added_eps = 0
                    for ep_line in ep_lines:
                        if estimate_tokens("\n".join([*lines, ep_line])) <= max_tokens:
                            lines.append(ep_line)
                            added_eps += 1
                        else:
                            break
                    omitted_entrypoints += len(ep_lines) - added_eps
                    for extra_line in [*boundary_lines, *sym_lines]:
                        if estimate_tokens("\n".join([*lines, extra_line])) <= max_tokens:
                            lines.append(extra_line)
                        else:
                            break
                remaining = ranked_modules[rem_start:]
                omitted_modules += len(remaining)
                omitted_entrypoints += sum(m["entrypoint_count"] for m in remaining)
                truncated = True
                break

        if truncated:
            footer = (
                f"... truncated: omitted {omitted_modules} modules, "
                f"{omitted_entrypoints} entrypoints"
            )
            if estimate_tokens("\n".join([*lines, footer])) <= max_tokens:
                lines.append(footer)

        map_text = "\n".join(lines)
        if estimate_tokens(map_text) > max_tokens:
            map_text = map_text[: max_tokens * 4]
            truncated = True
        body_key, body_val = "map_text", map_text
        est_tokens = estimate_tokens(map_text)

    return {
        "estimated_tokens": est_tokens,
        "max_tokens": max_tokens,
        "truncated": truncated,
        "staleness_warning": stale_warn,
        "coverage_warnings": coverage_warnings,
        "omitted_modules": omitted_modules,
        "omitted_entrypoints": omitted_entrypoints,
        body_key: body_val,
        "summary": {
            "repo": repo_name,
            "commit": commit,
            "total_files": scip_files + treesitter_files,
            "scip_files": scip_files,
            "treesitter_files": treesitter_files,
            "total_modules": len(ranked_modules),
            "included_modules": included_modules,
            "omitted_modules": omitted_modules,
            "total_entrypoints": total_eps,
            "omitted_entrypoints": omitted_entrypoints,
            "coverage_warning_count": len(coverage_warnings),
        },
    }
