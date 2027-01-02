# SPDX-License-Identifier: FSL-1.1-ALv2
"""Compact, row-granular token-budgeted rendering for MCP api_inventory, entrypoints and reach."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from arch_indexer.arch_map import (
    MAX_ARCH_MAP_TOKENS,
    MIN_ARCH_MAP_TOKENS,
    _format_coverage_warning,
    _has_table,
    _load_coverage_warnings,
    estimate_tokens,
)
from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_OPTIONAL,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
)
from arch_indexer.core.source_scope import in_scope

MIN_COMPACT_TOKENS = MIN_ARCH_MAP_TOKENS
MAX_COMPACT_TOKENS = MAX_ARCH_MAP_TOKENS
DEFAULT_COMPACT_TOKENS = 12000
_MAX_PREVIEW_WARNINGS = 3


def _normalize_http_path(path: str) -> str:
    cleaned = (path or "").strip().split("?", 1)[0].split("#", 1)[0]
    if not cleaned:
        return "/"
    parts = [
        "*" if (s[0] in "{<[" and s[-1] in "}>]") or s.startswith(":") else s
        for s in cleaned.split("/")
        if s
    ]
    return "/" + "/".join(parts) if parts else "/"


def _file_tier_counts(conn: sqlite3.Connection, *, include_tests: bool = False) -> tuple[int, int]:
    """Return ``(scip_files, treesitter_files)`` across in-scope indexed files."""
    if not _has_table(conn, "files"):
        return 0, 0
    scip = treesitter = 0
    for row in conn.execute("SELECT path, tier FROM files"):
        fp = str(row["path"] or "")
        if fp and in_scope(fp, include_tests=include_tests):
            if str(row["tier"] or "") == "scip":
                scip += 1
            else:
                treesitter += 1
    return scip, treesitter


def _load_unread_files(
    conn: sqlite3.Connection, *, include_tests: bool = False
) -> list[dict[str, str]]:
    """Load in-scope unread file entries from ``meta.unread_files_json``."""
    if not _has_table(conn, "meta"):
        return []
    row = conn.execute("SELECT value FROM meta WHERE key = 'unread_files_json'").fetchone()
    try:
        parsed = json.loads(str(row[0])) if row and row[0] else None
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    out: list[dict[str, str]] = []
    for item in parsed:
        if isinstance(item, Mapping):
            fp = str(item.get("file") or "").strip()
            reason = str(item.get("reason") or "").strip()
            if (
                fp
                and reason
                and (reason == "unreadable_dir" or in_scope(fp, include_tests=include_tests))
            ):
                out.append({"file": fp, "reason": reason})
    return out


def _split_login_proof(raw: Any) -> tuple[str, str]:
    parts = str(raw or "").strip().split(None, 1)
    return (parts[0], parts[1] if len(parts) > 1 else "") if parts else ("", "")


def _dominant_login_rule(items: Sequence[Mapping[str, Any]]) -> str:
    """Return the modal ``rule:<...>`` prefix across HTTP items (tie-break lexicographically)."""
    counts: Counter[str] = Counter()
    for item in items:
        if str(item.get("kind") or "").lower() == "http":
            head, _ = _split_login_proof(item.get("login_proof"))
            if head.startswith("rule:"):
                counts[head] += 1
    return min(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0] if counts else ""


def detect_auth_conflicts(http_items: Sequence[Mapping[str, Any]]) -> set[tuple[str, str]]:
    """Return ``(METHOD, norm_path)`` pairs having >= 2 distinct ``login_status`` values."""
    statuses: dict[tuple[str, str], set[str]] = {}
    for item in http_items:
        if str(item.get("kind") or "").lower() != "http":
            continue
        key = (
            str(item.get("method") or "").strip().upper(),
            _normalize_http_path(str(item.get("route_or_trigger") or "")),
        )
        statuses.setdefault(key, set()).add(
            str(item.get("login_status") or AUTH_STATUS_NOT_DETERMINED)
        )
    return {k for k, v in statuses.items() if len(v) >= 2}


def _short_handler(symbol_fqname: Any) -> str:
    if not isinstance(symbol_fqname, str) or not symbol_fqname.strip():
        return "-"
    parts = symbol_fqname.strip().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 3 else ".".join(parts)


def _format_guard_symbols(raw: Any) -> str:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return ""
    syms = sorted({str(s).strip() for s in raw if isinstance(s, str) and s.strip()})
    if not syms:
        return ""
    return ",".join(syms) if len(syms) <= 2 else f"{syms[0]},{syms[1]},+{len(syms) - 2}"


def _strip_base_dir(path: str, base_dir: str) -> str:
    return path[len(base_dir) :] if base_dir and path.startswith(base_dir) else path


def _compute_base_dir(window: Sequence[Mapping[str, Any]]) -> str:
    """Return the directory prefix maximizing net char savings (>= 200) across HTTP items."""
    counts: Counter[str] = Counter()
    for item in window:
        if str(item.get("kind") or "").strip().lower() != "http":
            continue
        fp = str(item.get("file_path") or "").strip()
        if "/" not in fp:
            continue
        parts = fp.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            pfx = "/".join(parts[:i]) + "/"
            if pfx != "/":
                counts[pfx] += 1
    best_prefix = ""
    best_savings = 199
    for pfx, matched_count in counts.items():
        savings = matched_count * len(pfx) - (len(pfx) + 12)
        if savings > best_savings or (savings == best_savings and pfx < best_prefix):
            best_savings = savings
            best_prefix = pfx
    return best_prefix


def _format_auth_inline(
    item: Mapping[str, Any], default_login_rule: str, base_dir: str = ""
) -> str:
    status = str(item.get("login_status") or AUTH_STATUS_NOT_DETERMINED)
    rule_head, where = _split_login_proof(item.get("login_proof"))
    where = _strip_base_dir(where, base_dir)
    if status == AUTH_STATUS_PROTECTED:
        guards = _format_guard_symbols(item.get("auth_symbols"))
        parts = [p for p in (guards,) if p]
        if rule_head and rule_head != default_login_rule:
            parts.append(rule_head)
        if where and not (guards and where == "line_not_recorded"):
            parts.append(where)
        return f"auth=protected({'; '.join(parts) if parts else (where or 'guard_recorded')})"
    if status == AUTH_STATUS_PUBLIC:
        return f"auth=public({where or 'no_guard_found'})"
    if status == AUTH_STATUS_OPTIONAL:
        return f"auth=optional({where or 'optional'})"
    reason = rule_head[len("unknown:") :] if rule_head.startswith("unknown:") else where
    if not reason:
        raw_r = item.get("auth_status_reason")
        reason = (
            str(raw_r).strip()
            if isinstance(raw_r, str) and raw_r.strip()
            else "reason_not_recorded"
        )
    return f"auth=not_determined({reason})"


def _format_row(
    item: Mapping[str, Any],
    default_rule: str,
    conflicts: set[tuple[str, str]],
    base_dir: str = "",
) -> str:
    kind = str(item.get("kind") or "").strip().lower()
    method = str(item.get("method") or "").strip().upper()
    route = str(item.get("route_or_trigger") or "").strip()
    handler = _short_handler(item.get("symbol_fqname"))
    file_path = _strip_base_dir(str(item.get("file_path") or ""), base_dir)
    loc = f"{handler} @ {file_path}:{int(item.get('line') or 0)}"
    extras: list[str] = []
    if kind == "http":
        if (method, _normalize_http_path(route)) in conflicts:
            extras.append("auth_conflict")
        if item.get("review_login") is True:
            extras.append("review_login")
        if item.get("unprotected_mutating") is True:
            extras.append("UNPROTECTED_MUTATING")
    if item.get("confidence") == "partial":
        extras.append("[partial]")
    for key, label in (
        ("data_stores", "ds"),
        ("external_sinks", "ext"),
        ("sidecars", "svc"),
        ("shared_resources", "res"),
    ):
        vals = item.get(key)
        if isinstance(vals, Sequence) and not isinstance(vals, (str, bytes, bytearray)) and vals:
            extras.append(f"{label}={','.join(str(v) for v in vals)}")
    taint = int(item.get("dataflow_taint_count") or 0)
    if taint > 0:
        extras.append(f"taint={taint}")
    rp = item.get("route_proof")
    if isinstance(rp, str) and rp.strip():
        extras.append(rp.strip())
    suffix = f" | {' '.join(extras)}" if extras else ""
    if kind == "http":
        auth = _format_auth_inline(item, default_rule, base_dir=base_dir)
        return f"{method or 'HTTP'} {route} | {auth} | {loc}{suffix}"
    prefix = f"[{kind}] " if kind else ""
    head = f"{method} {route}".strip() if method and method != kind.upper() else route
    return f"{prefix}{head} | {loc}{suffix}"


def _fmt_warn(
    name: str,
    items: Sequence[Mapping[str, Any]],
    fmt: Callable[[Mapping[str, Any]], str],
    previews: bool,
) -> str:
    if not previews:
        return f"! {name}={len(items)}"
    sample = ", ".join(fmt(x) for x in items[:_MAX_PREVIEW_WARNINGS])
    extra = (
        f" (+{len(items) - _MAX_PREVIEW_WARNINGS} more)"
        if len(items) > _MAX_PREVIEW_WARNINGS
        else ""
    )
    return f"! {name}={len(items)}: {sample}{extra}"


def _build_warning_lines(
    stale_warn: str | None,
    cov_warnings: Sequence[Mapping[str, Any]],
    unread_files: Sequence[Mapping[str, str]],
    previews: bool,
) -> list[str]:
    lines: list[str] = [f"! stale: {stale_warn}"] if stale_warn else []
    if cov_warnings:
        lines.append(
            _fmt_warn("coverage_warnings", cov_warnings, _format_coverage_warning, previews)
        )
    if unread_files:
        lines.append(
            _fmt_warn(
                "unread_files", unread_files, lambda u: f"{u['file']} ({u['reason']})", previews
            )
        )
    return lines


def _join_with_budget(
    head_lines: list[str],
    warn_full: list[str],
    warn_compact: list[str],
    tail_lines: list[str],
    budget_chars: int,
) -> str:
    text = "\n".join([*head_lines, *warn_full, *tail_lines])
    if len(text) > budget_chars:
        return "\n".join([*head_lines, *warn_compact, *tail_lines])
    return text


def _is_drf_open(item: Mapping[str, Any]) -> bool:
    if str(item.get("auth_status_reason") or "").strip() == "drf_permission_open":
        return True
    head, _ = _split_login_proof(item.get("login_proof"))
    return head == "unknown:drf_permission_open"


def _in_route_dirs(file_path: str, route_dirs: set[str], reason: str = "") -> bool:
    if reason == "unreadable_dir":
        dir_pfx = file_path.rstrip("/") + "/"
        return any(d != "" and (dir_pfx.startswith(d) or d.startswith(dir_pfx)) for d in route_dirs)
    if "/" not in file_path:
        return "" in route_dirs
    file_dir = file_path.rsplit("/", 1)[0] + "/"
    return any(d != "" and file_dir.startswith(d) for d in route_dirs)


def _build_inventory_action_line(
    http_items: Sequence[Mapping[str, Any]],
    unread_files: Sequence[Mapping[str, str]],
    base_dir: str,
) -> str | None:
    if not http_items:
        return None
    other_nd_files: set[str] = set()
    other_nd_count = 0
    drf_open_count = 0
    for item in http_items:
        status = str(item.get("login_status") or AUTH_STATUS_NOT_DETERMINED)
        if status != AUTH_STATUS_NOT_DETERMINED:
            continue
        fp = _strip_base_dir(str(item.get("file_path") or "").strip(), base_dir)
        if _is_drf_open(item):
            drf_open_count += 1
        else:
            other_nd_count += 1
            if fp:
                other_nd_files.add(fp)

    if other_nd_count > 0 or drf_open_count > 0:
        clauses = [
            "protected/public/optional rows are static-verified (except rule:route_source:openapi)"
        ]
        if other_nd_files:
            other_sorted = sorted(other_nd_files)
            sample = ", ".join(other_sorted[:5])
            extra = f" (+{len(other_sorted) - 5} more)" if len(other_sorted) > 5 else ""
            clauses.append(
                f"inspect {len(other_sorted)} file(s) for unresolved not_determined: "
                f"{sample}{extra}"
            )
        elif other_nd_count > 0:
            clauses.append(f"inspect {other_nd_count} unresolved not_determined row(s)")
        if drf_open_count > 0:
            clauses.append(
                f"{drf_open_count} drf_permission_open row(s) allow anonymous at DRF "
                "permission layer (handler bodies not read)"
            )
        return "# action: " + "; ".join(clauses)

    if not unread_files:
        return f"# action: all {len(http_items)} HTTP routes have static-verified auth"
    route_dirs = {
        (fp.rsplit("/", 1)[0] + "/")
        if "/" in (fp := str(item.get("file_path") or "").strip())
        else ""
        for item in http_items
    }
    if all(not _in_route_dirs(u["file"], route_dirs, u.get("reason", "")) for u in unread_files):
        return (
            f"# action: all {len(http_items)} HTTP routes have static-verified auth; "
            "unread_files are outside route dirs"
        )
    return (
        f"# action: all {len(http_items)} indexed HTTP routes have static-verified auth; "
        "inspect unread_files in route dirs"
    )


def _pack_lines_to_budget(
    line1_tmpl: str,
    line2: str,
    warn_full: list[str],
    warn_compact: list[str],
    row_lines: list[str],
    total: int,
    offset: int,
    max_tokens: int,
    filter_hint: str,
    action_line: str | None = None,
) -> tuple[str, int, int, bool]:
    """Pack rows strictly at row granularity so ``estimate_tokens(text) <= max_tokens``."""
    budget_chars = max_tokens * 4
    extra_head = [action_line] if action_line else []
    if total > 0 and offset >= total:
        return (
            _join_with_budget(
                [line1_tmpl.format(returned=0), line2, *extra_head],
                warn_full,
                warn_compact,
                [f"(offset={offset} >= total={total})"],
                budget_chars,
            ),
            0,
            0,
            False,
        )
    if total == 0 or not row_lines:
        return (
            _join_with_budget(
                [line1_tmpl.format(returned=0), line2, *extra_head],
                warn_full,
                warn_compact,
                [],
                budget_chars,
            ),
            0,
            max(0, total - offset),
            False,
        )

    probe_line1 = line1_tmpl.format(returned="0" * len(str(len(row_lines))))
    footer_sample = (
        f"... truncated: showing {offset + len(row_lines)}..{offset + len(row_lines)} "
        f"of {total} ({total} omitted); re-call with offset={offset + len(row_lines)} "
        f"or filter by {filter_hint}"
    )
    zero_footer = (
        f"... truncated: 0 rows fit within max_tokens={max_tokens}; increase max_tokens or filter"
    )
    max_footer_len = max(len(footer_sample), len(zero_footer))

    warnings = warn_full
    header_chars = len("\n".join([probe_line1, line2, *extra_head, *warnings]))
    if header_chars + 1 + max_footer_len > budget_chars:
        warnings = warn_compact
        header_chars = len("\n".join([probe_line1, line2, *extra_head, *warnings]))

    emitted: list[str] = []
    used_chars = header_chars
    for idx, row in enumerate(row_lines):
        reserve = 0 if offset + idx + 1 == total else 1 + max_footer_len
        if used_chars + 1 + len(row) + reserve > budget_chars:
            break
        emitted.append(row)
        used_chars += 1 + len(row)

    returned = len(emitted)
    omitted = max(0, total - offset - returned)
    truncated = offset + returned < total
    out = [line1_tmpl.format(returned=returned), line2, *extra_head, *warnings, *emitted]
    if truncated:
        out.append(
            f"... truncated: showing {offset + 1}..{offset + returned} of {total} "
            f"({omitted} omitted); re-call with offset={offset + returned} "
            f"or filter by {filter_hint}"
            if returned > 0
            else zero_footer
        )
    return "\n".join(out), returned, omitted, truncated


def _render_compact_payload(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any] | None,
    matched_items: Sequence[Mapping[str, Any]],
    conflict_keys: set[tuple[str, str]],
    line1_tmpl: str,
    summary: Mapping[str, Any],
    total: int,
    offset: int,
    limit: int,
    max_tokens: int,
    include_tests: bool,
    stale_warn: str | None,
    filter_hint: str,
    *,
    http_items: Sequence[Mapping[str, Any]] = (),
    include_action: bool = False,
) -> dict[str, Any]:
    scip_files, ts_files = _file_tier_counts(conn, include_tests=include_tests)
    cov_warnings = _load_coverage_warnings(graph)
    unread_files = _load_unread_files(conn, include_tests=include_tests)
    window = list(matched_items[offset : offset + limit])
    base_dir = _compute_base_dir(window)
    default_rule = _dominant_login_rule(window)
    row_lines = [
        _format_row(item, default_rule, conflict_keys, base_dir=base_dir) for item in window
    ]
    base_tok = f"; base_dir={base_dir}" if base_dir else ""
    line2 = (
        f"# proof: default_login_rule={default_rule or 'none'}; "
        f"tiers=scip:{scip_files},tree-sitter:{ts_files}{base_tok}"
    )
    action_line = (
        _build_inventory_action_line(http_items, unread_files, base_dir)
        if include_action and max_tokens > 500
        else None
    )
    text, returned, omitted, truncated = _pack_lines_to_budget(
        line1_tmpl,
        line2,
        _build_warning_lines(stale_warn, cov_warnings, unread_files, True),
        _build_warning_lines(stale_warn, cov_warnings, unread_files, False),
        row_lines,
        total,
        offset,
        max_tokens,
        filter_hint,
        action_line=action_line,
    )
    return {
        "found": total > 0,
        "format": "compact",
        "text": text,
        "total": total,
        "returned": returned,
        "offset": offset,
        "omitted": omitted,
        "estimated_tokens": estimate_tokens(text),
        "estimated_tokens_dense": max(1, (len(text) + 1) // 2),
        "max_tokens": max_tokens,
        "truncated": truncated,
        "staleness_warning": stale_warn,
        "coverage_warnings_count": len(cov_warnings),
        "unread_files_count": len(unread_files),
        "conflicts_count": len(conflict_keys),
        "summary": dict(summary),
    }


def render_compact_inventory(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any] | None,
    *,
    matched_items: Sequence[Mapping[str, Any]],
    summary: Mapping[str, Any],
    total: int,
    offset: int,
    limit: int,
    max_tokens: int,
    include_tests: bool,
    stale_warn: str | None,
) -> dict[str, Any]:
    """Render compact ``api_inventory`` text and metadata from full matched items."""
    http_items = [
        item for item in matched_items if str(item.get("kind") or "").strip().lower() == "http"
    ]
    conflict_keys = detect_auth_conflicts(http_items)
    sc = Counter(str(item.get("login_status") or AUTH_STATUS_NOT_DETERMINED) for item in http_items)
    other_count = total - len(http_items)
    other_tok = f" other={other_count}" if other_count > 0 else ""
    ctok = f" conflicts={len(conflict_keys)}" if conflict_keys else ""
    line1 = (
        f"# api_inventory total={total} returned={{returned}} offset={offset} "
        f"protected={sc[AUTH_STATUS_PROTECTED]} public={sc[AUTH_STATUS_PUBLIC]} "
        f"optional={sc[AUTH_STATUS_OPTIONAL]} not_determined={sc[AUTH_STATUS_NOT_DETERMINED]} "
        f"unprotected_mutating={summary.get('unprotected_mutating_count', 0)} "
        f"review_login={summary.get('review_login_count', 0)}{other_tok}{ctok}"
    )
    return _render_compact_payload(
        conn,
        graph,
        matched_items,
        conflict_keys,
        line1,
        summary,
        total,
        offset,
        limit,
        max_tokens,
        include_tests,
        stale_warn,
        "kind/path_prefix/auth_status",
        http_items=http_items,
        include_action=True,
    )


def render_compact_entrypoints(
    conn: sqlite3.Connection,
    graph: Mapping[str, Any] | None,
    *,
    matched_items: Sequence[Mapping[str, Any]],
    total: int,
    offset: int,
    limit: int,
    max_tokens: int,
    include_tests: bool,
    stale_warn: str | None,
) -> dict[str, Any]:
    """Render compact ``entrypoints`` text and metadata from full matched items."""
    http_items = [
        item for item in matched_items if str(item.get("kind") or "").strip().lower() == "http"
    ]
    conflict_keys = detect_auth_conflicts(http_items)
    sc = Counter(str(item.get("login_status") or AUTH_STATUS_NOT_DETERMINED) for item in http_items)
    http_count = len(http_items)
    other_count = total - http_count
    ctok = f" conflicts={len(conflict_keys)}" if conflict_keys else ""
    line1 = (
        f"# entrypoints total={total} returned={{returned}} offset={offset} "
        f"http={http_count} (protected={sc[AUTH_STATUS_PROTECTED]} "
        f"public={sc[AUTH_STATUS_PUBLIC]} optional={sc[AUTH_STATUS_OPTIONAL]} "
        f"not_determined={sc[AUTH_STATUS_NOT_DETERMINED]}) other={other_count}{ctok}"
    )
    summary = {
        "total": total,
        "http_count": http_count,
        "other_count": other_count,
        "protected_count": sc[AUTH_STATUS_PROTECTED],
        "public_count": sc[AUTH_STATUS_PUBLIC],
        "optional_count": sc[AUTH_STATUS_OPTIONAL],
        "not_determined_count": sc[AUTH_STATUS_NOT_DETERMINED],
        "conflicts_count": len(conflict_keys),
    }
    return _render_compact_payload(
        conn,
        graph,
        matched_items,
        conflict_keys,
        line1,
        summary,
        total,
        offset,
        limit,
        max_tokens,
        include_tests,
        stale_warn,
        "module/kind/grep",
    )


def _shortest_call_chain(
    ep_fq: str,
    seeds: set[str],
    edges: Sequence[Mapping[str, Any]],
    direction: str,
) -> list[str]:
    """Return one shortest call chain between ``ep_fq`` and ``seeds`` over ``edges``."""
    if ep_fq in seeds:
        return [ep_fq]
    adj: dict[str, list[str]] = {}
    for edge in edges:
        caller = str(edge.get("caller") or "")
        callee = str(edge.get("callee") or "")
        if caller and callee:
            adj.setdefault(caller, []).append(callee)

    def _bfs(starts: list[str], is_target: Callable[[str], bool]) -> list[str] | None:
        parent: dict[str, str | None] = {s: None for s in starts}
        queue = list(starts)
        idx = 0
        while idx < len(queue):
            cur = queue[idx]
            idx += 1
            for nxt in adj.get(cur, ()):
                if nxt in parent:
                    continue
                parent[nxt] = cur
                if is_target(nxt):
                    chain: list[str] = [nxt]
                    while parent[chain[-1]] is not None:
                        chain.append(parent[chain[-1]])  # type: ignore[arg-type]
                    chain.reverse()
                    return chain
                queue.append(nxt)
        return None

    backward_chain: list[str] | None = None
    if direction in ("backward", "both"):
        backward_chain = _bfs([ep_fq], lambda node: node in seeds)

    forward_chain: list[str] | None = None
    if direction in ("forward", "both"):
        forward_chain = _bfs(sorted(seeds), lambda node: node == ep_fq)

    if backward_chain is not None and forward_chain is not None:
        return backward_chain if len(backward_chain) <= len(forward_chain) else forward_chain
    if backward_chain is not None:
        return backward_chain
    if forward_chain is not None:
        return forward_chain
    return []


def render_compact_reach(
    payload: Mapping[str, Any],
    *,
    max_tokens: int = 4000,
) -> dict[str, Any]:
    """Render compact ``reach`` text and metadata from a ``_handle_reach`` payload."""
    target = str(payload.get("target") or "")
    direction = str(payload.get("direction") or "both")
    raw_depth = payload.get("max_depth")
    max_depth = 4 if raw_depth is None else int(raw_depth)
    seeds = [str(s) for s in (payload.get("seeds") or []) if s]
    seed_set = set(seeds)
    nodes = list(payload.get("nodes") or [])
    edges = list(payload.get("edges") or [])
    stale_warn = payload.get("staleness_warning")

    http_rows: list[tuple[int, str, str, str, str, Mapping[str, Any]]] = []
    non_http_rows: list[tuple[int, str, str, str, str, Mapping[str, Any]]] = []
    for node in nodes:
        fq = str(node.get("fqname") or "")
        depth = int(node.get("depth") or 0)
        for ep in node.get("entrypoints") or []:
            kind = str(ep.get("kind") or "").strip().lower()
            method = str(ep.get("method") or "").strip().upper()
            route = str(ep.get("route_or_trigger") or "").strip()
            file_line = str(ep.get("file_line") or "").strip()
            if kind == "http":
                http_rows.append((depth, method, route, file_line, fq, ep))
            else:
                non_http_rows.append((depth, kind, route, file_line, fq, ep))

    http_rows.sort(key=lambda r: (r[0], r[1], r[2], r[3]))
    non_http_rows.sort(key=lambda r: (r[0], r[1], r[2], r[3]))

    head_lines = [
        f"# reach {target} dir={direction} depth={max_depth} "
        f"routes={len(http_rows)} nodes={len(nodes)} edges={len(edges)}"
    ]
    if isinstance(stale_warn, str) and stale_warn.strip():
        head_lines.append(f"! stale: {stale_warn.strip()}")

    http_blocks: list[list[str]] = []
    for depth, method, route, file_line, fq, ep in http_rows:
        auth = _format_auth_inline(ep, "")
        handler = _short_handler(fq)
        chain = _shortest_call_chain(fq, seed_set, edges, direction)
        if len(chain) >= 2 and chain[0] == fq:
            block = [
                f"{method or 'HTTP'} {route} | {auth} | {handler} @ {file_line}",
                f"  -> {' -> '.join(_short_handler(c) for c in chain[1:])}",
            ]
        elif len(chain) >= 2 and chain[-1] == fq:
            block = [
                f"{method or 'HTTP'} {route} | {auth} | {handler} @ {file_line}",
                f"  <- {' <- '.join(_short_handler(c) for c in reversed(chain[:-1]))}",
            ]
        else:
            block = [
                f"{method or 'HTTP'} {route} | {auth} | {handler} @ {file_line} | hops={depth}"
            ]
        http_blocks.append(block)

    non_http_blocks: list[list[str]] = []
    for depth, kind, route, file_line, fq, _ep in non_http_rows:
        prefix = f"[{kind}] " if kind else ""
        handler = _short_handler(fq)
        non_http_blocks.append([f"{prefix}{route} | {handler} @ {file_line} | hops={depth}"])

    budget_chars = max(200, int(max_tokens)) * 4
    lines = list(head_lines)
    caller_blocks: list[list[str]] = []
    if not http_blocks:
        caller_nodes = [
            (int(n.get("depth") or 0), str(n.get("fqname") or ""))
            for n in nodes
            if str(n.get("fqname") or "") and str(n.get("fqname") or "") not in seed_set
        ]
        if caller_nodes:
            caller_node_set = {fq for _, fq in caller_nodes}
            edge_scope = caller_node_set | seed_set if direction == "both" else caller_node_set
            scoped_edges = [
                (caller, callee)
                for e in edges
                for caller in (str(e.get("caller") or ""),)
                for callee in (str(e.get("callee") or ""),)
                if caller in edge_scope and callee in edge_scope and caller != callee
            ]
            callers_in_edges = {c for c, _ in scoped_edges}
            callees_in_edges = {e for _, e in scoped_edges}
            if direction == "forward":
                frontier = [(d, fq) for d, fq in caller_nodes if fq not in callers_in_edges]
            elif direction == "both":
                frontier = [
                    (d, fq)
                    for d, fq in caller_nodes
                    if fq not in callees_in_edges or fq not in callers_in_edges
                ]
            else:
                frontier = [(d, fq) for d, fq in caller_nodes if fq not in callees_in_edges]

            chains_by_fq: dict[str, list[str]] = {}
            covered: set[str] = set()
            for _depth, fq in frontier:
                chain = _shortest_call_chain(fq, seed_set, edges, direction)
                chains_by_fq[fq] = chain
                covered.update(chain if chain else (fq,))

            selected = list(frontier)
            for depth, fq in caller_nodes:
                if fq not in covered:
                    selected.append((depth, fq))
                    chains_by_fq[fq] = _shortest_call_chain(fq, seed_set, edges, direction)
                    covered.add(fq)

            for depth, fq in sorted(selected, key=lambda item: (-item[0], item[1])):
                handler = _short_handler(fq)
                chain = chains_by_fq[fq]
                if len(chain) >= 2 and chain[0] == fq:
                    row = f"{handler} -> {' -> '.join(_short_handler(c) for c in chain[1:])}"
                elif len(chain) >= 2 and chain[-1] == fq:
                    tail = " <- ".join(_short_handler(c) for c in reversed(chain[:-1]))
                    row = f"{handler} <- {tail}"
                else:
                    row = f"{handler} | hops={depth}"
                caller_blocks.append([row])
        else:
            lines.append(
                f"(no reaching HTTP routes found in static call graph at max_depth={max_depth})"
            )

    total_items = (len(http_blocks) or len(caller_blocks)) + len(non_http_blocks)
    emitted_items = 0
    omitted = 0

    for block in http_blocks:
        candidate = "\n".join([*lines, *block])
        if emitted_items > 0 and len(candidate) + 64 > budget_chars:
            omitted = total_items - emitted_items
            break
        lines.extend(block)
        emitted_items += 1

    if caller_blocks:
        frontier_label = (
            "callees"
            if direction == "forward"
            else ("reached" if direction == "both" else "callers")
        )
        need_caller_header = True
        for block in caller_blocks:
            addition = (
                [f"# {frontier_label} (no mapped HTTP route):", *block]
                if need_caller_header
                else block
            )
            candidate = "\n".join([*lines, *addition])
            if emitted_items > 0 and len(candidate) + 64 > budget_chars:
                omitted = total_items - emitted_items
                break
            lines.extend(addition)
            need_caller_header = False
            emitted_items += 1

    if omitted == 0 and non_http_blocks:
        need_header = True
        for block in non_http_blocks:
            addition = ["# non_http:", *block] if need_header else block
            candidate = "\n".join([*lines, *addition])
            if len(candidate) + 64 > budget_chars:
                omitted = total_items - emitted_items
                break
            lines.extend(addition)
            need_header = False
            emitted_items += 1

    if omitted > 0:
        lines.append(f"# ... truncated ({omitted} items omitted to fit max_tokens={max_tokens})")

    text = "\n".join(lines)
    out: dict[str, Any] = {
        "found": bool(payload.get("found")),
        "format": "compact",
        "text": text,
        "target": target,
        "direction": direction,
        "max_depth": max_depth,
        "route_count": len(http_rows),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "estimated_tokens": estimate_tokens(text),
    }
    if isinstance(stale_warn, str) and stale_warn.strip():
        out["staleness_warning"] = stale_warn.strip()
    return out
