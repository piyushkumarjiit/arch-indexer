"""Markdown PR comment renderer for ``arch-indexer pr-check``."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

MAX_MARKDOWN_CHARS = 60_000
MAX_IN_DIFF_ROWS = 20
MAX_UNTOUCHED_ROWS = 10
MAX_ENTRYPOINT_ROWS = 15
MAX_COVERAGE_ROWS = 15
MAX_META_JSON_CHARS = 32_768
MAX_HISTORY_FINDING_IDS = 200
MAX_HISTORY_ITEMS = 100
MAX_RESOLVED_ITEMS = 20
_MAX_ID_LEN = 64
_MAX_CAT_LEN = 64
_MAX_FILE_LEN = 160
_MAX_MSG_LEN = 40
_MAX_SHA_LEN = 128

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
_LOGIN_CATEGORIES = frozenset({"ROUTE_LOST_AUTH", "NEW_OPEN_ROUTE", "ROUTE_AUTH_UNPROVEN"})
_META_BLOCK_RE = re.compile(r"<!--\s*arch-indexer:meta\s+(\{[^\n\r]*\})\s*-->")
_COVERAGE_WARNING_REASONS = (
    "framework_detected_no_routes",
    "unsupported_framework",
    "low_route_coverage",
    "file_scan_skipped",
)
_STICKY_MARKER = "<!-- arch-indexer:pr-check:v1 -->"


def _table_safe(value: Any) -> str:
    """Escape pipes and newlines for single-line Markdown table cells."""
    text = str(value if value is not None else "")
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


def _cell(value: Any) -> str:
    """Render a plain-text table cell with raw HTML neutralised."""
    return _table_safe(html.escape(str(value if value is not None else ""), quote=False))


def _code(value: Any) -> str:
    """Render a table-safe inline code span (HTML is literal inside code spans)."""
    return f"`{_table_safe(value)}`"


def _format_sensitive_area(item: str) -> str:
    for suffix in (" (changed)", " (reached)"):
        if item.endswith(suffix):
            return f"{_code(item[: -len(suffix)])}{suffix}"
    return _code(item)


def _escape_html_comment_json(raw_json: str) -> str:
    """Prevent JSON string values from breaking out of an HTML comment."""
    return (
        raw_json.replace("<!--", "\\u003c!--")
        .replace("--!>", "--!\\u003e")
        .replace("-->", "--\\u003e")
    )


def _untrusted_cell(value: Any) -> str:
    """Escape untrusted history text for plain Markdown table cells."""
    escaped = _cell(value).replace("\r", " ")
    return (
        escaped.replace("`", "&#96;").replace("[", "\\[").replace("]", "\\]").replace("@", "&#64;")
    )


def _untrusted_code(value: Any) -> str:
    """Escape untrusted history text for inline code spans in Markdown tables."""
    cleaned = _table_safe(value).replace("\r", " ").replace("`", "'").replace("@", "@\u200b")
    return f"`{cleaned}`"


def _is_str_within(value: Any, max_len: int, *, allow_empty: bool = True) -> bool:
    return isinstance(value, str) and len(value) <= max_len and (allow_empty or len(value) > 0)


def _valid_not_compared_count(value: Any) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > MAX_HISTORY_FINDING_IDS
    ):
        return 0
    return value


def parse_prev_comment_meta(text: str | None) -> dict[str, Any] | None:
    """Parse and validate the single ``arch-indexer:meta`` JSON block from untrusted text."""
    if not isinstance(text, str) or not text:
        return None
    matches = _META_BLOCK_RE.findall(text[:100_000])
    if len(matches) != 1:
        return None
    raw_json = matches[0]
    if len(raw_json) > MAX_META_JSON_CHARS:
        return None
    try:
        data = json.loads(raw_json)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None

    head_sha = data.get("head_sha")
    finding_ids = data.get("finding_ids")
    if not _is_str_within(head_sha, _MAX_SHA_LEN) or not isinstance(finding_ids, list):
        return None
    if len(finding_ids) > MAX_HISTORY_FINDING_IDS or not all(
        _is_str_within(fid, _MAX_ID_LEN, allow_empty=False) for fid in finding_ids
    ):
        return None

    for opt_str_key in ("run_id", "tool_version"):
        if opt_str_key in data and not _is_str_within(data[opt_str_key], _MAX_SHA_LEN):
            return None

    still_there_raw = data.get("still_there_ids", [])
    if not isinstance(still_there_raw, list) or len(still_there_raw) > MAX_HISTORY_FINDING_IDS:
        return None
    if not all(_is_str_within(sid, _MAX_ID_LEN, allow_empty=False) for sid in still_there_raw):
        return None

    items_raw = data.get("items", {})
    if not isinstance(items_raw, dict) or len(items_raw) > MAX_HISTORY_ITEMS:
        return None
    items: dict[str, list[str]] = {}
    for k, v in items_raw.items():
        if not _is_str_within(k, _MAX_ID_LEN, allow_empty=False) or not isinstance(v, list):
            return None
        if len(v) != 3 or not (
            _is_str_within(v[0], _MAX_CAT_LEN)
            and _is_str_within(v[1], _MAX_FILE_LEN)
            and _is_str_within(v[2], _MAX_MSG_LEN)
        ):
            return None
        items[k] = [v[0], v[1], v[2]]

    resolved_raw = data.get("resolved", [])
    if not isinstance(resolved_raw, list) or len(resolved_raw) > MAX_RESOLVED_ITEMS:
        return None
    resolved: list[dict[str, str]] = []
    for entry in resolved_raw:
        if not isinstance(entry, dict):
            return None
        if not (
            _is_str_within(entry.get("id"), _MAX_ID_LEN, allow_empty=False)
            and _is_str_within(entry.get("cat"), _MAX_CAT_LEN)
            and _is_str_within(entry.get("file"), _MAX_FILE_LEN)
            and _is_str_within(entry.get("msg"), _MAX_MSG_LEN)
        ):
            return None
        resolved.append(
            {
                "id": entry["id"],
                "cat": entry["cat"],
                "file": entry["file"],
                "msg": entry["msg"],
            }
        )

    resolved_count_raw = data.get("resolved_count")
    if resolved_count_raw is not None:
        if (
            isinstance(resolved_count_raw, bool)
            or not isinstance(resolved_count_raw, int)
            or resolved_count_raw < len(resolved)
            or resolved_count_raw > MAX_HISTORY_FINDING_IDS
        ):
            return None
        resolved_count = resolved_count_raw
    else:
        resolved_count = len(resolved)

    return {
        "head_sha": head_sha,
        "finding_ids": list(finding_ids),
        "still_there_ids": list(still_there_raw),
        "items": items,
        "resolved": resolved,
        "resolved_count": resolved_count,
        "not_compared_count": _valid_not_compared_count(data.get("not_compared_count")),
    }


def _not_compared_context(report: Mapping[str, Any]) -> tuple[bool, bool, bool, set[str]]:
    no_code_changes = report.get("status") == "no_code_changes"
    limitations = [str(x).lower() for x in (report.get("limitations") or ())]
    login_skipped = any("route login comparison was skipped" in lim for lim in limitations)
    unwired_skipped = any("unwired_handlers skipped" in lim for lim in limitations)
    skipped_files = {
        str(d.get("file") or "")
        for d in (report.get("coverage_diagnostics") or ())
        if isinstance(d, Mapping) and d.get("reason") == "file_scan_skipped" and d.get("file")
    }
    return no_code_changes, login_skipped, unwired_skipped, skipped_files


def reconcile_finding_history(
    prev_meta: Mapping[str, Any] | None,
    active_findings: Sequence[Mapping[str, Any]],
    head_sha: str,
    *,
    all_findings: Sequence[Mapping[str, Any]] = (),
    report: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare current findings against ``prev_meta`` to classify new, still there, and fixed."""
    active_ids = [str(f.get("finding_id", "")) for f in active_findings if f.get("finding_id")]
    if prev_meta is None:
        return {
            "has_history": False,
            "statuses": {fid: "new" for fid in active_ids},
            "fixed": [],
            "fixed_count": 0,
            "not_compared_count": 0,
        }

    prev_ids = list(prev_meta.get("finding_ids") or ())
    prev_id_set = set(prev_ids)
    prev_items = prev_meta.get("items") or {}

    if prev_meta.get("head_sha") == head_sha:
        prev_still_set = set(prev_meta.get("still_there_ids") or ())
        statuses = {fid: ("still there" if fid in prev_still_set else "new") for fid in active_ids}
        resolved = list(prev_meta.get("resolved") or ())[:MAX_RESOLVED_ITEMS]
        raw_count = prev_meta.get("resolved_count")
        fixed_count = max(
            len(resolved),
            raw_count if isinstance(raw_count, int) and not isinstance(raw_count, bool) else 0,
        )
        return {
            "has_history": True,
            "statuses": statuses,
            "fixed": resolved,
            "fixed_count": fixed_count,
            "not_compared_count": _valid_not_compared_count(prev_meta.get("not_compared_count")),
        }

    active_set = set(active_ids)
    statuses = {fid: ("still there" if fid in prev_id_set else "new") for fid in active_ids}
    suppressed_ids = {
        str(f.get("finding_id", ""))
        for f in all_findings
        if f.get("suppressed") and f.get("finding_id")
    }
    no_code_changes, login_skipped, unwired_skipped, skipped_files = _not_compared_context(
        report or {}
    )

    fixed: list[dict[str, str]] = []
    not_compared_count = 0
    for fid in prev_ids:
        if fid in active_set:
            continue
        if no_code_changes or fid in suppressed_ids:
            not_compared_count += 1
            continue
        item = prev_items.get(fid)
        cat = item[0] if item else ""
        fpath = item[1] if item else ""
        msg = item[2] if item else ""
        if item is None:
            if login_skipped or unwired_skipped or skipped_files:
                not_compared_count += 1
                continue
        elif (
            (login_skipped and cat in _LOGIN_CATEGORIES)
            or (unwired_skipped and cat == "NEW_UNWIRED_HANDLER")
            or (fpath and fpath in skipped_files)
        ):
            not_compared_count += 1
            continue
        fixed.append({"id": fid, "cat": cat, "file": fpath, "msg": msg})

    return {
        "has_history": True,
        "statuses": statuses,
        "fixed": fixed[:MAX_RESOLVED_ITEMS],
        "fixed_count": len(fixed),
        "not_compared_count": not_compared_count,
    }


def _sort_findings(
    findings: Sequence[Mapping[str, Any]],
    *,
    prioritize_in_diff: bool = False,
) -> list[Mapping[str, Any]]:
    return sorted(
        findings,
        key=lambda f: (
            (not f.get("in_diff")) if prioritize_in_diff else False,
            _SEVERITY_ORDER.get(str(f.get("severity", "")).lower(), 99),
            str(f.get("file", "")),
            int(f.get("line") or 0),
            str(f.get("finding_id", "")),
        ),
    )


def _format_findings_table(
    findings: Sequence[Mapping[str, Any]],
    cap: int,
    statuses: Mapping[str, str] | None = None,
) -> list[str]:
    if statuses is not None:
        lines = [
            "| Severity | Category | Location | Symbol | Message | ID | Status |",
            "|---|---|---|---|---|---|---|",
        ]
    else:
        lines = [
            "| Severity | Category | Location | Symbol | Message | ID |",
            "|---|---|---|---|---|---|",
        ]
    for f in findings[:cap]:
        file_path = str(f.get("file", ""))
        line_no = int(f.get("line") or 0)
        loc = f"`{file_path}:{line_no}`" if line_no > 0 else f"`{file_path}`"
        sym = _code(f["symbol"]) if f.get("symbol") else "-"
        fid = str(f.get("finding_id", ""))
        row = [
            _cell(f.get("severity", "")),
            _code(f.get("category", "")),
            loc.replace("|", "\\|"),
            sym,
            _cell(f.get("message", "")),
            _code(fid),
        ]
        if statuses is not None:
            row.append(_cell(statuses.get(fid, "new")))
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _format_fixed_findings(
    fixed: Sequence[Mapping[str, Any]],
    total_count: int | None = None,
) -> list[str]:
    count = total_count if total_count is not None else len(fixed)
    if not fixed and count <= 0:
        return []
    lines = [
        "<details>",
        f"<summary>Fixed since last push ({count})</summary>",
        "",
    ]
    shown = list(fixed[:MAX_RESOLVED_ITEMS])
    if shown:
        lines.extend(
            [
                "| Category | Location | Message | ID |",
                "|---|---|---|---|",
            ]
        )
        for item in shown:
            cat = _untrusted_code(item["cat"]) if item.get("cat") else "-"
            loc = _untrusted_code(item["file"]) if item.get("file") else "-"
            msg = _untrusted_cell(item["msg"]) if item.get("msg") else "-"
            fid = _untrusted_code(item.get("id", ""))
            lines.append(f"| {cat} | {loc} | {msg} | {fid} |")
    if count > len(shown):
        lines.append(f"\n*Showing {len(shown)} of {count} fixed findings.*")
    lines.extend(["", "</details>"])
    return lines


def _format_blast_radius(blast: Mapping[str, Any]) -> list[str]:
    entrypoints = list(blast.get("impacted_entrypoints") or ())
    modules = list(blast.get("impacted_modules") or ())
    boundaries = list(blast.get("impacted_boundaries") or ())
    if not entrypoints and not modules and not boundaries:
        return []

    lines = [
        "<details>",
        (
            f"<summary>Blast radius ({len(entrypoints)} impacted entrypoints, "
            f"{len(modules)} modules, {len(boundaries)} boundaries)</summary>"
        ),
        "",
    ]
    if entrypoints:
        lines.extend(
            [
                "| Kind | Method | Route / Trigger | Location | Min Depth |",
                "|---|---|---|---|---|",
            ]
        )
        for ep in entrypoints[:MAX_ENTRYPOINT_ROWS]:
            fp = str(ep.get("file_path", ""))
            ln = int(ep.get("line") or 0)
            loc = f"`{fp}:{ln}`" if ln > 0 else f"`{fp}`"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _cell(ep.get("kind", "")),
                        _cell(ep.get("method") or "-"),
                        _code(ep.get("route_or_trigger", "")),
                        loc.replace("|", "\\|"),
                        _cell(ep.get("min_depth", "")),
                    ]
                )
                + " |"
            )
        if len(entrypoints) > MAX_ENTRYPOINT_ROWS:
            lines.append(
                f"\n*Showing {MAX_ENTRYPOINT_ROWS} of {len(entrypoints)} impacted entrypoints. "
                "See `pr-check-report.v1.json` artifact for full blast radius.*"
            )
    if modules:
        mod_preview = ", ".join(_code(m) for m in modules[:15])
        suffix = f" (+{len(modules) - 15} more)" if len(modules) > 15 else ""
        lines.append(f"\n**Impacted modules ({len(modules)}):** {mod_preview}{suffix}")
    if boundaries:
        bnd_preview = ", ".join(_code(b) for b in boundaries[:15])
        suffix = f" (+{len(boundaries) - 15} more)" if len(boundaries) > 15 else ""
        lines.append(f"\n**Impacted boundaries ({len(boundaries)}):** {bnd_preview}{suffix}")
    if blast.get("truncated"):
        lines.append(
            "\n*Blast radius was truncated (seed or node cap reached); "
            "see `pr-check-report.v1.json` for details.*"
        )
    lines.extend(["", "</details>"])
    return lines


def _format_coverage_warnings(warnings: Sequence[Mapping[str, Any]]) -> list[str]:
    if not warnings:
        return []
    lines = [
        "<details>",
        f"<summary>Coverage warnings ({len(warnings)})</summary>",
        "",
        "Route or entrypoint coverage may be incomplete for the following units:",
        "",
        "| Unit | Framework | Reason | Manifest |",
        "|---|---|---|---|",
    ]
    for diag in warnings[:MAX_COVERAGE_ROWS]:
        ev = diag.get("manifest_evidence")
        ev_map = ev if isinstance(ev, Mapping) else {}
        ev_file = str(ev_map.get("file", ""))
        ev_line = int(ev_map.get("line") or 0)
        if ev_file and ev_line > 0:
            manifest = f"`{_table_safe(ev_file)}:{ev_line}`"
        elif ev_file:
            manifest = _code(ev_file)
        else:
            skip_file = str(diag.get("file") or "")
            size_bytes = diag.get("size_bytes")
            if skip_file and size_bytes is not None:
                manifest = f"{_code(skip_file)} ({_cell(size_bytes)} bytes)"
            elif skip_file:
                manifest = _code(skip_file)
            else:
                manifest = "-"
        fw_or_kind = diag.get("framework") or diag.get("phase") or ""
        lines.append(
            "| "
            + " | ".join(
                [
                    _code(diag.get("unit_id", "")),
                    _cell(fw_or_kind),
                    _code(diag.get("reason", "")),
                    manifest,
                ]
            )
            + " |"
        )
    if len(warnings) > MAX_COVERAGE_ROWS:
        lines.append(
            f"\n*Showing {MAX_COVERAGE_ROWS} of {len(warnings)} coverage warnings. "
            "See `pr-check-report.v1.json` artifact for full details.*"
        )
    lines.extend(["", "</details>"])
    return lines


def _enforce_char_cap(header_lines: list[str], body_text: str, footer: str) -> str:
    prefix = "\n".join(header_lines) + "\n"
    full = f"{prefix}{body_text}\n\n{footer}"
    if len(full) <= MAX_MARKDOWN_CHARS:
        return full

    notice = (
        "\n\n*Output truncated to stay within GitHub comment size limits. "
        "See `pr-check-report.v1.json` artifact for full details.*"
    )
    budget = MAX_MARKDOWN_CHARS - len(prefix) - len(notice) - len("\n\n") - len(footer)
    reserved = ""
    while True:
        trimmed_body = body_text[: max(0, budget - len(reserved))].rstrip()
        open_details = max(0, trimmed_body.count("<details>") - trimmed_body.count("</details>"))
        closing = "\n\n" + "\n".join(["</details>"] * open_details) if open_details else ""
        if len(closing) <= len(reserved):
            break
        reserved = closing
    trimmed_body = f"{trimmed_body}{closing}"
    return f"{prefix}{trimmed_body}{notice}\n\n{footer}"[:MAX_MARKDOWN_CHARS]


def _serialize_meta_json(meta: dict[str, Any]) -> str:
    def _encode() -> str:
        return _escape_html_comment_json(json.dumps(meta, separators=(",", ":")))

    encoded = _encode()
    if len(encoded) <= MAX_META_JSON_CHARS:
        return encoded

    items: dict[str, list[str]] = meta["items"]
    item_keys = list(items.keys())
    while item_keys and len(encoded) > MAX_META_JSON_CHARS:
        items.pop(item_keys.pop(), None)
        encoded = _encode()

    resolved: list[dict[str, str]] = meta.get("resolved") or []
    while resolved and len(encoded) > MAX_META_JSON_CHARS:
        resolved.pop()
        if not resolved:
            meta.pop("resolved", None)
        encoded = _encode()

    finding_ids: list[str] = meta["finding_ids"]
    while finding_ids and len(encoded) > MAX_META_JSON_CHARS:
        finding_ids.pop()
        if "still_there_ids" in meta:
            kept = set(finding_ids)
            meta["still_there_ids"] = [sid for sid in meta["still_there_ids"] if sid in kept]
            if not meta["still_there_ids"]:
                meta.pop("still_there_ids", None)
        encoded = _encode()

    return encoded


def format_pr_check_markdown(
    report: Mapping[str, Any],
    *,
    prev_comment: str | None = None,
) -> str:
    """Render a ``run_pr_check()`` report dict as a sticky GitHub PR comment."""
    findings = list(report.get("findings") or ())
    active = [f for f in findings if not f.get("suppressed")]
    head_sha = str(report.get("head_sha", ""))
    prev_meta = parse_prev_comment_meta(prev_comment) if prev_comment is not None else None
    history = reconcile_finding_history(
        prev_meta,
        active,
        head_sha,
        all_findings=findings,
        report=report,
    )
    show_history = bool(history["has_history"])
    statuses: Mapping[str, str] | None = history["statuses"] if show_history else None
    fixed_items: list[dict[str, str]] = history["fixed"] if show_history else []
    fixed_count: int = int(history.get("fixed_count", len(fixed_items))) if show_history else 0
    not_compared_count: int = history["not_compared_count"] if show_history else 0

    history_active = _sort_findings(active, prioritize_in_diff=True)
    capped_ids = [
        str(f.get("finding_id", ""))[:_MAX_ID_LEN]
        for f in history_active[:MAX_HISTORY_FINDING_IDS]
        if f.get("finding_id")
    ]
    still_there_ids = [fid for fid in capped_ids if history["statuses"].get(fid) == "still there"]
    resolved_payload = [
        {
            "id": str(r.get("id", ""))[:_MAX_ID_LEN],
            "cat": str(r.get("cat", ""))[:_MAX_CAT_LEN],
            "file": str(r.get("file", ""))[:_MAX_FILE_LEN],
            "msg": str(r.get("msg", ""))[:_MAX_MSG_LEN],
        }
        for r in fixed_items[:MAX_RESOLVED_ITEMS]
    ]
    meta: dict[str, Any] = {
        "run_id": str(report.get("run_id", ""))[:_MAX_SHA_LEN],
        "tool_version": str(report.get("tool_version", ""))[:_MAX_SHA_LEN],
        "head_sha": head_sha[:_MAX_SHA_LEN],
        "finding_ids": capped_ids,
        "items": {
            str(f.get("finding_id", ""))[:_MAX_ID_LEN]: [
                str(f.get("category", ""))[:_MAX_CAT_LEN],
                str(f.get("file", ""))[:_MAX_FILE_LEN],
                str(f.get("message", ""))[:_MAX_MSG_LEN],
            ]
            for f in history_active[:MAX_HISTORY_ITEMS]
            if f.get("finding_id")
        },
    }
    if still_there_ids:
        meta["still_there_ids"] = still_there_ids
    if resolved_payload:
        meta["resolved"] = resolved_payload
    if fixed_count > len(resolved_payload):
        meta["resolved_count"] = fixed_count
    if not_compared_count > 0:
        meta["not_compared_count"] = not_compared_count
    meta_line = f"<!-- arch-indexer:meta {_serialize_meta_json(meta)} -->"
    header_lines = [_STICKY_MARKER, meta_line]

    base_short = str(report.get("base_sha", ""))[:7] or "base"
    head_short = head_sha[:7] or "head"
    tool_short = str(report.get("tool_version", ""))[:7] or "unknown"

    blast = report.get("blast_radius") or {}
    entrypoints = list(blast.get("impacted_entrypoints") or ())
    coverage_warnings = [
        d
        for d in (report.get("coverage_diagnostics") or ())
        if isinstance(d, Mapping) and str(d.get("reason", "")) in _COVERAGE_WARNING_REASONS
    ]
    sensitive_areas = [str(a) for a in (report.get("sensitive_areas") or ()) if a]

    not_compared_line = ""
    if not_compared_count > 0:
        noun = "finding" if not_compared_count == 1 else "findings"
        verb = "was" if not_compared_count == 1 else "were"
        not_compared_line = (
            f"*{not_compared_count} {noun} from the previous push {verb} not compared in this run.*"
        )

    if not sensitive_areas and (
        report.get("status") == "no_code_changes"
        or (
            not active
            and not entrypoints
            and not coverage_warnings
            and fixed_count == 0
            and not_compared_count == 0
        )
    ):
        compact = (
            f"{_STICKY_MARKER}\n"
            f"{meta_line}\n"
            f"No new architectural findings or entrypoint impact detected for "
            f"{base_short}..{head_short}."
        )
        if not_compared_line:
            return f"{compact}\n{not_compared_line}"
        return compact

    summary = report.get("summary") or {}
    delta = report.get("delta") or {}
    pr_num = report.get("pr_number")
    repo_slug = report.get("repo") or ""
    title_ctx = f" — `{repo_slug}`" if repo_slug else ""
    if pr_num is not None:
        title_ctx += f" PR #{pr_num}"

    body_lines: list[str] = [
        f"## Arch-Indexer PR Check{title_ctx}",
        "",
        "| New High | New Medium | New Low | Untouched | "
        "Suppressed | Pre-existing | Changed Files |",
        "|---|---|---|---|---|---|---|",
        "| "
        + " | ".join(
            str(x)
            for x in [
                summary.get("new_high", 0),
                summary.get("new_medium", 0),
                summary.get("new_low", 0),
                summary.get("untouched_count", 0),
                summary.get("suppressed_count", 0),
                summary.get("preexisting_count", 0),
                delta.get("changed_files", 0),
            ]
        )
        + " |",
    ]
    if sensitive_areas:
        rendered_areas = ", ".join(_format_sensitive_area(a) for a in sensitive_areas)
        body_lines.extend(["", f"Sensitive areas touched: {rendered_areas}"])

    in_diff = _sort_findings([f for f in active if f.get("in_diff")])
    untouched = _sort_findings([f for f in active if not f.get("in_diff")])

    if in_diff:
        body_lines.extend(["", f"### New Findings in Diff ({len(in_diff)})", ""])
        body_lines.extend(_format_findings_table(in_diff, MAX_IN_DIFF_ROWS, statuses=statuses))
        if len(in_diff) > MAX_IN_DIFF_ROWS:
            body_lines.append(
                f"\n*Showing {MAX_IN_DIFF_ROWS} of {len(in_diff)} in-diff findings. "
                "See `pr-check-report.v1.json` artifact for all findings.*"
            )

    if untouched:
        body_lines.extend(
            [
                "",
                "<details>",
                f"<summary>Newly surfaced in unchanged code ({len(untouched)})</summary>",
                "",
            ]
        )
        body_lines.extend(_format_findings_table(untouched, MAX_UNTOUCHED_ROWS, statuses=statuses))
        if len(untouched) > MAX_UNTOUCHED_ROWS:
            body_lines.append(
                f"\n*Showing {MAX_UNTOUCHED_ROWS} of {len(untouched)} untouched-code findings. "
                "See `pr-check-report.v1.json` artifact for all findings.*"
            )
        body_lines.extend(["", "</details>"])

    fixed_lines = _format_fixed_findings(fixed_items, total_count=fixed_count)
    if fixed_lines:
        body_lines.extend(["", *fixed_lines])

    if not_compared_line:
        body_lines.extend(["", not_compared_line])

    br_lines = _format_blast_radius(blast)
    if br_lines:
        body_lines.extend(["", *br_lines])

    cw_lines = _format_coverage_warnings(coverage_warnings)
    if cw_lines:
        body_lines.extend(["", *cw_lines])

    footer = (
        f"Zero-LLM static check (arch-indexer {tool_short}, {base_short}..{head_short}). "
        # Placeholders are HTML-escaped so GitHub shows them instead of
        # stripping them as unknown tags.
        "Maintainers/reviewers can label findings via /arch-fp &lt;id&gt; [reason], "
        "/arch-tp &lt;id&gt;, or /arch-miss &lt;category&gt; &lt;description&gt;."
    )
    return _enforce_char_cap(header_lines, "\n".join(body_lines), footer)
