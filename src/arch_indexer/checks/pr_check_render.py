"""Markdown PR comment renderer for ``arch-indexer pr-check``."""

from __future__ import annotations

import html
import json
from collections.abc import Mapping, Sequence
from typing import Any

MAX_MARKDOWN_CHARS = 60_000
MAX_IN_DIFF_ROWS = 20
MAX_UNTOUCHED_ROWS = 10
MAX_ENTRYPOINT_ROWS = 15
MAX_COVERAGE_ROWS = 15

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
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


def _sort_findings(findings: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_ORDER.get(str(f.get("severity", "")).lower(), 99),
            str(f.get("file", "")),
            int(f.get("line") or 0),
            str(f.get("finding_id", "")),
        ),
    )


def _format_findings_table(findings: Sequence[Mapping[str, Any]], cap: int) -> list[str]:
    lines = [
        "| Severity | Category | Location | Symbol | Message | ID |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings[:cap]:
        file_path = str(f.get("file", ""))
        line_no = int(f.get("line") or 0)
        loc = f"`{file_path}:{line_no}`" if line_no > 0 else f"`{file_path}`"
        sym = _code(f["symbol"]) if f.get("symbol") else "-"
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(f.get("severity", "")),
                    _code(f.get("category", "")),
                    loc.replace("|", "\\|"),
                    sym,
                    _cell(f.get("message", "")),
                    _code(f.get("finding_id", "")),
                ]
            )
            + " |"
        )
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


def format_pr_check_markdown(report: Mapping[str, Any]) -> str:
    """Render a ``run_pr_check()`` report dict as a sticky GitHub PR comment."""
    findings = list(report.get("findings") or ())
    active = [f for f in findings if not f.get("suppressed")]
    meta = {
        "run_id": str(report.get("run_id", "")),
        "tool_version": str(report.get("tool_version", "")),
        "head_sha": str(report.get("head_sha", "")),
        "finding_ids": [str(f.get("finding_id", "")) for f in active],
    }
    meta_line = f"<!-- arch-indexer:meta {json.dumps(meta, separators=(',', ':'))} -->"
    header_lines = [_STICKY_MARKER, meta_line]

    base_short = str(report.get("base_sha", ""))[:7] or "base"
    head_short = str(report.get("head_sha", ""))[:7] or "head"
    tool_short = str(report.get("tool_version", ""))[:7] or "unknown"

    blast = report.get("blast_radius") or {}
    entrypoints = list(blast.get("impacted_entrypoints") or ())
    coverage_warnings = [
        d
        for d in (report.get("coverage_diagnostics") or ())
        if isinstance(d, Mapping) and str(d.get("reason", "")) in _COVERAGE_WARNING_REASONS
    ]
    sensitive_areas = [str(a) for a in (report.get("sensitive_areas") or ()) if a]

    if not sensitive_areas and (
        report.get("status") == "no_code_changes"
        or (not active and not entrypoints and not coverage_warnings)
    ):
        return (
            f"{_STICKY_MARKER}\n"
            f"{meta_line}\n"
            f"No new architectural findings or entrypoint impact detected for "
            f"{base_short}..{head_short}."
        )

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
        body_lines.extend(_format_findings_table(in_diff, MAX_IN_DIFF_ROWS))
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
        body_lines.extend(_format_findings_table(untouched, MAX_UNTOUCHED_ROWS))
        if len(untouched) > MAX_UNTOUCHED_ROWS:
            body_lines.append(
                f"\n*Showing {MAX_UNTOUCHED_ROWS} of {len(untouched)} untouched-code findings. "
                "See `pr-check-report.v1.json` artifact for all findings.*"
            )
        body_lines.extend(["", "</details>"])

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
