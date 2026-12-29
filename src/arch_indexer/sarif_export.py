# SPDX-License-Identifier: FSL-1.1-ALv2
"""Shared deterministic SARIF 2.1.0 emitter for check-arch, pr-check, and dataflow."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from arch_indexer.core.version import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
ARCH_INDEXER_INFORMATION_URI = "https://github.com/piyushkumarjiit/arch-indexer"

_BASE_RULES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "FORBIDDEN_DEPENDENCY": (
        "Forbidden architectural dependency rule violated",
        "error",
        ("architecture", "dependency"),
    ),
    "DEPENDENCY_CYCLE": (
        "Module dependency cycle detected",
        "warning",
        ("architecture", "maintainability"),
    ),
    "DEAD_MODULE": (
        "Module unreachable from any entrypoint",
        "warning",
        ("architecture", "dead-code"),
    ),
    "ORPHAN_ENTRYPOINT": (
        "Orphan entrypoint with no incoming or outgoing edges",
        "note",
        ("architecture", "entrypoint"),
    ),
    "POTENTIAL_SECRET": ("Potential hardcoded secret detected", "error", ("security", "secrets")),
    "UNPROTECTED_MUTATING_ROUTE": (
        "Mutating HTTP route without authentication middleware",
        "error",
        ("security", "auth"),
    ),
    "DEAD_FE_ROUTE": (
        "Frontend API call without a matching backend route",
        "warning",
        ("architecture", "api"),
    ),
    "UNWIRED_HANDLER": (
        "Backend route handler with no detected callers",
        "note",
        ("architecture", "api"),
    ),
}
_RULE_SPECS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    **_BASE_RULES,
    **{
        f"NEW_{rid}": (f"New: {desc[0].lower()}{desc[1:]}", lvl, tags)
        for rid, (desc, lvl, tags) in _BASE_RULES.items()
    },
    "ROUTE_LOST_AUTH": (
        "HTTP route lost authentication guard",
        "error",
        ("security", "auth"),
    ),
    "NEW_OPEN_ROUTE": (
        "New HTTP route without authentication guard",
        "warning",
        ("security", "auth"),
    ),
    "ROUTE_AUTH_UNPROVEN": (
        "HTTP route login check could not be proven on head",
        "note",
        ("security", "auth"),
    ),
    "NEW_DATA_STORE": (
        "New data store boundary introduced",
        "note",
        ("architecture", "boundary"),
    ),
    "NEW_EXTERNAL_CALL": (
        "New external service boundary introduced",
        "note",
        ("architecture", "boundary"),
    ),
}
_SEVERITY_TO_LEVEL: dict[str, str] = {
    "high": "error",
    "error": "error",
    "medium": "warning",
    "warning": "warning",
    "low": "note",
    "note": "note",
}


def normalize_sarif_uri(raw_path: str | None) -> str:
    """Return a strictly relative POSIX URI with no leading slash or ``..`` traversal."""
    if not raw_path:
        return "."
    cleaned = str(raw_path).replace("\\", "/").lstrip("/")
    segments: list[str] = []
    for seg in cleaned.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg)
    return "/".join(segments) if segments else "."


def _clamp_line(line: Any) -> int:
    try:
        return max(1, int(line if line is not None else 1))
    except (TypeError, ValueError):
        return 1


def _make_physical_location(
    file_path: str | None, line: Any, col: Any = 0
) -> tuple[dict[str, Any], str, int]:
    uri = normalize_sarif_uri(file_path)
    start_line = _clamp_line(line)
    region: dict[str, Any] = {"startLine": start_line}
    try:
        col_val = int(col or 0)
    except (TypeError, ValueError):
        col_val = 0
    if col_val > 0:
        region["startColumn"] = col_val
    return (
        {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}},
        uri,
        start_line,
    )


def _fingerprint_sha256(rule_id: str, uri: str, start_line: int, key: str) -> str:
    return hashlib.sha256(f"{rule_id}|{uri}|{start_line}|{key}".encode()).hexdigest()


def _make_result(
    *,
    rule_id: str,
    level: str,
    message: str,
    file_path: str | None,
    line: Any,
    fingerprint_key: str,
    extra_fingerprints: Mapping[str, str] | None = None,
    properties: Mapping[str, Any] | None = None,
    code_flows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    location, uri, start_line = _make_physical_location(file_path, line)
    fingerprints = {
        "primaryLocationLineHash": _fingerprint_sha256(rule_id, uri, start_line, fingerprint_key)
    }
    if extra_fingerprints:
        fingerprints.update(extra_fingerprints)
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [location],
        "partialFingerprints": fingerprints,
    }
    if properties:
        result["properties"] = dict(properties)
    if code_flows:
        result["codeFlows"] = code_flows
    return result


def _result_sort_key(result: Mapping[str, Any]) -> tuple[str, str, int, str, str]:
    loc = (result.get("locations") or [{}])[0].get("physicalLocation", {})
    uri = str(loc.get("artifactLocation", {}).get("uri") or "")
    line = int(loc.get("region", {}).get("startLine") or 1)
    fp = str(result.get("partialFingerprints", {}).get("primaryLocationLineHash") or "")
    msg = str(result.get("message", {}).get("text") or "")
    return (str(result.get("ruleId") or ""), uri, line, msg, fp)


def _build_sarif_document(
    results: Sequence[dict[str, Any]],
    *,
    dynamic_rules: Mapping[str, tuple[str, str, tuple[str, ...]]] | None = None,
    notifications: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    dyn = dynamic_rules or {}
    sorted_results = sorted(results, key=_result_sort_key)
    rules = []
    for rid in sorted({str(r["ruleId"]) for r in sorted_results}):
        desc, level, tags = _RULE_SPECS.get(
            rid, dyn.get(rid, (f"Arch-indexer rule {rid}", "warning", ("architecture",)))
        )
        rules.append(
            {
                "id": rid,
                "shortDescription": {"text": desc},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": list(tags)},
            }
        )
    run_obj: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "arch-indexer",
                "version": __version__,
                "informationUri": ARCH_INDEXER_INFORMATION_URI,
                "rules": rules,
            }
        },
        "results": sorted_results,
    }
    if notifications:
        run_obj["invocations"] = [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": list(notifications),
            }
        ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run_obj],
    }


def render_sarif_json(document: Mapping[str, Any]) -> str:
    """Serialize a SARIF 2.1.0 document deterministically."""
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _cycle_first_evidence(cyc: Mapping[str, Any]) -> tuple[str, int]:
    for hop in cyc.get("edges", ()):
        for ev in hop.get("evidence", ()):
            if isinstance(ev, Mapping) and ev.get("file"):
                return str(ev["file"]), _clamp_line(ev.get("line"))
    return ".", 1


def arch_report_to_sarif(report: Any) -> dict[str, Any]:
    """Convert an ``ArchCheckReport`` into a SARIF 2.1.0 document."""
    results: list[dict[str, Any]] = []
    for viol in report.rule_violations:
        rname, src, dst, kind = (
            str(viol.get("rule") or ""),
            str(viol.get("source_node") or ""),
            str(viol.get("target_node") or ""),
            str(viol.get("edge_kind") or ""),
        )
        results.append(
            _make_result(
                rule_id="FORBIDDEN_DEPENDENCY",
                level="error",
                message=f"Forbidden dependency '{rname}' violated by {src} -> {dst} ({kind})",
                file_path=viol.get("file"),
                line=viol.get("line"),
                fingerprint_key=f"{rname}|{src}|{dst}|{kind}",
            )
        )
    for cyc in report.cycles:
        chain = " -> ".join(str(m) for m in cyc.get("cycle", ()))
        ev_file, ev_line = _cycle_first_evidence(cyc)
        results.append(
            _make_result(
                rule_id="DEPENDENCY_CYCLE",
                level="warning",
                message=f"Circular dependency detected: {chain}",
                file_path=ev_file,
                line=ev_line,
                fingerprint_key=chain,
            )
        )
    for mod in report.dead_modules:
        mid, mpath, lang = (
            str(mod.get("module_id") or ""),
            str(mod.get("path") or "."),
            str(mod.get("language") or "unknown"),
        )
        results.append(
            _make_result(
                rule_id="DEAD_MODULE",
                level="warning",
                message=f"Dead/unreachable module {mid} ({mpath}, {lang})",
                file_path=mpath,
                line=1,
                fingerprint_key=mid,
            )
        )
    for ep in report.orphan_entrypoints:
        nid = str(ep.get("node_id") or "")
        results.append(
            _make_result(
                rule_id="ORPHAN_ENTRYPOINT",
                level="note",
                message=f"Orphan entrypoint {nid} (no incoming or outgoing edges)",
                file_path=ep.get("file"),
                line=ep.get("line"),
                fingerprint_key=nid,
            )
        )
    notifications: list[dict[str, Any]] = []
    if report.ai_audit is not None:
        for item in report.ai_audit.get("unread_files", ()):
            uri = normalize_sarif_uri(item.get("file"))
            check = str(item.get("check") or "index")
            reason = str(item.get("reason") or "unreadable")
            phys: dict[str, Any] = {"artifactLocation": {"uri": uri}}
            if item.get("line") is not None:
                phys["region"] = {"startLine": _clamp_line(item.get("line"))}
            notifications.append(
                {
                    "descriptor": {"id": f"UNREAD_FILE/{reason}"},
                    "level": "warning",
                    "message": {"text": f"{uri} ({check}: {reason})"},
                    "locations": [{"physicalLocation": phys}],
                }
            )
        for secret in report.ai_audit.get("potential_secrets", ()):
            kind = str(secret.get("kind") or "unknown")
            uri = normalize_sarif_uri(secret.get("file"))
            line = _clamp_line(secret.get("line"))
            results.append(
                _make_result(
                    rule_id="POTENTIAL_SECRET",
                    level="error",
                    message=f"Potential {kind} secret detected in {uri}:{line}",
                    file_path=uri,
                    line=line,
                    fingerprint_key=f"{kind}|{uri}|{line}",
                )
            )
        for key, rid, lvl, label in (
            (
                "unprotected_mutating_routes",
                "UNPROTECTED_MUTATING_ROUTE",
                "error",
                "Unprotected mutating route",
            ),
            ("dead_fe_routes", "DEAD_FE_ROUTE", "warning", "Dead frontend route"),
            ("unwired_handlers", "UNWIRED_HANDLER", "note", "Unwired backend handler"),
        ):
            for item in report.ai_audit.get(key, ()):
                method, path, sym = (
                    str(item.get("method") or ""),
                    str(item.get("route") or ""),
                    str(item.get("symbol_fqname") or ""),
                )
                sym_note = f" [{sym}]" if sym else ""
                results.append(
                    _make_result(
                        rule_id=rid,
                        level=lvl,
                        message=f"{label}: {method} {path}{sym_note}",
                        file_path=item.get("file"),
                        line=item.get("line"),
                        fingerprint_key=f"{method}|{path}|{sym}",
                    )
                )
    return _build_sarif_document(results, notifications=notifications)


def format_arch_report_sarif(report: Any) -> str:
    """Render an ``ArchCheckReport`` as a deterministic SARIF 2.1.0 JSON string."""
    return render_sarif_json(arch_report_to_sarif(report))


def pr_check_to_sarif(report: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a ``pr-check`` report dictionary into a SARIF 2.1.0 document."""
    results: list[dict[str, Any]] = []
    for finding in report.get("findings", ()):
        if finding.get("suppressed"):
            continue
        category = str(finding.get("category") or "NEW_FORBIDDEN_DEPENDENCY")
        level = _SEVERITY_TO_LEVEL.get(str(finding.get("severity") or "medium").lower(), "warning")
        finding_id = str(finding.get("finding_id") or "")
        uri = normalize_sarif_uri(finding.get("file"))
        line = _clamp_line(finding.get("line"))
        if category == "NEW_POTENTIAL_SECRET":
            kind = str((finding.get("details") or {}).get("kind") or "unknown")
            message = f"Potential {kind} secret detected in {uri}:{line}"
        else:
            message = str(finding.get("message") or category)
        results.append(
            _make_result(
                rule_id=category,
                level=level,
                message=message,
                file_path=uri,
                line=line,
                fingerprint_key=finding_id or category,
                extra_fingerprints={"archIndexerFindingId": finding_id} if finding_id else None,
                properties={"in_diff": bool(finding.get("in_diff", False))},
            )
        )
    return _build_sarif_document(results)


def format_pr_check_sarif(report: Mapping[str, Any]) -> str:
    """Render a ``pr-check`` report dictionary as a deterministic SARIF 2.1.0 JSON string."""
    return render_sarif_json(pr_check_to_sarif(report))


def _parse_path_steps(row: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw_path = row.get("path_json")
    if isinstance(raw_path, str):
        try:
            parsed = json.loads(raw_path)
            return [s for s in parsed if isinstance(s, Mapping)] if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            return []
    if isinstance(raw_path, Sequence) and not isinstance(raw_path, (bytes, bytearray)):
        return [dict(s) for s in raw_path if isinstance(s, Mapping)]
    return []


def _build_dataflow_code_flows(
    row: Mapping[str, Any], steps: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    thread_locations: list[dict[str, Any]] = []
    items = steps or (
        {
            "file": row.get("source_file"),
            "line": row.get("source_line"),
            "note": row.get("source_fqname") or row.get("entry_id") or "",
        },
        {
            "file": row.get("sink_file"),
            "line": row.get("sink_line"),
            "note": row.get("sink_fqname") or row.get("sink_boundary_id") or "",
        },
    )
    for step in items:
        loc, _, _ = _make_physical_location(
            step.get("file"), step.get("line"), step.get("col") or 0
        )
        note = str(step.get("note") or step.get("fqname") or "").strip()
        if note:
            loc["message"] = {"text": note}
        if not steps and thread_locations and thread_locations[-1]["location"] == loc:
            continue
        thread_locations.append({"location": loc})
    return [{"threadFlows": [{"locations": thread_locations}]}]


def dataflow_rows_to_sarif(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Convert ``dataflow_edges`` rows into a SARIF 2.1.0 document with ``codeFlows``."""
    results: list[dict[str, Any]] = []
    rule_boundaries: dict[str, set[str]] = {}
    for row in rows:
        sink_boundary = str(row.get("sink_boundary_id") or "unknown")
        rule_id = str(row.get("rule_id") or "").strip() or f"arch-dataflow.{sink_boundary}"
        rule_boundaries.setdefault(rule_id, set()).add(sink_boundary)
        entry_id = str(row.get("entry_id") or "")
        src_fq = str(row.get("source_fqname") or entry_id)
        sink_fq = str(row.get("sink_fqname") or sink_boundary)
        sarif_fp = str(row.get("sarif_fingerprint") or "").strip()
        sink_file = row.get("sink_file")
        if sink_file:
            file_path, line = sink_file, row.get("sink_line")
        else:
            file_path, line = row.get("source_file"), row.get("source_line")
        results.append(
            _make_result(
                rule_id=rule_id,
                level="warning",
                message=f"Taint flow from {src_fq} to {sink_fq} ({sink_boundary})",
                file_path=file_path,
                line=line,
                fingerprint_key=f"{entry_id}|{sink_boundary}|{row.get('id') or ''}",
                extra_fingerprints={"archIndexerDataflowFingerprint": sarif_fp}
                if sarif_fp
                else None,
                properties={"entry_id": entry_id, "sink_boundary_id": sink_boundary},
                code_flows=_build_dataflow_code_flows(row, _parse_path_steps(row)),
            )
        )
    dynamic_rules: dict[str, tuple[str, str, tuple[str, ...]]] = {}
    for rid, boundaries in rule_boundaries.items():
        sorted_b = sorted(boundaries)
        if len(sorted_b) == 1:
            desc = f"Taint dataflow path from entrypoint to {sorted_b[0]}"
        else:
            desc = f"Taint dataflow path from entrypoint to sink boundaries ({', '.join(sorted_b)})"
        dynamic_rules[rid] = (desc, "warning", ("security", "dataflow"))
    return _build_sarif_document(results, dynamic_rules=dynamic_rules)


def format_dataflow_sarif(rows: Sequence[Mapping[str, Any]]) -> str:
    """Render ``dataflow_edges`` rows as a deterministic SARIF 2.1.0 JSON string."""
    return render_sarif_json(dataflow_rows_to_sarif(rows))
