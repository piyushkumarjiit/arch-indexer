"""Differential conformance check comparing fast-reader call edges against SCIP."""

from __future__ import annotations

import argparse
import json
import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REEXPORT_FILES = frozenset({"__init__.py", "index.ts", "index.tsx", "index.js", "mod.rs"})
_CONSTRUCTOR_KINDS = frozenset({"class", "struct", "interface", "record"})
_COVERAGE_FLOOR = 0.50


@dataclass(frozen=True)
class _ResolvedEdge:
    call_file: str
    call_line: int
    target_file: str
    target_line: int
    target_name: str
    target_kind: str
    caller_fqname: str
    callee_fqname: str

    @property
    def match_key(self) -> tuple[str, int, str, int]:
        return (self.call_file, self.call_line, self.target_file, self.target_line)


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    resolved = db_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Index database not found: {db_path}")
    return sqlite3.connect(f"file:{resolved}?mode=ro", uri=True)


def _load_index(db_path: Path) -> dict[str, Any]:
    conn = _open_readonly(db_path)
    try:
        files = {
            r[0]: {"path": r[0], "language": r[1], "sha256": r[2], "tier": r[3]}
            for r in conn.execute("SELECT path, language, sha256, tier FROM files")
        }
        symbols = {
            r[0]: {
                "fqname": r[0],
                "name": r[1],
                "kind": r[2],
                "file_path": r[3],
                "start_line": r[4],
            }
            for r in conn.execute("SELECT fqname, name, kind, file_path, start_line FROM symbols")
        }
        edges = [
            {
                "caller_fqname": r[0],
                "callee_fqname": r[1],
                "file_path": r[2],
                "line": int(r[3]),
                "edge_kind": r[4],
            }
            for r in conn.execute(
                "SELECT caller_fqname, callee_fqname, file_path, line, edge_kind "
                "FROM call_edges ORDER BY file_path, line, caller_fqname, callee_fqname, edge_kind"
            )
        ]
        unresolved = {
            (r[0], int(r[1])) for r in conn.execute("SELECT file_path, line FROM unresolved_refs")
        }
    finally:
        conn.close()
    return {"files": files, "symbols": symbols, "edges": edges, "unresolved": unresolved}


def _short_name(fqname: str) -> str:
    tail = fqname.rsplit(".", 1)[-1].rsplit(":", 1)[-1].rsplit("/", 1)[-1]
    return tail.rstrip("().#")


def _is_reexport(path: str) -> bool:
    return Path(path).name in _REEXPORT_FILES


def _classify_wrong(a_edge: _ResolvedEdge, b_edge: _ResolvedEdge) -> str:
    if _is_reexport(a_edge.target_file) or _is_reexport(b_edge.target_file):
        return "wrong_target_reexport"
    if a_edge.target_kind == "method" or b_edge.target_kind == "method":
        return "wrong_target_method_on_value"
    return "wrong_target_same_name"


def _classify_missed(a_edge: _ResolvedEdge, b_unresolved: set[tuple[str, int]]) -> str:
    if (a_edge.call_file, a_edge.call_line) in b_unresolved:
        return "missed_no_target_found"
    if _is_reexport(a_edge.target_file):
        return "missed_reexport"
    if a_edge.target_kind == "method":
        return "missed_method_call_on_value"
    if a_edge.target_kind in _CONSTRUCTOR_KINDS:
        return "missed_constructor_or_class"
    if a_edge.call_file != a_edge.target_file:
        return "missed_cross_file_call"
    return "missed_same_file_call"


def _collect_side_edges(
    data: dict[str, Any],
    covered_files: set[str],
    matching_sha_files: set[str],
    *,
    compiler_only: bool,
    lang_files: set[str],
) -> dict[str, Any]:
    in_repo: list[_ResolvedEdge] = []
    seen_keys: set[tuple[str, int, str, int]] = set()
    outside = 0
    excluded_non_call = 0
    excluded_non_compiler_file = 0
    ambiguous_origin = 0

    for edge in data["edges"]:
        fp = edge["file_path"]
        if fp not in lang_files:
            continue
        if edge["edge_kind"] != "call":
            if compiler_only and fp in covered_files:
                excluded_non_call += 1
            continue
        f_rec = data["files"].get(fp)
        if compiler_only and (f_rec is None or f_rec["tier"] != "scip"):
            excluded_non_compiler_file += 1
            continue
        if fp not in covered_files:
            continue
        sym = data["symbols"].get(edge["callee_fqname"])
        if sym is None or not sym["file_path"]:
            outside += 1
            if compiler_only:
                ambiguous_origin += 1
            continue
        if sym["file_path"] not in matching_sha_files:
            continue
        resolved = _ResolvedEdge(
            call_file=fp,
            call_line=edge["line"],
            target_file=sym["file_path"],
            target_line=int(sym["start_line"]),
            target_name=sym["name"] or _short_name(edge["callee_fqname"]),
            target_kind=sym["kind"] or "",
            caller_fqname=edge["caller_fqname"],
            callee_fqname=edge["callee_fqname"],
        )
        if resolved.match_key not in seen_keys:
            seen_keys.add(resolved.match_key)
            in_repo.append(resolved)

    return {
        "in_repo": in_repo,
        "outside": outside,
        "excluded_non_call": excluded_non_call,
        "excluded_non_compiler_file": excluded_non_compiler_file,
        "ambiguous_origin": ambiguous_origin,
    }


def _score_language(
    lang: str,
    a_data: dict[str, Any],
    b_data: dict[str, Any],
) -> dict[str, Any]:
    a_lang = {p for p, f in a_data["files"].items() if f["language"] == lang}
    b_lang = {p for p, f in b_data["files"].items() if f["language"] == lang}
    all_lang_files = a_lang | b_lang
    covered = {
        p
        for p in a_lang & b_lang
        if a_data["files"][p]["tier"] == "scip"
        and a_data["files"][p]["sha256"] == b_data["files"][p]["sha256"]
    }
    matching_sha_files = {
        p
        for p in a_data["files"].keys() & b_data["files"].keys()
        if a_data["files"][p]["sha256"] == b_data["files"][p]["sha256"]
    }
    total_files = len(all_lang_files)
    file_coverage = (len(covered) / total_files) if total_files else 0.0

    a_side = _collect_side_edges(
        a_data, covered, matching_sha_files, compiler_only=True, lang_files=a_lang
    )
    b_side = _collect_side_edges(
        b_data, covered, matching_sha_files, compiler_only=False, lang_files=b_lang
    )

    a_by_line: dict[tuple[str, int], list[_ResolvedEdge]] = defaultdict(list)
    b_by_line: dict[tuple[str, int], list[_ResolvedEdge]] = defaultdict(list)
    for e in a_side["in_repo"]:
        a_by_line[(e.call_file, e.call_line)].append(e)
    for e in b_side["in_repo"]:
        b_by_line[(e.call_file, e.call_line)].append(e)

    matched = wrong = missed = not_judged = 0
    mismatch_counts: dict[str, int] = defaultdict(int)
    mismatch_examples: dict[str, set[tuple[str, int]]] = defaultdict(set)

    for site in sorted(set(a_by_line) | set(b_by_line)):
        a_edges = a_by_line.get(site, [])
        b_edges = b_by_line.get(site, [])
        a_keys = {e.match_key: e for e in a_edges}
        b_keys = {e.match_key: e for e in b_edges}
        common = set(a_keys) & set(b_keys)
        matched += len(common)

        unmatched_a = [e for k, e in sorted(a_keys.items()) if k not in common]
        unmatched_b = [e for k, e in sorted(b_keys.items()) if k not in common]

        a_by_name: dict[str, list[_ResolvedEdge]] = defaultdict(list)
        for ae in unmatched_a:
            a_by_name[ae.target_name.lower()].append(ae)

        paired_a: set[tuple[str, int, str, int]] = set()
        for be in unmatched_b:
            candidates = [
                ae
                for ae in a_by_name.get(be.target_name.lower(), ())
                if ae.match_key not in paired_a
            ]
            if candidates:
                ae = candidates[0]
                paired_a.add(ae.match_key)
                wrong += 1
                kind = _classify_wrong(ae, be)
                mismatch_counts[kind] += 1
                mismatch_examples[kind].add(site)
            else:
                not_judged += 1

        for ae in unmatched_a:
            missed += 1
            if ae.match_key not in paired_a:
                kind = _classify_missed(ae, b_data["unresolved"])
                mismatch_counts[kind] += 1
                mismatch_examples[kind].add(site)

    judged = matched + wrong
    too_low = file_coverage < _COVERAGE_FLOOR
    precision = None if too_low or judged == 0 else round(matched / judged, 4)
    recall = None if too_low or (matched + missed) == 0 else round(matched / (matched + missed), 4)
    mismatches = [
        {
            "kind": kind,
            "count": count,
            "examples": [f"{f}:{ln}" for f, ln in sorted(mismatch_examples[kind])[:3]],
        }
        for kind, count in sorted(mismatch_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ][:10]

    return {
        "files_total": total_files,
        "files_covered": len(covered),
        "file_coverage": round(file_coverage, 4),
        "coverage_too_low": too_low,
        "precision": precision,
        "recall": recall,
        "matched": matched,
        "judged": judged,
        "wrong": wrong,
        "missed": missed,
        "not_judged": not_judged,
        "outside_repo_compiler": a_side["outside"],
        "outside_repo_fast": b_side["outside"],
        "excluded_non_compiler_file_edges": a_side["excluded_non_compiler_file"],
        "excluded_non_call_edges": a_side["excluded_non_call"],
        "ambiguous_origin_edges": a_side["ambiguous_origin"],
        "mismatches": mismatches,
    }


def compare_indexes(compiler_db: Path, fast_db: Path) -> dict[str, Any]:
    """Compare call edges in a fast-reader index against a SCIP compiler index."""
    a_data = _load_index(compiler_db)
    b_data = _load_index(fast_db)
    langs = sorted(
        {f["language"] for f in a_data["files"].values()}
        | {f["language"] for f in b_data["files"].values()}
    )
    lang_reports = {lang: _score_language(lang, a_data, b_data) for lang in langs}
    origin_notes = [
        "call_edges and references have no tier/origin column; compiler ground truth keeps "
        "only edge_kind='call' in files with tier='scip'.",
    ]
    if any(r["ambiguous_origin_edges"] > 0 for r in lang_reports.values()):
        origin_notes.append(
            "External-target calls in tier='scip' files cannot be told apart from merged "
            "fast-reader references (e.g. TypeScript) and are counted separately."
        )
    return {
        "compiler_index": str(compiler_db),
        "fast_index": str(fast_db),
        "origin_notes": origin_notes,
        "languages": lang_reports,
    }


def format_report(report: dict[str, Any]) -> str:
    """Format conformance report deterministically for terminal output."""
    languages = report["languages"]
    if not languages:
        return "No files found in either index database."
    lines: list[str] = []
    for note in report.get("origin_notes", ()):
        lines.append(f"Note: {note}")
    for lang, stats in sorted(languages.items()):
        cov_pct = stats["file_coverage"] * 100.0
        cov_str = f"{stats['files_covered']}/{stats['files_total']} ({cov_pct:.1f}%)"
        if stats["coverage_too_low"]:
            lines.append(f"{lang}: coverage too low [{cov_str}]")
        else:
            prec = "n/a" if stats["precision"] is None else f"{stats['precision'] * 100:.1f}%"
            rec = "n/a" if stats["recall"] is None else f"{stats['recall'] * 100:.1f}%"
            lines.append(
                f"{lang}: coverage={cov_str} precision={prec} recall={rec} "
                f"matched={stats['matched']} judged={stats['judged']} wrong={stats['wrong']} "
                f"missed={stats['missed']} not_judged={stats['not_judged']} "
                f"outside_repo={stats['outside_repo_compiler']}/{stats['outside_repo_fast']}"
            )
        if (
            stats["excluded_non_compiler_file_edges"]
            or stats["excluded_non_call_edges"]
            or stats["ambiguous_origin_edges"]
        ):
            lines.append(
                "  origin_filter: "
                f"excluded_non_scip_files={stats['excluded_non_compiler_file_edges']} "
                f"excluded_non_call={stats['excluded_non_call_edges']} "
                f"ambiguous_origin={stats['ambiguous_origin_edges']}"
            )
        for m in stats["mismatches"]:
            ex = ", ".join(m["examples"])
            lines.append(f"  mismatch {m['kind']}: {m['count']} ({ex})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for SCIP vs fast-reader call-edge conformance."""
    parser = argparse.ArgumentParser(description="Compare fast-reader call edges against SCIP.")
    parser.add_argument("--compiler-index", required=True, type=Path, help="Compiler index.db")
    parser.add_argument("--fast-index", required=True, type=Path, help="Fast-reader index.db")
    parser.add_argument("--json", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args(argv)
    report = compare_indexes(args.compiler_index, args.fast_index)
    print(format_report(report))
    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
