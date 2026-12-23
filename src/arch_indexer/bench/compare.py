"""Compare candidate benchmark result JSON against a committed baseline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _metric_drop_pp(base_val: float, cand_val: float) -> float:
    """Return drop in percentage points for scores on the 0-1 fraction scale."""
    return (base_val - cand_val) * 100.0


def _check_reach_regressions(
    slug: str,
    b_reach: Any,
    c_reach: Any,
    regressions: list[str],
    notes: list[str],
) -> None:
    if not isinstance(b_reach, dict):
        return
    if b_reach.get("passed") is True and (
        not isinstance(c_reach, dict) or c_reach.get("passed") is not True
    ):
        regressions.append(f"{slug}: reach chain regression")
        notes.append("REGRESSION: reach")

    b_results = b_reach.get("results")
    c_results = c_reach.get("results") if isinstance(c_reach, dict) else None
    if isinstance(b_results, list) and b_results:
        c_by_id: dict[str, bool] = {}
        if isinstance(c_results, list):
            for q in c_results:
                if isinstance(q, dict):
                    qid = str(q.get("id") or q.get("target_symbol") or "")
                    if qid:
                        c_by_id[qid] = q.get("passed") is True
        for q in b_results:
            if isinstance(q, dict) and q.get("passed") is True:
                qid = str(q.get("id") or q.get("target_symbol") or "")
                if qid and c_by_id.get(qid) is not True:
                    regressions.append(f"{slug}: reach query {qid} regressed (PASS -> FAIL)")
                    notes.append(f"reach:{qid} FAIL")
        return

    b_qp = b_reach.get("queries_passed")
    c_qp = c_reach.get("queries_passed") if isinstance(c_reach, dict) else None
    if _is_number(b_qp) and _is_number(c_qp) and int(c_qp) < int(b_qp):
        regressions.append(f"{slug}: reach queries_passed dropped ({int(b_qp)} -> {int(c_qp)})")
        notes.append(f"reach {int(b_qp)}->{int(c_qp)}")


def _check_score_regressions(
    slug: str,
    b_scores: Any,
    c_scores: Any,
    max_drop_pp: float,
    regressions: list[str],
    notes: list[str],
) -> None:
    if not isinstance(b_scores, dict):
        return
    c_scores_dict = c_scores if isinstance(c_scores, dict) else {}
    for cat, b_cat in b_scores.items():
        if not isinstance(b_cat, dict):
            continue
        c_cat = c_scores_dict.get(cat, {})
        c_cat_dict = c_cat if isinstance(c_cat, dict) else {}
        for metric in ("recall", "precision"):
            bv = b_cat.get(metric)
            cv = c_cat_dict.get(metric)
            if _is_number(bv):
                if not _is_number(cv):
                    # 0 adjudicated findings in baseline (vacuous 1.0) -> None with
                    # unadjudicated findings is not a regression.
                    if (
                        cat == "audit_hygiene"
                        and b_cat.get("tp") == 0
                        and b_cat.get("fp") == 0
                        and _is_number(c_cat_dict.get("unadjudicated_count"))
                        and float(c_cat_dict["unadjudicated_count"]) > 0
                    ):
                        continue
                    regressions.append(f"{slug}: {cat}.{metric} missing in candidate")
                    notes.append(f"{cat}.{metric} missing")
                else:
                    drop = _metric_drop_pp(float(bv), float(cv))
                    if drop > max_drop_pp:
                        regressions.append(f"{slug}: {cat}.{metric} dropped {drop:.2f} pp")
                        notes.append(f"{cat}.{metric} -{drop:.1f}pp")

        b_fp = b_cat.get("fp")
        c_fp = c_cat_dict.get("fp")
        if _is_number(b_fp) and _is_number(c_fp):
            fp_delta = int(c_fp) - int(b_fp)
            if fp_delta > 0:
                regressions.append(f"{slug}: {cat}.fp +{fp_delta} ({int(b_fp)} -> {int(c_fp)})")
                notes.append(f"{cat}.fp +{fp_delta}")
            elif fp_delta < 0:
                notes.append(f"{cat}.fp {fp_delta}")


def _collect_floor_warnings(
    slug: str,
    c: dict[str, Any],
    warnings: list[str],
    notes: list[str],
) -> None:
    c_scores = c.get("scores")
    if isinstance(c_scores, dict):
        for cat, c_cat in c_scores.items():
            if not isinstance(c_cat, dict) or not _is_number(c_cat.get("recall")):
                continue
            tp = c_cat.get("tp")
            fn = c_cat.get("fn")
            has_expected = (not _is_number(tp) or not _is_number(fn)) or (int(tp) + int(fn) > 0)
            if has_expected and float(c_cat["recall"]) < 0.50:
                pct = float(c_cat["recall"]) * 100.0
                warnings.append(f"{slug}: {cat}.recall {pct:.1f}% <50% floor")
                notes.append(f"WARN: {cat}.recall <50%")
    if c.get("silent_miss") is True:
        warnings.append(f"{slug}: silent_miss=True (<50% http_routes recall with 0 diagnostics)")
        notes.append("WARN: silent_miss")


def compare_runs(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    *,
    max_drop_pp: float = 2.0,
) -> tuple[bool, str]:
    """Compare candidate against baseline; return (passed, markdown_report).

    Ignores cross-host wall-time and RSS deltas. Fails if any repo transitions
    PASS -> FAIL, any negative_control regresses, any category recall/precision
    drops > max_drop_pp, any category FP count increases, or any reach query
    regresses. Emits warnings for <50% recall floors and silent_miss.
    """
    base_repos: dict[str, Any] = baseline.get("repos", {})
    cand_repos: dict[str, Any] = candidate.get("repos", {})
    all_slugs = sorted(set(base_repos) | set(cand_repos))

    lines = [
        "| Repo | Baseline | Candidate | Wall (s) | RSS (MB) | Notes |",
        "|---|---|---|---:|---:|---|",
    ]
    regressions: list[str] = []
    warnings: list[str] = []

    for slug in all_slugs:
        b = base_repos.get(slug)
        c = cand_repos.get(slug)
        b_status = b.get("status", "N/A") if b else "NEW"
        c_status = c.get("status", "N/A") if c else "MISSING"

        cold = (c or {}).get("cold_index", {})
        wall = cold.get("wall_time_sec")
        rss = cold.get("peak_rss_mb")
        wall_s = f"{wall:.2f}" if isinstance(wall, (int, float)) else "-"
        rss_s = f"{rss:.1f}" if isinstance(rss, (int, float)) else "-"

        notes: list[str] = []
        if b_status == "PASS" and c_status != "PASS":
            msg = f"{slug}: PASS -> {c_status}"
            regressions.append(msg)
            notes.append("REGRESSION: status")
        elif c and c_status != "PASS":
            reason = str(c.get("failure_reason") or "")
            if reason:
                notes.append(reason)

        if b and c:
            b_neg = b.get("negative_controls", {})
            c_neg = c.get("negative_controls", {})
            if b_neg.get("failed", 0) < c_neg.get("failed", 0):
                regressions.append(f"{slug}: negative_control regression")
                notes.append("REGRESSION: neg_ctrl")

            _check_reach_regressions(
                slug, b.get("reach", {}), c.get("reach", {}), regressions, notes
            )
            _check_score_regressions(
                slug, b.get("scores", {}), c.get("scores", {}), max_drop_pp, regressions, notes
            )

        if c:
            _collect_floor_warnings(slug, c, warnings, notes)

        note_str = ", ".join(notes) or "ok"
        lines.append(f"| {slug} | {b_status} | {c_status} | {wall_s} | {rss_s} | {note_str} |")

    passed = len(regressions) == 0
    if warnings:
        lines.append("")
        lines.append("Warnings:")
        lines.extend(f"- {w}" for w in warnings)
    if regressions:
        lines.append("")
        lines.append("Regressions:")
        lines.extend(f"- {r}" for r in regressions)

    return passed, "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare benchmark JSON against baseline.")
    parser.add_argument("--baseline", required=True, type=Path, help="Baseline JSON path")
    parser.add_argument("--candidate", required=True, type=Path, help="Candidate JSON path")
    parser.add_argument(
        "--max-drop-pp",
        type=float,
        default=2.0,
        help="Max allowed recall/precision drop in percentage points (0.0 for strict mode)",
    )
    args = parser.parse_args(argv)

    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
    passed, report = compare_runs(baseline, candidate, max_drop_pp=args.max_drop_pp)
    print(report)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
