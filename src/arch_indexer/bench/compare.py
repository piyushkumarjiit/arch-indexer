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


def compare_runs(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    *,
    max_drop_pp: float = 2.0,
) -> tuple[bool, str]:
    """Compare candidate against baseline; return (passed, markdown_report).

    Ignores cross-host wall-time and RSS deltas. Fails if any repo transitions
    PASS -> FAIL, any negative_control regresses, any category recall/precision
    drops > max_drop_pp, or any reach chain regresses.
    """
    base_repos: dict[str, Any] = baseline.get("repos", {})
    cand_repos: dict[str, Any] = candidate.get("repos", {})
    all_slugs = sorted(set(base_repos) | set(cand_repos))

    lines = [
        "| Repo | Baseline | Candidate | Wall (s) | RSS (MB) | Notes |",
        "|---|---|---|---:|---:|---|",
    ]
    regressions: list[str] = []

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

        if b and c:
            b_neg = b.get("negative_controls", {})
            c_neg = c.get("negative_controls", {})
            if b_neg.get("failed", 0) < c_neg.get("failed", 0):
                regressions.append(f"{slug}: negative_control regression")
                notes.append("REGRESSION: neg_ctrl")

            b_reach = b.get("reach", {})
            c_reach = c.get("reach", {})
            if (
                isinstance(b_reach, dict)
                and b_reach.get("passed") is True
                and (not isinstance(c_reach, dict) or c_reach.get("passed") is not True)
            ):
                regressions.append(f"{slug}: reach chain regression")
                notes.append("REGRESSION: reach")

            b_scores = b.get("scores", {})
            c_scores = c.get("scores", {})
            if isinstance(b_scores, dict):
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
                                    regressions.append(
                                        f"{slug}: {cat}.{metric} dropped {drop:.2f} pp"
                                    )
                                    notes.append(f"{cat}.{metric} -{drop:.1f}pp")

        if not notes and c and c_status != "PASS":
            notes.append(str(c.get("failure_reason", "")))

        note_str = ", ".join(notes) or "ok"
        lines.append(f"| {slug} | {b_status} | {c_status} | {wall_s} | {rss_s} | {note_str} |")

    passed = len(regressions) == 0
    if regressions:
        lines.append("")
        lines.append("Regressions:")
        lines.extend(f"- {r}" for r in regressions)

    return passed, "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare benchmark JSON against baseline.")
    parser.add_argument("--baseline", required=True, type=Path, help="Baseline JSON path")
    parser.add_argument("--candidate", required=True, type=Path, help="Candidate JSON path")
    args = parser.parse_args(argv)

    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
    passed, report = compare_runs(baseline, candidate)
    print(report)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
