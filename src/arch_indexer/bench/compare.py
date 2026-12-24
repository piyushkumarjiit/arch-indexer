"""Compare candidate benchmark result JSON against a committed baseline."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arch_indexer.bench.score import format_login_summary

FLOOR_CATEGORIES: frozenset[str] = frozenset({"http_routes", "login"})
RECALL_FLOOR: float = 0.50
_REMOVED_BY_RE = re.compile(r"^(?:PR \d+[a-z]?(?: \([^)]+\))?|post-M2:[a-z0-9_-]+)$")


@dataclass(frozen=True)
class Waiver:
    """A temporary recall-floor waiver for a repo and category."""

    repo: str
    category: str
    reason: str
    removed_by: str


def load_waivers(
    waivers_path: Path,
    *,
    known_repos: set[str] | None = None,
) -> list[Waiver]:
    """Load and validate waivers.toml; raise on bad file, fields, repo, or duplicates."""
    if not waivers_path.is_file():
        raise FileNotFoundError(f"Waivers file not found: {waivers_path}")
    data = tomllib.loads(waivers_path.read_text(encoding="utf-8"))
    raw_waivers = data.get("waivers", [])
    if not isinstance(raw_waivers, list):
        raise ValueError(f"{waivers_path}: 'waivers' must be a list of tables")

    waivers: list[Waiver] = []
    seen: set[tuple[str, str]] = set()
    for idx, row in enumerate(raw_waivers):
        if not isinstance(row, dict):
            raise ValueError(f"{waivers_path}: waivers[{idx}] must be a table")
        fields: dict[str, str] = {}
        for key in ("repo", "category", "reason", "removed_by"):
            val = row.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"{waivers_path}: waivers[{idx}] missing or empty {key!r}")
            fields[key] = val.strip()
        if fields["category"] not in FLOOR_CATEGORIES:
            raise ValueError(
                f"{waivers_path}: waivers[{idx}] invalid category {fields['category']!r}; "
                f"expected one of {sorted(FLOOR_CATEGORIES)}"
            )
        if not _REMOVED_BY_RE.match(fields["removed_by"]):
            raise ValueError(
                f"{waivers_path}: waivers[{idx}] invalid removed_by {fields['removed_by']!r}; "
                "expected 'PR <n>' or 'post-M2:<framework>'"
            )
        if known_repos is not None and fields["repo"] not in known_repos:
            raise ValueError(f"{waivers_path}: waivers[{idx}] unknown repo {fields['repo']!r}")
        pair = (fields["repo"], fields["category"])
        if pair in seen:
            raise ValueError(
                f"{waivers_path}: duplicate waiver for repo={fields['repo']!r}, "
                f"category={fields['category']!r}"
            )
        seen.add(pair)
        waivers.append(Waiver(**fields))
    return waivers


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
    *,
    skip_categories: frozenset[str] = frozenset(),
) -> None:
    c_scores = c.get("scores")
    if isinstance(c_scores, dict):
        for cat, c_cat in c_scores.items():
            if cat in skip_categories:
                continue
            if not isinstance(c_cat, dict) or not _is_number(c_cat.get("recall")):
                continue
            tp = c_cat.get("tp")
            fn = c_cat.get("fn")
            has_expected = (not _is_number(tp) or not _is_number(fn)) or (int(tp) + int(fn) > 0)
            if has_expected and float(c_cat["recall"]) < RECALL_FLOOR:
                pct = float(c_cat["recall"]) * 100.0
                warnings.append(f"{slug}: {cat}.recall {pct:.1f}% <50% floor")
                notes.append(f"WARN: {cat}.recall <50%")
    if c.get("silent_miss") is True:
        warnings.append(f"{slug}: silent_miss=True (<50% http_routes recall with 0 diagnostics)")
        notes.append("WARN: silent_miss")


def _evaluate_floors(
    payload: dict[str, Any],
    waivers_path: Path,
    *,
    known_repos: set[str] | None = None,
) -> tuple[list[str], list[str], dict[str, list[str]]]:
    waivers = load_waivers(waivers_path, known_repos=known_repos)
    waiver_map = {(w.repo, w.category): w for w in waivers}
    failures: list[str] = []
    waived: list[str] = []
    per_repo_notes: dict[str, list[str]] = {}

    repos = payload.get("repos", {})
    if not isinstance(repos, dict):
        return failures, waived, per_repo_notes

    for slug in sorted(repos):
        repo_res = repos[slug]
        if not isinstance(repo_res, dict):
            continue
        scores = repo_res.get("scores")
        if not isinstance(scores, dict):
            continue
        for cat in sorted(FLOOR_CATEGORIES):
            s = scores.get(cat)
            if not isinstance(s, dict) or not _is_number(s.get("recall")):
                continue
            tp = s.get("tp")
            fn = s.get("fn")
            has_required = (not _is_number(tp) or not _is_number(fn)) or (int(tp) + int(fn) > 0)
            w = waiver_map.get((slug, cat))
            if not has_required:
                if w is not None:
                    failures.append(
                        f"{slug}: stale waiver for {cat} "
                        f"(0 required items; remove waiver {w.removed_by})"
                    )
                    per_repo_notes.setdefault(slug, []).append(f"STALE WAIVER: {cat}")
                continue
            recall = float(s["recall"])
            if recall < RECALL_FLOOR:
                if w is not None:
                    waived.append(
                        f"{slug}: {cat}.recall {recall * 100:.1f}% <50% (waived: {w.removed_by})"
                    )
                    per_repo_notes.setdefault(slug, []).append(
                        f"WAIVED: {cat}.recall <50% ({w.removed_by})"
                    )
                else:
                    failures.append(
                        f"{slug}: {cat}.recall {recall * 100:.1f}% <50% floor (no waiver)"
                    )
                    per_repo_notes.setdefault(slug, []).append(f"FLOOR FAIL: {cat}.recall <50%")
            elif w is not None:
                failures.append(
                    f"{slug}: stale waiver for {cat} "
                    f"(recall {recall * 100:.1f}% >= 50%; remove waiver {w.removed_by})"
                )
                per_repo_notes.setdefault(slug, []).append(f"STALE WAIVER: {cat}")

    return failures, waived, per_repo_notes


def check_floors(
    payload: dict[str, Any],
    waivers_path: Path,
    *,
    known_repos: set[str] | None = None,
) -> tuple[bool, str]:
    """Enforce 50% recall floors on http_routes and login using waivers_path."""
    failures, waived, _ = _evaluate_floors(payload, waivers_path, known_repos=known_repos)
    lines: list[str] = []
    login_summary = format_login_summary(payload)
    if login_summary:
        lines.append(login_summary)
    if waived:
        if lines:
            lines.append("")
        lines.append("Waived floors:")
        lines.extend(f"- {w}" for w in waived)
    if failures:
        if lines:
            lines.append("")
        lines.append("Floor failures:")
        lines.extend(f"- {f}" for f in failures)
    if not lines:
        lines.append("All floor checks passed.")
    return len(failures) == 0, "\n".join(lines)


def compare_runs(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    *,
    max_drop_pp: float = 2.0,
    waivers_path: Path | None = None,
    known_repos: set[str] | None = None,
) -> tuple[bool, str]:
    """Compare candidate against baseline; return (passed, markdown_report).

    Ignores cross-host wall-time and RSS deltas. Fails if any repo transitions
    PASS -> FAIL, any negative_control regresses, any category recall/precision
    drops > max_drop_pp, any category FP count increases, or any reach query
    regresses. Emits warnings for <50% recall floors and silent_miss, or
    enforces http_routes/login 50% floors when ``waivers_path`` is provided.
    """
    floor_failures: list[str] = []
    waived_floors: list[str] = []
    floor_notes: dict[str, list[str]] = {}
    if waivers_path is not None:
        floor_failures, waived_floors, floor_notes = _evaluate_floors(
            candidate, waivers_path, known_repos=known_repos
        )
    skip_warning_cats = FLOOR_CATEGORIES if waivers_path is not None else frozenset()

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
            _collect_floor_warnings(slug, c, warnings, notes, skip_categories=skip_warning_cats)
            if slug in floor_notes:
                notes.extend(floor_notes[slug])

        note_str = ", ".join(notes) or "ok"
        lines.append(f"| {slug} | {b_status} | {c_status} | {wall_s} | {rss_s} | {note_str} |")

    passed = len(regressions) == 0 and len(floor_failures) == 0
    login_summary = format_login_summary(candidate)
    if login_summary:
        lines.append("")
        lines.append(login_summary)
    if warnings:
        lines.append("")
        lines.append("Warnings:")
        lines.extend(f"- {w}" for w in warnings)
    if waived_floors:
        lines.append("")
        lines.append("Waived floors:")
        lines.extend(f"- {w}" for w in waived_floors)
    if regressions:
        lines.append("")
        lines.append("Regressions:")
        lines.extend(f"- {r}" for r in regressions)
    if floor_failures:
        lines.append("")
        lines.append("Floor failures:")
        lines.extend(f"- {f}" for f in floor_failures)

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
    parser.add_argument(
        "--waivers",
        type=Path,
        default=None,
        help="Path to waivers.toml for 50% recall floor enforcement",
    )
    args = parser.parse_args(argv)

    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
    passed, report = compare_runs(
        baseline,
        candidate,
        max_drop_pp=args.max_drop_pp,
        waivers_path=args.waivers,
    )
    print(report)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
