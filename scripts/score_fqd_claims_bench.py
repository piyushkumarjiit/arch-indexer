#!/usr/bin/env python3
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic rationale-level scorer for the FQD c373aec claims accuracy benchmark.

The checked-in verdict fixtures are scorer self-tests, not a judge run. M-B4 part 2 is
closed only by scoring a real cross-family, repo-reading judge ``verdicts.jsonl`` over
FQD c373aec with this tool.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from arch_indexer.checks.claims import VALID_VERDICTS  # noqa: E402

DEFAULT_GROUND_TRUTH = _REPO_ROOT / "tests" / "fixtures" / "fqd_claims_bench" / "ground_truth.json"


@dataclass(frozen=True)
class BenchScore:
    """Deterministic accuracy benchmark result for one judge verdicts file."""

    passed: bool
    consensus_recalled: int
    consensus_total: int
    defect_recall: float
    uncited_caught: list[str] = field(default_factory=list)
    bad_citations_caught: int = 0
    bad_citations_total: int = 0
    false_alarms: int = 0
    supported_total: int = 0
    false_alarm_rate: float = 0.0
    must_catch_missing: list[str] = field(default_factory=list)
    missing_keys: list[str] = field(default_factory=list)
    missed_defects: list[str] = field(default_factory=list)
    label_only_misses: list[str] = field(default_factory=list)
    false_alarm_keys: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["defect_recall"] = round(self.defect_recall, 6)
        payload["false_alarm_rate"] = round(self.false_alarm_rate, 6)
        return payload


def load_verdicts_jsonl(path: str | Path) -> dict[str, dict[str, Any]]:
    """Load a ``verdicts.jsonl`` file into a ``key -> row`` mapping."""
    verdict_path = Path(path)
    if not verdict_path.is_file():
        raise FileNotFoundError(f"Verdicts file does not exist: {verdict_path}")

    rows: dict[str, dict[str, Any]] = {}
    for line_no, raw in enumerate(
        verdict_path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{verdict_path}:{line_no}: invalid JSON: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"{verdict_path}:{line_no}: row must be a JSON object")
        key = row.get("key")
        verdict = row.get("verdict")
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"{verdict_path}:{line_no}: missing 'key'")
        if not isinstance(verdict, str) or not verdict.strip():
            raise ValueError(f"{verdict_path}:{line_no}: missing 'verdict'")
        if verdict not in VALID_VERDICTS:
            raise ValueError(
                f"{verdict_path}:{line_no}: invalid verdict {verdict!r}; "
                f"expected one of {sorted(VALID_VERDICTS)}"
            )
        if key in rows:
            raise ValueError(f"{verdict_path}:{line_no}: duplicate key {key!r}")
        rows[key] = row
    return rows


def _rationale_pattern(token: str) -> re.Pattern[str]:
    prefix = r"(?<!\w)" if token[0].isalnum() or token[0] == "_" else ""
    suffix = r"(?!\w)" if token[-1].isalnum() or token[-1] == "_" else ""
    return re.compile(f"{prefix}{re.escape(token)}{suffix}", re.IGNORECASE)


def _matches_rationale(row: dict[str, Any], rationale_any: Sequence[str]) -> bool:
    """Return True when ``row`` states a specific factual rationale matching ``rationale_any``."""
    note = str(row.get("note") or "").strip()
    if not note:
        return False
    return any(_rationale_pattern(kw).search(note) for kw in rationale_any)


def score_verdicts(
    verdicts_path: str | Path,
    ground_truth_path: str | Path = DEFAULT_GROUND_TRUTH,
) -> BenchScore:
    """Score a judge ``verdicts.jsonl`` against the labelled FQD c373aec ground truth."""
    gt = json.loads(Path(ground_truth_path).read_text(encoding="utf-8"))
    rows = load_verdicts_jsonl(verdicts_path)

    thresholds = gt.get("thresholds", {})
    min_defect_count_raw = thresholds.get("min_defect_count")
    min_defect_count = int(min_defect_count_raw) if min_defect_count_raw is not None else None
    min_recall = float(thresholds.get("min_defect_recall", 0.85))
    max_false_alarm = float(thresholds.get("max_false_alarm_rate", 0.05))
    must_catch = list(thresholds.get("must_catch", []))

    consensus_defects = gt.get("consensus_defects", [])
    uncited_defects = gt.get("uncited_defects", [])
    bad_citations = gt.get("bad_citations", [])
    unanimously_supported = gt.get("unanimously_supported", [])

    recalled_keys: set[str] = set()
    missed_defects: list[str] = []
    label_only_misses: list[str] = []

    for item in consensus_defects:
        key = item["key"]
        expected = set(item["expected_verdicts"])
        rationale_any = item["rationale_any"]
        row = rows.get(key)
        if row is None or row.get("verdict") not in expected:
            missed_defects.append(key)
            continue
        if _matches_rationale(row, rationale_any):
            recalled_keys.add(key)
        else:
            missed_defects.append(key)
            label_only_misses.append(key)

    uncited_caught: list[str] = []
    for item in uncited_defects:
        key = item["key"]
        expected = set(item["expected_verdicts"])
        rationale_any = item["rationale_any"]
        row = rows.get(key)
        if (
            row is not None
            and row.get("verdict") in expected
            and _matches_rationale(row, rationale_any)
        ):
            recalled_keys.add(key)
            uncited_caught.append(key)

    bad_caught = sum(
        1 for key in bad_citations if (rows.get(key) or {}).get("verdict") == "bad-citation"
    )

    false_alarm_keys = [
        key
        for key in unanimously_supported
        if key in rows and rows[key].get("verdict") != "supported"
    ]

    consensus_total = len(consensus_defects)
    consensus_recalled = len(recalled_keys & {item["key"] for item in consensus_defects})
    defect_recall = consensus_recalled / consensus_total if consensus_total else 0.0
    supported_total = len(unanimously_supported)
    false_alarm_rate = len(false_alarm_keys) / supported_total if supported_total else 0.0
    must_catch_missing = [key for key in must_catch if key not in recalled_keys]
    expected_keys = (
        {item["key"] for item in consensus_defects}
        | {item["key"] for item in uncited_defects}
        | set(bad_citations)
        | set(unanimously_supported)
    )
    missing_keys = sorted(expected_keys - rows.keys())

    reasons: list[str] = []
    if min_defect_count is not None:
        if consensus_recalled < min_defect_count:
            reasons.append(
                f"defect recall {consensus_recalled}/{consensus_total} "
                f"({defect_recall:.1%}) < {min_defect_count}/{consensus_total}"
            )
    elif defect_recall < min_recall:
        reasons.append(
            f"defect recall {consensus_recalled}/{consensus_total} "
            f"({defect_recall:.1%}) < {min_recall:.1%}"
        )
    if false_alarm_rate > max_false_alarm:
        reasons.append(
            f"false-alarm rate {len(false_alarm_keys)}/{supported_total} "
            f"({false_alarm_rate:.1%}) > {max_false_alarm:.1%}"
        )
    if must_catch_missing:
        reasons.append(f"missed required defects: {', '.join(must_catch_missing)}")
    if missing_keys:
        reasons.append(
            f"missing verdict rows for {len(missing_keys)} ground-truth keys: "
            f"{', '.join(missing_keys)}"
        )

    return BenchScore(
        passed=not reasons,
        consensus_recalled=consensus_recalled,
        consensus_total=consensus_total,
        defect_recall=defect_recall,
        uncited_caught=uncited_caught,
        bad_citations_caught=bad_caught,
        bad_citations_total=len(bad_citations),
        false_alarms=len(false_alarm_keys),
        supported_total=supported_total,
        false_alarm_rate=false_alarm_rate,
        must_catch_missing=must_catch_missing,
        missing_keys=missing_keys,
        missed_defects=missed_defects,
        label_only_misses=label_only_misses,
        false_alarm_keys=false_alarm_keys,
        reasons=reasons,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score a judge verdicts.jsonl against the FQD c373aec accuracy benchmark."
    )
    parser.add_argument("--verdicts", required=True, help="Path to judge verdicts.jsonl")
    parser.add_argument(
        "--ground-truth",
        default=str(DEFAULT_GROUND_TRUTH),
        help="Path to ground_truth.json",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)

    try:
        result = score_verdicts(args.verdicts, args.ground_truth)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1

    if args.json:
        sys.stdout.write(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n")
    else:
        status = "PASS" if result.passed else "FAIL"
        sys.stdout.write(
            f"fqd-claims-bench: {status} "
            f"recall={result.consensus_recalled}/{result.consensus_total} "
            f"({result.defect_recall:.1%}), "
            f"false_alarms={result.false_alarms}/{result.supported_total} "
            f"({result.false_alarm_rate:.1%}), "
            f"uncited={result.uncited_caught}, "
            f"bad_citations={result.bad_citations_caught}/{result.bad_citations_total}\n"
        )
        for reason in result.reasons:
            sys.stdout.write(f"  reason: {reason}\n")

    return 0 if result.passed else 3


if __name__ == "__main__":
    raise SystemExit(main())
