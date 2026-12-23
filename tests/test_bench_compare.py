"""Tests for hardened benchmark regression guard (compare.py & run.py)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from arch_indexer.bench.compare import compare_runs
from arch_indexer.bench.compare import main as compare_main
from arch_indexer.bench.run import main as run_main


def _reach_payload(passed_ids: set[str], total: int = 5) -> dict:
    results = [
        {"id": f"RC-0{i}", "target_symbol": f"pkg.fn_{i}", "passed": f"RC-0{i}" in passed_ids}
        for i in range(1, total + 1)
    ]
    return {
        "passed": len(passed_ids) == total,
        "queries_total": total,
        "queries_passed": len(passed_ids),
        "results": results,
    }


def test_compare_per_query_reach_drop_flags() -> None:
    """A 4/5 -> 1/5 reach drop must fail even when baseline reach.passed was False."""
    baseline = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "reach": _reach_payload({"RC-01", "RC-02", "RC-03", "RC-04"}),
            }
        }
    }
    candidate = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "reach": _reach_payload({"RC-01"}),
            }
        }
    }
    ok, report = compare_runs(baseline, candidate)
    assert ok is False
    assert "RC-02" in report

    # Even if total count stays 4/5, regressing a previously passing query must fail.
    swapped = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "reach": _reach_payload({"RC-02", "RC-03", "RC-04", "RC-05"}),
            }
        }
    }
    ok_swap, swap_report = compare_runs(baseline, swapped)
    assert ok_swap is False
    assert "RC-01" in swap_report


def test_compare_strict_mode_max_drop_pp_zero(tmp_path: Path) -> None:
    """--max-drop-pp 0.0 strict mode flags any >0pp recall or precision drop."""
    baseline = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "scores": {
                    "http_routes": {"tp": 100, "fp": 0, "fn": 0, "recall": 0.95, "precision": 1.0}
                },
            }
        }
    }
    candidate = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "scores": {
                    "http_routes": {"tp": 99, "fp": 0, "fn": 1, "recall": 0.94, "precision": 1.0}
                },
            }
        }
    }
    ok_default, _ = compare_runs(baseline, candidate)
    assert ok_default is True

    ok_strict, report = compare_runs(baseline, candidate, max_drop_pp=0.0)
    assert ok_strict is False
    assert "dropped 1.00 pp" in report

    base_p = tmp_path / "base.json"
    cand_p = tmp_path / "cand.json"
    base_p.write_text(json.dumps(baseline), encoding="utf-8")
    cand_p.write_text(json.dumps(candidate), encoding="utf-8")
    assert compare_main(["--baseline", str(base_p), "--candidate", str(cand_p)]) == 0
    assert (
        compare_main(
            ["--baseline", str(base_p), "--candidate", str(cand_p), "--max-drop-pp", "0.0"]
        )
        == 1
    )


def test_compare_fp_spike_flags() -> None:
    """FP-count increases must emit delta and fail even when precision is None."""
    baseline = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "scores": {
                    "data_stores": {"tp": 5, "fp": 0, "fn": 0, "recall": 1.0, "precision": None}
                },
            }
        }
    }
    candidate = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "scores": {
                    "data_stores": {"tp": 5, "fp": 4, "fn": 0, "recall": 1.0, "precision": None}
                },
            }
        }
    }
    ok, report = compare_runs(baseline, candidate)
    assert ok is False
    assert "data_stores.fp +4" in report


def test_compare_recall_and_silent_miss_floor_warning() -> None:
    """<50% recall and silent_miss emit warnings without breaking self-compare."""
    payload = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "silent_miss": True,
                "scores": {
                    "http_routes": {"tp": 2, "fp": 0, "fn": 8, "recall": 0.2, "precision": 1.0}
                },
            }
        }
    }
    ok, report = compare_runs(payload, payload)
    assert ok is True
    assert "Warnings:" in report
    assert "http_routes.recall" in report
    assert "<50%" in report
    assert "silent_miss" in report


def test_compare_preserves_failure_reason_with_warnings_and_fp_improvements() -> None:
    """Failing repos keep failure_reason alongside floor warnings and FP decreases."""
    baseline = {
        "repos": {
            "repo-fail": {
                "status": "FAIL",
                "failure_reason": "index error",
                "scores": {
                    "http_routes": {"tp": 1, "fp": 3, "fn": 9, "recall": 0.1, "precision": 0.25}
                },
            }
        }
    }
    candidate = {
        "repos": {
            "repo-fail": {
                "status": "FAIL",
                "failure_reason": "index error",
                "scores": {
                    "http_routes": {"tp": 1, "fp": 1, "fn": 9, "recall": 0.1, "precision": 0.5}
                },
            },
            "repo-new-fail": {
                "status": "FAIL",
                "failure_reason": "cold index timeout",
                "silent_miss": True,
                "scores": {
                    "http_routes": {"tp": 0, "fp": 0, "fn": 5, "recall": 0.0, "precision": 1.0}
                },
            },
        }
    }
    ok, report = compare_runs(baseline, candidate)
    assert ok is True
    assert "index error" in report
    assert "http_routes.fp -2" in report
    assert "cold index timeout" in report
    assert "WARN: silent_miss" in report


def test_run_cli_passes_max_drop_pp(tmp_path: Path) -> None:
    """run.py --compare --max-drop-pp 0.0 forwards strict threshold to compare_runs."""
    base_p = tmp_path / "base.json"
    out_p = tmp_path / "out.json"
    baseline = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "scores": {"http_routes": {"recall": 0.95, "precision": 1.0, "fp": 0}},
            }
        }
    }
    candidate = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "scores": {"http_routes": {"recall": 0.945, "precision": 1.0, "fp": 0}},
            }
        },
        "summary": {"total": 1, "passed": 1, "failed": 0},
    }
    base_p.write_text(json.dumps(baseline), encoding="utf-8")
    with patch("arch_indexer.bench.run.run_benchmark", return_value=candidate):
        rc_default = run_main(["--out", str(out_p), "--compare", str(base_p)])
        rc_strict = run_main(
            ["--out", str(out_p), "--compare", str(base_p), "--max-drop-pp", "0.0"]
        )
    assert rc_default == 0
    assert rc_strict == 1
