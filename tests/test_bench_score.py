"""Unit tests for B-0a scorer fairness, :* fix, totals, and new tracks."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.bench.fetch import VALID_TRACKS
from arch_indexer.bench.run import run_benchmark
from arch_indexer.bench.score import (
    _canonical_candidates,
    compute_totals,
    format_totals_summary,
    score_repo,
)
from arch_indexer.core.store import IndexStore


def _seed_http_db(db_path: Path, routes: list[tuple[str, str, str]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with IndexStore(db_path) as store:
        store.insert_files(
            [
                {
                    "path": "src/routes.ts",
                    "language": "typescript",
                    "sha256": "abc",
                    "line_count": 30,
                    "module": "src.routes",
                    "tier": "tree-sitter",
                    "unit_id": "u1",
                    "ecosystem": "npm",
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": sym,
                    "method": method,
                    "route_or_trigger": path,
                    "file_path": "src/routes.ts",
                    "line": idx + 1,
                    "symbol_fqname": sym,
                }
                for idx, (method, path, sym) in enumerate(routes)
            ]
        )


def test_method_path_only_and_handler_accuracy_floorplan_get(tmp_path: Path) -> None:
    """Floorplan-style 'GET' handler name fails strict match but passes method_path_only."""
    db_path = tmp_path / "index.db"
    _seed_http_db(
        db_path, [("GET", "/api/users", "GET"), ("POST", "/api/items", "src.routes.createItem")]
    )
    key_data = {
        "http_routes": [
            {"id": "RT-1", "method": "GET", "path": "/api/users", "handler_symbol": "getUsers"},
            {"id": "RT-2", "method": "POST", "path": "/api/items", "handler_symbol": "createItem"},
        ]
    }
    res = score_repo(key_data, graph={"files": [], "nodes": [], "edges": []}, db_path=db_path)
    strict = res["scores"]["http_routes"]
    mp = res["scores"]["http_routes_method_path_only"]
    assert (strict["tp"], strict["fp"], strict["fn"], strict["recall"]) == (1, 1, 1, 0.5)
    assert (mp["tp"], mp["fp"], mp["fn"], mp["recall"], mp["precision"]) == (2, 0, 0, 1.0, 1.0)
    assert res["handler_accuracy"] == 0.5


def test_handler_accuracy_prefers_matching_handler_regardless_of_order(tmp_path: Path) -> None:
    """Matching handler is preferred over non-matching duplicate routes in any order."""
    key_data = {
        "http_routes": [
            {"id": "RT-1", "method": "GET", "path": "/api/users", "handler_symbol": "getUsers"},
            {"id": "RT-2", "method": "ANY", "path": "/api/proxy", "handler_symbol": "proxyHandler"},
        ]
    }
    routes_non_matching_first = [
        ("GET", "/api/users", "GET"),
        ("GET", "/api/users", "src.routes.getUsers"),
        ("GET", "/api/proxy", "authMiddleware"),
        ("POST", "/api/proxy", "src.routes.proxyHandler"),
    ]
    for name, routes in (
        ("non_matching_first", routes_non_matching_first),
        ("matching_first", list(reversed(routes_non_matching_first))),
    ):
        db_path = tmp_path / f"{name}.db"
        _seed_http_db(db_path, routes)
        res = score_repo(key_data, graph={"files": [], "nodes": [], "edges": []}, db_path=db_path)
        strict = res["scores"]["http_routes"]
        mp = res["scores"]["http_routes_method_path_only"]
        assert (strict["tp"], strict["fp"], strict["fn"], strict["recall"]) == (2, 2, 0, 1.0)
        assert (mp["tp"], mp["fp"], mp["fn"], mp["recall"]) == (2, 2, 0, 1.0)
        assert res["handler_accuracy"] == 1.0
        assert res["handler_accuracy_counts"] == {"matched": 2, "total": 2}


def test_canonical_candidates_and_external_sinks_colon_star(tmp_path: Path) -> None:
    """ext:<host>:* keys must match emitted ext:<host> / ext:host:<host> / <host>."""
    assert {
        "ext:api.github.com",
        "ext:host:api.github.com",
        "api.github.com",
    } <= _canonical_candidates("ext:api.github.com:*")
    assert {"ext:host:versioning.ctfd.io", "ext:versioning.ctfd.io", "versioning.ctfd.io"} <= (
        _canonical_candidates("ext:host:versioning.ctfd.io:*")
    )
    key_data = {
        "exhaustive": {"external_sinks": True},
        "external_sinks": [
            {"id": "EXT-1", "canonical": "ext:api.github.com:*", "file": "app/sync.py", "line": 12}
        ],
    }
    graph = {
        "files": [{"path": "app/sync.py", "module_id": "app.sync"}],
        "nodes": [],
        "edges": [{"source": "n1", "target": "ext:host:api.github.com", "file": "app/sync.py"}],
    }
    ext = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")["scores"][
        "external_sinks"
    ]
    assert (ext["tp"], ext["fp"], ext["fn"], ext["recall"], ext["precision"]) == (1, 0, 0, 1.0, 1.0)


def test_diagnosed_miss_reported_separately_never_pass(tmp_path: Path) -> None:
    db_path = tmp_path / "index.db"
    _seed_http_db(db_path, [])
    key_data = {
        "http_routes": [
            {"id": "RT-1", "method": "GET", "path": "/api/a", "handler_symbol": "a"},
            {"id": "RT-2", "method": "GET", "path": "/api/b", "handler_symbol": "b"},
        ]
    }
    graph_diag = {
        "files": [],
        "nodes": [],
        "edges": [],
        "coverage_diagnostics": [{"unit_id": "u1", "framework": "vertx", "reason": "unsupported"}],
    }
    res_diag = score_repo(key_data, graph=graph_diag, db_path=db_path)
    assert res_diag["silent_miss"] is False
    assert res_diag["diagnosed_miss"] is True
    assert res_diag["scores"]["http_routes"]["recall"] == 0.0

    res_silent = score_repo(
        key_data, graph={"files": [], "nodes": [], "edges": []}, db_path=db_path
    )
    assert res_silent["silent_miss"] is True
    assert res_silent["diagnosed_miss"] is False


def test_compute_totals_excludes_empty_categories_from_macro() -> None:
    results = {
        "repo-a": {
            "scores": {
                "http_routes": {"tp": 8, "fp": 0, "fn": 2, "recall": 0.8, "precision": 1.0},
                "external_sinks": {"tp": 1, "fp": 0, "fn": 1, "recall": 0.5, "precision": None},
            },
            "handler_accuracy": 0.75,
            "handler_accuracy_counts": {"matched": 6, "total": 8},
            "silent_miss": False,
            "diagnosed_miss": False,
        },
        "repo-b": {
            "scores": {
                "http_routes": {"tp": 0, "fp": 0, "fn": 0, "recall": 1.0, "precision": 1.0},
                "external_sinks": {"tp": 0, "fp": 0, "fn": 0, "recall": 1.0, "precision": None},
            },
            "handler_accuracy": None,
            "handler_accuracy_counts": {"matched": 0, "total": 0},
            "silent_miss": False,
            "diagnosed_miss": True,
        },
    }
    totals = compute_totals(results)
    hr = totals["categories"]["http_routes"]
    assert hr["micro_recall"] == pytest.approx(0.8, abs=1e-4)
    assert hr["macro_recall"] == pytest.approx(0.8, abs=1e-4)
    assert (hr["repos_scored_recall"], hr["repos_scored_precision"]) == (1, 1)
    assert totals["categories"]["external_sinks"]["macro_recall"] == pytest.approx(0.5, abs=1e-4)
    assert totals["categories"]["external_sinks"]["micro_precision"] is None
    assert totals["handler_accuracy"]["micro"] == pytest.approx(0.75, abs=1e-4)
    assert totals["coverage"] == {"silent_miss_count": 0, "diagnosed_miss_count": 1}


def test_compute_totals_audit_hygiene_leaves_recall_undefined() -> None:
    results = {
        "repo-a": {
            "scores": {
                "audit_hygiene": {
                    "tp": 0,
                    "fp": 5,
                    "fn": 0,
                    "recall": 1.0,
                    "precision": 0.0,
                }
            }
        },
        "repo-b": {
            "scores": {
                "audit_hygiene": {
                    "tp": 3,
                    "fp": 1,
                    "fn": 0,
                    "recall": 1.0,
                    "precision": 0.75,
                }
            }
        },
    }
    ah = compute_totals(results)["categories"]["audit_hygiene"]
    assert ah["micro_recall"] is None
    assert ah["macro_recall"] is None
    assert ah["repos_scored_recall"] == 0
    assert ah["micro_precision"] == pytest.approx(3 / 9, abs=1e-4)
    assert ah["macro_precision"] == pytest.approx(0.375, abs=1e-4)
    assert ah["repos_scored_precision"] == 2
    assert (ah["tp"], ah["fp"], ah["fn"]) == (3, 6, 0)


def test_run_benchmark_emits_totals_and_fetch_has_new_tracks(tmp_path: Path) -> None:
    assert {"holdout_v3a_rust", "holdout_v3c"} <= VALID_TRACKS
    corpus = tmp_path / "corpus.toml"
    corpus.write_text(
        'schema_version = "2.1"\n[[repos]]\nslug = "mini"\nrepo = "/tmp/x"\n'
        'sha = "0123456789abcdef0123456789abcdef01234567"\ntrack = "core"\n'
        'size_class = "small"\nlanguages = ["python"]\nframework_versions = {}\nlicense = "MIT"\n',
        encoding="utf-8",
    )
    fake_res = {
        "slug": "mini",
        "track": "core",
        "status": "PASS",
        "failure_reason": "",
        "scores": {
            "http_routes": {"tp": 3, "fp": 1, "fn": 1, "recall": 0.75, "precision": 0.75},
            "http_routes_method_path_only": {
                "tp": 4,
                "fp": 0,
                "fn": 0,
                "recall": 1.0,
                "precision": 1.0,
            },
        },
        "handler_accuracy": 0.75,
        "handler_accuracy_counts": {"matched": 3, "total": 4},
        "silent_miss": False,
        "diagnosed_miss": False,
    }
    out_json = tmp_path / "out.json"
    with patch("arch_indexer.bench.run.benchmark_repo", return_value=fake_res):
        payload = run_benchmark(corpus, tmp_path / "scratch", out_json)
    assert json.loads(out_json.read_text(encoding="utf-8"))["totals"] == payload["totals"]
    assert payload["totals"]["categories"]["http_routes"]["micro_recall"] == 0.75
    assert payload["totals"]["categories"]["http_routes_method_path_only"]["micro_recall"] == 1.0


def test_compute_totals_median_at90_worst_and_exhaustive_fp_rate(tmp_path: Path) -> None:
    results = {
        "r1": {
            "scores": {
                "http_routes": {"tp": 9, "fp": 0, "fn": 1, "recall": 0.9, "precision": 1.0},
                "external_sinks": {"tp": 2, "fp": 1, "fn": 0, "recall": 1.0, "precision": 0.6667},
            }
        },
        "r2": {
            "scores": {
                "http_routes": {"tp": 10, "fp": 0, "fn": 0, "recall": 1.0, "precision": 1.0},
                "external_sinks": {"tp": 1, "fp": 1, "fn": 1, "recall": 0.5, "precision": 0.5},
            }
        },
        "r3": {
            "scores": {
                "http_routes": {"tp": 2, "fp": 0, "fn": 8, "recall": 0.2, "precision": 1.0},
                "external_sinks": {"tp": 3, "fp": 0, "fn": 0, "recall": 1.0, "precision": 1.0},
            }
        },
    }
    totals = compute_totals(results)
    hr = totals["categories"]["http_routes"]
    assert hr["median_recall"] == 0.9
    assert hr["projects_at_90"] == 2
    assert hr["worst_recall"] == 0.2
    assert hr["worst_project"] == "r3"

    ext = totals["categories"]["external_sinks"]
    assert ext["fp"] == 2
    assert ext["fp_rate"] == pytest.approx(2 / 8, abs=1e-4)

    summary = format_totals_summary({"totals": totals})
    assert "http_routes: median=90.0%, >=90%=2/3, worst=r3 (20.0%)" in summary
    assert "external_sinks:" in summary
    assert "fp=2 (25.0%)" in summary

    # Per-repo exhaustive external_sinks reports fp and fp_rate
    key_data = {
        "exhaustive": {"external_sinks": True},
        "external_sinks": [
            {"id": "EXT-1", "canonical": "ext:api.github.com", "file": "app/sync.py", "line": 12}
        ],
    }
    graph = {
        "files": [{"path": "app/sync.py", "module_id": "app.sync"}],
        "nodes": [],
        "edges": [
            {"source": "n1", "target": "ext:host:api.github.com", "file": "app/sync.py"},
            {"source": "n2", "target": "ext:host:junk.example", "file": "app/sync.py"},
        ],
    }
    repo_ext = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")["scores"][
        "external_sinks"
    ]
    assert repo_ext["fp"] == 1
    assert repo_ext["fp_rate"] == 0.5


def test_totals_summary_shows_sink_fp_rate_when_key_labels_no_sinks(tmp_path: Path) -> None:
    """An exhaustive key with zero labelled sinks still surfaces the detected FP sink on stdout.

    Oracle: every detected sink is a false positive when the exhaustive key labels none,
    so fp=1 and fp_rate=100%; recall is undefined, so the median is shown as '-'.
    """
    key_data = {"exhaustive": {"external_sinks": True}, "external_sinks": []}
    graph = {
        "files": [{"path": "app/main.go", "module_id": "app.main"}],
        "nodes": [],
        "edges": [{"source": "n1", "target": "ext:host:junk.example", "file": "app/main.go"}],
    }
    scores = score_repo(key_data, graph=graph, db_path=tmp_path / "missing.db")["scores"]
    totals = compute_totals({"fresh-paste": {"scores": scores}})
    summary = format_totals_summary({"totals": totals})
    sink_lines = [ln for ln in summary.splitlines() if ln.strip().startswith("external_sinks:")]
    assert len(sink_lines) == 1
    assert "median=-" in sink_lines[0]
    assert "fp=1 (100.0%)" in sink_lines[0]
