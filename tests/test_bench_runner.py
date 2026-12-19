"""Tests for PR-H1 benchmark manifest, fetcher, runner, and compare CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer.bench.compare import compare_runs
from arch_indexer.bench.compare import main as compare_main
from arch_indexer.bench.fetch import CorpusEntry, fetch_repo, load_corpus
from arch_indexer.bench.run import main as run_main
from arch_indexer.bench.run import run_benchmark, run_timed_cmd

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _create_bare_repo(tmp_path: Path) -> tuple[Path, str]:
    work = tmp_path / "seed_work"
    bare = tmp_path / "seed.git"
    work.mkdir()
    _git(work, "init")
    _git(work, "config", "user.email", "bench@example.com")
    _git(work, "config", "user.name", "Bench")
    (work / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n",
        encoding="utf-8",
    )
    _git(work, "add", "app.py")
    _git(work, "commit", "-m", "initial")
    sha = _git(work, "rev-parse", "HEAD")
    subprocess.run(
        ["git", "clone", "--bare", str(work), str(bare)], check=True, capture_output=True
    )
    return bare, sha


def test_manifest_validation() -> None:
    entries = load_corpus(REPO_ROOT / "benchmarks" / "corpus.toml")
    assert len(entries) == 32
    tracks = {e.track for e in entries}
    assert tracks == {"core", "rust", "csharp", "core_v2", "holdout_v2", "holdout_csharp"}
    assert sum(1 for e in entries if e.track == "core") == 10
    assert sum(1 for e in entries if e.track == "rust") == 2
    assert sum(1 for e in entries if e.track == "csharp") == 2
    assert sum(1 for e in entries if e.track == "core_v2") == 5
    assert sum(1 for e in entries if e.track == "holdout_v2") == 10
    assert sum(1 for e in entries if e.track == "holdout_csharp") == 3
    for entry in entries:
        assert len(entry.sha) == 40
        assert entry.size_class in {"small", "medium", "large"}
        assert entry.license


def test_manifest_csharp_track_filter() -> None:
    entries = load_corpus(REPO_ROOT / "benchmarks" / "corpus.toml", track="csharp")
    assert [e.slug for e in entries] == ["aspnetcore-realworld", "clean-architecture"]


def test_fetch_idempotency(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    entry = CorpusEntry(
        slug="mini-py",
        repo=str(bare),
        sha=sha,
        track="core",
        size_class="small",
        languages=("python",),
        framework_versions={},
        license="MIT",
        key_path="benchmarks/keys/mini-py.json",
        key_sha256="",
    )
    scratch = tmp_path / "scratch"
    dest1, fetched1 = fetch_repo(entry, scratch)
    assert fetched1 is True
    assert _git(dest1, "rev-parse", "HEAD") == sha

    dest2, fetched2 = fetch_repo(entry, scratch)
    assert fetched2 is False
    assert dest2 == dest1


def test_runner_noop_and_edit_equivalence(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    corpus = tmp_path / "corpus.toml"
    corpus.write_text(
        f'''schema_version = "2.1"
[[repos]]
slug = "mini-py"
repo = "{bare}"
sha = "{sha}"
track = "core"
size_class = "small"
languages = ["python"]
framework_versions = {{}}
license = "MIT"
key_path = "benchmarks/keys/mini-py.json"
key_sha256 = ""
''',
        encoding="utf-8",
    )
    out_json = tmp_path / "out.json"
    payload = run_benchmark(corpus, tmp_path / "scratch", out_json, timeout_sec=60)
    assert payload["schema_version"] == "2.1"
    assert payload["tier"] == "2-only"
    assert payload["summary"] == {"total": 1, "passed": 1, "failed": 0}
    repo_res = payload["repos"]["mini-py"]
    assert repo_res["status"] == "PASS"
    assert repo_res["incremental_noop"]["passed"] is True
    assert all(v == 0 for v in repo_res["incremental_noop"]["counts"].values())
    assert repo_res["edit_equivalence"]["passed"] is True


def test_timeout_and_compare_gate(tmp_path: Path) -> None:
    with (
        patch("arch_indexer.bench.run.subprocess.Popen") as mock_popen,
        patch("arch_indexer.bench.run.os.killpg") as mock_killpg,
    ):
        proc = mock_popen.return_value
        proc.pid = 12345
        proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd=[sys.executable, "-m", "arch_indexer.cli"], timeout=1),
            ("", ""),
        ]
        rc, _wall, _rss, _out, err, timed_out = run_timed_cmd(
            [sys.executable, "-m", "arch_indexer.cli", "--help"],
            timeout_sec=1,
        )
    assert timed_out is True
    assert rc == -1
    assert err == "timeout"
    mock_killpg.assert_called_once()


def test_run_timed_cmd_allowlist_and_rejection(tmp_path: Path) -> None:
    disallowed = [
        [],
        ["sh", "-c", "echo hi"],
        ["/bin/ls"],
        [sys.executable, "-c", "print(1)"],
        [sys.executable, "-m", "http.server"],
        ["/usr/bin/time"],
        ["/usr/bin/time", "-f"],
        ["/usr/bin/time", "sh", "-c", "echo hi"],
        ["/usr/bin/time", "-f", "%M", sys.executable, "-c", "print(1)"],
    ]
    for bad_cmd in disallowed:
        with pytest.raises(ValueError):
            run_timed_cmd(bad_cmd, timeout_sec=5)

    with pytest.raises(ValueError):
        run_timed_cmd(
            ["/usr/bin/time", "git", "--version"],
            timeout_sec=5,
            rss_file=tmp_path / "rss.txt",
        )

    rc, _wall, _rss, out, _err, timed_out = run_timed_cmd(["git", "--version"], timeout_sec=5)
    assert timed_out is False
    assert rc == 0
    assert "git version" in out

    with patch("arch_indexer.bench.run.subprocess.Popen") as mock_popen:
        with pytest.raises(ValueError):
            run_timed_cmd(["/usr/bin/time", "-p", "git", "status"], timeout_sec=5)
        with pytest.raises(ValueError):
            run_timed_cmd(
                ["/usr/bin/time", "-o", str(tmp_path / "x"), "git", "status"], timeout_sec=5
            )
        proc = mock_popen.return_value
        proc.returncode = 0
        proc.communicate.return_value = ("ok", "")
        rc_t, *_ = run_timed_cmd(["git", "status"], timeout_sec=5)
    assert rc_t == 0
    assert mock_popen.call_args.args[0] == ["git", "status"]
    assert mock_popen.call_args.kwargs["shell"] is False

    baseline = {
        "repos": {
            "mini-py": {
                "status": "PASS",
                "cold_index": {"wall_time_sec": 1.0, "peak_rss_mb": 50.0},
            }
        }
    }
    faster_or_slower_ok = {
        "repos": {
            "mini-py": {
                "status": "PASS",
                "cold_index": {"wall_time_sec": 99.0, "peak_rss_mb": 500.0},
            }
        }
    }
    ok, _ = compare_runs(baseline, faster_or_slower_ok)
    assert ok is True

    degraded = {"repos": {"mini-py": {"status": "FAIL", "failure_reason": "FAIL (timeout)"}}}
    base_p = tmp_path / "base.json"
    cand_p = tmp_path / "cand.json"
    base_p.write_text(json.dumps(baseline), encoding="utf-8")
    cand_p.write_text(json.dumps(degraded), encoding="utf-8")
    assert compare_main(["--baseline", str(base_p), "--candidate", str(cand_p)]) == 1


def test_load_corpus_track_and_repos_mismatch() -> None:
    with pytest.raises(ValueError, match="ripgrep"):
        load_corpus(REPO_ROOT / "benchmarks" / "corpus.toml", track="core", repos=["ripgrep"])


def test_compare_runs_missing_and_bool_metrics_fail() -> None:
    baseline = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "reach": {"passed": True},
                "scores": {"imports": {"recall": 0.9, "precision": 0.95}},
            }
        }
    }
    missing_reach = {
        "repos": {
            "repo-a": {"status": "PASS", "scores": {"imports": {"recall": 0.9, "precision": 0.95}}}
        }
    }
    ok_reach, _ = compare_runs(baseline, missing_reach)
    assert ok_reach is False

    missing_score = {
        "repos": {"repo-a": {"status": "PASS", "reach": {"passed": True}, "scores": {}}}
    }
    ok_score, _ = compare_runs(baseline, missing_score)
    assert ok_score is False

    bool_score = {
        "repos": {
            "repo-a": {
                "status": "PASS",
                "reach": {"passed": True},
                "scores": {"imports": {"recall": True, "precision": 0.95}},
            }
        }
    }
    ok_bool, _ = compare_runs(baseline, bool_score)
    assert ok_bool is False


def test_synthetic_edit_skips_excluded_and_dts_files(tmp_path: Path) -> None:
    from arch_indexer.bench.run import _apply_synthetic_edit

    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "bench@example.com")
    _git(repo, "config", "user.name", "Bench")
    (repo / "tests" / "conftest.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "src" / "types.d.ts").write_text("export type Id = string;\n", encoding="utf-8")
    (repo / ".eslintrc.js").write_text("module.exports = {};\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "excluded only")

    assert _apply_synthetic_edit(repo) is None

    (repo / "src" / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
    _git(repo, "add", "src/app.ts")
    _git(repo, "commit", "-m", "add app")

    assert _apply_synthetic_edit(repo) == "src/app.ts"


def test_benchmark_repo_empty_delta_and_malformed_audit_fail(tmp_path: Path) -> None:
    from arch_indexer.bench.run import benchmark_repo
    from arch_indexer.core.config import RepoCachePaths

    bare, sha = _create_bare_repo(tmp_path)
    entry = CorpusEntry(
        slug="mini-py",
        repo=str(bare),
        sha=sha,
        track="core",
        size_class="small",
        languages=("python",),
        framework_versions={},
        license="MIT",
        key_path="benchmarks/keys/mini-py.json",
        key_sha256="",
    )
    scratch = tmp_path / "scratch"
    repo_dir = scratch / "repos" / "mini-py"
    cache_dir = scratch / "cache" / "mini-py"
    docs_dir = scratch / "docs" / "mini-py"

    def fake_run_timed_cmd(cmd: list[str], timeout_sec: int, rss_file: Path | None = None):
        if "index" in cmd:
            docs_dir.mkdir(parents=True, exist_ok=True)
            (docs_dir / "graph.json").write_text(
                json.dumps({"files": [], "nodes": [], "edges": []}), encoding="utf-8"
            )
            delta_p = RepoCachePaths.from_repo(repo_dir, cache_dir).index_delta_json
            delta_p.parent.mkdir(parents=True, exist_ok=True)
            delta_p.write_text(json.dumps({"counts": {}}), encoding="utf-8")
            return 0, 0.1, 10.0, "", "", False
        if "check-arch" in cmd:
            return 1, 0.1, None, "{truncated", "err", False
        return 0, 0.1, None, "", "", False

    with (
        patch("arch_indexer.bench.run.run_timed_cmd", side_effect=fake_run_timed_cmd),
        patch("arch_indexer.bench.run._check_edit_equivalence", return_value={"passed": True}),
    ):
        result = benchmark_repo(entry, scratch, timeout_sec=10)

    assert result["status"] == "FAIL"
    assert result["incremental_noop"]["passed"] is False
    assert result["ai_audit"]["parse_error"] is True
    assert "check-arch failed (rc=1)" in result["failure_reason"]


def test_run_benchmark_records_fail_when_repo_fetch_raises(tmp_path: Path) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    missing_sha = "0" * 40
    corpus = tmp_path / "corpus.toml"
    corpus.write_text(
        f'''schema_version = "2.1"
[[repos]]
slug = "broken"
repo = "{tmp_path / "does-not-exist.git"}"
sha = "{missing_sha}"
track = "core"
size_class = "small"
languages = ["python"]
framework_versions = {{}}
license = "MIT"
key_path = "benchmarks/keys/broken.json"
key_sha256 = ""

[[repos]]
slug = "mini-py"
repo = "{bare}"
sha = "{sha}"
track = "core"
size_class = "small"
languages = ["python"]
framework_versions = {{}}
license = "MIT"
key_path = "benchmarks/keys/mini-py.json"
key_sha256 = ""
''',
        encoding="utf-8",
    )
    out_json = tmp_path / "out.json"
    payload = run_benchmark(corpus, tmp_path / "scratch", out_json, timeout_sec=60)

    assert out_json.exists()
    assert json.loads(out_json.read_text(encoding="utf-8"))["summary"] == payload["summary"]
    assert payload["summary"] == {"total": 2, "passed": 1, "failed": 1}
    broken = payload["repos"]["broken"]
    assert broken["status"] == "FAIL"
    assert broken["track"] == "core"
    assert broken["failure_reason"]
    assert payload["repos"]["mini-py"]["status"] == "PASS"


def test_compare_scores_are_fractions_reported_in_percentage_points() -> None:
    def run_with_recall(recall: float) -> dict:
        scores = {"imports": {"recall": recall, "precision": 0.95}}
        return {"repos": {"repo-a": {"status": "PASS", "scores": scores}}}

    baseline = run_with_recall(0.95)
    within = run_with_recall(0.94)
    ok_within, _ = compare_runs(baseline, within)
    assert ok_within is True

    beyond = run_with_recall(0.92)
    ok_beyond, report = compare_runs(baseline, beyond)
    assert ok_beyond is False
    assert "imports.recall dropped 3.00 pp" in report


def test_subset_compare_ignores_unselected_baseline_repos(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bare, sha = _create_bare_repo(tmp_path)
    corpus = tmp_path / "corpus.toml"
    entry_tmpl = """
[[repos]]
slug = "{slug}"
repo = "{repo}"
sha = "{sha}"
track = "core"
size_class = "small"
languages = ["python"]
framework_versions = {{}}
license = "MIT"
key_path = "benchmarks/keys/{slug}.json"
key_sha256 = ""
"""
    corpus.write_text(
        'schema_version = "2.1"\n'
        + entry_tmpl.format(slug="mini-py", repo=bare, sha=sha)
        + entry_tmpl.format(slug="other-repo", repo=bare, sha=sha),
        encoding="utf-8",
    )
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(
        json.dumps(
            {
                "repos": {
                    "mini-py": {"status": "PASS"},
                    "other-repo": {"status": "PASS"},
                    "retired-repo": {"status": "PASS"},
                }
            }
        ),
        encoding="utf-8",
    )
    common = [
        "--corpus",
        str(corpus),
        "--scratch",
        str(tmp_path / "scratch"),
        "--timeout-sec",
        "60",
        "--compare",
        str(baseline_path),
    ]

    subset_rc = run_main([*common, "--out", str(tmp_path / "subset.json"), "--repos", "mini-py"])
    subset_report = capsys.readouterr().out
    assert subset_rc == 0
    assert "MISSING" not in subset_report

    full_rc = run_main([*common, "--out", str(tmp_path / "full.json")])
    full_report = capsys.readouterr().out
    assert full_rc == 1
    full_payload = json.loads((tmp_path / "full.json").read_text(encoding="utf-8"))
    assert full_payload["summary"]["failed"] == 0
    assert "retired-repo: PASS -> MISSING" in full_report


def test_compare_exit_treats_fail_to_fail_as_parity(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus.toml"
    corpus.write_text(
        f'''schema_version = "2.1"
[[repos]]
slug = "broken"
repo = "{tmp_path / "does-not-exist.git"}"
sha = "{"f" * 40}"
track = "core"
size_class = "small"
languages = ["python"]
framework_versions = {{}}
license = "MIT"
key_path = "benchmarks/keys/broken.json"
key_sha256 = ""
''',
        encoding="utf-8",
    )
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(
        json.dumps({"repos": {"broken": {"status": "FAIL", "failure_reason": "FAIL (timeout)"}}}),
        encoding="utf-8",
    )
    common = ["--corpus", str(corpus), "--scratch", str(tmp_path / "scratch")]

    compare_rc = run_main(
        [*common, "--out", str(tmp_path / "cmp.json"), "--compare", str(baseline_path)]
    )
    assert compare_rc == 0
    payload = json.loads((tmp_path / "cmp.json").read_text(encoding="utf-8"))
    assert payload["repos"]["broken"]["status"] == "FAIL"

    assert run_main([*common, "--out", str(tmp_path / "plain.json")]) == 1


def test_compare_runs_audit_hygiene_vacuous_baseline_to_unadjudicated_passes() -> None:
    vacuous_base = {
        "repos": {
            "fastify-demo": {
                "status": "PASS",
                "scores": {
                    "audit_hygiene": {
                        "tp": 0,
                        "fp": 0,
                        "fn": 0,
                        "recall": 1.0,
                        "precision": 1.0,
                        "unadjudicated_count": 0,
                    }
                },
            }
        }
    }
    unadj_cand = {
        "repos": {
            "fastify-demo": {
                "status": "PASS",
                "scores": {
                    "audit_hygiene": {
                        "tp": 0,
                        "fp": 0,
                        "fn": 0,
                        "recall": None,
                        "precision": None,
                        "unadjudicated_count": 3,
                    }
                },
            }
        }
    }
    ok, _ = compare_runs(vacuous_base, unadj_cand)
    assert ok is True

    adjudicated_base = {
        "repos": {
            "fastify-demo": {
                "status": "PASS",
                "scores": {
                    "audit_hygiene": {
                        "tp": 1,
                        "fp": 0,
                        "fn": 0,
                        "recall": 1.0,
                        "precision": 1.0,
                        "unadjudicated_count": 0,
                    }
                },
            }
        }
    }
    ok_adj, _ = compare_runs(adjudicated_base, unadj_cand)
    assert ok_adj is False

    zero_unadj_cand = {
        "repos": {
            "fastify-demo": {
                "status": "PASS",
                "scores": {
                    "audit_hygiene": {
                        "tp": 0,
                        "fp": 0,
                        "fn": 0,
                        "recall": None,
                        "precision": None,
                        "unadjudicated_count": 0,
                    }
                },
            }
        }
    }
    ok_zero, _ = compare_runs(vacuous_base, zero_unadj_cand)
    assert ok_zero is False
