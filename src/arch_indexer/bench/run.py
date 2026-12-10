"""Single-command deterministic benchmark runner for arch-indexer."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from arch_indexer.bench.compare import compare_runs
from arch_indexer.bench.fetch import CorpusEntry, fetch_repo, load_corpus
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.source_scope import is_test_path, is_tool_config_file
from arch_indexer.core.toolchain import get_repo_files

_EDIT_SNIPPETS: dict[str, str] = {
    ".py": "\n\ndef _arch_bench_noop() -> int:\n    return 0\n",
    ".ts": "\nexport function _archBenchNoop(): number {\n  return 0;\n}\n",
    ".js": "\nexport function _archBenchNoop() {\n  return 0;\n}\n",
    ".go": "\nfunc _archBenchNoop() int {\n\treturn 0\n}\n",
    ".rs": "\n#[allow(dead_code)]\nfn _arch_bench_noop() -> i32 {\n    0\n}\n",
    ".java": "\nclass _ArchBenchNoop {}\n",
}


_TIME_BIN = "/usr/bin/time"
_TIME_VALUE_FLAGS = frozenset({"-f", "--format", "-o", "--output"})
_TIME_BOOL_FLAGS = frozenset({"-p", "--portability", "-v", "--verbose", "-a", "--append", "-q", "--quiet"})


def _parse_inner_cmd(cmd: list[str]) -> tuple[str, list[str]]:
    """Validate an inner command against the closed allowlist.

    Returns ``("git", args)`` or ``("python", [module, *args])``.
    Raises ``ValueError`` for any other executable or invocation form.
    """
    if not cmd:
        raise ValueError("Command must not be empty")
    if cmd[0] == "git":
        return "git", cmd[1:]
    if (
        cmd[0] == sys.executable
        and len(cmd) >= 3
        and cmd[1] == "-m"
        and (cmd[2] == "arch_indexer" or cmd[2].startswith("arch_indexer."))
    ):
        return "python", cmd[2:]
    raise ValueError(f"Disallowed benchmark command: {cmd[0]!r}")


def _parse_allowed_cmd(cmd: list[str]) -> tuple[list[str] | None, str, list[str]]:
    """Parse and validate ``cmd`` against the closed benchmark allowlist.

    Allowed forms:
    - ``["git", ...]``
    - ``[sys.executable, "-m", "arch_indexer" | "arch_indexer.*", ...]``
    - ``["/usr/bin/time", <safe time flags>, <one of the above>]``
    """
    if not cmd:
        raise ValueError("Command must not be empty")
    if cmd[0] != _TIME_BIN:
        kind, args = _parse_inner_cmd(cmd)
        return None, kind, args

    idx = 1
    while idx < len(cmd):
        tok = cmd[idx]
        if tok in _TIME_VALUE_FLAGS:
            if idx + 1 >= len(cmd):
                raise ValueError(f"Missing value for {_TIME_BIN} option {tok!r}")
            idx += 2
        elif tok in _TIME_BOOL_FLAGS or tok.startswith(("--format=", "--output=")):
            idx += 1
        else:
            break
    time_args = cmd[1:idx]
    kind, args = _parse_inner_cmd(cmd[idx:])
    return time_args, kind, args


def run_timed_cmd(
    cmd: list[str], timeout_sec: int, rss_file: Path | None = None
) -> tuple[int, float, float | None, str, str, bool]:
    """Run an allowlisted cmd under wall-clock timeout and optional /usr/bin/time RSS capture."""
    time_args, kind, inner_args = _parse_allowed_cmd(cmd)
    time_bin = Path(_TIME_BIN)
    use_time = time_args is not None or (rss_file is not None and time_bin.exists())
    if time_args is not None and rss_file is not None:
        raise ValueError("Cannot pass rss_file when cmd already invokes /usr/bin/time")
    if rss_file is not None and time_bin.exists():
        rss_file.parent.mkdir(parents=True, exist_ok=True)
        time_args = ["-f", "%M", "-o", str(rss_file)]

    t0 = time.monotonic()
    if time_args is not None:
        if kind == "git":
            proc = subprocess.Popen(
                [_TIME_BIN, *time_args, "git", *inner_args],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
                shell=False,
            )
        else:
            proc = subprocess.Popen(
                [_TIME_BIN, *time_args, sys.executable, "-m", inner_args[0], *inner_args[1:]],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
                shell=False,
            )
    elif kind == "git":
        proc = subprocess.Popen(
            ["git", *inner_args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            shell=False,
        )
    else:
        proc = subprocess.Popen(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit -- argv is restricted by the closed executable allowlist above; dev-only benchmark code, never reached from user input
            [sys.executable, "-m", inner_args[0], *inner_args[1:]],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            shell=False,
        )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_sec)
        wall = time.monotonic() - t0
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        return -1, time.monotonic() - t0, None, "", "timeout", True

    peak_rss_mb: float | None = None
    if use_time and rss_file is not None and rss_file.exists():
        for line in reversed(rss_file.read_text(encoding="utf-8").splitlines()):
            if line.strip().isdigit():
                peak_rss_mb = round(int(line.strip()) / 1024.0, 2)
                break
    return proc.returncode, round(wall, 3), peak_rss_mb, stdout, stderr, False


def _clean_dir(path: Path) -> Path:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _apply_synthetic_edit(repo_dir: Path) -> str | None:
    sources = [
        repo_dir / rel
        for rel in get_repo_files(repo_dir, include_tests=False)
        if (repo_dir / rel).is_file()
        and (repo_dir / rel).suffix in _EDIT_SNIPPETS
        and not is_test_path(rel)
        and not is_tool_config_file(rel)
        and not any(part.startswith(".") for part in Path(rel).parts)
    ]
    target = next(
        (p for p in sources if "test" not in p.name.lower()), sources[0] if sources else None
    )
    if target is None:
        return None
    with target.open("a", encoding="utf-8") as fh:
        fh.write(_EDIT_SNIPPETS[target.suffix])
    return str(target.relative_to(repo_dir))


def _run_index(
    prefix: list[str],
    repo_dir: Path,
    cache_dir: Path,
    docs_dir: Path,
    timeout_sec: int,
    *,
    force_full: bool = False,
    rss_file: Path | None = None,
) -> tuple[int, float, float | None, bool, str]:
    cmd = [
        *prefix,
        "index",
        str(repo_dir),
        "--offline",
        "--unit-timeout-sec",
        "120",
        "--cache-dir",
        str(cache_dir),
        "--docs-dir",
        str(docs_dir),
    ]
    if force_full:
        cmd.append("--force-full")
    rc, wall, rss, _out, err, timed_out = run_timed_cmd(cmd, timeout_sec, rss_file=rss_file)
    return rc, wall, rss, timed_out, err


def _check_edit_equivalence(
    entry: CorpusEntry, repo_dir: Path, scratch_dir: Path, prefix: list[str], timeout_sec: int
) -> dict[str, Any]:
    inc_repo = scratch_dir / "edit-check" / "inc" / entry.slug
    full_repo = scratch_dir / "edit-check" / "full" / entry.slug
    for p in (inc_repo, full_repo):
        if p.exists():
            shutil.rmtree(p)
    inc_repo.parent.mkdir(parents=True, exist_ok=True)
    full_repo.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(repo_dir, inc_repo, symlinks=True)

    inc_cache = _clean_dir(scratch_dir / "edit-check" / "cache-inc" / entry.slug)
    inc_docs = _clean_dir(scratch_dir / "edit-check" / "docs-inc" / entry.slug)
    full_cache = _clean_dir(scratch_dir / "edit-check" / "cache-full" / entry.slug)
    full_docs = _clean_dir(scratch_dir / "edit-check" / "docs-full" / entry.slug)

    rc, _, _, timed_out, _ = _run_index(
        prefix, inc_repo, inc_cache, inc_docs, timeout_sec, force_full=True
    )
    if timed_out or rc not in (0, 2):
        return {"passed": False, "reason": f"initial edit-check index failed (rc={rc})"}
    edited_rel = _apply_synthetic_edit(inc_repo)
    if edited_rel is None:
        return {"passed": True, "skipped": True, "reason": "no supported tracked source file"}
    rc, _, _, timed_out, _ = _run_index(prefix, inc_repo, inc_cache, inc_docs, timeout_sec)
    if timed_out or rc not in (0, 2):
        return {"passed": False, "reason": f"incremental edit index failed (rc={rc})"}
    shutil.copytree(inc_repo, full_repo, symlinks=True)
    rc, _, _, timed_out, _ = _run_index(
        prefix, full_repo, full_cache, full_docs, timeout_sec, force_full=True
    )
    if timed_out or rc not in (0, 2):
        return {"passed": False, "reason": f"full edit-check index failed (rc={rc})"}

    inc_graph = json.loads((inc_docs / "graph.json").read_text(encoding="utf-8"))
    full_graph = json.loads((full_docs / "graph.json").read_text(encoding="utf-8"))
    equal = inc_graph == full_graph
    return {
        "passed": equal,
        "edited_file": edited_rel,
        "reason": "ok" if equal else "graph.json diff",
    }


def benchmark_repo(
    entry: CorpusEntry, scratch_dir: Path, timeout_sec: int, cmd_prefix: list[str] | None = None
) -> dict[str, Any]:
    """Run the full deterministic Tier-2 benchmark pipeline for a single repo."""
    prefix = cmd_prefix or [sys.executable, "-m", "arch_indexer.cli"]
    repo_dir, _ = fetch_repo(entry, scratch_dir)
    cache_dir = _clean_dir(scratch_dir / "cache" / entry.slug)
    docs_dir = _clean_dir(scratch_dir / "docs" / entry.slug)
    rss_file = scratch_dir / "rss" / f"{entry.slug}.txt"

    rc, wall, rss, timed_out, err = _run_index(
        prefix, repo_dir, cache_dir, docs_dir, timeout_sec, force_full=True, rss_file=rss_file
    )
    cold_base = {"exit_code": rc, "wall_time_sec": wall, "peak_rss_mb": rss}
    if timed_out or rc not in (0, 2):
        reason = "FAIL (timeout)" if timed_out else f"cold index exited {rc}: {err.strip()[:200]}"
        return {
            "slug": entry.slug,
            "track": entry.track,
            "status": "FAIL",
            "failure_reason": reason,
            "cold_index": cold_base,
        }

    graph = json.loads((docs_dir / "graph.json").read_text(encoding="utf-8"))
    cold_info = {
        **cold_base,
        "files": len(graph.get("files", [])),
        "nodes": len(graph.get("nodes", [])),
        "edges": len(graph.get("edges", [])),
    }

    rc2, _, _, timed_out2, _ = _run_index(prefix, repo_dir, cache_dir, docs_dir, timeout_sec)
    delta_path = RepoCachePaths.from_repo(repo_dir, cache_dir).index_delta_json
    delta_counts = json.loads(delta_path.read_text(encoding="utf-8")).get("counts", {})
    noop_ok = (
        not timed_out2
        and rc2 in (0, 2)
        and isinstance(delta_counts, dict)
        and bool(delta_counts)
        and all(v == 0 for v in delta_counts.values())
    )
    edit_eq = _check_edit_equivalence(entry, repo_dir, scratch_dir, prefix, timeout_sec)

    audit_cmd = [
        *prefix,
        "check-arch",
        str(repo_dir),
        "--ai-audit",
        "--format",
        "json",
        "--advisory",
        "--cache-dir",
        str(cache_dir),
        "--docs-dir",
        str(docs_dir),
    ]
    a_rc, _, _, a_out, _, a_to = run_timed_cmd(audit_cmd, timeout_sec)
    audit_info: dict[str, Any] = {"exit_code": a_rc, "timed_out": a_to}
    if a_out.strip().startswith("{"):
        try:
            audit_payload = json.loads(a_out)
        except json.JSONDecodeError:
            audit_info["parse_error"] = True
        else:
            if isinstance(audit_payload, dict):
                audit_info["ai_audit_keys"] = sorted(audit_payload.get("ai_audit", {}).keys())

    failures: list[str] = []
    if not noop_ok:
        failures.append(f"incremental no-op non-zero delta: {delta_counts}")
    if not edit_eq.get("passed"):
        failures.append(str(edit_eq.get("reason", "edit equivalence failed")))
    if a_to or a_rc != 0:
        failures.append(f"check-arch failed (rc={a_rc})")

    return {
        "slug": entry.slug,
        "track": entry.track,
        "status": "FAIL" if failures else "PASS",
        "failure_reason": "; ".join(failures),
        "cold_index": cold_info,
        "incremental_noop": {"passed": noop_ok, "counts": delta_counts},
        "edit_equivalence": edit_eq,
        "ai_audit": audit_info,
    }


def run_benchmark(
    corpus_path: Path,
    scratch_dir: Path,
    out_path: Path,
    *,
    track: str | None = None,
    repos: list[str] | None = None,
    timeout_sec: int = 300,
    cmd_prefix: list[str] | None = None,
) -> dict[str, Any]:
    """Execute benchmark over selected corpus entries and write schema v2.1 JSON."""
    entries = load_corpus(corpus_path, track=track, repos=repos)
    results: dict[str, dict[str, Any]] = {}
    for e in entries:
        try:
            results[e.slug] = benchmark_repo(e, scratch_dir, timeout_sec, cmd_prefix)
        except Exception as exc:
            results[e.slug] = {
                "slug": e.slug,
                "track": e.track,
                "status": "FAIL",
                "failure_reason": f"{type(exc).__name__}: {exc}",
            }
    passed_count = sum(1 for r in results.values() if r["status"] == "PASS")
    payload: dict[str, Any] = {
        "schema_version": "2.1",
        "tier": "2-only",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "nproc": os.cpu_count() or 1,
            "platform": platform.platform(),
            "runner_label": os.environ.get("RUNNER_LABEL", platform.node()),
        },
        "key_changelog_total": 0,
        "repos": results,
        "summary": {
            "total": len(results),
            "passed": passed_count,
            "failed": len(results) - passed_count,
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run arch-indexer benchmark suite.")
    parser.add_argument("--corpus", type=Path, default=Path("benchmarks/corpus.toml"))
    parser.add_argument("--scratch", type=Path, default=Path("/tmp/arch-indexer-bench"))
    parser.add_argument("--out", type=Path, default=Path("benchmarks/results/latest.json"))
    parser.add_argument("--track", choices=["core", "rust", "holdout", "all"], default=None)
    parser.add_argument("--repos", default=None, help="Comma-separated repo slugs")
    parser.add_argument("--compare", type=Path, default=None, help="Baseline JSON to compare")
    parser.add_argument("--timeout-sec", type=int, default=300)
    args = parser.parse_args(argv)

    repo_list = [r.strip() for r in args.repos.split(",") if r.strip()] if args.repos else None
    payload = run_benchmark(
        args.corpus,
        args.scratch,
        args.out,
        track=args.track,
        repos=repo_list,
        timeout_sec=args.timeout_sec,
    )
    if args.compare:
        ok, report = compare_runs(json.loads(args.compare.read_text(encoding="utf-8")), payload)
        print(report)
        return 0 if (ok and payload["summary"]["failed"] == 0) else 1
    return 0 if payload["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
