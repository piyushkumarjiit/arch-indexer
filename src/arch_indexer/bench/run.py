"""Single-command deterministic benchmark runner for arch-indexer."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import random
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from arch_indexer.bench.compare import check_floors, compare_runs, load_waivers
from arch_indexer.bench.fetch import VALID_TRACKS, CorpusEntry, fetch_repo, load_corpus
from arch_indexer.bench.reach_bench import benchmark_reach
from arch_indexer.bench.score import (
    compute_totals,
    format_login_summary,
    format_totals_summary,
    score_repo,
    verify_key_sha256,
)
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.source_scope import is_test_path, is_tool_config_file
from arch_indexer.core.store import IndexStore
from arch_indexer.core.toolchain import get_repo_files

_EDIT_SNIPPETS: dict[str, str] = {
    ".py": "\n\ndef _arch_bench_noop() -> int:\n    return 0\n",
    ".ts": "\nexport function _archBenchNoop(): number {\n  return 0;\n}\n",
    ".js": "\nexport function _archBenchNoop() {\n  return 0;\n}\n",
    ".go": "\nfunc _archBenchNoop() int {\n\treturn 0\n}\n",
    ".rs": "\n#[allow(dead_code)]\nfn _arch_bench_noop() -> i32 {\n    0\n}\n",
    ".java": "\nclass _ArchBenchNoop {}\n",
    ".cs": "\nclass _ArchBenchNoop {}\n",
}


_TIME_BIN = "/usr/bin/time"


def _parse_allowed_cmd(cmd: list[str]) -> tuple[str, list[str]]:
    """Validate ``cmd`` against the closed benchmark allowlist.

    Allowed forms:
    - ``["git", ...]`` -> ``("git", args)``
    - ``[sys.executable, "-m", "arch_indexer" | "arch_indexer.*", ...]`` ->
      ``("python", [module, *args])``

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


def run_timed_cmd(
    cmd: list[str], timeout_sec: int, rss_file: Path | None = None
) -> tuple[int, float, float | None, str, str, bool]:
    """Run an allowlisted cmd under wall-clock timeout and optional /usr/bin/time RSS capture."""
    kind, inner_args = _parse_allowed_cmd(cmd)
    time_args: list[str] | None = None
    if rss_file is not None and Path(_TIME_BIN).exists():
        rss_file.parent.mkdir(parents=True, exist_ok=True)
        time_args = ["-f", "%M", "-o", str(rss_file)]

    argv = ["git", *inner_args] if kind == "git" else [sys.executable, "-m", *inner_args]
    if time_args is not None:
        argv = [_TIME_BIN, *time_args, *argv]

    t0 = time.monotonic()
    proc = subprocess.Popen(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit -- argv is restricted by the closed executable allowlist above; dev-only benchmark code, never reached from user input  # noqa: E501
        argv,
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
    if time_args is not None and rss_file is not None and rss_file.exists():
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


_RETURN_TYPE_PATTERNS: dict[str, tuple[re.Pattern[str], dict[str, str]]] = {
    ".go": (
        re.compile(
            r"^([ \t]*func\s+(?:\([^)]+\)\s+)?[A-Za-z_]\w*\([^)]*\)\s+)"
            r"(string|int|bool|int64|float64)(\s*\{)",
            re.MULTILINE,
        ),
        {"string": "int", "int": "string", "bool": "int", "int64": "string", "float64": "string"},
    ),
    ".py": (
        re.compile(
            r"^([ \t]*def\s+[A-Za-z_]\w*\([^)]*\)\s*->\s*)(str|int|bool|float)(\s*:)",
            re.MULTILINE,
        ),
        {"str": "int", "int": "str", "bool": "int", "float": "str"},
    ),
    ".ts": (
        re.compile(
            r"^([ \t]*(?:export\s+)?(?:async\s+)?function\s+[A-Za-z_]\w*\([^)]*\)\s*:\s*)"
            r"(string|number|boolean)(\s*\{)",
            re.MULTILINE,
        ),
        {"string": "number", "number": "string", "boolean": "number"},
    ),
    ".rs": (
        re.compile(
            r"^([ \t]*(?:pub\s+)?(?:async\s+)?fn\s+[A-Za-z_]\w*\([^)]*\)\s*->\s*)"
            r"(String|i32|i64|usize|bool)(\s*\{)",
            re.MULTILINE,
        ),
        {"String": "i32", "i32": "String", "i64": "String", "usize": "String", "bool": "i32"},
    ),
    ".java": (
        re.compile(
            r"^([ \t]*(?:public|private|protected)?\s*(?:static\s+)?)"
            r"(String|int|boolean|long)(\s+[A-Za-z_]\w*\([^)]*\)\s*\{)",
            re.MULTILINE,
        ),
        {"String": "int", "int": "String", "boolean": "int", "long": "int"},
    ),
}


def _eligible_edit_sources(repo_dir: Path) -> list[Path]:
    return [
        repo_dir / rel
        for rel in get_repo_files(repo_dir, include_tests=False)
        if (repo_dir / rel).is_file()
        and (repo_dir / rel).suffix in _EDIT_SNIPPETS
        and not is_test_path(rel)
        and not is_tool_config_file(rel)
        and not any(part.startswith(".") for part in Path(rel).parts)
    ]


def _apply_return_type_edit(target: Path) -> bool:
    spec = _RETURN_TYPE_PATTERNS.get(target.suffix)
    if spec is None:
        return False
    pattern, replacements = spec
    try:
        text = target.read_text(encoding="utf-8")
    except OSError:
        return False
    match = pattern.search(text)
    if match is None:
        return False
    new_type = replacements.get(match.group(2))
    if not new_type:
        return False
    updated = (
        text[: match.start()] + f"{match.group(1)}{new_type}{match.group(3)}" + text[match.end() :]
    )
    target.write_text(updated, encoding="utf-8")
    return True


def _synthetic_edit_target(sources: list[Path]) -> Path | None:
    return next(
        (p for p in sources if "test" not in p.name.lower()), sources[0] if sources else None
    )


def _apply_synthetic_edit(repo_dir: Path) -> str | None:
    target = _synthetic_edit_target(_eligible_edit_sources(repo_dir))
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
    offline: bool = True,
    tier2_only: bool = False,
    rss_file: Path | None = None,
) -> tuple[int, float, float | None, bool, str]:
    unit_timeout = "120" if offline else "60"
    cmd = [
        *prefix,
        "index",
        str(repo_dir),
        *(["--offline"] if offline else []),
        *(["--tier2-only"] if tier2_only else []),
        "--unit-timeout-sec",
        unit_timeout,
        "--cache-dir",
        str(cache_dir),
        "--docs-dir",
        str(docs_dir),
    ]
    if force_full:
        cmd.append("--force-full")
    rc, wall, rss, _out, err, timed_out = run_timed_cmd(cmd, timeout_sec, rss_file=rss_file)
    return rc, wall, rss, timed_out, err


def _run_single_edit_check(
    prefix: list[str],
    inc_repo: Path,
    inc_cache: Path,
    inc_docs: Path,
    full_repo: Path,
    full_cache: Path,
    full_docs: Path,
    rel_path: str,
    kind: str,
    timeout_sec: int,
    *,
    offline: bool = True,
    tier2_only: bool = False,
) -> dict[str, Any]:
    target = inc_repo / rel_path
    if kind == "return_type":
        if not _apply_return_type_edit(target):
            return {"file": rel_path, "kind": kind, "passed": True, "skipped": True}
    else:
        with target.open("a", encoding="utf-8") as fh:
            fh.write(_EDIT_SNIPPETS[target.suffix])

    rc, _, _, timed_out, _ = _run_index(
        prefix, inc_repo, inc_cache, inc_docs, timeout_sec, offline=offline, tier2_only=tier2_only
    )
    if timed_out or rc not in (0, 2):
        return {
            "file": rel_path,
            "kind": kind,
            "passed": False,
            "reason": f"incremental edit index failed (rc={rc})",
        }
    if full_repo.exists():
        shutil.rmtree(full_repo)
    shutil.copytree(inc_repo, full_repo, symlinks=True)
    rc, _, _, timed_out, _ = _run_index(
        prefix,
        full_repo,
        full_cache,
        full_docs,
        timeout_sec,
        force_full=True,
        offline=offline,
        tier2_only=tier2_only,
    )
    if timed_out or rc not in (0, 2):
        return {
            "file": rel_path,
            "kind": kind,
            "passed": False,
            "reason": f"full edit-check index failed (rc={rc})",
        }

    inc_graph = json.loads((inc_docs / "graph.json").read_text(encoding="utf-8"))
    full_graph = json.loads((full_docs / "graph.json").read_text(encoding="utf-8"))
    equal = inc_graph == full_graph
    return {
        "file": rel_path,
        "kind": kind,
        "passed": equal,
        "reason": "ok" if equal else "graph.json diff",
    }


def _check_edit_equivalence(
    entry: CorpusEntry,
    repo_dir: Path,
    scratch_dir: Path,
    prefix: list[str],
    timeout_sec: int,
    *,
    edit_sample: int = 1,
    edit_seed: int = 0,
    offline: bool = True,
    tier2_only: bool = False,
) -> dict[str, Any]:
    base_dir = scratch_dir / "edit-check"
    inc_repo = base_dir / "inc" / entry.slug
    full_repo = base_dir / "full" / entry.slug
    for p in (inc_repo, full_repo):
        if p.exists():
            shutil.rmtree(p)
    inc_repo.parent.mkdir(parents=True, exist_ok=True)
    full_repo.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(repo_dir, inc_repo, symlinks=True)

    inc_cache = _clean_dir(base_dir / "cache-inc" / entry.slug)
    inc_docs = _clean_dir(base_dir / "docs-inc" / entry.slug)
    full_cache = _clean_dir(base_dir / "cache-full" / entry.slug)
    full_docs = _clean_dir(base_dir / "docs-full" / entry.slug)

    rc, _, _, timed_out, _ = _run_index(
        prefix,
        inc_repo,
        inc_cache,
        inc_docs,
        timeout_sec,
        force_full=True,
        offline=offline,
        tier2_only=tier2_only,
    )
    if timed_out or rc not in (0, 2):
        return {"passed": False, "reason": f"initial edit-check index failed (rc={rc})"}

    sources = _eligible_edit_sources(inc_repo)
    if not sources:
        return {"passed": True, "skipped": True, "reason": "no supported tracked source file"}

    if edit_sample <= 1 and edit_seed == 0:
        target = _synthetic_edit_target(sources)
        assert target is not None
        res = _run_single_edit_check(
            prefix,
            inc_repo,
            inc_cache,
            inc_docs,
            full_repo,
            full_cache,
            full_docs,
            str(target.relative_to(inc_repo)),
            "append",
            timeout_sec,
            offline=offline,
            tier2_only=tier2_only,
        )
        return {"passed": res["passed"], "edited_file": res["file"], "reason": res["reason"]}

    rng = random.Random(edit_seed)
    k = min(max(1, edit_sample), len(sources))
    sampled = rng.sample(sorted(sources, key=lambda p: p.as_posix()), k)
    edits: list[tuple[str, str]] = [(str(p.relative_to(inc_repo)), "append") for p in sampled]
    for candidate in sampled + [p for p in sources if p not in sampled]:
        spec = _RETURN_TYPE_PATTERNS.get(candidate.suffix)
        if spec is not None and spec[0].search(
            candidate.read_text(encoding="utf-8", errors="ignore")
        ):
            edits.append((str(candidate.relative_to(inc_repo)), "return_type"))
            break

    snap_repo = _clean_dir(base_dir / "snap-repo" / entry.slug)
    snap_cache = _clean_dir(base_dir / "snap-cache" / entry.slug)
    snap_docs = _clean_dir(base_dir / "snap-docs" / entry.slug)
    shutil.rmtree(snap_repo)
    shutil.rmtree(snap_cache)
    shutil.rmtree(snap_docs)
    shutil.copytree(inc_repo, snap_repo, symlinks=True)
    shutil.copytree(inc_cache, snap_cache, symlinks=True)
    shutil.copytree(inc_docs, snap_docs, symlinks=True)

    sample_results: list[dict[str, Any]] = []
    for idx, (rel_path, kind) in enumerate(edits):
        if idx > 0:
            for d in (inc_repo, inc_cache, inc_docs, full_cache, full_docs):
                if d.exists():
                    shutil.rmtree(d)
            shutil.copytree(snap_repo, inc_repo, symlinks=True)
            shutil.copytree(snap_cache, inc_cache, symlinks=True)
            shutil.copytree(snap_docs, inc_docs, symlinks=True)
            full_cache.mkdir(parents=True, exist_ok=True)
            full_docs.mkdir(parents=True, exist_ok=True)
        res = _run_single_edit_check(
            prefix,
            inc_repo,
            inc_cache,
            inc_docs,
            full_repo,
            full_cache,
            full_docs,
            rel_path,
            kind,
            timeout_sec,
            offline=offline,
            tier2_only=tier2_only,
        )
        sample_results.append(res)

    diffs = [r for r in sample_results if not r["passed"]]
    return {
        "passed": len(diffs) == 0,
        "edited_file": sample_results[0]["file"],
        "edited_files": [r["file"] for r in sample_results],
        "samples_checked": len(sample_results),
        "edit_seed": edit_seed,
        "diffs": diffs,
        "reason": "ok" if not diffs else f"graph.json diff ({len(diffs)}/{len(sample_results)})",
    }


def _resolve_keys_dir_entry(entry: CorpusEntry, keys_dir: Path) -> CorpusEntry:
    """Resolve and SHA-verify ``entry.key_path`` from ``keys_dir``."""
    resolved_dir = keys_dir.resolve()
    direct = resolved_dir / entry.track / f"{entry.slug}.json"
    if direct.is_file():
        key_file = direct
    else:
        matches = sorted(p for p in resolved_dir.rglob(f"{entry.slug}.json") if p.is_file())
        if not matches:
            raise FileNotFoundError(f"Missing key for {entry.slug!r} under {resolved_dir}")
        if len(matches) > 1:
            raise ValueError(f"Ambiguous key for {entry.slug!r} under {resolved_dir}: {matches}")
        key_file = matches[0]
    key_file = key_file.resolve()
    verify_key_sha256(key_file, entry.key_sha256)
    return replace(entry, key_path=str(key_file))


def _read_unit_tiers(db_path: Path) -> dict[str, int]:
    """Count indexed units by tier from ``index.db``."""
    if not db_path.exists():
        return {}
    counts: dict[str, int] = {}
    with IndexStore(db_path) as store:
        for rec in store.get_unit_records():
            tier_name = str(rec.get("tier") or "unknown")
            counts[tier_name] = counts.get(tier_name, 0) + 1
    return counts


def benchmark_repo(
    entry: CorpusEntry,
    scratch_dir: Path,
    timeout_sec: int,
    cmd_prefix: list[str] | None = None,
    *,
    repo_root: Path | None = None,
    edit_sample: int = 1,
    edit_seed: int = 0,
    tier1: bool = False,
) -> dict[str, Any]:
    """Run the full deterministic benchmark pipeline for a single repo."""
    prefix = cmd_prefix or [sys.executable, "-m", "arch_indexer.cli"]
    offline = not tier1
    tier2_only = not tier1
    repo_dir, _ = fetch_repo(entry, scratch_dir)
    cache_dir = _clean_dir(scratch_dir / "cache" / entry.slug)
    docs_dir = _clean_dir(scratch_dir / "docs" / entry.slug)
    rss_file = scratch_dir / "rss" / f"{entry.slug}.txt"

    rc, wall, rss, timed_out, err = _run_index(
        prefix,
        repo_dir,
        cache_dir,
        docs_dir,
        timeout_sec,
        force_full=True,
        offline=offline,
        tier2_only=tier2_only,
        rss_file=rss_file,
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

    rc2, _, _, timed_out2, _ = _run_index(
        prefix, repo_dir, cache_dir, docs_dir, timeout_sec, offline=offline, tier2_only=tier2_only
    )
    delta_path = RepoCachePaths.from_repo(repo_dir, cache_dir).index_delta_json
    delta_counts = json.loads(delta_path.read_text(encoding="utf-8")).get("counts", {})
    noop_ok = (
        not timed_out2
        and rc2 in (0, 2)
        and isinstance(delta_counts, dict)
        and bool(delta_counts)
        and all(v == 0 for v in delta_counts.values())
    )
    edit_eq = _check_edit_equivalence(
        entry,
        repo_dir,
        scratch_dir,
        prefix,
        timeout_sec,
        edit_sample=edit_sample,
        edit_seed=edit_seed,
        offline=offline,
        tier2_only=tier2_only,
    )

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
    audit_payload: dict[str, Any] | None = None
    if a_out.strip().startswith("{"):
        try:
            parsed = json.loads(a_out)
        except json.JSONDecodeError:
            audit_info["parse_error"] = True
        else:
            if isinstance(parsed, dict):
                audit_payload = parsed
                audit_info["ai_audit_keys"] = sorted(parsed.get("ai_audit", {}).keys())

    failures: list[str] = []
    if not noop_ok:
        failures.append(f"incremental no-op non-zero delta: {delta_counts}")
    if not edit_eq.get("passed"):
        failures.append(str(edit_eq.get("reason", "edit equivalence failed")))
    if a_to or a_rc != 0:
        failures.append(f"check-arch failed (rc={a_rc})")

    db_path = RepoCachePaths.from_repo(repo_dir, cache_dir).index_db
    unit_tiers = _read_unit_tiers(db_path)
    if not tier1:
        non_tier2 = {t: n for t, n in unit_tiers.items() if t != "tree-sitter" and n > 0}
        if non_tier2:
            failures.append(f"non-tree-sitter units in 2-only run: {non_tier2}")

    result: dict[str, Any] = {
        "slug": entry.slug,
        "track": entry.track,
        "status": "FAIL" if failures else "PASS",
        "failure_reason": "; ".join(failures),
        "cold_index": cold_info,
        "incremental_noop": {"passed": noop_ok, "counts": delta_counts},
        "edit_equivalence": edit_eq,
        "ai_audit": audit_info,
        "unit_tiers": unit_tiers,
    }

    if entry.key_path:
        base = repo_root or Path.cwd()
        key_file = (
            Path(entry.key_path) if Path(entry.key_path).is_absolute() else base / entry.key_path
        )
        if entry.key_sha256 or key_file.exists():
            key_data = verify_key_sha256(key_file, entry.key_sha256)
            result.update(
                score_repo(key_data, graph=graph, db_path=db_path, audit_payload=audit_payload)
            )
            result["reach"] = benchmark_reach(
                db_path,
                key_data.get("reach_queries", []),
                repo_dir=repo_dir,
                cli_prefix=prefix,
                run_cli=True,
            )

    return result


def run_benchmark(
    corpus_path: Path,
    scratch_dir: Path,
    out_path: Path,
    *,
    track: str | None = None,
    repos: list[str] | None = None,
    timeout_sec: int | None = None,
    cmd_prefix: list[str] | None = None,
    edit_sample: int = 1,
    edit_seed: int = 0,
    keys_dir: Path | None = None,
    tier1: bool = False,
) -> dict[str, Any]:
    """Execute benchmark over selected corpus entries and write schema v2.1 JSON."""
    entries = load_corpus(corpus_path, track=track, repos=repos)
    if keys_dir is not None:
        entries = [_resolve_keys_dir_entry(e, keys_dir) for e in entries]
    resolved_corpus = corpus_path.resolve()
    repo_root = (
        resolved_corpus.parent.parent if resolved_corpus.parent.name == "benchmarks" else Path.cwd()
    )
    effective_timeout = (600 if tier1 else 300) if timeout_sec is None else timeout_sec
    results: dict[str, dict[str, Any]] = {}
    for e in entries:
        try:
            results[e.slug] = benchmark_repo(
                e,
                scratch_dir,
                effective_timeout,
                cmd_prefix,
                repo_root=repo_root,
                edit_sample=edit_sample,
                edit_seed=edit_seed,
                tier1=tier1,
            )
        except Exception as exc:
            results[e.slug] = {
                "slug": e.slug,
                "track": e.track,
                "status": "FAIL",
                "failure_reason": f"{type(exc).__name__}: {exc}",
            }
    passed_count = sum(1 for r in results.values() if r["status"] == "PASS")
    key_changelog_total = sum(int(r.get("key_changelog_count", 0)) for r in results.values())
    payload: dict[str, Any] = {
        "schema_version": "2.1",
        "tier": "1-with-2-fallback" if tier1 else "2-only",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "nproc": os.cpu_count() or 1,
            "platform": platform.platform(),
            "runner_label": os.environ.get("RUNNER_LABEL", platform.node()),
        },
        "key_changelog_total": key_changelog_total,
        "repos": results,
        "totals": compute_totals(results),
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
    parser.add_argument("--track", choices=[*sorted(VALID_TRACKS), "all"], default=None)
    parser.add_argument("--repos", default=None, help="Comma-separated repo slugs")
    parser.add_argument("--compare", type=Path, default=None, help="Baseline JSON to compare")
    parser.add_argument(
        "--max-drop-pp",
        type=float,
        default=2.0,
        help="Max allowed recall/precision drop in percentage points (0.0 for strict mode)",
    )
    parser.add_argument(
        "--timeout-sec",
        type=int,
        default=None,
        help="Per-repo timeout in seconds (default: 600 with --tier1, 300 otherwise)",
    )
    parser.add_argument(
        "--edit-sample",
        type=int,
        default=1,
        help="Random non-test source files per repo for edit-equivalence (default: 1)",
    )
    parser.add_argument(
        "--edit-seed",
        type=int,
        default=0,
        help="RNG seed for --edit-sample file selection (default: 0)",
    )
    parser.add_argument(
        "--keys-dir",
        type=Path,
        default=None,
        help="Directory containing blind key JSON files (<dir>/<track>/<slug>.json)",
    )
    parser.add_argument(
        "--tier1",
        action="store_true",
        help="Allow Tier-1 SCIP indexing (omit --offline) with Tier-2 fallback",
    )
    parser.add_argument(
        "--waivers",
        type=Path,
        default=None,
        help="Path to waivers.toml for 50% recall floor enforcement",
    )
    args = parser.parse_args(argv)

    known_repos: set[str] | None = None
    if args.waivers is not None:
        if args.corpus.is_file():
            known_repos = {e.slug for e in load_corpus(args.corpus)}
        load_waivers(args.waivers, known_repos=known_repos)

    repo_list = [r.strip() for r in args.repos.split(",") if r.strip()] if args.repos else None
    payload = run_benchmark(
        args.corpus,
        args.scratch,
        args.out,
        track=args.track,
        repos=repo_list,
        timeout_sec=args.timeout_sec,
        edit_sample=args.edit_sample,
        edit_seed=args.edit_seed,
        keys_dir=args.keys_dir,
        tier1=args.tier1,
    )
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        if repo_list or (args.track and args.track != "all"):
            baseline["repos"] = {
                slug: res
                for slug, res in baseline.get("repos", {}).items()
                if slug in payload["repos"]
            }
        ok, report = compare_runs(
            baseline,
            payload,
            max_drop_pp=args.max_drop_pp,
            waivers_path=args.waivers,
            known_repos=known_repos,
        )
        print(report)
        return 0 if ok else 1
    if args.waivers is not None:
        floor_ok, floor_report = check_floors(payload, args.waivers, known_repos=known_repos)
        print(floor_report)
        return 0 if (floor_ok and payload["summary"]["failed"] == 0) else 1
    login_summary = format_login_summary(payload)
    if login_summary:
        print(login_summary)
    totals_summary = format_totals_summary(payload)
    if totals_summary:
        print(totals_summary)
    return 0 if payload["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
