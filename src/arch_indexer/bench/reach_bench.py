"""In-process reach query benchmarker for arch-indexer."""

from __future__ import annotations

import sqlite3
import statistics
import sys
import time
from pathlib import Path
from typing import Any

from arch_indexer.bench.score import _files_match, _symbols_match, normalize_route_path
from arch_indexer.reach import QueryError, query_reach


def _chain_matches_query(chain: dict[str, Any], expected_ep: str, min_hops: int) -> bool:
    edges = chain.get("edges") or []
    if len(edges) < min_hops:
        return False
    if not expected_ep:
        return True
    ep = chain.get("entrypoint") or {}
    route = str(ep.get("route_or_trigger") or "")
    sym = str(ep.get("symbol_fqname") or "")
    if expected_ep.startswith("/"):
        return bool(route and normalize_route_path(route) == normalize_route_path(expected_ep))
    if ":" in expected_ep and "::" not in expected_ep:
        prefix, rest = expected_ep.split(":", 1)
        if ep.get("kind") == "event" and rest and "/" not in prefix and route == rest:
            return True
        ep_file = str(ep.get("file_path") or "")
        if (
            ep_file
            and rest
            and _files_match(prefix, ep_file)
            and (route == rest or (sym and _symbols_match(rest, sym)))
        ):
            return True
    return bool(sym and _symbols_match(expected_ep, sym)) or (route == expected_ep)


def benchmark_reach(
    db_path: Path,
    reach_queries: list[dict[str, Any]],
    *,
    repo_dir: Path | None = None,
    cli_prefix: list[str] | None = None,
    run_cli: bool = False,
) -> dict[str, Any]:
    """Time ``reach_queries`` in-process via ``query_reach`` (1 warmup + 3 timed calls)."""
    if not reach_queries:
        return {
            "passed": True,
            "queries_total": 0,
            "queries_passed": 0,
            "max_median_ms": 0.0,
            "results": [],
        }

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    results: list[dict[str, Any]] = []
    try:
        for q in reach_queries:
            qid = str(q.get("id") or "")
            target = str(q.get("target_symbol") or "")
            expected_ep = str(q.get("expected_entrypoint_path") or "")
            min_hops = int(q.get("min_hops") or 0)

            timings_ms: list[float] = []
            res: dict[str, Any] | None = None
            err_msg: str | None = None
            try:
                query_reach(conn, target, repo=repo_dir)
                for _ in range(3):
                    t0 = time.perf_counter()
                    res = query_reach(conn, target, repo=repo_dir)
                    timings_ms.append((time.perf_counter() - t0) * 1000.0)
            except QueryError as exc:
                err_msg = str(exc)

            median_ms = round(statistics.median(timings_ms), 3) if timings_ms else 0.0
            chains = (res or {}).get("chains", [])
            matched = any(_chain_matches_query(c, expected_ep, min_hops) for c in chains)

            entry: dict[str, Any] = {
                "id": qid,
                "target_symbol": target,
                "passed": matched and err_msg is None,
                "median_ms": median_ms,
                "chains_found": len(chains),
            }
            if err_msg is not None:
                entry["error"] = err_msg

            if run_cli and repo_dir is not None:
                from arch_indexer.bench.run import run_timed_cmd

                prefix = cli_prefix or [sys.executable, "-m", "arch_indexer.cli"]
                cmd = [*prefix, "query", "reach", target, "--repo", str(repo_dir), "--json"]
                _, cli_wall_s, _, _, _, _ = run_timed_cmd(cmd, timeout_sec=60)
                entry["cli_wall_ms"] = round(cli_wall_s * 1000.0, 2)

            results.append(entry)
    finally:
        conn.close()

    passed_count = sum(1 for r in results if r["passed"])
    return {
        "passed": passed_count == len(results),
        "queries_total": len(results),
        "queries_passed": passed_count,
        "max_median_ms": max((r["median_ms"] for r in results), default=0.0),
        "results": results,
    }
