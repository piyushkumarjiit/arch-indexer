#!/usr/bin/env python3
"""Telemetry harvester and precision/recall reporter for arch-indexer pr-check."""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Protocol

ALLOWED_AUTHOR_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
ARTIFACT_PREFIX = "arch-indexer-pr-check-"
REPORT_FILENAME = "pr-check-report.v1.json"
STICKY_MARKER = "<!-- arch-indexer:pr-check:v1 -->"

_LABEL_RE = re.compile(r"^\s*/arch-(tp|fp)\s+([0-9a-fA-F]{6,64})(?:\s+(.*))?$")
_MISS_RE = re.compile(r"^\s*/arch-miss\s+(\S+)(?:\s+(.*))?$")
_GH_ENDPOINT_RE = re.compile(r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9/_?=&.-]+\Z")


def _validate_gh_endpoint(endpoint: str) -> str:
    """Validate that a GitHub API endpoint targets a repository subpath safely."""
    if ".." in endpoint or not _GH_ENDPOINT_RE.match(endpoint):
        raise ValueError(f"Invalid GitHub API endpoint: {endpoint!r}")
    return endpoint


class GitHubClient(Protocol):
    """Minimal GitHub API interface for harvesting PR telemetry."""

    def list_pr_artifacts(self, repo: str) -> list[dict[str, Any]]: ...
    def download_artifact_report(self, repo: str, artifact_id: int) -> dict[str, Any] | None: ...
    def list_pr_comments(self, repo: str, pr_number: int) -> list[dict[str, Any]]: ...
    def get_pr_state(self, repo: str, pr_number: int) -> dict[str, Any]: ...


class GhCliClient:
    """GitHub client backed by the `gh` CLI."""

    def _gh_api_json(self, endpoint: str, paginate: bool = False) -> Any:
        endpoint = _validate_gh_endpoint(endpoint)
        if paginate:
            proc = subprocess.run(
                ["gh", "api", "--paginate", "--slurp", endpoint],
                capture_output=True,
                text=True,
                shell=False,
                check=False,
            )
        else:
            proc = subprocess.run(
                ["gh", "api", endpoint],
                capture_output=True,
                text=True,
                shell=False,
                check=False,
            )
        if proc.returncode != 0:
            raise RuntimeError(f"gh api {endpoint} failed: {proc.stderr.strip()}")
        return json.loads(proc.stdout or "null")

    def list_pr_artifacts(self, repo: str) -> list[dict[str, Any]]:
        pages = self._gh_api_json(f"/repos/{repo}/actions/artifacts?per_page=100", paginate=True)
        if not isinstance(pages, list):
            return []
        return [a for p in pages if isinstance(p, dict) for a in (p.get("artifacts") or [])]

    def download_artifact_report(self, repo: str, artifact_id: int) -> dict[str, Any] | None:
        endpoint = _validate_gh_endpoint(f"/repos/{repo}/actions/artifacts/{artifact_id}/zip")
        proc = subprocess.run(
            ["gh", "api", endpoint],
            capture_output=True,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            return None
        with zipfile.ZipFile(io.BytesIO(proc.stdout)) as zf:
            for name in zf.namelist():
                if name.endswith(REPORT_FILENAME):
                    return json.loads(zf.read(name).decode("utf-8"))
        return None

    def list_pr_comments(self, repo: str, pr_number: int) -> list[dict[str, Any]]:
        pages = self._gh_api_json(
            f"/repos/{repo}/issues/{pr_number}/comments?per_page=100", paginate=True
        )
        return (
            [c for p in pages if isinstance(p, list) for c in p] if isinstance(pages, list) else []
        )

    def get_pr_state(self, repo: str, pr_number: int) -> dict[str, Any]:
        data = self._gh_api_json(f"/repos/{repo}/pulls/{pr_number}")
        return data if isinstance(data, dict) else {}


def parse_slash_commands(
    comments: list[dict[str, Any]], repo: str, pr_number: int
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Extract authorized /arch-tp, /arch-fp, and /arch-miss commands from PR comments."""
    labels: dict[str, dict[str, Any]] = {}
    misses: list[dict[str, Any]] = []
    ordered = sorted(
        comments, key=lambda c: (str(c.get("created_at") or ""), int(c.get("id") or 0))
    )
    for comment in ordered:
        assoc = str(comment.get("author_association") or "").upper()
        body = str(comment.get("body") or "")
        if assoc not in ALLOWED_AUTHOR_ASSOCIATIONS or STICKY_MARKER in body:
            continue
        cid = int(comment.get("id") or 0)
        author = str((comment.get("user") or {}).get("login") or "")
        created_at = str(comment.get("created_at") or "")
        miss_idx = 0
        for line in body.splitlines():
            if m_label := _LABEL_RE.match(line):
                kind, fid, reason = m_label.groups()
                labels[fid.lower()] = {
                    "label": kind.lower(),
                    "label_reason": (reason or "").strip(),
                    "label_comment_id": cid,
                    "label_author": author,
                }
            elif m_miss := _MISS_RE.match(line):
                cat, desc = m_miss.groups()
                misses.append(
                    {
                        "comment_id": cid,
                        "miss_index": miss_idx,
                        "repo": repo,
                        "pr_number": pr_number,
                        "category": cat.strip(),
                        "description": (desc or "").strip(),
                        "author": author,
                        "author_association": assoc,
                        "created_at": created_at,
                    }
                )
                miss_idx += 1
    return labels, misses


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".jsonl.tmp")
    tmp.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")
    tmp.replace(path)


def _merge_records(
    existing: list[dict[str, Any]], incoming: list[dict[str, Any]], key_fn: Any
) -> tuple[list[dict[str, Any]], bool]:
    merged = {key_fn(r): r for r in existing}
    order = list(merged)
    changed = False
    for row in incoming:
        k = key_fn(row)
        if k not in merged:
            order.append(k)
            changed = True
        elif merged[k] != row:
            changed = True
        merged[k] = row
    return [merged[k] for k in order], changed


def harvest_repos(repos: list[str], out_dir: Path, client: GitHubClient) -> dict[str, int]:
    """Harvest PR check artifacts, comments, and merge state into JSONL files."""
    runs_in, findings_in, misses_in = [], [], []
    for repo in repos:
        pr_reports: dict[int, list[tuple[int, dict[str, Any]]]] = defaultdict(list)
        for art in client.list_pr_artifacts(repo):
            if not str(art.get("name") or "").startswith(ARTIFACT_PREFIX) or art.get("expired"):
                continue
            art_id = int(art["id"])
            rep = client.download_artifact_report(repo, art_id)
            if isinstance(rep, dict) and rep.get("run_id") and int(rep.get("pr_number") or 0) > 0:
                pr_reports[int(rep["pr_number"])].append((art_id, rep))

        for pr_num, items in sorted(pr_reports.items()):
            pr_state = client.get_pr_state(repo, pr_num)
            merged, merged_at = bool(pr_state.get("merged")), pr_state.get("merged_at")
            labels, misses = parse_slash_commands(
                client.list_pr_comments(repo, pr_num), repo, pr_num
            )
            misses_in.extend(misses)
            items.sort(key=lambda pair: str(pair[1].get("timestamp_utc") or ""))
            pre = [
                p
                for p in items
                if not merged_at or str(p[1].get("timestamp_utc") or "") <= str(merged_at)
            ]
            pre_ids = {str(p[1]["run_id"]) for p in pre}
            last_id = str(pre[-1][1]["run_id"]) if merged and pre else None
            last_fids = (
                {
                    str(f["finding_id"]).lower()
                    for f in (pre[-1][1].get("findings") or [])
                    if f.get("finding_id")
                }
                if merged and pre
                else set()
            )
            for art_id, rep in items:
                run_id, tv = str(rep["run_id"]), str(rep.get("tool_version") or "unknown")
                is_last = run_id == last_id
                runs_in.append(
                    {
                        **{
                            k: rep.get(k)
                            for k in ("base_sha", "head_sha", "timestamp_utc", "status")
                        },
                        "run_id": run_id,
                        "artifact_id": art_id,
                        "repo": repo,
                        "pr_number": pr_num,
                        "tool_version": tv,
                        "merged": merged,
                        "merged_at": merged_at,
                        "is_last_pre_merge": is_last,
                        "summary": rep.get("summary") or {},
                    }
                )
                for f in rep.get("findings") or []:
                    fid = str(f.get("finding_id") or "").lower()
                    if not fid:
                        continue
                    sup, lbl = bool(f.get("suppressed")), labels.get(fid) or {}
                    findings_in.append(
                        {
                            **{
                                k: f.get(k)
                                for k in ("file", "line", "symbol", "suppression_reason")
                            },
                            "run_id": run_id,
                            "finding_id": fid,
                            "repo": repo,
                            "pr_number": pr_num,
                            "tool_version": tv,
                            "head_sha": rep.get("head_sha"),
                            "timestamp_utc": rep.get("timestamp_utc"),
                            "category": f.get("category") or "UNKNOWN",
                            "severity": f.get("severity") or "unknown",
                            "in_diff": True if f.get("in_diff") is None else bool(f.get("in_diff")),
                            "suppressed": sup,
                            **{
                                k: lbl.get(k) for k in ("label", "label_reason", "label_comment_id")
                            },
                            "disappeared_before_merge": (
                                merged
                                and last_id is not None
                                and run_id in pre_ids
                                and not is_last
                                and not sup
                                and fid not in last_fids
                            ),
                        }
                    )

    specs = [
        ("runs.jsonl", runs_in, lambda r: r["run_id"]),
        ("findings.jsonl", findings_in, lambda f: (f["run_id"], f["finding_id"])),
        ("misses.jsonl", misses_in, lambda m: (m["comment_id"], m.get("miss_index") or 0)),
    ]
    counts: dict[str, int] = {}
    for fname, incoming, key_fn in specs:
        path = out_dir / fname
        merged_rows, changed = _merge_records(_load_jsonl(path), incoming, key_fn)
        if changed or not path.exists():
            _write_jsonl(path, merged_rows)
        counts[fname.split(".")[0]] = len(merged_rows)
    return counts


def _file_pattern(path: str) -> str:
    parts = [p for p in path.split("/") if p]
    if len(parts) <= 1:
        return path or "<unknown>"
    return f"{parts[0]}/{parts[1]}" if len(parts) == 2 else f"{parts[0]}/{parts[1]}/..."


def _format_group_table(
    title: str, col: str, findings: list[dict[str, Any]], key_fn: Any
) -> list[str]:
    buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "tp": 0, "fp": 0, "disappeared": 0}
    )
    for f in findings:
        if f.get("suppressed"):
            continue
        b = buckets[str(key_fn(f))]
        b["total"] += 1
        if f.get("label") in ("tp", "fp"):
            b[f["label"]] += 1
        if f.get("disappeared_before_merge"):
            b["disappeared"] += 1

    lines = [
        f"### {title}",
        "",
        f"| {col} | Findings | TP | FP | Labeled Precision | Disappeared (weak) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    if not buckets:
        return [*lines, "| (none) | 0 | 0 | 0 | N/A | 0 (0.0%) |", ""]
    for key in sorted(buckets):
        b = buckets[key]
        labeled = b["tp"] + b["fp"]
        prec = f"{(b['tp'] / labeled) * 100:.1f}%" if labeled else "N/A"
        disp = (b["disappeared"] / b["total"]) * 100 if b["total"] else 0.0
        lines.append(
            f"| {key} | {b['total']} | {b['tp']} | {b['fp']} "
            f"| {prec} | {b['disappeared']} ({disp:.1f}%) |"
        )
    return [*lines, ""]


def _dedupe_findings(
    findings: list[dict[str, Any]], runs: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    runs_by_id = {str(r.get("run_id") or ""): r for r in runs}
    latest: dict[tuple[str, str, int, str], tuple[tuple[bool, str, str], dict[str, Any]]] = {}
    for f in findings:
        rid = str(f.get("run_id") or "")
        run = runs_by_id.get(rid, {})
        merged_at = run.get("merged_at")
        ts = str(f.get("timestamp_utc") or run.get("timestamp_utc") or "")
        is_pre = not merged_at or ts <= str(merged_at)
        key = (
            str(f.get("tool_version") or "unknown"),
            str(f.get("repo") or "unknown"),
            int(f.get("pr_number") or 0),
            str(f.get("finding_id") or ""),
        )
        rank = (is_pre, ts, rid)
        if key not in latest or rank > latest[key][0]:
            latest[key] = (rank, f)
    return [pair[1] for pair in latest.values()]


def generate_report(out_dir: Path) -> str:
    """Build Markdown precision/recall tables from harvested JSONL telemetry."""
    runs, findings, misses = (
        _load_jsonl(out_dir / "runs.jsonl"),
        _load_jsonl(out_dir / "findings.jsonl"),
        _load_jsonl(out_dir / "misses.jsonl"),
    )
    deduped = _dedupe_findings(findings, runs)
    lines = [
        "# arch-indexer PR Check Telemetry Report",
        "",
        f"- Runs: {len(runs)}",
        f"- Findings: {len(findings)}",
        f"- Missed issues (`/arch-miss`): {len(misses)}",
        "",
    ]
    groups = [
        ("By tool_version (SHA)", "tool_version", lambda f: f.get("tool_version") or "unknown"),
        (
            "By tool_version & in_diff",
            "tool_version / in_diff",
            lambda f: (
                f"{f.get('tool_version') or 'unknown'} / {str(bool(f.get('in_diff'))).lower()}"
            ),
        ),
        ("By repo", "repo", lambda f: f.get("repo") or "unknown"),
        ("By category", "category", lambda f: f.get("category") or "UNKNOWN"),
        ("By in_diff", "in_diff", lambda f: "true" if f.get("in_diff") else "false"),
    ]
    for title, col, fn in groups:
        lines.extend(_format_group_table(title, col, deduped, fn))

    fp_clusters = Counter(
        (
            str(f.get("repo") or "unknown"),
            str(f.get("category") or "UNKNOWN"),
            _file_pattern(str(f.get("file") or "")),
        )
        for f in deduped
        if not f.get("suppressed") and f.get("label") == "fp"
    )
    miss_counts = Counter(
        (str(m.get("repo") or "unknown"), str(m.get("category") or "UNKNOWN")) for m in misses
    )
    for title, hdr, rows, empty in (
        (
            "### Top FP Clusters",
            "| Repo | Category | File Pattern | FP Count |\n|---|---|---|---:|",
            [f"| {r} | {c} | {p} | {n} |" for (r, c, p), n in fp_clusters.most_common(10)],
            "| (none) | - | - | 0 |",
        ),
        (
            "### Missed Issues (/arch-miss)",
            "| Repo | Category | Count |\n|---|---|---:|",
            [f"| {r} | {c} | {n} |" for (r, c), n in miss_counts.most_common()],
            "| (none) | - | 0 |",
        ),
    ):
        lines.extend([title, "", hdr, *(rows or [empty]), ""])
    return "\n".join(lines)


def main(argv: list[str] | None = None, client: GitHubClient | None = None) -> int:
    parser = argparse.ArgumentParser(description="Harvest arch-indexer pr-check telemetry.")
    parser.add_argument("--repos", action="append", help="Comma-separated owner/repo list.")
    parser.add_argument("--out-dir", required=True, help="Directory for JSONL telemetry files.")
    parser.add_argument(
        "--report", action="store_true", help="Print Markdown precision/recall report."
    )
    args = parser.parse_args(argv)
    out_dir = Path(args.out_dir)
    repos = [s.strip() for item in (args.repos or []) for s in item.split(",") if s.strip()]
    if repos:
        harvest_repos(repos, out_dir, client if client is not None else GhCliClient())
    elif not args.report:
        parser.error("--repos is required unless --report is specified")
    if args.report:
        print(generate_report(out_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
