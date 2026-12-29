# SPDX-License-Identifier: FSL-1.1-ALv2
"""Base-vs-head PR architectural diff engine (``arch-indexer pr-check``)."""

from __future__ import annotations

import fnmatch
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from arch_indexer.blast_radius import compute_blast_radius
from arch_indexer.checks.ai_audit import _is_infra_path, _is_public_allowlisted_route
from arch_indexer.checks.arch import ArchCheckReport, _resolve_mod_to_part, check_arch
from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_OPTIONAL,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    has_column,
    load_allow_anonymous_routes,
    resolve_route_auth_status,
    split_http_methods,
)
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.parts import _slugify_part
from arch_indexer.core.rule_engine import REPO_CONFIG_NAME, load_rule_overrides
from arch_indexer.core.source_scope import in_scope, is_test_path, matches_any_glob
from arch_indexer.core.store import IndexStore
from arch_indexer.core.toolchain import GRADLE_BUILD_FILES, is_gateway_config_file, is_infra_file
from arch_indexer.indexer import EXIT_ERROR, run_index
from arch_indexer.storage.state import RepoSnapshot, compute_delta, symbol_key

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_ORIGIN_SLUG_RE = re.compile(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?/?$")
_CODE_SUFFIXES = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java", ".go", ".rs", ".cs")
_PROJECT_IDL_SUFFIXES = (".csproj", ".sln", ".proto")
_MAX_OPENAPI_PROBE_BYTES = 2_000_000


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise ValueError(
            f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc.stdout.strip()


def _resolve_tool_version(override: str | None) -> str:
    if override and override.strip():
        return override.strip()
    pkg_root = Path(__file__).resolve().parents[3]
    if (pkg_root / ".git").exists():
        try:
            return _git(pkg_root, "rev-parse", "HEAD")
        except ValueError:
            pass
    try:
        return importlib.metadata.version("arch-indexer")
    except importlib.metadata.PackageNotFoundError:
        return "0.1.0"


def _resolve_repo_slug(repo: Path, override: str | None) -> str:
    if override and override.strip():
        return override.strip()
    try:
        match = _ORIGIN_SLUG_RE.search(_git(repo, "config", "--get", "remote.origin.url"))
        if match:
            return match.group(1)
    except ValueError:
        pass
    return repo.name


def _parse_name_status(repo: Path, base_sha: str, head_sha: str) -> tuple[set[str], dict[str, str]]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "-M", "--name-status", "-z", f"{base_sha}..{head_sha}"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(proc.stderr.decode("utf-8", errors="replace").strip() or "git diff failed")
    tokens = [t for t in proc.stdout.decode("utf-8", errors="replace").split("\0") if t]
    changed_files: set[str] = set()
    rename_map: dict[str, str] = {}
    i = 0
    while i < len(tokens):
        code = tokens[i][0]
        if code in ("R", "C") and i + 2 < len(tokens):
            if code == "R":
                rename_map[tokens[i + 1]] = tokens[i + 2]
            changed_files.add(tokens[i + 2])
            i += 3
        elif i + 1 < len(tokens):
            changed_files.add(tokens[i + 1])
            i += 2
        else:
            i += 1
    return changed_files, rename_map


def _parse_changed_lines(repo: Path, base_sha: str, head_sha: str) -> dict[str, set[int]]:
    out = _git(repo, "diff", "-M", "-U0", f"{base_sha}..{head_sha}")
    changed_lines: dict[str, set[int]] = {}
    current_file: str | None = None
    in_header = False
    for line in out.splitlines():
        if line.startswith("diff --git "):
            current_file = None
            in_header = True
        elif in_header and line.startswith("+++ "):
            target = line[4:].strip()
            current_file = None if target == "/dev/null" else target.removeprefix("b/")
            in_header = False
        elif line.startswith("@@ ") and current_file is not None:
            in_header = False
            match = _HUNK_RE.match(line)
            if match:
                start = int(match.group(1))
                count = int(match.group(2)) if match.group(2) is not None else 1
                changed_lines.setdefault(current_file, set()).update(
                    range(start, start + max(count, 1))
                )
    return changed_lines


def _is_openapi_spec_text(rel: str, text: str) -> bool:
    if "openapi" not in text and "swagger" not in text:
        return False
    try:
        doc = json.loads(text) if rel.lower().endswith(".json") else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError):
        return False
    if not isinstance(doc, dict):
        return False
    oas = str(doc.get("openapi") or "")
    swg = str(doc.get("swagger") or "")
    return oas.startswith("3.") or swg.startswith("2.")


def _read_git_blob_text(repo: Path, rev: str, rel: str, max_bytes: int) -> str | None:
    spec = f"{rev}:{rel}"
    size_proc = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "-s", spec],
        capture_output=True,
        text=True,
        check=False,
    )
    if size_proc.returncode != 0:
        return None
    try:
        if int(size_proc.stdout.strip()) > max_bytes:
            return None
    except ValueError:
        return None
    blob_proc = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "-p", spec],
        capture_output=True,
        check=False,
    )
    if blob_proc.returncode != 0:
        return None
    return blob_proc.stdout.decode("utf-8", errors="replace")


def _is_openapi_spec_file(
    rel: str, full: Path, *, repo: Path | None = None, base_sha: str | None = None
) -> bool:
    """Return True if ``full`` (or ``base_sha:rel``) is an OpenAPI 3.x / Swagger 2.x spec.

    Both YAML and JSON specs are recognised.
    """
    if not rel.lower().endswith((".yaml", ".yml", ".json")):
        return False
    if full.is_file():
        try:
            if full.stat().st_size <= _MAX_OPENAPI_PROBE_BYTES:
                text = full.read_text(encoding="utf-8", errors="replace")
                if _is_openapi_spec_text(rel, text):
                    return True
        except OSError:
            pass
    if repo is not None and base_sha is not None:
        base_text = _read_git_blob_text(repo, base_sha, rel, _MAX_OPENAPI_PROBE_BYTES)
        if base_text is not None and _is_openapi_spec_text(rel, base_text):
            return True
    return False


def _is_code_or_config_file(
    rel: str, repo: Path, docs_dir: str, base_sha: str | None = None
) -> bool:
    norm_docs = docs_dir.strip("/")
    overview_rel = f"{norm_docs}/arch/overview.json" if norm_docs else "arch/overview.json"
    if rel in (REPO_CONFIG_NAME, overview_rel) or is_gateway_config_file(rel):
        return True
    base = os.path.basename(rel)
    if (
        rel.endswith(_CODE_SUFFIXES)
        or rel.lower().endswith(_PROJECT_IDL_SUFFIXES)
        or base
        in (
            "pyproject.toml",
            "setup.py",
            "package.json",
            "pom.xml",
            "go.mod",
            "Cargo.toml",
            "Cargo.lock",
            "Directory.Build.props",
            "Directory.Packages.props",
            "packages.config",
            *GRADLE_BUILD_FILES,
        )
        or fnmatch.fnmatch(base, "requirements*.txt")
        or fnmatch.fnmatch(base, "tsconfig*.json")
    ):
        return True
    full = repo / rel
    if _is_openapi_spec_file(rel, full, repo=repo, base_sha=base_sha):
        return True
    return is_infra_file(rel, full_path=full if full.is_file() else None)


def _extract_base_archive(repo: Path, base_sha: str, dest: Path) -> None:
    proc = subprocess.Popen(
        ["git", "-C", str(repo), "archive", "--format=tar", base_sha],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            tf.extractall(dest, filter="data")
    finally:
        proc.stdout.close()
    stderr = proc.stderr.read().decode("utf-8", errors="replace").strip() if proc.stderr else ""
    if proc.wait() != 0:
        raise ValueError(f"git archive failed for {base_sha}: {stderr}")


def _copy_overview(repo_root: Path, docs_dir: str, out_docs: Path) -> None:
    src = repo_root / docs_dir / "arch" / "overview.json"
    if src.is_file():
        dst = out_docs / "arch" / "overview.json"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _secret_digest(root: Path, rel_path: str, line_no: int) -> str:
    try:
        lines = (root / rel_path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    raw = lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]


def _rename_snapshot(snapshot: RepoSnapshot, rename_map: Mapping[str, str]) -> RepoSnapshot:
    if not rename_map:
        return snapshot
    files = {
        rename_map.get(p, p): {**rec, "path": rename_map.get(p, p)}
        for p, rec in snapshot.files.items()
    }
    symbols: dict[str, list[dict[str, Any]]] = {}
    for recs in snapshot.symbols.values():
        for rec in recs:
            np = rename_map.get(rec["file_path"], rec["file_path"])
            symbols.setdefault(symbol_key(np, rec["fqname"], rec["kind"]), []).append(
                {**rec, "file_path": np}
            )
    return RepoSnapshot(files=files, symbols={k: tuple(v) for k, v in symbols.items()})


def _iter_keyed_items(
    report: ArchCheckReport,
    root: Path,
    rename_map: Mapping[str, str],
) -> list[tuple[str, str, str, str, int, str, str, dict[str, Any]]]:
    """Return ``(cat, sev, stable_key, file, line, sym, msg, details)`` for 7 categories."""
    ai = report.ai_audit or {}
    items: list[tuple[str, str, str, str, int, str, str, dict[str, Any]]] = []
    for r in ai.get("unprotected_mutating_routes", ()):
        fp, sym = rename_map.get(r["file"], r["file"]), str(r.get("symbol_fqname") or "")
        items.append(
            (
                "NEW_UNPROTECTED_MUTATING_ROUTE",
                "high",
                f"{fp}|{r['method']}|{r['route']}|{sym}",
                fp,
                int(r.get("line") or 0),
                sym,
                f"{r['method']} {r['route']} has no auth middleware "
                f"({r.get('protected_siblings', 0)} protected siblings)",
                {
                    "method": r["method"],
                    "route": r["route"],
                    "protected_siblings": r.get("protected_siblings", 0),
                },
            )
        )
    for s in ai.get("potential_secrets", ()):
        orig, line, kind = s["file"], int(s.get("line") or 0), str(s["kind"])
        fp = rename_map.get(orig, orig)
        items.append(
            (
                "NEW_POTENTIAL_SECRET",
                "high",
                f"{fp}|{kind}|{_secret_digest(root, orig, line)}",
                fp,
                line,
                "",
                f"Potential {kind} secret detected in {fp}:{line}",
                {"kind": kind},
            )
        )
    for v in report.rule_violations:
        fp = rename_map.get(str(v.get("file") or ""), str(v.get("file") or ""))
        items.append(
            (
                "NEW_FORBIDDEN_DEPENDENCY",
                "high",
                f"{v['rule']}|{v['source_node']}|{v['target_node']}|{v['edge_kind']}|{fp}",
                fp,
                int(v.get("line") or 0),
                str(v.get("source_node") or ""),
                f"Forbidden dependency '{v['rule']}': {v['source_node']} -> {v['target_node']}",
                {"rule": v["rule"], "edge_kind": v["edge_kind"]},
            )
        )
    for m in report.dead_modules:
        mid, mpath = str(m["module_id"]), str(m.get("path") or ".")
        items.append(
            (
                "NEW_DEAD_MODULE",
                "medium",
                mid,
                mpath,
                0,
                "",
                f"Dead/unreachable module {mid} ({mpath})",
                {"module_id": mid, "language": m.get("language", "unknown")},
            )
        )
    for r in ai.get("dead_fe_routes", ()):
        fp = rename_map.get(r["file"], r["file"])
        items.append(
            (
                "NEW_DEAD_FE_ROUTE",
                "medium",
                f"{fp}|{r['method']}|{r['route']}",
                fp,
                int(r.get("line") or 0),
                "",
                f"Frontend route {r['method']} {r['route']} has no matching backend handler",
                {"method": r["method"], "route": r["route"]},
            )
        )
    for h in ai.get("unwired_handlers", ()):
        fp, sym = rename_map.get(h["file"], h["file"]), str(h.get("symbol_fqname") or "")
        items.append(
            (
                "NEW_UNWIRED_HANDLER",
                "low",
                f"{fp}|{h['method']}|{h['route']}|{sym}",
                fp,
                int(h.get("line") or 0),
                sym,
                f"Backend handler {h['method']} {h['route']} has no frontend caller",
                {"method": h["method"], "route": h["route"]},
            )
        )
    for ep in report.orphan_entrypoints:
        fp = rename_map.get(str(ep.get("file") or ""), str(ep.get("file") or ""))
        items.append(
            (
                "NEW_ORPHAN_ENTRYPOINT",
                "low",
                f"{ep['node_id']}|{fp}",
                fp,
                int(ep.get("line") or 0),
                "",
                f"Orphan entrypoint {ep['node_id']} has no incoming or outgoing edges",
                {"node_id": ep["node_id"]},
            )
        )
    return items


def _collect_findings(
    base_report: ArchCheckReport,
    base_root: Path,
    head_report: ArchCheckReport,
    head_root: Path,
    head_graph: Mapping[str, Any],
    rename_map: Mapping[str, str],
    changed_files: set[str],
    changed_lines: Mapping[str, set[int]],
    changed_symbols: set[str],
) -> tuple[list[dict[str, Any]], int]:
    base_items = _iter_keyed_items(base_report, base_root, rename_map)
    base_keys = {(cat, skey) for cat, _, skey, *_ in base_items}
    base_sccs = [frozenset(str(m) for m in s["modules"]) for s in base_report.sccs]
    preexisting_count = len(base_items) + len(base_sccs)

    mod_files: dict[str, set[str]] = {}
    for f in head_graph.get("files", ()):
        if isinstance(f, Mapping) and f.get("module_id") and f.get("path"):
            mod_files.setdefault(str(f["module_id"]), set()).add(str(f["path"]))

    findings: list[dict[str, Any]] = []
    for cat, sev, skey, fp, line, sym, msg, details in _iter_keyed_items(
        head_report, head_root, {}
    ):
        if (cat, skey) in base_keys:
            continue
        if cat == "NEW_DEAD_MODULE":
            mfiles = mod_files.get(skey, set())
            in_diff = bool(mfiles & changed_files) or (
                fp != "."
                and any(cf == fp or cf.startswith(fp.rstrip("/") + "/") for cf in changed_files)
            )
        elif cat in ("NEW_UNPROTECTED_MUTATING_ROUTE", "NEW_UNWIRED_HANDLER"):
            in_diff = line in changed_lines.get(fp, ()) or (bool(sym) and sym in changed_symbols)
        elif cat in ("NEW_DEAD_FE_ROUTE", "NEW_ORPHAN_ENTRYPOINT"):
            in_diff = (line in changed_lines.get(fp, ())) if line > 0 else (fp in changed_files)
        elif cat == "NEW_FORBIDDEN_DEPENDENCY":
            in_diff = fp in changed_files and (line <= 0 or line in changed_lines.get(fp, ()))
        else:
            in_diff = line in changed_lines.get(fp, ())
        findings.append(
            {
                "finding_id": hashlib.sha256(f"{cat}|{skey}".encode()).hexdigest()[:12],
                "category": cat,
                "severity": sev,
                "in_diff": in_diff,
                "file": fp,
                "line": line,
                "symbol": sym,
                "message": msg,
                "details": details,
                "suppressed": False,
                "suppression_reason": None,
            }
        )

    for scc in head_report.sccs:
        h_set = frozenset(str(m) for m in scc["modules"])
        if any(h_set <= b_set for b_set in base_sccs):
            continue
        mods = sorted(h_set)
        expanded = sorted(set().union(*(b for b in base_sccs if b < h_set)))
        details = {"modules": mods, **({"expanded_from": expanded} if expanded else {})}
        scc_files = set().union(*(mod_files.get(m, set()) for m in h_set))
        skey = ",".join(mods)
        findings.append(
            {
                "finding_id": hashlib.sha256(f"NEW_DEPENDENCY_CYCLE|{skey}".encode()).hexdigest()[
                    :12
                ],
                "category": "NEW_DEPENDENCY_CYCLE",
                "severity": "medium",
                "in_diff": bool(scc_files & changed_files),
                "file": sorted(scc_files)[0] if scc_files else "",
                "line": 0,
                "symbol": "",
                "message": f"Dependency cycle among {len(mods)} modules: {', '.join(mods[:5])}",
                "details": details,
                "suppressed": False,
                "suppression_reason": None,
            }
        )
    return findings, preexisting_count


def _make_finding(
    cat: str,
    sev: str,
    skey: str,
    fp: str,
    line: int,
    sym: str,
    msg: str,
    details: dict[str, Any],
    *,
    in_diff: bool,
) -> dict[str, Any]:
    return {
        "finding_id": hashlib.sha256(f"{cat}|{skey}".encode()).hexdigest()[:12],
        "category": cat,
        "severity": sev,
        "in_diff": in_diff,
        "file": fp,
        "line": line,
        "symbol": sym,
        "message": msg,
        "details": details,
        "suppressed": False,
        "suppression_reason": None,
    }


@dataclass(frozen=True)
class _RouteInfo:
    file: str
    method: str
    route: str
    handler: str
    line: int
    is_partial: bool
    status: str
    reason: str | None


def _build_route_info(
    row: Mapping[str, Any],
    allow_anon: set[tuple[str, str, str]],
    rename_map: Mapping[str, str],
) -> _RouteInfo:
    raw_fp = str(row.get("file_path") or "")
    fp = rename_map.get(raw_fp, raw_fp)
    method = str(row.get("method") or "").strip().upper() or "ANY"
    route = str(row.get("route_or_trigger") or "")
    handler = str(row.get("symbol_fqname") or row.get("name") or "")
    confidence = str(row.get("confidence") or "").strip().lower()
    reason = row.get("auth_status_reason")
    return _RouteInfo(
        file=fp,
        method=method,
        route=route,
        handler=handler,
        line=int(row.get("line") or 0),
        is_partial=(confidence == "partial"),
        status=resolve_route_auth_status(row, allow_anonymous_routes=allow_anon),
        reason=str(reason) if isinstance(reason, str) and reason else None,
    )


def _has_login_facts(conn: sqlite3.Connection, http_rows: Sequence[Mapping[str, Any]]) -> bool:
    if not has_column(conn, "entrypoints", "auth_status"):
        return False
    return not (http_rows and all(row.get("auth_status") is None for row in http_rows))


def _is_allow_anonymous(
    fp: str, method: str, route: str, allow_anon: set[tuple[str, str, str]]
) -> bool:
    if (fp, method, route) in allow_anon:
        return True
    return any((fp, m, route) in allow_anon for m in split_http_methods(method))


def _pair_unique_by_key(
    b_indices: Sequence[int],
    h_indices: Sequence[int],
    b_routes: Sequence[_RouteInfo],
    h_routes: Sequence[_RouteInfo],
    key_fn: Any,
    matched_b: set[int],
    matched_h: set[int],
    pairs: list[tuple[int, int]],
) -> None:
    b_buckets: dict[Any, list[int]] = {}
    h_buckets: dict[Any, list[int]] = {}
    for bi in b_indices:
        if bi in matched_b:
            continue
        k = key_fn(b_routes[bi])
        if k is not None:
            b_buckets.setdefault(k, []).append(bi)
    for hi in h_indices:
        if hi in matched_h:
            continue
        k = key_fn(h_routes[hi])
        if k is not None:
            h_buckets.setdefault(k, []).append(hi)
    for k, b_list in b_buckets.items():
        h_list = h_buckets.get(k)
        if h_list and len(b_list) == 1 and len(h_list) == 1:
            bi, hi = b_list[0], h_list[0]
            matched_b.add(bi)
            matched_h.add(hi)
            pairs.append((bi, hi))


def _compare_route_auth(
    base_rows: Sequence[Mapping[str, Any]],
    head_rows: Sequence[Mapping[str, Any]],
    *,
    base_allow_anon: set[tuple[str, str, str]],
    head_allow_anon: set[tuple[str, str, str]],
    rename_map: Mapping[str, str],
    changed_files: set[str],
    changed_lines: Mapping[str, set[int]],
    changed_symbols: set[str],
) -> list[dict[str, Any]]:
    b_routes = [_build_route_info(r, base_allow_anon, rename_map) for r in base_rows]
    h_routes = [_build_route_info(r, head_allow_anon, {}) for r in head_rows]

    matched_b: set[int] = set()
    matched_h: set[int] = set()
    handled_ambiguous_h: set[int] = set()
    pairs: list[tuple[int, int]] = []
    findings: list[dict[str, Any]] = []

    # Tier 1: exact (method, route) for non-partial routes.
    b_by_addr: dict[tuple[str, str], list[int]] = {}
    h_by_addr: dict[tuple[str, str], list[int]] = {}
    for idx, r in enumerate(b_routes):
        if not r.is_partial:
            b_by_addr.setdefault((r.method, r.route), []).append(idx)
    for idx, r in enumerate(h_routes):
        if not r.is_partial:
            h_by_addr.setdefault((r.method, r.route), []).append(idx)

    ambiguous_buckets: list[tuple[list[int], list[int]]] = []

    for addr, b_idxs in b_by_addr.items():
        h_idxs = h_by_addr.get(addr)
        if not h_idxs:
            continue
        if len(b_idxs) == 1 and len(h_idxs) == 1:
            bi, hi = b_idxs[0], h_idxs[0]
            matched_b.add(bi)
            matched_h.add(hi)
            pairs.append((bi, hi))
            continue

        # Duplicate (method, route): pair by (file, handler), then file, then handler.
        _pair_unique_by_key(
            b_idxs,
            h_idxs,
            b_routes,
            h_routes,
            lambda r: (r.file, r.handler) if r.file and r.handler else None,
            matched_b,
            matched_h,
            pairs,
        )
        _pair_unique_by_key(
            b_idxs,
            h_idxs,
            b_routes,
            h_routes,
            lambda r: r.file or None,
            matched_b,
            matched_h,
            pairs,
        )
        _pair_unique_by_key(
            b_idxs,
            h_idxs,
            b_routes,
            h_routes,
            lambda r: r.handler or None,
            matched_b,
            matched_h,
            pairs,
        )
        rem_b = [bi for bi in b_idxs if bi not in matched_b]
        rem_h = [hi for hi in h_idxs if hi not in matched_h]
        if rem_b and rem_h:
            ambiguous_buckets.append((rem_b, rem_h))

    # Tier 2: fallback (file, handler, method) for unmatched routes (including partial).
    rem_b_all = [i for i in range(len(b_routes)) if i not in matched_b]
    rem_h_all = [i for i in range(len(h_routes)) if i not in matched_h]
    _pair_unique_by_key(
        rem_b_all,
        rem_h_all,
        b_routes,
        h_routes,
        lambda r: (r.file, r.handler, r.method) if r.file and r.handler else None,
        matched_b,
        matched_h,
        pairs,
    )

    for bucket_b, bucket_h in ambiguous_buckets:
        rem_b = [bi for bi in bucket_b if bi not in matched_b]
        rem_h = [hi for hi in bucket_h if hi not in matched_h]
        if len(rem_b) == 1 and len(rem_h) == 1:
            bi, hi = rem_b[0], rem_h[0]
            matched_b.add(bi)
            matched_h.add(hi)
            pairs.append((bi, hi))
        elif rem_b and rem_h:
            for bi in rem_b:
                matched_b.add(bi)
            for hi in rem_h:
                handled_ambiguous_h.add(hi)
            if any(b_routes[bi].status == AUTH_STATUS_PROTECTED for bi in rem_b):
                for hi in rem_h:
                    hr = h_routes[hi]
                    if hr.status in (
                        AUTH_STATUS_PUBLIC,
                        AUTH_STATUS_OPTIONAL,
                        AUTH_STATUS_NOT_DETERMINED,
                    ):
                        skey = f"{hr.file}|{hr.method}|{hr.route}|{hr.handler}"
                        findings.append(
                            _make_finding(
                                "ROUTE_AUTH_UNPROVEN",
                                "low",
                                skey,
                                hr.file,
                                hr.line,
                                hr.handler,
                                f"{hr.method} {hr.route} could not prove login on head "
                                "(ambiguous route pairing)",
                                {
                                    "method": hr.method,
                                    "route": hr.route,
                                    "head_status": hr.status,
                                    "reason": "ambiguous_pairing",
                                },
                                in_diff=True,
                            )
                        )

    for bi, hi in pairs:
        br, hr = b_routes[bi], h_routes[hi]
        if br.status != AUTH_STATUS_PROTECTED:
            continue
        skey = f"{hr.file}|{hr.method}|{hr.route}|{hr.handler}"
        if hr.status in (AUTH_STATUS_PUBLIC, AUTH_STATUS_OPTIONAL):
            findings.append(
                _make_finding(
                    "ROUTE_LOST_AUTH",
                    "high",
                    skey,
                    hr.file,
                    hr.line,
                    hr.handler,
                    f"{hr.method} {hr.route} lost login check (was protected, now {hr.status})",
                    {
                        "method": hr.method,
                        "route": hr.route,
                        "base_status": br.status,
                        "head_status": hr.status,
                    },
                    in_diff=True,
                )
            )
        elif hr.status == AUTH_STATUS_NOT_DETERMINED:
            reason_str = hr.reason or "unknown"
            findings.append(
                _make_finding(
                    "ROUTE_AUTH_UNPROVEN",
                    "low",
                    skey,
                    hr.file,
                    hr.line,
                    hr.handler,
                    f"{hr.method} {hr.route} could not prove login on head ({reason_str})",
                    {
                        "method": hr.method,
                        "route": hr.route,
                        "base_status": br.status,
                        "head_status": hr.status,
                        "reason": reason_str,
                    },
                    in_diff=True,
                )
            )

    for hi, hr in enumerate(h_routes):
        if hi in matched_h or hi in handled_ambiguous_h:
            continue
        if hr.status not in (AUTH_STATUS_PUBLIC, AUTH_STATUS_OPTIONAL):
            continue
        if _is_allow_anonymous(hr.file, hr.method, hr.route, head_allow_anon):
            continue
        if _is_public_allowlisted_route(hr.route) or _is_infra_path(hr.route):
            continue
        in_diff = (
            hr.line in changed_lines.get(hr.file, ())
            or (bool(hr.handler) and hr.handler in changed_symbols)
            or hr.file in changed_files
        )
        skey = f"{hr.file}|{hr.method}|{hr.route}|{hr.handler}"
        findings.append(
            _make_finding(
                "NEW_OPEN_ROUTE",
                "medium",
                skey,
                hr.file,
                hr.line,
                hr.handler,
                f"New open route {hr.method} {hr.route} ({hr.status}) without login check",
                {
                    "method": hr.method,
                    "route": hr.route,
                    "head_status": hr.status,
                },
                in_diff=in_diff,
            )
        )
    return findings


def _evidence_file(rec: Mapping[str, Any]) -> str:
    ev = rec.get("evidence")
    if isinstance(ev, Sequence) and not isinstance(ev, (str, bytes)) and ev:
        first = str(ev[0])
        if ":" in first:
            head, tail = first.rsplit(":", 1)
            if tail.isdigit():
                return head
        return first
    return ""


def _collect_new_boundary_findings(
    base_graph: Mapping[str, Any], head_graph: Mapping[str, Any]
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    base_ds = {str(r["id"]) for r in base_graph.get("data_stores", ()) if isinstance(r, Mapping)}
    for rec in sorted(
        (r for r in head_graph.get("data_stores", ()) if isinstance(r, Mapping)),
        key=lambda r: str(r["id"]),
    ):
        bid = str(rec["id"])
        if bid in base_ds:
            continue
        label = str(rec.get("label") or bid)
        findings.append(
            _make_finding(
                "NEW_DATA_STORE",
                "low",
                bid,
                _evidence_file(rec),
                0,
                "",
                f"New data store introduced: {label} ({bid})",
                {"boundary_id": bid, "kind": str(rec.get("kind") or ""), "label": label},
                in_diff=True,
            )
        )

    base_ext = {
        str(r["id"])
        for r in (
            *base_graph.get("external_sinks", ()),
            *base_graph.get("unlinked_external_sinks", ()),
        )
        if isinstance(r, Mapping)
    }
    head_ext_recs: dict[str, Mapping[str, Any]] = {}
    for rec in (
        *head_graph.get("external_sinks", ()),
        *head_graph.get("unlinked_external_sinks", ()),
    ):
        if isinstance(rec, Mapping):
            head_ext_recs.setdefault(str(rec["id"]), rec)
    for bid in sorted(head_ext_recs):
        if bid in base_ext:
            continue
        rec = head_ext_recs[bid]
        label = str(rec.get("label") or bid)
        findings.append(
            _make_finding(
                "NEW_EXTERNAL_CALL",
                "low",
                bid,
                _evidence_file(rec),
                0,
                "",
                f"New external service call introduced: {label} ({bid})",
                {"boundary_id": bid, "kind": str(rec.get("kind") or ""), "label": label},
                in_diff=True,
            )
        )
    return findings


def _apply_suppressions(
    findings: list[dict[str, Any]],
    ignore_categories: Sequence[str],
    ignore_paths: Sequence[str],
    ignore_finding_ids: Sequence[str],
) -> None:
    cat_set, id_set = set(ignore_categories), set(ignore_finding_ids)
    for f in findings:
        if f["category"] in cat_set:
            f["suppressed"], f["suppression_reason"] = True, "category"
        elif f["file"] and matches_any_glob(f["file"], ignore_paths):
            f["suppressed"], f["suppression_reason"] = True, "path"
        elif f["finding_id"] in id_set:
            f["suppressed"], f["suppression_reason"] = True, "finding_id"


def _merge_blast_radius(head_br: dict[str, Any], del_br: dict[str, Any] | None) -> dict[str, Any]:
    ep_keys = ("id", "kind", "method", "route_or_trigger", "file_path", "line", "min_depth")
    eps: dict[str, dict[str, Any]] = {}
    mods: set[str] = set()
    bounds: set[str] = set()
    for br in (head_br, del_br):
        if not br:
            continue
        for ep in br.get("impacted_entrypoints", ()):
            eid = str(ep.get("id") or "")
            if eid not in eps or int(ep.get("min_depth", 0)) < int(eps[eid].get("min_depth", 0)):
                eps[eid] = {k: ep.get(k) for k in ep_keys}
        mods.update(str(m) for m in br.get("impacted_modules", ()) if m)
        for b in br.get("impacted_boundaries", ()):
            bid = str(b.get("id") or "") if isinstance(b, Mapping) else str(b or "")
            if bid:
                bounds.add(bid)
    return {
        "seeds_count": len(head_br.get("seeds", ()))
        + (len(del_br.get("seeds", ())) if del_br else 0),
        "truncated": bool(head_br.get("truncated")) or bool(del_br and del_br.get("truncated")),
        "impacted_entrypoints": sorted(
            eps.values(), key=lambda e: (int(e.get("min_depth") or 0), str(e.get("id") or ""))
        ),
        "impacted_modules": sorted(mods),
        "impacted_boundaries": sorted(bounds),
    }


def _graph_file_to_mod(graph: Mapping[str, Any]) -> dict[str, str]:
    return {
        str(f["path"]): str(f["module_id"])
        for f in graph.get("files", ())
        if isinstance(f, Mapping) and f.get("path") and f.get("module_id")
    }


def _match_sensitive_paths(
    sensitive_paths: Sequence[str],
    touched_files: set[str],
    reached_files: set[str] | frozenset[str] = frozenset(),
) -> dict[str, str]:
    hits: dict[str, str] = {}
    for pattern in sensitive_paths:
        if any(matches_any_glob(f, (pattern,)) for f in touched_files):
            hits[pattern] = "changed"
        elif any(matches_any_glob(f, (pattern,)) for f in reached_files):
            hits.setdefault(pattern, "reached")
    return hits


def _register_parts_lookup(part_lookup: dict[str, str], parts: Any) -> None:
    if not isinstance(parts, (list, tuple)):
        return
    for part in parts:
        if isinstance(part, Mapping) and part.get("id"):
            pid = str(part["id"])
            part_lookup[pid] = pid
            part_lookup[pid.removeprefix("part:")] = pid
            if part.get("name"):
                part_lookup[str(part["name"])] = pid


def _collect_sensitive_areas(
    *,
    pr_opts: Any,
    changed_files: set[str],
    rename_map: Mapping[str, str],
    head_br: Mapping[str, Any],
    del_br: Mapping[str, Any] | None,
    repo: Path,
    head_docs: Path,
    head_graph: Mapping[str, Any],
    repo_cfg: Any,
    base_dir: Path,
    base_docs: Path,
    base_graph: Mapping[str, Any],
    base_cfg: Any,
    source_overviews: Sequence[Path] = (),
) -> list[str]:
    if not pr_opts.sensitive_paths and not pr_opts.sensitive_parts:
        return []

    touched_files = set(changed_files) | set(rename_map.keys())
    reached_files = {
        str(item["file_path"])
        for br in (head_br, del_br)
        if br
        for key in ("impacted_symbols", "impacted_entrypoints")
        for item in br.get(key, ())
        if isinstance(item, Mapping) and item.get("file_path")
    }

    hits = _match_sensitive_paths(pr_opts.sensitive_paths, touched_files, reached_files)

    if pr_opts.sensitive_parts:
        head_m2p = _resolve_mod_to_part(repo, head_docs, head_graph, repo_cfg)
        base_m2p = _resolve_mod_to_part(base_dir, base_docs, base_graph, base_cfg)
        part_lookup: dict[str, str] = {}
        for pid in (*head_m2p.values(), *base_m2p.values()):
            part_lookup[pid] = pid
            part_lookup[pid.removeprefix("part:")] = pid
        _register_parts_lookup(part_lookup, head_graph.get("parts"))
        _register_parts_lookup(part_lookup, base_graph.get("parts"))
        overview_paths = (
            *(docs_root / "arch" / "overview.json" for docs_root in (head_docs, base_docs)),
            *source_overviews,
        )
        for ov_path in overview_paths:
            if ov_path.is_file():
                ov = json.loads(ov_path.read_text(encoding="utf-8"))
                if isinstance(ov, Mapping):
                    _register_parts_lookup(part_lookup, ov.get("parts"))
        for pname, _ in (*repo_cfg.part_overrides, *base_cfg.part_overrides):
            slug_id = f"part:{_slugify_part(pname)}"
            part_lookup.setdefault(slug_id, slug_id)
            part_lookup.setdefault(slug_id.removeprefix("part:"), slug_id)
            part_lookup.setdefault(pname, slug_id)

        head_f2m = _graph_file_to_mod(head_graph)
        base_f2m = _graph_file_to_mod(base_graph)
        changed_parts = {
            pid
            for pid in (
                *(head_m2p.get(head_f2m[f]) for f in touched_files if f in head_f2m),
                *(base_m2p.get(base_f2m[f]) for f in touched_files if f in base_f2m),
            )
            if pid
        }
        reached_parts = {
            pid
            for pid in (
                *(head_m2p.get(m) for m in head_br.get("impacted_modules", ())),
                *(base_m2p.get(m) for m in (del_br.get("impacted_modules", ()) if del_br else ())),
            )
            if pid
        }
        for name in pr_opts.sensitive_parts:
            pid = part_lookup.get(name)
            if pid is None:
                raise ValueError(
                    f".arch-indexer.toml: pr_check.sensitive_parts references unknown part {name!r}"
                )
            if pid in changed_parts:
                hits[name] = "changed"
            elif pid in reached_parts:
                hits.setdefault(name, "reached")

    return [f"{label} ({how})" for label, how in hits.items()]


def _evaluate_passed(findings: Sequence[dict[str, Any]], fail_on: str) -> bool:
    if fail_on == "none":
        return True
    active = [f for f in findings if not f["suppressed"] and f["in_diff"]]
    if fail_on == "high":
        return not any(f["severity"] == "high" for f in active)
    if fail_on == "medium":
        return not any(f["severity"] in ("high", "medium") for f in active)
    return not active


def run_pr_check(
    repo_path: str | Path,
    *,
    base: str,
    head: str = "HEAD",
    docs_dir: str = "docs",
    extra_forbid: Sequence[str] | None = None,
    offline: bool = True,
    max_depth: int = 4,
    tool_version: str | None = None,
    pr_number: int | None = None,
    repo_slug: str | None = None,
    include_tests: bool = False,
    fail_on: str = "none",
) -> dict[str, Any]:
    """Run base-vs-head architectural diff and blast radius analysis."""
    if max_depth < 0 or max_depth > 12:
        raise ValueError("max_depth must be between 0 and 12")
    repo = Path(repo_path).resolve()
    if not repo.is_dir():
        raise ValueError(f"Repository path does not exist: {repo}")

    t_start = time.perf_counter()
    checked_out_sha = _git(repo, "rev-parse", "HEAD")
    head_sha = _git(repo, "rev-parse", head)
    if head_sha != checked_out_sha:
        raise ValueError(
            f"--head ({head} -> {head_sha[:7]}) must match checked-out HEAD ({checked_out_sha[:7]})"
        )
    base_sha = _git(repo, "rev-parse", base)
    now_utc = datetime.now(timezone.utc)
    slug = _resolve_repo_slug(repo, repo_slug)
    pr_tag = f"pr{pr_number}" if pr_number is not None else "local"
    run_id = (
        f"{now_utc.strftime('%Y%m%dT%H%M%SZ')}-{slug.replace('/', '-')}-{pr_tag}-{head_sha[:7]}"
    )

    t0 = time.perf_counter()
    changed_files, rename_map = _parse_name_status(repo, base_sha, head_sha)
    changed_lines = _parse_changed_lines(repo, base_sha, head_sha)
    git_diff_sec = round(time.perf_counter() - t0, 3)

    base_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "timestamp_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool_version": _resolve_tool_version(tool_version),
        "repo": slug,
        "pr_number": pr_number,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "index_tier": "tier2-offline" if offline else "tier1-auto",
    }
    if not any(
        _is_code_or_config_file(p, repo, docs_dir, base_sha=base_sha) for p in changed_files
    ):
        repo_cfg = load_rule_overrides(repo)
        touched_files = set(changed_files) | set(rename_map.keys())
        sensitive_hits = _match_sensitive_paths(
            repo_cfg.pr_check_options.sensitive_paths, touched_files
        )
        return {
            **base_payload,
            "status": "no_code_changes",
            "timing_sec": {
                "git_diff": git_diff_sec,
                "total": round(time.perf_counter() - t_start, 3),
            },
            "delta": {
                "changed_files": len(changed_files),
                "renamed_files": len(rename_map),
                "added_symbols": 0,
                "modified_symbols": 0,
                "moved_symbols": 0,
                "deleted_symbols": 0,
            },
            "blast_radius": {
                "seeds_count": 0,
                "truncated": False,
                "impacted_entrypoints": [],
                "impacted_modules": [],
                "impacted_boundaries": [],
            },
            "findings": [],
            "summary": {
                "new_high": 0,
                "new_medium": 0,
                "new_low": 0,
                "untouched_count": 0,
                "suppressed_count": 0,
                "preexisting_count": 0,
                "fail_on": fail_on,
                "passed": True,
            },
            "limitations": [],
            "coverage_diagnostics": [],
            "sensitive_areas": [f"{label} ({how})" for label, how in sensitive_hits.items()],
        }

    with tempfile.TemporaryDirectory(prefix="arch-pr-check-") as tmp:
        tp = Path(tmp)
        base_dir, base_docs, base_cache, head_docs, head_cache = (
            tp / "base",
            tp / "base-docs",
            tp / "base-cache",
            tp / "head-docs",
            tp / "head-cache",
        )
        for d in (base_dir, base_docs, base_cache, head_docs, head_cache):
            d.mkdir()

        t0 = time.perf_counter()
        _extract_base_archive(repo, base_sha, base_dir)
        base_archive_sec = round(time.perf_counter() - t0, 3)

        t0 = time.perf_counter()
        _copy_overview(base_dir, docs_dir, base_docs)
        if (
            run_index(
                base_dir,
                offline=offline,
                docs_dir=str(base_docs),
                cache_dir=base_cache,
                include_tests=include_tests,
            )
            == EXIT_ERROR
        ):
            raise RuntimeError("Base repository indexing failed")
        base_index_sec = round(time.perf_counter() - t0, 3)

        t0 = time.perf_counter()
        base_cp = RepoCachePaths.from_repo(base_dir, cache_dir_override=base_cache)
        head_cp = RepoCachePaths.from_repo(repo, cache_dir_override=head_cache)
        head_cp.ensure_dirs()
        if base_cp.index_db.is_file():
            shutil.copy2(base_cp.index_db, head_cp.index_db)
        _copy_overview(repo, docs_dir, head_docs)
        if (
            run_index(
                repo,
                offline=offline,
                docs_dir=str(head_docs),
                cache_dir=head_cache,
                include_tests=include_tests,
            )
            == EXIT_ERROR
        ):
            raise RuntimeError("Head repository indexing failed")
        head_index_sec = round(time.perf_counter() - t0, 3)

        t0 = time.perf_counter()
        base_report = check_arch(
            base_dir,
            docs_dir=str(base_docs),
            extra_forbid=extra_forbid,
            cache_dir=base_cache,
            ai_audit=True,
        )
        head_report = check_arch(
            repo,
            docs_dir=str(head_docs),
            extra_forbid=extra_forbid,
            cache_dir=head_cache,
            ai_audit=True,
        )
        checks_sec = round(time.perf_counter() - t0, 3)

        base_graph = json.loads((base_docs / "graph.json").read_text(encoding="utf-8"))
        head_graph = json.loads((head_docs / "graph.json").read_text(encoding="utf-8"))

        base_cfg = load_rule_overrides(base_dir)
        repo_cfg = load_rule_overrides(repo)
        login_limitation: str | None = None

        t0 = time.perf_counter()
        with (
            IndexStore(base_cp.index_db, read_only=True) as base_store,
            IndexStore(head_cp.index_db, read_only=True) as head_store,
        ):
            delta = compute_delta(
                _rename_snapshot(
                    RepoSnapshot.from_store(base_store, repo_path=base_dir), rename_map
                ),
                RepoSnapshot.from_store(head_store, repo_path=repo),
            )
            changed_syms = (*delta.added_symbols, *delta.modified_symbols)
            changed_sym_names = {s["fqname"] for s in changed_syms}
            seeds = [s["fqname"] for s in changed_syms if not is_test_path(s["file_path"])] + [
                s["fqname"] for s in changed_syms if is_test_path(s["file_path"])
            ]
            sym_files = {s["file_path"] for s in changed_syms}
            seed_files = sorted(
                f for f in changed_files if f not in sym_files and (repo / f).is_file()
            )
            head_br = compute_blast_radius(
                head_store.conn,
                head_graph,
                seeds,
                seed_files,
                max_depth=max_depth,
                include_tests=include_tests,
                match_files=set(seed_files),
            )
            renamed_targets = set(rename_map.values())
            del_seeds = [
                s["fqname"] for s in delta.deleted_symbols if s["file_path"] not in renamed_targets
            ]
            del_br = (
                compute_blast_radius(
                    base_store.conn,
                    base_graph,
                    del_seeds,
                    (),
                    max_depth=max_depth,
                    include_tests=include_tests,
                )
                if del_seeds
                else None
            )
            base_http = [
                ep
                for ep in list_entrypoints(base_store.conn, kind="http")
                if in_scope(
                    str(ep.get("file_path") or ""),
                    include_tests=include_tests,
                    scope_options=base_cfg.scope_options,
                    repo_root=base_dir,
                )
            ]
            if _has_login_facts(base_store.conn, base_http):
                head_http = [
                    ep
                    for ep in list_entrypoints(head_store.conn, kind="http")
                    if in_scope(
                        str(ep.get("file_path") or ""),
                        include_tests=include_tests,
                        scope_options=repo_cfg.scope_options,
                        repo_root=repo,
                    )
                ]
                login_findings = _compare_route_auth(
                    base_http,
                    head_http,
                    base_allow_anon=load_allow_anonymous_routes(base_store.conn),
                    head_allow_anon=load_allow_anonymous_routes(head_store.conn),
                    rename_map=rename_map,
                    changed_files=changed_files,
                    changed_lines=changed_lines,
                    changed_symbols=changed_sym_names,
                )
            else:
                login_findings = []
                login_limitation = (
                    "Base index lacks login facts; route login comparison was skipped."
                )
        blast_sec = round(time.perf_counter() - t0, 3)

        findings, preexisting_count = _collect_findings(
            base_report,
            base_dir,
            head_report,
            repo,
            head_graph,
            rename_map,
            changed_files,
            changed_lines,
            changed_sym_names,
        )
        findings.extend(login_findings)
        findings.extend(_collect_new_boundary_findings(base_graph, head_graph))

        pr_opts = repo_cfg.pr_check_options
        sensitive_areas = _collect_sensitive_areas(
            pr_opts=pr_opts,
            changed_files=changed_files,
            rename_map=rename_map,
            head_br=head_br,
            del_br=del_br,
            repo=repo,
            head_docs=head_docs,
            head_graph=head_graph,
            repo_cfg=repo_cfg,
            base_dir=base_dir,
            base_docs=base_docs,
            base_graph=base_graph,
            base_cfg=base_cfg,
            source_overviews=(
                repo / docs_dir / "arch" / "overview.json",
                base_dir / docs_dir / "arch" / "overview.json",
            ),
        )
    _apply_suppressions(
        findings,
        pr_opts.ignore_categories,
        (*repo_cfg.scope_options.exclude_globs, *pr_opts.ignore_paths),
        pr_opts.ignore_finding_ids,
    )

    raw_diags = head_graph.get("coverage_diagnostics")
    coverage_diagnostics = [
        dict(d)
        for d in (raw_diags if isinstance(raw_diags, (list, tuple)) else ())
        if isinstance(d, Mapping)
    ]

    active_in_diff = [f for f in findings if not f["suppressed"] and f["in_diff"]]
    return {
        **base_payload,
        "status": "ok",
        "timing_sec": {
            "git_diff": git_diff_sec,
            "base_archive": base_archive_sec,
            "base_index": base_index_sec,
            "head_index": head_index_sec,
            "checks": checks_sec,
            "blast_radius": blast_sec,
            "total": round(time.perf_counter() - t_start, 3),
        },
        "delta": {
            "changed_files": len(changed_files),
            "renamed_files": len(rename_map),
            "added_symbols": len(delta.added_symbols),
            "modified_symbols": len(delta.modified_symbols),
            "moved_symbols": len(delta.moved_symbols),
            "deleted_symbols": len(delta.deleted_symbols),
        },
        "blast_radius": _merge_blast_radius(head_br, del_br),
        "findings": findings,
        "summary": {
            "new_high": sum(1 for f in active_in_diff if f["severity"] == "high"),
            "new_medium": sum(1 for f in active_in_diff if f["severity"] == "medium"),
            "new_low": sum(1 for f in active_in_diff if f["severity"] == "low"),
            "untouched_count": sum(1 for f in findings if not f["suppressed"] and not f["in_diff"]),
            "suppressed_count": sum(1 for f in findings if f["suppressed"]),
            "preexisting_count": preexisting_count,
            "fail_on": fail_on,
            "passed": _evaluate_passed(findings, fail_on),
        },
        "limitations": [
            *(head_report.ai_audit or {}).get("limitations", ()),
            *([login_limitation] if login_limitation else ()),
        ],
        "coverage_diagnostics": coverage_diagnostics,
        "sensitive_areas": sensitive_areas,
    }
