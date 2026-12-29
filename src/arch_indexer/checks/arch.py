# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic architecture linter (``arch-indexer check-arch``)."""

from __future__ import annotations

import configparser
import fnmatch
import json
import posixpath
import re
import shlex
import sys
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, TextIO

from arch_indexer.checks.ai_audit import filter_noise_rule_violations, run_ai_audit
from arch_indexer.core.bundle import synthesize_resource_edges
from arch_indexer.core.config import DEFAULT_DOCS_DIR, validate_cache_dir
from arch_indexer.core.parts import derive_parts
from arch_indexer.core.rule_engine import (
    ArchForbidRule,
    RepoRuleConfig,
    load_rule_overrides,
    parse_forbid_rule,
)
from arch_indexer.core.source_scope import is_tool_config_file
from arch_indexer.sarif_export import format_arch_report_sarif

CODE_DEPENDENCY_CYCLE: str = "DEPENDENCY_CYCLE"
CODE_DEAD_MODULE: str = "DEAD_MODULE"
CODE_ORPHAN_ENTRYPOINT: str = "ORPHAN_ENTRYPOINT"
CODE_FORBIDDEN_DEPENDENCY: str = "FORBIDDEN_DEPENDENCY"

_BOUNDARY_PREFIXES = ("ds:", "ext:", "svc:", "res:")
_ROOT_NODE_KINDS = frozenset({"entrypoint", "frontend_caller"})
_SPA_ENTRY_SCRIPT_CANDIDATES = (
    "main.tsx",
    "main.ts",
    "src/main.tsx",
    "src/main.ts",
)
_SPA_SCRIPT_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_HTML_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE)
_HTML_ATTR_RE = re.compile(r"""\b(src|type)\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_NON_EXEC_DATA_SUFFIXES = (
    ".toml",
    ".yaml",
    ".yml",
    ".json",
    ".sql",
    ".scm",
    ".sc",
    ".md",
    ".txt",
    ".csv",
    ".svg",
    ".png",
    ".css",
    ".scss",
    ".html",
)
_MAX_CYCLES_PER_SCC = 25
_MAX_TOTAL_CYCLES = 100
_MAX_EVIDENCE_PER_HOP = 3
_MAX_SAMPLE_EDGES_PER_SCC = 5
_FAIL_ON_CHOICES = ("all", "rules", "sccs", "none")


def _is_boundary_id(node_id: str) -> bool:
    return node_id.startswith(_BOUNDARY_PREFIXES)


def _matches_pattern(value: str, pattern: str) -> bool:
    if "*" in pattern or "?" in pattern or "[" in pattern:
        return fnmatch.fnmatchcase(value, pattern)
    return value == pattern


def _matches_any(values: Sequence[str], patterns: Sequence[str]) -> bool:
    return any(_matches_pattern(val, pat) for pat in patterns for val in values)


def _resolve_docs_root(repo_path: Path, docs_dir: str) -> Path:
    path = Path(docs_dir)
    return path if path.is_absolute() else repo_path / path


def _load_json_dict(path: Path, label: str) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read {label} at {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Invalid {label} at {path}: expected JSON object")
    return data


def _resolve_mod_to_part(
    repo_path: Path,
    docs_root: Path,
    graph: Mapping[str, Any],
    repo_cfg: RepoRuleConfig,
) -> dict[str, str]:
    """Resolve ``mod:<id> -> part:<slug>`` from ``overview.json`` or ``derive_parts``."""
    overview_path = docs_root / "arch" / "overview.json"
    mapping: dict[str, str] = {}
    if overview_path.is_file():
        overview = _load_json_dict(overview_path, "overview.json")
        for part in overview.get("parts", ()):
            if isinstance(part, Mapping) and part.get("id"):
                pid = str(part["id"])
                for gid in part.get("group_ids", ()):
                    mapping[str(gid)] = pid
        for group in overview.get("groups", ()):
            if isinstance(group, Mapping) and group.get("id") and group.get("part_id"):
                mapping.setdefault(str(group["id"]), str(group["part_id"]))
        return mapping

    raw_parts = graph.get("parts")
    if isinstance(raw_parts, list) and raw_parts:
        for part in raw_parts:
            if isinstance(part, Mapping) and part.get("id"):
                pid = str(part["id"])
                for gid in part.get("group_ids", ()):
                    mapping[str(gid)] = pid
        return mapping

    modules = list(graph.get("modules", ()))
    if not modules:
        return mapping

    file_rows = [
        {
            "path": f["path"],
            "language": f.get("language", "unknown"),
            "module_id": f.get("module_id", "mod:root"),
            "tier": f.get("tier", "tree-sitter"),
            "line_count": f.get("loc", 0),
            "symbols": f.get("symbols", []),
        }
        for f in graph.get("files", ())
        if isinstance(f, Mapping) and f.get("path")
    ]
    entry_rows = [
        n
        for n in graph.get("nodes", ())
        if isinstance(n, Mapping) and n.get("kind") == "entrypoint"
    ]
    sym_counts = {
        f["path"]: len(f.get("symbols") or ())
        for f in graph.get("files", ())
        if isinstance(f, Mapping) and f.get("path")
    } or None
    parts = derive_parts(
        file_rows=file_rows,
        modules=modules,
        entrypoints=entry_rows,
        infra_rows=[],
        repo=repo_path,
        overrides=repo_cfg,
        symbols_by_file=sym_counts,
    )
    for part in parts:
        pid = str(part["id"])
        for gid in part.get("group_ids", ()):
            mapping[str(gid)] = pid
    return mapping


def _tarjan_sccs(nodes: Sequence[str], adj: Mapping[str, Sequence[str]]) -> list[list[str]]:
    """Return strongly connected components of size >= 2 in deterministic order."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    # Iterative Tarjan to avoid recursion depth limits on large module graphs.
    for start in nodes:
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, idx = call_stack[-1]
            neighbors = adj.get(v, ())
            if idx < len(neighbors):
                call_stack[-1] = (v, idx + 1)
                w = neighbors[idx]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    if len(comp) >= 2:
                        sccs.append(sorted(comp))

    sccs.sort(key=lambda c: (len(c), c))
    return sccs


def _johnson_from_start(
    start: str,
    allowed: set[str],
    scc_set: set[str],
    adj: Mapping[str, Sequence[str]],
    cycles: list[list[str]],
    limit: int,
) -> bool:
    """Run one Johnson DFS root pass from ``start``, appending cycles up to ``limit``."""
    blocked: set[str] = set()
    block_map: dict[str, set[str]] = {}
    path: list[str] = []
    truncated = False

    def unblock(node: str) -> None:
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur in blocked:
                blocked.remove(cur)
                stack.extend(block_map.pop(cur, ()))

    def dfs(v: str) -> bool:
        nonlocal truncated
        if len(cycles) >= limit:
            truncated = True
            return False
        found = False
        path.append(v)
        blocked.add(v)
        for w in adj.get(v, ()):
            if w not in scc_set or w not in allowed:
                continue
            if w == start:
                cycles.append([*path, start])
                found = True
                if len(cycles) >= limit:
                    truncated = True
                    break
            elif w not in blocked and dfs(w):
                found = True
        if found:
            unblock(v)
        else:
            for w in adj.get(v, ()):
                if w in scc_set and w in allowed:
                    block_map.setdefault(w, set()).add(v)
        path.pop()
        return found

    dfs(start)
    return truncated


def _enumerate_scc_cycles(
    scc_nodes: Sequence[str],
    adj: Mapping[str, Sequence[str]],
    limit: int,
) -> tuple[list[list[str]], bool]:
    """Bounded Johnson-style elementary cycle enumeration on one SCC."""
    scc_set = set(scc_nodes)
    cycles: list[list[str]] = []
    truncated = False

    for pos, start in enumerate(scc_nodes):
        if len(cycles) >= limit:
            truncated = True
            break
        allowed = set(scc_nodes[pos:])
        if _johnson_from_start(start, allowed, scc_set, adj, cycles, limit):
            truncated = True

    cycles.sort(key=lambda c: (len(c), c))
    return cycles, truncated


def _build_scc_summaries(
    sccs: Sequence[Sequence[str]],
    adj: Mapping[str, Sequence[str]],
    hop_records: Mapping[tuple[str, str], Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Build one deterministic summary record per nontrivial Tarjan SCC."""
    summaries: list[dict[str, Any]] = []
    for scc in sccs:
        scc_nodes = list(scc)
        scc_set = set(scc_nodes)
        internal_edges: list[tuple[str, str]] = []
        for u in scc_nodes:
            for v in adj.get(u, ()):
                if v in scc_set:
                    internal_edges.append((u, v))
        sample_edges: list[dict[str, Any]] = []
        for u, v in internal_edges[:_MAX_SAMPLE_EDGES_PER_SCC]:
            rec = hop_records[(u, v)]
            ev_list = [
                {"file": f, "line": ln, "kind": k}
                for f, ln, k in sorted(rec["evidence"])[:_MAX_EVIDENCE_PER_HOP]
            ]
            sample_edges.append(
                {
                    "source": u,
                    "target": v,
                    "kinds": sorted(rec["kinds"]),
                    "evidence": ev_list,
                }
            )
        summaries.append(
            {
                "modules": scc_nodes,
                "size": len(scc_nodes),
                "edge_count": len(internal_edges),
                "sample_edges": sample_edges,
            }
        )
    return summaries


def _detect_cycles(
    edges: Sequence[Mapping[str, Any]],
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    modules: Sequence[Mapping[str, Any]] = (),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Detect directed dependency cycles and SCC summaries between modules.

    Module edges come from symbol-level ``edges`` plus ``depends_on`` pairs, so
    import-only cycles are detected too. Callback/handler ``registers`` edges are
    excluded so registration-only hops do not trigger false module cycles.
    """
    hop_records: dict[tuple[str, str], dict[str, Any]] = {}
    adj_sets: dict[str, set[str]] = {}

    for edge in edges:
        kind = str(edge.get("kind") or "calls")
        if kind == "registers":
            continue
        src_id = str(edge.get("source") or "")
        tgt_id = str(edge.get("target") or "")
        if not src_id or not tgt_id or _is_boundary_id(src_id) or _is_boundary_id(tgt_id):
            continue
        src_node = nodes_by_id.get(src_id)
        tgt_node = nodes_by_id.get(tgt_id)
        if src_node is None or tgt_node is None:
            continue
        src_mod = src_node.get("module_id")
        tgt_mod = tgt_node.get("module_id")
        if not src_mod or not tgt_mod or src_mod == tgt_mod:
            continue

        src_mod_s = str(src_mod)
        tgt_mod_s = str(tgt_mod)
        adj_sets.setdefault(src_mod_s, set()).add(tgt_mod_s)
        adj_sets.setdefault(tgt_mod_s, set())

        hop = hop_records.setdefault(
            (src_mod_s, tgt_mod_s),
            {"kinds": set(), "evidence": set()},
        )
        hop["kinds"].add(kind)
        fpath = str(edge.get("file") or "")
        line = int(edge.get("line") or 0)
        if fpath:
            hop["evidence"].add((fpath, line, kind))

    for mod in modules:
        if not isinstance(mod, Mapping):
            continue
        src_mod_s = str(mod.get("id") or "")
        if not src_mod_s or _is_boundary_id(src_mod_s):
            continue
        for dep in mod.get("depends_on") or ():
            if not isinstance(dep, str):
                continue
            tgt_mod_s = dep
            if not tgt_mod_s or tgt_mod_s == src_mod_s or _is_boundary_id(tgt_mod_s):
                continue
            adj_sets.setdefault(src_mod_s, set()).add(tgt_mod_s)
            adj_sets.setdefault(tgt_mod_s, set())
            hop_records.setdefault(
                (src_mod_s, tgt_mod_s),
                {"kinds": {"depends_on"}, "evidence": set()},
            )

    if not adj_sets:
        return [], [], []

    all_mods = sorted(adj_sets)
    adj = {m: sorted(adj_sets[m]) for m in all_mods}
    sccs = _tarjan_sccs(all_mods, adj)
    scc_summaries = _build_scc_summaries(sccs, adj, hop_records)

    notes: list[str] = []
    cycles_out: list[dict[str, Any]] = []
    seen_cycles: set[tuple[str, ...]] = set()
    any_truncated = False

    for scc in sccs:
        remaining = _MAX_TOTAL_CYCLES - len(cycles_out)
        if remaining <= 0:
            any_truncated = True
            break
        scc_cycles, truncated = _enumerate_scc_cycles(scc, adj, min(_MAX_CYCLES_PER_SCC, remaining))
        if truncated:
            any_truncated = True
        for cyc in scc_cycles:
            key = tuple(cyc)
            if key in seen_cycles:
                continue
            seen_cycles.add(key)
            hops: list[dict[str, Any]] = []
            for idx in range(len(cyc) - 1):
                u, v = cyc[idx], cyc[idx + 1]
                rec = hop_records[(u, v)]
                ev_list = [
                    {"file": f, "line": ln, "kind": k}
                    for f, ln, k in sorted(rec["evidence"])[:_MAX_EVIDENCE_PER_HOP]
                ]
                hops.append(
                    {
                        "source": u,
                        "target": v,
                        "kinds": sorted(rec["kinds"]),
                        "evidence": ev_list,
                    }
                )
            cycles_out.append(
                {
                    "modules": cyc[:-1],
                    "cycle": cyc,
                    "edges": hops,
                }
            )

    if any_truncated:
        notes.append(
            f"Cycle enumeration capped at {_MAX_CYCLES_PER_SCC} per SCC / "
            f"{_MAX_TOTAL_CYCLES} total."
        )

    cycles_out.sort(key=lambda c: (len(c["cycle"]), c["cycle"]))
    return cycles_out, scc_summaries, notes


def _is_infra_module(
    mod: Mapping[str, Any], files_by_mod: Mapping[str, Sequence[Mapping[str, Any]]]
) -> bool:
    mid = str(mod.get("id") or "")
    if mid == "mod:infra" or mod.get("language") == "infra":
        return True
    mfiles = files_by_mod.get(mid, ())
    return bool(mfiles) and all(bool(f.get("is_infra")) for f in mfiles)


def _spa_script_paths(index_path: PurePosixPath, repo_path: Path) -> list[str]:
    try:
        html = (repo_path / str(index_path)).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    paths: list[str] = []
    for tag in _HTML_SCRIPT_TAG_RE.finditer(html):
        attrs = {key.lower(): value for key, value in _HTML_ATTR_RE.findall(tag.group(1))}
        if attrs.get("type", "").lower() != "module":
            continue
        src = attrs.get("src", "").strip().split("?", 1)[0].split("#", 1)[0]
        if not src or "://" in src:
            continue
        paths.append(posixpath.normpath(str(index_path.parent / src.lstrip("/"))))
    return paths


def _indexed_file_map(
    files_by_mod: Mapping[str, Sequence[Mapping[str, Any]]],
) -> tuple[dict[str, str], list[PurePosixPath]]:
    file_to_mod = {
        str(f.get("path")): mid
        for mid, mfiles in files_by_mod.items()
        for f in mfiles
        if f.get("path")
    }
    directories = {PurePosixPath(".")}
    for path in file_to_mod:
        directories.update(PurePosixPath(path).parents)
    return file_to_mod, sorted(directories)


def _spa_entry_modules(
    file_to_mod: Mapping[str, str],
    directories: Sequence[PurePosixPath],
    repo_path: Path | None,
) -> set[str]:
    if repo_path is None:
        return set()
    roots: set[str] = set()
    for directory in directories:
        index_path = directory / "index.html"
        if not (repo_path / str(index_path)).is_file():
            continue
        scripts = _spa_script_paths(index_path, repo_path)
        if not scripts:
            scripts = [
                posixpath.normpath(str(directory / candidate))
                for candidate in _SPA_ENTRY_SCRIPT_CANDIDATES
            ]
        for script in scripts:
            if not script.endswith(_SPA_SCRIPT_EXTS):
                continue
            mid = file_to_mod.get(script)
            if mid:
                roots.add(mid)
    return roots


def _alembic_migration_dirs(
    directories: Sequence[PurePosixPath], repo_path: Path | None
) -> tuple[str, ...]:
    if repo_path is None:
        return ()
    dirs: set[str] = set()
    for directory in directories:
        ini_path = repo_path / str(directory / "alembic.ini")
        if not ini_path.is_file():
            continue
        parser = configparser.RawConfigParser()
        try:
            parser.read(ini_path, encoding="utf-8")
        except (configparser.Error, OSError, UnicodeDecodeError):
            continue
        raw_loc = parser.get("alembic", "script_location", fallback="").strip()
        if not raw_loc:
            continue
        loc = raw_loc.strip("\"'").replace("%(here)s", ".")
        if not loc:
            continue
        if loc.startswith("/"):
            norm = posixpath.normpath(loc.lstrip("/"))
        else:
            norm = posixpath.normpath(str(directory / loc))
        if norm in ("", ".") or norm.startswith(".."):
            continue
        dirs.add(norm)
    return tuple(sorted(dirs))


_EF_MIGRATION_BASE_RE = re.compile(
    r"\bclass\s+\w+[^{]*:\s*(?:[\w.:]+\.)?(?:Migration|ModelSnapshot)\b"
)
_EF_MIGRATION_ATTR_RE = re.compile(r"\[(?:[^\]]*,)?\s*(?:[\w.:]+\.)?Migration(?:Attribute)?\s*\(")


def _is_ef_migration_module(mfiles: Sequence[Mapping[str, Any]], repo_path: Path | None) -> bool:
    """Return True only when every .cs file in the module proves EF migration evidence."""
    if not mfiles or repo_path is None:
        return False
    cs_files = [
        str(f.get("path") or "") for f in mfiles if str(f.get("path") or "").lower().endswith(".cs")
    ]
    if not cs_files:
        return False
    for fpath in cs_files:
        full_path = repo_path / fpath
        if not full_path.is_file():
            return False
        try:
            text = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        if not (_EF_MIGRATION_BASE_RE.search(text) or _EF_MIGRATION_ATTR_RE.search(text)):
            return False
    return True


def _is_alembic_migration_module(
    mfiles: Sequence[Mapping[str, Any]], alembic_dirs: tuple[str, ...]
) -> bool:
    if not mfiles or not alembic_dirs:
        return False
    for f in mfiles:
        fpath = str(f.get("path") or "")
        if not fpath or not any(
            fpath == adir or fpath.startswith(f"{adir}/") for adir in alembic_dirs
        ):
            return False
    return True


def _package_script_entry_modules(
    file_to_mod: Mapping[str, str],
    directories: Sequence[PurePosixPath],
    repo_path: Path | None,
) -> set[str]:
    if repo_path is None:
        return set()
    roots: set[str] = set()
    for directory in directories:
        pkg_path = repo_path / str(directory / "package.json")
        if not pkg_path.is_file():
            continue
        try:
            data = json.loads(pkg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(data, Mapping):
            continue
        scripts = data.get("scripts")
        if not isinstance(scripts, Mapping):
            continue
        for cmd in scripts.values():
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            try:
                tokens = shlex.split(cmd)
            except ValueError:
                tokens = cmd.split()
            for raw_tok in tokens:
                tok = raw_tok.strip("\"'`,;")
                if not tok or tok.startswith("-") or "://" in tok or tok in ("&&", "||", ";", "|"):
                    continue
                candidate = posixpath.normpath(str(directory / tok.lstrip("/")))
                mid = file_to_mod.get(candidate)
                if mid:
                    roots.add(mid)
    return roots


def _is_non_exec_or_config_module(
    mid: str,
    mfiles: Sequence[Mapping[str, Any]],
    nodes_by_id: Mapping[str, Mapping[str, Any]],
) -> bool:
    if not mfiles:
        return False
    has_data_or_cfg = False
    for f in mfiles:
        fpath = str(f.get("path") or "")
        name = PurePosixPath(fpath).name.lower()
        if is_tool_config_file(fpath) or name.endswith(_NON_EXEC_DATA_SUFFIXES):
            has_data_or_cfg = True
            continue
        if name in {"__init__.py", "package-info.java", "module-info.java"}:
            continue
        return False
    if has_data_or_cfg:
        return True
    # Pure package-metadata / __init__.py package with no executable service symbols.
    return not any(
        node.get("module_id") == mid and node.get("kind") == "service"
        for node in nodes_by_id.values()
    )


def _detect_dead_modules(
    graph: Mapping[str, Any],
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    all_edges: Sequence[Mapping[str, Any]],
    mod_to_part: Mapping[str, str],
    ignore_patterns: Sequence[str],
    repo_path: Path | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Detect non-infra modules unreachable from any entrypoint or frontend caller."""
    modules = [m for m in graph.get("modules", ()) if isinstance(m, Mapping) and m.get("id")]
    if not modules:
        return [], []

    files_by_mod: dict[str, list[Mapping[str, Any]]] = {}
    for f in graph.get("files", ()):
        if isinstance(f, Mapping) and f.get("module_id"):
            files_by_mod.setdefault(str(f["module_id"]), []).append(f)

    file_to_mod, indexed_dirs = _indexed_file_map(files_by_mod)
    spa_entry_modules = _spa_entry_modules(file_to_mod, indexed_dirs, repo_path)
    pkg_script_modules = _package_script_entry_modules(file_to_mod, indexed_dirs, repo_path)
    alembic_dirs = _alembic_migration_dirs(indexed_dirs, repo_path)

    roots = sorted(nid for nid, node in nodes_by_id.items() if node.get("kind") in _ROOT_NODE_KINDS)
    if not roots and not spa_entry_modules:
        return [], [
            "No entrypoint or frontend_caller nodes in graph; "
            "skipping entrypoint-reachability dead-module check."
        ]

    adj: dict[str, list[str]] = {}
    for edge in all_edges:
        src = str(edge.get("source") or "")
        tgt = str(edge.get("target") or "")
        if src and tgt:
            adj.setdefault(src, []).append(tgt)

    visited: set[str] = set(roots)
    queue: deque[str] = deque(roots)
    while queue:
        cur = queue.popleft()
        for nxt in adj.get(cur, ()):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)

    reachable_modules = (
        {
            str(nodes_by_id[nid]["module_id"])
            for nid in visited
            if nid in nodes_by_id and nodes_by_id[nid].get("module_id")
        }
        | spa_entry_modules
        | pkg_script_modules
    )
    depends_on: dict[str, tuple[str, ...]] = {
        str(m["id"]): tuple(str(dep) for dep in m.get("depends_on") or () if isinstance(dep, str))
        for m in modules
    }
    live_queue: deque[str] = deque(sorted(reachable_modules))
    while live_queue:
        current = live_queue.popleft()
        for dependency in depends_on.get(current, ()):
            if dependency not in reachable_modules:
                reachable_modules.add(dependency)
                live_queue.append(dependency)

    dead: list[dict[str, Any]] = []
    for mod in sorted(modules, key=lambda m: str(m["id"])):
        mid = str(mod["id"])
        mname = str(mod.get("name") or mid.removeprefix("mod:"))
        mfiles = files_by_mod.get(mid, ())
        if _is_infra_module(mod, files_by_mod):
            continue
        if _is_non_exec_or_config_module(mid, mfiles, nodes_by_id):
            continue
        if _is_alembic_migration_module(mfiles, alembic_dirs):
            continue
        if _is_ef_migration_module(mfiles, repo_path):
            continue
        if _matches_any((mid, mname), ignore_patterns):
            continue
        if mid not in reachable_modules:
            dead.append(
                {
                    "module_id": mid,
                    "name": mname,
                    "part_id": mod_to_part.get(mid),
                    "path": mod.get("path") or ".",
                    "language": mod.get("language") or "unknown",
                    "file_count": int(mod.get("file_count") or len(mfiles)),
                    "reason": "unreachable_from_entrypoints",
                }
            )
    return dead, []


def _detect_orphan_entrypoints(
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    all_edges: Sequence[Mapping[str, Any]],
    mod_to_part: Mapping[str, str],
    ignore_patterns: Sequence[str],
) -> list[dict[str, Any]]:
    """Detect inbound entrypoints completely disconnected from the graph."""
    in_deg: dict[str, int] = {}
    out_deg: dict[str, int] = {}
    for edge in all_edges:
        src = str(edge.get("source") or "")
        tgt = str(edge.get("target") or "")
        if not src or not tgt or src == tgt:
            continue
        out_deg[src] = out_deg.get(src, 0) + 1
        in_deg[tgt] = in_deg.get(tgt, 0) + 1

    orphans: list[dict[str, Any]] = []
    for nid in sorted(nodes_by_id):
        node = nodes_by_id[nid]
        kind = str(node.get("kind") or "")
        if kind != "entrypoint":
            continue
        if _matches_any((nid,), ignore_patterns):
            continue
        meta = node.get("metadata") if isinstance(node.get("metadata"), Mapping) else {}
        # ASGI lifespan/startup/shutdown hooks are wired directly to FastAPI/Starlette;
        # CLI-launched sidecars (uvicorn app:app) have no in-repo booter.
        if meta.get("kind") == "event" and meta.get("route") in {
            "lifespan",
            "on_event:startup",
            "on_event:shutdown",
        }:
            continue
        if in_deg.get(nid, 0) == 0 and out_deg.get(nid, 0) == 0:
            mid = node.get("module_id")
            orphans.append(
                {
                    "node_id": nid,
                    "kind": kind,
                    "entry_kind": str(meta.get("kind") or kind),
                    "label": str(node.get("label") or nid),
                    "module_id": mid,
                    "part_id": mod_to_part.get(str(mid)) if mid else None,
                    "file": str(node.get("file") or ""),
                    "line": int(node.get("line") or 0),
                    "reason": "no_incoming_or_outgoing_edges",
                }
            )
    return orphans


def _endpoint_labels(
    endpoint_id: str,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    mod_to_part: Mapping[str, str],
) -> tuple[list[str], str | None, str | None]:
    node = nodes_by_id.get(endpoint_id)
    mod_id: str | None = None
    part_id: str | None = None
    if node is not None:
        raw_mod = node.get("module_id")
        if raw_mod:
            mod_id = str(raw_mod)
            part_id = mod_to_part.get(mod_id)
    elif endpoint_id.startswith("mod:"):
        mod_id = endpoint_id
        part_id = mod_to_part.get(mod_id)
    elif endpoint_id.startswith("part:"):
        part_id = endpoint_id

    labels: list[str] = []
    for candidate in (part_id, mod_id, endpoint_id):
        if candidate and candidate not in labels:
            labels.append(candidate)
    return labels, mod_id, part_id


def _parse_evidence_site(raw: Any) -> tuple[str, int] | None:
    if isinstance(raw, str) and ":" in raw:
        fpath, line_str = raw.rsplit(":", 1)
        try:
            line = int(line_str)
        except ValueError:
            return None
        if fpath and line >= 1:
            return fpath, line
    elif isinstance(raw, Mapping):
        fpath = str(raw.get("file") or raw.get("path") or "")
        try:
            line = int(raw.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if fpath and line >= 1:
            return fpath, line
    return None


def _detect_rule_violations(
    graph: Mapping[str, Any],
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    all_edges: Sequence[Mapping[str, Any]],
    mod_to_part: Mapping[str, str],
    forbid_rules: Sequence[ArchForbidRule],
) -> list[dict[str, Any]]:
    """Check direct edges and boundary evidence sites against ``forbid`` rules."""
    if not forbid_rules:
        return []

    dedup_rules: list[ArchForbidRule] = []
    seen_rule_pairs: set[tuple[str, str]] = set()
    for rule in forbid_rules:
        pair = (rule.source, rule.target)
        if pair not in seen_rule_pairs:
            seen_rule_pairs.add(pair)
            dedup_rules.append(rule)

    violations: list[dict[str, Any]] = []
    seen_violations: set[tuple[str, str, str, str, str, int]] = set()
    matched_file_boundaries: set[tuple[str, str, str]] = set()

    for edge in all_edges:
        src_id = str(edge.get("source") or "")
        tgt_id = str(edge.get("target") or "")
        if not src_id or not tgt_id:
            continue
        edge_kind = str(edge.get("kind") or "calls")
        fpath = str(edge.get("file") or "")
        line = int(edge.get("line") or 0)

        src_labels, src_mod, src_part = _endpoint_labels(src_id, nodes_by_id, mod_to_part)
        tgt_labels, tgt_mod, tgt_part = _endpoint_labels(tgt_id, nodes_by_id, mod_to_part)

        for rule in dedup_rules:
            if any(_matches_pattern(lbl, rule.source) for lbl in src_labels) and any(
                _matches_pattern(lbl, rule.target) for lbl in tgt_labels
            ):
                vkey = (rule.raw, src_id, tgt_id, edge_kind, fpath, line)
                if vkey in seen_violations:
                    continue
                seen_violations.add(vkey)
                if fpath:
                    matched_file_boundaries.add((rule.raw, fpath, tgt_id))
                violations.append(
                    {
                        "rule": rule.raw,
                        "source_rule": rule.source,
                        "target_rule": rule.target,
                        "source_node": src_id,
                        "source_module": src_mod,
                        "source_part": src_part,
                        "target_node": tgt_id,
                        "target_module": tgt_mod,
                        "target_part": tgt_part,
                        "edge_kind": edge_kind,
                        "file": fpath,
                        "line": line,
                    }
                )

    # Fallback: boundary evidence sites (e.g. import-only or top-level boundary usage)
    # when a file belongs to a module/part matching rule.source and no edge already matched.
    file_mod: dict[str, str] = {
        str(f["path"]): str(f["module_id"])
        for f in graph.get("files", ())
        if isinstance(f, Mapping) and f.get("path") and f.get("module_id")
    }
    for n in nodes_by_id.values():
        fpath = n.get("file")
        mid = n.get("module_id")
        if fpath and mid:
            file_mod.setdefault(str(fpath), str(mid))

    for boundary_key in ("data_stores", "external_sinks", "unlinked_external_sinks"):
        for rec in graph.get(boundary_key, ()):
            if not isinstance(rec, Mapping) or not rec.get("id"):
                continue
            bid = str(rec["id"])
            for raw_ev in rec.get("evidence", ()):
                parsed = _parse_evidence_site(raw_ev)
                if parsed is None:
                    continue
                fpath, line = parsed
                src_mod = file_mod.get(fpath)
                if not src_mod:
                    continue
                src_part = mod_to_part.get(src_mod)
                src_labels = [lbl for lbl in (src_part, src_mod) if lbl]
                for rule in dedup_rules:
                    if (rule.raw, fpath, bid) in matched_file_boundaries:
                        continue
                    if any(_matches_pattern(lbl, rule.source) for lbl in src_labels) and (
                        _matches_pattern(bid, rule.target)
                    ):
                        vkey = (rule.raw, src_mod, bid, "evidence", fpath, line)
                        if vkey in seen_violations:
                            continue
                        seen_violations.add(vkey)
                        violations.append(
                            {
                                "rule": rule.raw,
                                "source_rule": rule.source,
                                "target_rule": rule.target,
                                "source_node": src_mod,
                                "source_module": src_mod,
                                "source_part": src_part,
                                "target_node": bid,
                                "target_module": None,
                                "target_part": None,
                                "edge_kind": "evidence",
                                "file": fpath,
                                "line": line,
                            }
                        )

    violations.sort(
        key=lambda v: (
            v["rule"],
            v["file"],
            v["line"],
            v["source_node"],
            v["target_node"],
            v["edge_kind"],
        )
    )
    return violations


@dataclass
class ArchCheckReport:
    """Deterministic result of ``check_arch``."""

    modules_checked: int
    entrypoints_checked: int
    forbid_rules_checked: int
    cycles: list[dict[str, Any]] = field(default_factory=list)
    sccs: list[dict[str, Any]] = field(default_factory=list)
    dead_modules: list[dict[str, Any]] = field(default_factory=list)
    orphan_entrypoints: list[dict[str, Any]] = field(default_factory=list)
    rule_violations: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ai_audit: dict[str, Any] | None = None

    @property
    def total_violations(self) -> int:
        return (
            len(self.cycles)
            + len(self.dead_modules)
            + len(self.orphan_entrypoints)
            + len(self.rule_violations)
        )

    @property
    def valid(self) -> bool:
        return self.total_violations == 0

    def errors(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for cyc in self.cycles:
            path_str = " -> ".join(cyc["cycle"])
            out.append(
                {
                    "code": CODE_DEPENDENCY_CYCLE,
                    "message": f"Circular dependency detected: {path_str}",
                    "details": cyc,
                }
            )
        for mod in self.dead_modules:
            out.append(
                {
                    "code": CODE_DEAD_MODULE,
                    "message": (
                        f"Dead/unreachable module {mod['module_id']} "
                        f"({mod['path']}, {mod['language']})"
                    ),
                    "details": mod,
                }
            )
        for ep in self.orphan_entrypoints:
            loc = f"{ep['file']}:{ep['line']}" if ep.get("file") else ep["node_id"]
            out.append(
                {
                    "code": CODE_ORPHAN_ENTRYPOINT,
                    "message": (
                        f"Orphan entrypoint {ep['node_id']} at {loc} "
                        "(no incoming or outgoing edges)"
                    ),
                    "details": ep,
                }
            )
        for viol in self.rule_violations:
            loc = f" at {viol['file']}:{viol['line']}" if viol.get("file") else ""
            out.append(
                {
                    "code": CODE_FORBIDDEN_DEPENDENCY,
                    "message": (
                        f"Forbidden dependency '{viol['rule']}' violated by "
                        f"{viol['source_node']} -> {viol['target_node']} "
                        f"({viol['edge_kind']}{loc})"
                    ),
                    "details": viol,
                }
            )
        return out

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "valid": self.valid,
            "summary": {
                "modules_checked": self.modules_checked,
                "entrypoints_checked": self.entrypoints_checked,
                "forbid_rules_checked": self.forbid_rules_checked,
                "cycles": len(self.cycles),
                "dead_modules": len(self.dead_modules),
                "orphan_entrypoints": len(self.orphan_entrypoints),
                "rule_violations": len(self.rule_violations),
                "total_violations": self.total_violations,
            },
            "cycles": self.cycles,
            "sccs": self.sccs,
            "dead_modules": self.dead_modules,
            "orphan_entrypoints": self.orphan_entrypoints,
            "rule_violations": self.rule_violations,
            "errors": self.errors(),
            "notes": self.notes,
        }
        if self.ai_audit is not None:
            payload["ai_audit"] = self.ai_audit
        return payload


def check_arch(
    repo: str | Path,
    *,
    docs_dir: str = DEFAULT_DOCS_DIR,
    extra_forbid: Sequence[str] | None = None,
    cache_dir: str | Path | None = None,
    ai_audit: bool = False,
) -> ArchCheckReport:
    """Run deterministic architectural health checks over ``docs/graph.json``."""
    repo_path = Path(repo)
    if not repo_path.is_dir():
        raise ValueError(f"Target repository directory '{repo}' does not exist")
    validate_cache_dir(cache_dir)

    docs_root = _resolve_docs_root(repo_path, docs_dir)
    graph_path = docs_root / "graph.json"
    if not graph_path.is_file():
        raise ValueError(
            f"Missing {graph_path}; run 'arch-indexer index {repo}' before 'check-arch'"
        )
    graph = _load_json_dict(graph_path, "graph.json")
    repo_cfg = load_rule_overrides(repo_path)

    cli_forbid = [parse_forbid_rule(raw, origin="--forbid") for raw in (extra_forbid or ())]
    all_forbid = [*repo_cfg.arch_options.forbid, *cli_forbid]
    dedup_forbid_count = len({(r.source, r.target) for r in all_forbid})

    mod_to_part = _resolve_mod_to_part(repo_path, docs_root, graph, repo_cfg)

    nodes_by_id: dict[str, Mapping[str, Any]] = {
        str(n["id"]): n for n in graph.get("nodes", ()) if isinstance(n, Mapping) and n.get("id")
    }
    raw_edges = [e for e in graph.get("edges", ()) if isinstance(e, Mapping)]
    all_edges = [*raw_edges, *synthesize_resource_edges(graph, nodes_by_id, strict=False)]

    cycles, sccs, cycle_notes = _detect_cycles(all_edges, nodes_by_id, graph.get("modules", ()))
    dead_modules, dead_notes = _detect_dead_modules(
        graph,
        nodes_by_id,
        all_edges,
        mod_to_part,
        repo_cfg.arch_options.ignore_dead_modules,
        repo_path,
    )
    orphan_entrypoints = _detect_orphan_entrypoints(
        nodes_by_id,
        all_edges,
        mod_to_part,
        repo_cfg.arch_options.ignore_orphan_entrypoints,
    )
    rule_violations = _detect_rule_violations(
        graph,
        nodes_by_id,
        all_edges,
        mod_to_part,
        all_forbid,
    )

    files_by_mod: dict[str, list[Mapping[str, Any]]] = {}
    for f in graph.get("files", ()):
        if isinstance(f, Mapping) and f.get("module_id"):
            files_by_mod.setdefault(str(f["module_id"]), []).append(f)

    modules_checked = sum(
        1
        for m in graph.get("modules", ())
        if isinstance(m, Mapping) and m.get("id") and not _is_infra_module(m, files_by_mod)
    )
    entrypoints_checked = sum(1 for n in nodes_by_id.values() if n.get("kind") in _ROOT_NODE_KINDS)

    ai_audit_payload: dict[str, Any] | None = None
    if ai_audit:
        filtered_violations = filter_noise_rule_violations(rule_violations, graph)
        filtered_noise_count = len(rule_violations) - len(filtered_violations)
        rule_violations = filtered_violations
        ai_audit_payload = run_ai_audit(graph, repo_path, cache_dir=cache_dir)
        ai_audit_payload["summary"]["filtered_noise_violations"] = filtered_noise_count

    return ArchCheckReport(
        modules_checked=modules_checked,
        entrypoints_checked=entrypoints_checked,
        forbid_rules_checked=dedup_forbid_count,
        cycles=cycles,
        sccs=sccs,
        dead_modules=dead_modules,
        orphan_entrypoints=orphan_entrypoints,
        rule_violations=rule_violations,
        notes=[*cycle_notes, *dead_notes],
        ai_audit=ai_audit_payload,
    )


def format_arch_report_text(report: ArchCheckReport) -> str:
    """Format an ``ArchCheckReport`` for human-readable terminal output."""
    lines: list[str] = []
    for note in report.notes:
        lines.append(f"Note: {note}")

    if report.sccs:
        lines.append(f"Cycle SCCs ({len(report.sccs)}):")
        for idx, scc in enumerate(report.sccs, start=1):
            mods_preview = ", ".join(scc["modules"][:6])
            if len(scc["modules"]) > 6:
                mods_preview += f", ... (+{len(scc['modules']) - 6} more)"
            lines.append(
                f"  SCC #{idx}: {scc['size']} module(s), {scc['edge_count']} edge(s) "
                f"[{mods_preview}]"
            )

    for cyc in report.cycles:
        hop_ev = []
        for hop in cyc["edges"]:
            if hop["evidence"]:
                ev = hop["evidence"][0]
                hop_ev.append(f"{ev['file']}:{ev['line']} [{ev['kind']}]")
        ev_suffix = f" ({', '.join(hop_ev)})" if hop_ev else ""
        lines.append(f"{CODE_DEPENDENCY_CYCLE}: {' -> '.join(cyc['cycle'])}{ev_suffix}")

    for mod in report.dead_modules:
        part_note = f", {mod['part_id']}" if mod.get("part_id") else ""
        lines.append(
            f"{CODE_DEAD_MODULE}: {mod['module_id']} "
            f"({mod['path']}, {mod['language']}, {mod['file_count']} file(s){part_note}) "
            "— unreachable from any entrypoint"
        )

    for ep in report.orphan_entrypoints:
        loc = f"{ep['file']}:{ep['line']}" if ep.get("file") else "unknown"
        mod_note = f", {ep['module_id']}" if ep.get("module_id") else ""
        lines.append(
            f"{CODE_ORPHAN_ENTRYPOINT}: {ep['node_id']} ({loc}{mod_note}) "
            "— no incoming or outgoing edges"
        )

    for viol in report.rule_violations:
        loc = f" at {viol['file']}:{viol['line']}" if viol.get("file") else ""
        lines.append(
            f"{CODE_FORBIDDEN_DEPENDENCY}: {viol['rule']} violated by "
            f"{viol['source_node']} -> {viol['target_node']} ({viol['edge_kind']}{loc})"
        )

    if report.ai_audit is not None:
        audit_summary = report.ai_audit.get("summary", {})
        lines.append(
            "AI audit: "
            f"{audit_summary.get('dead_fe_routes', 0)} dead FE route(s), "
            f"{audit_summary.get('unwired_handlers', 0)} unwired handler(s) (advisory), "
            f"{audit_summary.get('filtered_noise_violations', 0)} noise violation(s) filtered, "
            f"{audit_summary.get('unprotected_mutating_routes', 0)} "
            "unprotected mutating route(s) (advisory), "
            f"{audit_summary.get('potential_secrets', 0)} potential secret(s) (advisory)"
        )
        unread_files = report.ai_audit.get("unread_files") or ()
        if unread_files:
            preview = ", ".join(f"{u['file']} ({u['reason']})" for u in unread_files[:5])
            extra = f", ... (+{len(unread_files) - 5} more)" if len(unread_files) > 5 else ""
            lines.append(f"  not checked: {len(unread_files)} file(s): {preview}{extra}")
        not_run = report.ai_audit.get("not_run") or ()
        if not_run:
            lines.append(f"  not run: {', '.join(str(x) for x in not_run)}")
        for route in report.ai_audit.get("dead_fe_routes", ()):
            loc = f"{route['file']}:{route['line']}" if route.get("file") else "unknown"
            lines.append(f"  DEAD_FE_ROUTE: {route['method']} {route['route']} ({loc})")
        for handler in report.ai_audit.get("unwired_handlers", ()):
            loc = f"{handler['file']}:{handler['line']}" if handler.get("file") else "unknown"
            sym = f" [{handler['symbol_fqname']}]" if handler.get("symbol_fqname") else ""
            lines.append(
                f"  UNWIRED_HANDLER (advisory): {handler['method']} {handler['route']}{sym} ({loc})"
            )
        for route in report.ai_audit.get("unprotected_mutating_routes", ()):
            loc = f"{route['file']}:{route['line']}" if route.get("file") else "unknown"
            sym = f" [{route['symbol_fqname']}]" if route.get("symbol_fqname") else ""
            lines.append(
                f"  UNPROTECTED_MUTATING_ROUTE (advisory): "
                f"{route['method']} {route['route']}{sym} ({loc})"
            )
        for secret in report.ai_audit.get("potential_secrets", ()):
            loc = f"{secret['file']}:{secret['line']}" if secret.get("file") else "unknown"
            lines.append(f"  POTENTIAL_SECRET (advisory): {secret['kind']} ({loc})")

    if report.valid:
        lines.append(
            f"check-arch: OK ({report.modules_checked} module(s), "
            f"{report.entrypoints_checked} entrypoint(s), "
            f"{report.forbid_rules_checked} forbid rule(s), 0 violations)"
        )
    else:
        parts = []
        if report.cycles:
            parts.append(f"{len(report.cycles)} cycle(s)")
        if report.dead_modules:
            parts.append(f"{len(report.dead_modules)} dead module(s)")
        if report.orphan_entrypoints:
            parts.append(f"{len(report.orphan_entrypoints)} orphan entrypoint(s)")
        if report.rule_violations:
            parts.append(f"{len(report.rule_violations)} rule violation(s)")
        lines.append(
            f"check-arch: FAILED ({report.total_violations} violation(s): {', '.join(parts)})"
        )
    return "\n".join(lines) + "\n"


def _should_fail_check_arch(report: ArchCheckReport, fail_on: str) -> bool:
    """Return True if ``report`` should exit non-zero under ``fail_on`` policy."""
    if fail_on == "all":
        return not report.valid
    if fail_on == "rules":
        return bool(report.rule_violations)
    if fail_on == "sccs":
        return bool(report.sccs or report.cycles)
    if fail_on == "none":
        return False
    raise ValueError(f"Invalid --fail-on value '{fail_on}'; expected one of {_FAIL_ON_CHOICES}")


def run_check_arch(
    repo: str | Path,
    *,
    docs_dir: str = DEFAULT_DOCS_DIR,
    output_format: str = "text",
    forbid: Sequence[str] | None = None,
    cache_dir: str | Path | None = None,
    fail_on: str = "all",
    advisory: bool = False,
    ai_audit: bool = False,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """CLI runner for ``arch-indexer check-arch``.

    Returns:
        0 when passing under ``fail_on`` policy, 3 on failing violations, 1 on invalid inputs.
    """
    stdout = out if out is not None else sys.stdout
    stderr = err if err is not None else sys.stderr
    effective_fail_on = "none" if advisory else fail_on

    try:
        if effective_fail_on not in _FAIL_ON_CHOICES:
            raise ValueError(
                f"Invalid --fail-on value '{effective_fail_on}'; expected one of {_FAIL_ON_CHOICES}"
            )
        report = check_arch(
            repo,
            docs_dir=docs_dir,
            extra_forbid=forbid,
            cache_dir=cache_dir,
            ai_audit=ai_audit,
        )
    except ValueError as exc:
        stderr.write(f"Error running check-arch: {exc}\n")
        return 1

    if output_format == "json":
        stdout.write(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n")
    elif output_format == "sarif":
        stdout.write(format_arch_report_sarif(report))
    else:
        stdout.write(format_arch_report_text(report))

    return 3 if _should_fail_check_arch(report, effective_fail_on) else 0
