from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import resource as _resource
except ImportError:  # pragma: no cover - non-POSIX platforms
    _resource = None  # type: ignore[assignment]

from arch_indexer import __version__
from arch_indexer.checks.citations import (
    CANONICAL_DOCS,
    check_citations,
    compute_auto_diagram_hashes,
    parse_doc_sections,
    relocate_citations,
)
from arch_indexer.config import (
    DEFAULT_CHUNK_FILES,
    DEFAULT_MAX_PARALLEL_UNITS,
    RepoCachePaths,
)
from arch_indexer.core.auth_status import (
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_STATUS_NOT_DETERMINED,
)
from arch_indexer.core.config import (
    effective_jvm_heap_mb,
    effective_node_heap_mb,
    resolve_repo_config_path,
)
from arch_indexer.core.entrypoints import list_entrypoint_files
from arch_indexer.core.route_rules import _MANIFEST_NAMES as _ROUTE_MANIFEST_NAMES
from arch_indexer.core.route_rules import DeclarativeRouteSource
from arch_indexer.core.source_scope import (
    is_minified_or_bundled_js,
    is_test_path,
    is_vendor_path,
)
from arch_indexer.core.spec_openapi import (
    OpenAPIRouteSource,
    RouteSource,
    deduplicate_route_entrypoints,
    delete_superseded_handlerless_entrypoints,
    discover_openapi_specs,
)
from arch_indexer.core.spec_proto import ProtoRouteSource, discover_proto_files
from arch_indexer.core.symbol_roles import classify_symbol_roles
from arch_indexer.core.toolchain import (
    get_unreadable_dirs,
    is_python_config_file,
    repo_files_cache,
)
from arch_indexer.enclosing import build_caller_index, resolve_enclosing_caller
from arch_indexer.graph import (
    _CALLBACK_LANGUAGES,
    CALLBACK_METHOD_PATTERNS,
    DEFAULT_DISPATCH_FANOUT_CAP,
    _dispatch_edges,
    build_graph,
    dispatch_unit_by_file,
    export_graph_artifacts,
    git_head,
)
from arch_indexer.module_identity import load_module_options
from arch_indexer.planner import build_master_index
from arch_indexer.plugins.base import (
    FallbackSignal,
    IndexingTier,
    IndexResult,
    IndexUnit,
    LanguagePlugin,
    build_fqname_prefixes,
    build_name_table,
    module_with_parents,
    parallel_map_ordered,
    tier2_worker_count,
    truncate_fallback_message,
)
from arch_indexer.plugins.csharp_plugin import CSharpPlugin
from arch_indexer.plugins.go_plugin import GoPlugin
from arch_indexer.plugins.infra_scanner import InfraScanner
from arch_indexer.plugins.java_plugin import JavaPlugin
from arch_indexer.plugins.python_plugin import PythonPlugin
from arch_indexer.plugins.rust_plugin import RustPlugin
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin
from arch_indexer.rule_engine import (
    ScopeOptions,
    evaluate_entrypoint_rules,
    load_builtin_entrypoint_rules,
    load_rule_overrides,
    merge_entrypoint_rules,
)
from arch_indexer.search import build_fts_rows_for_unit
from arch_indexer.source_scope import filter_rows, in_scope, is_excluded_by_scope
from arch_indexer.storage.state import (
    Delta,
    RepoSnapshot,
    compute_delta,
    compute_impacted_sections,
    moved_symbol_moves,
    read_json,
    write_json,
)
from arch_indexer.store import IndexStore
from arch_indexer.synthetic import build_synthetic_symbols, module_boot_edges
from arch_indexer.units_hash import files_sha256_from_map, manifest_sha256, unit_file_hashes

EXIT_OK: int = 0
EXIT_ERROR: int = 1
EXIT_DELTA_DETECTED: int = 2
EXIT_VALIDATION_FAILED: int = 3
EXIT_TOOLCHAIN_MISSING: int = 4


def _read_doc_texts(target_repo: Path, docs_dir: str) -> dict[str, str | None]:
    """Read every canonical document (None when it does not exist yet)."""
    doc_texts: dict[str, str | None] = {}
    for doc_name in CANONICAL_DOCS:
        doc_rel = f"{docs_dir}/{doc_name}"
        doc_path = target_repo / doc_rel
        doc_texts[doc_rel] = (
            doc_path.read_text(encoding="utf-8", errors="replace") if doc_path.is_file() else None
        )
    return doc_texts


@dataclass(frozen=True)
class DiagramSync:
    """Outcome of the zero-token AUTO-DIAGRAM repair that runs beside citation relocation."""

    updated_docs: list[str] = field(default_factory=list)
    repaired: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    stale: dict[tuple[str, str], set[str]] = field(default_factory=dict)


def _graph_diagrams(target_repo: Path, docs_dir: str) -> dict[str, str]:
    """Deterministic diagrams for the ``graph.json`` this run just exported."""
    from arch_indexer.graph import load_graph
    from arch_indexer.mermaid_gen import generate_diagrams, load_parts_for_docs

    graph_path = target_repo / docs_dir / "graph.json"
    if not graph_path.is_file():
        return {}
    try:
        parts = load_parts_for_docs(target_repo, docs_dir)
        return generate_diagrams(load_graph(graph_path), parts=parts)
    except (OSError, ValueError):
        return {}


def _sync_drifted_diagrams(
    target_repo: Path,
    docs_dir: str,
    previous_state: dict[str, Any] | None,
) -> DiagramSync:
    """Repair AUTO-DIAGRAM blocks that drifted with the graph instead of with the source.

    A move-only delta rewrites the graph's line-numbered node ids, so every regenerated
    diagram differs from the block the last ``index`` wrote. The document itself was not
    touched, so the ordinary impact computation sees no change and the run would report
    up to date while ``check-mermaid`` fails. Only blocks that still carry the hash recorded
    in ``state.json`` (or unrecorded blocks added since the last index) are regenerated; a
    block edited since the last index keeps its content and is returned in ``stale`` so its
    section stays impacted (spec 7.1: graph output owns the block, but the repair must not
    overwrite an edit a worker should see).
    """
    from arch_indexer.mermaid_gen import (
        render_auto_diagram_block,
        replace_auto_diagram_block,
    )

    diagrams = _graph_diagrams(target_repo, docs_dir)
    if not diagrams:
        return DiagramSync()
    previous_hashes = (previous_state or {}).get("diagram_hashes") or {}
    updated_docs: list[str] = []
    repaired: dict[tuple[str, str], set[str]] = {}
    stale: dict[tuple[str, str], set[str]] = {}
    for doc_name in CANONICAL_DOCS:
        doc_rel = f"{docs_dir}/{doc_name}"
        doc_path = target_repo / doc_rel
        if not doc_path.is_file():
            continue
        original = doc_path.read_text(encoding="utf-8", errors="replace")
        updated = original
        for section in parse_doc_sections(original, doc_rel):
            key = (doc_rel, section.section_id)
            for diagram_id, current_hash in sorted(section.diagram_hashes.items()):
                code = diagrams.get(diagram_id)
                if code is None:
                    continue
                block = render_auto_diagram_block(diagram_id, code)
                if compute_auto_diagram_hashes(block).get(diagram_id) == current_hash:
                    continue
                recorded = ((previous_hashes.get(doc_rel) or {}).get(section.section_id) or {}).get(
                    diagram_id
                )
                if recorded is not None and recorded != current_hash:
                    stale.setdefault(key, set()).add(diagram_id)
                    continue
                updated = replace_auto_diagram_block(updated, diagram_id, block)
                repaired.setdefault(key, set()).add(diagram_id)
        if updated != original:
            doc_path.write_text(updated, encoding="utf-8")
            updated_docs.append(doc_rel)
    return DiagramSync(updated_docs=updated_docs, repaired=repaired, stale=stale)


def _rel_posix(path: Path, repo_root: Path) -> str:
    try:
        return path.relative_to(repo_root).as_posix()
    except ValueError:
        try:
            return path.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()


def _scoped_delta(
    delta: Delta,
    include_tests: bool,
    scope_options: ScopeOptions | None = None,
) -> Delta:
    return Delta(
        is_first_run=delta.is_first_run,
        added_files=[
            p for p in delta.added_files if in_scope(p, include_tests, scope_options=scope_options)
        ],
        modified_files=[
            p
            for p in delta.modified_files
            if in_scope(p, include_tests, scope_options=scope_options)
        ],
        deleted_files=[
            p
            for p in delta.deleted_files
            if in_scope(p, include_tests, scope_options=scope_options)
        ],
        added_symbols=[
            s
            for s in delta.added_symbols
            if in_scope(s["file_path"], include_tests, scope_options=scope_options)
        ],
        modified_symbols=[
            s
            for s in delta.modified_symbols
            if in_scope(s["file_path"], include_tests, scope_options=scope_options)
        ],
        moved_symbols=[
            s
            for s in delta.moved_symbols
            if in_scope(s["file_path"], include_tests, scope_options=scope_options)
        ],
        deleted_symbols=[
            s
            for s in delta.deleted_symbols
            if in_scope(s["file_path"], include_tests, scope_options=scope_options)
        ],
        purely_moved_files=[
            p
            for p in delta.purely_moved_files
            if in_scope(p, include_tests, scope_options=scope_options)
        ],
    )


def _peak_rss_mb() -> float | None:
    """Return process peak resident set size in MiB, or None if unavailable."""
    if _resource is None:
        return None
    try:
        max_rss = _resource.getrusage(_resource.RUSAGE_SELF).ru_maxrss
    except OSError:
        return None
    if max_rss <= 0:
        return None
    if sys.platform == "darwin":
        return max_rss / (1024.0 * 1024.0)
    return max_rss / 1024.0


def _print_run_summary(delta: Delta, report: Any) -> None:
    """Print a delta/impact summary whose wording agrees with the process exit code.

    An unchanged tree can still leave required sections impacted (for example an empty
    section or an edited AUTO-DIAGRAM block). Reporting "documentation is up to date"
    beside an impacted-section count tells a reader to stop work that this same run says
    is still needed, so the up-to-date message is reserved for a genuinely completed run.
    """
    impacted = len(report.sections)
    missing = len(report.missing_sections)
    if not delta.is_first_run and delta.is_empty():
        if impacted or missing:
            print(
                f"No source changes: {impacted + missing} documentation section(s) still impacted"
            )
        else:
            print("No changes: documentation is up to date")
    else:
        print(delta.format_summary())
    if impacted:
        print(f"Impacted sections: {impacted}")
    if missing:
        print(f"Missing sections: {missing}")


def _warn_full_unit_fallback(unit: IndexUnit, reason: str, message: str, files_count: int) -> None:
    """Say loudly that every file of one unit lost its precise index."""
    detail = f": {message}" if message else ""
    sys.stderr.write(
        f"Warning: all {files_count} {unit.language} file(s) in unit '{unit.unit_id}' "
        f"fell back to Tier 2 [{reason}]{detail}\n"
    )


def _unit_fallback_reason(result: IndexResult) -> str | None:
    """The reason recorded for a unit: its Tier 2 fallback, or partial SCIP coverage."""
    reasons = sorted({f.get("fallback_reason") for f in result.files if f.get("fallback_reason")})
    return ",".join(reasons) if reasons else result.fallback_reason


def _all_files_fell_back(result: IndexResult) -> bool:
    if not result.files:
        return False
    return all(f.get("tier") == IndexingTier.TIER2.value for f in result.files)


@dataclass
class _UnitPlan:
    """Incremental execution plan for a single discovered IndexUnit."""

    plugin: Any
    unit: IndexUnit
    manifest_hash: str
    files_hash: str
    file_hashes: dict[str, str]
    path_by_rel: dict[str, Path]
    action: str  # "skip" | "full_unit" | "partial_tier2"
    changed_rel_paths: list[str] = field(default_factory=list)
    file_records: list[dict[str, Any]] = field(default_factory=list)
    symbol_records: list[dict[str, Any]] = field(default_factory=list)
    tier2_definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None


def _unit_path_map(unit: IndexUnit) -> dict[str, Path]:
    root = unit.root_dir.resolve()
    mapping: dict[str, Path] = {}
    for full_path in unit.files:
        try:
            rel_path = full_path.resolve().relative_to(root).as_posix()
        except ValueError:
            rel_path = str(full_path)
        mapping[rel_path] = full_path
    return mapping


def _hydrated_file_record(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "path": record["path"],
        "language": record["language"],
        "sha256": record["sha256"],
        "line_count": record["line_count"],
        "module": record["module"],
        "tier": record["tier"],
        "fallback_reason": record.get("fallback_reason"),
        "unit_id": record.get("unit_id"),
        "ecosystem": record.get("ecosystem"),
        "api_hash": record.get("api_hash"),
    }


def _compute_api_changed_rels(
    plugin: LanguagePlugin,
    path_by_rel: dict[str, Path],
    rels: list[str],
    prev_files: dict[str, dict[str, Any]],
) -> list[str] | None:
    if type(plugin).api_signature_hash is LanguagePlugin.api_signature_hash:
        return None
    out: list[str] = []
    for rel in rels:
        try:
            data = path_by_rel[rel].read_bytes()
        except OSError:
            out.append(rel)
            continue
        new_hash = plugin.api_signature_hash(rel, data)
        if new_hash is None or new_hash != prev_files.get(rel, {}).get("api_hash"):
            out.append(rel)
    return out


def _load_previous_index(
    db_path: Path, *, force_full: bool, include_tests: bool
) -> tuple[
    bool,
    bool,
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, list[dict[str, Any]]],
    bool,
]:
    """Read existing unit/file/symbol state without mutating index.db."""
    if force_full or not db_path.is_file():
        return True, False, {}, {}, {}, False

    with IndexStore(db_path, read_only=True) as store:
        if store.needs_full_rebuild or "code_search_fts" not in store._existing_tables():
            return True, False, {}, {}, {}, False
        stored_scope = store.get_meta("include_tests")
        if stored_scope != ("true" if include_tests else "false"):
            return True, False, {}, {}, {}, False
        prev_version = store.get_meta("arch_indexer_version") or ""
        prev_units = {u["unit_id"]: u for u in store.get_unit_states()}
        prev_files = {f["path"]: f for f in store.get_file_records(include_unit_id=True)}
        prev_symbols: dict[str, list[dict[str, Any]]] = {}
        for sym in store.get_symbol_records():
            prev_symbols.setdefault(sym["file_path"], []).append(dict(sym))
        return False, True, prev_units, prev_files, prev_symbols, prev_version != __version__


def _needs_strict_recheck(
    plugin: Any, prev_unit: dict[str, Any], force_strict_check: bool, strict_any: bool
) -> bool:
    """True when a strict flag must re-run Tier 1 for a unit that previously fell back."""
    if not plugin.has_tier1_indexer:
        return False
    reason = prev_unit.get("fallback_reason")
    if strict_any and reason:
        return True
    return force_strict_check and reason in ("tool_unavailable", "offline_unsupported")


def _prev_file_matches_unit(
    plugin_name: str,
    unit_id: str,
    rel: str,
    pf: dict[str, Any] | None,
    expected_sha: str | None,
) -> bool:
    if pf is None or pf.get("sha256") != expected_sha:
        return False
    if plugin_name == "infra" and is_python_config_file(rel):
        return True
    return pf.get("unit_id") == unit_id


def _build_unit_plans(
    all_units: list[tuple[Any, IndexUnit]],
    *,
    incremental_available: bool,
    version_changed: bool,
    force_strict_check: bool,
    strict_any: bool = False,
    tier2_only: bool = False,
    prev_units: dict[str, dict[str, Any]],
    prev_files: dict[str, dict[str, Any]],
    prev_symbols: dict[str, list[dict[str, Any]]],
    tier2_workers: int | None = None,
) -> list[_UnitPlan]:
    """Plan each unit and run Phase 1 definitions extraction only for changed files/units."""
    plans: list[_UnitPlan] = []
    extract_jobs: list[tuple[int, Any, IndexUnit]] = []

    for idx, (plugin, unit) in enumerate(all_units):
        m_hash = manifest_sha256(plugin, unit)
        f_hashes = unit_file_hashes(unit)
        f_hash = files_sha256_from_map(f_hashes)
        path_by_rel = _unit_path_map(unit)
        prev_u = prev_units.get(unit.unit_id) if incremental_available else None

        if prev_u is None:
            extract_jobs.append((idx, plugin, unit))
            plans.append(
                _UnitPlan(
                    plugin=plugin,
                    unit=unit,
                    manifest_hash=m_hash,
                    files_hash=f_hash,
                    file_hashes=f_hashes,
                    path_by_rel=path_by_rel,
                    action="full_unit",
                    changed_rel_paths=sorted(path_by_rel),
                )
            )
            continue

        all_files_match = all(
            _prev_file_matches_unit(
                plugin.name, unit.unit_id, rel, prev_files.get(rel), f_hashes.get(rel)
            )
            for rel in path_by_rel
        )
        if (
            prev_u.get("manifest_sha256") == m_hash
            and prev_u.get("files_sha256") == f_hash
            and all_files_match
            and not _needs_strict_recheck(plugin, prev_u, force_strict_check, strict_any)
            and not (tier2_only and prev_u.get("tier") == IndexingTier.TIER1.value)
        ):
            owned_rels = [
                rel
                for rel in sorted(path_by_rel)
                if not (plugin.name == "infra" and is_python_config_file(rel))
            ]
            file_recs = [_hydrated_file_record(prev_files[rel]) for rel in owned_rels]
            sym_recs = [dict(s) for rel in owned_rels for s in prev_symbols.get(rel, ())]
            plans.append(
                _UnitPlan(
                    plugin=plugin,
                    unit=unit,
                    manifest_hash=m_hash,
                    files_hash=f_hash,
                    file_hashes=f_hashes,
                    path_by_rel=path_by_rel,
                    action="skip",
                    file_records=file_recs,
                    symbol_records=sym_recs,
                )
            )
            continue

        manifest_changed = prev_u.get("manifest_sha256") != m_hash
        if plugin.name == "infra" and not version_changed:
            # Infra manifest_sha256 hashes the infra files themselves; each file is independent.
            manifest_changed = False

        if (
            manifest_changed
            or (prev_u.get("tier") == IndexingTier.TIER1.value and plugin.has_tier1_indexer)
            or _needs_strict_recheck(plugin, prev_u, force_strict_check, strict_any)
            or (tier2_only and prev_u.get("tier") == IndexingTier.TIER1.value)
        ):
            extract_jobs.append((idx, plugin, unit))
            plans.append(
                _UnitPlan(
                    plugin=plugin,
                    unit=unit,
                    manifest_hash=m_hash,
                    files_hash=f_hash,
                    file_hashes=f_hashes,
                    path_by_rel=path_by_rel,
                    action="full_unit",
                    changed_rel_paths=sorted(path_by_rel),
                )
            )
            continue

        changed_rels = [
            rel
            for rel in sorted(path_by_rel)
            if not _prev_file_matches_unit(
                plugin.name, unit.unit_id, rel, prev_files.get(rel), f_hashes.get(rel)
            )
        ]
        if changed_rels:
            api_changed = _compute_api_changed_rels(plugin, path_by_rel, changed_rels, prev_files)
            if api_changed is not None:
                changed_rels = plugin.partial_reindex_paths(
                    path_by_rel, changed_rels, api_changed_rels=api_changed
                )
            else:
                changed_rels = plugin.partial_reindex_paths(path_by_rel, changed_rels)
            sub_unit = IndexUnit(
                unit_id=unit.unit_id,
                name=unit.name,
                language=unit.language,
                root_dir=unit.root_dir,
                files=[path_by_rel[rel] for rel in changed_rels],
                metadata=unit.metadata,
            )
            extract_jobs.append((idx, plugin, sub_unit))
        plans.append(
            _UnitPlan(
                plugin=plugin,
                unit=unit,
                manifest_hash=m_hash,
                files_hash=f_hash,
                file_hashes=f_hashes,
                path_by_rel=path_by_rel,
                action="partial_tier2",
                changed_rel_paths=changed_rels,
            )
        )

    extracted_by_idx: dict[int, tuple[list[dict[str, Any]], list[dict[str, Any]]]] = {}
    if extract_jobs:
        workers = tier2_workers or tier2_worker_count(len(extract_jobs))
        extracted_list = parallel_map_ordered(
            extract_jobs,
            lambda job: job[1].extract_definitions(job[2]),
            max_workers=workers,
            use_processes=True,
        )
        for (idx, _plugin, _target_unit), defs in zip(extract_jobs, extracted_list, strict=True):
            extracted_by_idx[idx] = defs

    for idx, plan in enumerate(plans):
        if plan.action == "skip":
            continue
        if plan.action == "full_unit":
            file_recs, sym_recs = extracted_by_idx[idx]
            plan.file_records = file_recs
            plan.symbol_records = sym_recs
            plan.tier2_definitions = (file_recs, sym_recs)
            continue

        changed_file_recs, changed_sym_recs = extracted_by_idx.get(idx, ([], []))
        changed_set = set(plan.changed_rel_paths)
        all_file_recs = list(changed_file_recs)
        all_sym_recs = list(changed_sym_recs)
        for rel in sorted(plan.path_by_rel):
            if (
                rel not in changed_set
                and rel in prev_files
                and not (plan.plugin.name == "infra" and is_python_config_file(rel))
            ):
                all_file_recs.append(_hydrated_file_record(prev_files[rel]))
                all_sym_recs.extend(dict(s) for s in prev_symbols.get(rel, ()))
        all_file_recs.sort(key=lambda f: f["path"])
        all_sym_recs.sort(
            key=lambda s: (s["file_path"], s["start_line"], s["end_line"], s["fqname"])
        )
        plan.file_records = all_file_recs
        plan.symbol_records = all_sym_recs
        plan.tier2_definitions = (changed_file_recs, changed_sym_recs)

    return plans


def _query_impacted_files(
    db_path: Path,
    removed_fqs: set[str],
    added_fqs: set[str],
    *,
    http_route_config_changed: bool,
    changed_fqs: set[str] | None = None,
    reindexed_paths: set[str] | None = None,
) -> set[str]:
    """Find previously indexed files whose references/unresolved refs depend on changed fqnames."""
    if (
        not removed_fqs
        and not added_fqs
        and not http_route_config_changed
        and not changed_fqs
        and not reindexed_paths
    ):
        return set()
    impacted: set[str] = set()
    with IndexStore(db_path, read_only=True) as store:
        if removed_fqs:
            fq_list = sorted(removed_fqs)
            for chunk_start in range(0, len(fq_list), 500):
                batch = fq_list[chunk_start : chunk_start + 500]
                placeholders = ", ".join("?" for _ in batch)
                rows = store.conn.execute(
                    f'SELECT DISTINCT file_path FROM "references" '
                    f"WHERE symbol_fqname IN ({placeholders})",
                    batch,
                ).fetchall()
                impacted.update(row[0] for row in rows)
        if added_fqs:
            candidates: set[str] = set(added_fqs)
            for fq in added_fqs:
                candidates.add(fq.rsplit(".", 1)[-1])
                if "." in fq:
                    candidates.add(fq.rsplit(".", 1)[0])
            cand_list = sorted(candidates)
            for chunk_start in range(0, len(cand_list), 500):
                batch = cand_list[chunk_start : chunk_start + 500]
                placeholders = ", ".join("?" for _ in batch)
                rows = store.conn.execute(
                    f"SELECT DISTINCT file_path FROM unresolved_refs "
                    f"WHERE raw_symbol IN ({placeholders})",
                    batch,
                ).fetchall()
                impacted.update(row[0] for row in rows)
        if http_route_config_changed:
            impacted.update(list_entrypoint_files(store.conn, kind="http"))
        if changed_fqs:
            fq_list = sorted(changed_fqs)
            for chunk_start in range(0, len(fq_list), 500):
                batch = fq_list[chunk_start : chunk_start + 500]
                placeholders = ", ".join("?" for _ in batch)
                rows = store.conn.execute(
                    f"SELECT DISTINCT ep.file_path FROM entrypoints ep "
                    f'JOIN "references" r ON r.file_path = ep.file_path '
                    f"WHERE r.symbol_fqname IN ({placeholders})",
                    batch,
                ).fetchall()
                impacted.update(row[0] for row in rows)
        if reindexed_paths:
            ep_cols = {
                row[1] for row in store.conn.execute('PRAGMA table_info("entrypoints")').fetchall()
            }
            if "auth_evidence" in ep_cols:
                ev_rows = store.conn.execute(
                    "SELECT DISTINCT file_path, auth_evidence FROM entrypoints "
                    "WHERE auth_evidence IS NOT NULL AND auth_evidence != ''"
                ).fetchall()
                for ep_fp, raw_ev in ev_rows:
                    try:
                        items = json.loads(raw_ev) if raw_ev.startswith("[") else [raw_ev]
                    except (TypeError, ValueError):
                        continue
                    if isinstance(items, list) and any(
                        isinstance(it, str) and it.rsplit(":", 1)[0] in reindexed_paths
                        for it in items
                    ):
                        impacted.add(ep_fp)
    return impacted


def _safe_read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes() if path.is_file() else b""
    except OSError:
        return b""


def _django_rest_route_files(db_path: Path, changed: list[Path]) -> set[str]:
    """Python route files, when a changed file may move the login rule of a Django REST view.

    That rule can stand in any file: the settings, a view, a permission or its helpers. The
    previous index still knows about ``rest_framework`` when an edit removes its last mention.
    The same holds for a Flask route, whose request hooks and their helpers can stand anywhere.
    """
    if not changed:
        return set()
    with IndexStore(db_path, read_only=True) as store:
        known = store.conn.execute(
            "SELECT 1 FROM unresolved_refs WHERE language = 'python' "
            "AND (raw_symbol >= 'rest_framework' AND raw_symbol < 'rest_framework/' "
            "OR raw_symbol >= 'flask' AND raw_symbol < 'flask/') LIMIT 1"
        ).fetchone()
        if not known and not any(
            any(w in raw for w in (b"rest_framework", b"flask"))
            for p in changed
            if (raw := _safe_read_bytes(p))
        ):
            return set()
        ep_sources = _load_entrypoint_sources(store)
        target_to_sources: dict[str, set[str]] = {}
        for src, targets in ep_sources.items():
            for t in targets:
                target_to_sources.setdefault(t, set()).add(src)
        routes: set[str] = set()
        for p in list_entrypoint_files(store.conn, kind="http"):
            if not p.endswith(".py"):
                continue
            if p in target_to_sources:
                routes.update(s for s in target_to_sources[p] if s.endswith(".py"))
            else:
                routes.add(p)
        admin = store.conn.execute(
            "SELECT symbol_fqname FROM entrypoints WHERE kind = 'http' "
            "AND route_or_trigger LIKE '/admin/%' AND file_path LIKE '%.py'"
        ).fetchall()
    # The route of a ``ModelAdmin`` is written while reading the file that registers the class.
    owners = {(row[0] or "").rpartition(".")[0] for row in admin} - {""}
    return routes | _query_impacted_files(db_path, owners, set(), http_route_config_changed=False)


def _load_unread_files(store: IndexStore) -> list[dict[str, Any]]:
    raw = store.get_meta("unread_files_json")
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except ValueError:
        return []
    return (
        [dict(item) for item in parsed if isinstance(item, dict)]
        if isinstance(parsed, list)
        else []
    )


def _collect_unit_unread(
    plan: _UnitPlan,
    expected_paths: set[str],
    res: IndexResult,
    unread_out: list[dict[str, Any]],
) -> None:
    """Record unreadable and syntax-error files from ``res.files`` for ``plan``."""
    read_paths = {str(f["path"]) for f in res.files}
    for rel in sorted(expected_paths - read_paths):
        full_path = plan.path_by_rel.get(rel)
        reason = "not_indexed"
        if full_path is not None:
            try:
                with full_path.open("rb"):
                    pass
            except OSError:
                reason = "unreadable"
        unread_out.append({"file": rel, "check": "index", "reason": reason})
    tier2_err_lines: dict[str, int] = {}
    if plan.tier2_definitions is not None:
        for f_rec in plan.tier2_definitions[0]:
            if f_rec.get("syntax_error_line") is not None:
                tier2_err_lines[str(f_rec["path"])] = int(f_rec["syntax_error_line"])
    for f_rec in res.files:
        fp = str(f_rec["path"])
        err_line = f_rec.get("syntax_error_line")
        if err_line is None:
            err_line = tier2_err_lines.get(fp)
        if err_line is not None:
            unread_out.append(
                {
                    "file": fp,
                    "check": "index",
                    "reason": "syntax_errors",
                    "line": int(err_line),
                }
            )


def _load_entrypoint_sources(store: IndexStore) -> dict[str, list[str]]:
    """Load ``source_file -> [target_file, ...]`` map from ``meta``."""
    raw = store.get_meta("entrypoint_sources")
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        str(src): [str(t) for t in targets]
        for src, targets in data.items()
        if isinstance(targets, list)
    }


def _collect_api_changed_files(
    plans: list[_UnitPlan],
    prev_files: dict[str, dict[str, Any]],
    indexed_paths: set[str],
) -> set[str]:
    """Return Python/TypeScript files whose api_hash changed, was missing, or left the index."""
    changed: set[str] = set()
    for rel in sorted(set(prev_files) - indexed_paths):
        if prev_files[rel].get("language") in ("python", "typescript"):
            changed.add(rel)
    for plan in plans:
        if plan.action == "skip" or plan.plugin.name not in ("python", "typescript"):
            continue
        file_rec_by_path = {f["path"]: f for f in plan.file_records}
        for rel in plan.changed_rel_paths:
            old_hash = prev_files.get(rel, {}).get("api_hash")
            new_hash = file_rec_by_path.get(rel, {}).get("api_hash")
            if old_hash is None or new_hash is None or new_hash != old_hash:
                changed.add(rel)
    return changed


def _query_import_dependents(
    store: IndexStore,
    target_files: set[str],
    prev_files: dict[str, dict[str, Any]],
    prev_symbols: dict[str, list[dict[str, Any]]],
    cur_files: dict[str, dict[str, Any]],
    cur_symbols: dict[str, list[dict[str, Any]]],
    unres_imports: list[tuple[str, str]],
) -> set[str]:
    """Return indexed files that import any file in ``target_files`` via stored import rows."""
    target_fqs: set[str] = set()
    target_mods: set[str] = set()
    for rel in target_files:
        for sym in prev_symbols.get(rel, ()):
            target_fqs.add(sym["fqname"])
        for sym in cur_symbols.get(rel, ()):
            target_fqs.add(sym["fqname"])
        for rec in (prev_files.get(rel), cur_files.get(rel)):
            if rec and rec.get("module"):
                target_mods.add(str(rec["module"]))

    exact_targets = sorted(target_fqs | target_mods)
    if not exact_targets:
        return set()

    importers: set[str] = set()
    for chunk_start in range(0, len(exact_targets), 500):
        batch = exact_targets[chunk_start : chunk_start + 500]
        placeholders = ", ".join("?" for _ in batch)
        rows = store.conn.execute(
            f'SELECT DISTINCT file_path FROM "references" '
            f"WHERE ref_kind = 'import' AND symbol_fqname IN ({placeholders})",
            batch,
        ).fetchall()
        importers.update(row[0] for row in rows)

    for m in sorted(target_mods):
        rows = store.conn.execute(
            'SELECT DISTINCT file_path FROM "references" '
            "WHERE ref_kind = 'import' AND symbol_fqname >= ? AND symbol_fqname < ?",
            (f"{m}.", f"{m}/"),
        ).fetchall()
        importers.update(row[0] for row in rows)

    if unres_imports:
        exact_set = set(exact_targets)
        mod_prefixes = tuple(f"{m}." for m in target_mods)
        for file_path, raw_symbol in unres_imports:
            if raw_symbol in exact_set or (mod_prefixes and raw_symbol.startswith(mod_prefixes)):
                importers.add(file_path)
    return importers


def _promote_impacted_dependents(
    db_path: Path,
    plans: list[_UnitPlan],
    prev_units: dict[str, dict[str, Any]],
    prev_files: dict[str, dict[str, Any]],
    prev_symbols: dict[str, list[dict[str, Any]]],
) -> None:
    """Promote unchanged units/files impacted by this run's changes.

    That covers files referencing removed or newly added symbols, entrypoint
    source/target pairs, and importers in any unit of a file whose ``api_hash``
    changed, followed transitively until no new file is promoted.
    """
    removed_fqs: set[str] = set()
    added_fqs: set[str] = set()
    reindexed_paths: set[str] = set()
    http_route_config_changed = False

    # A file purged from the index (deleted, moved out of its unit, or gone with its unit)
    # still owns symbols dependents referenced, and a removed Python file may have unmounted
    # a router, so treat both exactly like a symbol disappearing from a re-indexed file.
    indexed_paths = {f["path"] for plan in plans for f in plan.file_records}
    for rel in sorted(set(prev_files) - indexed_paths):
        removed_fqs.update(s["fqname"] for s in prev_symbols.get(rel, ()))
        # A removed TypeScript file may have been a NestJS bootstrap (global prefix,
        # versioning) that every controller route in its unit depends on.
        if prev_files[rel].get("language") in ("python", "typescript"):
            http_route_config_changed = True

    changed_fqs: set[str] = set()
    for plan in plans:
        if plan.action == "skip":
            continue
        reindexed_set = set(plan.changed_rel_paths)
        reindexed_paths.update(reindexed_set)
        new_by_file: dict[str, set[str]] = {}
        for sym in plan.symbol_records:
            if sym["file_path"] in reindexed_set:
                new_by_file.setdefault(sym["file_path"], set()).add(sym["fqname"])
        for rel in reindexed_set:
            if plan.plugin.name == "infra" and is_python_config_file(rel):
                continue
            old_fqs = {s["fqname"] for s in prev_symbols.get(rel, ())}
            new_fqs = new_by_file.get(rel, set())
            removed_fqs.update(old_fqs - new_fqs)
            added_fqs.update(new_fqs - old_fqs)
            changed_fqs.update(old_fqs | new_fqs)
            if plan.plugin.name == "python":
                try:
                    raw = plan.path_by_rel[rel].read_bytes()
                    if b"include_router" in raw or b"register_blueprint" in raw:
                        http_route_config_changed = True
                except OSError:
                    pass

    impacted = _query_impacted_files(
        db_path,
        removed_fqs,
        added_fqs,
        http_route_config_changed=http_route_config_changed,
        changed_fqs=changed_fqs,
        reindexed_paths=reindexed_paths,
    )
    impacted |= _django_rest_route_files(
        db_path,
        [
            path
            for plan in plans
            if plan.plugin.name == "python"
            for rel, path in plan.path_by_rel.items()
            if rel in reindexed_paths
        ],
    )
    api_changed_files = _collect_api_changed_files(plans, prev_files, indexed_paths)
    cur_files: dict[str, dict[str, Any]] = {}
    cur_symbols: dict[str, list[dict[str, Any]]] = {}
    if api_changed_files:
        for plan in plans:
            for f_rec in plan.file_records:
                cur_files[f_rec["path"]] = f_rec
            for sym in plan.symbol_records:
                cur_symbols.setdefault(sym["file_path"], []).append(sym)

    with IndexStore(db_path, read_only=True) as store:
        ep_sources = _load_entrypoint_sources(store)
        unres_imports = (
            [
                (str(row[0]), str(row[1]))
                for row in store.conn.execute(
                    "SELECT DISTINCT file_path, raw_symbol FROM unresolved_refs "
                    "WHERE ref_kind = 'import'"
                ).fetchall()
            ]
            if api_changed_files
            else []
        )
        reverse_ep_sources: dict[str, set[str]] = {}
        for src, targets in ep_sources.items():
            for tgt in targets:
                reverse_ep_sources.setdefault(tgt, set()).add(src)

        all_reindexed = reindexed_paths | impacted
        api_seen = set(api_changed_files)
        api_todo = set(api_changed_files)
        plugin_by_name: dict[str, LanguagePlugin] = {}
        all_paths_by_plugin: dict[str, dict[str, Path]] = {}
        file_cache_by_plugin: dict[str, dict[str, bytes]] = {}
        if api_changed_files:
            for plan in plans:
                if type(plan.plugin).importers_of is LanguagePlugin.importers_of:
                    continue
                pname = plan.plugin.name
                plugin_by_name.setdefault(pname, plan.plugin)
                file_cache_by_plugin.setdefault(pname, {})
                bucket = all_paths_by_plugin.setdefault(pname, {})
                prev_u = prev_units.get(plan.unit.unit_id)
                if prev_u is not None and prev_u.get("tier") == IndexingTier.TIER1.value:
                    continue
                bucket.update(plan.path_by_rel)
        prev_matching_by_plan: dict[int, list[str]] = {}
        while True:
            changed = False
            if api_todo:
                importers = _query_import_dependents(
                    store,
                    api_todo,
                    prev_files,
                    prev_symbols,
                    cur_files,
                    cur_symbols,
                    unres_imports,
                )
                for pname, plugin in plugin_by_name.items():
                    plugin_rels = [
                        rel
                        for rel in api_todo
                        if (
                            cur_files.get(rel, {}).get("language")
                            or prev_files.get(rel, {}).get("language")
                        )
                        == pname
                    ]
                    if plugin_rels:
                        importers |= plugin.importers_of(
                            plugin_rels,
                            all_paths_by_plugin[pname],
                            cache=file_cache_by_plugin[pname],
                        )
                importers &= indexed_paths
                next_todo = importers - api_seen
                api_seen |= next_todo
                api_todo = next_todo
                new_importers = importers - all_reindexed
                if new_importers:
                    impacted.update(new_importers)
                    all_reindexed.update(new_importers)
                    changed = True
                if next_todo:
                    changed = True
            for f in list(all_reindexed):
                for dep in reverse_ep_sources.get(f, ()):
                    if dep not in all_reindexed:
                        impacted.add(dep)
                        all_reindexed.add(dep)
                        changed = True
                for tgt in ep_sources.get(f, ()):
                    if tgt not in all_reindexed:
                        impacted.add(tgt)
                        all_reindexed.add(tgt)
                        changed = True
            for plan in plans:
                if plan.action == "full_unit":
                    continue
                matching = sorted(rel for rel in plan.path_by_rel if rel in all_reindexed)
                if not matching or matching == prev_matching_by_plan.get(id(plan)):
                    continue
                prev_matching_by_plan[id(plan)] = matching
                prev_u = prev_units.get(plan.unit.unit_id)
                if (
                    plan.action == "skip"
                    and prev_u is not None
                    and prev_u.get("tier") == IndexingTier.TIER1.value
                    and plan.plugin.has_tier1_indexer
                ):
                    expanded = set(plan.path_by_rel)
                else:
                    api_changed = _compute_api_changed_rels(
                        plan.plugin, plan.path_by_rel, matching, prev_files
                    )
                    if api_changed is not None:
                        if api_seen:
                            api_changed = sorted(set(api_changed) | (set(matching) & api_seen))
                        expanded = set(
                            plan.plugin.partial_reindex_paths(
                                plan.path_by_rel, matching, api_changed_rels=api_changed
                            )
                        )
                    else:
                        expanded = set(
                            plan.plugin.partial_reindex_paths(plan.path_by_rel, matching)
                        )
                new_files = expanded - all_reindexed
                if new_files:
                    impacted.update(new_files)
                    all_reindexed.update(new_files)
                    changed = True
            if not changed:
                break

    impacted -= reindexed_paths
    if not impacted:
        return

    for plan in plans:
        matching = sorted(rel for rel in plan.path_by_rel if rel in impacted)
        if not matching:
            continue
        prev_u = prev_units.get(plan.unit.unit_id)
        if plan.action == "skip":
            if (
                prev_u is not None
                and prev_u.get("tier") == IndexingTier.TIER1.value
                and plan.plugin.has_tier1_indexer
            ):
                plan.action = "full_unit"
                plan.changed_rel_paths = sorted(plan.path_by_rel)
                plan.tier2_definitions = (plan.file_records, plan.symbol_records)
            else:
                plan.action = "partial_tier2"
                plan.changed_rel_paths = matching
                sub_unit = IndexUnit(
                    unit_id=plan.unit.unit_id,
                    name=plan.unit.name,
                    language=plan.unit.language,
                    root_dir=plan.unit.root_dir,
                    files=[plan.path_by_rel[rel] for rel in matching],
                    metadata=plan.unit.metadata,
                )
                plan.tier2_definitions = plan.plugin.extract_definitions(sub_unit)
        elif plan.action == "partial_tier2":
            combined = sorted(set(plan.changed_rel_paths) | set(matching))
            if combined != plan.changed_rel_paths:
                plan.changed_rel_paths = combined
                sub_unit = IndexUnit(
                    unit_id=plan.unit.unit_id,
                    name=plan.unit.name,
                    language=plan.unit.language,
                    root_dir=plan.unit.root_dir,
                    files=[plan.path_by_rel[rel] for rel in combined],
                    metadata=plan.unit.metadata,
                )
                plan.tier2_definitions = plan.plugin.extract_definitions(sub_unit)


def _build_unit_fts_rows(
    plan: _UnitPlan,
    res: IndexResult,
    repo_root: Path,
    language_owned_paths: set[str],
) -> list[tuple[str, str, str, str, str, int]]:
    fts_files = (
        [f for f in res.files if str(f.get("path") or "") not in language_owned_paths]
        if plan.plugin.name == "infra" and language_owned_paths
        else res.files
    )
    return build_fts_rows_for_unit(repo_root, fts_files, res.symbols)


def _execute_tier1_plans(
    plans: list[_UnitPlan],
    limits: dict[str, Any],
    symbol_context: dict[str, Any],
    *,
    max_parallel_units: int,
    repo_root: Path,
    language_owned_paths: set[str],
) -> dict[int, IndexResult | FallbackSignal]:
    """Execute Tier 1 indexing for planned full units, bounded by ``max_parallel_units``."""
    tier1_indices = [idx for idx, plan in enumerate(plans) if plan.action == "full_unit"]
    if not tier1_indices:
        return {}
    if limits.get("tier2_only"):
        return {
            idx: FallbackSignal(
                reason="tier2_only",
                message="Tier 1 skipped (--tier2-only)",
            )
            for idx in tier1_indices
        }

    def _run_one(idx: int) -> IndexResult | FallbackSignal:
        plan = plans[idx]
        res = plan.plugin.index_unit_tier1(
            plan.unit,
            limits,
            symbol_context=symbol_context,
            definitions=plan.tier2_definitions,
        )
        if isinstance(res, IndexResult):
            res.code_search_rows = _build_unit_fts_rows(plan, res, repo_root, language_owned_paths)
        return res

    results: dict[int, IndexResult | FallbackSignal] = {}
    if max_parallel_units > 1 and len(tier1_indices) > 1:
        with ThreadPoolExecutor(max_workers=max_parallel_units) as executor:
            futures = {idx: executor.submit(_run_one, idx) for idx in tier1_indices}
            for idx in tier1_indices:
                results[idx] = futures[idx].result()
    else:
        for idx in tier1_indices:
            results[idx] = _run_one(idx)
    return results


def _execute_tier2_plans(
    plans: list[_UnitPlan],
    tier1_results: dict[int, IndexResult | FallbackSignal],
    symbol_context: dict[str, Any],
    *,
    include_tests: bool,
    max_workers: int,
    repo_root: Path,
    language_owned_paths: set[str],
) -> dict[int, IndexResult]:
    """Execute Tier 2 tree-sitter extraction in parallel for fallback and partial units."""
    jobs: list[tuple[int, _UnitPlan, IndexUnit]] = []
    for idx, plan in enumerate(plans):
        if plan.action == "partial_tier2" and plan.changed_rel_paths:
            sub_unit = IndexUnit(
                unit_id=plan.unit.unit_id,
                name=plan.unit.name,
                language=plan.unit.language,
                root_dir=plan.unit.root_dir,
                files=[plan.path_by_rel[rel] for rel in plan.changed_rel_paths],
                metadata=plan.unit.metadata,
            )
            jobs.append((idx, plan, sub_unit))
        elif plan.action == "full_unit" and isinstance(tier1_results.get(idx), FallbackSignal):
            jobs.append((idx, plan, plan.unit))

    if not jobs:
        return {}

    def _run_one(job: tuple[int, _UnitPlan, IndexUnit]) -> IndexResult:
        _idx, plan, target_unit = job
        res = plan.plugin.index_unit_tier2(
            target_unit,
            symbol_context=symbol_context,
            definitions=plan.tier2_definitions,
            include_tests=include_tests,
        )
        res.code_search_rows = _build_unit_fts_rows(plan, res, repo_root, language_owned_paths)
        return res

    ordered_results = parallel_map_ordered(
        jobs, _run_one, max_workers=max_workers, use_processes=True
    )
    return {idx: res for (idx, _plan, _target_unit), res in zip(jobs, ordered_results, strict=True)}


DEFAULT_ROUTE_SOURCES: tuple[RouteSource, ...] = (
    OpenAPIRouteSource(),
    ProtoRouteSource(),
    DeclarativeRouteSource(),
)


def _verify_go_declarative_guards(
    routes: list[dict[str, Any]],
    repo_root: Path,
    units: list[IndexUnit],
) -> None:
    """Promote Go declarative routes (e.g. Fiber) to protected when guards are proven."""
    from arch_indexer.core.auth_status import (
        AUTH_STATUS_NOT_DETERMINED,
        AUTH_STATUS_PROTECTED,
        parse_auth_symbols,
    )

    fiber_routes = [
        ep
        for ep in routes
        if ep.get("rule_id") == "builtin:routes.fiber"
        and ep.get("auth_status") in (None, "", AUTH_STATUS_NOT_DETERMINED)
    ]
    if not fiber_routes:
        return
    go_units = [u for u in units if u.language == "go"]
    if not go_units:
        return
    import re

    from arch_indexer.plugins.go_plugin import (
        GoPlugin,
        _is_proven_go_middleware,
        _is_safe_proven_go_middleware_call,
        _parse_go_mod_module,
    )

    plugin = GoPlugin()
    proven_fqs: set[str] = set()
    unit_mods: dict[Path, str] = {}
    for u in go_units:
        proven_fqs.update(plugin.collect_own_guards_for_unit(u))
        gomod = u.root_dir / "go.mod"
        unit_mods[u.root_dir] = _parse_go_mod_module(gomod) if gomod.is_file() else ""

    fiber_route_methods = frozenset(
        {"get", "post", "put", "patch", "delete", "head", "options", "all", "add"}
    )
    cond_node_types = frozenset(
        {
            "if_statement",
            "expression_switch_statement",
            "type_switch_statement",
            "for_statement",
            "select_statement",
        }
    )

    def _pkg_mod_for_file(fp: str) -> str:
        full = repo_root / fp
        best_root: Path | None = None
        for rdir in unit_mods:
            if (full == rdir or rdir in full.parents) and (
                best_root is None or len(rdir.parts) > len(best_root.parts)
            ):
                best_root = rdir
        if best_root is None:
            return ""
        mod = unit_mods[best_root]
        try:
            rel = full.relative_to(best_root).as_posix()
        except ValueError:
            rel = fp
        rel_dir = Path(rel).parent.as_posix()
        return mod if rel_dir == "." else (f"{mod}/{rel_dir}" if mod else rel_dir)

    def _unwrap_chain(expr: Any, src: bytes) -> tuple[Any, list[tuple[Any, str, list[Any]]]]:
        steps: list[tuple[Any, str, list[Any]]] = []
        cur = expr
        while cur.type == "call_expression":
            fn = cur.child_by_field_name("function")
            if fn is None or fn.type != "selector_expression":
                break
            op = fn.child_by_field_name("operand")
            fld = fn.child_by_field_name("field")
            if op is None or fld is None or fld.text is None:
                break
            args_n = cur.child_by_field_name("arguments")
            args = [c for c in (args_n.named_children if args_n else ()) if c.type != "comment"]
            steps.append((cur, fld.text.decode("utf-8", "replace"), args))
            cur = op
        steps.reverse()
        return cur, steps

    def _collect_file_guards(full: Path, pkg_mod: str) -> list[tuple[int, int, list[str]]]:
        src = full.read_bytes()
        root = plugin.parser.parse(src).root_node
        raw_imports: dict[str, str] = {}
        for ch in root.named_children:
            if ch.type == "import_declaration":
                plugin._collect_import_bindings(ch, src, {}, raw_imports)
        recorded: list[tuple[int, int, list[str]]] = []

        def _resolve_mw(arg: Any, local_types: dict[str, str]) -> str | None:
            fn = arg.child_by_field_name("function") if arg.type == "call_expression" else arg
            if fn is None or fn.text is None:
                return None
            fn_txt = re.sub(r"\s+", "", fn.text.decode("utf-8", "replace"))
            if fn.type == "identifier":
                fq = f"{pkg_mod}.{fn_txt}" if pkg_mod else fn_txt
                return fq if fq in proven_fqs else None
            if fn.type == "selector_expression":
                op = fn.child_by_field_name("operand")
                fld = fn.child_by_field_name("field")
                op_txt = (
                    re.sub(r"\s+", "", op.text.decode("utf-8", "replace")) if op and op.text else ""
                )
                fld_txt = fld.text.decode("utf-8", "replace") if fld and fld.text else ""
                if not op_txt or not fld_txt:
                    return None
                if op_txt in raw_imports:
                    fq = f"{raw_imports[op_txt]}.{fld_txt}"
                    if fq in proven_fqs:
                        return fq
                    if _is_proven_go_middleware(f"{op_txt}.{fld_txt}", raw_imports):
                        if _is_safe_proven_go_middleware_call(fld_txt, arg, src):
                            return fq
                        return None
                elif op_txt in local_types:
                    fq = f"{local_types[op_txt]}.{fld_txt}"
                    if fq in proven_fqs:
                        return fq
            return None

        def _record_type_from_expr(var_name: str, rhs: Any, local_types: dict[str, str]) -> None:
            t_node = rhs
            if t_node.type == "unary_expression":
                t_node = t_node.child_by_field_name("operand") or t_node
            if t_node.type == "composite_literal":
                tn = t_node.child_by_field_name("type")
                if tn is not None and tn.text:
                    ttxt = tn.text.decode("utf-8", "replace").lstrip("*")
                    local_types[var_name] = plugin._resolve_type_fqname(ttxt, pkg_mod, raw_imports)

        def _seed_params(param_list: Any | None, local_types: dict[str, str]) -> None:
            if param_list is None:
                return
            for pd in param_list.named_children:
                if pd.type != "parameter_declaration":
                    continue
                tn = pd.child_by_field_name("type")
                if tn is None or not tn.text:
                    continue
                ttxt = tn.text.decode("utf-8", "replace").lstrip("*")
                resolved = plugin._resolve_type_fqname(ttxt, pkg_mod, raw_imports)
                for ch in pd.named_children:
                    if ch.type == "identifier" and ch.text:
                        local_types[ch.text.decode("utf-8", "replace")] = resolved

        def _handle_stmt(
            stmt: Any,
            router_mws: dict[str, list[str]],
            local_types: dict[str, str],
            in_conditional: bool,
        ) -> None:
            if stmt.type in ("short_var_declaration", "assignment_statement"):
                lhs_n = stmt.child_by_field_name("left")
                rhs_n = stmt.child_by_field_name("right")
                lhs_names = [
                    c.text.decode("utf-8", "replace")
                    for c in (lhs_n.named_children if lhs_n else ())
                    if c.type == "identifier" and c.text
                ]
                rhs_exprs = [
                    c for c in (rhs_n.named_children if rhs_n else ()) if c.type != "comment"
                ]
                for vname, rexpr in zip(lhs_names, rhs_exprs, strict=False):
                    _record_type_from_expr(vname, rexpr, local_types)
                    if rexpr.type == "call_expression":
                        if not _handle_call(
                            rexpr, router_mws, local_types, in_conditional, target=vname
                        ):
                            router_mws.pop(vname, None)
                    elif rexpr.type == "identifier" and rexpr.text:
                        rtxt = rexpr.text.decode("utf-8", "replace")
                        if rtxt in router_mws:
                            router_mws[vname] = list(router_mws[rtxt])
                        else:
                            router_mws.pop(vname, None)
                    else:
                        router_mws.pop(vname, None)
                return
            if stmt.type == "call_expression":
                _handle_call(stmt, router_mws, local_types, in_conditional)
                return
            for ch in stmt.named_children:
                if ch.type == "call_expression":
                    _handle_call(ch, router_mws, local_types, in_conditional)

        def _handle_call(
            call_node: Any,
            router_mws: dict[str, list[str]],
            local_types: dict[str, str],
            in_conditional: bool,
            target: str | None = None,
        ) -> bool:
            base, steps = _unwrap_chain(call_node, src)
            if not steps:
                return False
            recv = (
                base.text.decode("utf-8", "replace")
                if base.type == "identifier" and base.text
                else None
            )
            cur_mws = list(router_mws.get(recv, ())) if recv else []
            saw_group = False
            saw_route = False
            for cnode, mname, args in steps:
                if mname == "Group":
                    saw_group = True
                    for a in args[1:]:
                        fq = _resolve_mw(a, local_types)
                        if fq and fq not in cur_mws:
                            cur_mws.append(fq)
                elif mname == "Use" and args:
                    if (
                        args[0].type
                        not in (
                            "interpreted_string_literal",
                            "raw_string_literal",
                            "composite_literal",
                            "binary_expression",
                            "slice_expression",
                        )
                        and not in_conditional
                    ):
                        for a in args:
                            fq = _resolve_mw(a, local_types)
                            if fq and fq not in cur_mws:
                                cur_mws.append(fq)
                        if recv and len(steps) == 1:
                            router_mws[recv] = list(cur_mws)
                elif mname.lower() in fiber_route_methods:
                    saw_route = True
                    mw_nodes = (
                        args[2:-1] if mname.lower() == "add" and len(args) >= 4 else args[1:-1]
                    )
                    route_mws = list(cur_mws)
                    for a in mw_nodes:
                        fq = _resolve_mw(a, local_types)
                        if fq and fq not in route_mws:
                            route_mws.append(fq)
                    recorded.append((cnode.start_point[0] + 1, cnode.end_point[0] + 1, route_mws))
            if target and saw_group and not saw_route:
                router_mws[target] = list(cur_mws)
                return True
            return False

        def _has_goto(node: Any) -> bool:
            stack = [node]
            while stack:
                cur = stack.pop()
                if cur.type == "goto_statement":
                    return True
                if cur.type != "func_literal" or cur is node:
                    stack.extend(cur.named_children)
            return False

        def _assigned_lhs_names(node: Any) -> set[str]:
            out: set[str] = set()
            stack = [node]
            while stack:
                cur = stack.pop()
                if cur.type == "assignment_statement":
                    lhs_n = cur.child_by_field_name("left")
                    if lhs_n is not None:
                        for c in lhs_n.named_children:
                            if c.type == "identifier" and c.text:
                                out.add(c.text.decode("utf-8", "replace"))
                stack.extend(cur.named_children)
            return out

        def _walk_block(
            node: Any,
            router_mws: dict[str, list[str]],
            local_types: dict[str, str],
            in_conditional: bool,
        ) -> None:
            for ch in node.named_children:
                if ch.type in ("function_declaration", "method_declaration"):
                    fn_routers = dict(router_mws)
                    fn_types = dict(local_types)
                    _seed_params(ch.child_by_field_name("receiver"), fn_types)
                    _seed_params(ch.child_by_field_name("parameters"), fn_types)
                    body = ch.child_by_field_name("body")
                    if body is not None and not _has_goto(body):
                        _walk_block(body, fn_routers, fn_types, False)
                elif ch.type == "block":
                    _walk_block(ch, dict(router_mws), dict(local_types), in_conditional)
                    for v in _assigned_lhs_names(ch):
                        router_mws.pop(v, None)
                        local_types.pop(v, None)
                elif ch.type in ("for_statement", "select_statement"):
                    for v in _assigned_lhs_names(ch):
                        router_mws.pop(v, None)
                        local_types.pop(v, None)
                    _walk_block(ch, dict(router_mws), dict(local_types), True)
                elif ch.type in (
                    "expression_case",
                    "type_case",
                    "default_case",
                    "communication_case",
                ):
                    _walk_block(ch, dict(router_mws), dict(local_types), True)
                elif ch.type in cond_node_types:
                    _walk_block(ch, dict(router_mws), dict(local_types), True)
                    for v in _assigned_lhs_names(ch):
                        router_mws.pop(v, None)
                        local_types.pop(v, None)
                elif ch.type == "func_literal":
                    for v in _assigned_lhs_names(ch):
                        router_mws.pop(v, None)
                        local_types.pop(v, None)
                    body = ch.child_by_field_name("body")
                    if body is not None and not _has_goto(body):
                        lit_types = dict(local_types)
                        _seed_params(ch.child_by_field_name("parameters"), lit_types)
                        _walk_block(body, dict(router_mws), lit_types, True)
                else:
                    _handle_stmt(ch, router_mws, local_types, in_conditional)

        _walk_block(root, {}, {}, False)
        return recorded

    route_guards_by_file: dict[str, list[tuple[int, int, list[str]]]] = {}
    for ep in fiber_routes:
        fp = str(ep.get("file_path") or "")
        if not fp or fp in route_guards_by_file:
            continue
        full = repo_root / fp
        route_guards_by_file[fp] = (
            _collect_file_guards(full, _pkg_mod_for_file(fp)) if full.is_file() else []
        )

    for ep in fiber_routes:
        syms = parse_auth_symbols(ep.get("auth_symbols_json"))
        fp = str(ep.get("file_path") or "")
        ep_line = int(ep.get("line") or 0)
        best: tuple[int, list[str]] | None = None
        for sline, eline, route_mws in route_guards_by_file.get(fp, ()):
            if sline <= ep_line <= eline:
                span = eline - sline
                if best is None or span < best[0]:
                    best = (span, route_mws)
        matched = best[1] if best is not None else []
        if matched:
            for m in matched:
                if m not in syms:
                    syms.append(m)
            ep["auth_symbols_json"] = json.dumps(syms)
            ep["auth_status"] = AUTH_STATUS_PROTECTED
            ep["auth_status_reason"] = None


def _run_route_sources(
    route_sources: Sequence[RouteSource],
    repo_root: Path,
    store: IndexStore,
    units: list[IndexUnit],
    existing_eps: list[dict[str, Any]],
    scope_options: ScopeOptions | None,
) -> list[dict[str, Any]]:
    """Invoke post-merge RouteSource providers, deduplicate, and persist new routes."""
    candidate_routes: list[dict[str, Any]] = []
    for source in route_sources:
        candidate_routes.extend(source.extract_routes(repo_root, store.conn, units))
    if not candidate_routes:
        return existing_eps
    new_routes = deduplicate_route_entrypoints(
        existing_eps,
        candidate_routes,
        repo_root=repo_root,
        conn=store.conn,
        units=units,
    )
    new_routes = filter_rows(new_routes, True, scope_options=scope_options)
    if new_routes:
        _verify_go_declarative_guards(new_routes, repo_root, units)
        delete_superseded_handlerless_entrypoints(
            store.conn,
            new_routes,
            repo_root=repo_root,
            units=units,
        )
        store.insert_unit_data(entrypoints=new_routes)
        return filter_rows(
            store.get_entrypoint_records(),
            True,
            scope_options=scope_options,
        )
    return existing_eps


def _collect_register_call_edges(
    store: IndexStore,
    callers_by_file: dict[str, Any],
    caller_symbols: list[dict[str, Any]],
    *,
    include_tests: bool = False,
) -> list[dict[str, Any]]:
    """Resolve ``register`` facts into persisted ``call_edges`` rows."""
    reg_rows = store.conn.execute(
        "SELECT file_path, line, args_json FROM facts "
        "WHERE kind = 'register' AND args_json LIKE '%ref_fqname%' ORDER BY file_path, line"
    ).fetchall()
    if not reg_rows:
        return []
    sym_by_fq = {s["fqname"]: s for s in caller_symbols}
    methods_by_class: dict[str, list[dict[str, Any]]] = {}
    for s in caller_symbols:
        if s["kind"] == "method" and "." in s["fqname"]:
            methods_by_class.setdefault(s["fqname"].rsplit(".", 1)[0], []).append(s)
    lang_by_file = dict(store.conn.execute("SELECT path, language FROM files").fetchall())
    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for fp, ln, raw in reg_rows:
        caller = resolve_enclosing_caller(callers_by_file, fp, ln)
        if not caller:
            continue
        try:
            args = json.loads(raw or "[]")
        except json.JSONDecodeError:
            continue
        for arg in args if isinstance(args, list) else ():
            if not isinstance(arg, dict):
                continue
            rfq = arg.get("ref_fqname") or ""
            tgt = sym_by_fq.get(rfq)
            if tgt is None:
                continue
            targets: list[str] = []
            if tgt["kind"] in ("function", "method") and not arg.get("alias"):
                targets.append(rfq)
            elif tgt["kind"] == "class" and lang_by_file.get(fp) in _CALLBACK_LANGUAGES:
                targets.extend(
                    m["fqname"]
                    for m in methods_by_class.get(rfq, ())
                    if CALLBACK_METHOD_PATTERNS.match(m["name"])
                )
            for callee in targets:
                if caller == callee:
                    continue
                if not include_tests and not is_test_path(fp):
                    callee_sym = sym_by_fq.get(callee)
                    if callee_sym is not None and is_test_path(callee_sym["file_path"]):
                        continue
                key = (caller, callee, fp, int(ln))
                if key not in seen:
                    seen.add(key)
                    edges.append(
                        {
                            "caller_fqname": caller,
                            "callee_fqname": callee,
                            "file_path": fp,
                            "line": int(ln),
                            "edge_kind": "registers",
                        }
                    )
    return edges


def _populate_call_edges_and_roles(
    store: IndexStore,
    symbol_recs: list[dict[str, Any]],
    rel_recs: list[dict[str, Any]],
    entrypoints: list[dict[str, Any]],
    ref_recs: list[dict[str, Any]],
    synth_rows: list[dict[str, Any]],
    *,
    file_recs: list[dict[str, Any]] | None = None,
    fanout_cap: int | None = None,
    include_tests: bool = False,
) -> None:
    """Persist resolved call_edges and symbol_roles after unit indexing."""
    roles = classify_symbol_roles(symbol_recs, rel_recs, entrypoints=entrypoints)
    store.replace_symbol_roles(
        [
            {"fqname": fqname, "role": role.value, "reason": reason}
            for fqname, (role, reason) in roles.items()
        ]
    )

    caller_symbols = store.query_dicts(
        "SELECT fqname, name, kind, file_path, start_line, end_line, "
        "start_col, end_col, visibility "
        "FROM symbols ORDER BY file_path, start_line, end_line, fqname"
    )
    callers_by_file = build_caller_index(caller_symbols, synth_rows, include_variables=True)
    call_edge_rows: list[dict[str, Any]] = []
    for ref in ref_recs:
        if ref.get("ref_kind") != "call":
            continue
        callee = ref["symbol_fqname"]
        caller = resolve_enclosing_caller(
            callers_by_file, ref["file_path"], ref["line"], ref.get("col")
        )
        if not caller or caller == callee:
            continue
        call_edge_rows.append(
            {
                "caller_fqname": caller,
                "callee_fqname": callee,
                "file_path": ref["file_path"],
                "line": ref["line"],
                "edge_kind": "call",
            }
        )
    active_callers = {row["caller_fqname"] for row in call_edge_rows}
    call_edge_rows.extend(module_boot_edges(entrypoints, synth_rows, active_callers))

    symbols_by_fqname = {s["fqname"]: s for s in symbol_recs}
    direct_calls = [
        {
            "source_fqname": row["caller_fqname"],
            "target_fqname": row["callee_fqname"],
            "file": row["file_path"],
            "line": row["line"],
        }
        for row in call_edge_rows
        if row.get("edge_kind") == "call"
    ]
    poly_edges, _, _ = _dispatch_edges(
        direct_calls,
        symbol_recs,
        symbols_by_fqname,
        rel_recs,
        fanout_cap=fanout_cap if fanout_cap is not None else DEFAULT_DISPATCH_FANOUT_CAP,
        unit_by_file=dispatch_unit_by_file(file_recs or ()),
    )
    seen_dispatch: set[tuple[str, str, str, int]] = set()
    for edge in poly_edges:
        key = (edge["source_fqname"], edge["target_fqname"], edge["file"], int(edge["line"]))
        if key in seen_dispatch:
            continue
        seen_dispatch.add(key)
        call_edge_rows.append(
            {
                "caller_fqname": edge["source_fqname"],
                "callee_fqname": edge["target_fqname"],
                "file_path": edge["file"],
                "line": edge["line"],
                "edge_kind": "dispatch",
            }
        )
    call_edge_rows.extend(
        _collect_register_call_edges(
            store, callers_by_file, caller_symbols, include_tests=include_tests
        )
    )
    store.replace_call_edges(call_edge_rows)
    store.set_meta("call_edges_has_registers", "1")


def _run_inputs_fingerprint(
    target_repo: Path,
    *,
    module_depth: int | None,
    viewer: str,
    docs_dir: str,
    include_tests: bool,
    unit_roots: Iterable[Path] = (),
) -> str:
    """Return a stable digest of run-level inputs and repo config affecting outputs.

    Besides run options and repo config, this covers inputs the route sources read
    outside any unit's file list (``.proto`` services, OpenAPI specs, and framework
    manifests), so an edit to one of those defeats the unchanged-refresh fast path.
    """
    cfg_file = resolve_repo_config_path(target_repo)
    cfg_sha256 = hashlib.sha256(cfg_file.read_bytes()).hexdigest() if cfg_file.is_file() else ""
    spec_digest = hashlib.sha256()
    for rel, proto in discover_proto_files(target_repo):
        spec_digest.update(f"proto\0{rel}\0{proto!r}\0".encode())
    for rel, _doc, text in discover_openapi_specs(target_repo):
        spec_digest.update(f"openapi\0{rel}\0".encode())
        spec_digest.update(hashlib.sha256(text.encode("utf-8", "replace")).digest())
    seen_roots: set[Path] = set()
    for root in (target_repo, *unit_roots):
        root = Path(root)
        if root in seen_roots:
            continue
        seen_roots.add(root)
        for name in _ROUTE_MANIFEST_NAMES:
            mpath = root / name
            try:
                data = mpath.read_bytes() if mpath.is_file() else None
            except OSError:
                data = None
            if data is not None:
                spec_digest.update(f"manifest\0{mpath}\0".encode())
                spec_digest.update(hashlib.sha256(data).digest())
    payload = {
        "module_depth": module_depth,
        "viewer": viewer,
        "docs_dir": docs_dir,
        "include_tests": include_tests,
        "config_path": str(cfg_file),
        "config_sha256": cfg_sha256,
        "route_inputs_sha256": spec_digest.hexdigest(),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def run_index(
    repo_path: str | Path,
    *,
    offline: bool = False,
    tier2_only: bool = False,
    strict_tier1: bool = False,
    strict_tier1_any: bool = False,
    force_full: bool = False,
    node_max_heap_mb: int | None = None,
    jvm_max_heap_mb: int | None = None,
    unit_timeout_sec: int = 300,
    max_parallel_units: int = DEFAULT_MAX_PARALLEL_UNITS,
    chunk_files: int = DEFAULT_CHUNK_FILES,
    docs_dir: str = "docs",
    auto_relocate_citations: bool = False,
    include_tests: bool = False,
    module_depth: int | None = None,
    viewer: str = "v2",
    cache_dir: str | Path | None = None,
    maven_args: Sequence[str] | None = None,
    maven_online: bool = False,
    maven_reactor: bool | None = False,
    gradle_args: Sequence[str] | None = None,
    gradle_online: bool = False,
) -> int:
    """Index the target repository, diff it against the previous snapshot (spec 4, 5 and 7)."""
    target_repo = Path(repo_path).resolve()
    if not target_repo.is_dir():
        sys.stderr.write(
            f"Error: Target repository does not exist or is not a directory: {target_repo}\n"
        )
        return EXIT_ERROR

    if max_parallel_units <= 0:
        raise ValueError("max_parallel_units must be a positive integer")

    load_module_options(target_repo, module_depth)

    # Initialize store paths at <cache>/repos/<repo-id>/index.db
    cache_paths = RepoCachePaths.from_repo(target_repo, cache_dir_override=cache_dir)
    cache_paths.ensure_dirs()
    head_commit = git_head(target_repo) or ""

    plugins = [
        PythonPlugin(),
        TypeScriptPlugin(),
        JavaPlugin(),
        GoPlugin(),
        RustPlugin(),
        CSharpPlugin(),
        InfraScanner(),
    ]

    repo_config = load_rule_overrides(target_repo)
    scope_options = repo_config.scope_options
    phase_timings: dict[str, float] = {}

    # Discover units across plugins
    t_phase = time.perf_counter()
    all_units: list[tuple[Any, IndexUnit]] = []
    claimed_files: dict[str, str] = {}
    vendor_excluded_count = 0
    skipped_minified: list[str] = []
    with repo_files_cache():
        for plugin in plugins:
            units = plugin.detect(target_repo, chunk_files=chunk_files, include_tests=include_tests)
            for u in units:
                if u.files:
                    deduped_files: list[Path] = []
                    for f in u.files:
                        rel = _rel_posix(f, target_repo)
                        if is_excluded_by_scope(rel, scope_options):
                            if is_vendor_path(rel):
                                vendor_excluded_count += 1
                            continue
                        if u.language == "typescript" and is_minified_or_bundled_js(
                            rel, full_path=f
                        ):
                            skipped_minified.append(rel)
                            continue
                        owner = claimed_files.get(rel)
                        if owner is not None:
                            if u.language == "infra" and is_python_config_file(rel):
                                deduped_files.append(f)
                                continue
                            sys.stderr.write(
                                f"Warning: duplicate unit ownership for {rel}: "
                                f"kept {owner}, dropped from {u.unit_id}\n"
                            )
                            continue
                        claimed_files[rel] = u.unit_id
                        deduped_files.append(f)
                    u.files = deduped_files
                    if not u.files:
                        continue
                all_units.append((plugin, u))
        unreadable_dirs = get_unreadable_dirs(target_repo)
    if vendor_excluded_count > 0:
        sys.stderr.write(
            f"excluded {vendor_excluded_count} file(s) under vendor/ "
            "— re-include via [scope] include_globs\n"
        )
    if skipped_minified:
        preview = ", ".join(skipped_minified[:5])
        extra = f" (+{len(skipped_minified) - 5} more)" if len(skipped_minified) > 5 else ""
        sys.stderr.write(
            f"skipped {len(skipped_minified)} minified/bundled JS/TS file(s): {preview}{extra}\n"
        )
    phase_timings["discover"] = round(max(0.0, time.perf_counter() - t_phase), 6)

    # Load previous unit/file/symbol state without modifying index.db yet
    t_phase = time.perf_counter()
    (
        needs_clear,
        incremental_available,
        prev_units,
        prev_files,
        prev_symbols,
        version_changed,
    ) = _load_previous_index(
        cache_paths.index_db, force_full=force_full, include_tests=include_tests
    )

    tier2_workers = max(max_parallel_units, min(4, os.cpu_count() or 1))

    # Phase 1: Plan per unit and hydrate unchanged units from index.db
    unit_plans = _build_unit_plans(
        all_units,
        incremental_available=incremental_available,
        version_changed=version_changed,
        force_strict_check=offline and strict_tier1,
        strict_any=strict_tier1_any,
        tier2_only=tier2_only,
        prev_units=prev_units,
        prev_files=prev_files,
        prev_symbols=prev_symbols,
        tier2_workers=tier2_workers,
    )
    if incremental_available:
        _promote_impacted_dependents(
            cache_paths.index_db, unit_plans, prev_units, prev_files, prev_symbols
        )

    run_inputs_fp = _run_inputs_fingerprint(
        target_repo,
        module_depth=module_depth,
        viewer=viewer,
        docs_dir=docs_dir,
        include_tests=include_tests,
        unit_roots=[p.unit.root_dir for p in unit_plans],
    )

    if (
        not force_full
        and not auto_relocate_citations
        and incremental_available
        and not version_changed
        and all(p.action == "skip" for p in unit_plans)
    ):
        current_unit_ids = {p.unit.unit_id for p in unit_plans}
        repo_files_now = {f["path"] for p in unit_plans for f in p.file_records}
        docs_target = Path(docs_dir) if Path(docs_dir).is_absolute() else target_repo / docs_dir
        graph_file = docs_target / "graph.json"
        viewer_file = docs_target / "flow-viewer.html"
        overview_file = docs_target / "arch" / "overview.json"
        deps_file = docs_target / "arch" / "dependencies.json"
        prev_state = read_json(cache_paths.state_json)
        prev_master = read_json(cache_paths.master_index_json)
        prev_state_files = prev_state.get("files") if isinstance(prev_state, dict) else None
        with IndexStore(cache_paths.index_db, read_only=True) as ro_store:
            prev_inputs_fp = ro_store.get_meta("run_inputs_fingerprint")
            fast_path_ok = (
                current_unit_ids == set(prev_units)
                and repo_files_now == set(prev_files)
                and isinstance(prev_state, dict)
                and isinstance(prev_state_files, dict)
                and set(prev_state_files) == repo_files_now
                and all(
                    isinstance(prev_state_files[p], dict)
                    and prev_state_files[p].get("sha256") == prev_files[p].get("sha256")
                    for p in repo_files_now
                )
                and prev_master is not None
                and (prev_master.get("generated_at_commit") or "") == head_commit
                and prev_master.get("include_tests") == include_tests
                and prev_inputs_fp == run_inputs_fp
                and not unreadable_dirs
                and not any(
                    entry.get("reason") != "syntax_errors" for entry in _load_unread_files(ro_store)
                )
                and graph_file.is_file()
                and (viewer == "none" or viewer_file.is_file())
                and overview_file.is_file()
                and deps_file.is_file()
            )
            if fast_path_ok:
                cached_summary = ro_store.get_meta("last_summary_text")
                summary_out = (
                    cached_summary
                    if cached_summary
                    else ro_store.format_summary(
                        include_tests=include_tests, scope_options=scope_options
                    )
                )
        if fast_path_ok:
            print(summary_out)
            peak_rss_mb = _peak_rss_mb()
            if peak_rss_mb is not None:
                print(f"Peak RSS: {peak_rss_mb:.1f} MB")
            empty_delta = Delta()
            module_by_file = {
                path: record["module"]
                for path, record in (prev_state.get("files") or {}).items()
                if isinstance(record, dict)
                and record.get("module")
                and in_scope(path, include_tests, scope_options=scope_options)
            }
            report = compute_impacted_sections(
                docs_dir=docs_dir,
                doc_texts=_read_doc_texts(target_repo, docs_dir),
                delta=empty_delta,
                previous_state=prev_state,
                module_by_file=module_by_file,
            )
            next_module_sections = {
                module: sorted(section_keys)
                for module, section_keys in sorted(report.module_sections.items())
            }
            next_diagram_hashes = {
                doc: {
                    section_id: dict(sorted(hashes.items()))
                    for section_id, hashes in sorted(sections.items())
                }
                for doc, sections in sorted(report.diagram_hashes.items())
            }
            if (
                prev_state.get("module_sections") != next_module_sections
                or prev_state.get("diagram_hashes") != next_diagram_hashes
            ):
                updated_state = dict(prev_state)
                updated_state["module_sections"] = next_module_sections
                updated_state["diagram_hashes"] = next_diagram_hashes
                write_json(cache_paths.state_json, updated_state)
            write_json(cache_paths.index_delta_json, empty_delta.to_payload(cache_paths.repo_id))
            write_json(
                cache_paths.impacted_sections_json,
                report.to_payload(empty_delta, docs_dir=docs_dir),
            )
            _print_run_summary(empty_delta, report)
            if not report.sections and not report.missing_sections:
                return EXIT_OK
            return EXIT_DELTA_DETECTED

    repo_files: set[str] = set()
    fqnames_by_language: dict[str, set[str]] = {}
    modules_by_language: dict[str, set[str]] = {}
    symbols_by_language: dict[str, list[dict[str, Any]]] = {}
    files_by_language: dict[str, list[dict[str, Any]]] = {}

    for plan in unit_plans:
        language_fqnames = fqnames_by_language.setdefault(plan.plugin.name, set())
        language_modules = modules_by_language.setdefault(plan.plugin.name, set())
        for f in plan.file_records:
            repo_files.add(f["path"])
            language_modules.update(module_with_parents(f["module"]))
        for s in plan.symbol_records:
            language_fqnames.add(s["fqname"])
        symbols_by_language.setdefault(plan.plugin.name, []).extend(plan.symbol_records)
        files_by_language.setdefault(plan.plugin.name, []).extend(plan.file_records)

    names_by_language = {
        language: build_name_table(
            symbols_by_language.get(language, []), files_by_language.get(language, [])
        )
        for language in symbols_by_language
    }
    symbols_by_language.clear()

    csharp_member_types: dict[tuple[str, str], str] = {}
    csharp_ext_methods: dict[str, list[tuple[str, str]]] = {}
    csharp_plugin = next(
        (p.plugin for p in unit_plans if p.plugin.name == "csharp" and p.action != "skip"),
        None,
    )
    if csharp_plugin is not None:
        raw_member_entries: list[tuple[str, str, str, str, list[str], dict[str, str]]] = []
        raw_ext_entries: list[tuple[str, str, str, str, str, list[str], dict[str, str]]] = []
        for plan in unit_plans:
            if plan.plugin.name == "csharp":
                m_entries, e_entries = csharp_plugin.collect_unit_metadata(plan.unit)  # type: ignore[attr-defined]
                raw_member_entries.extend(m_entries)
                raw_ext_entries.extend(e_entries)
        if raw_member_entries or raw_ext_entries:
            cs_fqs = fqnames_by_language.get("csharp", set())
            cs_type_by_name_sets: dict[str, set[str]] = {}
            for fq in cs_fqs:
                if "." in fq and fq.rsplit(".", 1)[0] in cs_fqs:
                    continue
                cs_type_by_name_sets.setdefault(fq.rsplit(".", 1)[-1], set()).add(fq)
            cs_type_by_name = {k: sorted(v) for k, v in cs_type_by_name_sets.items()}
            for owner_fq, mname, raw_type, ns, imp, ali in raw_member_entries:
                csharp_member_types[(owner_fq, mname)] = csharp_plugin._resolve_base(  # type: ignore[attr-defined]
                    raw_type, ns, imp, ali, cs_fqs, cs_type_by_name
                )
            for mname, m_fq, raw_recv, _owner_fq, ns, imp, ali in raw_ext_entries:
                if m_fq not in cs_fqs:
                    continue
                recv_fq = (
                    csharp_plugin._resolve_base(  # type: ignore[attr-defined]
                        raw_recv, ns, imp, ali, cs_fqs, cs_type_by_name
                    )
                    if raw_recv
                    else ""
                )
                bucket = csharp_ext_methods.setdefault(mname, [])
                if (recv_fq, m_fq) not in bucket:
                    bucket.append((recv_fq, m_fq))

    symbol_context = {
        "fqnames": fqnames_by_language,
        "prefixes": {
            language: build_fqname_prefixes(fqnames)
            for language, fqnames in fqnames_by_language.items()
        },
        "modules": modules_by_language,
        "names": names_by_language,
        "files": repo_files,
        "file_records": files_by_language,
        "scope_options": scope_options,
        "csharp_member_types": csharp_member_types,
        "csharp_ext_methods": csharp_ext_methods,
        "unit_files": {
            plan.unit.unit_id: list(plan.unit.files)
            for plan in unit_plans
            if plan.action == "partial_tier2"
        },
    }
    phase_timings["plan"] = round(max(0.0, time.perf_counter() - t_phase), 6)

    limits = {
        "node_max_heap_mb": effective_node_heap_mb(
            node_max_heap_mb, max_parallel_units=max_parallel_units
        ),
        "jvm_max_heap_mb": effective_jvm_heap_mb(
            jvm_max_heap_mb, max_parallel_units=max_parallel_units
        ),
        "unit_timeout_sec": unit_timeout_sec,
        "cache_dir": cache_dir,
        "scip_tmp_dir": cache_paths.scip_tmp_dir,
        "maven_args": list(maven_args or ()),
        "maven_online": maven_online,
        "maven_reactor": maven_reactor,
        "gradle_args": list(gradle_args or ()),
        "gradle_online": gradle_online,
        "include_tests": include_tests,
        "offline": offline,
        "tier2_only": tier2_only,
    }
    t_phase = time.perf_counter()
    if not tier2_only:
        for plugin in plugins:
            changed_plugin_units = [
                plan.unit
                for plan in unit_plans
                if plan.plugin is plugin and plan.action == "full_unit"
            ]
            if changed_plugin_units:
                plugin.prepare_tier1(changed_plugin_units, limits)

    # Spec 7.2: exit 4 only for --offline with --strict-tier1, and only when a
    # required Tier 1 indexer is missing (plugins without one, e.g. infra, never fail).
    # Only planned units are resolved, and index.db stays untouched on failure.
    resolved_target_repo = target_repo.resolve()
    language_owned_paths: set[str] = set()
    for plan in unit_plans:
        if plan.plugin.name == "infra":
            continue
        for full_path in plan.path_by_rel.values():
            try:
                language_owned_paths.add(
                    full_path.resolve().relative_to(resolved_target_repo).as_posix()
                )
            except ValueError:
                language_owned_paths.add(str(full_path))

    tier1_results = _execute_tier1_plans(
        unit_plans,
        limits,
        symbol_context,
        max_parallel_units=max_parallel_units,
        repo_root=target_repo,
        language_owned_paths=language_owned_paths,
    )
    if strict_tier1_any or (offline and strict_tier1):
        for idx, plan in enumerate(unit_plans):
            if plan.action != "full_unit":
                continue
            tier1_res = tier1_results[idx]
            if (
                strict_tier1_any
                and isinstance(tier1_res, FallbackSignal)
                and plan.plugin.has_tier1_indexer
            ):
                sys.stderr.write(
                    f"Error: Tier 1 indexer fell back for unit {plan.unit.unit_id} "
                    f"({tier1_res.reason}) and --strict-tier1-any was requested\n"
                )
                return EXIT_TOOLCHAIN_MISSING
            if (
                offline
                and strict_tier1
                and isinstance(tier1_res, FallbackSignal)
                and plan.plugin.has_tier1_indexer
                and tier1_res.reason in ("tool_unavailable", "offline_unsupported")
            ):
                sys.stderr.write(
                    f"Error: Tier 1 indexer unavailable for unit {plan.unit.unit_id} "
                    f"({tier1_res.reason}) and --offline --strict-tier1 was requested\n"
                )
                return EXIT_TOOLCHAIN_MISSING
    phase_timings["tier1_scip"] = round(max(0.0, time.perf_counter() - t_phase), 6)

    t_phase = time.perf_counter()
    t_tier2 = t_phase
    tier2_results = _execute_tier2_plans(
        unit_plans,
        tier1_results,
        symbol_context,
        include_tests=include_tests,
        max_workers=tier2_workers,
        repo_root=target_repo,
        language_owned_paths=language_owned_paths,
    )
    tier2_extract_sec = round(max(0.0, time.perf_counter() - t_tier2), 6)

    # Phase 2b: Apply purges and upserts serially in deterministic all_units order
    with ExitStack() as store_stack:
        store = store_stack.enter_context(IndexStore(cache_paths.index_db))
        if needs_clear:
            store.clear_all()
        persist_stack = store_stack.enter_context(ExitStack())
        persist_stack.enter_context(store.batch())
        t_purge = time.perf_counter()
        if not needs_clear:
            store.replace_call_edges([])
            store.replace_symbol_roles([])
            current_unit_ids = {plan.unit.unit_id for plan in unit_plans}
            removed_unit_ids = sorted(set(prev_units) - current_unit_ids)
            for removed_uid in removed_unit_ids:
                exclude_tables = (
                    ("infra_artifacts",)
                    if prev_units[removed_uid].get("language") == "python"
                    else ()
                )
                store.purge_unit(removed_uid, exclude_tables=exclude_tables)
            deleted_file_paths = sorted(set(prev_files) - repo_files)
            if deleted_file_paths:
                store.purge_files(deleted_file_paths)

        store.set_meta("include_tests", "true" if include_tests else "false")
        ep_sources: dict[str, set[str]] = (
            {} if needs_clear else {k: set(v) for k, v in _load_entrypoint_sources(store).items()}
        )
        if not needs_clear and deleted_file_paths:
            gone_files = set(deleted_file_paths)
            for src in list(ep_sources):
                if src in gone_files:
                    del ep_sources[src]
                else:
                    ep_sources[src] -= gone_files
        if not needs_clear:
            for plan in unit_plans:
                if plan.action == "skip" or not plan.changed_rel_paths:
                    continue
                non_py_purge = [p for p in plan.changed_rel_paths if not is_python_config_file(p)]
                py_purge = [p for p in plan.changed_rel_paths if is_python_config_file(p)]
                if non_py_purge:
                    store.purge_files(non_py_purge)
                    for purged_rel in non_py_purge:
                        ep_sources.pop(purged_rel, None)
                if py_purge:
                    if plan.plugin.name == "infra":
                        store.purge_infra_artifacts(py_purge)
                    else:
                        store.purge_files(py_purge, exclude_tables=("infra_artifacts",))
                        for purged_rel in py_purge:
                            ep_sources.pop(purged_rel, None)
        purge_sec = max(0.0, time.perf_counter() - t_purge)
        upsert_sec = 0.0
        tier2_only_units = 0
        tier2_only_files = 0

        prev_unread = [] if needs_clear else _load_unread_files(store)
        unread_files: list[dict[str, Any]] = []
        all_repo_paths_now: set[str] = set()
        reread_paths: set[str] = set()

        for idx, plan in enumerate(unit_plans):
            all_repo_paths_now.update(plan.path_by_rel)
            if plan.action == "skip":
                plan.tier2_definitions = None
                plan.file_records = []
                plan.symbol_records = []
                continue

            t_u = time.perf_counter()
            if plan.action == "partial_tier2":
                prev_u = prev_units[plan.unit.unit_id]
                unit_reason = prev_u.get("fallback_reason")
                unit_message = prev_u.get("message") or ""
                if plan.changed_rel_paths:
                    res = tier2_results.pop(idx, None)
                    if res is not None:
                        expected = {
                            rel
                            for rel in plan.changed_rel_paths
                            if not (plan.plugin.name == "infra" and is_python_config_file(rel))
                        }
                        reread_paths.update(expected)
                        _collect_unit_unread(plan, expected, res, unread_files)
                        if plan.plugin.has_tier1_indexer and unit_reason:
                            for f in res.files:
                                f["fallback_reason"] = unit_reason
                        store.insert_unit_data(
                            unit_id=plan.unit.unit_id,
                            files=res.files,
                            symbols=res.symbols,
                            references=res.references,
                            entrypoints=res.entrypoints,
                            infra_artifacts=res.infra_artifacts,
                            unresolved_refs=res.unresolved_refs,
                            facts=res.facts,
                            symbol_relations=res.symbol_relations,
                        )
                        assert res.code_search_rows is not None
                        store._insert_code_search_rows(res.code_search_rows)
                        for ep in res.entrypoints:
                            src = ep.get("source_file")
                            if src and src != ep.get("file_path"):
                                ep_sources.setdefault(str(src), set()).add(str(ep["file_path"]))
                store.insert_unit_record(
                    unit_id=plan.unit.unit_id,
                    language=plan.plugin.name,
                    tier=prev_u["tier"],
                    files_count=len(plan.unit.files),
                    fallback_reason=unit_reason,
                    message=unit_message,
                    manifest_sha256=plan.manifest_hash,
                    files_sha256=plan.files_hash,
                    indexed_at_commit=head_commit,
                )
                tier1_results.pop(idx, None)
                tier2_results.pop(idx, None)
            else:
                tier1_res = tier1_results.pop(idx, None)
                if isinstance(tier1_res, FallbackSignal):
                    res = tier2_results.pop(idx, None)
                    unit_reason = tier1_res.reason
                    unit_message = truncate_fallback_message(tier1_res.message)
                    if res is not None and plan.plugin.has_tier1_indexer:
                        for f in res.files:
                            f["fallback_reason"] = tier1_res.reason
                        if _all_files_fell_back(res):
                            if tier1_res.reason == "tier2_only":
                                tier2_only_units += 1
                                tier2_only_files += len(res.files)
                            else:
                                _warn_full_unit_fallback(
                                    plan.unit, tier1_res.reason, unit_message, len(res.files)
                                )
                else:
                    res = tier1_res
                    tier2_results.pop(idx, None)
                    unit_reason = _unit_fallback_reason(res) if res is not None else None
                    unit_message = ""
                    if (
                        res is not None
                        and plan.plugin.has_tier1_indexer
                        and _all_files_fell_back(res)
                    ):
                        _warn_full_unit_fallback(
                            plan.unit, unit_reason or "unknown", unit_message, len(res.files)
                        )

                if res is not None:
                    expected = {
                        rel
                        for rel in plan.path_by_rel
                        if not (plan.plugin.name == "infra" and is_python_config_file(rel))
                    }
                    reread_paths.update(expected)
                    _collect_unit_unread(plan, expected, res, unread_files)
                    store.insert_unit_data(
                        unit_id=plan.unit.unit_id,
                        files=res.files,
                        symbols=res.symbols,
                        references=res.references,
                        entrypoints=res.entrypoints,
                        infra_artifacts=res.infra_artifacts,
                        unresolved_refs=res.unresolved_refs,
                        facts=res.facts,
                        symbol_relations=res.symbol_relations,
                    )
                    assert res.code_search_rows is not None
                    store._insert_code_search_rows(res.code_search_rows)
                    for ep in res.entrypoints:
                        src = ep.get("source_file")
                        if src and src != ep.get("file_path"):
                            ep_sources.setdefault(str(src), set()).add(str(ep["file_path"]))
                    unit_tier = (
                        IndexingTier.TIER2.value if _all_files_fell_back(res) else res.tier.value
                    )
                    store.insert_unit_record(
                        unit_id=plan.unit.unit_id,
                        language=plan.plugin.name,
                        tier=unit_tier,
                        files_count=len(res.files),
                        fallback_reason=unit_reason,
                        message=unit_message,
                        manifest_sha256=plan.manifest_hash,
                        files_sha256=plan.files_hash,
                        indexed_at_commit=head_commit,
                    )
            upsert_sec += max(0.0, time.perf_counter() - t_u)
            plan.tier2_definitions = None
            plan.file_records = []
            plan.symbol_records = []

        for prev_entry in prev_unread:
            fp = str(prev_entry.get("file") or "")
            if (
                prev_entry.get("reason") != "unreadable_dir"
                and fp in all_repo_paths_now
                and fp not in reread_paths
            ):
                unread_files.append(prev_entry)
        for rel_dir in unreadable_dirs:
            unread_files.append({"file": rel_dir, "check": "index", "reason": "unreadable_dir"})
        deduped_unread: dict[tuple[str, str, str], dict[str, Any]] = {}
        for entry in unread_files:
            key = (str(entry["file"]), str(entry["check"]), str(entry["reason"]))
            deduped_unread.setdefault(key, entry)
        sorted_unread = [deduped_unread[k] for k in sorted(deduped_unread)]

        store.set_meta(
            "entrypoint_sources",
            json.dumps({k: sorted(v) for k, v in sorted(ep_sources.items()) if v}),
        )
        store.set_meta("unread_files_json", json.dumps(sorted_unread))
        if tier2_only_units:
            sys.stderr.write(
                f"Note: --tier2-only skipped Tier 1 for {tier2_only_units} unit(s) "
                f"({tier2_only_files} file(s)); indexed with Tier 2 tree-sitter\n"
            )

        purge_sec = round(purge_sec, 6)
        upsert_sec = round(upsert_sec, 6)

        symbol_context.clear()
        fqnames_by_language.clear()
        modules_by_language.clear()
        names_by_language.clear()
        files_by_language.clear()
        indexed_units = [plan.unit for plan in unit_plans]
        repo_files.clear()
        unit_plans.clear()
        tier1_results.clear()
        tier2_results.clear()
        all_entry_rules = merge_entrypoint_rules(
            load_builtin_entrypoint_rules(), repo_config.entrypoint_rules
        )
        store.purge_rule_entrypoints()

        t_rules_load = time.perf_counter()
        in_scope_cache: dict[str, bool] = {}

        def _in_scope_cached(path: str) -> bool:
            cached = in_scope_cache.get(path)
            if cached is None:
                cached = in_scope(path, True, scope_options=scope_options)
                in_scope_cache[path] = cached
            return cached

        file_recs = [r for r in store.get_file_records() if _in_scope_cached(str(r["path"]))]
        existing_eps = [
            r for r in store.get_entrypoint_records() if _in_scope_cached(str(r["file_path"]))
        ]
        symbol_recs = [
            r for r in store.get_symbol_records() if _in_scope_cached(str(r["file_path"]))
        ]
        rel_recs = [
            r for r in store.get_symbol_relation_records() if _in_scope_cached(str(r["file_path"]))
        ]
        fact_recs = [
            r
            for r in store.query_dicts(
                "SELECT kind, file_path, line, col, end_line, enclosing_fqname, "
                "name_text, name_fqname, receiver_text, args_json, extra_json "
                "FROM facts ORDER BY file_path, line, col, kind"
            )
            if _in_scope_cached(str(r["file_path"]))
        ]
        ref_recs = [
            r
            for r in store.query_dicts(
                "SELECT symbol_fqname, file_path, line, col, ref_kind "
                'FROM "references" ORDER BY file_path, line, col, symbol_fqname'
            )
            if _in_scope_cached(str(r["file_path"]))
        ]
        rules_load_sec = round(max(0.0, time.perf_counter() - t_rules_load), 6)

        t_rules_eval = time.perf_counter()
        # Exclude api_call frontend_callers from rule-based HTTP entry discovery;
        # real wrappers are already identified in graph.py.
        new_entries = evaluate_entrypoint_rules(
            all_entry_rules,
            files=[{**f, "file_path": f["path"]} for f in file_recs],
            symbols=symbol_recs,
            symbol_relations=rel_recs,
            facts=fact_recs,
            existing_entrypoints=existing_eps,
            references=ref_recs,
            include_tests=include_tests,
            scope_options=scope_options,
        )
        if new_entries:
            ts_paths = {
                str(f["path"])
                for f in file_recs
                if f.get("language") in {"typescript", "javascript"}
            }
            for ep in new_entries:
                if (
                    ep.get("kind") == "http"
                    and ep.get("file_path") in ts_paths
                    and not ep.get("auth_status")
                ):
                    ep["auth_status"] = AUTH_STATUS_NOT_DETERMINED
                    ep["auth_status_reason"] = AUTH_REASON_NO_GUARD_DECORATOR
            store.insert_unit_data(
                entrypoints=[
                    {
                        "kind": ep["kind"],
                        "name": ep["name"],
                        "method": ep.get("method"),
                        "route_or_trigger": ep["route_or_trigger"],
                        "file_path": ep["file_path"],
                        "line": ep["line"],
                        "col": ep.get("col"),
                        "block_end_line": ep.get("block_end_line"),
                        "symbol_fqname": ep.get("symbol_fqname"),
                        "auth_symbols_json": ep.get("auth_symbols_json", "[]"),
                        "auth_status": ep.get("auth_status"),
                        "auth_status_reason": ep.get("auth_status_reason"),
                        "auth_evidence": ep.get("auth_evidence"),
                        "confidence": ep.get("confidence", "exact"),
                        "rule_id": ep.get("rule_id"),
                    }
                    for ep in new_entries
                ]
            )
            existing_eps = [
                r for r in store.get_entrypoint_records() if _in_scope_cached(str(r["file_path"]))
            ]
        rules_eval_sec = round(max(0.0, time.perf_counter() - t_rules_eval), 6)

        t_route_sources = time.perf_counter()
        existing_eps = _run_route_sources(
            DEFAULT_ROUTE_SOURCES,
            target_repo,
            store,
            indexed_units,
            existing_eps,
            scope_options,
        )
        route_sources_sec = round(max(0.0, time.perf_counter() - t_route_sources), 6)
        phase_timings["persist_and_rules"] = round(max(0.0, time.perf_counter() - t_phase), 6)
        persist_stack.close()
        store_stack.enter_context(store.batch())

        t_phase = time.perf_counter()
        synth_rows = build_synthetic_symbols(file_recs, existing_eps)
        store.replace_synthetic_symbols(synth_rows)
        _populate_call_edges_and_roles(
            store,
            symbol_recs,
            rel_recs,
            existing_eps,
            ref_recs,
            synth_rows,
            file_recs=file_recs,
            fanout_cap=repo_config.graph_options.dispatch_fanout_cap,
            include_tests=include_tests,
        )
        phase_timings["call_edges"] = round(max(0.0, time.perf_counter() - t_phase), 6)

        # Spec 6.1/6.3/7.1: deterministic graph.json plus the self-contained viewer.
        t_phase = time.perf_counter()
        graph = build_graph(
            store,
            target_repo,
            include_tests=include_tests,
            module_depth=module_depth,
            evaluate_rules=False,
        )
        flat_resources: list[dict[str, Any]] = []
        for res in graph.get("resources", []):
            for ev in res.get("writers", ()):
                flat_resources.append(
                    {
                        "id": res["id"],
                        "kind": res["kind"],
                        "value": res["value"],
                        "role": "writer",
                        "symbol_fqname": ev.get("symbol"),
                        "file_path": ev["path"],
                        "line": ev["line"],
                        "rule_id": None,
                    }
                )
            for ev in res.get("readers", ()):
                flat_resources.append(
                    {
                        "id": res["id"],
                        "kind": res["kind"],
                        "value": res["value"],
                        "role": "reader",
                        "symbol_fqname": ev.get("symbol"),
                        "file_path": ev["path"],
                        "line": ev["line"],
                        "rule_id": None,
                    }
                )
        store.replace_resources(flat_resources)
        phase_timings["graph"] = round(max(0.0, time.perf_counter() - t_phase), 6)

        # Spec 5.1: snapshot the freshly indexed tables and diff them against state.json.
        t_phase = time.perf_counter()
        previous_state = read_json(cache_paths.state_json)
        previous = None if force_full else RepoSnapshot.from_state(previous_state)
        current = RepoSnapshot.from_store(
            store,
            target_repo,
            previous_files=previous.files if previous is not None else None,
        )
        full_delta = compute_delta(previous, current)
        delta = _scoped_delta(full_delta, include_tests, scope_options=scope_options)

        export_graph_artifacts(
            target_repo,
            graph,
            docs_dir,
            store=store,
            include_tests=include_tests,
            viewer=viewer,
            delta={
                "changed_files": delta.modified_files,
                "new_files": delta.added_files,
            },
            scope_options=scope_options,
        )

        from arch_indexer.describe import update_descriptions_staleness

        update_descriptions_staleness(target_repo, docs_dir=docs_dir, store=store)
        phase_timings["bundle"] = round(max(0.0, time.perf_counter() - t_phase), 6)

        # Print the summary line and per-unit tiers to stdout. Scope the counts exactly as
        # master-index.json/graph.json do so the log and the artifacts always agree.
        summary_text = store.format_summary(
            include_tests=include_tests, scope_options=scope_options
        )
        print(summary_text)
        store.set_meta("last_summary_text", summary_text)
        peak_rss_mb = _peak_rss_mb()
        if peak_rss_mb is not None:
            print(f"Peak RSS: {peak_rss_mb:.1f} MB")

        # Spec 5.3: deleted files are purged from every table (already done before build_graph,
        # kept here idempotently).
        store.purge_files(full_delta.deleted_files)
        master_index = build_master_index(
            store,
            target_repo,
            include_tests=include_tests,
            module_depth=module_depth,
            scope_options=scope_options,
        )
        persist_profile = {
            "tier2_extract_sec": tier2_extract_sec,
            "purge_sec": purge_sec,
            "upsert_sec": upsert_sec,
            "rules_load_sec": rules_load_sec,
            "rules_eval_sec": rules_eval_sec,
            "route_sources_sec": route_sources_sec,
            "call_edges_sec": phase_timings["call_edges"],
            "graph_sec": phase_timings["graph"],
            "bundle_sec": phase_timings["bundle"],
        }
        master_index["phase_timings"] = dict(phase_timings)
        master_index["persist_profile"] = dict(persist_profile)
        if peak_rss_mb is not None:
            master_index["peak_rss_mb"] = round(peak_rss_mb, 2)
            store.set_meta("peak_rss_mb", f"{peak_rss_mb:.2f}")
        store.set_meta("phase_timings_json", json.dumps(phase_timings, sort_keys=True))
        store.set_meta("persist_profile_json", json.dumps(persist_profile, sort_keys=True))
        store.set_meta("created_at_commit", head_commit)
        store.set_meta("run_inputs_fingerprint", run_inputs_fp)

    # Test files stay in state.json (they are indexed for references), but they must not
    # route requirements into worker packets unless tests are explicitly in scope (gap S5).
    module_by_file = {
        path: record["module"]
        for path, record in current.files.items()
        if record.get("module") and in_scope(path, include_tests, scope_options=scope_options)
    }
    relocate_enabled = auto_relocate_citations and not delta.is_first_run and delta.is_move_only()

    doc_texts = _read_doc_texts(target_repo, docs_dir)
    report = compute_impacted_sections(
        docs_dir=docs_dir,
        doc_texts=doc_texts,
        delta=delta,
        previous_state=previous_state,
        module_by_file=module_by_file,
    )

    write_json(cache_paths.index_delta_json, delta.to_payload(cache_paths.repo_id))
    write_json(cache_paths.impacted_sections_json, report.to_payload(delta, docs_dir=docs_dir))
    write_json(cache_paths.master_index_json, master_index)

    # Spec 5.4: a move-only delta is repaired with zero tokens when asked to. state.json is
    # only advanced after the relocation passes check-citations, so a failure (exit 3) keeps
    # the previous snapshot and the next run still sees the moves.
    if relocate_enabled:
        original_docs = {
            f"{docs_dir}/{doc_name}": (target_repo / docs_dir / doc_name).read_bytes()
            for doc_name in CANONICAL_DOCS
            if (target_repo / docs_dir / doc_name).is_file()
        }
        diagram_sync = _sync_drifted_diagrams(target_repo, docs_dir, previous_state)
        if diagram_sync.updated_docs:
            print(
                f"Regenerated AUTO-DIAGRAM blocks in {len(diagram_sync.updated_docs)} document(s): "
                f"{', '.join(diagram_sync.updated_docs)}"
            )
        relocated = relocate_citations(
            target_repo, moved_symbol_moves(delta), docs_dir=docs_dir, cache_dir=cache_dir
        )
        errors, _notes = check_citations(repo=target_repo, docs_dir=docs_dir, cache_dir=cache_dir)
        if errors:
            for doc_rel in sorted(set(relocated) | set(diagram_sync.updated_docs)):
                if doc_rel in original_docs:
                    (target_repo / doc_rel).write_bytes(original_docs[doc_rel])
            for error in errors:
                sys.stderr.write(f"{error.format_line()}\n")
            sys.stderr.write("Error: citation relocation did not resolve every citation failure\n")
            return EXIT_VALIDATION_FAILED

        # Re-read the relocated docs so state.json records the repaired section map.
        repaired = compute_impacted_sections(
            docs_dir=docs_dir,
            doc_texts=_read_doc_texts(target_repo, docs_dir),
            delta=delta,
            previous_state=previous_state,
            module_by_file=module_by_file,
            repaired_diagrams=diagram_sync.repaired,
            stale_diagrams=diagram_sync.stale,
        )
        print(
            f"Relocated citations in {len(relocated)} document(s): "
            f"{', '.join(relocated) if relocated else 'none'}"
        )
        _print_run_summary(delta, repaired)
        write_json(
            cache_paths.impacted_sections_json,
            repaired.to_payload(delta, docs_dir=docs_dir),
        )
        write_json(
            cache_paths.state_json,
            current.to_state_payload(
                repo_id=cache_paths.repo_id,
                module_sections=repaired.module_sections,
                diagram_hashes=repaired.diagram_hashes,
            ),
        )
        if repaired.sections or repaired.missing_sections:
            return EXIT_DELTA_DETECTED
        return EXIT_OK

    write_json(
        cache_paths.state_json,
        current.to_state_payload(
            repo_id=cache_paths.repo_id,
            module_sections=report.module_sections,
            diagram_hashes=report.diagram_hashes,
        ),
    )
    _print_run_summary(delta, report)

    # Spec 5.2/7.2: first run (or --force-full) and any real delta exit DELTA_DETECTED.
    # Impacted sections alone (e.g. a changed AUTO-DIAGRAM block) also need workers.
    if delta.is_first_run:
        return EXIT_DELTA_DETECTED
    if delta.is_empty() and not report.sections and not report.missing_sections:
        return EXIT_OK
    return EXIT_DELTA_DETECTED
