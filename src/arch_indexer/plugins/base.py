from __future__ import annotations

import abc
import multiprocessing
import os
import sys
import threading
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from arch_indexer.core.config import DEFAULT_CHUNK_FILES
from arch_indexer.core.plugin_types import (
    IndexingTier as IndexingTier,
)
from arch_indexer.core.plugin_types import (
    IndexResult as IndexResult,
)
from arch_indexer.core.plugin_types import (
    IndexUnit as IndexUnit,
)
from arch_indexer.core.plugin_types import (
    ecosystem_for_language as ecosystem_for_language,
)
from arch_indexer.core.source_scope import is_test_path


@dataclass
class FallbackSignal:
    """Signal indicating Tier 1 failed and indexing should fall back to Tier 2."""

    # Short deterministic code (e.g. "maven_unresolved_artifact", "missing_node_modules",
    # "oom_limit", "timeout", "tool_unavailable", "build_failure")
    reason: str
    message: str = ""


_T = TypeVar("_T")
_R = TypeVar("_R")


def tier2_worker_count(item_count: int, max_workers: int | None = None) -> int:
    """Return bounded worker count for Tier-2 tree-sitter extraction."""
    if item_count <= 1:
        return 1
    cap = max_workers if max_workers is not None else min(4, os.cpu_count() or 1)
    return max(1, min(item_count, cap))


_FORK_STATE: tuple[Sequence[Any], Callable[[Any], Any]] | None = None


def _run_fork_job(idx: int) -> Any:
    assert _FORK_STATE is not None
    items, fn = _FORK_STATE
    return fn(items[idx])


def parallel_map_ordered(
    items: Sequence[_T],
    fn: Callable[[_T], _R],
    *,
    max_workers: int | None = None,
    use_processes: bool = False,
) -> list[_R]:
    """Map ``fn`` over ``items`` in parallel while preserving input order."""
    if len(items) <= 1:
        return [fn(item) for item in items]
    workers = tier2_worker_count(len(items), max_workers=max_workers)
    if workers <= 1:
        return [fn(item) for item in items]
    if (
        use_processes
        and sys.platform.startswith("linux")
        and threading.active_count() == 1
        and "pytest" not in sys.modules
    ):
        global _FORK_STATE
        _FORK_STATE = (items, fn)
        try:
            ctx = multiprocessing.get_context("fork")
            with ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as executor:
                return list(executor.map(_run_fork_job, range(len(items))))
        finally:
            _FORK_STATE = None
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(fn, item) for item in items]
        return [future.result() for future in futures]


def relations_from_inherits_facts(facts: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build ``symbol_relations`` rows from Tier-2 ``inherits`` facts."""
    import json

    relations: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for fact in facts:
        if fact.get("kind") != "inherits":
            continue
        raw = fact.get("args_json")
        payload = json.loads(raw) if isinstance(raw, str) and raw else {}
        from_fq = payload.get("child_fqname") or fact.get("enclosing_fqname")
        to_fq = payload.get("base_fqname") or fact.get("name_fqname") or fact.get("name_text")
        rel = payload.get("relation") or fact.get("receiver_text") or "extends"
        if not from_fq or not to_fq or rel not in ("implements", "extends", "overrides"):
            continue
        key = (from_fq, rel, to_fq)
        if key in seen:
            continue
        seen.add(key)
        relations.append(
            {
                "source_fqname": from_fq,
                "target_fqname": to_fq,
                "kind": rel,
                "file_path": fact.get("file_path") or "",
                "line": int(fact.get("line") or 1),
                "tier": "tree-sitter",
            }
        )
    return relations


DEFAULT_FALLBACK_MESSAGE_CHARS = 800


def truncate_fallback_message(
    message: str | None, limit: int = DEFAULT_FALLBACK_MESSAGE_CHARS
) -> str:
    """Collapse a captured Tier 1 failure message into one bounded, printable line."""
    text = " ".join((message or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def build_name_table(
    symbols: Iterable[dict[str, Any]], files: Iterable[dict[str, Any]]
) -> dict[str, str]:
    """Map unambiguous top-level function/class names to fqnames."""
    module_by_path = {f["path"]: f["module"] for f in files}
    counts: dict[str, int] = {}
    table: dict[str, str] = {}
    for symbol in symbols:
        if symbol["kind"] not in ("function", "class"):
            continue
        if is_test_path(symbol["file_path"]):
            continue
        module = module_by_path.get(symbol["file_path"])
        expected_fqname = f"{module}.{symbol['name']}" if module else symbol["name"]
        if module is None or symbol["fqname"] != expected_fqname:
            continue
        name = symbol["name"]
        counts[name] = counts.get(name, 0) + 1
        if counts[name] == 1:
            table[name] = symbol["fqname"]
        elif name in table:
            del table[name]
    return table


def module_with_parents(module: str) -> set[str]:
    """Return the module and every parent package path."""
    parts = module.split(".") if module else []
    return {".".join(parts[:i]) for i in range(1, len(parts) + 1)}


def module_is_within(module: str, root: str) -> bool:
    """Whether ``module`` is ``root`` itself or a dotted descendant of it."""
    if not module or not root:
        return False
    return module == root or module.startswith(f"{root}.")


def build_fqname_prefixes(fqnames: Iterable[str]) -> set[str]:
    """Return every dotted prefix of the given fqnames."""
    prefixes: set[str] = set()
    for fqname in fqnames:
        parts = fqname.split(".")
        for i in range(1, len(parts)):
            prefixes.add(".".join(parts[:i]))
    return prefixes


class LanguagePlugin(abc.ABC):
    """Interface for language indexers supporting two-tier indexing."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Name of the language plugin (e.g. 'python', 'typescript', 'java', 'infra')."""
        raise NotImplementedError

    @property
    def has_tier1_indexer(self) -> bool:
        """Whether a Tier 1 (SCIP) indexer exists for this language per spec section 4.2."""
        return True

    @abc.abstractmethod
    def detect(
        self,
        repo: Path,
        chunk_files: int = DEFAULT_CHUNK_FILES,
        *,
        include_tests: bool = False,
    ) -> list[IndexUnit]:
        """Discover logical units in the target repository."""
        raise NotImplementedError

    def extract_definitions(
        self, unit: IndexUnit
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Pre-extract file and symbol records for a unit."""
        return [], []

    def api_signature_hash(self, rel: str, data: bytes) -> str | None:
        """Return a hash of a file's cross-file type surface, or None if unsupported."""
        return None

    def importers_of(
        self,
        rels: Iterable[str],
        path_by_rel: dict[str, Path],
        *,
        cache: dict[str, bytes] | None = None,
    ) -> set[str]:
        """Return direct and indirect importers of ``rels`` found in ``path_by_rel``."""
        return set()

    def partial_reindex_paths(
        self, path_by_rel: dict[str, Path], changed_rels: list[str]
    ) -> list[str]:
        """Return the unit files to re-extract in a partial Tier 2 run.

        Plugins whose per-file output depends on other files in the unit (for example
        a framework bootstrap file that prefixes every route) widen ``changed_rels``.
        """
        return changed_rels

    def prepare_tier1(self, units: list[IndexUnit], limits: dict[str, Any]) -> None:
        """Optional hook run once before any unit's Tier 1 attempt (e.g. shared builds)."""
        return None

    @abc.abstractmethod
    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        """Attempt precise Tier 1 (SCIP) indexing within memory/timeout limits."""
        raise NotImplementedError

    @abc.abstractmethod
    def index_unit_tier2(
        self,
        unit: IndexUnit,
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
        *,
        include_tests: bool = False,
    ) -> IndexResult:
        """Fallback Tier 2 (tree-sitter) AST indexing."""
        raise NotImplementedError
