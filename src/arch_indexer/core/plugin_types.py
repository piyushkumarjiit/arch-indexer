"""Shared plugin data types and language-to-ecosystem mapping."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class IndexingTier(str, Enum):
    """Indexing tier indicating parser fidelity."""

    TIER1 = "scip"
    TIER2 = "tree-sitter"


@dataclass
class IndexUnit:
    """Logical partitioning unit for indexing (e.g. package, tsconfig project, maven module)."""

    unit_id: str
    name: str
    language: str
    root_dir: Path
    files: list[Path] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class IndexResult:
    """Outcome of indexing a single IndexUnit."""

    unit_id: str
    tier: IndexingTier
    success: bool
    scip_path: Path | None = None
    symbols_count: int = 0
    files_indexed: list[Path] = field(default_factory=list)
    unresolved_refs: list[dict[str, Any]] = field(default_factory=list)
    fallback_reason: str | None = None
    error_message: str | None = None
    files: list[dict[str, Any]] = field(default_factory=list)
    symbols: list[dict[str, Any]] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)
    entrypoints: list[dict[str, Any]] = field(default_factory=list)
    infra_artifacts: list[dict[str, Any]] = field(default_factory=list)
    facts: list[dict[str, Any]] = field(default_factory=list)
    symbol_relations: list[dict[str, Any]] = field(default_factory=list)
    # Transient (never persisted): per-file Java annotation spans as
    # ``(start_line, start_col, end_line, end_col)`` with 1-based lines and 0-based
    # str-index columns (the ``LineColumns`` convention used by every stored position).
    annotation_spans: dict[str, list[tuple[int, int, int, int]]] = field(default_factory=dict)
    code_search_rows: list[tuple[str, str, str, str, str, int]] | None = None


_LANGUAGE_ECOSYSTEM = {
    "python": "pypi",
    "typescript": "npm",
    "javascript": "npm",
    "java": "maven",
    "go": "go",
    "rust": "cargo",
    "csharp": "nuget",
}


def ecosystem_for_language(language: str | None) -> str | None:
    """Return canonical package ecosystem name for a source language, else None."""
    if not language:
        return None
    return _LANGUAGE_ECOSYSTEM.get(language.lower())
