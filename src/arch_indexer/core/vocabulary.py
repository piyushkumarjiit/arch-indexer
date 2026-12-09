# SPDX-License-Identifier: FSL-1.1-ALv2
"""Loader and validator for built-in ``rules/vocabulary.toml``."""

from __future__ import annotations

import importlib.resources
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

_VALID_SCOPES = frozenset({"all", "docs", "procedural", "descriptions"})
_VALID_CATEGORIES = frozenset({"vocabulary", "spelling"})
_VALID_SOURCES = frozenset({"authored", "plainlanguage.gov"})


@dataclass(frozen=True)
class VocabTerm:
    """One controlled-vocabulary or spelling rule entry."""

    preferred: str
    meaning: str
    banned: tuple[str, ...]
    scope: str
    category: str
    source: str


@dataclass(frozen=True)
class BuiltinVocabulary:
    """Validated contents of ``rules/vocabulary.toml``."""

    schema_version: str
    terms: tuple[VocabTerm, ...]
    starter_allow_acronyms: frozenset[str]


def _req_str(val: Any, ctx: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"vocabulary.toml: {ctx} must be a non-empty string")
    return val.strip()


def validate_vocabulary_data(data: dict[str, Any]) -> BuiltinVocabulary:
    """Validate parsed ``vocabulary.toml`` mapping and return ``BuiltinVocabulary``."""
    ver = _req_str(data.get("schema_version"), "schema_version")
    if ver != "1.0":
        raise ValueError(f"vocabulary.toml: unsupported schema_version '{ver}'")
    raw_terms = data.get("terms")
    if not isinstance(raw_terms, list) or not raw_terms:
        raise ValueError("vocabulary.toml: 'terms' must be a non-empty list of tables")
    terms: list[VocabTerm] = []
    for idx, entry in enumerate(raw_terms):
        if not isinstance(entry, dict):
            raise ValueError(f"vocabulary.toml: terms[{idx}] must be a table")
        raw_banned = entry.get("banned")
        if not isinstance(raw_banned, list) or not raw_banned:
            raise ValueError(f"vocabulary.toml: terms[{idx}].banned must be a non-empty list")
        scope = _req_str(entry.get("scope"), f"terms[{idx}].scope")
        category = _req_str(entry.get("category"), f"terms[{idx}].category")
        source = _req_str(entry.get("source"), f"terms[{idx}].source")
        if (
            scope not in _VALID_SCOPES
            or category not in _VALID_CATEGORIES
            or source not in _VALID_SOURCES
        ):
            raise ValueError(f"vocabulary.toml: terms[{idx}] has invalid scope/category/source")
        terms.append(
            VocabTerm(
                _req_str(entry.get("preferred"), f"terms[{idx}].preferred"),
                _req_str(entry.get("meaning"), f"terms[{idx}].meaning"),
                tuple(_req_str(b, f"terms[{idx}].banned") for b in raw_banned),
                scope,
                category,
                source,
            )
        )
    raw_allow = (
        (data.get("acronyms") or {}).get("starter_allow")
        if isinstance(data.get("acronyms"), dict)
        else None
    )
    if not isinstance(raw_allow, list) or not all(
        isinstance(a, str) and a.strip() for a in raw_allow
    ):
        raise ValueError("vocabulary.toml: 'acronyms.starter_allow' must be a list of strings")
    return BuiltinVocabulary(ver, tuple(terms), frozenset(a.strip() for a in raw_allow))


@lru_cache(maxsize=1)
def load_builtin_vocabulary() -> BuiltinVocabulary:
    """Load and validate ``src/arch_indexer/rules/vocabulary.toml``."""
    ref = importlib.resources.files("arch_indexer.rules").joinpath("vocabulary.toml")
    return validate_vocabulary_data(tomllib.loads(ref.read_text(encoding="utf-8")))
