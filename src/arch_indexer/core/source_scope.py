"""Deterministic path classification for architecture outputs (trial gap S5).

Test files stay in the index so ``query def``/``query refs`` keep working, but they
are not architecture: by default they must not become modules, documentation
packets, entrypoints, diagram domains or module summaries. Callers opt in with
``include_tests=True`` (CLI ``--include-tests``). The same module answers whether a
path is JavaScript/TypeScript and whether it is a JS/TS tool configuration or
declaration file, so the planner and the graph share one answer.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Any

# Directory names whose whole subtree is test code.
TEST_DIR_NAMES = frozenset({"test", "tests", "__tests__"})

# Directory names whose whole subtree is test fixture data.
FIXTURE_DIR_NAMES = frozenset({"__fixtures__"})

# File names that mark test code living outside a test directory.
TEST_FILE_PATTERNS = (
    re.compile(r"^(?:test_.*|.*_test|conftest|tests)\.py$"),
    re.compile(r"^.*_test\.go$"),
    re.compile(r"^.*\.(?:test|spec)\.[cm]?[jt]sx?$"),
    re.compile(r"^.*(?:Test|Tests|IT)\.java$"),
)

# Entrypoint discovery keeps the broader legacy test classification for JS/TS only:
# suite directories and helpers whose names do not match the canonical module-scope
# patterns above.
ENTRYPOINT_TEST_DIR_NAMES = TEST_DIR_NAMES | frozenset({"spec", "specs"})

_JS_TS_EXTENSIONS = ("ts", "tsx", "js", "jsx", "mjs", "cjs")
_JS_TS_SUFFIXES = tuple(f".{ext}" for ext in _JS_TS_EXTENSIONS)

# JS/TS tool configuration filename prefixes excluded from architecture & wrapper scope.
TOOL_CONFIG_PREFIXES = (
    "vite.config.",
    "vitest.config.",
    "jest.config.",
    "tailwind.config.",
    "postcss.config.",
    "eslint.config.",
    "prettier.config.",
    "webpack.config.",
    "rollup.config.",
    "babel.config.",
    "next.config.",
    "playwright.config.",
    "tsconfig",
)
ENTRYPOINT_TEST_FILE_SUFFIXES = (
    *(f"_test.{ext}" for ext in _JS_TS_EXTENSIONS),
    *(f".test.{ext}" for ext in _JS_TS_EXTENSIONS),
    *(f".spec.{ext}" for ext in _JS_TS_EXTENSIONS),
)


@lru_cache(maxsize=16384)
def is_test_path(path: str) -> bool:
    """Whether a repository-relative path is test code rather than product code."""
    parts = PurePosixPath(str(path).replace("\\", "/")).parts
    if not parts:
        return False
    lowered = [part.lower() for part in parts[:-1]]
    if any(part in TEST_DIR_NAMES for part in lowered):
        return True
    if any(lowered[i] == "src" and lowered[i + 1] == "it" for i in range(len(lowered) - 1)):
        return True
    return any(pattern.match(parts[-1]) for pattern in TEST_FILE_PATTERNS)


@lru_cache(maxsize=16384)
def is_test_path_for_entrypoints(path: str) -> bool:
    """Whether a path must never contribute an entrypoint.

    This is the module-scope predicate widened with the legacy JS/TS entrypoint
    patterns: ``spec``/``specs`` suites, ``test_*`` names, and ``*_test`` JS/TS
    variants, matched case-insensitively.
    """
    if is_test_path(path):
        return True
    parts = PurePosixPath(str(path).replace("\\", "/")).parts
    if not parts or not parts[-1].lower().endswith(_JS_TS_SUFFIXES):
        return False
    if any(part.lower() in ENTRYPOINT_TEST_DIR_NAMES for part in parts[:-1]):
        return True
    name = parts[-1].lower()
    return name.startswith("test_") or name.endswith(ENTRYPOINT_TEST_FILE_SUFFIXES)


@lru_cache(maxsize=16384)
def is_fixture_path(path: str) -> bool:
    """Whether a repository-relative path lies under a test fixture directory."""
    parts = PurePosixPath(str(path).replace("\\", "/")).parts
    if not parts:
        return False
    lowered = [part.lower() for part in parts[:-1]]
    if any(part in FIXTURE_DIR_NAMES for part in lowered):
        return True
    return any(
        lowered[idx] in {"test", "tests"} and lowered[idx + 1] == "fixtures"
        for idx in range(len(lowered) - 1)
    )


@lru_cache(maxsize=16384)
def is_js_ts_path(path: str) -> bool:
    """Whether ``path`` has a JavaScript or TypeScript file extension."""
    name = PurePosixPath(str(path).replace("\\", "/")).name.lower()
    return name.endswith(_JS_TS_SUFFIXES)


@lru_cache(maxsize=16384)
def is_tool_config_file(path: str) -> bool:
    """Whether ``path`` is a JS/TS tool configuration or declaration file."""
    name = PurePosixPath(str(path).replace("\\", "/")).name.lower()
    return name.endswith((".d.ts", ".d.mts", ".d.cts")) or name.startswith(TOOL_CONFIG_PREFIXES)


def in_scope(path: str, include_tests: bool) -> bool:
    """Whether a path may shape architecture outputs under the current scope."""
    return include_tests or not is_test_path(path)


def filter_rows(
    rows: Iterable[dict[str, Any]],
    include_tests: bool,
    key: str = "file_path",
) -> list[dict[str, Any]]:
    """Keep only rows whose ``key`` path belongs in architecture outputs."""
    if include_tests:
        return list(rows)
    return [row for row in rows if in_scope(str(row[key]), include_tests)]
