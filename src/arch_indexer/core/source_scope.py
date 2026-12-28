"""Deterministic path classification for architecture outputs (trial gap S5).

Test files stay in the index so ``query def``/``query refs`` keep working, but they
are not architecture: by default they must not become modules, documentation
packets, entrypoints, diagram domains or module summaries. Callers opt in with
``include_tests=True`` (CLI ``--include-tests``). The same module answers whether a
path is JavaScript/TypeScript and whether it is a JS/TS tool configuration or
declaration file, so the planner and the graph share one answer.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from arch_indexer.core.rule_engine import ScopeOptions

# Directory names whose whole subtree is test code.
TEST_DIR_NAMES = frozenset({"test", "tests", "__tests__", "e2e"})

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


_CSHARP_TEST_PROJECT_SUFFIXES = (".test", ".tests", ".unittests", ".integrationtests")
_CSPROJ_IS_TEST_RE = re.compile(r"<IsTestProject>\s*true\s*</IsTestProject>", re.IGNORECASE)
_CSPROJ_TEST_SDK_RE = re.compile(
    r"""<PackageReference\b[^>]*\b(?:Include|Update)\s*=\s*["']Microsoft\.NET\.Test\.Sdk["']""",
    re.IGNORECASE,
)
_CSPROJ_PRUNE_DIRS = frozenset(
    {".git", "node_modules", "bin", "obj", ".venv", "venv", "vendor", "target"}
)


def _is_e2e_segment(segment: str) -> bool:
    """Whether a directory segment is an end-to-end test folder (``e2e``, ``e2e-*``, ``e2e_*``)."""
    lowered = segment.lower()
    return lowered == "e2e" or lowered.startswith(("e2e-", "e2e_"))


def _is_csharp_test_project_segment(segment: str) -> bool:
    """Whether a directory segment follows .NET test project naming conventions."""
    return segment.lower().endswith(_CSHARP_TEST_PROJECT_SUFFIXES)


def is_csharp_test_csproj(csproj_path: Path) -> bool:
    """Return True if a ``.csproj`` file denotes a .NET test project."""
    if csproj_path.stem.lower().endswith(_CSHARP_TEST_PROJECT_SUFFIXES):
        return True
    try:
        with csproj_path.open("rb") as fh:
            text = fh.read(262_144).decode("utf-8", errors="replace")
    except OSError:
        return False
    return bool(_CSPROJ_IS_TEST_RE.search(text) or _CSPROJ_TEST_SDK_RE.search(text))


def find_csharp_test_project_dirs(repo_root: Path) -> frozenset[str]:
    """Return repository-relative POSIX directory paths of C# test projects."""
    root = repo_root.resolve()
    if not root.is_dir():
        return frozenset()
    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _CSPROJ_PRUNE_DIRS]
        for fname in filenames:
            if not fname.lower().endswith(".csproj"):
                continue
            csproj = Path(dirpath) / fname
            if is_csharp_test_csproj(csproj):
                rel = csproj.parent.relative_to(root).as_posix()
                found.add(rel or ".")
    return frozenset(found)


@lru_cache(maxsize=16384)
def _is_test_path_pure(path: str) -> bool:
    """Cached path-only test classification."""
    parts = PurePosixPath(str(path).replace("\\", "/")).parts
    if not parts:
        return False
    lowered = [part.lower() for part in parts[:-1]]
    if any(
        part in TEST_DIR_NAMES or _is_e2e_segment(part) or _is_csharp_test_project_segment(part)
        for part in lowered
    ):
        return True
    if any(lowered[i] == "src" and lowered[i + 1] == "it" for i in range(len(lowered) - 1)):
        return True
    return any(pattern.match(parts[-1]) for pattern in TEST_FILE_PATTERNS)


def _in_csharp_test_project_dir(path: str, csharp_test_dirs: frozenset[str]) -> bool:
    if not csharp_test_dirs:
        return False
    norm = _normalize_rel_path(path)
    if not norm:
        return False
    if "." in csharp_test_dirs and norm.lower().endswith(".cs"):
        return True
    parts = PurePosixPath(norm).parts
    if len(parts) < 2:
        return False
    prefix = ""
    for seg in parts[:-1]:
        prefix = f"{prefix}/{seg}" if prefix else seg
        if prefix in csharp_test_dirs:
            return True
    return False


def is_test_path(
    path: str,
    *,
    repo_root: Path | None = None,
    csharp_test_dirs: frozenset[str] | None = None,
) -> bool:
    """Whether a repository-relative path is test code rather than product code."""
    if _is_test_path_pure(path):
        return True
    if csharp_test_dirs is None and repo_root is not None:
        csharp_test_dirs = find_csharp_test_project_dirs(repo_root)
    if csharp_test_dirs:
        return _in_csharp_test_project_dir(path, csharp_test_dirs)
    return False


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


def _normalize_rel_path(path: str) -> str:
    norm = str(path).replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _is_under_dir(rel_path: str, root_dir: str) -> bool:
    if root_dir in ("", "."):
        return True
    return rel_path == root_dir or rel_path.startswith(f"{root_dir}/")


def _has_glob_meta(pattern: str) -> bool:
    return any(ch in pattern for ch in ("*", "?", "["))


def _match_glob_parts(path_parts: tuple[str, ...], pat_parts: tuple[str, ...]) -> bool:
    m, n = len(path_parts), len(pat_parts)
    dp = [False] * (n + 1)
    dp[0] = True
    for j in range(1, n + 1):
        if pat_parts[j - 1] == "**":
            dp[j] = dp[j - 1]
    for i in range(1, m + 1):
        new_dp = [False] * (n + 1)
        for j in range(1, n + 1):
            pat_seg = pat_parts[j - 1]
            if pat_seg == "**":
                new_dp[j] = new_dp[j - 1] or dp[j]
            elif fnmatch.fnmatchcase(path_parts[i - 1], pat_seg):
                new_dp[j] = dp[j - 1]
        dp = new_dp
    return dp[n]


def _matches_scope_glob(rel_path: str, pattern: str) -> bool:
    pat = pattern.replace("\\", "/").strip().removeprefix("./")
    if not pat:
        return False
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        if not prefix:
            return True
        if not _has_glob_meta(prefix):
            return _is_under_dir(rel_path, prefix)
    if "/" not in pat and not _has_glob_meta(pat):
        return _is_under_dir(rel_path, pat)
    if pat.endswith("/") and not _has_glob_meta(pat):
        return _is_under_dir(rel_path, pat.rstrip("/"))
    if not _has_glob_meta(pat):
        return _is_under_dir(rel_path, pat.rstrip("/"))
    if "/" not in pat and fnmatch.fnmatchcase(rel_path, pat):
        return True
    norm_pat = f"{pat}**" if pat.endswith("/") else pat
    path_parts = tuple(p for p in rel_path.split("/") if p)
    pat_parts = tuple(p for p in norm_pat.split("/") if p)
    return _match_glob_parts(path_parts, pat_parts)


def matches_any_glob(path: str, patterns: Iterable[str]) -> bool:
    """Whether ``path`` matches any segment-aware scope glob in ``patterns``."""
    norm = _normalize_rel_path(path)
    if not norm:
        return False
    return any(_matches_scope_glob(norm, pattern) for pattern in patterns)


def _has_dir_segment(path: str, dir_name: str) -> bool:
    parts = PurePosixPath(_normalize_rel_path(path)).parts
    if len(parts) < 2:
        return False
    return any(part.lower() == dir_name for part in parts[:-1])


_MINIFIED_JS_SUFFIXES = (
    ".min.js",
    ".min.mjs",
    ".min.cjs",
    ".bundle.js",
    ".bundle.mjs",
    ".bundle.cjs",
    ".bundled.js",
    ".bundled.mjs",
    ".bundled.cjs",
)


def is_vendor_path(path: str) -> bool:
    """Whether ``path`` lies under a ``vendor/`` directory segment (case-insensitive)."""
    norm = _normalize_rel_path(path)
    if not norm or "/" not in norm:
        return False
    parts = [seg for seg in norm.split("/") if seg]
    return len(parts) >= 2 and any(part.lower() == "vendor" for part in parts[:-1])


def is_minified_or_bundled_js(
    rel_path: str,
    raw_bytes: bytes | None = None,
    *,
    full_path: Path | None = None,
) -> bool:
    """Return True if a JS/TS file is minified or bundled by filename or content heuristics."""
    lower = rel_path.lower()
    basename = lower.rsplit("/", 1)[-1]
    if basename.endswith(_MINIFIED_JS_SUFFIXES):
        return True
    if not basename.endswith(_JS_TS_SUFFIXES):
        return False
    if raw_bytes is None:
        if full_path is None:
            return False
        try:
            raw_bytes = full_path.read_bytes()
        except OSError:
            return False
    size = len(raw_bytes)
    if size <= 32_768:
        return False
    lines = raw_bytes.splitlines()
    max_line_len = max((len(line) for line in lines), default=0)
    if max_line_len > 5_000:
        return True
    if size > 262_144:
        line_count = max(1, len(lines))
        if (size / line_count) > 200:
            return True
    return False


@lru_cache(maxsize=16384)
def _is_default_excluded(path: str) -> bool:
    """Cached default ``e2e/`` and ``vendor/`` exclusion check using string segment splitting."""
    norm = _normalize_rel_path(path)
    if not norm or "/" not in norm:
        return False
    parts = [seg for seg in norm.split("/") if seg]
    return len(parts) >= 2 and any(
        _is_e2e_segment(part) or part.lower() == "vendor" for part in parts[:-1]
    )


def is_excluded_by_scope(path: str, scope_options: ScopeOptions | None = None) -> bool:
    """Whether ``path`` is excluded by ``[scope]`` rules or default ``e2e/`` exclusion."""
    if scope_options is None:
        return _is_default_excluded(path)
    if matches_any_glob(path, scope_options.include_globs):
        return False
    if matches_any_glob(path, scope_options.exclude_globs):
        return True
    if scope_options.exclude_scripts and _has_dir_segment(path, "scripts"):
        return True
    return _is_default_excluded(path)


def in_scope(
    path: str,
    include_tests: bool,
    scope_options: ScopeOptions | None = None,
    *,
    repo_root: Path | None = None,
    csharp_test_dirs: frozenset[str] | None = None,
) -> bool:
    """Whether a path may shape architecture outputs under the current scope."""
    if scope_options is not None and matches_any_glob(path, scope_options.include_globs):
        return True
    if is_excluded_by_scope(path, scope_options):
        return False
    return include_tests or not is_test_path(
        path, repo_root=repo_root, csharp_test_dirs=csharp_test_dirs
    )


def in_scope_for_entrypoints(
    path: str,
    include_tests: bool,
    scope_options: ScopeOptions | None = None,
) -> bool:
    """Whether a path may contribute rule-based entrypoints under the current scope."""
    if scope_options is not None and matches_any_glob(path, scope_options.include_globs):
        return True
    if is_excluded_by_scope(path, scope_options):
        return False
    return include_tests or not is_test_path_for_entrypoints(path)


def filter_rows(
    rows: Iterable[dict[str, Any]],
    include_tests: bool,
    key: str = "file_path",
    scope_options: ScopeOptions | None = None,
    *,
    repo_root: Path | None = None,
    csharp_test_dirs: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Keep only rows whose ``key`` path belongs in architecture outputs."""
    if csharp_test_dirs is None and repo_root is not None and not include_tests:
        csharp_test_dirs = find_csharp_test_project_dirs(repo_root)
    cache: dict[str, bool] = {}
    out: list[dict[str, Any]] = []
    for row in rows:
        path = str(row[key])
        ok = cache.get(path)
        if ok is None:
            ok = in_scope(
                path,
                include_tests,
                scope_options=scope_options,
                csharp_test_dirs=csharp_test_dirs,
            )
            cache[path] = ok
        if ok:
            out.append(row)
    return out
