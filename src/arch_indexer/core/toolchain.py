from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib
import urllib.request
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any

from arch_indexer.core.config import (
    get_cache_dir,
    get_dataflow_tools_dir,
    get_go_tools_dir,
    get_java_tools_dir,
    get_manifest_lock_path,
    get_node_tools_dir,
    get_runtimes_dir,
)
from arch_indexer.core.maven import (
    MavenRequirement,
    compare_versions,
    detect_maven_requirement,
    discover_maven_roots,
    parse_maven_version,
)
from arch_indexer.core.source_scope import is_fixture_path, is_test_path, is_vendor_path

DB_MIGRATION_DIR_NAMES = frozenset({"flyway", "liquibase"})
MIGRATION_DIR_NAMES = frozenset(
    {"migration", "migrations", "flyway", "liquibase", "changelog", "changelogs"}
)
DB_CONTEXT_DIR_NAMES = frozenset({"db", "database", "databases", "sql", "schema", "schemas"})
MIGRATION_DESCRIPTOR_SUFFIXES = (".xml", ".yaml", ".yml", ".json")
_NON_MIGRATION_MANIFESTS = frozenset({"pom.xml", "package.json", "package-lock.json"})


def is_sql_migration_file(rel_path: str) -> bool:
    """Whether a path is SQL schema evidence: a ``*.sql`` file or a migration descriptor.

    Flyway/Rails-style ``db/migration/*.sql`` trees are the common shape; Liquibase
    keeps ``*.xml``/``*.yaml`` changelogs in a ``db/changelog`` or ``liquibase``
    directory, so descriptors under those directories count too. Project manifests
    and non-DB files in generic ``migration``/``changelog`` directories stay out.
    """
    path = PurePosixPath(str(rel_path).replace("\\", "/"))
    suffix = path.suffix.lower()
    if suffix == ".sql":
        return True
    if suffix not in MIGRATION_DESCRIPTOR_SUFFIXES:
        return False
    name_lower = path.name.lower()
    if name_lower in _NON_MIGRATION_MANIFESTS or fnmatch.fnmatch(name_lower, "tsconfig*.json"):
        return False
    ancestors = {part.lower() for part in path.parts[:-1]}
    if ancestors & DB_MIGRATION_DIR_NAMES:
        return True
    return bool(ancestors & MIGRATION_DIR_NAMES and ancestors & DB_CONTEXT_DIR_NAMES)


# Directories excluded from file scanning & language detection
EXCLUDED_DIR_NAMES = {
    "node_modules",
    ".venv",
    "target",
    "build",
    ".gradle",
    "dist",
    ".git",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
}

GRADLE_BUILD_FILES = frozenset(
    {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"}
)


def load_toolchain_manifest() -> dict[str, Any]:
    """Load the packaged pinned toolchain.toml manifest."""
    manifest = resources.files("arch_indexer").joinpath("toolchain.toml")
    with manifest.open("rb") as f:
        return tomllib.load(f)


def get_pinned_tool_version(tool_name: str) -> str:
    """Return the pinned version for ``tool_name`` from the packaged manifest."""
    tool_info = load_toolchain_manifest().get("tools", {}).get(tool_name, {})
    return str(tool_info.get("version", ""))


_BUNDLE_FILES = frozenset(
    {
        "overview.json",
        "dependencies.json",
        "descriptions.json",
        "descriptions.js",
        "runtime-overlay.v1.json",
        "runtime-overlay.v1.js",
        "dataflow.v1.json",
        "dataflow.v1.js",
    }
)


_BUNDLE_DIRS = frozenset({"chunks", "vendor"})


def _generated_bundle_dirs(paths: Iterable[str]) -> set[tuple[str, ...]]:
    """Return directories that hold a generated bundle (they contain ``arch/overview.json``)."""
    dirs: set[tuple[str, ...]] = set()
    for rel in paths:
        parts = Path(rel).parts
        if len(parts) >= 2 and parts[-1] == "overview.json" and parts[-2] == "arch":
            dirs.add(parts[:-1])
    return dirs


def is_path_excluded(
    path_str: str,
    bundle_dirs: Iterable[tuple[str, ...]] = (),
    *,
    include_tests: bool = False,
) -> bool:
    """Check if relative path touches an excluded directory or a generated ``arch/`` bundle."""
    if not include_tests and is_fixture_path(path_str):
        return True
    parts = Path(path_str).parts
    if any(p in EXCLUDED_DIR_NAMES for p in parts):
        return True
    bundle_dirs = set(bundle_dirs)
    for idx in range(1, len(parts)):
        if parts[:idx] in bundle_dirs:
            name = parts[idx]
            return name in _BUNDLE_DIRS or (idx == len(parts) - 1 and name in _BUNDLE_FILES)
    return False


_REPO_FILES_CACHE_TL = threading.local()


@contextlib.contextmanager
def repo_files_cache() -> Any:
    """Cache ``get_repo_files`` results within a single indexing pass."""
    prev = getattr(_REPO_FILES_CACHE_TL, "cache", None)
    prev_dirs = getattr(_REPO_FILES_CACHE_TL, "unread_dirs", None)
    _REPO_FILES_CACHE_TL.cache = {} if prev is None else prev
    _REPO_FILES_CACHE_TL.unread_dirs = {} if prev_dirs is None else prev_dirs
    try:
        yield
    finally:
        _REPO_FILES_CACHE_TL.cache = prev
        _REPO_FILES_CACHE_TL.unread_dirs = prev_dirs


def get_unreadable_dirs(repo_path: Path | str) -> list[str]:
    """Return sorted relative directory paths that failed ``os.walk`` in the active pass."""
    repo = Path(repo_path).resolve()
    unread_dirs_map: dict[Path, set[str]] | None = getattr(
        _REPO_FILES_CACHE_TL, "unread_dirs", None
    )
    if unread_dirs_map is None:
        return []
    return sorted(unread_dirs_map.get(repo, ()))


_GIT_UNREADABLE_DIR_RE = re.compile(r"could not open directory '([^']+)':")


def _record_unreadable_dir(
    unread_dirs_map: dict[Path, set[str]] | None,
    repo: Path,
    raw_dir: str | Path,
) -> None:
    if unread_dirs_map is None:
        return
    p = Path(raw_dir)
    if p.is_absolute():
        try:
            rel_dir = p.resolve().relative_to(repo).as_posix()
        except ValueError:
            rel_dir = str(raw_dir)
    else:
        rel_dir = p.as_posix().strip("/")
    if (
        rel_dir
        and rel_dir != "."
        and not any(part in EXCLUDED_DIR_NAMES for part in Path(rel_dir).parts)
    ):
        unread_dirs_map.setdefault(repo, set()).add(rel_dir)


def _record_unreadable_ancestor(
    unread_dirs_map: dict[Path, set[str]] | None,
    repo: Path,
    rel_path: str,
) -> None:
    if unread_dirs_map is None:
        return
    cur = repo
    for part in Path(rel_path).parts:
        cur = cur / part
        try:
            cur.stat()
        except PermissionError:
            if cur.parent != repo:
                _record_unreadable_dir(unread_dirs_map, repo, cur.parent)
            return
        except OSError:
            return


def get_repo_files(repo_path: Path | str, *, include_tests: bool = False) -> list[str]:
    """Collect candidate repository files respecting .gitignore when in a git repo."""
    repo = Path(repo_path).resolve()
    active_cache: dict[tuple[Path, bool], list[str]] | None = getattr(
        _REPO_FILES_CACHE_TL, "cache", None
    )
    if active_cache is not None:
        cached = active_cache.get((repo, include_tests))
        if cached is not None:
            return list(cached)
    if not repo.is_dir():
        raise NotADirectoryError(f"Repository is not a readable directory: {repo}")

    unread_dirs_map: dict[Path, set[str]] | None = getattr(
        _REPO_FILES_CACHE_TL, "unread_dirs", None
    )

    # Try git ls-files if inside a git repository
    with contextlib.suppress(subprocess.SubprocessError, OSError):
        git_check = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            check=False,
        )
        if git_check.returncode == 0 and git_check.stdout.strip() == "true":
            ls_res = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "ls-files",
                    "-z",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                ],
                capture_output=True,
                env={**os.environ, "LC_ALL": "C"},
                check=False,
            )
            if ls_res.returncode == 0:
                if unread_dirs_map is not None and ls_res.stderr:
                    stderr_text = os.fsdecode(ls_res.stderr)
                    for match in _GIT_UNREADABLE_DIR_RE.finditer(stderr_text):
                        _record_unreadable_dir(unread_dirs_map, repo, match.group(1))
                rel_paths = [
                    os.fsdecode(raw_path) for raw_path in ls_res.stdout.split(b"\0") if raw_path
                ]
                bundle_dirs = _generated_bundle_dirs(rel_paths)
                files = []
                for rel_path in rel_paths:
                    if is_path_excluded(rel_path, bundle_dirs, include_tests=include_tests):
                        continue
                    try:
                        st = (repo / rel_path).stat()
                    except PermissionError:
                        _record_unreadable_ancestor(unread_dirs_map, repo, rel_path)
                        continue
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        files.append(rel_path)
                result = sorted(files)
                if active_cache is not None:
                    active_cache[(repo, include_tests)] = result
                return list(result)

    # Fallback to filesystem walk
    def _on_walk_error(err: OSError) -> None:
        if err.filename:
            _record_unreadable_dir(unread_dirs_map, repo, err.filename)

    files = []
    for root, dirs, filenames in os.walk(repo, onerror=_on_walk_error):
        # Prune excluded directories in-place
        dirs[:] = [d for d in dirs if d not in EXCLUDED_DIR_NAMES]
        for f in filenames:
            full_path = Path(root) / f
            try:
                rel = full_path.relative_to(repo).as_posix()
            except ValueError:
                continue
            files.append(rel)
    bundle_dirs = _generated_bundle_dirs(files)
    result = sorted(
        rel for rel in files if not is_path_excluded(rel, bundle_dirs, include_tests=include_tests)
    )
    if active_cache is not None:
        active_cache[(repo, include_tests)] = result
    return list(result)


_CONFIG_PATTERNS = (
    "application*.yml",
    "application*.yaml",
    "application*.properties",
    ".env.example",
    "*.env.sample",
)
_K8S_MANIFEST_KIND_RE = re.compile(r"(?m)^\s*kind:\s*(Deployment|StatefulSet|DaemonSet|Service)\b")


def is_k8s_manifest_content(content: str) -> bool:
    """Return True if YAML text looks like a Deployment/StatefulSet/DaemonSet/Service manifest."""
    return "apiVersion:" in content and _K8S_MANIFEST_KIND_RE.search(content) is not None


def is_config_binding_file(rel_path: str) -> bool:
    """Return True if ``rel_path`` is a supported Spring/env config file."""
    basename = os.path.basename(rel_path)
    return any(fnmatch.fnmatch(basename, pat) for pat in _CONFIG_PATTERNS)


def is_python_config_file(rel_path: str) -> bool:
    """Return True if ``rel_path`` is a non-test Python settings/config file."""
    if is_test_path(rel_path) or is_fixture_path(rel_path):
        return False
    basename = os.path.basename(rel_path).lower()
    return fnmatch.fnmatch(basename, "*settings*.py") or fnmatch.fnmatch(basename, "*config*.py")


_GATEWAY_CONFIG_BASENAMES = (
    "vite.config.js",
    "vite.config.ts",
    "vite.config.mjs",
    "vite.config.cjs",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "next.config.cjs",
)


def is_gateway_config_file(rel_path: str, full_path: Path | None = None) -> bool:
    """Return True if ``rel_path`` is an nginx, Vite, or Next.js gateway/proxy config."""
    basename = os.path.basename(rel_path).lower()
    if basename in _GATEWAY_CONFIG_BASENAMES:
        return True
    if basename.endswith((".conf", ".conf.template")):
        if "nginx" in rel_path.replace("\\", "/").lower():
            return True
        if full_path is not None:
            try:
                with full_path.open("r", encoding="utf-8", errors="replace") as handle:
                    head = handle.read(8192)
                return "proxy_pass" in head and "location" in head
            except OSError:
                return False
    return False


def is_infra_file(rel_path: str, *, full_path: Path | None = None) -> bool:
    """Return True if a repository-relative path matches infrastructure artifact patterns."""
    basename = os.path.basename(rel_path)
    if (
        fnmatch.fnmatch(basename, "Dockerfile*")
        or fnmatch.fnmatch(basename, "*.dockerfile")
        or fnmatch.fnmatch(basename, "*compose*.yml")
        or fnmatch.fnmatch(basename, "*compose*.yaml")
        or rel_path.endswith((".sh", ".tf", ".hcl"))
        or fnmatch.fnmatch(rel_path, ".github/workflows/*.yml")
        or fnmatch.fnmatch(rel_path, ".github/workflows/*.yaml")
        or is_sql_migration_file(rel_path)
        or is_config_binding_file(rel_path)
        or is_python_config_file(rel_path)
        or is_gateway_config_file(rel_path, full_path=full_path)
    ):
        return True
    if full_path is not None and rel_path.lower().endswith((".yml", ".yaml")):
        try:
            with full_path.open("r", encoding="utf-8", errors="replace") as handle:
                head = handle.read(8192)
            return is_k8s_manifest_content(head)
        except OSError:
            return False
    return False


def detect_repo_files(repo_path: Path | str) -> dict[str, list[str]]:
    """Scan target repository and group matched files by language/domain per spec section 3.1."""
    repo = Path(repo_path)
    files = get_repo_files(repo)
    matched: dict[str, list[str]] = {
        "python": [],
        "typescript": [],
        "java": [],
        "go": [],
        "rust": [],
        "csharp": [],
        "infra": [],
    }

    for rel in files:
        if is_vendor_path(rel):
            continue
        basename = os.path.basename(rel)
        # Python: *.py, pyproject.toml, requirements*.txt, setup.py
        if (
            rel.endswith(".py")
            or basename in ("pyproject.toml", "setup.py")
            or fnmatch.fnmatch(basename, "requirements*.txt")
        ):
            matched["python"].append(rel)

        # TypeScript / JavaScript: tsconfig*.json, package.json, *.ts, *.tsx,
        # *.js, *.jsx, *.mjs, *.cjs.
        # Gateway configs (vite.config.*/next.config.*) are owned exclusively by infra.
        if (
            rel.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"))
            or basename == "package.json"
            or fnmatch.fnmatch(basename, "tsconfig*.json")
        ) and not is_gateway_config_file(rel):
            matched["typescript"].append(rel)

        # Java (Maven / Gradle): pom.xml, build.gradle*, settings.gradle*, *.java
        if rel.endswith(".java") or basename == "pom.xml" or basename in GRADLE_BUILD_FILES:
            matched["java"].append(rel)

        # Go: go.mod, *.go (skip Go vendor trees)
        if (rel.endswith(".go") or basename == "go.mod") and "vendor" not in Path(rel).parts:
            matched["go"].append(rel)

        # Rust: Cargo.toml, Cargo.lock, *.rs (skip target/ build artifacts)
        if (rel.endswith(".rs") or basename in ("Cargo.toml", "Cargo.lock")) and (
            "target" not in Path(rel).parts
        ):
            matched["rust"].append(rel)

        # C#: *.cs, *.csproj, *.sln, packages.config, Directory.Packages.props
        if (
            rel.endswith((".cs", ".csproj", ".sln"))
            or basename in ("packages.config", "Directory.Packages.props")
        ) and not any(p in ("bin", "obj") for p in Path(rel).parts[:-1]):
            matched["csharp"].append(rel)

        # Infra: unified via is_infra_file so scanner and repo detection stay in sync.
        if is_infra_file(rel, full_path=repo / rel):
            matched["infra"].append(rel)

    return matched


def _has_typescript_project_file(paths: list[str]) -> bool:
    for rel in paths:
        basename = os.path.basename(rel)
        if (
            rel.endswith((".ts", ".tsx"))
            or basename == "package.json"
            or fnmatch.fnmatch(basename, "tsconfig*.json")
        ):
            return True
    return False


def _languages_from_files(matched: dict[str, list[str]]) -> list[str]:
    active: list[str] = []
    for lang in ("python", "typescript", "java", "go", "rust", "csharp"):
        files = matched.get(lang)
        if not files:
            continue
        if lang == "typescript" and not _has_typescript_project_file(files):
            continue
        active.append(lang)
    # Infra is always active (pure Python scanner per spec section 3.1)
    active.append("infra")
    return active


def detect_languages(repo_path: Path | str) -> list[str]:
    """Detect active languages in repo per spec section 3.1.

    Infra is always active. Python, TypeScript, Java, and Go are active if matched.
    """
    return _languages_from_files(detect_repo_files(repo_path))


@dataclass
class RuntimeStatus:
    name: str
    available: bool
    version: str | None = None
    min_version: str | None = None
    message: str = ""
    # For mvn: what the repository demands and what this toolchain pins, so a
    # version mismatch stays visible even when a portable runtime takes over.
    required: str | None = None
    pinned_version: str | None = None


def _maven_status(
    version_text: str,
    requirement: MavenRequirement | None,
    pinned_version: str | None,
) -> RuntimeStatus:
    """Validate one host Maven version against the repo requirement and the pin."""
    version = parse_maven_version(version_text)
    required = requirement.describe() if requirement is not None else None
    if version is None:
        raw = version_text.strip()
        return RuntimeStatus(
            name="mvn",
            available=False,
            message=(
                f"Unable to parse Maven version from {raw}"
                if raw
                else "Unable to parse Maven version"
            ),
            required=required,
            pinned_version=pinned_version,
        )
    if requirement is not None and not requirement.accepts(version):
        return RuntimeStatus(
            name="mvn",
            available=False,
            version=version,
            message=f"host Maven {version} does not satisfy repo requirement {required}",
            required=required,
            pinned_version=pinned_version,
        )
    message = "OK"
    if pinned_version is not None and compare_versions(version, pinned_version) < 0:
        message = f"host Maven {version} < pinned {pinned_version}"
    return RuntimeStatus(
        name="mvn",
        available=True,
        version=version,
        message=message,
        required=required,
        pinned_version=pinned_version,
    )


# Closed allowlist of runtime executables ``_check_cli_runtime`` may spawn.
_CLI_RUNTIME_ALLOWLIST = frozenset({"dotnet", "cargo"})


def _check_cli_runtime(
    name: str, args: list[str], pattern: str, min_version: str, label: str
) -> RuntimeStatus:
    """Check a CLI runtime via ``shutil.which`` and compare its parsed version."""
    if name not in _CLI_RUNTIME_ALLOWLIST:
        return RuntimeStatus(
            name=name,
            available=False,
            min_version=min_version,
            message=f"{name} is not an allowlisted runtime executable",
        )
    cmd = shutil.which(name)
    if not cmd:
        return RuntimeStatus(
            name=name,
            available=False,
            min_version=min_version,
            message=f"{name} executable not found in PATH",
        )
    try:
        res = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit -- argv[0] is restricted by the closed _CLI_RUNTIME_ALLOWLIST; no shell  # noqa: E501
            [cmd, *args], capture_output=True, text=True, check=False, shell=False
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            first_line = detail.splitlines()[0] if detail else f"exit code {res.returncode}"
            return RuntimeStatus(
                name=name,
                available=False,
                min_version=min_version,
                message=f"{name} {' '.join(args)} failed: {first_line}",
            )
        raw = (res.stdout or res.stderr).strip()
        m = re.search(pattern, raw)
        if not m:
            return RuntimeStatus(
                name=name,
                available=False,
                version=raw,
                min_version=min_version,
                message=f"Unable to parse {label} version from {raw}",
            )
        ver = m.group(1)
        ok = compare_versions(ver, min_version) >= 0
        return RuntimeStatus(
            name=name,
            available=ok,
            version=ver,
            min_version=min_version,
            message="OK" if ok else f"{label} {ver} < {min_version}",
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return RuntimeStatus(
            name=name,
            available=False,
            min_version=min_version,
            message=f"Failed to execute {name}: {exc}",
        )


def check_host_runtimes(repo_path: str | Path | None = None) -> dict[str, RuntimeStatus]:
    """Check host runtimes against the pinned minimums and the repo's Maven requirement."""
    manifest = load_toolchain_manifest()
    runtime_cfg = manifest["runtimes"]
    node_min = runtime_cfg["node_min_version"]
    java_min = runtime_cfg["java_min_version"]
    go_min = runtime_cfg.get("go_min_version", "1.21")
    dotnet_min = runtime_cfg.get("dotnet_min_version", "8.0")
    cargo_min = runtime_cfg.get("cargo_min_version", "1.75")
    maven_pin = runtime_cfg.get("maven", {}).get("version")
    maven_requirement = detect_maven_requirement(repo_path)
    runtimes: dict[str, RuntimeStatus] = {}

    # Python
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 11)
    runtimes["python"] = RuntimeStatus(
        name="python",
        available=py_ok,
        version=py_ver,
        min_version="3.11.0",
        message="OK" if py_ok else f"Python {py_ver} < 3.11",
    )

    # Node
    node_cmd = shutil.which("node")
    if node_cmd:
        try:
            res = subprocess.run(
                [node_cmd, "--version"], capture_output=True, text=True, check=False
            )
            raw = res.stdout.strip()
            m = re.search(r"v?(\d+)\.(\d+)", raw)
            if m:
                major = int(m.group(1))
                ok = major >= int(node_min.split(".")[0])
                runtimes["node"] = RuntimeStatus(
                    name="node",
                    available=ok,
                    version=raw,
                    min_version=node_min,
                    message="OK" if ok else f"Node {raw} < {node_min}",
                )
            else:
                runtimes["node"] = RuntimeStatus(
                    name="node",
                    available=False,
                    version=raw,
                    min_version=node_min,
                    message=f"Unable to parse Node version from {raw}",
                )
        except (subprocess.SubprocessError, OSError) as e:
            runtimes["node"] = RuntimeStatus(
                name="node",
                available=False,
                min_version=node_min,
                message=f"Failed to execute node: {e}",
            )
    else:
        runtimes["node"] = RuntimeStatus(
            name="node",
            available=False,
            min_version=node_min,
            message="node executable not found in PATH",
        )

    # Java
    java_cmd = shutil.which("java")
    if java_cmd:
        try:
            res = subprocess.run(
                [java_cmd, "-version"], capture_output=True, text=True, check=False
            )
            raw = (res.stderr or res.stdout).strip()
            m = re.search(r'version "(?:1\.)?(\d+)', raw)
            if m:
                major = int(m.group(1))
                ok = major >= int(java_min.split(".")[0])
                runtimes["java"] = RuntimeStatus(
                    name="java",
                    available=ok,
                    version=f"{major}",
                    min_version=java_min,
                    message="OK" if ok else f"Java {major} < {java_min}",
                )
            else:
                runtimes["java"] = RuntimeStatus(
                    name="java",
                    available=False,
                    min_version=java_min,
                    message=f"Unable to parse Java version: {raw.splitlines()[0] if raw else ''}",
                )
        except (subprocess.SubprocessError, OSError) as e:
            runtimes["java"] = RuntimeStatus(
                name="java",
                available=False,
                min_version=java_min,
                message=f"Failed to execute java: {e}",
            )
    else:
        runtimes["java"] = RuntimeStatus(
            name="java",
            available=False,
            min_version=java_min,
            message="java executable not found in PATH",
        )

    # Maven
    mvn_cmd = shutil.which("mvn")
    if mvn_cmd:
        try:
            res = subprocess.run(
                [mvn_cmd, "--version"], capture_output=True, text=True, check=False
            )
            if res.returncode != 0:
                detail = (res.stderr or res.stdout).strip()
                first_line = detail.splitlines()[0] if detail else f"exit code {res.returncode}"
                runtimes["mvn"] = RuntimeStatus(
                    name="mvn",
                    available=False,
                    message=f"mvn --version failed: {first_line}",
                    required=maven_requirement.describe() if maven_requirement else None,
                    pinned_version=maven_pin,
                )
            else:
                raw = res.stdout.strip()
                first_line = raw.splitlines()[0] if raw else ""
                runtimes["mvn"] = _maven_status(first_line, maven_requirement, maven_pin)
        except (subprocess.SubprocessError, OSError) as e:
            runtimes["mvn"] = RuntimeStatus(
                name="mvn",
                available=False,
                message=f"Failed to execute mvn: {e}",
                required=maven_requirement.describe() if maven_requirement else None,
                pinned_version=maven_pin,
            )
    else:
        runtimes["mvn"] = RuntimeStatus(
            name="mvn",
            available=False,
            message="mvn executable not found in PATH",
            required=maven_requirement.describe() if maven_requirement else None,
            pinned_version=maven_pin,
        )

    # Go
    go_cmd = shutil.which("go")
    if go_cmd:
        try:
            res = subprocess.run([go_cmd, "version"], capture_output=True, text=True, check=False)
            raw = (res.stdout or res.stderr).strip()
            m = re.search(r"\bgo(\d+\.\d+(?:\.\d+)?)", raw)
            if m:
                ver = m.group(1)
                ok = compare_versions(ver, go_min) >= 0
                runtimes["go"] = RuntimeStatus(
                    name="go",
                    available=ok,
                    version=ver,
                    min_version=go_min,
                    message="OK" if ok else f"Go {ver} < {go_min}",
                )
            else:
                runtimes["go"] = RuntimeStatus(
                    name="go",
                    available=False,
                    version=raw,
                    min_version=go_min,
                    message=f"Unable to parse Go version from {raw}",
                )
        except (subprocess.SubprocessError, OSError) as e:
            runtimes["go"] = RuntimeStatus(
                name="go",
                available=False,
                min_version=go_min,
                message=f"Failed to execute go: {e}",
            )
    else:
        runtimes["go"] = RuntimeStatus(
            name="go",
            available=False,
            min_version=go_min,
            message="go executable not found in PATH",
        )

    runtimes["dotnet"] = _check_cli_runtime(
        "dotnet", ["--version"], r"(\d+\.\d+(?:\.\d+)?)", dotnet_min, ".NET SDK"
    )
    runtimes["cargo"] = _check_cli_runtime(
        "cargo", ["--version"], r"\bcargo\s+(\d+\.\d+(?:\.\d+)?)", cargo_min, "Cargo"
    )

    # Gradle
    gradle_pin = runtime_cfg.get("gradle", {}).get("version")
    gradle_cmd = shutil.which("gradle")
    if gradle_cmd:
        try:
            res = subprocess.run(
                [gradle_cmd, "--version"], capture_output=True, text=True, check=False
            )
            if res.returncode != 0:
                detail = (res.stderr or res.stdout).strip()
                first_line = detail.splitlines()[0] if detail else f"exit code {res.returncode}"
                runtimes["gradle"] = RuntimeStatus(
                    name="gradle",
                    available=False,
                    message=f"gradle --version failed: {first_line}",
                    pinned_version=gradle_pin,
                )
            else:
                raw = res.stdout.strip()
                m = re.search(r"Gradle\s+([0-9][^\s()]*)", raw)
                if m:
                    ver = m.group(1)
                    msg = "OK"
                    if gradle_pin is not None and compare_versions(ver, gradle_pin) < 0:
                        msg = f"host Gradle {ver} < pinned {gradle_pin}"
                    runtimes["gradle"] = RuntimeStatus(
                        name="gradle",
                        available=True,
                        version=ver,
                        message=msg,
                        pinned_version=gradle_pin,
                    )
                else:
                    first = raw.splitlines()[0] if raw else ""
                    runtimes["gradle"] = RuntimeStatus(
                        name="gradle",
                        available=False,
                        message=f"Unable to parse Gradle version from {first}",
                        pinned_version=gradle_pin,
                    )
        except (subprocess.SubprocessError, OSError) as e:
            runtimes["gradle"] = RuntimeStatus(
                name="gradle",
                available=False,
                message=f"Failed to execute gradle: {e}",
                pinned_version=gradle_pin,
            )
    else:
        runtimes["gradle"] = RuntimeStatus(
            name="gradle",
            available=False,
            message="gradle executable not found in PATH",
            pinned_version=gradle_pin,
        )

    return runtimes


@dataclass
class ToolStatus:
    name: str
    package_or_tag: str
    pinned_version: str
    installed: bool
    install_path: Path | None = None
    message: str = ""


def get_installed_manifest_lock(cache_dir: str | Path | None = None) -> dict[str, Any]:
    """Read <cache>/tools/manifest.lock.json if it exists."""
    lock_file = get_manifest_lock_path(cache_dir)
    if lock_file.is_file():
        with (
            contextlib.suppress(OSError, json.JSONDecodeError),
            open(lock_file, encoding="utf-8") as f,
        ):
            return json.load(f)
    return {"tools": {}}


def save_manifest_lock(data: dict[str, Any], cache_dir: str | Path | None = None) -> None:
    """Save <cache>/tools/manifest.lock.json."""
    lock_file = get_manifest_lock_path(cache_dir)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 of a local file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _lock_tool_entry(cfg: dict[str, Any], install_path: Path) -> dict[str, Any]:
    keys = ("package", "module", "version", "install_type")
    entry = {key: cfg[key] for key in keys if key in cfg}
    entry["path"] = str(install_path)
    return entry


def _refresh_skipped_tool_lock(
    lock_data: dict[str, Any], tool_name: str, cfg: dict[str, Any], install_path: Path
) -> bool:
    entry = _lock_tool_entry(cfg, install_path)
    current = lock_data["tools"].get(tool_name)
    if current is not None and all(current.get(key) == value for key, value in entry.items()):
        return False
    lock_data["tools"][tool_name] = entry
    return True


def _scip_java_launcher_path(cfg: dict[str, Any], cache_dir: str | Path | None) -> Path:
    return get_java_tools_dir(cache_dir) / f"{cfg['filename']}-{cfg['version']}"


def _launcher_help_ok(launcher: Path, env: dict[str, str] | None = None) -> bool:
    try:
        res = subprocess.run(
            [str(launcher), "--help"],
            capture_output=True,
            text=True,
            check=False,
            env=_merged_env(env),
        )
    except (subprocess.SubprocessError, OSError):
        return False
    return res.returncode == 0


def _download_verified(url: str, expected_sha256: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "arch-indexer"})
        with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out_f:
            shutil.copyfileobj(resp, out_f)
    except Exception:
        dest.unlink(missing_ok=True)
        raise

    actual_sha256 = compute_file_sha256(dest)
    if actual_sha256 != expected_sha256:
        dest.unlink(missing_ok=True)
        raise ValueError(
            f"Checksum mismatch downloading {url}: expected {expected_sha256}, got {actual_sha256}"
        )


def _merged_env(env: dict[str, str] | None) -> dict[str, str] | None:
    """Overlay subprocess-only environment overrides on the current environment."""
    if not env:
        return None
    return {**os.environ, **env}


_RUNTIME_MARKER = ".arch-indexer-runtime.json"

_ARCH_ALIASES = {
    "x86_64": "x64",
    "amd64": "x64",
    "x64": "x64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}


class UnsafeArchiveError(ValueError):
    """A runtime archive member would escape the extraction directory."""


@dataclass(frozen=True)
class RuntimeArtifact:
    """A pinned portable runtime archive from toolchain.toml."""

    kind: str
    vendor: str
    version: str
    install_name: str
    executable: str
    strip_components: int
    filename: str
    url: str
    sha256: str


@dataclass
class RuntimeInstall:
    """A portable runtime extracted into <cache>/runtimes/."""

    kind: str
    version: str
    path: Path
    executable: Path
    sha256: str
    url: str
    reused: bool = False


@dataclass
class JavaRuntime:
    """java/mvn/gradle commands plus the environment overlay used for their subprocesses."""

    java_cmd: str
    mvn_cmd: str | None
    env: dict[str, str] = field(default_factory=dict)
    gradle_cmd: str | None = None


def _host_arch() -> str:
    machine = platform.machine().lower()
    arch = _ARCH_ALIASES.get(machine)
    if arch is None:
        raise RuntimeError(
            f"No pinned portable Java runtime for host architecture '{machine}' "
            "(supported: linux x64, linux aarch64)"
        )
    if platform.system().lower() != "linux":
        raise RuntimeError(
            f"No pinned portable Java runtime for host OS '{platform.system()}' "
            "(supported: linux x64, linux aarch64)"
        )
    return arch


def _runtime_artifact(manifest: dict[str, Any], kind: str) -> RuntimeArtifact:
    """Resolve the toolchain.toml pin for a portable runtime on this host."""
    runtimes_cfg = manifest.get("runtimes", {})
    if kind == "jdk":
        cfg = runtimes_cfg.get("jdk")
        if not cfg:
            raise RuntimeError("toolchain.toml is missing the [runtimes.jdk] pin")
        arch = _host_arch()
        archive = cfg.get("archives", {}).get(arch)
        if not archive:
            raise RuntimeError(f"toolchain.toml has no pinned JDK archive for linux {arch}")
    elif kind == "maven":
        cfg = runtimes_cfg.get("maven")
        if not cfg:
            raise RuntimeError("toolchain.toml is missing the [runtimes.maven] pin")
        archive = cfg
    elif kind == "gradle":
        cfg = runtimes_cfg.get("gradle")
        if not cfg:
            raise RuntimeError("toolchain.toml is missing the [runtimes.gradle] pin")
        archive = cfg
    else:
        raise ValueError(f"Unknown portable runtime: {kind}")

    return RuntimeArtifact(
        kind=kind,
        vendor=cfg.get("vendor", kind),
        version=cfg["version"],
        install_name=cfg["install_name"],
        executable=cfg["executable"],
        strip_components=int(cfg.get("strip_components", 0)),
        filename=archive["filename"],
        url=archive["url"],
        sha256=archive["sha256"],
    )


def _runtime_ready(install_dir: Path, artifact: RuntimeArtifact) -> bool:
    """True when the pinned runtime is extracted, recorded, and runnable by path."""
    marker = install_dir / _RUNTIME_MARKER
    executable = install_dir / artifact.executable
    if not marker.is_file() or not executable.is_file():
        return False
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return data.get("version") == artifact.version and data.get("sha256") == artifact.sha256


def _upsert_runtime_lock(
    lock_data: dict[str, Any], artifact: RuntimeArtifact, install_dir: Path
) -> bool:
    entry = {
        "vendor": artifact.vendor,
        "version": artifact.version,
        "url": artifact.url,
        "sha256": artifact.sha256,
        "path": str(install_dir),
        "executable": str(install_dir / artifact.executable),
    }
    runtimes = lock_data.setdefault("runtimes", {})
    current = runtimes.get(artifact.kind)
    if current is not None and all(current.get(key) == value for key, value in entry.items()):
        return False
    runtimes[artifact.kind] = {
        **entry,
        "installed_at": datetime.now(timezone.utc).isoformat(),
    }
    return True


def _safe_member_parts(name: str) -> tuple[str, ...]:
    path = PurePosixPath(name)
    if path.is_absolute():
        raise UnsafeArchiveError(f"Absolute path in runtime archive: {name}")
    parts = tuple(part for part in path.parts if part not in ("", "."))
    if any(part == ".." for part in parts):
        raise UnsafeArchiveError(f"Parent-directory path in runtime archive: {name}")
    return parts


def _require_within(root: Path, path: Path, member_name: str) -> None:
    try:
        path.resolve().relative_to(root)
    except (ValueError, OSError):
        raise UnsafeArchiveError(
            f"Runtime archive member escapes extraction directory: {member_name}"
        ) from None


def _extract_tar_safely(archive: Path, dest: Path, strip_components: int = 0) -> None:
    """Extract a tar archive while refusing absolute paths, '..', and escaping links."""
    root = dest.resolve()
    with tarfile.open(archive, "r:*") as tar:
        for member in tar.getmembers():
            parts = _safe_member_parts(member.name)
            if len(parts) <= strip_components:
                continue
            rel_parts = parts[strip_components:]
            target = dest.joinpath(*rel_parts)
            _require_within(root, target, member.name)

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            if member.issym():
                link = PurePosixPath(member.linkname)
                if link.is_absolute():
                    raise UnsafeArchiveError(
                        f"Absolute symlink in runtime archive: {member.name} -> {member.linkname}"
                    )
                resolved = target.parent.joinpath(*link.parts)
                _require_within(root, resolved, f"{member.name} -> {member.linkname}")
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(member.linkname, target)
                continue

            if member.islnk():
                link_parts = _safe_member_parts(member.linkname)
                if len(link_parts) <= strip_components:
                    raise UnsafeArchiveError(
                        f"Hard link escapes runtime root: {member.name} -> {member.linkname}"
                    )
                source = dest.joinpath(*link_parts[strip_components:])
                _require_within(root, source, f"{member.name} -> {member.linkname}")
                if source.is_symlink() or not source.is_file():
                    raise UnsafeArchiveError(
                        f"Hard link target is missing or unsafe: {member.name} -> {member.linkname}"
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                os.link(source, target)
                continue

            if not member.isfile():
                raise UnsafeArchiveError(
                    f"Unsupported special file in runtime archive: {member.name}"
                )

            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                raise UnsafeArchiveError(
                    f"Runtime archive would write through a symlink: {member.name}"
                )
            source_file = tar.extractfile(member)
            if source_file is None:
                raise UnsafeArchiveError(f"Unreadable file in runtime archive: {member.name}")
            with source_file, open(target, "wb") as out:
                shutil.copyfileobj(source_file, out)
            os.chmod(target, member.mode & 0o777)


def _remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def _install_runtime_archive(
    artifact: RuntimeArtifact, archive: Path, install_dir: Path, runtimes_dir: Path
) -> None:
    runtimes_dir.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix=f".{artifact.install_name}.tmp-", dir=runtimes_dir))
    try:
        if artifact.filename.endswith(".zip"):
            _extract_zip_safely(archive, temp_dir, artifact.strip_components)
            exe_path = temp_dir / artifact.executable
            if exe_path.is_file():
                os.chmod(exe_path, 0o755)
        else:
            _extract_tar_safely(archive, temp_dir, artifact.strip_components)
        marker = {
            "vendor": artifact.vendor,
            "version": artifact.version,
            "sha256": artifact.sha256,
            "filename": artifact.filename,
            "url": artifact.url,
            "extracted_at": datetime.now(timezone.utc).isoformat(),
        }
        (temp_dir / _RUNTIME_MARKER).write_text(
            json.dumps(marker, indent=2) + "\n", encoding="utf-8"
        )
        if install_dir.exists() or install_dir.is_symlink():
            _remove_path(install_dir)
        temp_dir.rename(install_dir)
    except BaseException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def _ensure_runtime_archive(artifact: RuntimeArtifact, runtimes_dir: Path) -> Path:
    archive = runtimes_dir / "archives" / artifact.filename
    if archive.is_file():
        if compute_file_sha256(archive) == artifact.sha256:
            return archive
        archive.unlink()
    _download_verified(artifact.url, artifact.sha256, archive)
    return archive


def ensure_portable_runtimes(
    cache_dir: str | Path | None = None,
    kinds: tuple[str, ...] = ("jdk", "maven"),
    manifest: dict[str, Any] | None = None,
) -> dict[str, RuntimeInstall]:
    """Download, verify, and extract pinned portable runtimes into <cache>/runtimes/.

    Idempotent: when an extracted runtime matches its pin and marker, no archive is
    downloaded and nothing is extracted again.
    """
    manifest = manifest if manifest is not None else load_toolchain_manifest()
    c_dir = get_cache_dir(cache_dir)
    runtimes_dir = get_runtimes_dir(c_dir)
    lock_data = get_installed_manifest_lock(c_dir)
    lock_dirty = False
    installed: dict[str, RuntimeInstall] = {}

    for kind in kinds:
        artifact = _runtime_artifact(manifest, kind)
        install_dir = runtimes_dir / artifact.install_name
        reused = _runtime_ready(install_dir, artifact)
        if not reused:
            archive = _ensure_runtime_archive(artifact, runtimes_dir)
            _install_runtime_archive(artifact, archive, install_dir, runtimes_dir)

        installed[kind] = RuntimeInstall(
            kind=kind,
            version=artifact.version,
            path=install_dir,
            executable=install_dir / artifact.executable,
            sha256=artifact.sha256,
            url=artifact.url,
            reused=reused,
        )
        if _upsert_runtime_lock(lock_data, artifact, install_dir):
            lock_dirty = True

    if lock_dirty:
        save_manifest_lock(lock_data, c_dir)
    return installed


def _ready_portable_runtimes(
    cache_dir: str | Path | None = None,
) -> dict[str, RuntimeInstall]:
    """Portable runtimes already extracted in the cache that match their pins."""
    manifest = load_toolchain_manifest()
    runtimes_dir = get_runtimes_dir(cache_dir)
    installed: dict[str, RuntimeInstall] = {}
    for kind in ("jdk", "maven", "gradle"):
        try:
            artifact = _runtime_artifact(manifest, kind)
        except (KeyError, RuntimeError, ValueError):
            continue
        install_dir = runtimes_dir / artifact.install_name
        if not _runtime_ready(install_dir, artifact):
            continue
        installed[kind] = RuntimeInstall(
            kind=kind,
            version=artifact.version,
            path=install_dir,
            executable=install_dir / artifact.executable,
            sha256=artifact.sha256,
            url=artifact.url,
            reused=True,
        )
    return installed


def _effective_runtimes(
    cache_dir: str | Path | None = None,
    repo_path: str | Path | None = None,
) -> tuple[dict[str, RuntimeStatus], JavaRuntime, dict[str, RuntimeInstall]]:
    """Resolved runtimes, the subprocess runtime, and the portable installs in use.

    Host runtimes win when usable; an extracted, checksum-verified portable
    runtime fills in for a missing, too-old, or repo-incompatible host runtime.
    """
    manifest = load_toolchain_manifest()
    java_min = manifest["runtimes"]["java_min_version"]
    maven_requirement = detect_maven_requirement(repo_path)
    runtimes = dict(check_host_runtimes(repo_path))
    installed = _ready_portable_runtimes(cache_dir)

    env: dict[str, str] = {}
    path_entries: list[str] = []
    portable: dict[str, RuntimeInstall] = {}
    java_cmd = shutil.which("java")
    mvn_cmd = shutil.which("mvn")
    gradle_cmd = shutil.which("gradle")

    jdk = installed.get("jdk")
    if jdk is not None and not runtimes["java"].available:
        portable["jdk"] = jdk
        java_cmd = str(jdk.executable)
        env["JAVA_HOME"] = str(jdk.path)
        path_entries.append(str(jdk.path / "bin"))
        runtimes["java"] = RuntimeStatus(
            name="java",
            available=True,
            version=jdk.version,
            min_version=java_min,
            message="portable runtime",
        )

    maven = installed.get("maven")
    if (
        maven is not None
        and not runtimes["mvn"].available
        and (maven_requirement is None or maven_requirement.accepts(maven.version))
    ):
        portable["maven"] = maven
        mvn_cmd = str(maven.executable)
        path_entries.append(str(maven.path / "bin"))
        host_maven = runtimes["mvn"]
        message = "portable runtime"
        if host_maven.version:
            message = f"portable runtime; {host_maven.message}"
        runtimes["mvn"] = RuntimeStatus(
            name="mvn",
            available=True,
            version=maven.version,
            message=message,
            required=host_maven.required,
            pinned_version=host_maven.pinned_version,
        )

    gradle = installed.get("gradle")
    host_gradle = runtimes.get("gradle")
    if gradle is not None and (host_gradle is None or not host_gradle.available):
        portable["gradle"] = gradle
        gradle_cmd = str(gradle.executable)
        path_entries.append(str(gradle.path / "bin"))
        message = "portable runtime"
        if host_gradle is not None and host_gradle.version:
            message = f"portable runtime; {host_gradle.message}"
        runtimes["gradle"] = RuntimeStatus(
            name="gradle",
            available=True,
            version=gradle.version,
            message=message,
            pinned_version=host_gradle.pinned_version if host_gradle else gradle.version,
        )

    if path_entries:
        env["PATH"] = os.pathsep.join([*path_entries, os.environ.get("PATH", "")])
    return (
        runtimes,
        JavaRuntime(java_cmd=java_cmd or "java", mvn_cmd=mvn_cmd, env=env, gradle_cmd=gradle_cmd),
        portable,
    )


def _describe_portable_runtime(
    kind: str,
    portable: dict[str, RuntimeInstall],
    downloaded: dict[str, RuntimeInstall],
) -> str:
    """One user-facing line naming a cached portable runtime and how it got here."""
    name = {"jdk": "java", "maven": "mvn", "gradle": "gradle"}[kind]
    install = portable[kind]
    fetched = downloaded.get(kind)
    action = "downloaded" if fetched is not None and not fetched.reused else "reused"
    return f"{name}: portable runtime {install.version} ({action}) at {install.path}"


def _has_root_gradlew(repo_path: str | Path | None) -> bool:
    if repo_path is None:
        return False
    return (Path(repo_path) / "gradlew").is_file()


def _prepare_java_runtime(
    cache_dir: str | Path | None = None,
    fetch_runtime: bool = True,
    *,
    maven_repo: bool,
    gradle_repo: bool = False,
    repo_path: str | Path | None = None,
) -> tuple[dict[str, RuntimeStatus], JavaRuntime, list[str]]:
    """Resolve java/mvn/gradle for scip-java and report the portable runtimes in use.

    Pinned runtimes are downloaded only when fetch_runtime is set: Maven only for a
    repo that contains a pom.xml, and Gradle only for a repo with Gradle build files
    that lacks a root ``./gradlew`` wrapper. An already downloaded, checksum-verified
    runtime is reused without it, and the returned messages say which portable
    runtime was used and whether it was just fetched. A host Maven that is below
    the repository's declared requirement counts as unavailable, so the pinned
    portable Maven is fetched and preferred instead.
    """
    runtimes, runtime, portable = _effective_runtimes(cache_dir, repo_path=repo_path)
    downloaded: dict[str, RuntimeInstall] = {}
    if fetch_runtime:
        kinds = []
        if not runtimes["java"].available:
            kinds.append("jdk")
        if maven_repo and not runtimes["mvn"].available:
            maven_requirement = detect_maven_requirement(repo_path)
            pinned_maven = runtimes["mvn"].pinned_version or load_toolchain_manifest()[
                "runtimes"
            ].get("maven", {}).get("version")
            if (
                maven_requirement is None
                or pinned_maven is None
                or maven_requirement.accepts(pinned_maven)
            ):
                kinds.append("maven")
        gradle_rt = runtimes.get("gradle")
        if (
            gradle_repo
            and not _has_root_gradlew(repo_path)
            and (gradle_rt is None or not gradle_rt.available)
        ):
            kinds.append("gradle")
        if kinds:
            downloaded = ensure_portable_runtimes(cache_dir, kinds=tuple(kinds))
            runtimes, runtime, portable = _effective_runtimes(cache_dir, repo_path=repo_path)

    messages = []
    for kind in ("jdk", "maven", "gradle"):
        if kind not in portable:
            continue
        line = _describe_portable_runtime(kind, portable, downloaded)
        status = runtimes[{"jdk": "java", "maven": "mvn", "gradle": "gradle"}[kind]]
        detail = status.message.removeprefix("portable runtime; ")
        if status.message.startswith("portable runtime; ") and detail:
            line = f"{line} ({detail})"
        messages.append(line)
    return runtimes, runtime, messages


def _install_scip_java(
    tools_cfg: dict[str, Any],
    cache_dir: Path,
    java_cmd: str | None = None,
    env: dict[str, str] | None = None,
) -> Path:
    scip_java_cfg = tools_cfg["scip-java"]
    coursier_cfg = tools_cfg["coursier"]
    java_cmd = java_cmd or shutil.which("java")
    if not java_cmd:
        raise RuntimeError("java executable not found in PATH")

    java_dir = get_java_tools_dir(cache_dir)
    java_dir.mkdir(parents=True, exist_ok=True)

    coursier_jar = java_dir / coursier_cfg["filename"]
    expected_sha256 = coursier_cfg["sha256"]
    if not (coursier_jar.is_file() and compute_file_sha256(coursier_jar) == expected_sha256):
        _download_verified(coursier_cfg["url"], expected_sha256, coursier_jar)

    launcher = _scip_java_launcher_path(scip_java_cfg, cache_dir)
    launcher.unlink(missing_ok=True)
    bootstrap = subprocess.run(
        [
            java_cmd,
            "-jar",
            str(coursier_jar),
            "bootstrap",
            "--standalone",
            "--main-class",
            scip_java_cfg["main_class"],
            f"{scip_java_cfg['module']}:{scip_java_cfg['version']}",
            "-o",
            str(launcher),
            "--force",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=_merged_env(env),
    )
    if bootstrap.returncode != 0:
        launcher.unlink(missing_ok=True)
        raise RuntimeError(f"Failed to bootstrap scip-java: {bootstrap.stderr or bootstrap.stdout}")
    if not _launcher_help_ok(launcher, env=env):
        launcher.unlink(missing_ok=True)
        raise RuntimeError("Bootstrapped scip-java launcher failed to run --help")

    return launcher


OPTIONAL_DATAFLOW_TOOLS = frozenset({"opengrep", "joern"})
_DATAFLOW_TOOL_MARKER = ".arch-indexer-tool.json"


class DataflowToolMissingError(RuntimeError):
    """Requested optional dataflow engine is not installed in the cache."""


def _dataflow_archive_key() -> str:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    arch = _ARCH_ALIASES.get(machine)
    if sys_name == "linux" and arch in ("x64", "aarch64"):
        return f"linux_{arch}"
    if sys_name == "darwin" and arch in ("x64", "aarch64"):
        return f"darwin_{'arm64' if arch == 'aarch64' else 'x64'}"
    raise RuntimeError(
        f"No pinned dataflow binary for host {platform.system()}/{platform.machine()} "
        "(supported: linux x64/aarch64, macOS x64/arm64)"
    )


def _opengrep_install_dir(cfg: dict[str, Any], cache_dir: str | Path | None) -> Path:
    return get_dataflow_tools_dir(cache_dir) / f"opengrep-{cfg['version']}"


def _opengrep_bin_path(cfg: dict[str, Any], cache_dir: str | Path | None) -> Path:
    return _opengrep_install_dir(cfg, cache_dir) / cfg.get("filename", "opengrep")


def _joern_install_dir(cfg: dict[str, Any], cache_dir: str | Path | None) -> Path:
    return get_dataflow_tools_dir(cache_dir) / f"joern-{cfg['version']}"


def _joern_bin_path(cfg: dict[str, Any], cache_dir: str | Path | None) -> Path:
    return _joern_install_dir(cfg, cache_dir) / cfg.get("executable", "joern-cli/joern")


def _tool_marker_matches(install_dir: Path, version: str, sha256: str | None = None) -> bool:
    marker = install_dir / _DATAFLOW_TOOL_MARKER
    if not marker.is_file():
        return False
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if data.get("version") != version:
        return False
    return sha256 is None or data.get("sha256") == sha256


def _extract_zip_safely(archive: Path, dest: Path, strip_components: int = 0) -> None:
    """Extract a zip archive while refusing absolute paths, '..', and escaping symlinks."""
    root = dest.resolve()
    with zipfile.ZipFile(archive, "r") as zf:
        for info in zf.infolist():
            parts = _safe_member_parts(info.filename)
            if len(parts) <= strip_components:
                continue
            rel_parts = parts[strip_components:]
            target = dest.joinpath(*rel_parts)
            _require_within(root, target, info.filename)
            mode = (info.external_attr >> 16) & 0o777
            is_symlink = ((info.external_attr >> 16) & 0o170000) == 0o120000
            if is_symlink:
                link_target = zf.read(info).decode("utf-8", errors="strict")
                link_path = PurePosixPath(link_target)
                if link_path.is_absolute():
                    raise UnsafeArchiveError(
                        f"Absolute symlink in zip archive: {info.filename} -> {link_target}"
                    )
                _require_within(
                    root,
                    target.parent.joinpath(*link_path.parts),
                    f"{info.filename} -> {link_target}",
                )
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(link_target, target)
                continue
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                raise UnsafeArchiveError(
                    f"Zip archive would write through a symlink: {info.filename}"
                )
            with zf.open(info, "r") as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            if mode:
                os.chmod(target, mode)


def _tool_version_ok(
    binary: Path, flag: str = "--version", env: dict[str, str] | None = None
) -> bool:
    try:
        res = subprocess.run(
            [str(binary), flag],
            capture_output=True,
            text=True,
            check=False,
            env=_merged_env(env),
        )
    except (subprocess.SubprocessError, OSError):
        return False
    return res.returncode == 0


def _install_opengrep(cfg: dict[str, Any], cache_dir: Path) -> tuple[Path, dict[str, str]]:
    platform_key = _dataflow_archive_key()
    archive_cfg = cfg.get("archives", {}).get(platform_key)
    if not archive_cfg:
        raise RuntimeError(f"toolchain.toml has no pinned opengrep asset for {platform_key}")

    install_dir = _opengrep_install_dir(cfg, cache_dir)
    bin_path = _opengrep_bin_path(cfg, cache_dir)
    dataflow_dir = get_dataflow_tools_dir(cache_dir)
    dataflow_dir.mkdir(parents=True, exist_ok=True)

    temp_dir = Path(tempfile.mkdtemp(prefix=".opengrep.tmp-", dir=dataflow_dir))
    try:
        tmp_bin = temp_dir / cfg.get("filename", "opengrep")
        _download_verified(archive_cfg["url"], archive_cfg["sha256"], tmp_bin)
        os.chmod(tmp_bin, 0o755)
        if not _tool_version_ok(tmp_bin, "--version"):
            raise RuntimeError("Downloaded opengrep binary failed --version check")
        marker = {
            "tool": "opengrep",
            "version": cfg["version"],
            "sha256": archive_cfg["sha256"],
            "url": archive_cfg["url"],
            "installed_at": datetime.now(timezone.utc).isoformat(),
        }
        (temp_dir / _DATAFLOW_TOOL_MARKER).write_text(
            json.dumps(marker, indent=2) + "\n", encoding="utf-8"
        )
        if install_dir.exists() or install_dir.is_symlink():
            _remove_path(install_dir)
        temp_dir.rename(install_dir)
    except BaseException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    return bin_path, archive_cfg


def _install_joern(
    cfg: dict[str, Any],
    cache_dir: Path,
    *,
    fetch_runtime: bool = False,
) -> tuple[Path, dict[str, str]]:
    runtimes, _java_rt, _msgs = _prepare_java_runtime(
        cache_dir, fetch_runtime=fetch_runtime, maven_repo=False
    )
    if not runtimes["java"].available:
        min_v = cfg.get("java_min_version", "17")
        raise RuntimeError(
            f"Joern requires JDK >= {min_v}; host java is missing or too old "
            "(pass --fetch-runtime to download a portable JDK)"
        )

    platform_key = _dataflow_archive_key()
    archive_cfg = cfg.get("archives", {}).get(platform_key)
    if not archive_cfg:
        raise RuntimeError(f"toolchain.toml has no pinned joern archive for {platform_key}")

    dataflow_dir = get_dataflow_tools_dir(cache_dir)
    archives_dir = dataflow_dir / "archives"
    archive_path = archives_dir / archive_cfg["filename"]
    if not (archive_path.is_file() and compute_file_sha256(archive_path) == archive_cfg["sha256"]):
        archive_path.unlink(missing_ok=True)
        _download_verified(archive_cfg["url"], archive_cfg["sha256"], archive_path)

    install_dir = _joern_install_dir(cfg, cache_dir)
    bin_path = _joern_bin_path(cfg, cache_dir)
    temp_dir = Path(tempfile.mkdtemp(prefix=".joern.tmp-", dir=dataflow_dir))
    try:
        _extract_zip_safely(archive_path, temp_dir)
        extracted_bin = temp_dir / cfg.get("executable", "joern-cli/joern")
        if not extracted_bin.is_file():
            raise RuntimeError(
                f"Extracted Joern archive missing expected executable {cfg.get('executable')}"
            )
        for script in extracted_bin.parent.iterdir():
            if script.is_file() and not script.suffix:
                os.chmod(script, 0o755)
        marker = {
            "tool": "joern",
            "version": cfg["version"],
            "sha256": archive_cfg["sha256"],
            "url": archive_cfg["url"],
            "installed_at": datetime.now(timezone.utc).isoformat(),
        }
        (temp_dir / _DATAFLOW_TOOL_MARKER).write_text(
            json.dumps(marker, indent=2) + "\n", encoding="utf-8"
        )
        if install_dir.exists() or install_dir.is_symlink():
            _remove_path(install_dir)
        temp_dir.rename(install_dir)
    except BaseException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    return bin_path, archive_cfg


def _scip_go_install_dir(cfg: dict[str, Any], cache_dir: str | Path | None) -> Path:
    return get_go_tools_dir(cache_dir) / f"scip-go-{cfg['version']}"


def _scip_go_bin_path(cfg: dict[str, Any], cache_dir: str | Path | None) -> Path:
    return _scip_go_install_dir(cfg, cache_dir) / cfg.get("filename", "scip-go")


def _install_scip_go(cfg: dict[str, Any], cache_dir: Path) -> tuple[Path, dict[str, str]]:
    platform_key = _dataflow_archive_key()
    archive_cfg = cfg.get("archives", {}).get(platform_key)
    if not archive_cfg:
        raise RuntimeError(f"toolchain.toml has no pinned scip-go asset for {platform_key}")

    go_dir = get_go_tools_dir(cache_dir)
    archives_dir = go_dir / "archives"
    archive_path = archives_dir / archive_cfg["filename"]
    if not (archive_path.is_file() and compute_file_sha256(archive_path) == archive_cfg["sha256"]):
        archive_path.unlink(missing_ok=True)
        _download_verified(archive_cfg["url"], archive_cfg["sha256"], archive_path)

    install_dir = _scip_go_install_dir(cfg, cache_dir)
    bin_path = _scip_go_bin_path(cfg, cache_dir)
    temp_dir = Path(tempfile.mkdtemp(prefix=".scip-go.tmp-", dir=go_dir))
    try:
        _extract_tar_safely(archive_path, temp_dir)
        extracted_bin = temp_dir / cfg.get("filename", "scip-go")
        if not extracted_bin.is_file():
            raise RuntimeError(
                f"Extracted scip-go archive missing expected executable {cfg.get('filename')}"
            )
        os.chmod(extracted_bin, 0o755)
        if not _tool_version_ok(extracted_bin, "-v"):
            raise RuntimeError("Downloaded scip-go binary failed -v check")
        marker = {
            "tool": "scip-go",
            "version": cfg["version"],
            "sha256": archive_cfg["sha256"],
            "url": archive_cfg["url"],
            "installed_at": datetime.now(timezone.utc).isoformat(),
        }
        (temp_dir / _DATAFLOW_TOOL_MARKER).write_text(
            json.dumps(marker, indent=2) + "\n", encoding="utf-8"
        )
        if install_dir.exists() or install_dir.is_symlink():
            _remove_path(install_dir)
        temp_dir.rename(install_dir)
    except BaseException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    return bin_path, archive_cfg


def resolve_dataflow_engine(
    engine: str,
    cache_dir: str | Path | None = None,
) -> tuple[Path, str, dict[str, str]]:
    """Resolve an installed optional dataflow engine binary, version, and subprocess env."""
    if engine not in OPTIONAL_DATAFLOW_TOOLS:
        raise ValueError(f"Unsupported dataflow engine: {engine!r}")
    c_dir = get_cache_dir(cache_dir)
    manifest = load_toolchain_manifest()
    tool_info = manifest.get("tools", {}).get(engine, {})
    pinned_version = str(tool_info.get("version", ""))

    env: dict[str, str] = {}
    if engine == "joern":
        runtimes, java_runtime, _ = _effective_runtimes(c_dir)
        if not runtimes["java"].available:
            min_v = tool_info.get("java_min_version", "17")
            raise DataflowToolMissingError(
                f"Joern requires JDK >= {min_v}, which is not available. "
                "Run `arch-indexer toolchain ensure --with joern --fetch-runtime`."
            )
        env = dict(java_runtime.env)

    status = check_tool_status(engine, cache_dir=c_dir, env=env or None)
    if not status.installed or status.install_path is None:
        raise DataflowToolMissingError(
            f"Dataflow engine '{engine}' is not installed in cache ({c_dir}). "
            f"Run: arch-indexer toolchain ensure --with {engine}"
        )
    return status.install_path, pinned_version, env


def check_tool_status(
    tool_name: str,
    cache_dir: str | Path | None = None,
    env: dict[str, str] | None = None,
) -> ToolStatus:
    """Inspect installation and verification status of a tool in the local cache."""
    manifest = load_toolchain_manifest()
    tool_info = manifest.get("tools", {}).get(tool_name, {})
    pinned_version = tool_info.get("version", "")
    pkg_or_tag = tool_info.get("package") or tool_info.get("module") or tool_info.get("tag", "")

    if not tool_info:
        return ToolStatus(
            name=tool_name,
            package_or_tag=pkg_or_tag,
            pinned_version=pinned_version,
            installed=False,
            message="Unknown tool",
        )

    if tool_name in ("scip-python", "scip-typescript"):
        node_dir = get_node_tools_dir(cache_dir)
        bin_path = node_dir / "node_modules" / ".bin" / tool_name
        pkg_json = node_dir / "node_modules" / "@sourcegraph" / tool_name / "package.json"
        if bin_path.is_file() or pkg_json.is_file():
            actual_version = ""
            if pkg_json.is_file():
                with (
                    contextlib.suppress(OSError, json.JSONDecodeError),
                    open(pkg_json, encoding="utf-8") as f,
                ):
                    actual_version = json.load(f).get("version", "")
            if not actual_version or actual_version == pinned_version:
                return ToolStatus(
                    name=tool_name,
                    package_or_tag=pkg_or_tag,
                    pinned_version=pinned_version,
                    installed=True,
                    install_path=bin_path if bin_path.exists() else pkg_json.parent,
                    message="Installed",
                )
        return ToolStatus(
            name=tool_name,
            package_or_tag=pkg_or_tag,
            pinned_version=pinned_version,
            installed=False,
            message="Not installed in cache",
        )

    if tool_name == "scip-java":
        launcher = _scip_java_launcher_path(tool_info, cache_dir)
        if launcher.is_file() and _launcher_help_ok(launcher, env=env):
            return ToolStatus(
                name=tool_name,
                package_or_tag=pkg_or_tag,
                pinned_version=pinned_version,
                installed=True,
                install_path=launcher,
                message="Installed and verified (--help)",
            )
        return ToolStatus(
            name=tool_name,
            package_or_tag=pkg_or_tag,
            pinned_version=pinned_version,
            installed=False,
            install_path=launcher if launcher.is_file() else None,
            message="Launcher for pinned version missing or failed --help",
        )

    if tool_name == "scip-go":
        install_dir = _scip_go_install_dir(tool_info, cache_dir)
        bin_path = _scip_go_bin_path(tool_info, cache_dir)
        if bin_path.is_file() and (
            _tool_marker_matches(install_dir, pinned_version)
            or _tool_version_ok(bin_path, "-v", env=env)
        ):
            return ToolStatus(
                name=tool_name,
                package_or_tag=pkg_or_tag,
                pinned_version=pinned_version,
                installed=True,
                install_path=bin_path,
                message="Installed",
            )
        return ToolStatus(
            name=tool_name,
            package_or_tag=pkg_or_tag,
            pinned_version=pinned_version,
            installed=False,
            install_path=bin_path if bin_path.is_file() else None,
            message="Not installed in cache",
        )

    if tool_name == "opengrep":
        install_dir = _opengrep_install_dir(tool_info, cache_dir)
        bin_path = _opengrep_bin_path(tool_info, cache_dir)
        if bin_path.is_file() and (
            _tool_marker_matches(install_dir, pinned_version)
            or _tool_version_ok(bin_path, "--version", env=env)
        ):
            return ToolStatus(
                name=tool_name,
                package_or_tag=pkg_or_tag,
                pinned_version=pinned_version,
                installed=True,
                install_path=bin_path,
                message="Installed",
            )
        return ToolStatus(
            name=tool_name,
            package_or_tag=pkg_or_tag,
            pinned_version=pinned_version,
            installed=False,
            install_path=bin_path if bin_path.is_file() else None,
            message="Not installed in cache (install with `toolchain ensure --with opengrep`)",
        )

    if tool_name == "joern":
        install_dir = _joern_install_dir(tool_info, cache_dir)
        bin_path = _joern_bin_path(tool_info, cache_dir)
        if bin_path.is_file() and (
            _tool_marker_matches(install_dir, pinned_version)
            or _tool_version_ok(bin_path, "--help", env=env)
        ):
            return ToolStatus(
                name=tool_name,
                package_or_tag=pkg_or_tag,
                pinned_version=pinned_version,
                installed=True,
                install_path=bin_path,
                message="Installed",
            )
        return ToolStatus(
            name=tool_name,
            package_or_tag=pkg_or_tag,
            pinned_version=pinned_version,
            installed=False,
            install_path=bin_path if bin_path.is_file() else None,
            message="Not installed in cache (install with `toolchain ensure --with joern`)",
        )

    if tool_name in ("scip-dotnet", "rust-analyzer"):
        install_dir = tool_info.get("install_dir", "")
        cache_bin = (
            get_cache_dir(cache_dir) / "tools" / install_dir / tool_name if install_dir else None
        )
        found = shutil.which(tool_name)
        bin_path = (
            cache_bin if (cache_bin and cache_bin.is_file()) else (Path(found) if found else None)
        )
        installed = bool(
            bin_path and bin_path.is_file() and _tool_version_ok(bin_path, "--version", env=env)
        )
        return ToolStatus(
            name=tool_name,
            package_or_tag=pkg_or_tag,
            pinned_version=pinned_version,
            installed=installed,
            install_path=bin_path if (bin_path and bin_path.is_file()) else None,
            message="Installed"
            if installed
            else f"{tool_name} not available; Tier-2 tree-sitter indexing active",
        )

    return ToolStatus(
        name=tool_name,
        package_or_tag=pkg_or_tag,
        pinned_version=pinned_version,
        installed=False,
        message="Unknown tool",
    )


@dataclass
class ToolchainStatusReport:
    repo_path: Path
    detected_languages: list[str]
    detected_files: dict[str, list[str]]
    runtimes: dict[str, RuntimeStatus]
    tools: dict[str, ToolStatus]
    cache_dir: Path


def get_toolchain_status(
    repo_path: str | Path, cache_dir: str | Path | None = None
) -> ToolchainStatusReport:
    """Generate comprehensive status report for repository and cache toolchain."""
    repo = Path(repo_path).resolve()
    c_dir = get_cache_dir(cache_dir)
    detected_files = detect_repo_files(repo)
    active_langs = _languages_from_files(detected_files)
    runtimes, java_runtime, _portable = _effective_runtimes(c_dir, repo_path=repo)
    java_env = java_runtime.env or None

    tools: dict[str, ToolStatus] = {}
    for tool_name in ("scip-python", "scip-typescript"):
        tools[tool_name] = check_tool_status(tool_name, cache_dir=c_dir)
    tools["scip-java"] = check_tool_status("scip-java", cache_dir=c_dir, env=java_env)
    tools["scip-go"] = check_tool_status("scip-go", cache_dir=c_dir)
    tools["scip-dotnet"] = check_tool_status("scip-dotnet", cache_dir=c_dir)
    tools["rust-analyzer"] = check_tool_status("rust-analyzer", cache_dir=c_dir)
    tools["opengrep"] = check_tool_status("opengrep", cache_dir=c_dir)
    tools["joern"] = check_tool_status("joern", cache_dir=c_dir, env=java_env)

    return ToolchainStatusReport(
        repo_path=repo,
        detected_languages=active_langs,
        detected_files=detected_files,
        runtimes=runtimes,
        tools=tools,
        cache_dir=c_dir,
    )


def format_status_report(report: ToolchainStatusReport) -> str:
    """Format ToolchainStatusReport as readable text output."""
    lines = [
        f"Target Repository: {report.repo_path}",
        f"Cache Directory:   {report.cache_dir}",
        "",
        "Detected Languages:",
    ]
    for lang in report.detected_languages:
        file_count = len(report.detected_files.get(lang, []))
        if lang == "infra":
            lines.append(f"  - {lang:12}: {file_count} files (always active, pure Python scanner)")
        else:
            lines.append(f"  - {lang:12}: {file_count} files")

    lines.append("")
    lines.append("Runtimes:")
    for name in ("python", "node", "java", "mvn", "go", "gradle", "dotnet", "cargo"):
        rt = report.runtimes.get(name)
        if rt:
            ver = rt.version or "not found"
            min_v = f" (min {rt.min_version})" if rt.min_version else ""
            requirement = ""
            if rt.required:
                requirement = f" (repo requires {rt.required})"
            elif rt.pinned_version and name in ("mvn", "gradle"):
                requirement = f" (pinned {rt.pinned_version})"
            if not rt.available:
                status_str = f"MISSING / INCOMPATIBLE ({rt.message})"
            elif rt.message and rt.message != "OK":
                status_str = f"OK ({rt.message})"
            else:
                status_str = "OK"
            lines.append(f"  - {name:8}: {ver}{min_v}{requirement} -> {status_str}")

    lines.append("")
    lines.append("Tier 1 Indexer Tools (External Cache):")
    for tool_name, status in report.tools.items():
        if tool_name in OPTIONAL_DATAFLOW_TOOLS:
            continue
        state_str = "INSTALLED" if status.installed else "MISSING"
        if not status.installed and tool_name in ("scip-dotnet", "rust-analyzer"):
            state_str = "MISSING (Tier-2 tree-sitter fallback)"
        path_str = f" ({status.install_path})" if status.installed and status.install_path else ""
        lines.append(f"  - {tool_name:16} (pinned {status.pinned_version}): {state_str}{path_str}")

    optional_tools = [
        (name, report.tools[name]) for name in ("opengrep", "joern") if name in report.tools
    ]
    if optional_tools:
        lines.append("")
        lines.append("Optional Dataflow Engines (install via `toolchain ensure --with <engine>`):")
        for tool_name, status in optional_tools:
            state_str = "INSTALLED" if status.installed else "NOT INSTALLED"
            path_str = (
                f" ({status.install_path})" if status.installed and status.install_path else ""
            )
            lines.append(
                f"  - {tool_name:16} (pinned {status.pinned_version}): {state_str}{path_str}"
            )

    return "\n".join(lines)


def ensure_toolchain(
    repo_path: str | Path | None = None,
    cache_dir: str | Path | None = None,
    fetch_runtime: bool = False,
    with_tools: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Ensure pinned Tier 1 indexers for detected languages are installed into cache.

    - Detects languages for repo_path (when provided)
    - Installs only missing tools into <cache>/tools/
    - Node tools (scip-python, scip-typescript) installed via npm into <cache>/tools/node
    - Java tool (scip-java) bootstrapped with coursier into <cache>/tools/java
    - With ``with_tools`` (``opengrep`` / ``joern``), installs requested optional
      dataflow engines into <cache>/tools/dataflow/ with SHA-256 verification.
    - With fetch_runtime, downloads a pinned portable JDK into <cache>/runtimes/ for
      Java repos whose host java is missing or unusable, plus Maven when the repo
      has a pom.xml and host mvn is missing, and Gradle when the repo has Gradle
      build files without a root ``./gradlew`` and host gradle is missing; a
      runtime that is already downloaded and verified is reused without the flag,
      and the summary names each portable runtime used. The scip-java subprocess
      then uses it via JAVA_HOME/PATH for that subprocess only.
    - Updates <cache>/tools/manifest.lock.json; a runtime download failure exits
      non-zero only after the independent Node tools are installed and recorded
    """
    manifest = load_toolchain_manifest()
    tools_cfg = manifest["tools"]
    java_min = manifest["runtimes"]["java_min_version"]

    requested_optional: list[str] = []
    for name in with_tools or ():
        if name not in OPTIONAL_DATAFLOW_TOOLS:
            raise ValueError(
                f"Unknown optional tool {name!r}; expected one of: "
                + ", ".join(sorted(OPTIONAL_DATAFLOW_TOOLS))
            )
        if name not in requested_optional:
            requested_optional.append(name)

    if repo_path is None and not requested_optional:
        raise ValueError("repo_path is required unless with_tools is specified")

    c_dir = get_cache_dir(cache_dir)
    if repo_path is not None:
        repo: Path | None = Path(repo_path).resolve()
        detected_files = detect_repo_files(repo)
        active_langs = _languages_from_files(detected_files)
        maven_repo = any(os.path.basename(path) == "pom.xml" for path in detected_files["java"])
        gradle_repo = any(
            os.path.basename(path) in GRADLE_BUILD_FILES for path in detected_files["java"]
        )
    else:
        repo = None
        detected_files = {
            "python": [],
            "typescript": [],
            "java": [],
            "go": [],
            "rust": [],
            "csharp": [],
            "infra": [],
        }
        active_langs = []
        maven_repo = False
        gradle_repo = False
    warnings: list[str] = []
    lock_data = get_installed_manifest_lock(c_dir)
    if "tools" not in lock_data:
        lock_data["tools"] = {}

    installed_now: list[str] = []
    skipped_existing: list[str] = []
    lock_dirty = False

    # 1-2. Node tools -> scip-python, scip-typescript (one npm install keeps both)
    node_installs: list[tuple[str, dict[str, Any]]] = []
    for lang, tool_name in (("python", "scip-python"), ("typescript", "scip-typescript")):
        if lang not in active_langs:
            continue
        cfg = tools_cfg[tool_name]
        status = check_tool_status(tool_name, cache_dir=c_dir)
        if status.installed:
            skipped_existing.append(tool_name)
            if status.install_path is not None and _refresh_skipped_tool_lock(
                lock_data, tool_name, cfg, status.install_path
            ):
                lock_dirty = True
            continue
        node_installs.append((tool_name, cfg))

    if node_installs:
        npm_cmd = shutil.which("npm")
        if not npm_cmd or not shutil.which("node"):
            names = ", ".join(tool_name for tool_name, _ in node_installs)
            warnings.append(
                f"npm or node not found; {names} will not be installed and Tier 1 "
                "Python/TypeScript indexing will fall back to Tier 2 tree-sitter."
            )
        else:
            node_dir = get_node_tools_dir(c_dir)
            node_dir.mkdir(parents=True, exist_ok=True)
            targets = [f"{cfg['package']}@{cfg['version']}" for _, cfg in node_installs]
            res = subprocess.run(
                [npm_cmd, "install", "--prefix", str(node_dir), *targets],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(
                    f"Failed to install {', '.join(targets)}: {res.stderr or res.stdout}"
                )

            for tool_name, cfg in node_installs:
                bin_path = node_dir / "node_modules" / ".bin" / tool_name
                lock_data["tools"][tool_name] = {
                    **_lock_tool_entry(cfg, bin_path),
                    "installed_at": datetime.now(timezone.utc).isoformat(),
                }
                lock_dirty = True
                installed_now.append(tool_name)

    if lock_dirty:
        save_manifest_lock(lock_data, cache_dir=c_dir)
        lock_dirty = False

    # 3. Java -> scip-java (portable runtime fetched only after the Node tools)
    runtime_messages: list[str] = []
    if "java" in active_langs:
        runtimes, java_runtime, runtime_messages = _prepare_java_runtime(
            c_dir,
            fetch_runtime=fetch_runtime,
            maven_repo=maven_repo,
            gradle_repo=gradle_repo,
            repo_path=repo,
        )
        # ensure_portable_runtimes records its installs in the lock after we read it;
        # merge those entries so the final save does not drop them.
        runtime_lock = get_installed_manifest_lock(c_dir).get("runtimes")
        if runtime_lock:
            lock_data["runtimes"] = runtime_lock
        if not runtimes["java"].available:
            warnings.append(
                f"Host java >= {java_min} is absent; scip-java will not be installed and Java "
                "indexing will fall back to Tier 2 tree-sitter."
            )
        else:
            if (maven_repo or not gradle_repo) and not runtimes["mvn"].available:
                warnings.append(
                    f"Maven runtime unavailable ({runtimes['mvn'].message}); scip-java Maven "
                    "builds will fall back to Tier 2 tree-sitter."
                )
            gradle_rt = runtimes.get("gradle")
            if (
                gradle_repo
                and not _has_root_gradlew(repo)
                and (gradle_rt is None or not gradle_rt.available)
            ):
                detail = gradle_rt.message if gradle_rt else "gradle executable not found in PATH"
                warnings.append(
                    f"Gradle runtime unavailable ({detail}); scip-java Gradle builds without a "
                    "wrapper will fall back to Tier 2 tree-sitter."
                )
            scip_java_cfg = tools_cfg["scip-java"]
            runtime_env = java_runtime.env or None
            status = check_tool_status("scip-java", cache_dir=c_dir, env=runtime_env)
            if status.installed:
                skipped_existing.append("scip-java")
                if status.install_path is not None and _refresh_skipped_tool_lock(
                    lock_data, "scip-java", scip_java_cfg, status.install_path
                ):
                    lock_dirty = True
            else:
                launcher = _install_scip_java(
                    tools_cfg,
                    c_dir,
                    java_cmd=java_runtime.java_cmd,
                    env=runtime_env,
                )
                lock_data["tools"]["scip-java"] = {
                    **_lock_tool_entry(scip_java_cfg, launcher),
                    "installed_at": datetime.now(timezone.utc).isoformat(),
                }
                lock_dirty = True
                installed_now.append("scip-java")

    if lock_dirty:
        save_manifest_lock(lock_data, cache_dir=c_dir)
        lock_dirty = False

    # 3b. Go -> scip-go
    if "go" in active_langs and "scip-go" in tools_cfg:
        go_min = manifest["runtimes"].get("go_min_version", "1.21")
        go_rt = check_host_runtimes(repo).get("go")
        if go_rt is not None and not go_rt.available:
            warnings.append(
                f"Host go >= {go_min} is absent; scip-go will not be installed and Go "
                "indexing will fall back to Tier 2 tree-sitter."
            )
        else:
            scip_go_cfg = tools_cfg["scip-go"]
            status = check_tool_status("scip-go", cache_dir=c_dir)
            if status.installed:
                skipped_existing.append("scip-go")
                if status.install_path is not None and _refresh_skipped_tool_lock(
                    lock_data, "scip-go", scip_go_cfg, status.install_path
                ):
                    lock_dirty = True
            else:
                go_bin, archive_cfg = _install_scip_go(scip_go_cfg, c_dir)
                lock_data["tools"]["scip-go"] = {
                    **_lock_tool_entry(scip_go_cfg, go_bin),
                    "sha256": archive_cfg["sha256"],
                    "url": archive_cfg["url"],
                    "installed_at": datetime.now(timezone.utc).isoformat(),
                }
                lock_dirty = True
                installed_now.append("scip-go")

    if lock_dirty:
        save_manifest_lock(lock_data, cache_dir=c_dir)
        lock_dirty = False

    # 4. Optional dataflow tools (only when explicitly requested via --with)
    for opt_name in requested_optional:
        opt_cfg = tools_cfg[opt_name]
        opt_env: dict[str, str] | None = None
        if opt_name == "joern":
            _, joern_java_rt, joern_msgs = _prepare_java_runtime(
                c_dir, fetch_runtime=fetch_runtime, maven_repo=False
            )
            runtime_messages.extend(m for m in joern_msgs if m not in runtime_messages)
            runtime_lock = get_installed_manifest_lock(c_dir).get("runtimes")
            if runtime_lock:
                lock_data["runtimes"] = runtime_lock
            opt_env = joern_java_rt.env or None

        status = check_tool_status(opt_name, cache_dir=c_dir, env=opt_env)
        if status.installed:
            skipped_existing.append(opt_name)
            if status.install_path is not None and _refresh_skipped_tool_lock(
                lock_data, opt_name, opt_cfg, status.install_path
            ):
                lock_dirty = True
            continue

        if opt_name == "opengrep":
            opt_path, archive_cfg = _install_opengrep(opt_cfg, c_dir)
        else:
            opt_path, archive_cfg = _install_joern(opt_cfg, c_dir, fetch_runtime=fetch_runtime)
            runtime_lock = get_installed_manifest_lock(c_dir).get("runtimes")
            if runtime_lock:
                lock_data["runtimes"] = runtime_lock

        lock_data["tools"][opt_name] = {
            **_lock_tool_entry(opt_cfg, opt_path),
            "sha256": archive_cfg["sha256"],
            "url": archive_cfg["url"],
            "installed_at": datetime.now(timezone.utc).isoformat(),
        }
        lock_dirty = True
        installed_now.append(opt_name)

    if lock_dirty:
        save_manifest_lock(lock_data, cache_dir=c_dir)

    return {
        "active_languages": active_langs,
        "installed": installed_now,
        "skipped": skipped_existing,
        "warnings": warnings,
        "runtimes": runtime_messages,
        "cache_dir": str(c_dir),
    }


def _maven_launcher(
    repo: Path, cache_dir: Path, fetch_runtime: bool
) -> tuple[list[str], dict[str, str]]:
    """The repo's resolved Maven command and subprocess env (host or portable)."""
    runtimes, runtime, _messages = _prepare_java_runtime(
        cache_dir, fetch_runtime=fetch_runtime, maven_repo=True, repo_path=repo
    )
    if not runtimes["java"].available:
        raise RuntimeError(f"Java runtime unavailable: {runtimes['java'].message}")
    if not runtimes["mvn"].available:
        raise RuntimeError(f"Maven runtime unavailable: {runtimes['mvn'].message}")
    env = dict(os.environ)
    env.update(runtime.env)
    return [runtime.mvn_cmd or "mvn"], env


def _gradle_launcher(
    repo: Path, cache_dir: Path, fetch_runtime: bool
) -> tuple[list[str], dict[str, str]]:
    """The repo's resolved Gradle command (wrapper, host, or portable) and env."""
    runtimes, runtime, _messages = _prepare_java_runtime(
        cache_dir, fetch_runtime=fetch_runtime, maven_repo=False, gradle_repo=True, repo_path=repo
    )
    if not runtimes["java"].available:
        raise RuntimeError(f"Java runtime unavailable: {runtimes['java'].message}")
    env = dict(os.environ)
    env.update(runtime.env)
    gradlew = repo / "gradlew"
    if gradlew.is_file():
        cmd = [str(gradlew)] if os.access(gradlew, os.X_OK) else ["sh", str(gradlew)]
        return cmd, env
    gradle_rt = runtimes.get("gradle")
    if gradle_rt is None or not gradle_rt.available:
        detail = gradle_rt.message if gradle_rt else "gradle executable not found in PATH"
        raise RuntimeError(f"Gradle runtime unavailable: {detail}")
    return [runtime.gradle_cmd or "gradle"], env


def _prime_maven_roots(
    maven_roots: list[Path],
    cache_dir: Path,
    *,
    fetch_runtime: bool,
    maven_args: list[str] | None,
    timeout_sec: int,
) -> dict[str, Any]:
    """Prime one or more discovered Maven roots in order, stopping on first failure."""
    root_results: list[dict[str, Any]] = []
    outputs: list[str] = []
    first_failure: int | None = None
    last_argv: list[str] = []
    for root in maven_roots:
        mvn_cmd, env = _maven_launcher(root, cache_dir, fetch_runtime)
        argv = [*mvn_cmd, "-B", "-DskipTests", "clean", "install", *(maven_args or [])]
        last_argv = argv
        proc = subprocess.run(
            argv,
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        outputs.append(out)
        root_results.append(
            {
                "root": str(root),
                "argv": argv,
                "returncode": proc.returncode,
                "output": out,
            }
        )
        if proc.returncode != 0:
            first_failure = proc.returncode
            break
    result: dict[str, Any] = {
        "build_tool": "maven",
        "argv": last_argv,
        "returncode": first_failure if first_failure is not None else 0,
        "output": "\n".join(outputs) if len(outputs) > 1 else (outputs[0] if outputs else ""),
    }
    if len(maven_roots) > 1:
        result["roots"] = root_results
    return result


def prime_toolchain(
    repo_path: str | Path,
    cache_dir: str | Path | None = None,
    fetch_runtime: bool = False,
    maven_args: list[str] | None = None,
    timeout_sec: int = 3600,
    gradle_args: list[str] | None = None,
) -> dict[str, Any]:
    """Prime the local Maven or Gradle cache so a later ``index --offline`` can build.

    For Maven, discovers top-level or 1-level-nested Maven roots and runs the
    resolved Maven online with ``-B -DskipTests clean install``.
    For Gradle, runs ``./gradlew`` or the resolved Gradle online with
    ``--no-daemon classes testClasses``.
    """
    repo = Path(repo_path).resolve()
    c_dir = get_cache_dir(cache_dir)
    if (repo / "pom.xml").is_file():
        return _prime_maven_roots(
            [repo],
            c_dir,
            fetch_runtime=fetch_runtime,
            maven_args=maven_args,
            timeout_sec=timeout_sec,
        )
    if any((repo / name).is_file() for name in GRADLE_BUILD_FILES):
        gradle_cmd, env = _gradle_launcher(repo, c_dir, fetch_runtime)
        argv = [*gradle_cmd, "--no-daemon", "classes", "testClasses", *(gradle_args or [])]
        proc = subprocess.run(
            argv,
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return {
            "build_tool": "gradle",
            "argv": argv,
            "returncode": proc.returncode,
            "output": (proc.stdout or "") + (proc.stderr or ""),
        }
    maven_roots = discover_maven_roots(repo)
    if maven_roots:
        return _prime_maven_roots(
            maven_roots,
            c_dir,
            fetch_runtime=fetch_runtime,
            maven_args=maven_args,
            timeout_sec=timeout_sec,
        )
    raise ValueError(f"No pom.xml or Gradle build file at the root of {repo}; nothing to prime")
