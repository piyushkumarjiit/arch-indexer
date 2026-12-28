"""Deterministic manifest and file content hashing for incremental unit planning."""

from __future__ import annotations

import fnmatch
import hashlib
import re
from importlib import resources
from pathlib import Path
from typing import Any

from arch_indexer import __version__
from arch_indexer.plugins.base import IndexUnit

_TS_EXACT_MANIFESTS = frozenset(
    {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "bun.lock",
        "npm-shrinkwrap.json",
    }
)
_PY_EXACT_MANIFESTS = frozenset({"pyproject.toml", "setup.cfg"})
_GO_EXACT_MANIFESTS = frozenset({"go.mod", "go.sum", "go.work"})
_RUST_EXACT_MANIFESTS = frozenset({"Cargo.toml", "Cargo.lock"})
_CSHARP_GLOBAL_USING_RE = re.compile(rb"(?m)^[ \t\xef\xbb\xbf]*global[ \t]+using\b[^;\r\n]*;")
_JAVA_MANIFEST_RELPATHS = (
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "gradle/libs.versions.toml",
    "gradle/wrapper/gradle-wrapper.properties",
)


def _toolchain_pins_sha256() -> str:
    """Hash the packaged toolchain.toml pins."""
    manifest = resources.files("arch_indexer").joinpath("toolchain.toml")
    return hashlib.sha256(manifest.read_bytes()).hexdigest()


def _relative_posix(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _ancestor_dirs(unit: IndexUnit) -> list[Path]:
    """Return every directory from unit files/metadata up to unit.root_dir (inclusive)."""
    root = unit.root_dir.resolve()
    dirs: set[Path] = {root}
    seeds: list[Path] = [f.resolve().parent for f in unit.files]
    for meta_key in ("pom", "gradle", "tsconfig", "go_mod"):
        rel = unit.metadata.get(meta_key)
        if rel:
            seeds.append((root / rel).resolve().parent)
    gradle_root = unit.metadata.get("gradle_root")
    if gradle_root:
        seeds.append((root if gradle_root == "." else root / gradle_root).resolve())

    for start in seeds:
        current = start
        while current.is_relative_to(root):
            if current in dirs:
                break
            dirs.add(current)
            if current == root:
                break
            current = current.parent
    return sorted(dirs)


def _collect_manifest_files(language: str, unit: IndexUnit) -> list[Path]:
    """Discover build/manifest input files for a unit in deterministic path order."""
    root = unit.root_dir.resolve()
    found: set[Path] = set()

    if language == "infra":
        for f in unit.files:
            resolved = f.resolve()
            if resolved.is_file():
                found.add(resolved)
        return sorted(found, key=lambda p: _relative_posix(p, root))

    dirs = _ancestor_dirs(unit)
    if language == "java":
        for meta_key in ("pom", "gradle"):
            rel = unit.metadata.get(meta_key)
            if rel:
                manifest_path = (root / rel).resolve()
                if manifest_path.is_file():
                    found.add(manifest_path)
        for directory in dirs:
            for rel_manifest in _JAVA_MANIFEST_RELPATHS:
                candidate = directory / rel_manifest
                if candidate.is_file():
                    found.add(candidate.resolve())
    elif language == "typescript":
        tsconfig_rel = unit.metadata.get("tsconfig")
        if tsconfig_rel:
            ts_path = (root / tsconfig_rel).resolve()
            if ts_path.is_file():
                found.add(ts_path)
        for directory in dirs:
            try:
                entries = list(directory.iterdir())
            except OSError:
                continue
            for entry in entries:
                if not entry.is_file():
                    continue
                name = entry.name
                if name in _TS_EXACT_MANIFESTS or fnmatch.fnmatch(name, "tsconfig*.json"):
                    found.add(entry.resolve())
    elif language == "python":
        for directory in dirs:
            try:
                entries = list(directory.iterdir())
            except OSError:
                continue
            for entry in entries:
                if not entry.is_file():
                    continue
                name = entry.name
                if name in _PY_EXACT_MANIFESTS or fnmatch.fnmatch(name, "requirements*.txt"):
                    found.add(entry.resolve())
    elif language == "go":
        go_mod_rel = unit.metadata.get("go_mod")
        if go_mod_rel:
            go_mod_path = (root / go_mod_rel).resolve()
            if go_mod_path.is_file():
                found.add(go_mod_path)
        for directory in dirs:
            for name in _GO_EXACT_MANIFESTS:
                candidate = directory / name
                if candidate.is_file():
                    found.add(candidate.resolve())
    elif language == "rust":
        cargo_toml_rel = unit.metadata.get("cargo_toml")
        if cargo_toml_rel:
            cargo_path = (root / cargo_toml_rel).resolve()
            if cargo_path.is_file():
                found.add(cargo_path)
        for directory in dirs:
            for name in _RUST_EXACT_MANIFESTS:
                candidate = directory / name
                if candidate.is_file():
                    found.add(candidate.resolve())
    elif language == "csharp":
        for meta_key in ("csproj", "sln"):
            rel = unit.metadata.get(meta_key)
            if rel:
                manifest_path = (root / rel).resolve()
                if manifest_path.is_file():
                    found.add(manifest_path)
        for directory in dirs:
            try:
                entries = list(directory.iterdir())
            except OSError:
                continue
            for entry in entries:
                if not entry.is_file():
                    continue
                if entry.name in (
                    "Directory.Packages.props",
                    "Directory.Build.props",
                    "packages.config",
                    "global.json",
                ) or entry.suffix.lower() in (".csproj", ".sln"):
                    found.add(entry.resolve())

    return sorted(found, key=lambda p: _relative_posix(p, root))


def _csharp_global_usings(unit: IndexUnit) -> list[bytes]:
    """Return the distinct ``global using`` lines of a unit; each one applies to every file."""
    found: set[bytes] = set()
    for file_path in unit.files:
        try:
            content = file_path.read_bytes()
        except OSError:
            continue
        for match in _CSHARP_GLOBAL_USING_RE.finditer(content):
            found.add(b" ".join(match.group(0).lstrip(b"\xef\xbb\xbf").split()))
    return sorted(found)


def manifest_sha256(plugin: Any, unit: IndexUnit) -> str:
    """Hash a unit's build inputs, toolchain pins, and arch-indexer version."""
    language = getattr(plugin, "name", None) or unit.language
    root = unit.root_dir.resolve()
    hasher = hashlib.sha256()
    hasher.update(f"version:{__version__}\n".encode())
    hasher.update(f"toolchain:{_toolchain_pins_sha256()}\n".encode())
    hasher.update(f"language:{language}\n".encode())

    for manifest_path in _collect_manifest_files(language, unit):
        rel_path = _relative_posix(manifest_path, root)
        try:
            content = manifest_path.read_bytes()
        except OSError:
            continue
        file_digest = hashlib.sha256(content).hexdigest()
        hasher.update(f"{rel_path}:{file_digest}\n".encode())

    if language == "csharp":
        for line in _csharp_global_usings(unit):
            hasher.update(b"global_using:" + line + b"\n")

    return hasher.hexdigest()


def unit_file_hashes(unit: IndexUnit) -> dict[str, str]:
    """Return sorted mapping of repo-relative POSIX path -> SHA-256 hex digest."""
    root = unit.root_dir.resolve()
    hashes: dict[str, str] = {}
    for file_path in unit.files:
        try:
            rel_path = file_path.resolve().relative_to(root).as_posix()
        except ValueError:
            rel_path = str(file_path)
        try:
            content = file_path.read_bytes()
        except OSError:
            continue
        hashes[rel_path] = hashlib.sha256(content).hexdigest()
    return dict(sorted(hashes.items()))


def files_sha256_from_map(file_hashes: dict[str, str]) -> str:
    """Hash precomputed ``path -> sha256`` pairs in sorted path order."""
    hasher = hashlib.sha256()
    for rel_path in sorted(file_hashes):
        hasher.update(f"{rel_path}:{file_hashes[rel_path]}\n".encode())
    return hasher.hexdigest()


def files_sha256(unit: IndexUnit) -> str:
    """Hash sorted ``path:sha256`` pairs for all files in a unit."""
    return files_sha256_from_map(unit_file_hashes(unit))
