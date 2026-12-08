# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tier-2 TypeScript tsconfig*.json (JSONC) baseUrl/paths/extends/references resolver."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_TS_EXTENSIONS = (".tsx", ".ts", ".jsx", ".js", ".mjs", ".cjs")
_PROBE_EXTENSIONS = (
    "",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    "/index.ts",
    "/index.tsx",
    "/index.js",
    "/index.jsx",
)
_ESM_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs")


def strip_jsonc(text: str) -> str:
    """Strip ``//`` and ``/* ... */`` comments and trailing commas from JSONC text."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            if text[i + 1] == "/":
                i += 2
                while i < n and text[i] not in "\n\r":
                    i += 1
                continue
            if text[i + 1] == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i += 2 if i + 1 < n else 1
                continue
        if ch == ",":
            # Look ahead past whitespace and any comments for ']' or '}'.
            k = i + 1
            while k < n:
                if text[k] in " \t\n\r":
                    k += 1
                elif text[k : k + 2] == "//":
                    k += 2
                    while k < n and text[k] not in "\n\r":
                        k += 1
                elif text[k : k + 2] == "/*":
                    k += 2
                    while k + 1 < n and text[k : k + 2] != "*/":
                        k += 1
                    k += 2 if k + 1 < n else 1
                else:
                    break
            if k < n and text[k] in "]}":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _module_name(rel_path: str) -> str:
    mod_path = rel_path
    for ext in _TS_EXTENSIONS:
        if mod_path.endswith(ext):
            mod_path = mod_path[: -len(ext)]
            break
    return (mod_path[:-6] if mod_path.endswith("/index") else mod_path).replace("/", ".")


def _read_jsonc(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(strip_jsonc(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _resolve_config_target(from_dir: Path, spec: str, *, allow_dir: bool) -> Path | None:
    if not spec:
        return None
    cand = (from_dir / spec).resolve()
    if cand.is_file():
        return cand
    if allow_dir and cand.is_dir() and (cand / "tsconfig.json").is_file():
        return cand / "tsconfig.json"
    if not spec.endswith(".json"):
        cand_json = (from_dir / f"{spec}.json").resolve()
        if cand_json.is_file():
            return cand_json
    return None


def _probe_candidates(rel_base: str, known_files: set[str]) -> str | None:
    if not rel_base or rel_base.startswith(".."):
        return None
    candidates = [rel_base]
    for esm_ext in _ESM_EXTENSIONS:
        if rel_base.endswith(esm_ext):
            stem = rel_base[: -len(esm_ext)]
            candidates.extend([f"{stem}.ts", f"{stem}.tsx"])
            break
    for ext in _PROBE_EXTENSIONS:
        cand = f"{rel_base}{ext}" if ext else rel_base
        if cand not in candidates:
            candidates.append(cand)
    return next((c for c in candidates if c in known_files), None)


@dataclass
class _ResolvedConfig:
    base_url_dir: Path | None = None
    paths: dict[str, tuple[Path, list[str]]] = field(default_factory=dict)


def _load_config_with_extends(
    config_path: Path, *, depth: int = 0, max_depth: int = 5, visited: set[Path] | None = None
) -> tuple[_ResolvedConfig, list[Path]]:
    resolved_path = config_path.resolve()
    seen = visited if visited is not None else set()
    if resolved_path in seen or depth > max_depth:
        return _ResolvedConfig(), []
    seen.add(resolved_path)

    data = _read_jsonc(resolved_path)
    if data is None:
        return _ResolvedConfig(), []

    cfg_dir = resolved_path.parent
    merged = _ResolvedConfig()

    extends_raw = data.get("extends")
    extends_list = (
        [extends_raw]
        if isinstance(extends_raw, str)
        else [e for e in extends_raw if isinstance(e, str)]
        if isinstance(extends_raw, list)
        else []
    )
    for ext_spec in extends_list:
        if ext_spec.startswith(".") or ext_spec.startswith("/") or (cfg_dir / ext_spec).exists():
            parent_path = _resolve_config_target(cfg_dir, ext_spec, allow_dir=False)
            if parent_path is not None:
                parent_cfg, _ = _load_config_with_extends(
                    parent_path, depth=depth + 1, max_depth=max_depth, visited=set(seen)
                )
                if parent_cfg.base_url_dir is not None:
                    merged.base_url_dir = parent_cfg.base_url_dir
                merged.paths.update(parent_cfg.paths)

    opts = data.get("compilerOptions")
    if isinstance(opts, dict):
        raw_base = opts.get("baseUrl")
        own_base = (
            (cfg_dir / raw_base).resolve()
            if isinstance(raw_base, str) and raw_base.strip()
            else None
        )
        if own_base is not None:
            merged.base_url_dir = own_base
        raw_paths = opts.get("paths")
        if isinstance(raw_paths, dict):
            path_base = own_base or cfg_dir
            for pat, targets in raw_paths.items():
                if isinstance(pat, str) and isinstance(targets, list):
                    clean = [t for t in targets if isinstance(t, str) and t]
                    if clean:
                        merged.paths[pat] = (path_base, clean)

    ref_paths: list[Path] = []
    for entry in data.get("references") or []:
        if isinstance(entry, dict) and isinstance(entry.get("path"), str):
            target = _resolve_config_target(cfg_dir, entry["path"], allow_dir=True)
            if target is not None:
                ref_paths.append(target)
    return merged, ref_paths


class TsConfigResolver:
    """Resolve TypeScript ``baseUrl`` and ``paths`` aliases against ``known_files``."""

    def __init__(
        self,
        repo_root: Path,
        base_url_dirs: list[Path],
        paths: dict[str, tuple[Path, list[str]]],
    ) -> None:
        self._repo_root = repo_root.resolve()
        self._base_url_dirs = base_url_dirs
        self._exact_paths: dict[str, tuple[Path, list[str]]] = {}
        wildcards: list[tuple[str, str, Path, list[str]]] = []
        for pat, (base_dir, targets) in paths.items():
            if "*" in pat:
                prefix, suffix = pat.split("*", 1)
                wildcards.append((prefix, suffix, base_dir, targets))
            else:
                self._exact_paths[pat] = (base_dir, targets)
        wildcards.sort(key=lambda item: (-len(item[0]), -len(item[1]), item[0], item[1]))
        self._wildcard_paths = wildcards

    @classmethod
    def from_unit_dir(cls, unit_dir: Path, repo_root: Path) -> TsConfigResolver:
        """Load all ``tsconfig*.json`` in ``unit_dir``, following ``extends`` and ``references``."""
        if not unit_dir.is_dir():
            return cls(repo_root, [], {})
        candidates = sorted(
            unit_dir.glob("tsconfig*.json"),
            key=lambda p: (0 if p.name == "tsconfig.json" else 1, p.name),
        )
        if not candidates:
            return cls(repo_root, [], {})

        ordered: list[_ResolvedConfig] = []
        visited_refs: set[Path] = set()

        def _visit(cfg_path: Path, ref_depth: int) -> None:
            resolved = cfg_path.resolve()
            if resolved in visited_refs or ref_depth > 3:
                return
            visited_refs.add(resolved)
            cfg, refs = _load_config_with_extends(resolved)
            ordered.append(cfg)
            for ref_target in refs:
                _visit(ref_target, ref_depth + 1)

        for cand in candidates:
            _visit(cand, 0)

        merged_paths: dict[str, tuple[Path, list[str]]] = {}
        base_dirs: list[Path] = []
        for cfg in ordered:
            if cfg.base_url_dir is not None and cfg.base_url_dir not in base_dirs:
                base_dirs.append(cfg.base_url_dir)
            for pat, entry in cfg.paths.items():
                merged_paths.setdefault(pat, entry)
        return cls(repo_root, base_dirs, merged_paths)

    def _probe(self, base_dir: Path, rel_target: str, known_files: set[str]) -> str | None:
        try:
            rel = os.path.relpath((base_dir / rel_target).resolve(), self._repo_root).replace(
                "\\", "/"
            )
        except ValueError:
            return None
        return (
            None if (rel == ".." or rel.startswith("../")) else _probe_candidates(rel, known_files)
        )

    def resolve(self, specifier: str, known_files: set[str]) -> tuple[bool, str, str]:
        """Resolve a non-relative TS import specifier against ``known_files``."""
        if not specifier or specifier.startswith("."):
            return False, "", ""

        exact = self._exact_paths.get(specifier)
        if exact is not None:
            base_dir, targets = exact
            for target in targets:
                matched = self._probe(base_dir, target, known_files)
                if matched is not None:
                    return True, matched, _module_name(matched)

        for prefix, suffix, base_dir, targets in self._wildcard_paths:
            if (
                specifier.startswith(prefix)
                and (not suffix or specifier.endswith(suffix))
                and len(specifier) >= len(prefix) + len(suffix)
            ):
                star = specifier[len(prefix) : len(specifier) - len(suffix) if suffix else None]
                for target in targets:
                    matched = self._probe(base_dir, target.replace("*", star), known_files)
                    if matched is not None:
                        return True, matched, _module_name(matched)

        for base_dir in self._base_url_dirs:
            matched = self._probe(base_dir, specifier, known_files)
            if matched is not None:
                return True, matched, _module_name(matched)

        return False, "", ""
