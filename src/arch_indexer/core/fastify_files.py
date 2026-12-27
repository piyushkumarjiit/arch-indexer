"""Which file of the project a load gives, for the Fastify rules: a doubt counts as unreadable."""

from __future__ import annotations

import json
import os
import posixpath
import re
from collections.abc import Callable
from functools import cached_property
from pathlib import Path

from arch_indexer.core.tsconfig import TsConfigResolver

_SCRIPTS = ("js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx", "node")
_PACKAGE = re.compile(r"(?:node:)?(?:@[\w.-]+/)?[\w.-]+", re.ASCII)
# A query, a hash, a coded character, an escape, or an address: not the plain name of a file.
_ODD = re.compile(r"[?#%\\]|^/|^(?!node:)\w+:")
# Packages that load files of the project by themselves, or change what a path means.
_LOADER = re.compile(
    r"requir|\b(?:import|include|rewire|proxyquire|jiti|mock|alias|module-path)\b"
    r"|^(?:node:)?(?:vm|module|repl|process|inspector)(?:/|$)"
)
# What a file that is no script needs before it could reach another file when Node runs it.
_CODE = re.compile(
    rb"(?<!@)\bimport\b|\b(?:require|module|process|(?<!:)(?<!:)global\w*|eval|arguments)\b"
)
_LINKED = re.compile(r"(?:file|link|portal|workspace):|\.{0,2}/")


class ProjectFiles:
    def __init__(
        self,
        root: Path,
        known: set[str],
        resolve: Callable[[str, str], tuple[bool, str, str]],
    ) -> None:
        self.root, self.known, self.resolve = root.resolve(), known, resolve
        self.configs: dict[str, TsConfigResolver] = {}

    @cached_property
    def own(self) -> set[str]:
        """Packages that are, or may be, a folder of the project."""
        found: set[str] = set()
        for at, folders, files in os.walk(self.root):
            folders[:] = [d for d in folders if d not in {"node_modules", ".git"}]
            if "package.json" not in files:
                continue
            try:
                data = json.loads((Path(at) / "package.json").read_bytes())
                found.add(str(data.get("name")))
                for needs in (v for v in data.values() if isinstance(v, dict)):
                    found |= {k for k, to in needs.items() if _LINKED.match(str(to))}
            except (OSError, ValueError, AttributeError):
                continue
        return found

    def config(self, folder: str) -> TsConfigResolver:
        """The path names of the nearest ``tsconfig.json``."""
        if folder not in self.configs:
            here = self.root / folder
            if folder and not (
                here.is_dir() and any(p.is_file() for p in here.glob("tsconfig*.json"))
            ):
                self.configs[folder] = self.config(posixpath.dirname(folder))
            else:
                self.configs[folder] = TsConfigResolver.from_unit_dir(here, self.root)
        return self.configs[folder]

    def __call__(self, spec: str, rel: str) -> str | None:
        """The file that ``rel`` loads as ``spec``; empty for a package or data, none if unsure."""
        here = posixpath.dirname(rel)
        if not spec or _ODD.search(spec):
            return None
        ok, file, _ = self.resolve(spec, here)
        cfg = None
        if spec[0] != ".":
            cfg = self.config(here)
            mapped, to, _ = cfg.resolve(spec, self.known)
            if ok and (not mapped or to != file):
                return None
            ok, file = ok or mapped, file if ok else to
        if ok:
            return file if self.alone(file, spec) else None
        if spec[0] == ".":
            return "" if self.is_data(posixpath.normpath(f"{here}/{spec}".lstrip("/"))) else None
        if cfg is not None and self._ts_configured(spec, cfg):
            return None
        name = "/".join(spec.split("/")[: 2 if spec[0] == "@" else 1])
        sure = (
            _PACKAGE.fullmatch(name)
            and name not in self.own
            and not _LOADER.search(name)
            and ".." not in spec.split("/")
        )
        return "" if sure else None

    def _ts_configured(self, spec: str, cfg: TsConfigResolver) -> bool:
        if spec in cfg._exact_paths or any(
            spec.startswith(pre)
            and (not suf or spec.endswith(suf))
            and len(spec) >= len(pre) + len(suf)
            for pre, suf, _, _ in cfg._wildcard_paths
        ):
            return True
        if not cfg._base_url_dirs:
            return False
        probes = [spec, *(f"{spec}.{end}" for end in (*_SCRIPTS, "json", "d.ts"))]
        if spec.rpartition(".")[2] in ("js", "jsx", "mjs", "cjs"):
            stem = spec.rsplit(".", 1)[0]
            probes.extend(f"{stem}.{end}" for end in ("ts", "tsx", "mts", "cts"))
        return any(os.path.lexists(base / p) for base in cfg._base_url_dirs for p in probes)

    def real(self, file: str) -> bool:
        """Whether no link leads to the file: it would have a second name."""
        return (self.root / file).resolve() == self.root / file

    def alone(self, file: str, spec: str) -> bool:
        """Whether no other file could be meant, such as ``x.js`` next to ``x.ts``."""
        base = re.sub(r"\.\w+$", "", file)
        bases = [base, f"{base}/index"]
        by_folder = posixpath.basename(base) == "index"
        if by_folder and (folder := posixpath.dirname(file)):
            bases = [base, folder]
        others = [f"{b}.{end}" for b in bases for end in (*_SCRIPTS, "json")]
        if by_folder and not re.search(r"(?:^|/)index(?:\.\w+)?$", spec):
            others.append(posixpath.join(posixpath.dirname(file), "package.json"))
        elif not by_folder:
            others.append(f"{base}/package.json")
        return (
            self.real(file)
            and not (self.root / bases[0]).is_file()  # Node loads the exact name first
            and not any(o != file and os.path.lexists(self.root / o) for o in others)
        )

    def is_data(self, file: str) -> bool:
        if not (self.root / file).is_file() or not self.real(file):
            return False
        if file.endswith((".json", ".d.ts")):
            return True
        if file.rpartition(".")[2] in _SCRIPTS:
            return False
        try:
            return not _CODE.search((self.root / file).read_bytes())
        except OSError:
            return False
