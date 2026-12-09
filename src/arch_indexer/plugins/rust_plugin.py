# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import contextlib
import hashlib
import os
import tomllib
from pathlib import Path, PurePosixPath
from typing import Any

import tree_sitter_rust as tsrust
from tree_sitter import Language, Node, Parser

from arch_indexer.core.config import DEFAULT_CHUNK_FILES
from arch_indexer.core.source_scope import is_test_path
from arch_indexer.core.toolchain import EXCLUDED_DIR_NAMES, get_repo_files
from arch_indexer.facts import extract_facts
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras
from arch_indexer.facts.extract import _rust_unwrap_type, _rust_use_paths
from arch_indexer.plugins.base import (
    FallbackSignal,
    IndexingTier,
    IndexResult,
    IndexUnit,
    LanguagePlugin,
    build_name_table,
    ecosystem_for_language,
    relations_from_inherits_facts,
)

_RUST_LANGUAGE = Language(tsrust.language())
_STD_CRATES = frozenset({"std", "core", "alloc", "proc_macro", "test"})


def _node_text(node: Node | None, source_bytes: bytes) -> str:
    if node is None:
        return ""
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _visibility_for_rust_node(node: Node, source_bytes: bytes) -> str:
    for child in node.children:
        if child.type == "visibility_modifier":
            txt = _node_text(child, source_bytes).strip()
            return "public" if txt == "pub" or txt.startswith("pub(") else "internal"
    return "internal"


def _parse_cargo_manifest(cargo_path: Path) -> tuple[str, list[str]]:
    """Return ``(crate_ident, workspace_members)`` from a ``Cargo.toml``."""
    try:
        data = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    except Exception:
        return "", []
    pkg = data.get("package")
    crate_name = (
        pkg["name"].strip().replace("-", "_")
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str)
        else ""
    )
    ws = data.get("workspace")
    members = (
        [str(m).strip() for m in ws["members"] if isinstance(m, str)]
        if isinstance(ws, dict) and isinstance(ws.get("members"), list)
        else []
    )
    return crate_name, members


def _module_for_rust_file(rel_path: str, unit_dir_rel: str, crate_name: str) -> str:
    """Derive dotted Rust module path for ``rel_path`` inside a crate."""
    p = PurePosixPath(rel_path)
    if unit_dir_rel not in ("", "."):
        with contextlib.suppress(ValueError):
            p = p.relative_to(PurePosixPath(unit_dir_rel))
    parts = list(p.with_suffix("").parts)
    if parts and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1] in ("lib", "main", "mod"):
        parts = parts[:-1]
    base = crate_name or "crate"
    return ".".join([base, *parts]) if parts else base


def _resolve_rust_use(
    path: str, current_module: str, crate_name: str, workspace_crates: dict[str, str]
) -> tuple[str | None, bool]:
    """Resolve a Rust ``use`` path to ``(dotted_target, is_internal)``."""
    segs = [s for s in path.split("::") if s and s != "*"]
    if not segs:
        return None, False
    head, tail = segs[0], segs[1:]
    if head == "crate":
        base = crate_name or "crate"
        return (".".join([base, *tail]) if tail else base), True
    if head == "self":
        return (".".join([current_module, *tail]) if tail else current_module), True
    if head == "super":
        mod = current_module
        idx = 0
        while idx < len(segs) and segs[idx] == "super":
            if "." in mod:
                mod = mod.rsplit(".", 1)[0]
            idx += 1
        rest = segs[idx:]
        return (".".join([mod, *rest]) if rest else mod), True
    if head in workspace_crates:
        base = workspace_crates[head]
        return (".".join([base, *tail]) if tail else base), True
    return ".".join(segs), False


def _rel_to(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


class RustPlugin(LanguagePlugin):
    """Tier-2 Tree-sitter Rust language plugin."""

    def __init__(self) -> None:
        self._parser = Parser(_RUST_LANGUAGE)

    @property
    def name(self) -> str:
        return "rust"

    @property
    def has_tier1_indexer(self) -> bool:
        return False

    def detect(
        self, repo: Path, chunk_files: int = DEFAULT_CHUNK_FILES, *, include_tests: bool = False
    ) -> list[IndexUnit]:
        del chunk_files
        repo_path = repo.resolve()
        files = get_repo_files(repo_path, include_tests=include_tests)
        all_rs = [
            repo_path / f
            for f in files
            if f.endswith(".rs")
            and "target" not in Path(f).parts
            and not any(ex in Path(f).parts for ex in EXCLUDED_DIR_NAMES)
        ]
        if not all_rs:
            return []

        cargo_tomls = [
            repo_path / rel
            for rel in files
            if os.path.basename(rel) == "Cargo.toml"
            and "target" not in Path(rel).parts
            and not any(ex in Path(rel).parts for ex in EXCLUDED_DIR_NAMES)
        ]
        manifests: dict[Path, tuple[str, list[str]]] = {
            ct: _parse_cargo_manifest(ct) for ct in cargo_tomls
        }
        for ct, (_cname, members) in list(manifests.items()):
            for pat in members:
                if not pat or Path(pat).is_absolute():
                    continue
                for match_dir in ct.parent.glob(pat):
                    member_toml = (match_dir / "Cargo.toml").resolve()
                    if (
                        member_toml.is_relative_to(repo_path)
                        and member_toml.is_file()
                        and member_toml not in manifests
                    ):
                        manifests[member_toml] = _parse_cargo_manifest(member_toml)

        pkg_tomls = sorted(
            [ct for ct, (cname, _) in manifests.items() if cname],
            key=lambda p: (-len(p.parts), p.as_posix()),
        )
        ws_crates = {manifests[ct][0]: manifests[ct][0] for ct in pkg_tomls if manifests[ct][0]}
        assigned: set[Path] = set()
        units: list[IndexUnit] = []
        for ct in pkg_tomls:
            crate_dir = ct.parent
            rel_dir = crate_dir.relative_to(repo_path).as_posix()
            unit_key = rel_dir if rel_dir != "." else "root"
            crate_ident = manifests[ct][0]
            unit_files = [f for f in all_rs if f not in assigned and f.is_relative_to(crate_dir)]
            if not unit_files:
                continue
            assigned.update(unit_files)
            meta = {
                "cargo_toml": ct.relative_to(repo_path).as_posix(),
                "unit_dir": rel_dir,
                "crate_name": crate_ident,
                "workspace_crates": ws_crates,
            }
            units.append(
                IndexUnit(
                    unit_id=f"rust:{unit_key}",
                    name=crate_ident,
                    language="rust",
                    root_dir=repo_path,
                    files=sorted(unit_files),
                    metadata=meta,
                )
            )
        remaining = [f for f in all_rs if f not in assigned]
        if remaining:
            meta = {
                "unit_dir": ".",
                "crate_name": "crate",
                "workspace_crates": ws_crates,
                "no_manifest": True,
            }
            units.append(
                IndexUnit(
                    unit_id="rust:root",
                    name="crate",
                    language="rust",
                    root_dir=repo_path,
                    files=sorted(remaining),
                    metadata=meta,
                )
            )
        return sorted(units, key=lambda u: u.unit_id)

    def extract_definitions(
        self, unit: IndexUnit
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        repo_root = unit.root_dir.resolve()
        unit_dir_rel = str(unit.metadata.get("unit_dir") or ".")
        crate_name = str(unit.metadata.get("crate_name") or "crate")
        file_records: list[dict[str, Any]] = []
        symbol_records: list[dict[str, Any]] = []
        for full_path in unit.files:
            rel_path = _rel_to(full_path, repo_root)
            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue
            tree = self._parser.parse(source_bytes)
            module_name = _module_for_rust_file(rel_path, unit_dir_rel, crate_name)
            file_records.append(
                {
                    "path": rel_path,
                    "language": "rust",
                    "sha256": hashlib.sha256(source_bytes).hexdigest(),
                    "line_count": len(source_bytes.splitlines()),
                    "module": module_name,
                    "tier": IndexingTier.TIER2.value,
                    "fallback_reason": "tool_unavailable",
                    "ecosystem": ecosystem_for_language("rust"),
                    "is_test": is_test_path(rel_path),
                }
            )
            self._extract_container_symbols(
                tree.root_node,
                source_bytes,
                rel_path,
                module_name,
                LineColumns(source_bytes),
                symbol_records,
            )
        return file_records, symbol_records

    def _make_symbol(
        self,
        node: Node,
        source_bytes: bytes,
        rel_path: str,
        fqname: str,
        name: str,
        kind: str,
        columns: LineColumns,
    ) -> dict[str, Any]:
        sha = hashlib.sha256(_node_text(node, source_bytes).encode("utf-8")).hexdigest()
        return {
            "fqname": fqname,
            "name": name,
            "kind": kind,
            "file_path": rel_path,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "body_sha256": sha,
            "visibility": _visibility_for_rust_node(node, source_bytes),
            "decorators_json": "[]",
            **definition_extras("rust", node, source_bytes, columns),
        }

    def _extract_container_symbols(
        self,
        container: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        columns: LineColumns,
        out: list[dict[str, Any]],
    ) -> None:
        for child in container.named_children:
            ctype = child.type
            if ctype == "function_item":
                name = _node_text(child.child_by_field_name("name"), source_bytes)
                if name:
                    fq = f"{module_name}.{name}"
                    out.append(
                        self._make_symbol(
                            child, source_bytes, rel_path, fq, name, "function", columns
                        )
                    )
            elif ctype in ("struct_item", "enum_item", "trait_item"):
                name = _node_text(child.child_by_field_name("name"), source_bytes)
                if not name:
                    continue
                kind = "interface" if ctype == "trait_item" else "class"
                tfq = f"{module_name}.{name}"
                out.append(
                    self._make_symbol(child, source_bytes, rel_path, tfq, name, kind, columns)
                )
                if ctype == "trait_item" and (body := child.child_by_field_name("body")):
                    for elem in body.named_children:
                        if elem.type in ("function_signature_item", "function_item"):
                            mname = _node_text(elem.child_by_field_name("name"), source_bytes)
                            if mname:
                                out.append(
                                    self._make_symbol(
                                        elem,
                                        source_bytes,
                                        rel_path,
                                        f"{tfq}.{mname}",
                                        mname,
                                        "method",
                                        columns,
                                    )
                                )
            elif ctype == "impl_item":
                tname = _rust_unwrap_type(child.child_by_field_name("type"), source_bytes)
                if tname and (body := child.child_by_field_name("body")):
                    for elem in body.named_children:
                        if elem.type == "function_item":
                            mname = _node_text(elem.child_by_field_name("name"), source_bytes)
                            if mname:
                                mfq = f"{module_name}.{tname}.{mname}"
                                out.append(
                                    self._make_symbol(
                                        elem, source_bytes, rel_path, mfq, mname, "method", columns
                                    )
                                )
            elif (
                ctype == "mod_item"
                and (body := child.child_by_field_name("body"))
                and (submod := _node_text(child.child_by_field_name("name"), source_bytes))
            ):
                self._extract_container_symbols(
                    body, source_bytes, rel_path, f"{module_name}.{submod}", columns, out
                )

    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        del unit, limits, symbol_context, definitions
        return FallbackSignal(
            reason="tool_unavailable", message="Rust uses Tier-2 tree-sitter indexing"
        )

    def _collect_container_imports(
        self,
        container: Node,
        current_module: str,
        source_bytes: bytes,
        rel_path: str,
        crate_name: str,
        ws_crates: dict[str, str],
        explicit_imports: dict[str, str],
        references: list[dict[str, Any]],
        unresolved_refs: list[dict[str, Any]],
    ) -> None:
        for child in container.children:
            if child.type == "use_declaration":
                arg = child.child_by_field_name("argument")
                if arg is None:
                    continue
                line, col = child.start_point[0] + 1, child.start_point[1]
                for path, alias in _rust_use_paths(arg, source_bytes):
                    target, is_internal = _resolve_rust_use(
                        path, current_module, crate_name, ws_crates
                    )
                    if not target:
                        continue
                    local = alias or path.rsplit("::", 1)[-1]
                    if local and local != "*":
                        explicit_imports[local] = target
                    if is_internal:
                        references.append(
                            {
                                "file_path": rel_path,
                                "line": line,
                                "col": col,
                                "symbol_fqname": target,
                                "ref_kind": "import",
                                "enclosing_fqname": current_module,
                                "ref_role": "import",
                            }
                        )
                    elif target.split(".", 1)[0] not in _STD_CRATES:
                        unresolved_refs.append(
                            {
                                "file_path": rel_path,
                                "line": line,
                                "raw_symbol": target.split(".", 1)[0],
                                "language": "rust",
                                "ref_kind": "import",
                                "ref_role": "import",
                            }
                        )
            elif child.type == "mod_item":
                submod = _node_text(child.child_by_field_name("name"), source_bytes)
                body = child.child_by_field_name("body")
                if body is not None:
                    next_mod = f"{current_module}.{submod}" if submod else current_module
                    self._collect_container_imports(
                        body,
                        next_mod,
                        source_bytes,
                        rel_path,
                        crate_name,
                        ws_crates,
                        explicit_imports,
                        references,
                        unresolved_refs,
                    )
                elif submod:
                    references.append(
                        {
                            "file_path": rel_path,
                            "line": child.start_point[0] + 1,
                            "col": child.start_point[1],
                            "symbol_fqname": f"{current_module}.{submod}",
                            "ref_kind": "import",
                            "enclosing_fqname": current_module,
                            "ref_role": "import",
                        }
                    )

    def index_unit_tier2(
        self,
        unit: IndexUnit,
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
        *,
        include_tests: bool = False,
    ) -> IndexResult:
        del include_tests
        repo_root = unit.root_dir.resolve()
        file_records, symbol_records = (
            definitions if definitions is not None else self.extract_definitions(unit)
        )
        known_fqnames: set[str] = set()
        known_names: dict[str, str] = {}
        if symbol_context:
            known_fqnames.update(symbol_context.get("fqnames", {}).get("rust", ()))
            known_names.update(symbol_context.get("names", {}).get("rust", {}))
        else:
            known_fqnames.update(s["fqname"] for s in symbol_records)
            known_names.update(build_name_table(symbol_records, file_records))

        unit_dir_rel = str(unit.metadata.get("unit_dir") or ".")
        crate_name = str(unit.metadata.get("crate_name") or "crate")
        ws_crates = dict(unit.metadata.get("workspace_crates") or {})
        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        facts: list[dict[str, Any]] = []

        for full_path in unit.files:
            rel_path = _rel_to(full_path, repo_root)
            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue
            tree = self._parser.parse(source_bytes)
            module_name = _module_for_rust_file(rel_path, unit_dir_rel, crate_name)
            explicit_imports: dict[str, str] = {}
            self._collect_container_imports(
                tree.root_node,
                module_name,
                source_bytes,
                rel_path,
                crate_name,
                ws_crates,
                explicit_imports,
                references,
                unresolved_refs,
            )

            file_facts = extract_facts(
                "rust",
                rel_path,
                source_bytes,
                tree,
                module_name,
                imports=explicit_imports,
                known_fqnames=known_fqnames,
                known_names=known_names,
            )
            facts.extend(file_facts)
            for fact in file_facts:
                if fact.get("kind") == "call" and fact.get("name_fqname") in known_fqnames:
                    references.append(
                        {
                            "file_path": rel_path,
                            "line": int(fact.get("line") or 1),
                            "col": int(fact.get("col") or 0),
                            "symbol_fqname": fact["name_fqname"],
                            "ref_kind": "call",
                            "enclosing_fqname": fact.get("enclosing_fqname") or module_name,
                            "ref_role": "method_call",
                        }
                    )

        return IndexResult(
            unit_id=unit.unit_id,
            tier=IndexingTier.TIER2,
            success=True,
            symbols_count=len(symbol_records),
            files_indexed=unit.files,
            unresolved_refs=unresolved_refs,
            fallback_reason="tool_unavailable",
            files=file_records,
            symbols=symbol_records,
            references=references,
            entrypoints=[],
            infra_artifacts=[],
            facts=facts,
            symbol_relations=relations_from_inherits_facts(facts),
        )
