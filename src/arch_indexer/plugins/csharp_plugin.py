# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import tree_sitter_c_sharp as tscsharp
from tree_sitter import Language, Node, Parser

from arch_indexer.core.config import DEFAULT_CHUNK_FILES
from arch_indexer.core.source_scope import is_test_path
from arch_indexer.core.toolchain import EXCLUDED_DIR_NAMES, get_repo_files
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras
from arch_indexer.plugins.base import (
    FallbackSignal,
    IndexingTier,
    IndexResult,
    IndexUnit,
    LanguagePlugin,
    build_fqname_prefixes,
    ecosystem_for_language,
)

_CSHARP_LANGUAGE = Language(tscsharp.language())
_SLN_PROJECT_RE = re.compile(
    r'Project\("[^"]+"\)\s*=\s*"([^"]+)"\s*,\s*"([^"]+\.csproj)"', re.IGNORECASE
)
# .csproj files come from untrusted repositories, so they are scanned with bounded
# regexes instead of an XML parser: DTDs are dropped and entities never expanded.
_CSPROJ_MAX_BYTES = 1 << 20
_CSPROJ_SKIP_RE = re.compile(
    r"<!--.*?-->|<!DOCTYPE(?:[^\[>]|\[[^\]]*\])*>", re.DOTALL | re.IGNORECASE
)
_CSPROJ_TEXT_RE = re.compile(r"<(?:[\w.-]+:)?(AssemblyName|RootNamespace)(?:\s[^<>]*)?>([^<]*)</")
_CSPROJ_REF_RE = re.compile(r"<(?:[\w.-]+:)?(PackageReference|ProjectReference)(\s[^<>]*)?/?>")
_CSPROJ_ATTR_RE = re.compile(r"""(?<![\w.:-])(Include|Update)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_XML_ESCAPES = (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'"), ("&amp;", "&"))
_TYPE_NODE_KINDS = {
    "class_declaration": "class",
    "interface_declaration": "interface",
    "struct_declaration": "struct",
    "record_declaration": "record",
    "enum_declaration": "enum",
}
_STD_NS_PREFIXES = ("System", "Microsoft.CSharp")


def _text(node: Node | None, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace") if node else ""


def _rel_to(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _xml_unescape(val: str) -> str:
    for esc, ch in _XML_ESCAPES:
        val = val.replace(esc, ch)
    return val.strip()


def _parse_csproj(path: Path) -> dict[str, Any]:
    """Extract assembly name, root namespace, and package/project references."""
    asm = ns = ""
    pkgs: list[str] = []
    projs: list[str] = []
    try:
        with path.open("rb") as fh:
            raw = fh.read(_CSPROJ_MAX_BYTES)
    except OSError:
        raw = b""
    text = _CSPROJ_SKIP_RE.sub("", raw.decode("utf-8", errors="replace"))
    for match in _CSPROJ_TEXT_RE.finditer(text):
        tag, val = match.group(1), _xml_unescape(match.group(2))
        if tag == "AssemblyName" and val and not asm:
            asm = val
        elif tag == "RootNamespace" and val and not ns:
            ns = val
    for match in _CSPROJ_REF_RE.finditer(text):
        attrs = {
            m.group(1): _xml_unescape(m.group(2) if m.group(2) is not None else m.group(3))
            for m in _CSPROJ_ATTR_RE.finditer(match.group(2) or "")
        }
        if match.group(1) == "PackageReference":
            inc = attrs.get("Include") or attrs.get("Update") or ""
            if inc and inc not in pkgs:
                pkgs.append(inc)
        else:
            inc = (attrs.get("Include") or "").replace("\\", "/")
            if inc and inc not in projs:
                projs.append(inc)
    return {
        "name": asm or ns or path.stem,
        "root_namespace": ns or asm or path.stem,
        "package_references": pkgs,
        "project_references": projs,
    }


def _parse_sln(path: Path, repo_path: Path) -> dict[Path, str]:
    """Map resolved ``.csproj`` paths in a ``.sln`` to project names."""
    mapping: dict[Path, str] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return mapping
    for match in _SLN_PROJECT_RE.finditer(text):
        proj_name, rel_proj = match.group(1).strip(), match.group(2).strip().replace("\\", "/")
        resolved = (path.parent / rel_proj).resolve()
        if resolved.is_file() and _rel_to(resolved, repo_path) != resolved.as_posix():
            mapping[resolved] = proj_name
    return mapping


def _visibility(node: Node, src: bytes) -> str:
    mods = {_text(c, src).strip() for c in node.children if c.type == "modifier"}
    return next((v for v in ("public", "private", "protected") if v in mods), "internal")


def _attributes_json(node: Node, src: bytes) -> str:
    attrs = [
        _text(attr.child_by_field_name("name") or attr, src).strip()
        for child in node.children
        if child.type == "attribute_list"
        for attr in child.named_children
        if attr.type == "attribute"
    ]
    return json.dumps([a for a in attrs if a])


def _strip_generics(name: str) -> str:
    idx = name.find("<")
    return name[:idx].strip() if idx != -1 else name.strip()


def _base_type_name(node: Node, src: bytes) -> str:
    if node.type == "argument_list":
        return ""
    if node.type == "primary_constructor_base_type":
        type_node = node.child_by_field_name("type")
        if type_node is not None:
            return _base_type_name(type_node, src)
    if node.type == "generic_name":
        for child in node.children:
            if child.type in ("identifier", "qualified_name"):
                return _text(child, src).strip()
    if node.type == "qualified_name":
        qual = _text(node.child_by_field_name("qualifier"), src).strip()
        name_node = node.child_by_field_name("name")
        if name_node is not None and name_node.type == "generic_name":
            leaf = _base_type_name(name_node, src)
            return f"{qual}.{leaf}" if qual else leaf
    return _strip_generics(_text(node, src))


def _primary_namespace(root: Node, src: bytes, fallback: str) -> str:
    for child in root.children:
        if child.type in ("file_scoped_namespace_declaration", "namespace_declaration"):
            name = _text(child.child_by_field_name("name"), src).strip()
            if name:
                return name
    return fallback


def _iter_using_directives(container: Node) -> Iterator[Node]:
    for child in container.children:
        if child.type == "using_directive":
            yield child
        elif child.type == "namespace_declaration":
            body = child.child_by_field_name("body")
            if body is not None:
                yield from _iter_using_directives(body)


def _walk_types(
    container: Node, src: bytes, ns_prefix: str = "", type_prefix: str = ""
) -> Iterator[tuple[Node, str, str, str]]:
    """Yield ``(type_node, fqname, type_name, current_ns)`` across nested namespaces and types."""
    current_ns = ns_prefix
    for child in container.children:
        if child.type == "file_scoped_namespace_declaration":
            ns = _text(child.child_by_field_name("name"), src).strip()
            if ns:
                current_ns = f"{ns_prefix}.{ns}" if ns_prefix else ns
        elif child.type == "namespace_declaration":
            ns = _text(child.child_by_field_name("name"), src).strip()
            body = child.child_by_field_name("body")
            if body is not None:
                nested = f"{current_ns}.{ns}" if current_ns and ns else (ns or current_ns)
                yield from _walk_types(body, src, nested, type_prefix)
        elif child.type in _TYPE_NODE_KINDS:
            tname = _text(child.child_by_field_name("name"), src).strip()
            if not tname:
                continue
            parent = type_prefix or current_ns
            fq = f"{parent}.{tname}" if parent else tname
            yield child, fq, tname, current_ns
            body = child.child_by_field_name("body")
            if body is not None:
                yield from _walk_types(body, src, current_ns, fq)


class CSharpPlugin(LanguagePlugin):
    """Tier-2 Tree-sitter C# language plugin."""

    def __init__(self) -> None:
        self._parser = Parser(_CSHARP_LANGUAGE)

    @property
    def name(self) -> str:
        return "csharp"

    @property
    def has_tier1_indexer(self) -> bool:
        return False

    def detect(
        self, repo: Path, chunk_files: int = DEFAULT_CHUNK_FILES, *, include_tests: bool = False
    ) -> list[IndexUnit]:
        del chunk_files
        repo_path = repo.resolve()
        files = get_repo_files(repo_path, include_tests=include_tests)
        all_cs = [
            repo_path / rel
            for rel in files
            if rel.endswith(".cs")
            and not any(p in ("bin", "obj") for p in Path(rel).parts[:-1])
            and not any(ex in Path(rel).parts for ex in EXCLUDED_DIR_NAMES)
        ]
        if not all_cs:
            return []

        sln_paths = [repo_path / rel for rel in files if rel.lower().endswith(".sln")]
        sln_rel = _rel_to(sln_paths[0], repo_path) if sln_paths else None
        sln_names = {k: v for sp in sln_paths for k, v in _parse_sln(sp, repo_path).items()}
        csproj_paths = sorted(
            {
                repo_path / r
                for r in files
                if r.lower().endswith(".csproj")
                and not any(ex in Path(r).parts for ex in EXCLUDED_DIR_NAMES)
            }
            | set(sln_names)
        )
        proj_by_dir: dict[Path, tuple[Path, dict[str, Any]]] = {}
        for csproj in csproj_paths:
            info = _parse_csproj(csproj)
            if csproj in sln_names and info["name"] == csproj.stem:
                info["name"] = sln_names[csproj]
            proj_by_dir[csproj.parent] = (csproj, info)

        grouped: dict[Path | None, list[Path]] = {}
        for cs_file in all_cs:
            owner = next(
                (p for p in (cs_file.parent, *cs_file.parent.parents) if p in proj_by_dir),
                None,
            )
            grouped.setdefault(owner, []).append(cs_file)

        units: list[IndexUnit] = []
        for owner_dir, ufiles in sorted(
            grouped.items(), key=lambda item: _rel_to(item[0], repo_path) if item[0] else ""
        ):
            if owner_dir is None:
                uid, uname = "csharp:root", repo_path.name
                meta: dict[str, Any] = {"unit_dir": ".", "root_namespace": repo_path.name}
            else:
                csproj_path, info = proj_by_dir[owner_dir]
                rel_dir = _rel_to(owner_dir, repo_path) or "."
                uid, uname = f"csharp:{rel_dir}", info["name"]
                meta = {
                    "unit_dir": rel_dir,
                    "csproj": _rel_to(csproj_path, repo_path),
                    "root_namespace": info["root_namespace"],
                    "package_references": info["package_references"],
                    "project_references": info["project_references"],
                    **({"sln": sln_rel} if sln_rel else {}),
                }
            units.append(
                IndexUnit(
                    unit_id=uid,
                    name=uname,
                    language="csharp",
                    root_dir=repo_path,
                    files=sorted(ufiles),
                    metadata=meta,
                )
            )
        return units

    def extract_definitions(
        self, unit: IndexUnit
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        repo_root = unit.root_dir.resolve()
        root_ns = str(unit.metadata.get("root_namespace") or "")
        file_records: list[dict[str, Any]] = []
        symbol_records: list[dict[str, Any]] = []
        for full_path in unit.files:
            rel_path = _rel_to(full_path, repo_root)
            try:
                src = full_path.read_bytes()
            except OSError:
                continue
            tree = self._parser.parse(src)
            cols = LineColumns(src)
            file_records.append(
                {
                    "path": rel_path,
                    "language": "csharp",
                    "sha256": hashlib.sha256(src).hexdigest(),
                    "line_count": len(src.splitlines()),
                    "module": _primary_namespace(tree.root_node, src, root_ns),
                    "tier": IndexingTier.TIER2.value,
                    "fallback_reason": "tool_unavailable",
                    "ecosystem": ecosystem_for_language("csharp"),
                    "is_test": is_test_path(rel_path),
                }
            )
            for tnode, tfq, tname, _ns in _walk_types(tree.root_node, src):
                symbol_records.append(
                    self._make_symbol(
                        tnode, src, rel_path, tfq, tname, _TYPE_NODE_KINDS[tnode.type], cols
                    )
                )
                body = tnode.child_by_field_name("body")
                for member in body.children if body is not None else ():
                    if member.type in ("method_declaration", "constructor_declaration"):
                        mname = _text(member.child_by_field_name("name"), src).strip()
                        if mname:
                            symbol_records.append(
                                self._make_symbol(
                                    member, src, rel_path, f"{tfq}.{mname}", mname, "method", cols
                                )
                            )
        return file_records, symbol_records

    def _make_symbol(
        self,
        node: Node,
        src: bytes,
        rel_path: str,
        fqname: str,
        name: str,
        kind: str,
        cols: LineColumns,
    ) -> dict[str, Any]:
        return {
            "fqname": fqname,
            "name": name,
            "kind": kind,
            "file_path": rel_path,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "body_sha256": hashlib.sha256(_text(node, src).encode("utf-8")).hexdigest(),
            "visibility": _visibility(node, src),
            "decorators_json": _attributes_json(node, src),
            **definition_extras("csharp", node, src, cols),
        }

    def index_unit_tier1(
        self, unit: IndexUnit, limits: dict[str, Any], *args: Any, **kwargs: Any
    ) -> IndexResult | FallbackSignal:
        del unit, limits, args, kwargs
        return FallbackSignal(reason="tool_unavailable", message="C# uses Tier-2 tree-sitter")

    def _extract_file_usings(
        self,
        root: Node,
        src: bytes,
        rel_path: str,
        known_fqs: set[str],
        known_ns: set[str],
        references: list[dict[str, Any]],
        unresolved_refs: list[dict[str, Any]],
    ) -> tuple[list[str], dict[str, str]]:
        imported_ns: list[str] = []
        aliases: dict[str, str] = {}
        _kinds = ("identifier", "qualified_name", "generic_name")
        for child in _iter_using_directives(root):
            if child.type != "using_directive":
                continue
            alias_node = child.child_by_field_name("name")
            tnode = next(
                (c for c in child.named_children if c != alias_node and c.type in _kinds), None
            )
            target = _text(tnode, src).strip()
            if not target:
                continue
            if alias_node is not None:
                aliases[_text(alias_node, src).strip()] = target
            else:
                imported_ns.append(target)
            line = child.start_point[0] + 1
            if target in known_fqs or target in known_ns:
                references.append(
                    {
                        "file_path": rel_path,
                        "line": line,
                        "col": child.start_point[1],
                        "symbol_fqname": target,
                        "ref_kind": "import",
                        "enclosing_fqname": "",
                        "ref_role": "import",
                    }
                )
            elif not any(target == p or target.startswith(f"{p}.") for p in _STD_NS_PREFIXES):
                unresolved_refs.append(
                    {
                        "file_path": rel_path,
                        "line": line,
                        "language": "csharp",
                        "raw_symbol": target,
                        "ref_kind": "import",
                    }
                )
        return imported_ns, aliases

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
        type_kinds: dict[str, str] = {}
        local_non_types: set[str] = set()
        type_by_name_sets: dict[str, set[str]] = {}
        known_ns: set[str] = {f["module"] for f in file_records if f.get("module")}
        ctx_fqs = symbol_context.get("fqnames", {}).get("csharp", ()) if symbol_context else ()
        known_fqs: set[str] = set(ctx_fqs)
        for sym in symbol_records:
            if sym["kind"] in ("class", "interface", "struct", "record", "enum"):
                type_kinds[sym["fqname"]] = sym["kind"]
                known_fqs.add(sym["fqname"])
                type_by_name_sets.setdefault(sym["name"], set()).add(sym["fqname"])
            else:
                local_non_types.add(sym["fqname"])
        for fq in known_fqs - type_kinds.keys() - local_non_types:
            if "." in fq and fq.rsplit(".", 1)[0] in known_fqs:
                continue
            type_by_name_sets.setdefault(fq.rsplit(".", 1)[-1], set()).add(fq)
        type_by_name: dict[str, list[str]] = {
            name: sorted(fqs) for name, fqs in type_by_name_sets.items()
        }
        known_ns.update(build_fqname_prefixes(known_fqs))

        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        relations: list[dict[str, Any]] = []
        seen_rels: set[tuple[str, str, str]] = set()

        for full_path in unit.files:
            rel_path = _rel_to(full_path, repo_root)
            try:
                src = full_path.read_bytes()
            except OSError:
                continue
            tree = self._parser.parse(src)
            imported_ns, aliases = self._extract_file_usings(
                tree.root_node, src, rel_path, known_fqs, known_ns, references, unresolved_refs
            )
            for tnode, child_fq, _tname, current_ns in _walk_types(tree.root_node, src):
                base_list = next((c for c in tnode.children if c.type == "base_list"), None)
                for base_node in base_list.named_children if base_list is not None else ():
                    raw_base = _base_type_name(base_node, src)
                    if not raw_base:
                        continue
                    target_fq = self._resolve_base(
                        raw_base, current_ns, imported_ns, aliases, known_fqs, type_by_name
                    )
                    tkind = type_kinds.get(target_fq)
                    simple = target_fq.rsplit(".", 1)[-1]
                    is_iface = tkind == "interface" or (
                        tkind is None
                        and len(simple) >= 2
                        and simple[0] == "I"
                        and simple[1].isupper()
                    )
                    rel_kind = (
                        "implements"
                        if is_iface and tnode.type != "interface_declaration"
                        else "extends"
                    )
                    key = (child_fq, target_fq, rel_kind)
                    if key not in seen_rels:
                        seen_rels.add(key)
                        relations.append(
                            {
                                "source_fqname": child_fq,
                                "target_fqname": target_fq,
                                "kind": rel_kind,
                                "file_path": rel_path,
                                "line": base_node.start_point[0] + 1,
                                "tier": "tree-sitter",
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
            facts=[],
            symbol_relations=relations,
        )

    @staticmethod
    def _resolve_base(
        raw_base: str,
        current_ns: str,
        imported_ns: list[str],
        aliases: dict[str, str],
        known_fqs: set[str],
        type_by_name: dict[str, list[str]],
    ) -> str:
        if raw_base in aliases:
            raw_base = _strip_generics(aliases[raw_base])
        if raw_base in known_fqs:
            return raw_base
        if "." not in raw_base:
            for ns in (current_ns, *imported_ns):
                if ns and f"{ns}.{raw_base}" in known_fqs:
                    return f"{ns}.{raw_base}"
            matches = type_by_name.get(raw_base, [])
            if len(matches) == 1:
                return matches[0]
        return raw_base
