# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import tree_sitter_c_sharp as tscsharp
from tree_sitter import Language, Node, Parser

from arch_indexer.core.auth_status import (
    AUTH_REASON_SETTING_DEPENDENT,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    parse_auth_symbols,
)
from arch_indexer.core.config import DEFAULT_CHUNK_FILES
from arch_indexer.core.source_scope import find_csharp_test_project_dirs, is_test_path
from arch_indexer.core.toolchain import EXCLUDED_DIR_NAMES, get_repo_files
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras, parse_with_error_line
from arch_indexer.facts.extract import extract_facts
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
_CSPROJ_IMPLICIT_USINGS_RE = re.compile(
    r"<(?:[\w.-]+:)?ImplicitUsings(?:\s[^<>]*)?>\s*(enable|true|disable|false)\s*</",
    re.IGNORECASE,
)
_CSPROJ_REF_RE = re.compile(
    r"<(?:[\w.-]+:)?(PackageReference|ProjectReference|Using)(\s[^<>]*)?/?>"
)
_CSPROJ_ATTR_RE = re.compile(
    r"""(?<![\w.:-])(Include|Update|Alias|Static)\s*=\s*(?:"([^"]*)"|'([^']*)')"""
)
_XML_ESCAPES = (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'"), ("&amp;", "&"))
_TYPE_NODE_KINDS = {
    "class_declaration": "class",
    "interface_declaration": "interface",
    "struct_declaration": "struct",
    "record_declaration": "record",
    "enum_declaration": "enum",
}
_STD_NS_PREFIXES = ("System", "Microsoft.CSharp")
_IMPLICIT_USING_NS = (
    "System",
    "System.Collections.Generic",
    "System.IO",
    "System.Linq",
    "System.Net.Http",
    "System.Threading",
    "System.Threading.Tasks",
)
_EXTERNAL_LIB_TYPES: dict[tuple[str, str], str] = {
    ("System.Net.Http", "HttpClient"): "System.Net.Http.HttpClient",
    ("System.Net.Http", "IHttpClientFactory"): "System.Net.Http.IHttpClientFactory",
}
_EXTERNAL_LIB_FQNS: frozenset[str] = frozenset(_EXTERNAL_LIB_TYPES.values())
_EXTERNAL_METHOD_RETURNS: dict[tuple[str, str], str] = {
    ("System.Net.Http.IHttpClientFactory", "CreateClient"): "System.Net.Http.HttpClient",
}
_NS_SCAN_RE = re.compile(r"(?m)^\s*namespace\s+([A-Za-z_][\w.]*)")
_USING_SCAN_RE = re.compile(r"(?m)^\s*using\s+(?:[A-Za-z_]\w*\s*=\s*)?([A-Za-z_][\w.]*)\s*;")
_HTTP_ATTR_MAP = {
    "HttpGet": "GET",
    "HttpPost": "POST",
    "HttpPut": "PUT",
    "HttpDelete": "DELETE",
    "HttpPatch": "PATCH",
    "HttpHead": "HEAD",
    "HttpOptions": "OPTIONS",
}
_ROUTE_TOKEN_RE = re.compile(r"\[(controller|action|area)\]", re.IGNORECASE)
_API_VERSION_TOKEN_RE = re.compile(
    r"\{[A-Za-z_]\w*:apiVersion(?:[=?][^}]*)?\}|(?<=\bv)\{version(?:[=?][^}]*)?\}",
    re.IGNORECASE,
)
_NUMERIC_VERSION_RE = re.compile(r"^\d+(?:\.\d+)?$")
_MULTI_SLASH_RE = re.compile(r"/{2,}")
_MEDIATR_HANDLER_IFACES = frozenset(
    {"IRequestHandler", "INotificationHandler", "IStreamRequestHandler"}
)
_MEDIATR_RECEIVERS = frozenset({"IMediator", "ISender", "IPublisher", "Mediator"})
_MEDIATR_DISPATCH_METHODS = frozenset({"Send", "Publish", "CreateStream"})
_MEDIATR_DISPATCH_BYTES = tuple(m.encode() for m in _MEDIATR_DISPATCH_METHODS)
_EXT_METHOD_MARKER_RE = re.compile(rb"\(\s*(?:\[[^\]]*\]\s*)*this\s+")
_MINIMAL_MAP_VERBS = {
    "MapGet": "GET",
    "MapPost": "POST",
    "MapPut": "PUT",
    "MapDelete": "DELETE",
    "MapPatch": "PATCH",
}
_HOSTED_SERVICE_BASES = frozenset({"BackgroundService", "IHostedService"})
_AZFUNC_TRIGGER_KINDS = {
    "TimerTrigger": "scheduled",
    "QueueTrigger": "queue",
    "ServiceBusTrigger": "queue",
    "EventHubTrigger": "event",
    "EventGridTrigger": "event",
    "CosmosDBTrigger": "event",
}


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


def _read_csproj_text(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(_CSPROJ_MAX_BYTES)
    except OSError:
        raw = b""
    return _CSPROJ_SKIP_RE.sub("", raw.decode("utf-8", errors="replace"))


def _parse_implicit_usings_setting(text: str) -> bool | None:
    match = _CSPROJ_IMPLICIT_USINGS_RE.search(text)
    if not match:
        return None
    return match.group(1).lower() in ("enable", "true")


def _parse_using_items(text: str) -> list[str]:
    usings: list[str] = []
    for match in _CSPROJ_REF_RE.finditer(text):
        if match.group(1) != "Using":
            continue
        attrs = {
            m.group(1): _xml_unescape(m.group(2) if m.group(2) is not None else m.group(3))
            for m in _CSPROJ_ATTR_RE.finditer(match.group(2) or "")
        }
        inc = attrs.get("Include") or ""
        if (
            inc
            and not attrs.get("Alias")
            and attrs.get("Static", "").lower() != "true"
            and inc not in usings
        ):
            usings.append(inc)
    return usings


def _parse_csproj(path: Path, repo_root: Path | None = None) -> dict[str, Any]:
    """Extract assembly name, root namespace, usings, and package/project references."""
    asm = ns = ""
    pkgs: list[str] = []
    projs: list[str] = []
    text = _read_csproj_text(path)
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
        kind = match.group(1)
        if kind == "PackageReference":
            inc = attrs.get("Include") or attrs.get("Update") or ""
            if inc and inc not in pkgs:
                pkgs.append(inc)
        elif kind == "ProjectReference":
            inc = (attrs.get("Include") or "").replace("\\", "/")
            if inc and inc not in projs:
                projs.append(inc)
    imp_setting = _parse_implicit_usings_setting(text)
    usings = _parse_using_items(text)
    if repo_root is not None:
        resolved_root = repo_root.resolve()
        cur = path.parent.resolve()
        while True:
            props = cur / "Directory.Build.props"
            if props.is_file():
                props_text = _read_csproj_text(props)
                if imp_setting is None:
                    imp_setting = _parse_implicit_usings_setting(props_text)
                for inc in _parse_using_items(props_text):
                    if inc not in usings:
                        usings.append(inc)
            if cur == resolved_root or cur.parent == cur:
                break
            cur = cur.parent
    return {
        "name": asm or ns or path.stem,
        "root_namespace": ns or asm or path.stem,
        "implicit_usings": bool(imp_setting),
        "using_namespaces": usings,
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


def _unwrap_task_type(raw: str) -> str:
    """Unwrap ``Task<T>`` / ``ValueTask<T>`` to ``T``; return ``""`` for void/bare Task."""
    s = raw.strip().rstrip("?")
    if s in (
        "void",
        "Task",
        "ValueTask",
        "System.Threading.Tasks.Task",
        "System.Threading.Tasks.ValueTask",
    ):
        return ""
    for prefix in (
        "Task<",
        "ValueTask<",
        "System.Threading.Tasks.Task<",
        "System.Threading.Tasks.ValueTask<",
    ):
        if s.startswith(prefix) and s.endswith(">"):
            return s[len(prefix) : -1].strip().rstrip("?")
    return s


def _split_member_access(node: Node, src: bytes) -> tuple[str, Node | None]:
    """Return ``(receiver_text, member_name_node)`` for member/conditional access."""
    if node.type == "member_access_expression":
        return (
            _text(node.child_by_field_name("expression"), src).strip(),
            node.child_by_field_name("name"),
        )
    recv = _text(node.child_by_field_name("condition"), src).strip()
    bind = next((c for c in node.named_children if c.type == "member_binding_expression"), None)
    return recv, (bind.child_by_field_name("name") if bind is not None else None)


def _global_statements(root: Node, src: bytes) -> list[Node]:
    return [
        c
        for c in root.children
        if c.type == "global_statement" and _text(c, src).strip() not in ("", ";")
    ]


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


def _program_fqnames(unit: IndexUnit) -> tuple[str, str]:
    """Return `(type_fq, main_fq)` for top-level statements, unit-qualified when available."""
    root_ns = str(unit.metadata.get("root_namespace") or "").strip()
    prog_type_fq = f"{root_ns}.Program" if root_ns else "Program"
    return prog_type_fq, f"{prog_type_fq}.<Main>$"


class CSharpPlugin(LanguagePlugin):
    """Tier-2 Tree-sitter C# language plugin."""

    def __init__(self) -> None:
        self._parser = Parser(_CSHARP_LANGUAGE)

    @property
    def name(self) -> str:
        return "csharp"

    def partial_reindex_paths(
        self, path_by_rel: dict[str, Path], changed_rels: list[str]
    ) -> list[str]:
        """Widen partial Tier-2 to C# files sharing or importing changed namespaces."""
        if not changed_rels or not path_by_rel:
            return changed_rels
        changed_ns: set[str] = set()
        deleted_dirs: set[str] = set()
        any_cs_changed = any(rel.endswith(".cs") for rel in changed_rels)
        changed_startup_or_fallback = False
        for rel in changed_rels:
            p = path_by_rel.get(rel)
            if p is None or not p.is_file():
                deleted_dirs.add(PurePosixPath(rel).parent.as_posix())
                if rel.endswith(".cs"):
                    changed_startup_or_fallback = True
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                deleted_dirs.add(PurePosixPath(rel).parent.as_posix())
                if rel.endswith(".cs"):
                    changed_startup_or_fallback = True
                continue
            changed_ns.update(_NS_SCAN_RE.findall(text))
            if rel.endswith(".cs") and (
                PurePosixPath(rel).name.lower() in ("program.cs", "startup.cs")
                or any(
                    tok in text
                    for tok in (
                        "FallbackPolicy",
                        "DefaultPolicy",
                        "SetFallbackPolicy",
                        "SetDefaultPolicy",
                        "AddAuthorization",
                        "AddControllers",
                        "AddMvc",
                        "AddRazorPages",
                        "MapControllers",
                        "MapControllerRoute",
                        "MapDefaultControllerRoute",
                        "UseMiddleware",
                        "UseWhen",
                        "MapWhen",
                        "InvokeAsync",
                        "Invoke",
                        "AuthorizeFilter",
                        "IAuthorizationFilter",
                        "IAsyncAuthorizationFilter",
                        "IApplicationModelConvention",
                        "IActionFilter",
                        "IAsyncActionFilter",
                        "ActionFilterAttribute",
                        "SubstituteApiVersionInUrl",
                        "SubstitutionFormat",
                        "AddApiVersioning",
                        "AddApiExplorer",
                        "ApiExplorerOptions",
                    )
                )
            ):
                changed_startup_or_fallback = True
        if not changed_ns and not deleted_dirs and not any_cs_changed:
            return changed_rels

        widened = set(changed_rels)
        pending_ns: list[tuple[str, set[str], set[str]]] = []
        for rel, p in path_by_rel.items():
            if rel in widened or not rel.endswith(".cs") or not p.is_file():
                continue
            if changed_startup_or_fallback:
                widened.add(rel)
                continue
            if PurePosixPath(rel).parent.as_posix() in deleted_dirs:
                widened.add(rel)
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "FallbackPolicy" in text:
                widened.add(rel)
                continue
            file_ns = set(_NS_SCAN_RE.findall(text))
            if any_cs_changed and (
                "ApiVersion" in text
                or "MapToApiVersion" in text
                or _API_VERSION_TOKEN_RE.search(text)
            ):
                widened.add(rel)
                changed_ns.update(file_ns)
                continue
            file_usings = set(_USING_SCAN_RE.findall(text))
            if (file_ns & changed_ns) or (file_usings & changed_ns):
                widened.add(rel)
            else:
                pending_ns.append((rel, file_ns, file_usings))
        for rel, file_ns, file_usings in pending_ns:
            if (file_ns & changed_ns) or (file_usings & changed_ns):
                widened.add(rel)
        return sorted(widened)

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
            info = _parse_csproj(csproj, repo_root=repo_path)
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
                    "implicit_usings": info["implicit_usings"],
                    "using_namespaces": info["using_namespaces"],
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
        csharp_test_dirs = find_csharp_test_project_dirs(repo_root)
        root_ns = str(unit.metadata.get("root_namespace") or "")
        file_records: list[dict[str, Any]] = []
        symbol_records: list[dict[str, Any]] = []
        for full_path in unit.files:
            rel_path = _rel_to(full_path, repo_root)
            try:
                src = full_path.read_bytes()
            except OSError:
                continue
            tree, error_line = parse_with_error_line(self._parser, src)
            cols = LineColumns(src)
            file_rec: dict[str, Any] = {
                "path": rel_path,
                "language": "csharp",
                "sha256": hashlib.sha256(src).hexdigest(),
                "line_count": len(src.splitlines()),
                "module": _primary_namespace(tree.root_node, src, root_ns),
                "tier": IndexingTier.TIER2.value,
                "fallback_reason": "tool_unavailable",
                "ecosystem": ecosystem_for_language("csharp"),
                "is_test": is_test_path(rel_path, csharp_test_dirs=csharp_test_dirs),
            }
            if error_line is not None:
                file_rec["syntax_error_line"] = error_line
            file_records.append(file_rec)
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
            global_stmts = _global_statements(tree.root_node, src)
            if global_stmts:
                first_gs, last_gs = global_stmts[0], global_stmts[-1]
                _prog_type_fq, prog_main_fq = _program_fqnames(unit)
                symbol_records.append(
                    {
                        "fqname": prog_main_fq,
                        "name": "<Main>$",
                        "kind": "function",
                        "file_path": rel_path,
                        "start_line": first_gs.start_point[0] + 1,
                        "end_line": last_gs.end_point[0] + 1,
                        "body_sha256": hashlib.sha256(
                            b"\n".join(src[g.start_byte : g.end_byte] for g in global_stmts)
                        ).hexdigest(),
                        "visibility": "internal",
                        "decorators_json": "[]",
                        **definition_extras("csharp", first_gs, src, cols),
                        "end_col": cols.col(last_gs.end_point[0], last_gs.end_point[1]),
                    }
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

    def _collect_tree_member_types(
        self, root_node: Node, src: bytes
    ) -> list[tuple[str, str, str, str, list[str], dict[str, str]]]:
        """Collect `(owner_fq, member, raw_type, ns, imports, aliases)` for accessible members."""
        entries: list[tuple[str, str, str, str, list[str], dict[str, str]]] = []
        imported_ns, aliases = self._collect_usings_only(root_node, src)
        for tnode, tfq, _tname, current_ns in _walk_types(root_node, src):
            is_iface = tnode.type == "interface_declaration"
            if tnode.type == "record_declaration":
                for ch in tnode.children:
                    if ch.type == "parameter_list":
                        for p in ch.named_children:
                            if p.type == "parameter":
                                pname = _text(p.child_by_field_name("name"), src).strip()
                                raw_pt = _strip_generics(
                                    _text(p.child_by_field_name("type"), src)
                                ).rstrip("?")
                                if pname and raw_pt:
                                    entries.append(
                                        (tfq, pname, raw_pt, current_ns, imported_ns, aliases)
                                    )
            body = tnode.child_by_field_name("body")
            for member in body.children if body is not None else ():
                if member.type == "method_declaration":
                    mname = _text(member.child_by_field_name("name"), src).strip()
                    ret = _unwrap_task_type(_text(member.child_by_field_name("returns"), src))
                    raw_rt = _strip_generics(ret).rstrip("?")
                    if mname and raw_rt and raw_rt != "var":
                        entries.append((tfq, mname, raw_rt, current_ns, imported_ns, aliases))
                    continue
                if not is_iface:
                    mods = {_text(c, src).strip() for c in member.children if c.type == "modifier"}
                    if "public" not in mods and "internal" not in mods:
                        continue
                if member.type == "property_declaration":
                    pname = _text(member.child_by_field_name("name"), src).strip()
                    raw_pt = _strip_generics(_text(member.child_by_field_name("type"), src)).rstrip(
                        "?"
                    )
                    if pname and raw_pt and raw_pt != "var":
                        entries.append((tfq, pname, raw_pt, current_ns, imported_ns, aliases))
                elif member.type == "field_declaration":
                    vdecl = next(
                        (c for c in member.named_children if c.type == "variable_declaration"), None
                    )
                    if vdecl is None:
                        continue
                    raw_ft = _strip_generics(_text(vdecl.child_by_field_name("type"), src)).rstrip(
                        "?"
                    )
                    if not raw_ft or raw_ft == "var":
                        continue
                    for decl in vdecl.named_children:
                        if decl.type == "variable_declarator":
                            fname = _text(decl.child_by_field_name("name"), src).strip()
                            if fname:
                                entries.append(
                                    (tfq, fname, raw_ft, current_ns, imported_ns, aliases)
                                )
        return entries

    def _collect_tree_extension_methods(
        self, root_node: Node, src: bytes
    ) -> list[tuple[str, str, str, str, str, list[str], dict[str, str]]]:
        """Collect extension-method tuples.

        Each is `(mname, m_fq, raw_recv, owner_fq, ns, imports, aliases)`.
        """
        if not _EXT_METHOD_MARKER_RE.search(src):
            return []
        entries: list[tuple[str, str, str, str, str, list[str], dict[str, str]]] = []
        imported_ns, aliases = self._collect_usings_only(root_node, src)
        for tnode, child_fq, _tname, current_ns in _walk_types(root_node, src):
            body = tnode.child_by_field_name("body")
            for member in body.children if body is not None else ():
                if member.type != "method_declaration":
                    continue
                plist = member.child_by_field_name("parameters")
                p0 = (
                    next((p for p in plist.named_children if p.type == "parameter"), None)
                    if plist
                    else None
                )
                if p0 is None or not any(
                    c.type == "modifier" and _text(c, src).strip() == "this" for c in p0.children
                ):
                    continue
                mname = _text(member.child_by_field_name("name"), src).strip()
                raw_recv = _strip_generics(_text(p0.child_by_field_name("type"), src)).rstrip("?")
                if raw_recv == "var":
                    raw_recv = ""
                if mname:
                    entries.append(
                        (
                            mname,
                            f"{child_fq}.{mname}",
                            raw_recv,
                            child_fq,
                            current_ns,
                            imported_ns,
                            aliases,
                        )
                    )
        return entries

    def collect_unit_metadata(
        self, unit: IndexUnit
    ) -> tuple[
        list[tuple[str, str, str, str, list[str], dict[str, str]]],
        list[tuple[str, str, str, str, str, list[str], dict[str, str]]],
    ]:
        """Extract member types and extension methods across all files in ``unit``."""
        unit_ns = self._unit_csproj_usings(unit)
        unit_aliases: dict[str, str] = {}
        raw_members: list[tuple[str, str, str, str, list[str], dict[str, str]]] = []
        raw_exts: list[tuple[str, str, str, str, str, list[str], dict[str, str]]] = []
        for full_path in unit.files:
            try:
                src = full_path.read_bytes()
            except OSError:
                continue
            tree = self._parser.parse(src)
            g_ns, g_ali = self._collect_global_usings(tree.root_node, src)
            for ns in g_ns:
                if ns not in unit_ns:
                    unit_ns.append(ns)
            unit_aliases.update(g_ali)
            raw_members.extend(self._collect_tree_member_types(tree.root_node, src))
            raw_exts.extend(self._collect_tree_extension_methods(tree.root_node, src))
        if not unit_ns and not unit_aliases:
            return raw_members, raw_exts
        member_entries = [
            (
                owner_fq,
                mname,
                raw_t,
                ns,
                *self._merge_unit_usings(imp, ali, unit_ns, unit_aliases),
            )
            for owner_fq, mname, raw_t, ns, imp, ali in raw_members
        ]
        ext_entries = [
            (
                mname,
                m_fq,
                raw_recv,
                owner_fq,
                ns,
                *self._merge_unit_usings(imp, ali, unit_ns, unit_aliases),
            )
            for mname, m_fq, raw_recv, owner_fq, ns, imp, ali in raw_exts
        ]
        return member_entries, ext_entries

    def collect_member_types(
        self, unit: IndexUnit
    ) -> list[tuple[str, str, str, str, list[str], dict[str, str]]]:
        """Extract accessible property/field raw type entries across all files in ``unit``."""
        return self.collect_unit_metadata(unit)[0]

    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        """Attempt Tier 1 C# indexing via ``scip-dotnet`` when dotnet + tool exist."""
        from arch_indexer.plugins.scip import run_scip_tool_tier1

        csproj = unit.metadata.get("csproj") if isinstance(unit.metadata, dict) else None
        work_dir = (unit.root_dir / csproj).parent if csproj else unit.root_dir
        if not any(work_dir.glob("*.sln")) and not any(work_dir.glob("*.csproj")):
            work_dir = unit.root_dir
        return run_scip_tool_tier1(
            unit,
            tool_name="scip-dotnet",
            runtime_name="dotnet",
            work_dir=work_dir,
            cmd_builder=lambda exe, out: [str(exe), "index", "--output", str(out)],
            limits=limits,
            tier2_fn=lambda: self.index_unit_tier2(
                unit,
                symbol_context=symbol_context,
                definitions=definitions,
                include_tests=bool(limits.get("include_tests")),
            ),
            symbol_context=symbol_context,
            cwd_scip_fallback=True,
        )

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
                known_fqs.add(sym["fqname"])
        for fq in known_fqs - type_kinds.keys() - local_non_types:
            if "." in fq and fq.rsplit(".", 1)[0] in known_fqs:
                continue
            type_by_name_sets.setdefault(fq.rsplit(".", 1)[-1], set()).add(fq)
        type_by_name: dict[str, list[str]] = {
            name: sorted(fqs) for name, fqs in type_by_name_sets.items()
        }
        known_ns.update(build_fqname_prefixes(known_fqs))

        # Forward context: parse sibling unit files during partial_tier2 without emitting them.
        full_unit_files = (
            symbol_context.get("unit_files", {}).get(unit.unit_id) if symbol_context else None
        )
        target_paths = {p.resolve() for p in unit.files}
        sibling_paths = [p for p in (full_unit_files or ()) if p.resolve() not in target_paths]
        sibling_using_entries: list[tuple[str, Path, list[str], dict[str, str]]] = []
        unit_file_entries: list[tuple[str, Path, list[str], dict[str, str]]] = []
        raw_base_entries: list[
            tuple[bool, str, str, str, str, str, int, list[str], dict[str, str]]
        ] = []
        route_conv_raw: list[tuple[str, bytes, Node, list[str], dict[str, str]]] = []
        mediatr_raw: list[tuple[str, bytes, Node, list[str], dict[str, str]]] = []
        api_version_raw: list[tuple[str, bytes, Node]] = []
        ext_method_raw: list[tuple[Node, bytes]] = []
        refusal_methods: set[str] = set()
        non_test_paths: list[tuple[str, Path]] = []
        need_mediatr = False
        has_ext_in_ctx = bool(symbol_context and "csharp_ext_methods" in symbol_context)
        mediatr_markers = (b"IRequestHandler", b"INotificationHandler", b"IStreamRequestHandler")
        route_conv_markers = (
            b"IApplicationModelConvention",
            b"AttributeRouteModel",
            b"RouteAttribute",
            b"Conventions",
            b"RoutePrefix",
            b"MapGroup",
        )
        csharp_test_dirs = find_csharp_test_project_dirs(repo_root)

        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        relations: list[dict[str, Any]] = []
        entrypoints: list[dict[str, Any]] = []
        facts: list[dict[str, Any]] = []
        seen_rels: set[tuple[str, str, str]] = set()
        base_map: dict[str, list[str]] = {}
        class_meta: dict[str, dict[str, Any]] = {}
        member_types: dict[tuple[str, str], str] = {}
        if symbol_context and symbol_context.get("csharp_member_types"):
            member_types.update(symbol_context["csharp_member_types"])
        raw_local_members: list[tuple[str, str, str, str, list[str], dict[str, str]]] = []
        unit_ns = self._unit_csproj_usings(unit)
        unit_aliases: dict[str, str] = {}

        for sib in sibling_paths:
            sib_rel = _rel_to(sib, repo_root)
            try:
                sib_src = sib.read_bytes()
            except OSError:
                continue
            sib_tree = self._parser.parse(sib_src)
            sib_root = sib_tree.root_node
            sib_ns = _primary_namespace(sib_root, sib_src, "")
            if sib_ns:
                known_ns.add(sib_ns)
            for tnode, tfq, tname, _current_ns in _walk_types(sib_root, sib_src):
                type_kinds[tfq] = _TYPE_NODE_KINDS[tnode.type]
                known_fqs.add(tfq)
                type_by_name_sets.setdefault(tname, set()).add(tfq)
                tbody = tnode.child_by_field_name("body")
                for member in tbody.children if tbody is not None else ():
                    if member.type in ("method_declaration", "constructor_declaration"):
                        mname = _text(member.child_by_field_name("name"), sib_src).strip()
                        if mname:
                            known_fqs.add(f"{tfq}.{mname}")
            g_ns, g_ali = self._collect_global_usings(sib_root, sib_src)
            for ns in g_ns:
                if ns not in unit_ns:
                    unit_ns.append(ns)
            unit_aliases.update(g_ali)
            sib_imp, sib_alias = self._collect_usings_only(sib_root, sib_src)
            sibling_using_entries.append((sib_rel, sib, sib_imp, sib_alias))
            raw_local_members.extend(self._collect_tree_member_types(sib_root, sib_src))
            sib_is_test = is_test_path(sib_rel, csharp_test_dirs=csharp_test_dirs)
            if not sib_is_test:
                non_test_paths.append((sib_rel, sib))
            for tnode, child_fq, _tname, current_ns in _walk_types(sib_root, sib_src):
                if not sib_is_test:
                    tbody = tnode.child_by_field_name("body")
                    if tbody is not None:
                        for member in tbody.children:
                            if member.type == "method_declaration":
                                mname = _text(member.child_by_field_name("name"), sib_src).strip()
                                if mname and _has_refusal_pattern(member, sib_src):
                                    refusal_methods.add(f"{child_fq}.{mname}")
                if tnode.type == "class_declaration":
                    _merge_class_meta(class_meta, child_fq, tnode, sib_src)
                base_list = next((c for c in tnode.children if c.type == "base_list"), None)
                for base_node in base_list.named_children if base_list is not None else ():
                    raw_base = _base_type_name(base_node, sib_src)
                    if raw_base:
                        raw_base_entries.append(
                            (
                                True,
                                sib_rel,
                                child_fq,
                                tnode.type,
                                raw_base,
                                current_ns,
                                base_node.start_point[0] + 1,
                                sib_imp,
                                sib_alias,
                            )
                        )
            keep_tree = False
            if (
                include_tests or not is_test_path(sib_rel, csharp_test_dirs=csharp_test_dirs)
            ) and any(m in sib_src for m in route_conv_markers):
                route_conv_raw.append((sib_rel, sib_src, sib_root, sib_imp, sib_alias))
                keep_tree = True
            if any(m in sib_src for m in mediatr_markers):
                mediatr_raw.append((sib_rel, sib_src, sib_root, sib_imp, sib_alias))
                keep_tree = True
            if not is_test_path(sib_rel, csharp_test_dirs=csharp_test_dirs) and (
                b"SubstituteApiVersionInUrl" in sib_src or b"SubstitutionFormat" in sib_src
            ):
                api_version_raw.append((sib_rel, sib_src, sib_root))
                keep_tree = True
            if not has_ext_in_ctx and b"this " in sib_src:
                ext_method_raw.append((sib_root, sib_src))
                keep_tree = True
            if not keep_tree:
                del sib_tree, sib_root, sib_src

        type_by_name = {name: sorted(fqs) for name, fqs in type_by_name_sets.items()}
        known_ns.update(build_fqname_prefixes(known_fqs))

        methods_by_type: dict[str, dict[str, str]] = {}
        for fq in known_fqs:
            if "." in fq:
                owner, mname = fq.rsplit(".", 1)
                methods_by_type.setdefault(owner, {})[mname] = fq

        for full_path in unit.files:
            rel_path = _rel_to(full_path, repo_root)
            try:
                src = full_path.read_bytes()
            except OSError:
                continue
            tree = self._parser.parse(src)
            root_node = tree.root_node
            g_ns, g_ali = self._collect_global_usings(root_node, src)
            for ns in g_ns:
                if ns not in unit_ns:
                    unit_ns.append(ns)
            unit_aliases.update(g_ali)
            imported_ns, aliases = self._extract_file_usings(
                root_node, src, rel_path, known_fqs, known_ns, references, unresolved_refs
            )
            unit_file_entries.append((rel_path, full_path, imported_ns, aliases))
            raw_local_members.extend(self._collect_tree_member_types(root_node, src))
            file_is_test = is_test_path(rel_path, csharp_test_dirs=csharp_test_dirs)
            if not file_is_test:
                non_test_paths.append((rel_path, full_path))
            for tnode, child_fq, _tname, current_ns in _walk_types(root_node, src):
                if not file_is_test:
                    tbody = tnode.child_by_field_name("body")
                    if tbody is not None:
                        for member in tbody.children:
                            if member.type == "method_declaration":
                                mname = _text(member.child_by_field_name("name"), src).strip()
                                if mname and _has_refusal_pattern(member, src):
                                    refusal_methods.add(f"{child_fq}.{mname}")
                if tnode.type == "class_declaration":
                    _merge_class_meta(class_meta, child_fq, tnode, src)
                base_list = next((c for c in tnode.children if c.type == "base_list"), None)
                for base_node in base_list.named_children if base_list is not None else ():
                    raw_base = _base_type_name(base_node, src)
                    if raw_base:
                        raw_base_entries.append(
                            (
                                False,
                                rel_path,
                                child_fq,
                                tnode.type,
                                raw_base,
                                current_ns,
                                base_node.start_point[0] + 1,
                                imported_ns,
                                aliases,
                            )
                        )
            if not need_mediatr and any(tok in src for tok in _MEDIATR_DISPATCH_BYTES):
                need_mediatr = True
            keep_tree = False
            if (
                include_tests or not is_test_path(rel_path, csharp_test_dirs=csharp_test_dirs)
            ) and any(m in src for m in route_conv_markers):
                route_conv_raw.append((rel_path, src, root_node, imported_ns, aliases))
                keep_tree = True
            if any(m in src for m in mediatr_markers):
                mediatr_raw.append((rel_path, src, root_node, imported_ns, aliases))
                keep_tree = True
            if not is_test_path(rel_path, csharp_test_dirs=csharp_test_dirs) and (
                b"SubstituteApiVersionInUrl" in src or b"SubstitutionFormat" in src
            ):
                api_version_raw.append((rel_path, src, root_node))
                keep_tree = True
            if not has_ext_in_ctx and b"this " in src:
                ext_method_raw.append((root_node, src))
                keep_tree = True
            if not keep_tree:
                del tree, root_node, src

        for (
            is_sib,
            rel_path,
            child_fq,
            tnode_type,
            raw_base,
            current_ns,
            base_line,
            raw_imp,
            raw_ali,
        ) in raw_base_entries:
            eff_imp, eff_ali = self._merge_unit_usings(raw_imp, raw_ali, unit_ns, unit_aliases)
            target_fq = self._resolve_base(
                raw_base, current_ns, eff_imp, eff_ali, known_fqs, type_by_name
            )
            base_map.setdefault(child_fq, []).append(target_fq)
            if is_sib:
                continue
            tkind = type_kinds.get(target_fq)
            simple = target_fq.rsplit(".", 1)[-1]
            is_iface = tkind == "interface" or (
                tkind is None and len(simple) >= 2 and simple[0] == "I" and simple[1].isupper()
            )
            rel_kind = (
                "implements" if is_iface and tnode_type != "interface_declaration" else "extends"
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
                        "line": base_line,
                        "tier": "tree-sitter",
                    }
                )

        for owner_fq, mname, raw_t, m_ns, m_imp, m_ali in raw_local_members:
            eff_m_imp, eff_m_ali = self._merge_unit_usings(m_imp, m_ali, unit_ns, unit_aliases)
            member_types.setdefault(
                (owner_fq, mname),
                self._resolve_base(raw_t, m_ns, eff_m_imp, eff_m_ali, known_fqs, type_by_name),
            )

        route_conv_merged = [
            (r, s, rn, *self._merge_unit_usings(imp, ali, unit_ns, unit_aliases))
            for r, s, rn, imp, ali in route_conv_raw
        ]
        global_prefixes, group_convs = _collect_global_route_conventions(
            self,
            route_conv_merged,
            base_map,
            known_fqs,
            type_by_name,
            str(unit.metadata.get("root_namespace") or ""),
            include_tests=include_tests,
            csharp_test_dirs=csharp_test_dirs,
        )
        route_conv_raw.clear()
        route_conv_merged.clear()

        known_type_fqs: set[str] = set(type_kinds)
        mediatr_handlers: dict[str, list[str]] = {}
        if need_mediatr:
            seen_paths = [
                (r, b"", None, [], {}) for r, *_ in (*unit_file_entries, *sibling_using_entries)
            ]
            extra_trees = self._extra_unit_trees(
                repo_root,
                seen_paths,  # type: ignore[arg-type]
                [],
                symbol_context,
                known_type_fqs,
                mediatr_markers,
            )
            all_trees = [
                (rnode, rsrc, *self._merge_unit_usings(imp, ali, unit_ns, unit_aliases))
                for _r, rsrc, rnode, imp, ali in mediatr_raw
            ] + extra_trees
            for rnode, rsrc, imp, ali in all_trees:
                if any(m in rsrc for m in mediatr_markers):
                    self._collect_mediatr_handlers(
                        rnode,
                        rsrc,
                        imp,
                        ali,
                        known_fqs,
                        known_type_fqs,
                        type_by_name,
                        methods_by_type,
                        base_map,
                        mediatr_handlers,
                    )
        mediatr_raw.clear()

        ext_methods: dict[str, list[tuple[str, str]]] = {}
        if has_ext_in_ctx:
            ext_methods = symbol_context["csharp_ext_methods"]  # type: ignore[index]
        else:
            for rnode, rsrc in ext_method_raw:
                self._collect_extension_methods(
                    rnode, rsrc, known_fqs, known_type_fqs, type_by_name, ext_methods
                )
        ext_method_raw.clear()

        substitute_api_version = _unit_substitutes_api_version_in_url(api_version_raw)
        api_version_raw.clear()

        for rel_path, full_path, raw_imp, raw_ali in unit_file_entries:
            try:
                src = full_path.read_bytes()
            except OSError:
                continue
            tree = self._parser.parse(src)
            root_node = tree.root_node
            imported_ns, aliases = self._merge_unit_usings(raw_imp, raw_ali, unit_ns, unit_aliases)
            cols = LineColumns(src)
            is_test = not include_tests and is_test_path(
                rel_path, csharp_test_dirs=csharp_test_dirs
            )
            for tnode, child_fq, tname, current_ns in _walk_types(root_node, src):
                self._extract_type_calls(
                    tnode,
                    src,
                    rel_path,
                    child_fq,
                    current_ns,
                    imported_ns,
                    aliases,
                    known_fqs,
                    type_by_name,
                    methods_by_type,
                    base_map,
                    member_types,
                    references,
                    known_type_fqs=known_type_fqs,
                    mediatr_handlers=mediatr_handlers,
                    ext_methods=ext_methods,
                )
                if not is_test and tnode.type == "class_declaration":
                    _extract_controller_entrypoints(
                        tnode,
                        src,
                        rel_path,
                        child_fq,
                        tname,
                        cols,
                        class_meta,
                        base_map,
                        entrypoints,
                        global_prefixes=global_prefixes,
                        substitute_api_version=substitute_api_version,
                    )
                    _extract_non_http_class_entrypoints(
                        tnode,
                        src,
                        rel_path,
                        child_fq,
                        tname,
                        cols,
                        class_meta,
                        base_map,
                        entrypoints,
                    )
                    tbody = tnode.child_by_field_name("body")
                    if tbody is not None:
                        group_prefix = _endpoint_group_prefix(
                            tnode, tname, child_fq, src, base_map, group_convs, class_meta
                        )
                        for member in tbody.children:
                            if member.type != "method_declaration":
                                continue
                            mname = _text(member.child_by_field_name("name"), src).strip()
                            mbody = member.child_by_field_name("body") or next(
                                (c for c in member.children if c.type == "arrow_expression_clause"),
                                None,
                            )
                            if mbody is not None:
                                init_groups = _initial_route_groups(member, src, group_prefix)
                                _extract_minimal_api_entrypoints(
                                    self,
                                    [mbody],
                                    src,
                                    rel_path,
                                    cols,
                                    child_fq,
                                    f"{child_fq}.{mname}" if mname else child_fq,
                                    current_ns,
                                    imported_ns,
                                    aliases,
                                    known_fqs,
                                    type_by_name,
                                    methods_by_type,
                                    base_map,
                                    entrypoints,
                                    initial_groups=init_groups,
                                )

            global_stmts = _global_statements(root_node, src)
            if global_stmts:
                primary_ns_gs = _primary_namespace(
                    root_node, src, str(unit.metadata.get("root_namespace") or "")
                )

                def _res_gs_type(
                    raw: str,
                    _ns: str = primary_ns_gs,
                    _imp: list[str] = imported_ns,
                    _ali: dict[str, str] = aliases,
                ) -> str:
                    cleaned = _strip_generics(raw).rstrip("?")
                    if not cleaned or cleaned == "var":
                        return ""
                    return self._resolve_base(cleaned, _ns, _imp, _ali, known_fqs, type_by_name)

                prog_type_fq, prog_main_fq = _program_fqnames(unit)
                gs_env: dict[str, str] = {}
                for gs in global_stmts:
                    self._walk_method_calls(
                        gs,
                        src,
                        rel_path,
                        prog_type_fq,
                        prog_main_fq,
                        gs_env,
                        _res_gs_type,
                        known_fqs,
                        methods_by_type,
                        base_map,
                        member_types,
                        references,
                        mediatr_handlers=mediatr_handlers,
                        ext_methods=ext_methods,
                    )
                if not is_test:
                    first_gs = global_stmts[0]
                    entrypoints.append(
                        {
                            "kind": "main",
                            "name": "Program",
                            "method": None,
                            "route_or_trigger": "Program",
                            "file_path": rel_path,
                            "line": first_gs.start_point[0] + 1,
                            "col": cols.col(first_gs.start_point[0], first_gs.start_point[1]),
                            "symbol_fqname": prog_main_fq,
                            "auth_symbols_json": "[]",
                        }
                    )
                    _extract_minimal_api_entrypoints(
                        self,
                        global_stmts,
                        src,
                        rel_path,
                        cols,
                        prog_type_fq,
                        prog_main_fq,
                        primary_ns_gs,
                        imported_ns,
                        aliases,
                        known_fqs,
                        type_by_name,
                        methods_by_type,
                        base_map,
                        entrypoints,
                    )

            primary_ns = _primary_namespace(
                root_node, src, str(unit.metadata.get("root_namespace") or "")
            )
            file_imports = dict(aliases)
            for ns in imported_ns:
                file_imports.setdefault(ns.rsplit(".", 1)[-1], ns)
            facts.extend(
                extract_facts(
                    "csharp",
                    rel_path,
                    src,
                    root_node,
                    primary_ns,
                    imports=file_imports,
                    known_fqnames=known_fqs,
                    known_names={k: v[0] for k, v in type_by_name.items() if len(v) == 1},
                )
            )

        unit_auth = (
            _analyze_unit_auth(non_test_paths, self._parser)
            if any(ep.get("kind") == "http" for ep in entrypoints)
            else _UnitAuthView()
        )

        infra_artifacts: list[dict[str, Any]] = []
        for ep in entrypoints:
            is_allow_anon = bool(ep.pop("allow_anonymous", 0))
            ep_kind = ep.pop("_ep_kind", "")
            ep_auth_unproven = bool(ep.pop("_ep_auth_unproven", False))
            if ep.get("kind") == "http":
                if ep_kind == "minimal" and not ep_auth_unproven:
                    sym_fq = str(ep.get("symbol_fqname") or "")
                    if sym_fq in refusal_methods:
                        ep_auth_unproven = True
                if ep_kind == "controller" and not is_allow_anon:
                    extra_auth: list[str] = []
                    if unit_auth.controllers_require_auth:
                        extra_auth.append("RequireAuthorization")
                    if unit_auth.has_global_authorize_filter:
                        extra_auth.append("AuthorizeFilter")
                    if extra_auth:
                        cur_auth = parse_auth_symbols(ep.get("auth_symbols_json"))
                        ep["auth_symbols_json"] = json.dumps(
                            list(dict.fromkeys([*cur_auth, *extra_auth]))
                        )
                if parse_auth_symbols(ep.get("auth_symbols_json")):
                    ep["auth_status"] = AUTH_STATUS_PROTECTED
                    ep["auth_status_reason"] = None
                elif is_allow_anon:
                    ep["auth_status"] = AUTH_STATUS_PUBLIC
                    ep["auth_status_reason"] = None
                elif (
                    ep_auth_unproven
                    or not unit_auth.has_startup
                    or unit_auth.has_fallback_policy
                    or unit_auth.has_unknown_auth_config
                    or unit_auth.has_unproven_conventions_or_filters
                    or unit_auth.has_refusing_or_unreadable_middleware
                ):
                    ep["auth_status"] = AUTH_STATUS_NOT_DETERMINED
                    ep["auth_status_reason"] = (
                        AUTH_REASON_SETTING_DEPENDENT
                        if (unit_auth.has_fallback_policy or unit_auth.has_unknown_auth_config)
                        else AUTH_REASON_UNRESOLVED_GUARD
                    )
                else:
                    ep["auth_status"] = AUTH_STATUS_PUBLIC
                    ep["auth_status_reason"] = None
            if is_allow_anon:
                infra_artifacts.append(
                    {
                        "kind": "allow_anonymous_route",
                        "file_path": ep["file_path"],
                        "line": ep["line"],
                        "summary_json": json.dumps(
                            {
                                "method": ep.get("method") or "",
                                "route": ep.get("route_or_trigger") or "",
                                "symbol_fqname": ep.get("symbol_fqname") or "",
                            },
                            sort_keys=True,
                        ),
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
            entrypoints=entrypoints,
            infra_artifacts=infra_artifacts,
            facts=facts,
            symbol_relations=relations,
        )

    @classmethod
    def _resolve_type_in_scope(
        cls,
        raw: str,
        owner_fq: str,
        current_ns: str,
        imported_ns: list[str],
        aliases: dict[str, str],
        known_fqs: set[str],
        type_by_name: dict[str, list[str]],
        known_type_fqs: set[str],
    ) -> str:
        """Resolve a type name checking enclosing type scopes before namespaces."""
        cleaned = _strip_generics(raw).rstrip("?")
        if not cleaned or cleaned == "var":
            return ""
        if "." not in cleaned and owner_fq:
            cur = owner_fq
            while cur and cur != current_ns:
                cand = f"{cur}.{cleaned}"
                if cand in known_type_fqs:
                    return cand
                if "." not in cur:
                    break
                cur = cur.rsplit(".", 1)[0]
        return cls._resolve_base(cleaned, current_ns, imported_ns, aliases, known_fqs, type_by_name)

    def _collect_mediatr_handlers(
        self,
        root_node: Node,
        src: bytes,
        imported_ns: list[str],
        aliases: dict[str, str],
        known_fqs: set[str],
        known_type_fqs: set[str],
        type_by_name: dict[str, list[str]],
        methods_by_type: dict[str, dict[str, str]],
        base_map: dict[str, list[str]],
        mediatr_handlers: dict[str, list[str]],
    ) -> None:
        """Map MediatR request/notification types to handler ``Handle`` method fqnames."""
        for tnode, child_fq, _tname, current_ns in _walk_types(root_node, src):
            base_list = next((c for c in tnode.children if c.type == "base_list"), None)
            if base_list is None:
                continue
            for base_node in base_list.named_children:
                gnode = (
                    base_node
                    if base_node.type == "generic_name"
                    else next(
                        (c for c in base_node.named_children if c.type == "generic_name"),
                        None,
                    )
                )
                if gnode is None:
                    continue
                id_node = next((c for c in gnode.named_children if c.type == "identifier"), None)
                iface_name = _text(id_node, src).strip()
                if iface_name not in _MEDIATR_HANDLER_IFACES:
                    continue
                targs = next(
                    (c for c in gnode.named_children if c.type == "type_argument_list"), None
                )
                if targs is None or not targs.named_children:
                    continue
                req_fq = self._resolve_type_in_scope(
                    _text(targs.named_children[0], src),
                    child_fq,
                    current_ns,
                    imported_ns,
                    aliases,
                    known_fqs,
                    type_by_name,
                    known_type_fqs,
                )
                handle_fq = (
                    self._resolve_method_on_type(child_fq, "Handle", methods_by_type, base_map)
                    or f"{child_fq}.Handle"
                )
                if req_fq and handle_fq in known_fqs:
                    bucket = mediatr_handlers.setdefault(req_fq, [])
                    if handle_fq not in bucket:
                        bucket.append(handle_fq)

    def _extra_unit_trees(
        self,
        repo_root: Path,
        parsed_files: list[tuple[str, bytes, Node, list[str], dict[str, str]]],
        sibling_parsed: list[tuple[str, bytes, Node, list[str], dict[str, str]]],
        symbol_context: dict[str, Any] | None,
        known_type_fqs: set[str],
        markers: tuple[bytes, ...],
    ) -> list[tuple[Node, bytes, list[str], dict[str, str]]]:
        if not symbol_context or not markers:
            return []
        seen = {r for r, *_ in parsed_files} | {r for r, *_ in sibling_parsed}
        out: list[tuple[Node, bytes, list[str], dict[str, str]]] = []
        for frec in symbol_context.get("file_records", {}).get("csharp", ()):
            frel = str(frec.get("path") or frec.get("file_path") or "")
            if not frel or frel in seen:
                continue
            seen.add(frel)
            try:
                raw = (repo_root / frel).read_bytes()
            except OSError:
                continue
            if not any(m in raw for m in markers):
                continue
            tree = self._parser.parse(raw)
            imp, ali = self._collect_usings_only(tree.root_node, raw)
            out.append((tree.root_node, raw, imp, ali))
            for _tn, tfq, _tnm, _ns in _walk_types(tree.root_node, raw):
                known_type_fqs.add(tfq)
        return out

    def _collect_extension_methods(
        self,
        root_node: Node,
        src: bytes,
        known_fqs: set[str],
        known_type_fqs: set[str],
        type_by_name: dict[str, list[str]],
        ext_methods: dict[str, list[tuple[str, str]]],
    ) -> None:
        """Map extension method names to ``(receiver_type_fq, method_fq)`` pairs."""
        for (
            mname,
            m_fq,
            raw_recv,
            child_fq,
            current_ns,
            imported_ns,
            aliases,
        ) in self._collect_tree_extension_methods(root_node, src):
            if m_fq not in known_fqs:
                continue
            recv_fq = self._resolve_type_in_scope(
                raw_recv,
                child_fq,
                current_ns,
                imported_ns,
                aliases,
                known_fqs,
                type_by_name,
                known_type_fqs,
            )
            bucket = ext_methods.setdefault(mname, [])
            if (recv_fq, m_fq) not in bucket:
                bucket.append((recv_fq, m_fq))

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
        if raw_base in known_fqs or raw_base in _EXTERNAL_LIB_FQNS:
            return raw_base
        scope_ns: list[str] = []
        ns_cur = current_ns
        while ns_cur:
            scope_ns.append(ns_cur)
            ns_cur = ns_cur.rsplit(".", 1)[0] if "." in ns_cur else ""
        scope_ns.extend(imported_ns)
        if "." not in raw_base:
            for ns in scope_ns:
                if ns and f"{ns}.{raw_base}" in known_fqs:
                    return f"{ns}.{raw_base}"
            for ns in scope_ns:
                if ext := _EXTERNAL_LIB_TYPES.get((ns, raw_base)):
                    return ext
            matches = type_by_name.get(raw_base, [])
            if len(matches) == 1:
                return matches[0]
        else:
            for ns in scope_ns:
                if ns and f"{ns}.{raw_base}" in known_fqs:
                    return f"{ns}.{raw_base}"
                if ns and f"{ns}.{raw_base}" in _EXTERNAL_LIB_FQNS:
                    return f"{ns}.{raw_base}"
        return raw_base

    @staticmethod
    def _unit_csproj_usings(unit: IndexUnit) -> list[str]:
        meta = unit.metadata if isinstance(unit.metadata, dict) else {}
        ns: list[str] = []
        if meta.get("implicit_usings"):
            ns.extend(_IMPLICIT_USING_NS)
        for item in meta.get("using_namespaces") or ():
            if isinstance(item, str) and item and item not in ns:
                ns.append(item)
        return ns

    @staticmethod
    def _merge_unit_usings(
        imported_ns: list[str],
        aliases: dict[str, str],
        unit_ns: list[str],
        unit_aliases: dict[str, str],
    ) -> tuple[list[str], dict[str, str]]:
        eff_ns = list(dict.fromkeys([*imported_ns, *unit_ns])) if unit_ns else imported_ns
        eff_aliases = {**unit_aliases, **aliases} if unit_aliases else aliases
        return eff_ns, eff_aliases

    @staticmethod
    def _collect_global_usings(root: Node, src: bytes) -> tuple[list[str], dict[str, str]]:
        global_ns: list[str] = []
        global_aliases: dict[str, str] = {}
        kinds = ("identifier", "qualified_name", "generic_name")
        for child in _iter_using_directives(root):
            if not any(c.type == "global" for c in child.children):
                continue
            if any(c.type == "static" for c in child.children):
                continue
            alias_node = child.child_by_field_name("name")
            tnode = next(
                (c for c in child.named_children if c != alias_node and c.type in kinds), None
            )
            target = _text(tnode, src).strip()
            if not target:
                continue
            if alias_node is not None:
                global_aliases[_text(alias_node, src).strip()] = target
            else:
                global_ns.append(target)
        return global_ns, global_aliases

    @staticmethod
    def _collect_usings_only(root: Node, src: bytes) -> tuple[list[str], dict[str, str]]:
        imported_ns: list[str] = []
        aliases: dict[str, str] = {}
        kinds = ("identifier", "qualified_name", "generic_name")
        for child in _iter_using_directives(root):
            alias_node = child.child_by_field_name("name")
            tnode = next(
                (c for c in child.named_children if c != alias_node and c.type in kinds), None
            )
            target = _text(tnode, src).strip()
            if not target:
                continue
            if alias_node is not None:
                aliases[_text(alias_node, src).strip()] = target
            else:
                imported_ns.append(target)
        return imported_ns, aliases

    @staticmethod
    def _resolve_method_on_type(
        start: str | Iterable[str],
        method_name: str,
        methods_by_type: dict[str, dict[str, str]],
        base_map: dict[str, list[str]],
    ) -> str | None:
        queue = [start] if isinstance(start, str) else list(start)
        seen: set[str] = set()
        while queue:
            cur = queue.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            hit = methods_by_type.get(cur, {}).get(method_name)
            if hit:
                return hit
            queue.extend(base_map.get(cur, ()))
        return None

    @staticmethod
    def _bind_params(plist: Node | None, src: bytes, res_type: Any, env: dict[str, str]) -> None:
        if plist is None:
            return
        if plist.type in ("implicit_parameter", "identifier"):
            pname = _text(plist, src).strip()
            if pname:
                env.pop(pname, None)
            return
        for p in plist.named_children:
            if p.type == "parameter":
                pname = _text(p.child_by_field_name("name"), src).strip()
                if not pname:
                    continue
                ptype = res_type(_text(p.child_by_field_name("type"), src))
                if ptype:
                    env[pname] = ptype
                else:
                    env.pop(pname, None)
            elif p.type in ("implicit_parameter", "identifier"):
                pname = _text(p, src).strip()
                if pname:
                    env.pop(pname, None)

    @staticmethod
    def _lookup_member_type(
        start_type: str | Iterable[str],
        member_name: str,
        member_types: dict[tuple[str, str], str],
        base_map: dict[str, list[str]],
        res_type: Any,
        known_fqs: set[str],
    ) -> str:
        starts = [start_type] if isinstance(start_type, str) else list(start_type)
        for st in starts:
            if not st:
                continue
            for anc in _ancestors_bfs(st, base_map):
                hit = member_types.get((anc, member_name))
                if hit:
                    return hit if hit in known_fqs else res_type(hit)
        return ""

    @staticmethod
    def _resolve_invocation_return_type(
        inv_node: Node,
        src: bytes,
        env: dict[str, str],
        res_type: Any,
        *,
        owner_fq: str = "",
        member_types: dict[tuple[str, str], str] | None = None,
        base_map: dict[str, list[str]] | None = None,
        known_fqs: set[str] | None = None,
    ) -> str:
        """Resolve the return type of an ``invocation_expression`` (DI, member, or external lib)."""
        fn = inv_node.child_by_field_name("function")
        recv_txt = ""
        name_node: Node | None = None
        if fn is not None and fn.type in (
            "member_access_expression",
            "conditional_access_expression",
        ):
            recv_txt, name_node = _split_member_access(fn, src)
        gnode = (
            fn
            if fn is not None and fn.type == "generic_name"
            else (name_node if name_node is not None and name_node.type == "generic_name" else None)
        )
        if gnode is not None:
            id_n = next((c for c in gnode.named_children if c.type == "identifier"), None)
            targs = next((c for c in gnode.named_children if c.type == "type_argument_list"), None)
            if (
                _text(id_n, src).strip() in ("GetRequiredService", "GetService")
                and targs is not None
                and targs.named_children
            ):
                return res_type(_text(targs.named_children[0], src))
        if member_types is None or base_map is None or known_fqs is None:
            return ""
        if fn is not None and fn.type in ("identifier", "generic_name") and owner_fq:
            return CSharpPlugin._lookup_member_type(
                owner_fq,
                _strip_generics(_text(fn, src)),
                member_types,
                base_map,
                res_type,
                known_fqs,
            )
        if fn is not None and fn.type in (
            "member_access_expression",
            "conditional_access_expression",
        ):
            if recv_txt == "base":
                recv_t: str | list[str] = base_map.get(owner_fq, []) if owner_fq else []
            elif recv_txt == "this":
                recv_t = owner_fq
            else:
                recv_t = CSharpPlugin._resolve_receiver_chain(
                    recv_txt, env, member_types, base_map, res_type, known_fqs
                )
            mname = _strip_generics(_text(name_node, src))
            if recv_t and mname:
                if isinstance(recv_t, str) and (
                    ext_ret := _EXTERNAL_METHOD_RETURNS.get((recv_t, mname))
                ):
                    return ext_ret
                return CSharpPlugin._lookup_member_type(
                    recv_t, mname, member_types, base_map, res_type, known_fqs
                )
        return ""

    @staticmethod
    def _bind_var_decl(
        vdecl: Node | None,
        src: bytes,
        res_type: Any,
        env: dict[str, str],
        *,
        owner_fq: str = "",
        member_types: dict[tuple[str, str], str] | None = None,
        base_map: dict[str, list[str]] | None = None,
        known_fqs: set[str] | None = None,
    ) -> None:
        if vdecl is None:
            return
        declared = res_type(_unwrap_task_type(_text(vdecl.child_by_field_name("type"), src)))
        for decl in vdecl.named_children:
            if decl.type != "variable_declarator":
                continue
            vname = _text(decl.child_by_field_name("name"), src).strip()
            val = decl.child_by_field_name("value") or next(
                (
                    c
                    for c in decl.named_children
                    if c.type
                    in (
                        "object_creation_expression",
                        "member_access_expression",
                        "conditional_access_expression",
                        "invocation_expression",
                        "await_expression",
                    )
                ),
                None,
            )
            if val is not None and val.type == "await_expression" and val.named_children:
                val = val.named_children[0]
            vtype = declared
            if val is not None and val.type == "object_creation_expression":
                vtype = res_type(_text(val.child_by_field_name("type"), src))
            elif (
                not declared
                and val is not None
                and val.type in ("member_access_expression", "conditional_access_expression")
                and member_types is not None
                and base_map is not None
                and known_fqs is not None
            ):
                vtype = CSharpPlugin._resolve_receiver_chain(
                    _text(val, src), env, member_types, base_map, res_type, known_fqs
                )
            elif not declared and val is not None and val.type == "invocation_expression":
                vtype = CSharpPlugin._resolve_invocation_return_type(
                    val,
                    src,
                    env,
                    res_type,
                    owner_fq=owner_fq,
                    member_types=member_types,
                    base_map=base_map,
                    known_fqs=known_fqs,
                )
            if vname and vtype:
                env[vname] = vtype

    @staticmethod
    def _resolve_receiver_chain(
        recv_txt: str,
        env: dict[str, str],
        member_types: dict[tuple[str, str], str],
        base_map: dict[str, list[str]],
        res_type: Any,
        known_fqs: set[str],
    ) -> str:
        """Resolve a dotted receiver chain across ``env``, ``member_types``, and ``base_map``."""
        cleaned = recv_txt.strip().replace("?.", ".").replace("!.", ".").rstrip("!")
        if cleaned.startswith("this."):
            cleaned = cleaned[5:].strip()
        if not cleaned:
            return ""
        parts = [p.strip().rstrip("!") for p in cleaned.split(".") if p.strip().rstrip("!")]
        if not parts:
            return ""
        if len(parts) == 1:
            seg = parts[0]
            if seg in env:
                return env[seg]
            cand = res_type(seg)
            return cand if cand in known_fqs else ""

        cur_type = env.get(parts[0], "")
        start_idx = 1
        if not cur_type:
            cand = res_type(parts[0])
            if cand in known_fqs:
                cur_type = cand
        if not cur_type:
            for idx in range(len(parts), 1, -1):
                cand = res_type(".".join(parts[:idx]))
                if cand in known_fqs:
                    cur_type = cand
                    start_idx = idx
                    break
        if not cur_type:
            return ""

        for seg in parts[start_idx:]:
            next_type = ""
            for anc in _ancestors_bfs(cur_type, base_map):
                hit = member_types.get((anc, seg))
                if hit:
                    next_type = hit if hit in known_fqs else res_type(hit)
                    break
            if not next_type:
                return ""
            cur_type = next_type
        return cur_type

    def _extract_type_calls(
        self,
        tnode: Node,
        src: bytes,
        rel_path: str,
        type_fq: str,
        current_ns: str,
        imported_ns: list[str],
        aliases: dict[str, str],
        known_fqs: set[str],
        type_by_name: dict[str, list[str]],
        methods_by_type: dict[str, dict[str, str]],
        base_map: dict[str, list[str]],
        member_types: dict[tuple[str, str], str],
        references: list[dict[str, Any]],
        *,
        known_type_fqs: set[str],
        mediatr_handlers: dict[str, list[str]] | None = None,
        ext_methods: dict[str, list[tuple[str, str]]] | None = None,
    ) -> None:
        def _res_type(raw: str) -> str:
            return self._resolve_type_in_scope(
                raw,
                type_fq,
                current_ns,
                imported_ns,
                aliases,
                known_fqs,
                type_by_name,
                known_type_fqs,
            )

        class_env: dict[str, str] = {}
        for ch in tnode.children:
            if ch.type == "parameter_list":
                self._bind_params(ch, src, _res_type, class_env)

        body = tnode.child_by_field_name("body")
        if body is None:
            return
        for member in body.children:
            if member.type == "field_declaration":
                vdecl = next(
                    (c for c in member.named_children if c.type == "variable_declaration"), None
                )
                self._bind_var_decl(vdecl, src, _res_type, class_env)
            elif member.type == "property_declaration":
                pname = _text(member.child_by_field_name("name"), src).strip()
                ptype = _res_type(_text(member.child_by_field_name("type"), src))
                if pname and ptype:
                    class_env[pname] = ptype
            elif member.type == "constructor_declaration":
                ctor_params: dict[str, str] = {}
                self._bind_params(
                    member.child_by_field_name("parameters"), src, _res_type, ctor_params
                )
                cbody = member.child_by_field_name("body")
                if cbody is not None:
                    stack = [cbody]
                    while stack:
                        cur = stack.pop()
                        if cur.type == "assignment_expression":
                            lhs = (
                                _text(cur.child_by_field_name("left"), src)
                                .strip()
                                .removeprefix("this.")
                            )
                            rhs = cur.child_by_field_name("right")
                            if (
                                rhs is not None
                                and rhs.type == "binary_expression"
                                and _text(rhs.child_by_field_name("operator"), src).strip() == "??"
                                and rhs.named_children
                            ):
                                rhs = rhs.child_by_field_name("left") or rhs.named_children[0]
                            if rhs is not None and rhs.type == "identifier":
                                rname = _text(rhs, src).strip()
                                if rname in ctor_params and lhs and lhs not in class_env:
                                    class_env[lhs] = ctor_params[rname]
                        stack.extend(cur.children)

        for member in body.children:
            if member.type not in ("method_declaration", "constructor_declaration"):
                continue
            mname = _text(member.child_by_field_name("name"), src).strip()
            if not mname:
                continue
            enclosing_fq = f"{type_fq}.{mname}"
            env = dict(class_env)
            self._bind_params(member.child_by_field_name("parameters"), src, _res_type, env)
            mbody = member.child_by_field_name("body") or next(
                (c for c in member.children if c.type == "arrow_expression_clause"), None
            )
            if mbody is not None:
                self._walk_method_calls(
                    mbody,
                    src,
                    rel_path,
                    type_fq,
                    enclosing_fq,
                    env,
                    _res_type,
                    known_fqs,
                    methods_by_type,
                    base_map,
                    member_types,
                    references,
                    mediatr_handlers=mediatr_handlers,
                    ext_methods=ext_methods,
                )

    def _walk_method_calls(
        self,
        mbody: Node,
        src: bytes,
        rel_path: str,
        type_fq: str,
        enclosing_fq: str,
        env: dict[str, str],
        res_type: Any,
        known_fqs: set[str],
        methods_by_type: dict[str, dict[str, str]],
        base_map: dict[str, list[str]],
        member_types: dict[tuple[str, str], str],
        references: list[dict[str, Any]],
        *,
        mediatr_handlers: dict[str, list[str]] | None = None,
        ext_methods: dict[str, list[tuple[str, str]]] | None = None,
    ) -> None:
        stack: list[tuple[Node, dict[str, str]]] = [(mbody, env)]
        while stack:
            cur, cur_env = stack.pop()
            if cur.type in ("lambda_expression", "parenthesized_lambda_expression"):
                child_env = dict(cur_env)
                plist = (
                    cur.child_by_field_name("parameters")
                    or cur.child_by_field_name("parameter")
                    or next(
                        (
                            c
                            for c in cur.named_children
                            if c.type in ("parameter_list", "implicit_parameter")
                        ),
                        None,
                    )
                )
                self._bind_params(plist, src, res_type, child_env)
                stack.extend((ch, child_env) for ch in reversed(cur.children))
                continue
            if cur.type == "variable_declaration":
                self._bind_var_decl(
                    cur,
                    src,
                    res_type,
                    cur_env,
                    owner_fq=type_fq,
                    member_types=member_types,
                    base_map=base_map,
                    known_fqs=known_fqs,
                )
            elif cur.type == "object_creation_expression":
                tname = res_type(_text(cur.child_by_field_name("type"), src))
                if tname and tname in known_fqs:
                    simple = tname.rsplit(".", 1)[-1]
                    ctor_fq = f"{tname}.{simple}"
                    target = ctor_fq if ctor_fq in known_fqs else tname
                    references.append(
                        {
                            "file_path": rel_path,
                            "line": cur.start_point[0] + 1,
                            "col": cur.start_point[1],
                            "symbol_fqname": target,
                            "ref_kind": "call",
                            "enclosing_fqname": enclosing_fq,
                            "ref_role": "constructor_call",
                        }
                    )
            elif cur.type == "invocation_expression":
                fn = cur.child_by_field_name("function")
                target_fq: str | None = None
                if fn is not None and fn.type in ("identifier", "generic_name"):
                    target_fq = self._resolve_method_on_type(
                        type_fq, _strip_generics(_text(fn, src)), methods_by_type, base_map
                    )
                elif fn is not None and fn.type in (
                    "member_access_expression",
                    "conditional_access_expression",
                ):
                    recv_txt, name_node = _split_member_access(fn, src)
                    m_name = _strip_generics(_text(name_node, src))
                    recv_node = fn.child_by_field_name("expression")
                    if recv_txt == "base":
                        start_types: str | list[str] = base_map.get(type_fq, [])
                    elif recv_txt == "this":
                        start_types = type_fq
                    elif recv_node is not None and recv_node.type == "invocation_expression":
                        start_types = self._resolve_invocation_return_type(
                            recv_node,
                            src,
                            cur_env,
                            res_type,
                            owner_fq=type_fq,
                            member_types=member_types,
                            base_map=base_map,
                            known_fqs=known_fqs,
                        )
                    else:
                        start_types = self._resolve_receiver_chain(
                            recv_txt, cur_env, member_types, base_map, res_type, known_fqs
                        )
                    if start_types and m_name:
                        target_fq = self._resolve_method_on_type(
                            start_types, m_name, methods_by_type, base_map
                        )
                        recv_simple = (
                            start_types.rsplit(".", 1)[-1] if isinstance(start_types, str) else ""
                        )
                        if (
                            mediatr_handlers
                            and m_name in _MEDIATR_DISPATCH_METHODS
                            and recv_simple in _MEDIATR_RECEIVERS
                        ):
                            args = _call_args(cur)
                            if args:
                                arg_expr = args[0]
                                if arg_expr.type == "object_creation_expression":
                                    req_fq = res_type(
                                        _text(arg_expr.child_by_field_name("type"), src)
                                    )
                                else:
                                    req_fq = self._resolve_receiver_chain(
                                        _text(arg_expr, src),
                                        cur_env,
                                        member_types,
                                        base_map,
                                        res_type,
                                        known_fqs,
                                    )
                                for handler_fq in mediatr_handlers.get(req_fq, ()):
                                    if handler_fq in known_fqs:
                                        references.append(
                                            {
                                                "file_path": rel_path,
                                                "line": cur.start_point[0] + 1,
                                                "col": cur.start_point[1],
                                                "symbol_fqname": handler_fq,
                                                "ref_kind": "call",
                                                "enclosing_fqname": enclosing_fq,
                                                "ref_role": "mediatr_dispatch",
                                            }
                                        )
                    if (
                        not target_fq
                        and recv_txt != "base"
                        and ext_methods
                        and m_name in ext_methods
                    ):
                        cands = ext_methods[m_name]
                        if isinstance(start_types, str) and start_types:
                            ancs = set(_ancestors_bfs(start_types, base_map))
                            matched = [mfq for rfq, mfq in cands if rfq in ancs]
                            if len(matched) == 1:
                                target_fq = matched[0]
                            elif not matched and len(cands) == 1 and cands[0][0] not in known_fqs:
                                target_fq = cands[0][1]
                        elif len(cands) == 1:
                            target_fq = cands[0][1]
                if target_fq and target_fq in known_fqs:
                    references.append(
                        {
                            "file_path": rel_path,
                            "line": cur.start_point[0] + 1,
                            "col": cur.start_point[1],
                            "symbol_fqname": target_fq,
                            "ref_kind": "call",
                            "enclosing_fqname": enclosing_fq,
                            "ref_role": "method_call",
                        }
                    )
                elif (
                    not target_fq
                    and fn is not None
                    and fn.type in ("member_access_expression", "conditional_access_expression")
                    and isinstance(start_types, str)
                    and start_types in _EXTERNAL_LIB_FQNS
                    and m_name
                ):
                    references.append(
                        {
                            "file_path": rel_path,
                            "line": cur.start_point[0] + 1,
                            "col": cur.start_point[1],
                            "symbol_fqname": f"{start_types}.{m_name}",
                            "ref_kind": "call",
                            "enclosing_fqname": enclosing_fq,
                            "ref_role": "method_call",
                        }
                    )
            stack.extend((ch, cur_env) for ch in reversed(cur.children))


def _unquote_cs(raw: str) -> str:
    s = raw.strip()
    if s.startswith('@"') and s.endswith('"') and len(s) >= 3:
        return s[2:-1].replace('""', '"')
    if s.startswith('"""') and s.endswith('"""') and len(s) >= 6:
        return s[3:-3]
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        return s[1:-1]
    return ""


def _parse_attr_list(node: Node, src: bytes) -> list[dict[str, Any]]:
    attrs: list[dict[str, Any]] = []
    for child in node.children:
        if child.type != "attribute_list":
            continue
        for attr in child.named_children:
            if attr.type != "attribute":
                continue
            raw_name = _text(attr.child_by_field_name("name"), src).strip()
            short = raw_name.rsplit(".", 1)[-1]
            name = short[:-9] if short.endswith("Attribute") and len(short) > 9 else short
            pos: list[str] = []
            raw_pos: list[str] = []
            named: dict[str, str] = {}
            raw_named: dict[str, str] = {}
            arg_list = next(
                (c for c in attr.named_children if c.type == "attribute_argument_list"), None
            )
            for arg in arg_list.named_children if arg_list is not None else ():
                if arg.type != "attribute_argument":
                    continue
                assign = next(
                    (c for c in arg.named_children if c.type == "assignment_expression"), None
                )
                if assign is not None:
                    key = _text(assign.child_by_field_name("left"), src).strip().lower()
                    raw_val = _text(assign.child_by_field_name("right"), src).strip()
                    val = _unquote_cs(raw_val)
                    if key:
                        named[key] = val
                        raw_named[key] = raw_val
                    continue
                name_node = arg.child_by_field_name("name")
                if name_node is not None:
                    key = _text(name_node, src).strip().lower()
                    val_node = next((c for c in arg.named_children if c != name_node), None)
                    if key:
                        raw_val = _text(val_node, src).strip()
                        named[key] = _unquote_cs(raw_val)
                        raw_named[key] = raw_val
                    continue
                colon = next((c for c in arg.named_children if c.type == "name_colon"), None)
                if colon is not None:
                    key = _text(colon.named_children[0] if colon.named_children else colon, src)
                    val_node = next((c for c in arg.named_children if c != colon), None)
                    raw_val = _text(val_node, src).strip()
                    named[key.strip().lower()] = _unquote_cs(raw_val)
                    raw_named[key.strip().lower()] = raw_val
                    continue
                if len(arg.named_children) == 2 and arg.named_children[0].type == "identifier":
                    key = _text(arg.named_children[0], src).strip().lower()
                    if key:
                        raw_val = _text(arg.named_children[1], src).strip()
                        named[key] = _unquote_cs(raw_val)
                        raw_named[key] = raw_val
                    continue
                raw_val = _text(arg, src).strip()
                pos.append(_unquote_cs(raw_val))
                raw_pos.append(raw_val)
            attrs.append(
                {
                    "name": name,
                    "raw": _text(attr, src).strip(),
                    "pos": pos,
                    "raw_pos": raw_pos,
                    "named": named,
                    "raw_named": raw_named,
                }
            )
    return attrs


def _attr_arg(attr: dict[str, Any], named_key: str, default: str = "") -> str:
    pos = attr["pos"]
    if pos and pos[0]:
        return pos[0]
    return attr["named"].get(named_key, "") or default


_API_VERSION_N_ZERO_RE = re.compile(r"^(\d+)\.0(-.+)?$")


def _api_version_arg_info(attr: dict[str, Any]) -> tuple[str, bool]:
    """Return ``(version, is_numeric_literal)`` from string or numeric attribute arguments."""
    pos = attr["pos"]
    raw_pos = attr.get("raw_pos", ())
    if pos and pos[0]:
        is_num = bool(raw_pos and _NUMERIC_VERSION_RE.match(raw_pos[0]))
        return pos[0], is_num
    if len(raw_pos) >= 2 and raw_pos[0].isdigit() and raw_pos[1].isdigit():
        return f"{raw_pos[0]}.{raw_pos[1]}", False
    if raw_pos and _NUMERIC_VERSION_RE.match(raw_pos[0]):
        return raw_pos[0], True
    if ver := attr["named"].get("version", ""):
        raw_ver = attr.get("raw_named", {}).get("version", "")
        return ver, bool(raw_ver and _NUMERIC_VERSION_RE.match(raw_ver))
    raw_named = attr.get("raw_named", {})
    if (ver_raw := raw_named.get("version", "")) and _NUMERIC_VERSION_RE.match(ver_raw):
        return ver_raw, True
    if (maj := raw_named.get("majorversion", "")) and maj.isdigit():
        if (min_v := raw_named.get("minorversion", "")) and min_v.isdigit():
            return f"{maj}.{min_v}", False
        return maj, False
    return "", False


def _format_api_version(ver: str, is_numeric: bool, substitute: bool) -> str:
    """Format an API version for ``{version:apiVersion}`` when ``VVV`` substitution is active."""
    if not substitute:
        return ver
    if is_numeric and "." in ver:
        whole, frac = ver.split(".", 1)
        frac = frac.rstrip("0")
        return f"{whole}.{frac}" if frac else whole
    if match := _API_VERSION_N_ZERO_RE.match(ver):
        return f"{match.group(1)}{match.group(2) or ''}"
    return ver


def _unit_substitutes_api_version_in_url(
    non_test_files: list[tuple[str, bytes, Node]],
) -> bool:
    """Return True when the project sets ``SubstituteApiVersionInUrl = true`` with ``VVV``."""
    saw_sub_true = False
    saw_sub_other = False
    saw_fmt_other = False
    for _rel, src, root in non_test_files:
        if b"SubstituteApiVersionInUrl" not in src and b"SubstitutionFormat" not in src:
            continue
        for node in _iter_nodes(root):
            if node.type != "assignment_expression":
                continue
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                continue
            if left.type == "member_access_expression":
                prop = _text(left.child_by_field_name("name"), src).strip()
            elif left.type == "identifier":
                prop = _text(left, src).strip()
            else:
                continue
            if prop == "SubstituteApiVersionInUrl":
                if right.type == "boolean_literal" and _text(right, src).strip() == "true":
                    saw_sub_true = True
                else:
                    saw_sub_other = True
            elif prop == "SubstitutionFormat":
                if (
                    right.type
                    in ("string_literal", "verbatim_string_literal", "raw_string_literal")
                    and _unquote_cs(_text(right, src)) == "VVV"
                ):
                    continue
                saw_fmt_other = True
    return saw_sub_true and not saw_sub_other and not saw_fmt_other


_KNOWN_SAFE_CLASS_ATTRS: frozenset[str] = frozenset(
    {
        "ApiController",
        "Controller",
        "NonController",
        "Route",
        "Area",
        "ApiVersion",
        "ApiVersionNeutral",
        "Produces",
        "Consumes",
        "ProducesResponseType",
        "ProducesDefaultResponseType",
        "ResponseCache",
        "ApiExplorerSettings",
        "Tags",
        "EndpointSummary",
        "EndpointDescription",
        "EndpointName",
        "EnableCors",
        "DisableCors",
        "RequestSizeLimit",
        "DisableRequestSizeLimit",
        "RequestFormLimits",
        "EnableRateLimiting",
        "DisableRateLimiting",
        "ValidateAntiForgeryToken",
        "IgnoreAntiforgeryToken",
        "AutoValidateAntiforgeryToken",
        "OutputCache",
        "SwaggerOperation",
        "SwaggerResponse",
        "SwaggerTag",
        "EnableQuery",
        "ExcludeFromCodeCoverage",
        "Obsolete",
    }
)

_KNOWN_SAFE_METHOD_ATTRS: frozenset[str] = frozenset(
    {
        "NonAction",
        "Route",
        "ActionName",
        "HttpGet",
        "HttpPost",
        "HttpPut",
        "HttpDelete",
        "HttpPatch",
        "HttpHead",
        "HttpOptions",
        "AcceptVerbs",
        "MapToApiVersion",
        "ApiVersionNeutral",
        "Produces",
        "Consumes",
        "ProducesResponseType",
        "ProducesDefaultResponseType",
        "ResponseCache",
        "ApiExplorerSettings",
        "Tags",
        "EndpointSummary",
        "EndpointDescription",
        "EndpointName",
        "EnableCors",
        "DisableCors",
        "RequestSizeLimit",
        "DisableRequestSizeLimit",
        "RequestFormLimits",
        "EnableRateLimiting",
        "DisableRateLimiting",
        "ValidateAntiForgeryToken",
        "IgnoreAntiforgeryToken",
        "AutoValidateAntiforgeryToken",
        "OutputCache",
        "SwaggerOperation",
        "SwaggerResponse",
        "SwaggerTag",
        "EnableQuery",
        "ExcludeFromCodeCoverage",
        "Obsolete",
    }
)

_KNOWN_FRAMEWORK_CONTROLLER_BASES: frozenset[str] = frozenset(
    {
        "Controller",
        "ControllerBase",
        "ODataController",
        "Microsoft.AspNetCore.Mvc.Controller",
        "Microsoft.AspNetCore.Mvc.ControllerBase",
        "Microsoft.AspNetCore.OData.Routing.Controllers.ODataController",
    }
)

_REFUSAL_CALL_NAMES: frozenset[str] = frozenset(
    {"Unauthorized", "Forbid", "Challenge", "ForbidAsync", "ChallengeAsync"}
)

_REFUSAL_MEMBER_NAMES: frozenset[str] = frozenset({"Status401Unauthorized", "Status403Forbidden"})

_REFUSAL_RESULT_TYPES: frozenset[str] = frozenset(
    {"UnauthorizedResult", "UnauthorizedObjectResult", "ForbidResult", "ChallengeResult"}
)


def _has_refusal_pattern(node: Node, src: bytes) -> bool:
    """Return whether ``node`` contains an explicit HTTP 401/403 or auth refusal call."""
    for n in _iter_nodes(node):
        if n.type == "invocation_expression":
            fn = n.child_by_field_name("function")
            if fn is not None:
                cname = (
                    _strip_generics(_text(fn.child_by_field_name("name"), src))
                    if fn.type == "member_access_expression"
                    else _strip_generics(_text(fn, src).strip())
                )
                if cname in _REFUSAL_CALL_NAMES:
                    return True
                if cname == "StatusCode":
                    args = _call_args(n)
                    if args and _text(args[0], src).strip() in ("401", "403"):
                        return True
        elif n.type == "object_creation_expression":
            tname = _strip_generics(_text(n.child_by_field_name("type"), src)).rsplit(".", 1)[-1]
            if tname in _REFUSAL_RESULT_TYPES:
                return True
            if tname == "StatusCodeResult":
                args = _call_args(n)
                if args and _text(args[0], src).strip() in ("401", "403"):
                    return True
        elif n.type == "member_access_expression":
            mname = _text(n.child_by_field_name("name"), src).strip()
            if mname in _REFUSAL_MEMBER_NAMES:
                return True
            expr = _text(n.child_by_field_name("expression"), src).strip()
            if expr.endswith("HttpStatusCode") and mname in ("Unauthorized", "Forbidden"):
                return True
        elif n.type == "assignment_expression":
            left = _text(n.child_by_field_name("left"), src).strip()
            right = _text(n.child_by_field_name("right"), src).strip()
            if left.endswith("StatusCode") and right in ("401", "403"):
                return True
    return False


def _middleware_class_may_refuse(tnode: Node, src: bytes) -> bool:
    """Return whether a middleware class may refuse requests or short-circuit ``next``."""
    if _has_refusal_pattern(tnode, src):
        return True
    tbody = tnode.child_by_field_name("body")
    if tbody is None:
        return True
    for member in tbody.children:
        if member.type != "method_declaration":
            continue
        mname = _text(member.child_by_field_name("name"), src).strip()
        if mname in ("Invoke", "InvokeAsync"):
            for n in _iter_nodes(member):
                if n.type == "return_statement":
                    return True
    return False


@dataclass
class _UnitAuthView:
    has_startup: bool = False
    has_fallback_policy: bool = False
    has_unknown_auth_config: bool = False
    controllers_require_auth: bool = False
    has_unproven_conventions_or_filters: bool = False
    has_global_authorize_filter: bool = False
    has_refusing_or_unreadable_middleware: bool = False


def _extract_generic_or_typeof_name(node: Node | None, src: bytes) -> str:
    if node is None:
        return ""
    if node.type == "object_creation_expression":
        return _strip_generics(_text(node.child_by_field_name("type"), src)).rsplit(".", 1)[-1]
    if node.type == "typeof_expression":
        inner = node.named_children[0] if node.named_children else None
        return _strip_generics(_text(inner, src)).rsplit(".", 1)[-1] if inner is not None else ""
    return _strip_generics(_text(node, src).strip()).rsplit(".", 1)[-1]


def _generic_arg_name(name_node: Node | None, src: bytes) -> str:
    if name_node is None or name_node.type != "generic_name":
        return ""
    targs = next((c for c in name_node.children if c.type == "type_argument_list"), None)
    if targs is None or not targs.named_children:
        return ""
    return _strip_generics(_text(targs.named_children[0], src)).rsplit(".", 1)[-1]


def _check_mvc_options_lambda(
    arg: Node | None,
    src: bytes,
    unit_types: dict[str, list[tuple[Node, bytes]]],
    view: _UnitAuthView,
) -> None:
    if arg is None or arg.type not in ("lambda_expression", "parenthesized_lambda_expression"):
        view.has_unproven_conventions_or_filters = True
        return
    for n in _iter_nodes(arg):
        if n.type != "invocation_expression":
            continue
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "member_access_expression":
            view.has_unproven_conventions_or_filters = True
            continue
        mname = _strip_generics(_text(fn.child_by_field_name("name"), src))
        recv = fn.child_by_field_name("expression")
        if recv is None or recv.type != "member_access_expression":
            view.has_unproven_conventions_or_filters = True
            continue
        prop = _text(recv.child_by_field_name("name"), src).strip()
        args = _call_args(n)
        if prop == "CacheProfiles":
            continue
        if prop == "Conventions" and mname in ("Add", "Insert"):
            carg = args[0] if mname == "Add" and args else (args[1] if len(args) >= 2 else None)
            tname = _extract_generic_or_typeof_name(carg, src)
            defs = unit_types.get(tname, [])
            if not defs:
                view.has_unproven_conventions_or_filters = True
                continue
            for tnode, tsrc in defs:
                if _has_refusal_pattern(tnode, tsrc) or any(
                    tok in tsrc
                    for tok in (
                        b"Filters",
                        b"AuthorizeFilter",
                        b"AllowAnonymousFilter",
                        b"IAuthorizationFilter",
                        b"IAsyncAuthorizationFilter",
                    )
                ):
                    view.has_unproven_conventions_or_filters = True
        elif prop == "Filters" and mname in ("Add", "AddService"):
            tname = ""
            fn_name_node = fn.child_by_field_name("name")
            if fn_name_node is not None and fn_name_node.type == "generic_name":
                targs = next(
                    (c for c in fn_name_node.children if c.type == "type_argument_list"), None
                )
                if targs is not None and targs.named_children:
                    tname = _strip_generics(_text(targs.named_children[0], src)).rsplit(".", 1)[-1]
            if not tname and args:
                tname = _extract_generic_or_typeof_name(args[0], src)
            if tname == "AuthorizeFilter":
                if (
                    mname == "Add"
                    and len(args) == 1
                    and args[0].type == "object_creation_expression"
                    and _is_unconditional(n, src)
                    and _authorize_filter_requires_login(args[0], src)
                ):
                    view.has_global_authorize_filter = True
                else:
                    view.has_unproven_conventions_or_filters = True
                continue
            defs = unit_types.get(tname, [])
            if not defs:
                view.has_unproven_conventions_or_filters = True
                continue
            for tnode, tsrc in defs:
                if _has_refusal_pattern(tnode, tsrc) or any(
                    tok in tsrc
                    for tok in (
                        b"IAuthorizationFilter",
                        b"IAsyncAuthorizationFilter",
                        b"AuthorizeFilter",
                        b"AllowAnonymousFilter",
                    )
                ):
                    view.has_unproven_conventions_or_filters = True
        elif prop in ("Conventions", "Filters"):
            view.has_unproven_conventions_or_filters = True


_CONDITIONAL_NODE_TYPES: frozenset[str] = frozenset(
    {
        "if_statement",
        "switch_statement",
        "switch_expression",
        "conditional_expression",
        "conditional_access_expression",
        "for_statement",
        "foreach_statement",
        "while_statement",
        "do_statement",
        "try_statement",
        "catch_clause",
        "finally_clause",
    }
)

_SCOPE_ROOT_NODE_TYPES: frozenset[str] = frozenset(
    {
        "method_declaration",
        "constructor_declaration",
        "local_function_statement",
        "compilation_unit",
    }
)


def _is_unconditional(node: Node, src: bytes) -> bool:
    """Return whether ``node`` always runs when its enclosing method or program runs."""
    stmt: Node | None = None
    cur = node.parent
    while cur is not None and cur.type not in _SCOPE_ROOT_NODE_TYPES:
        if cur.type in _CONDITIONAL_NODE_TYPES or cur.type.startswith("preproc_"):
            return False
        if cur.type == "binary_expression":
            op = cur.child_by_field_name("operator")
            if op is not None and _text(op, src).strip() in ("&&", "||", "??"):
                return False
        if stmt is None and cur.type.endswith("_statement"):
            stmt = cur
        cur = cur.parent
    if cur is None:
        return False
    # A directive splitting the statement itself (e.g. around `.RequireAuthorization()`).
    return not any(
        c.type.startswith("preproc_") or c.type == "ERROR" for c in _iter_nodes(stmt or node)
    )


def _authorize_filter_requires_login(node: Node, src: bytes) -> bool:
    """Return whether ``new AuthorizeFilter(...)`` surely requires a signed-in user."""
    args = _call_args(node)
    if not args:
        return True
    if len(args) != 1:
        return False
    arg = args[0]
    names: list[str] = []
    cur: Node | None = arg
    while cur is not None and cur.type == "invocation_expression":
        fn = cur.child_by_field_name("function")
        if fn is None or fn.type != "member_access_expression":
            return False
        names.append(_strip_generics(_text(fn.child_by_field_name("name"), src)))
        cur = fn.child_by_field_name("expression")
    if cur is None or cur.type != "object_creation_expression":
        return False
    tname = _strip_generics(_text(cur.child_by_field_name("type"), src)).rsplit(".", 1)[-1]
    return (
        tname == "AuthorizationPolicyBuilder"
        and bool(names)
        and names[0] == "Build"
        and "RequireAuthenticatedUser" in names
    )


def _fluent_chain_inward_names(node: Node | None, src: bytes) -> list[str]:
    names: list[str] = []
    cur = node
    while cur is not None and cur.type == "invocation_expression":
        fn = cur.child_by_field_name("function")
        if fn is None or fn.type != "member_access_expression":
            break
        names.append(_strip_generics(_text(fn.child_by_field_name("name"), src)))
        cur = fn.child_by_field_name("expression")
    return names


def _names_assigned_from(root: Node, src: bytes, pred: Any) -> set[str]:
    """Return variable names declared or assigned from an expression matching ``pred``."""
    out: set[str] = set()
    for n in _iter_nodes(root):
        if n.type == "variable_declarator":
            name = n.child_by_field_name("name")
            value = next(
                (c for c in n.named_children if c != name and c.type != "bracketed_argument_list"),
                None,
            )
            if value is not None and value.type == "equals_value_clause":
                value = value.named_children[0] if value.named_children else None
            if name is not None and value is not None and pred(value):
                out.add(_text(name, src).strip())
        elif n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None and pred(right):
                out.add(_text(left, src).strip())
    return out


_APP_TYPE_NAMES: frozenset[str] = frozenset({"WebApplication", "IApplicationBuilder"})

_KNOWN_HARMLESS_APP_USE_CALLS: frozenset[str] = frozenset(
    {
        "UseAntiforgery",
        "UseAuthentication",
        "UseAuthorization",
        "UseBlazorFrameworkFiles",
        "UseBrowserLink",
        "UseCertificateForwarding",
        "UseCookiePolicy",
        "UseCors",
        "UseDatabaseErrorPage",
        "UseDefaultFiles",
        "UseDeveloperExceptionPage",
        "UseDirectoryBrowser",
        "UseEndpoints",
        "UseExceptionHandler",
        "UseFileServer",
        "UseForwardedHeaders",
        "UseHeaderPropagation",
        "UseHealthChecks",
        "UseHostFiltering",
        "UseHsts",
        "UseHttpLogging",
        "UseHttpMethodOverride",
        "UseHttpMetrics",
        "UseHttpsRedirection",
        "UseMetricServer",
        "UseMigrationsEndPoint",
        "UseOpenApi",
        "UseOutputCache",
        "UsePathBase",
        "UseRateLimiter",
        "UseReDoc",
        "UseRequestDecompression",
        "UseRequestLocalization",
        "UseRequestTimeouts",
        "UseResponseCaching",
        "UseResponseCompression",
        "UseRewriter",
        "UseRouting",
        "UseSerilogRequestLogging",
        "UseSession",
        "UseSpa",
        "UseSpaStaticFiles",
        "UseStaticFiles",
        "UseStatusCodePages",
        "UseStatusCodePagesWithReExecute",
        "UseStatusCodePagesWithRedirects",
        "UseSwagger",
        "UseSwaggerUI",
        "UseSwaggerUi",
        "UseSwaggerUi3",
        "UseW3CLogging",
        "UseWebAssemblyDebugging",
        "UseWebSockets",
    }
)


def _app_receiver_names(root: Node, src: bytes) -> set[str]:
    """Names that refer to the web application in one file."""
    names = {"app"}
    for n in _iter_nodes(root):
        if n.type == "parameter":
            ptype = _strip_generics(_text(n.child_by_field_name("type"), src)).rstrip("?")
            if ptype.rsplit(".", 1)[-1] in _APP_TYPE_NAMES:
                pname = n.child_by_field_name("name")
                if pname is not None:
                    names.add(_text(pname, src).strip())
        elif n.type == "variable_declaration":
            vtype = _strip_generics(_text(n.child_by_field_name("type"), src)).rstrip("?")
            if vtype.rsplit(".", 1)[-1] in _APP_TYPE_NAMES:
                for d in n.named_children:
                    if d.type == "variable_declarator":
                        dname = d.child_by_field_name("name")
                        if dname is not None:
                            names.add(_text(dname, src).strip())
    names |= _names_assigned_from(
        root, src, lambda v: _fluent_chain_inward_names(v, src)[:1] == ["Build"]
    )
    return names


_POLICY_CONFIG_METHODS: frozenset[str] = frozenset(
    {"SetFallbackPolicy", "SetDefaultPolicy", "AddFallbackPolicy", "AddDefaultPolicy"}
)


def _outward_fluent_call_names(node: Node, src: bytes) -> list[str]:
    names: list[str] = []
    cur: Node | None = node
    while cur is not None and cur.parent is not None:
        if (
            cur.parent.type == "member_access_expression"
            and cur.parent.parent is not None
            and cur.parent.parent.type == "invocation_expression"
        ):
            names.append(_strip_generics(_text(cur.parent.child_by_field_name("name"), src)))
            cur = cur.parent.parent
        else:
            break
    return names


def _in_add_policy_call(node: Node, stop_at: Node, src: bytes) -> bool:
    parent = node.parent
    while parent is not None and parent != stop_at:
        if parent.type == "invocation_expression":
            pfn = parent.child_by_field_name("function")
            if (
                pfn is not None
                and pfn.type == "member_access_expression"
                and _strip_generics(_text(pfn.child_by_field_name("name"), src)) == "AddPolicy"
            ):
                return True
        parent = parent.parent
    return False


def _looks_like_app_builder_receiver(fn: Node, src: bytes, is_startup_file: bool) -> bool:
    if is_startup_file or b"IApplicationBuilder" in src or b"WebApplication" in src:
        return True
    if fn.type != "member_access_expression":
        return False
    recv = fn.child_by_field_name("expression")
    if recv is None:
        return False
    if recv.type == "invocation_expression":
        return True
    rname = _text(recv, src).strip().lower()
    return any(tok in rname for tok in ("app", "builder", "pipeline", "branch", "host"))


def _check_auth_config_lambda(arg: Node | None, src: bytes, view: _UnitAuthView) -> None:
    if arg is None or arg.type not in ("lambda_expression", "parenthesized_lambda_expression"):
        view.has_unknown_auth_config = True
        return
    for n in _iter_nodes(arg):
        if n.type == "invocation_expression":
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "member_access_expression":
                mname = _strip_generics(_text(fn.child_by_field_name("name"), src))
                if mname in _POLICY_CONFIG_METHODS:
                    view.has_fallback_policy = True
                elif mname != "AddPolicy" and not _in_add_policy_call(n, arg, src):
                    view.has_unknown_auth_config = True
            elif not _in_add_policy_call(n, arg, src):
                view.has_unknown_auth_config = True


def _analyze_unit_auth(
    non_test_paths: list[tuple[str, Path]],
    parser: Parser,
) -> _UnitAuthView:
    """Assess whether this unit has a complete, non-refusing view of host auth & middleware."""
    view = _UnitAuthView()
    unit_types: dict[str, list[tuple[Node, bytes]]] = {}
    unit_ext_methods: set[str] = set()
    for _rel, full_path in non_test_paths:
        try:
            src = full_path.read_bytes()
        except OSError:
            continue
        root = parser.parse(src).root_node
        for tnode, _tfq, tname, _ns in _walk_types(root, src):
            unit_types.setdefault(tname, []).append((tnode, src))
            tbody = tnode.child_by_field_name("body")
            for member in tbody.children if tbody is not None else ():
                if member.type != "method_declaration":
                    continue
                plist = member.child_by_field_name("parameters")
                p0 = (
                    next((p for p in plist.named_children if p.type == "parameter"), None)
                    if plist
                    else None
                )
                if p0 is not None and any(
                    c.type == "modifier" and _text(c, src).strip() == "this" for c in p0.children
                ):
                    unit_ext_methods.add(_text(member.child_by_field_name("name"), src).strip())
    map_calls = 0
    map_calls_with_auth = 0
    map_calls_with_sure_auth = 0

    startup_calls = {
        "CreateBuilder",
        "CreateHostBuilder",
        "MapControllers",
        "MapControllerRoute",
        "MapDefaultControllerRoute",
        "MapGet",
        "MapPost",
        "MapPut",
        "MapDelete",
        "MapPatch",
        "MapMethods",
        "MapGroup",
        "UseRouting",
        "UseAuthorization",
    }
    mvc_setup_calls = {
        "AddControllers",
        "AddControllersWithViews",
        "AddMvc",
        "AddRazorPages",
    }

    for rel, full_path in non_test_paths:
        try:
            src = full_path.read_bytes()
        except OSError:
            continue
        root = parser.parse(src).root_node
        fname = PurePosixPath(rel).name.lower()
        is_startup_file = fname in ("program.cs", "startup.cs")
        if is_startup_file:
            view.has_startup = True
        app_names = _app_receiver_names(root, src)
        group_names = _names_assigned_from(
            root, src, lambda v, src=src: "MapGroup" in _fluent_chain_inward_names(v, src)
        )
        for n in _iter_nodes(root):
            if n.type == "member_access_expression":
                mname = _text(n.child_by_field_name("name"), src).strip()
                if mname in ("FallbackPolicy", *_POLICY_CONFIG_METHODS) or (
                    mname == "DefaultPolicy"
                    and n.parent is not None
                    and n.parent.type == "assignment_expression"
                    and n.parent.child_by_field_name("left") == n
                ):
                    view.has_fallback_policy = True
            elif n.type == "invocation_expression":
                fn = n.child_by_field_name("function")
                if fn is None:
                    continue
                if fn.type == "member_access_expression":
                    fn_name_node = fn.child_by_field_name("name")
                    mname = _strip_generics(_text(fn_name_node, src))
                else:
                    fn_name_node = fn
                    mname = _strip_generics(_text(fn, src).strip())
                if mname in startup_calls:
                    view.has_startup = True
                args = _call_args(n)
                if mname == "AddAuthorization":
                    if len(args) == 1:
                        _check_auth_config_lambda(args[0], src, view)
                    elif len(args) > 1:
                        view.has_unknown_auth_config = True
                elif mname == "AddAuthorizationBuilder":
                    for cm in _outward_fluent_call_names(n, src):
                        if cm in _POLICY_CONFIG_METHODS:
                            view.has_fallback_policy = True
                        elif cm != "AddPolicy":
                            view.has_unknown_auth_config = True
                elif mname in mvc_setup_calls or (
                    mname in ("Configure", "PostConfigure", "AddMvcOptions")
                    and (
                        mname == "AddMvcOptions"
                        or _generic_arg_name(fn_name_node, src) == "MvcOptions"
                    )
                ):
                    if mname == "AddMvcOptions" and len(args) != 1:
                        view.has_unproven_conventions_or_filters = True
                    elif len(args) == 1:
                        _check_mvc_options_lambda(args[0], src, unit_types, view)
                    elif len(args) > 1:
                        view.has_unproven_conventions_or_filters = True
                elif mname in ("MapControllers", "MapControllerRoute", "MapDefaultControllerRoute"):
                    map_calls += 1
                    recv = (
                        fn.child_by_field_name("expression")
                        if fn.type == "member_access_expression"
                        else None
                    )
                    if recv is not None and (
                        "MapGroup" in _fluent_chain_inward_names(recv, src)
                        or (recv.type == "identifier" and _text(recv, src).strip() in group_names)
                    ):
                        view.has_unproven_conventions_or_filters = True
                    if "RequireAuthorization" in _outward_fluent_call_names(n, src):
                        map_calls_with_auth += 1
                        if _is_unconditional(n, src):
                            map_calls_with_sure_auth += 1
                elif mname == "Use":
                    if len(args) != 1 or not _looks_like_app_builder_receiver(
                        fn, src, is_startup_file
                    ):
                        continue
                    arg = args[0]
                    if arg.type in ("lambda_expression", "parenthesized_lambda_expression"):
                        if _has_refusal_pattern(arg, src) or any(
                            c.type == "return_statement" for c in _iter_nodes(arg)
                        ):
                            view.has_refusing_or_unreadable_middleware = True
                    else:
                        view.has_refusing_or_unreadable_middleware = True
                elif mname == "UseMiddleware":
                    tname = ""
                    if fn_name_node is not None and fn_name_node.type == "generic_name":
                        targs = next(
                            (c for c in fn_name_node.children if c.type == "type_argument_list"),
                            None,
                        )
                        if targs is not None and targs.named_children:
                            raw_t = _text(targs.named_children[0], src)
                            tname = _strip_generics(raw_t).rsplit(".", 1)[-1]
                    if not tname and args:
                        tname = _extract_generic_or_typeof_name(args[0], src)
                    defs = unit_types.get(tname, [])
                    if not defs or any(_middleware_class_may_refuse(tn, ts) for tn, ts in defs):
                        view.has_refusing_or_unreadable_middleware = True
                elif mname in ("UseWhen", "MapWhen"):
                    branch = args[1] if len(args) >= 2 else None
                    if (
                        branch is None
                        or branch.type
                        not in ("lambda_expression", "parenthesized_lambda_expression")
                        or _has_refusal_pattern(branch, src)
                    ):
                        view.has_refusing_or_unreadable_middleware = True
                elif (
                    len(mname) > 3
                    and mname.startswith("Use")
                    and mname[3].isupper()
                    and mname not in _KNOWN_HARMLESS_APP_USE_CALLS
                    and mname not in unit_ext_methods
                    and fn.type == "member_access_expression"
                ):
                    recv = fn.child_by_field_name("expression")
                    if (
                        recv is not None
                        and recv.type == "identifier"
                        and _text(recv, src).strip() in app_names
                    ):
                        view.has_refusing_or_unreadable_middleware = True
    if map_calls_with_auth:
        if map_calls_with_sure_auth == map_calls:
            view.controllers_require_auth = True
        else:
            view.has_unproven_conventions_or_filters = True
    return view


def _collect_class_meta(tnode: Node, src: bytes) -> dict[str, Any]:
    mods = {_text(c, src).strip() for c in tnode.children if c.type == "modifier"}
    attrs = _parse_attr_list(tnode, src)
    routes = [_attr_arg(a, "template") for a in attrs if a["name"] == "Route"]
    area = next((_attr_arg(a, "areaname") for a in attrs if a["name"] == "Area"), "")
    api_version_entries = list(
        dict.fromkeys(
            entry
            for a in attrs
            if a["name"] == "ApiVersion" and (entry := _api_version_arg_info(a))[0]
        )
    )
    api_version_neutral = any(a["name"] == "ApiVersionNeutral" for a in attrs)
    unknown_attrs = [
        a["name"]
        for a in attrs
        if a["name"] not in _KNOWN_SAFE_CLASS_ATTRS
        and a["name"] not in ("Authorize", "AllowAnonymous")
    ]
    return {
        "abstract": "abstract" in mods,
        "routes": [r for r in routes if r is not None],
        "area": area,
        "api_version_entries": api_version_entries,
        "api_version_neutral": api_version_neutral,
        "auth": [a["raw"] for a in attrs if a["name"] == "Authorize"],
        "allow_anon": any(a["name"] == "AllowAnonymous" for a in attrs),
        "unknown_attrs": unknown_attrs,
        "is_ctrl_attr": any(a["name"] in ("ApiController", "Controller") for a in attrs),
        "is_non_ctrl": any(a["name"] == "NonController" for a in attrs),
    }


def _merge_class_meta(
    class_meta: dict[str, dict[str, Any]], fq: str, tnode: Node, src: bytes
) -> None:
    meta = _collect_class_meta(tnode, src)
    prev = class_meta.get(fq)
    if prev is None:
        class_meta[fq] = meta
        return
    prev["abstract"] = prev["abstract"] or meta["abstract"]
    prev["routes"] = list(dict.fromkeys([*prev["routes"], *meta["routes"]]))
    prev["area"] = prev["area"] or meta["area"]
    prev["api_version_entries"] = list(
        dict.fromkeys([*prev["api_version_entries"], *meta["api_version_entries"]])
    )
    prev["api_version_neutral"] = prev["api_version_neutral"] or meta["api_version_neutral"]
    prev["auth"] = list(dict.fromkeys([*prev["auth"], *meta["auth"]]))
    prev["allow_anon"] = prev["allow_anon"] or meta["allow_anon"]
    prev["unknown_attrs"] = list(dict.fromkeys([*prev["unknown_attrs"], *meta["unknown_attrs"]]))
    prev["is_ctrl_attr"] = prev["is_ctrl_attr"] or meta["is_ctrl_attr"]
    prev["is_non_ctrl"] = prev["is_non_ctrl"] or meta["is_non_ctrl"]


def _ancestors_bfs(start: str, base_map: dict[str, list[str]]) -> Iterator[str]:
    queue = [start]
    seen: set[str] = set()
    while queue:
        cur = queue.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        yield cur
        queue.extend(base_map.get(cur, ()))


def _is_controller_class(
    type_fq: str,
    tname: str,
    class_meta: dict[str, dict[str, Any]],
    base_map: dict[str, list[str]],
    has_http_action: bool,
) -> bool:
    meta = class_meta.get(type_fq, {})
    if meta.get("abstract") or meta.get("is_non_ctrl"):
        return False
    if meta.get("is_ctrl_attr"):
        return True
    for anc in _ancestors_bfs(type_fq, base_map):
        if anc == type_fq:
            continue
        simple = anc.rsplit(".", 1)[-1]
        if class_meta.get(anc, {}).get("is_ctrl_attr"):
            return True
        if simple.endswith(("ControllerBase", "Controller")):
            return True
    return tname.endswith("Controller") and has_http_action


def _is_verbless_action(member: Node, src: bytes) -> bool:
    """Whether a method with no route attribute is still an action of a class-routed controller."""
    mods = {_text(c, src).strip() for c in member.children if c.type == "modifier"}
    if "public" not in mods or mods & {"static", "abstract"}:
        return False
    return member.child_by_field_name("type_parameters") is None and not any(
        c.type == "type_parameter_list" for c in member.children
    )


def _substitute_route_tokens(template: str, controller: str, action: str, area: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(1).lower()
        if tok == "controller":
            return controller
        if tok == "action":
            return action
        return area

    return _ROUTE_TOKEN_RE.sub(_repl, template)


def _combine_aspnet_route(
    class_tmpl: str, method_tmpl: str, controller: str, action: str, area: str
) -> str:
    if method_tmpl.startswith(("~/", "/")):
        raw = method_tmpl[2:] if method_tmpl.startswith("~/") else method_tmpl[1:]
    else:
        c_part = class_tmpl.strip("/")
        m_part = method_tmpl.strip("/")
        raw = "/".join(p for p in (c_part, m_part) if p)
    expanded = _substitute_route_tokens(raw, controller, action, area)
    normalized = _MULTI_SLASH_RE.sub("/", "/" + expanded.lstrip("~/"))
    return normalized if normalized == "/" else normalized.rstrip("/") or "/"


def _extract_controller_entrypoints(
    tnode: Node,
    src: bytes,
    rel_path: str,
    type_fq: str,
    tname: str,
    cols: LineColumns,
    class_meta: dict[str, dict[str, Any]],
    base_map: dict[str, list[str]],
    entrypoints: list[dict[str, Any]],
    global_prefixes: list[str] | tuple[str, ...] = (),
    substitute_api_version: bool = False,
) -> None:
    body = tnode.child_by_field_name("body")
    if body is None:
        return
    method_nodes: list[tuple[Node, list[dict[str, Any]]]] = []
    has_http_action = False
    for member in body.children:
        if member.type != "method_declaration":
            continue
        m_attrs = _parse_attr_list(member, src)
        if any(a["name"] == "NonAction" for a in m_attrs):
            continue
        if any(a["name"] in _HTTP_ATTR_MAP or a["name"] == "AcceptVerbs" for a in m_attrs):
            has_http_action = True
        method_nodes.append((member, m_attrs))

    if not _is_controller_class(type_fq, tname, class_meta, base_map, has_http_action):
        return

    ancestors = list(_ancestors_bfs(type_fq, base_map))
    class_routes: list[str] = []
    area = ""
    auth_chain: list[str] = []
    for anc in ancestors:
        meta = class_meta.get(anc, {})
        if not class_routes and meta.get("routes"):
            class_routes = list(meta["routes"])
        if not area and meta.get("area"):
            area = str(meta["area"])
    has_class_route = bool(class_routes)
    if not class_routes:
        class_routes = [""]
    if global_prefixes:
        prefixed: list[str] = []
        for c_tmpl in class_routes:
            if c_tmpl.startswith(("~/", "/")):
                prefixed.append(c_tmpl)
            else:
                for g_pref in global_prefixes:
                    parts = [p.strip("/") for p in (g_pref, c_tmpl) if p.strip("/")]
                    prefixed.append("/".join(parts))
        class_routes = list(dict.fromkeys(prefixed)) or class_routes

    class_versions: list[tuple[str, bool]] = []
    class_version_neutral = False
    for anc in ancestors:
        meta = class_meta.get(anc, {})
        if meta.get("api_version_neutral"):
            class_versions = []
            class_version_neutral = True
            break
        if meta.get("api_version_entries"):
            class_versions = list(meta["api_version_entries"])
            break

    class_allow_anon = False
    class_auth_unproven = False
    for anc in ancestors:
        if anc != type_fq and anc not in class_meta:
            simple = anc.rsplit(".", 1)[-1]
            if (
                simple not in _KNOWN_FRAMEWORK_CONTROLLER_BASES
                and anc not in _KNOWN_FRAMEWORK_CONTROLLER_BASES
            ):
                class_auth_unproven = True
        if class_meta.get(anc, {}).get("unknown_attrs"):
            class_auth_unproven = True
    if class_meta.get(type_fq, {}).get("allow_anon"):
        class_allow_anon = True
    else:
        for anc in reversed(ancestors):
            meta = class_meta.get(anc, {})
            if meta.get("allow_anon"):
                auth_chain.clear()
                class_allow_anon = True
            else:
                auth_chain.extend(meta.get("auth", ()))
                if meta.get("auth"):
                    class_allow_anon = False

    ctrl_token = tname[:-10] if tname.endswith("Controller") and len(tname) > 10 else tname
    for member, m_attrs in method_nodes:
        mname = _text(member.child_by_field_name("name"), src).strip()
        if not mname:
            continue
        action_attr = next((a for a in m_attrs if a["name"] == "ActionName"), None)
        if action_attr is not None:
            action_token = _attr_arg(action_attr, "name", mname)
        elif mname.endswith("Async") and len(mname) > 5:
            action_token = mname[:-5]
        else:
            action_token = mname

        if any(a["name"] == "AllowAnonymous" for a in m_attrs):
            auth_symbols: list[str] = []
            allow_anon = True
        else:
            method_auth = [a["raw"] for a in m_attrs if a["name"] == "Authorize"]
            auth_symbols = list(dict.fromkeys([*auth_chain, *method_auth]))
            allow_anon = class_allow_anon and not method_auth
        method_unknown_attr = any(
            a["name"] not in _KNOWN_SAFE_METHOD_ATTRS
            and a["name"] not in ("Authorize", "AllowAnonymous")
            for a in m_attrs
        )
        ep_auth_unproven = (
            class_auth_unproven or method_unknown_attr or _has_refusal_pattern(member, src)
        )

        verbs_and_templates: list[tuple[str, str]] = []
        route_templates: list[str] = []
        for a in m_attrs:
            if a["name"] in _HTTP_ATTR_MAP:
                verbs_and_templates.append((_HTTP_ATTR_MAP[a["name"]], _attr_arg(a, "template")))
            elif a["name"] == "AcceptVerbs":
                tmpl = a["named"].get("route", "") or a["named"].get("template", "")
                for verb in a["pos"]:
                    if verb:
                        verbs_and_templates.append((verb.upper(), tmpl))
            elif a["name"] == "Route":
                route_templates.append(_attr_arg(a, "template"))
        if not verbs_and_templates:
            verbs_and_templates = [("ANY", tmpl) for tmpl in route_templates]
        if not verbs_and_templates and has_class_route and _is_verbless_action(member, src):
            verbs_and_templates = [("ANY", "")]
        elif route_templates:
            distinct_verbs = list(dict.fromkeys(verb for verb, _ in verbs_and_templates))
            combined: list[tuple[str, str]] = [
                (verb, tmpl) for verb, tmpl in verbs_and_templates if tmpl
            ]
            for verb in distinct_verbs:
                for r_tmpl in route_templates:
                    combined.append((verb, r_tmpl))
            verbs_and_templates = list(dict.fromkeys(combined))

        if not verbs_and_templates:
            continue

        m_version_neutral = any(a["name"] == "ApiVersionNeutral" for a in m_attrs)
        mapped_versions = list(
            dict.fromkeys(
                entry
                for a in m_attrs
                if a["name"] == "MapToApiVersion" and (entry := _api_version_arg_info(a))[0]
            )
        )
        if m_version_neutral:
            raw_versions: list[tuple[str, bool]] = []
        elif mapped_versions:
            raw_versions = mapped_versions
        else:
            raw_versions = class_versions
        method_versions = list(
            dict.fromkeys(
                _format_api_version(ver, is_num, substitute_api_version)
                for ver, is_num in raw_versions
            )
        )

        m_line = member.start_point[0] + 1
        m_col = cols.col(member.start_point[0], member.start_point[1])
        m_fq = f"{type_fq}.{mname}"
        auth_json = json.dumps(auth_symbols)
        for http_method, m_tmpl in verbs_and_templates:
            target_prefixes = [""] if m_tmpl.startswith(("~/", "/")) else class_routes
            for c_tmpl in target_prefixes:
                route = _combine_aspnet_route(c_tmpl, m_tmpl, ctrl_token, action_token, area)
                unresolved_version = False
                if method_versions and _API_VERSION_TOKEN_RE.search(route):
                    expanded_routes = list(
                        dict.fromkeys(
                            _API_VERSION_TOKEN_RE.sub(lambda _m, v=ver: v, route)
                            for ver in method_versions
                        )
                    )
                else:
                    expanded_routes = [route]
                    if (
                        not (class_version_neutral or m_version_neutral)
                        and not method_versions
                        and _API_VERSION_TOKEN_RE.search(route)
                    ):
                        unresolved_version = True
                for final_route in expanded_routes:
                    entrypoints.append(
                        {
                            "kind": "http",
                            "name": mname,
                            "method": http_method,
                            "route_or_trigger": final_route,
                            "file_path": rel_path,
                            "line": m_line,
                            "col": m_col,
                            "symbol_fqname": m_fq,
                            "auth_symbols_json": auth_json,
                            "allow_anonymous": 1 if allow_anon else 0,
                            "confidence": "heuristic" if unresolved_version else "exact",
                            "_ep_kind": "controller",
                            "_ep_auth_unproven": ep_auth_unproven,
                        }
                    )


def _extract_minimal_api_entrypoints(
    plugin: CSharpPlugin,
    roots: list[Node],
    src: bytes,
    rel_path: str,
    cols: LineColumns,
    type_fq: str,
    enclosing_fq: str,
    current_ns: str,
    imported_ns: list[str],
    aliases: dict[str, str],
    known_fqs: set[str],
    type_by_name: dict[str, list[str]],
    methods_by_type: dict[str, dict[str, str]],
    base_map: dict[str, list[str]],
    entrypoints: list[dict[str, Any]],
    initial_groups: dict[str, tuple[str, list[str], bool]] | None = None,
) -> None:
    """Extract Minimal API routes (`MapGet`..`MapMethods`, `MapGroup`, `RequireAuthorization`)."""
    groups: dict[str, tuple[str, list[str], bool]] = dict(initial_groups) if initial_groups else {}

    def _resolve_handler(
        arg_node: Node | None, fallback_name: str, line: int
    ) -> tuple[str, str, int | None]:
        if arg_node is None:
            return fallback_name, enclosing_fq, None
        if arg_node.type in ("lambda_expression", "parenthesized_lambda_expression"):
            return fallback_name, f"{enclosing_fq}#L{line}", arg_node.end_point[0] + 1
        if arg_node.type == "identifier":
            hname = _text(arg_node, src).strip()
            if hname:
                resolved = plugin._resolve_method_on_type(type_fq, hname, methods_by_type, base_map)
                return hname, resolved or enclosing_fq, None
        elif arg_node.type == "member_access_expression":
            recv_raw = _text(arg_node.child_by_field_name("expression"), src).strip()
            mname = _strip_generics(_text(arg_node.child_by_field_name("name"), src))
            if recv_raw and mname:
                target_type = plugin._resolve_base(
                    recv_raw, current_ns, imported_ns, aliases, known_fqs, type_by_name
                )
                resolved = methods_by_type.get(target_type, {}).get(mname)
                if not resolved and f"{target_type}.{mname}" in known_fqs:
                    resolved = f"{target_type}.{mname}"
                return mname, resolved or enclosing_fq, None
        return fallback_name, enclosing_fq, None

    def _eval_chain(
        inv: Node,
    ) -> tuple[
        tuple[str, list[str], bool] | None,
        list[dict[str, Any]],
        Node | None,
        list[tuple[Node, str, list[Node]]],
    ]:
        base_recv, chain = _unwrap_fluent_chain(inv, src)
        if not chain:
            return None, [], None, []
        prefix = ""
        auth: list[str] = []
        allow_anon = False
        if base_recv is not None and base_recv.type == "identifier":
            g = groups.get(_text(base_recv, src).strip())
            if g is not None:
                prefix, auth, allow_anon = g[0], list(g[1]), g[2]

        pending_routes: list[dict[str, Any]] = []
        for call_node, mname, args in chain:
            if mname == "MapGroup":
                seg = _extract_cs_string_arg(args[0], src) if args else None
                if seg is not None:
                    prefix = _join_minimal_route(prefix, seg)
            elif mname == "RequireAuthorization":
                allow_anon = False
                policies = [
                    p for p in (_extract_cs_string_arg(a, src) for a in args) if p is not None
                ]
                if policies:
                    for p in policies:
                        label = f'RequireAuthorization("{p}")'
                        if label not in auth:
                            auth.append(label)
                elif "RequireAuthorization" not in auth:
                    auth.append("RequireAuthorization")
            elif mname == "AllowAnonymous":
                allow_anon = True
                auth = []
            elif mname in _MINIMAL_MAP_VERBS or mname == "MapMethods":
                if mname == "MapMethods":
                    tmpl = _extract_cs_string_arg(args[0], src) if args else None
                    if tmpl is None:
                        continue
                    verbs = _extract_map_methods_verbs(args[1], src) if len(args) >= 2 else ["ANY"]
                    handler_arg = args[2] if len(args) >= 3 else None
                else:
                    verbs = [_MINIMAL_MAP_VERBS[mname]]
                    tmpl = _extract_cs_string_arg(args[0], src) if args else None
                    if tmpl is not None:
                        handler_arg = args[1] if len(args) >= 2 else None
                    elif len(args) == 1 and args[0].type in (
                        "identifier",
                        "member_access_expression",
                    ):
                        tmpl = ""
                        handler_arg = args[0]
                    elif len(args) >= 2 and _extract_cs_string_arg(args[1], src) is not None:
                        tmpl = _extract_cs_string_arg(args[1], src)
                        handler_arg = args[0]
                    else:
                        continue
                route = _join_minimal_route(prefix, tmpl)
                line = call_node.start_point[0] + 1
                col = cols.col(call_node.start_point[0], call_node.start_point[1])
                for verb in verbs:
                    ep_name, sym_fq, block_end_line = _resolve_handler(
                        handler_arg, f"{verb} {route}", line
                    )
                    handler_unproven = False
                    if handler_arg is not None and handler_arg.type in (
                        "lambda_expression",
                        "parenthesized_lambda_expression",
                    ):
                        handler_unproven = _has_refusal_pattern(handler_arg, src)
                    ep_row: dict[str, Any] = {
                        "kind": "http",
                        "name": ep_name,
                        "method": verb,
                        "route_or_trigger": route,
                        "file_path": rel_path,
                        "line": line,
                        "col": col,
                        "symbol_fqname": sym_fq,
                        "auth_symbols_json": "[]",
                        "_ep_kind": "minimal",
                        "_ep_auth_unproven": handler_unproven,
                    }
                    if block_end_line is not None:
                        ep_row["block_end_line"] = block_end_line
                    pending_routes.append(ep_row)
        final_auth = [] if allow_anon else list(dict.fromkeys(auth))
        auth_json = json.dumps(final_auth)
        for ep in pending_routes:
            ep["auth_symbols_json"] = auth_json
            ep["allow_anonymous"] = 1 if allow_anon else 0
        if (
            not pending_routes
            and base_recv is not None
            and base_recv.type == "identifier"
            and not any(m == "MapGroup" for _, m, _ in chain)
            and any(m in ("RequireAuthorization", "AllowAnonymous") for _, m, _ in chain)
        ):
            groups[_text(base_recv, src).strip()] = (prefix, final_auth, allow_anon)
        return (prefix, final_auth, allow_anon), pending_routes, base_recv, chain

    pending: list[Node] = list(reversed(roots))

    def _push_non_chain(base_recv: Node | None, chain: list[tuple[Node, str, list[Node]]]) -> None:
        for _, _, args in reversed(chain):
            pending.extend(reversed(args))
        if base_recv is not None:
            if base_recv.type == "invocation_expression":
                pending.extend(reversed(base_recv.named_children))
            else:
                pending.append(base_recv)

    while pending:
        node = pending.pop()
        if node.type == "variable_declarator":
            vname = _text(node.child_by_field_name("name"), src).strip()
            init = next((c for c in node.named_children if c.type == "invocation_expression"), None)
            if init is None:
                eq = next((c for c in node.children if c.type == "equals_value_clause"), None)
                if eq is not None:
                    init = next(
                        (c for c in eq.named_children if c.type == "invocation_expression"), None
                    )
            if vname and init is not None:
                group_state, routes, base_recv, chain = _eval_chain(init)
                if group_state is not None and (group_state[0] or group_state[1] or group_state[2]):
                    groups[vname] = group_state
                entrypoints.extend(routes)
                if chain:
                    _push_non_chain(base_recv, chain)
                else:
                    pending.extend(reversed(init.named_children))
                continue
        elif node.type == "invocation_expression":
            _group_state, routes, base_recv, chain = _eval_chain(node)
            entrypoints.extend(routes)
            if chain:
                _push_non_chain(base_recv, chain)
                continue
        pending.extend(reversed(node.named_children))


def _unwrap_fluent_chain(
    inv: Node, src: bytes
) -> tuple[Node | None, list[tuple[Node, str, list[Node]]]]:
    """Unwrap `a.B(...).C(...)` into `(a, [(node_B, 'B', args_B), (node_C, 'C', args_C)])`."""
    steps: list[tuple[Node, str, list[Node]]] = []
    base_recv: Node | None = None
    cur: Node | None = inv
    while cur is not None and cur.type == "invocation_expression":
        fn = cur.child_by_field_name("function")
        if fn is None or fn.type != "member_access_expression":
            break
        mname_node = fn.child_by_field_name("name")
        mname = _strip_generics(_text(mname_node, src))
        recv = fn.child_by_field_name("expression")
        arg_list = cur.child_by_field_name("arguments")
        args = [
            a.named_children[-1] if a.named_children else a
            for a in (arg_list.named_children if arg_list is not None else ())
            if a.type == "argument"
        ]
        steps.append((mname_node if mname_node is not None else cur, mname, args))
        base_recv = recv
        cur = recv if recv is not None and recv.type == "invocation_expression" else None
    steps.reverse()
    return base_recv, steps


def _extract_cs_string_arg(node: Node | None, src: bytes) -> str | None:
    if node is None:
        return None
    if node.type in ("string_literal", "verbatim_string_literal", "raw_string_literal"):
        return _unquote_cs(_text(node, src))
    return None


def _extract_map_methods_verbs(node: Node | None, src: bytes) -> list[str]:
    if node is None:
        return ["ANY"]
    verbs: list[str] = []
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in ("string_literal", "verbatim_string_literal"):
            val = _unquote_cs(_text(cur, src)).strip().upper()
            if val:
                verbs.append(val)
        elif cur.type == "member_access_expression":
            expr_txt = _text(cur.child_by_field_name("expression"), src).strip()
            if expr_txt.endswith("HttpMethods"):
                v = _text(cur.child_by_field_name("name"), src).strip().upper()
                if v:
                    verbs.append(v)
        else:
            stack.extend(reversed(cur.named_children))
    return list(dict.fromkeys(verbs)) or ["ANY"]


def _join_minimal_route(prefix: str, path: str) -> str:
    parts = [p.strip("/") for p in (prefix, path) if p and p.strip("/")]
    return "/" + "/".join(parts) if parts else "/"


def _iter_nodes(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _call_args(node: Node) -> list[Node]:
    arg_list = node.child_by_field_name("arguments")
    if arg_list is None:
        return []
    return [
        a.named_children[-1] if a.named_children else a
        for a in arg_list.named_children
        if a.type == "argument"
    ]


def _extract_prefix_expr(node: Node | None, src: bytes) -> str | None:
    if node is None:
        return None
    if (lit := _extract_cs_string_arg(node, src)) is not None:
        return lit
    if node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        if op is not None and _text(op, src).strip() == "??":
            return _extract_prefix_expr(node.child_by_field_name("right"), src)
    if node.type == "object_creation_expression":
        tname = _strip_generics(_text(node.child_by_field_name("type"), src)).rsplit(".", 1)[-1]
        if tname in ("RouteAttribute", "Route") and (args := _call_args(node)):
            return _extract_prefix_expr(args[0], src)
    return None


def _extract_interpolated_group_template(node: Node | None, src: bytes) -> tuple[str, bool] | None:
    if node is None:
        return None
    if node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        if op is not None and _text(op, src).strip() == "??":
            return _extract_interpolated_group_template(node.child_by_field_name("right"), src)
    if node.type == "interpolated_string_expression":
        parts, lower, has_interp = [], False, False
        for ch in node.children:
            if ch.type == "interpolation":
                has_interp = True
                lower = lower or ".ToLower" in _text(ch, src)
                parts.append("{ClassName}")
            elif ch.type == "string_content":
                parts.append(_text(ch, src))
        return ("".join(parts), lower) if has_interp else None
    if (lit := _extract_cs_string_arg(node, src)) is not None and "{ClassName}" in lit:
        return (lit, False)
    return None


def _scan_method_group_conv(
    plugin: CSharpPlugin,
    method_node: Node,
    src: bytes,
    primary_ns: str,
    imported_ns: list[str],
    aliases: dict[str, str],
    known_fqs: set[str],
    type_by_name: dict[str, list[str]],
    group_convs: dict[str, tuple[str, bool]],
) -> None:
    local_tmpls: dict[str, tuple[str, bool]] = {}
    mg_args: list[Node] = []
    typeof_targets: list[str] = []
    for sub in _iter_nodes(method_node):
        if sub.type == "variable_declarator":
            vname = _text(sub.child_by_field_name("name"), src).strip()
            eq = next((c for c in sub.children if c.type == "equals_value_clause"), None)
            rhs = (
                eq.named_children[0]
                if eq is not None and eq.named_children
                else (sub.named_children[-1] if len(sub.named_children) >= 2 else None)
            )
            if vname and (tmpl := _extract_interpolated_group_template(rhs, src)):
                local_tmpls[vname] = tmpl
        elif sub.type == "invocation_expression":
            sfn = sub.child_by_field_name("function")
            if (
                sfn is not None
                and sfn.type == "member_access_expression"
                and _strip_generics(_text(sfn.child_by_field_name("name"), src)) == "MapGroup"
                and (sargs := _call_args(sub))
            ):
                mg_args.append(sargs[0])
        elif (
            sub.type == "typeof_expression"
            and sub.named_children
            and (raw_ty := _strip_generics(_text(sub.named_children[0], src)))
        ):
            typeof_targets.append(
                plugin._resolve_base(
                    raw_ty, primary_ns, imported_ns, aliases, known_fqs, type_by_name
                )
            )
    if not (mg_args and typeof_targets):
        return
    tmpl_info = next(
        (
            t
            for ma in mg_args
            if (
                t := _extract_interpolated_group_template(ma, src)
                or (local_tmpls.get(_text(ma, src).strip()) if ma.type == "identifier" else None)
            )
            is not None
        ),
        None,
    )
    if tmpl_info is not None:
        for target_fq in typeof_targets:
            group_convs.setdefault(target_fq, tmpl_info)


def _collect_global_route_conventions(
    plugin: CSharpPlugin,
    parsed_files: list[tuple[str, bytes, Node, list[str], dict[str, str]]],
    base_map: dict[str, list[str]],
    known_fqs: set[str],
    type_by_name: dict[str, list[str]],
    root_ns: str,
    include_tests: bool = False,
    csharp_test_dirs: frozenset[str] | None = None,
) -> tuple[list[str], dict[str, tuple[str, bool]]]:
    """Discover IApplicationModelConvention prefixes and IEndpointGroup MapGroup templates."""
    conv_defaults: dict[str, str] = {}
    conv_simple: dict[str, str] = {}
    for rel_path, src, root_node, _imp, _ali in parsed_files:
        if not include_tests and is_test_path(rel_path, csharp_test_dirs=csharp_test_dirs):
            continue
        for tnode, child_fq, tname, _ns in _walk_types(root_node, src):
            if tnode.type != "class_declaration" or not any(
                anc.rsplit(".", 1)[-1] == "IApplicationModelConvention"
                for anc in _ancestors_bfs(child_fq, base_map)
            ):
                continue
            body_txt = _text(tnode, src)
            if "AttributeRouteModel" not in body_txt and "RouteAttribute" not in body_txt:
                continue
            default_pref = next(
                (
                    val
                    for n in _iter_nodes(tnode)
                    if n.type == "object_creation_expression"
                    and (val := _extract_prefix_expr(n, src)) is not None
                ),
                "",
            )
            conv_defaults[child_fq] = default_pref
            conv_simple.setdefault(tname, default_pref)

    global_prefixes: list[str] = []
    group_convs: dict[str, tuple[str, bool]] = {}
    for rel_path, src, root_node, imported_ns, aliases in parsed_files:
        if not include_tests and is_test_path(rel_path, csharp_test_dirs=csharp_test_dirs):
            continue
        primary_ns = _primary_namespace(root_node, src, root_ns)
        for n in _iter_nodes(root_node):
            if n.type == "method_declaration":
                _scan_method_group_conv(
                    plugin,
                    n,
                    src,
                    primary_ns,
                    imported_ns,
                    aliases,
                    known_fqs,
                    type_by_name,
                    group_convs,
                )
            elif n.type == "invocation_expression":
                fn = n.child_by_field_name("function")
                if fn is None or fn.type != "member_access_expression":
                    continue
                mname = _strip_generics(_text(fn.child_by_field_name("name"), src))
                recv = fn.child_by_field_name("expression")
                args = _call_args(n)
                pref: str | None = None
                if (
                    mname in ("Add", "Insert")
                    and recv is not None
                    and recv.type == "member_access_expression"
                    and _text(recv.child_by_field_name("name"), src).strip() == "Conventions"
                ):
                    carg = (
                        args[0]
                        if mname == "Add" and args
                        else (args[1] if len(args) >= 2 else None)
                    )
                    if carg is not None and carg.type == "object_creation_expression":
                        raw_t = _strip_generics(_text(carg.child_by_field_name("type"), src))
                        t_fq = plugin._resolve_base(
                            raw_t, primary_ns, imported_ns, aliases, known_fqs, type_by_name
                        )
                        simple_t = raw_t.rsplit(".", 1)[-1]
                        if t_fq in conv_defaults or simple_t in conv_simple:
                            cargs = _call_args(carg)
                            pref = _extract_prefix_expr(cargs[0] if cargs else None, src)
                            if pref is None:
                                pref = conv_defaults.get(t_fq) or conv_simple.get(simple_t) or ""
                elif mname.startswith("Use") and mname.endswith("RoutePrefix") and args:
                    pref = _extract_prefix_expr(args[0], src)
                if pref and pref not in global_prefixes:
                    global_prefixes.append(pref)
    return global_prefixes, group_convs


def _endpoint_group_prefix(
    tnode: Node,
    tname: str,
    child_fq: str,
    src: bytes,
    base_map: dict[str, list[str]],
    group_convs: dict[str, tuple[str, bool]],
    class_meta: dict[str, dict[str, Any]],
) -> str | None:
    if class_meta.get(child_fq, {}).get("abstract"):
        return None
    matched = next(
        (
            group_convs[anc]
            for anc in _ancestors_bfs(child_fq, base_map)
            if anc != child_fq and anc in group_convs
        ),
        None,
    )
    if matched is None:
        return None
    tbody = tnode.child_by_field_name("body")
    if tbody is not None:
        for member in tbody.children:
            if (
                member.type == "property_declaration"
                and _text(member.child_by_field_name("name"), src).strip() == "RoutePrefix"
            ):
                expr = next(
                    (
                        c.named_children[0]
                        for c in member.children
                        if c.type in ("arrow_expression_clause", "equals_value_clause")
                        and c.named_children
                    ),
                    None,
                )
                if (override := _extract_cs_string_arg(expr, src)) is not None:
                    return override
    tmpl, lower = matched
    return tmpl.replace("{ClassName}", tname.lower() if lower else tname)


def _initial_route_groups(
    member: Node, src: bytes, group_prefix: str | None
) -> dict[str, tuple[str, list[str], bool]] | None:
    if group_prefix is None or (plist := member.child_by_field_name("parameters")) is None:
        return None
    for p in plist.named_children:
        if p.type == "parameter":
            ptype = _text(p.child_by_field_name("type"), src).strip().rsplit(".", 1)[-1]
            pname = _text(p.child_by_field_name("name"), src).strip()
            if pname and ptype in ("RouteGroupBuilder", "IEndpointRouteBuilder"):
                return {pname: (group_prefix, [], False)}
    return None


def _extract_non_http_class_entrypoints(
    tnode: Node,
    src: bytes,
    rel_path: str,
    type_fq: str,
    tname: str,
    cols: LineColumns,
    class_meta: dict[str, dict[str, Any]],
    base_map: dict[str, list[str]],
    entrypoints: list[dict[str, Any]],
) -> None:
    """Extract `Program.Main`, `BackgroundService`/`IHostedService`, and `[Function]` roots."""
    body = tnode.child_by_field_name("body")
    if body is None:
        return
    is_abstract = bool(class_meta.get(type_fq, {}).get("abstract"))
    is_hosted = not is_abstract and any(
        anc != type_fq and anc.rsplit(".", 1)[-1] in _HOSTED_SERVICE_BASES
        for anc in _ancestors_bfs(type_fq, base_map)
    )
    hosted_candidates: dict[str, tuple[Node, int, int]] = {}

    for member in body.children:
        if member.type != "method_declaration":
            continue
        mname = _text(member.child_by_field_name("name"), src).strip()
        if not mname:
            continue
        mods = {_text(c, src).strip() for c in member.children if c.type == "modifier"}
        mline = member.start_point[0] + 1
        mcol = cols.col(member.start_point[0], member.start_point[1])
        m_fq = f"{type_fq}.{mname}"

        if mname == "Main" and "static" in mods:
            entrypoints.append(
                {
                    "kind": "main",
                    "name": "Main",
                    "method": None,
                    "route_or_trigger": m_fq,
                    "file_path": rel_path,
                    "line": mline,
                    "col": mcol,
                    "symbol_fqname": m_fq,
                    "auth_symbols_json": "[]",
                }
            )

        if is_hosted and mname in ("ExecuteAsync", "StartAsync"):
            hosted_candidates[mname] = (member, mline, mcol)

        if not is_abstract:
            m_attrs = _parse_attr_list(member, src)
            fn_attr = next((a for a in m_attrs if a["name"] in ("Function", "FunctionName")), None)
            if fn_attr is not None:
                fn_name = _attr_arg(fn_attr, "name", mname) or mname
                kind = "job"
                plist = member.child_by_field_name("parameters")
                for param in plist.named_children if plist is not None else ():
                    if param.type != "parameter":
                        continue
                    for pattr in _parse_attr_list(param, src):
                        if pattr["name"] in _AZFUNC_TRIGGER_KINDS:
                            kind = _AZFUNC_TRIGGER_KINDS[pattr["name"]]
                            break
                entrypoints.append(
                    {
                        "kind": kind,
                        "name": mname,
                        "method": None,
                        "route_or_trigger": fn_name,
                        "file_path": rel_path,
                        "line": mline,
                        "col": mcol,
                        "symbol_fqname": m_fq,
                        "auth_symbols_json": "[]",
                    }
                )

    if is_hosted and hosted_candidates:
        chosen = "ExecuteAsync" if "ExecuteAsync" in hosted_candidates else "StartAsync"
        _node, hline, hcol = hosted_candidates[chosen]
        entrypoints.append(
            {
                "kind": "job",
                "name": chosen,
                "method": None,
                "route_or_trigger": f"{tname}.{chosen}",
                "file_path": rel_path,
                "line": hline,
                "col": hcol,
                "symbol_fqname": f"{type_fq}.{chosen}",
                "auth_symbols_json": "[]",
            }
        )
