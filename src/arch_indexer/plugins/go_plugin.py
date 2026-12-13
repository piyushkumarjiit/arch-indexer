# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import threading
from pathlib import Path, PurePosixPath
from typing import Any

import tree_sitter_go as tsgo
from tree_sitter import Language, Node, Parser

from arch_indexer.core.ast_roles import (
    RefRole,
    classify_ast_node,
    collect_imported_packages,
)
from arch_indexer.core.config import (
    DEFAULT_CHUNK_FILES,
    DEFAULT_UNIT_TIMEOUT_SEC,
    get_cache_dir,
)
from arch_indexer.core.source_scope import is_test_path
from arch_indexer.core.toolchain import (
    EXCLUDED_DIR_NAMES,
    check_host_runtimes,
    check_tool_status,
    get_repo_files,
)
from arch_indexer.facts import extract_facts
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras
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

_GO_LANGUAGE = Language(tsgo.language())
_PACKAGE_CLAUSE_RE = re.compile(r"^\s*package\s+([A-Za-z_]\w*)", re.MULTILINE)
_GO_MOD_MODULE_RE = re.compile(r"^\s*module\s+(\S+)", re.MULTILINE)
_HTTP_METHOD_PREFIX_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(.+)$")

_GIN_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"})
_CHI_VERBS = frozenset({"Get", "Post", "Put", "Delete", "Patch", "Options", "Head"})
_AUTH_MIDDLEWARE_RE = re.compile(
    r"(?:auth|jwt|oauth|oidc|rbac|acl|perm|guard|require|verify|token|session|policy)",
    re.IGNORECASE,
)


def _get_node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _unquote_go_string(node: Node | None, source_bytes: bytes) -> str | None:
    if node is None:
        return None
    if node.type == "interpreted_string_literal":
        raw = _get_node_text(node, source_bytes)
        if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
            return raw[1:-1]
    elif node.type == "raw_string_literal":
        raw = _get_node_text(node, source_bytes)
        if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
            return raw[1:-1]
    return None


def _eval_go_string_expr(
    node: Node | None,
    source_bytes: bytes,
    module_name: str,
    local_imports: dict[str, str],
    pkg_consts: dict[tuple[str, str], str],
    resolve_const: Any = None,
) -> str | None:
    """Evaluate a Go string literal, const identifier, selector, or ``+`` concatenation."""
    if node is None:
        return None
    if (lit := _unquote_go_string(node, source_bytes)) is not None:
        return lit
    rec = lambda n: _eval_go_string_expr(  # noqa: E731
        n, source_bytes, module_name, local_imports, pkg_consts, resolve_const
    )
    if node.type == "parenthesized_expression" and node.named_children:
        return rec(node.named_children[0])
    if node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        if op is not None and _get_node_text(op, source_bytes).strip() == "+":
            left, right = (
                rec(node.child_by_field_name("left")),
                rec(node.child_by_field_name("right")),
            )
            return (left + right) if (left is not None and right is not None) else None
        return None
    key: tuple[str, str] | None = None
    if node.type == "identifier":
        name = _get_node_text(node, source_bytes).strip()
        key = (module_name, name) if name else None
    elif node.type == "selector_expression":
        op, fld = node.child_by_field_name("operand"), node.child_by_field_name("field")
        if op is not None and op.type == "identifier" and fld is not None:
            tpkg = local_imports.get(_get_node_text(op, source_bytes).strip(), "")
            cname = _get_node_text(fld, source_bytes).strip()
            key = (tpkg, cname) if (tpkg and cname) else None
    if key is None:
        return None
    return pkg_consts[key] if key in pkg_consts else (resolve_const(key) if resolve_const else None)


def _parse_go_mod_module(go_mod_path: Path) -> str:
    try:
        text = go_mod_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = _GO_MOD_MODULE_RE.search(text)
    return m.group(1).strip("\"'") if m else ""


def _extract_go_package(root: Node | None, source_bytes: bytes) -> str:
    if root is not None:
        for child in root.children:
            if child.type == "package_clause":
                for sub in child.named_children:
                    if sub.type == "package_identifier":
                        return _get_node_text(sub, source_bytes).strip()
    text = source_bytes.decode("utf-8", errors="replace")
    m = _PACKAGE_CLAUSE_RE.search(text)
    return m.group(1) if m else ""


def _module_for_go_file(
    repo_root: Path,
    rel_path: str,
    content_bytes: bytes | None,
    unit: IndexUnit | None = None,
    *,
    tree_root: Node | None = None,
) -> str:
    """Derive the Go package module identifier for ``rel_path``."""
    del repo_root, unit
    parent = PurePosixPath(rel_path).parent.as_posix()
    if parent not in ("", "."):
        return parent.replace("/", ".")
    if content_bytes is not None:
        pkg = _extract_go_package(tree_root, content_bytes)
        if pkg:
            return pkg
    return "main"


def _default_pkg_ident(import_path: str) -> str:
    parts = [p for p in import_path.strip("/").split("/") if p]
    if not parts:
        return ""
    last = parts[-2] if len(parts) > 1 and re.fullmatch(r"v\d+", parts[-1]) else parts[-1]
    return re.sub(r"\.v\d+$", "", last)


def _unwrap_type_name(node: Node | None, source_bytes: bytes) -> str:
    if node is None:
        return ""
    txt = re.sub(r"\s+", "", _get_node_text(node, source_bytes)).lstrip("*&")
    return re.sub(r"\[.*\]$", "", txt)


def _receiver_type_name(method_node: Node, source_bytes: bytes) -> str:
    recv_list = method_node.child_by_field_name("receiver")
    if recv_list is None:
        return ""
    for param in recv_list.named_children:
        if param.type == "parameter_declaration":
            t_node = param.child_by_field_name("type")
            if t_node is not None:
                return _unwrap_type_name(t_node, source_bytes).rsplit(".", 1)[-1]
    return ""


def _join_route(prefix: str, path: str) -> str:
    if not prefix:
        return path or "/"
    if not path or path == "/":
        return prefix if prefix.startswith("/") else f"/{prefix}"
    joined = "/".join(part.strip("/") for part in (prefix, path) if part and part.strip("/"))
    return f"/{joined}" if joined else "/"


def _arg_nodes(args_node: Node | None) -> list[Node]:
    if args_node is None:
        return []
    return [c for c in args_node.named_children if c.type != "comment"]


def _split_http_pattern(pattern: str) -> tuple[str | None, str]:
    """Parse Go 1.22+ ``'METHOD /path'`` patterns, falling back to ``(None, pattern)``."""
    m = _HTTP_METHOD_PREFIX_RE.match(pattern.strip())
    if m:
        return m.group(1), m.group(2).strip()
    return None, pattern


def _visibility_for_go_name(name: str) -> str:
    return "public" if name and name[:1].isupper() else "package"


def _is_auth_middleware(name: str) -> bool:
    return bool(name and _AUTH_MIDDLEWARE_RE.search(name))


def _middleware_names(nodes: list[Node], source_bytes: bytes) -> list[str]:
    names: list[str] = []
    for node in nodes:
        txt = re.sub(r"\s+", "", _get_node_text(node, source_bytes))
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes)) if fn else txt
        if txt and _is_auth_middleware(txt) and txt not in names:
            names.append(txt)
    return names


class GoPlugin(LanguagePlugin):
    """Two-tier language plugin for Go (Tier 1: scip-go, Tier 2: tree-sitter-go)."""

    def __init__(self) -> None:
        self.language = _GO_LANGUAGE
        self._parser_local = threading.local()

    @property
    def parser(self) -> Parser:
        p = getattr(self._parser_local, "parser", None)
        if p is None:
            p = Parser(self.language)
            self._parser_local.parser = p
        return p

    @property
    def name(self) -> str:
        return "go"

    def detect(
        self,
        repo: Path,
        chunk_files: int = DEFAULT_CHUNK_FILES,
        *,
        include_tests: bool = False,
    ) -> list[IndexUnit]:
        """Discover Go module units per ``go.mod`` (and any standalone root ``*.go`` files)."""
        del chunk_files
        repo_path = repo.resolve()
        files = get_repo_files(repo_path, include_tests=include_tests)
        all_go_files = [
            repo_path / f for f in files if f.endswith(".go") and "vendor" not in Path(f).parts
        ]
        if not all_go_files:
            return []

        go_mods: list[Path] = []
        for rel in files:
            parts = Path(rel).parts
            if (
                os.path.basename(rel) == "go.mod"
                and "vendor" not in parts
                and not any(excluded in parts for excluded in EXCLUDED_DIR_NAMES)
            ):
                go_mods.append(repo_path / rel)

        go_mods.sort(key=lambda p: (-len(p.parts), p.as_posix()))
        go_mod_paths = {
            gomod.relative_to(repo_path).as_posix(): _parse_go_mod_module(gomod)
            for gomod in go_mods
        }
        module_roots = [
            [PurePosixPath(rel).parent.as_posix(), mod_path]
            for rel, mod_path in go_mod_paths.items()
        ]

        assigned: set[Path] = set()
        units: list[IndexUnit] = []
        for gomod in go_mods:
            mod_dir = gomod.parent
            rel_dir = mod_dir.relative_to(repo_path).as_posix()
            unit_key = rel_dir if rel_dir != "." else "root"
            mod_path = go_mod_paths[gomod.relative_to(repo_path).as_posix()]
            unit_name = mod_path or unit_key
            unit_id = f"go:{unit_key}"

            unit_files = [
                f for f in all_go_files if f not in assigned and f.is_relative_to(mod_dir)
            ]
            if unit_files:
                assigned.update(unit_files)
                meta: dict[str, Any] = {
                    "go_mod": gomod.relative_to(repo_path).as_posix(),
                    "module_roots": module_roots,
                }
                if mod_path:
                    meta["module_path"] = mod_path
                units.append(
                    IndexUnit(
                        unit_id=unit_id,
                        name=unit_name,
                        language="go",
                        root_dir=repo_path,
                        files=sorted(unit_files),
                        metadata=meta,
                    )
                )

        remaining = [f for f in all_go_files if f not in assigned]
        if remaining:
            units.append(
                IndexUnit(
                    unit_id="go:root",
                    name="root",
                    language="go",
                    root_dir=repo_path,
                    files=sorted(remaining),
                    metadata={"module_roots": module_roots, "no_manifest": True},
                )
            )

        return sorted(units, key=lambda u: u.unit_id)

    def extract_definitions(
        self, unit: IndexUnit
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Extract Go file and symbol definitions using tree-sitter-go."""
        repo_root = unit.root_dir.resolve()
        file_records: list[dict[str, Any]] = []
        symbol_records: list[dict[str, Any]] = []

        for full_path in unit.files:
            try:
                rel_path = full_path.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = str(full_path)

            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue

            sha256 = hashlib.sha256(source_bytes).hexdigest()
            line_count = len(source_bytes.splitlines())
            tree = self.parser.parse(source_bytes)
            root = tree.root_node
            module_name = _module_for_go_file(
                repo_root, rel_path, source_bytes, unit, tree_root=root
            )
            columns = LineColumns(source_bytes)

            file_records.append(
                {
                    "path": rel_path,
                    "language": "go",
                    "sha256": sha256,
                    "line_count": line_count,
                    "module": module_name,
                    "tier": IndexingTier.TIER2.value,
                    "fallback_reason": "tool_unavailable",
                    "ecosystem": ecosystem_for_language("go"),
                }
            )

            self._extract_file_symbols(
                root, source_bytes, rel_path, module_name, columns, symbol_records
            )

        return file_records, symbol_records

    def _extract_file_symbols(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        columns: LineColumns,
        symbol_records: list[dict[str, Any]],
    ) -> None:
        for child in root.named_children:
            if child.type == "function_declaration":
                name_node = child.child_by_field_name("name")
                if name_node is None:
                    continue
                name = _get_node_text(name_node, source_bytes).strip()
                if not name:
                    continue
                fqname = f"{module_name}.{name}" if module_name else name
                body_sha = hashlib.sha256(
                    _get_node_text(child, source_bytes).encode("utf-8")
                ).hexdigest()
                symbol_records.append(
                    {
                        "fqname": fqname,
                        "name": name,
                        "kind": "function",
                        "file_path": rel_path,
                        "start_line": child.start_point[0] + 1,
                        "end_line": child.end_point[0] + 1,
                        "body_sha256": body_sha,
                        "visibility": _visibility_for_go_name(name),
                        "decorators_json": "[]",
                        **definition_extras("go", child, source_bytes, columns),
                    }
                )
            elif child.type == "method_declaration":
                name_node = child.child_by_field_name("name")
                if name_node is None:
                    continue
                name = _get_node_text(name_node, source_bytes).strip()
                recv_type = _receiver_type_name(child, source_bytes)
                if not name:
                    continue
                parts = [p for p in (module_name, recv_type, name) if p]
                fqname = ".".join(parts)
                body_sha = hashlib.sha256(
                    _get_node_text(child, source_bytes).encode("utf-8")
                ).hexdigest()
                symbol_records.append(
                    {
                        "fqname": fqname,
                        "name": name,
                        "kind": "method",
                        "file_path": rel_path,
                        "start_line": child.start_point[0] + 1,
                        "end_line": child.end_point[0] + 1,
                        "body_sha256": body_sha,
                        "visibility": _visibility_for_go_name(name),
                        "decorators_json": "[]",
                        **definition_extras("go", child, source_bytes, columns),
                    }
                )
            elif child.type == "type_declaration":
                for spec in child.named_children:
                    if spec.type not in ("type_spec", "type_alias"):
                        continue
                    name_node = spec.child_by_field_name("name")
                    if name_node is None:
                        continue
                    tname = _get_node_text(name_node, source_bytes).strip()
                    if not tname:
                        continue
                    type_node = spec.child_by_field_name("type")
                    kind = (
                        "interface"
                        if type_node is not None and type_node.type == "interface_type"
                        else "class"
                    )
                    tfq = f"{module_name}.{tname}" if module_name else tname
                    body_sha = hashlib.sha256(
                        _get_node_text(spec, source_bytes).encode("utf-8")
                    ).hexdigest()
                    extras = definition_extras("go", spec, source_bytes, columns)
                    if (
                        extras["docstring"] is None
                        and len(
                            [
                                c
                                for c in child.named_children
                                if c.type in ("type_spec", "type_alias")
                            ]
                        )
                        == 1
                    ):
                        extras["docstring"] = definition_extras("go", child, source_bytes, columns)[
                            "docstring"
                        ]
                    symbol_records.append(
                        {
                            "fqname": tfq,
                            "name": tname,
                            "kind": kind,
                            "file_path": rel_path,
                            "start_line": spec.start_point[0] + 1,
                            "end_line": spec.end_point[0] + 1,
                            "body_sha256": body_sha,
                            "visibility": _visibility_for_go_name(tname),
                            "decorators_json": "[]",
                            **extras,
                        }
                    )
                    if kind == "interface" and type_node is not None:
                        for elem in type_node.named_children:
                            if elem.type != "method_elem":
                                continue
                            mname_node = elem.child_by_field_name("name")
                            if mname_node is None:
                                continue
                            mname = _get_node_text(mname_node, source_bytes).strip()
                            if not mname:
                                continue
                            mfq = f"{tfq}.{mname}"
                            m_sha = hashlib.sha256(
                                _get_node_text(elem, source_bytes).encode("utf-8")
                            ).hexdigest()
                            symbol_records.append(
                                {
                                    "fqname": mfq,
                                    "name": mname,
                                    "kind": "method",
                                    "file_path": rel_path,
                                    "start_line": elem.start_point[0] + 1,
                                    "end_line": elem.end_point[0] + 1,
                                    "body_sha256": m_sha,
                                    "visibility": _visibility_for_go_name(mname),
                                    "decorators_json": "[]",
                                    **definition_extras("go", elem, source_bytes, columns),
                                }
                            )

    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        """Attempt precise Tier 1 indexing via ``scip-go`` (offline via GOPROXY=off)."""
        from arch_indexer.plugins.scip import ingest_scip, scip_output_path

        if unit.metadata.get("no_manifest"):
            return FallbackSignal(
                reason="no_manifest",
                message=f"No go.mod manifest for unit {unit.unit_id}; using Tier 2",
            )

        cache_dir = get_cache_dir(limits.get("cache_dir"))
        go_runtime = check_host_runtimes(unit.root_dir).get("go")
        if go_runtime is None or not go_runtime.available:
            msg = go_runtime.message if go_runtime else "go executable not found in PATH"
            return FallbackSignal(
                reason="tool_unavailable", message=f"Go runtime unavailable: {msg}"
            )

        tool_status = check_tool_status("scip-go", cache_dir=cache_dir)
        if not tool_status.installed or not tool_status.install_path:
            return FallbackSignal(
                reason="tool_unavailable",
                message="scip-go binary is not installed in the cache",
            )

        go_mod_rel = unit.metadata.get("go_mod")
        work_dir = (unit.root_dir / go_mod_rel).parent if go_mod_rel else unit.root_dir
        if not (work_dir / "go.mod").is_file():
            return FallbackSignal(
                reason="build_failure",
                message=f"No go.mod found in {work_dir} for scip-go",
            )

        scip_file = scip_output_path(limits.get("scip_tmp_dir"), unit, cache_dir)
        scip_file.unlink(missing_ok=True)
        timeout = limits.get("unit_timeout_sec", DEFAULT_UNIT_TIMEOUT_SEC)

        cmd = [
            str(tool_status.install_path),
            "index",
            "--module-root",
            ".",
            "--output",
            str(scip_file),
            "--quiet",
        ]
        if not limits.get("include_tests"):
            cmd.append("--skip-tests")

        env = dict(os.environ)
        env["GOPROXY"] = "off"
        env["GOSUMDB"] = "off"

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(
                reason="timeout",
                message=f"scip-go timed out after {timeout}s in {work_dir}",
            )
        except OSError as exc:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="build_failure", message=f"Failed to run scip-go: {exc}")

        if proc.returncode != 0 or not scip_file.is_file() or scip_file.stat().st_size == 0:
            scip_file.unlink(missing_ok=True)
            output = (proc.stderr or "") + "\n" + (proc.stdout or "")
            return FallbackSignal(
                reason="build_failure",
                message=output.strip() or f"scip-go exited with code {proc.returncode}",
            )

        tier2_result = self.index_unit_tier2(
            unit,
            symbol_context=symbol_context,
            definitions=definitions,
            include_tests=bool(limits.get("include_tests")),
        )
        try:
            return ingest_scip(
                scip_file,
                unit,
                work_dir=work_dir,
                tier2_result=tier2_result,
                symbol_context=symbol_context,
            )
        except Exception as exc:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="build_failure", message=f"SCIP ingest failed: {exc}")

    def _build_internal_import_map(
        self,
        unit: IndexUnit,
        file_records: list[dict[str, Any]],
        symbol_context: dict[str, Any] | None,
    ) -> dict[str, str]:
        """Map Go import paths belonging to this repo to internal stored module names."""
        import_map: dict[str, str] = {}
        mod_roots: dict[str, str] = {}
        for mod_dir, mod_path in unit.metadata.get("module_roots") or ():
            mod_roots[str(mod_dir)] = str(mod_path)
        if not mod_roots and unit.metadata.get("go_mod"):
            mod_dir = PurePosixPath(str(unit.metadata["go_mod"])).parent.as_posix()
            mod_roots[mod_dir] = str(unit.metadata.get("module_path") or "")

        all_go_files = list(file_records)
        if symbol_context:
            all_go_files.extend(symbol_context.get("file_records", {}).get("go", ()))

        dir_to_module: dict[str, str] = {}
        for f in all_go_files:
            parent = PurePosixPath(f["path"]).parent.as_posix()
            dir_to_module[parent] = f["module"]

        # A package directory belongs to the deepest enclosing go.mod; a parent module
        # must not claim import paths for packages owned by a nested module.
        deepest_first = sorted(mod_roots, key=lambda d: -len(PurePosixPath(d).parts))
        for file_dir, mod_name in dir_to_module.items():
            owner = next(
                (
                    mod_dir
                    for mod_dir in deepest_first
                    if mod_dir == "." or file_dir == mod_dir or file_dir.startswith(f"{mod_dir}/")
                ),
                None,
            )
            if owner is None:
                continue
            mod_path = mod_roots[owner]
            if not mod_path:
                continue
            if owner == ".":
                import_map[mod_path if file_dir == "." else f"{mod_path}/{file_dir}"] = mod_name
            elif file_dir == owner:
                import_map[mod_path] = mod_name
            else:
                import_map[f"{mod_path}/{file_dir[len(owner) + 1 :]}"] = mod_name

        return import_map

    def index_unit_tier2(
        self,
        unit: IndexUnit,
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
        *,
        include_tests: bool = False,
    ) -> IndexResult:
        """Fallback Tier 2 tree-sitter indexing for Go."""
        repo_root = unit.root_dir.resolve()
        if definitions is not None:
            file_records, symbol_records = definitions
        else:
            file_records, symbol_records = self.extract_definitions(unit)

        known_fqnames: set[str] = set()
        known_names: dict[str, str] = {}
        if symbol_context:
            known_fqnames.update(symbol_context.get("fqnames", {}).get("go", ()))
            known_names.update(symbol_context.get("names", {}).get("go", {}))
        else:
            known_fqnames.update(s["fqname"] for s in symbol_records)
            known_names.update(build_name_table(symbol_records, file_records))

        internal_import_map = self._build_internal_import_map(unit, file_records, symbol_context)

        # Index struct field types per package module so `s.db.Query(...)` resolves across files.
        struct_fields: dict[tuple[str, str], str] = {}
        parsed_files: list[tuple[str, bytes, Node, str]] = []
        for full_path in unit.files:
            try:
                rel_path = full_path.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = str(full_path)
            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue
            tree = self.parser.parse(source_bytes)
            root = tree.root_node
            module_name = _module_for_go_file(
                repo_root, rel_path, source_bytes, unit, tree_root=root
            )
            parsed_files.append((rel_path, source_bytes, root, module_name))
            self._collect_struct_fields(
                root, source_bytes, module_name, internal_import_map, struct_fields
            )

        pkg_consts = self._collect_pkg_consts(
            parsed_files, internal_import_map, include_tests=include_tests
        )
        mounted_prefixes_by_fn, local_router_mounts = self._collect_chi_mount_prefixes(
            parsed_files,
            internal_import_map,
            struct_fields,
            pkg_consts,
            known_fqnames,
            known_names,
            include_tests=include_tests,
        )

        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        entrypoints: list[dict[str, Any]] = []
        facts: list[dict[str, Any]] = []

        for rel_path, source_bytes, root, module_name in parsed_files:
            self._analyze_file(
                root,
                source_bytes,
                rel_path,
                module_name,
                known_fqnames,
                known_names,
                internal_import_map,
                struct_fields,
                references,
                unresolved_refs,
                entrypoints,
                facts,
                include_tests=include_tests,
                pkg_consts=pkg_consts,
                mounted_prefixes_by_fn=mounted_prefixes_by_fn,
                local_router_mounts=local_router_mounts,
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
            infra_artifacts=[],
            facts=facts,
            symbol_relations=relations_from_inherits_facts(facts),
        )

    def _collect_struct_fields(
        self,
        root: Node,
        source_bytes: bytes,
        module_name: str,
        internal_import_map: dict[str, str],
        struct_fields: dict[tuple[str, str], str],
    ) -> None:
        local_imports: dict[str, str] = {}
        for child in root.named_children:
            if child.type == "import_declaration":
                self._collect_import_bindings(
                    child, source_bytes, internal_import_map, local_imports
                )
            elif child.type == "type_declaration":
                for spec in child.named_children:
                    if spec.type != "type_spec":
                        continue
                    tname_node = spec.child_by_field_name("name")
                    type_node = spec.child_by_field_name("type")
                    if tname_node is None or type_node is None or type_node.type != "struct_type":
                        continue
                    sname = _get_node_text(tname_node, source_bytes).strip()
                    struct_fq = f"{module_name}.{sname}" if module_name else sname
                    flist = next(
                        (c for c in type_node.named_children if c.type == "field_declaration_list"),
                        None,
                    )
                    if flist is None:
                        continue
                    for fdecl in flist.named_children:
                        if fdecl.type != "field_declaration":
                            continue
                        ftype = _unwrap_type_name(fdecl.child_by_field_name("type"), source_bytes)
                        if not ftype:
                            continue
                        resolved = self._resolve_type_fqname(ftype, module_name, local_imports)
                        for sub in fdecl.named_children:
                            if sub.type == "field_identifier":
                                fname = _get_node_text(sub, source_bytes).strip()
                                if fname and resolved:
                                    struct_fields[(struct_fq, fname)] = resolved

    def _collect_pkg_consts(
        self,
        parsed_files: list[tuple[str, bytes, Node, str]],
        internal_import_map: dict[str, str],
        *,
        include_tests: bool = False,
    ) -> dict[tuple[str, str], str]:
        """Collect and evaluate package-level Go string ``const`` declarations."""
        raw_consts: dict[tuple[str, str], tuple[Node, bytes, str, dict[str, str]]] = {}
        for rel_path, source_bytes, root, module_name in parsed_files:
            if not include_tests and is_test_path(rel_path):
                continue
            local_imports: dict[str, str] = {}
            for child in root.named_children:
                if child.type == "import_declaration":
                    self._collect_import_bindings(
                        child, source_bytes, internal_import_map, local_imports
                    )
                elif child.type == "const_declaration":
                    for spec in child.named_children:
                        if spec.type != "const_spec":
                            continue
                        names = [c for c in spec.named_children if c.type == "identifier"]
                        expr_list = next(
                            (c for c in spec.named_children if c.type == "expression_list"),
                            None,
                        )
                        values = list(expr_list.named_children) if expr_list is not None else []
                        for idx, nnode in enumerate(names):
                            cname = _get_node_text(nnode, source_bytes).strip()
                            if cname and idx < len(values):
                                raw_consts[(module_name, cname)] = (
                                    values[idx],
                                    source_bytes,
                                    module_name,
                                    local_imports,
                                )

        resolved: dict[tuple[str, str], str] = {}
        visiting: set[tuple[str, str]] = set()

        def resolve_key(key: tuple[str, str]) -> str | None:
            if key in resolved:
                return resolved[key]
            if key in visiting or key not in raw_consts:
                return None
            visiting.add(key)
            val_node, src, mod, imps = raw_consts[key]
            val = _eval_go_string_expr(val_node, src, mod, imps, resolved, resolve_key)
            visiting.discard(key)
            if val is not None:
                resolved[key] = val
            return val

        for key in list(raw_consts):
            resolve_key(key)
        return resolved

    def _resolve_go_callee(
        self,
        fn_text: str,
        module_name: str,
        file_imports: dict[str, str],
        raw_imports_by_local: dict[str, str],
        internal_import_map: dict[str, str],
        struct_fields: dict[tuple[str, str], str],
        known_fqnames: set[str],
        known_names: dict[str, str],
        local_types: dict[str, str],
        recv_struct_fq: str | None,
    ) -> tuple[str, bool]:
        """Return ``(resolved_fqname, is_internal)`` for a Go call target."""
        parts = fn_text.split(".")
        head = parts[0]
        if head in local_types:
            base_type = local_types[head]
            if len(parts) >= 3 and (base_type, parts[1]) in struct_fields:
                field_type = struct_fields[(base_type, parts[1])]
                cand = ".".join([field_type, *parts[2:]])
                return cand, cand in known_fqnames
            if len(parts) >= 2:
                cand = ".".join([base_type, *parts[1:]])
                return cand, cand in known_fqnames
            return base_type, base_type in known_fqnames

        if recv_struct_fq and len(parts) >= 2 and (recv_struct_fq, head) in struct_fields:
            field_type = struct_fields[(recv_struct_fq, head)]
            cand = ".".join([field_type, *parts[1:]])
            return cand, cand in known_fqnames

        if head in file_imports:
            target_pkg = file_imports[head]
            rest = ".".join(parts[1:])
            cand = f"{target_pkg}.{rest}" if rest else target_pkg
            is_int = raw_imports_by_local.get(head) in internal_import_map
            return cand, is_int or cand in known_fqnames

        same_pkg = f"{module_name}.{fn_text}" if module_name else fn_text
        if same_pkg in known_fqnames:
            return same_pkg, True
        if "." not in fn_text and fn_text in known_names:
            return known_names[fn_text], True
        return fn_text, False

    def _collect_chi_mount_prefixes(
        self,
        parsed_files: list[tuple[str, bytes, Node, str]],
        internal_import_map: dict[str, str],
        struct_fields: dict[tuple[str, str], str],
        pkg_consts: dict[tuple[str, str], str],
        known_fqnames: set[str],
        known_names: dict[str, str],
        *,
        include_tests: bool = False,
    ) -> tuple[dict[str, list[str]], dict[tuple[str, str], str]]:
        """Build mounted prefix mappings from ``chi`` ``Mount`` and 1-hop wrapper calls."""
        all_fn_fqnames: set[str] = set()
        mount_wrappers: dict[str, tuple[int, int]] = {}
        fn_return_types: dict[str, str] = {}
        fn_delegates: dict[str, str] = {}

        def fn_fq_for(decl: Node, src: bytes, mod: str) -> tuple[str, str | None]:
            name_node = decl.child_by_field_name("name")
            fn_name = _get_node_text(name_node, src).strip() if name_node else ""
            if decl.type == "method_declaration":
                rtype = _receiver_type_name(decl, src)
                rstruct = f"{mod}.{rtype}" if (mod and rtype) else (rtype or None)
                return ".".join(p for p in (mod, rtype, fn_name) if p), rstruct
            return (f"{mod}.{fn_name}" if (mod and fn_name) else fn_name), None

        def param_names_list(params_node: Node | None, src: bytes) -> list[str]:
            if params_node is None:
                return []
            return [
                _get_node_text(sub, src).strip()
                for pdecl in params_node.named_children
                if pdecl.type in ("parameter_declaration", "variadic_parameter_declaration")
                for sub in pdecl.named_children
                if sub.type == "identifier" and _get_node_text(sub, src).strip()
            ]

        def param_name_from_arg(arg: Node, src: bytes) -> str | None:
            if arg.type == "identifier":
                return _get_node_text(arg, src).strip()
            if arg.type == "call_expression":
                fn = arg.child_by_field_name("function")
                if fn is not None and fn.type == "selector_expression":
                    op = fn.child_by_field_name("operand")
                    if op is not None and op.type == "identifier":
                        return _get_node_text(op, src).strip()
            return None

        def resolve_call(
            expr: Node,
            ctx: tuple[bytes, str, dict[str, str], dict[str, str], str | None],
            ltypes: dict[str, str],
        ) -> str | None:
            if expr.type != "call_expression":
                return None
            src, mod, fimps, rimpts, rstruct = ctx
            cfn = expr.child_by_field_name("function")
            if cfn is None:
                return None
            if cfn.type == "selector_expression":
                op, fld = cfn.child_by_field_name("operand"), cfn.child_by_field_name("field")
                if op is not None and op.type == "call_expression" and fld is not None:
                    base_fq = resolve_call(op, ctx, ltypes)
                    mname = _get_node_text(fld, src).strip()
                    if base_fq and base_fq in fn_return_types and mname:
                        return f"{fn_return_types[base_fq]}.{mname}"
            ctxt = re.sub(r"\s+", "", _get_node_text(cfn, src))
            fq, _ = self._resolve_go_callee(
                ctxt,
                mod,
                fimps,
                rimpts,
                internal_import_map,
                struct_fields,
                known_fqnames,
                known_names,
                ltypes,
                rstruct,
            )
            return fq

        fn_entries: list[
            tuple[str, Node, Node, tuple[bytes, str, dict[str, str], dict[str, str], str | None]]
        ] = []
        for rel_path, source_bytes, root, module_name in parsed_files:
            if not include_tests and is_test_path(rel_path):
                continue
            file_imports: dict[str, str] = {}
            raw_imports_by_local: dict[str, str] = {}
            for child in root.named_children:
                if child.type == "import_declaration":
                    for _, raw_path, alias in self._collect_import_bindings(
                        child, source_bytes, internal_import_map, file_imports
                    ):
                        if alias not in (".", "_"):
                            local_name = alias or _default_pkg_ident(raw_path)
                            if local_name:
                                raw_imports_by_local[local_name] = raw_path
            for child in root.named_children:
                if child.type in ("function_declaration", "method_declaration"):
                    fn_fq, recv_struct = fn_fq_for(child, source_bytes, module_name)
                    body = child.child_by_field_name("body")
                    if fn_fq and body is not None:
                        all_fn_fqnames.add(fn_fq)
                        ctx = (
                            source_bytes,
                            module_name,
                            file_imports,
                            raw_imports_by_local,
                            recv_struct,
                        )
                        fn_entries.append((fn_fq, child, body, ctx))

        # Pass 1: index return types, delegates, and 1-hop Mount wrappers.
        for fn_fq, child, body, ctx in fn_entries:
            src, mod, fimps, _, _ = ctx
            pindex = {
                p: i
                for i, p in enumerate(
                    param_names_list(child.child_by_field_name("parameters"), src)
                )
            }
            if (result_node := child.child_by_field_name("result")) is not None:
                rtype_txt = _unwrap_type_name(result_node, src)
                if rtype_txt and rtype_txt not in ("error", "http.Handler", "chi.Router"):
                    fn_return_types[fn_fq] = self._resolve_type_fqname(rtype_txt, mod, fimps)
            local_types: dict[str, str] = {}
            stack = [body]
            while stack:
                cur = stack.pop()
                if cur.type == "short_var_declaration":
                    left, right = cur.child_by_field_name("left"), cur.child_by_field_name("right")
                    if left is not None and right is not None:
                        rhs = list(right.named_children)
                        for idx, ln in enumerate(
                            c for c in left.named_children if c.type == "identifier"
                        ):
                            if idx < len(rhs):
                                rn = (
                                    rhs[idx].child_by_field_name("operand")
                                    if rhs[idx].type == "unary_expression"
                                    else rhs[idx]
                                )
                                if (
                                    rn is not None
                                    and rn.type == "composite_literal"
                                    and (
                                        ttxt := _unwrap_type_name(
                                            rn.child_by_field_name("type"), src
                                        )
                                    )
                                ):
                                    local_types[_get_node_text(ln, src).strip()] = (
                                        self._resolve_type_fqname(ttxt, mod, fimps)
                                    )
                elif cur.type == "return_statement" and cur.named_children:
                    ret_expr = cur.named_children[0]
                    if ret_expr.type == "expression_list" and ret_expr.named_children:
                        ret_expr = ret_expr.named_children[0]
                    unwrapped = (
                        ret_expr.child_by_field_name("operand")
                        if ret_expr.type == "unary_expression"
                        else ret_expr
                    )
                    if unwrapped is not None and unwrapped.type == "composite_literal":
                        if ttxt := _unwrap_type_name(unwrapped.child_by_field_name("type"), src):
                            fn_return_types.setdefault(
                                fn_fq, self._resolve_type_fqname(ttxt, mod, fimps)
                            )
                    elif unwrapped is not None and unwrapped.type == "identifier":
                        if (vname := _get_node_text(unwrapped, src).strip()) in local_types:
                            fn_return_types.setdefault(fn_fq, local_types[vname])
                    elif (
                        unwrapped is not None
                        and unwrapped.type == "call_expression"
                        and (dfq := resolve_call(unwrapped, ctx, local_types))
                    ):
                        fn_delegates.setdefault(fn_fq, dfq)
                elif cur.type == "call_expression" and fn_fq not in mount_wrappers:
                    cfn = cur.child_by_field_name("function")
                    if cfn is not None and cfn.type == "selector_expression":
                        fnode = cfn.child_by_field_name("field")
                        if fnode and _get_node_text(fnode, src).strip() == "Mount":
                            cargs = _arg_nodes(cur.child_by_field_name("arguments"))
                            if len(cargs) >= 2 and cargs[0].type == "identifier":
                                p_name = _get_node_text(cargs[0], src).strip()
                                h_name = param_name_from_arg(cargs[1], src)
                                if p_name in pindex and h_name and h_name in pindex:
                                    mount_wrappers[fn_fq] = (pindex[p_name], pindex[h_name])
                stack.extend(reversed(cur.named_children))

        # Pass 2: collect mount edges (caller_fn -> (prefix, target_fn)) and local mounts.
        mount_edges: list[tuple[str, str, str]] = []
        local_router_mounts: dict[tuple[str, str], str] = {}

        for fn_fq, child, body, ctx in fn_entries:
            source_bytes, module_name, file_imports, _, _ = ctx
            local_types = {}
            local_inits: dict[str, Node] = {}
            for pgroup in (
                child.child_by_field_name("receiver"),
                child.child_by_field_name("parameters"),
            ):
                if pgroup is None:
                    continue
                for pdecl in pgroup.named_children:
                    ttxt = _unwrap_type_name(pdecl.child_by_field_name("type"), source_bytes)
                    if ttxt:
                        rtype = self._resolve_type_fqname(ttxt, module_name, file_imports)
                        for sub in pdecl.named_children:
                            if sub.type == "identifier":
                                local_types[_get_node_text(sub, source_bytes).strip()] = rtype

            def walk_mounts(
                node: Node,
                route_prefix: str,
                *,
                _fn_fq: str = fn_fq,
                _ctx: tuple[bytes, str, dict[str, str], dict[str, str], str | None] = ctx,
                _ltypes: dict[str, str] = local_types,
                _linits: dict[str, Node] = local_inits,
            ) -> None:
                _src, _mod, _fimps, _rimps, _ = _ctx
                if node.type == "short_var_declaration":
                    left, right = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    )
                    if left is not None and right is not None:
                        rhs = list(right.named_children)
                        for idx, ln in enumerate(
                            c for c in left.named_children if c.type == "identifier"
                        ):
                            if idx < len(rhs):
                                lname = _get_node_text(ln, _src).strip()
                                _linits[lname] = rhs[idx]
                                fq = resolve_call(rhs[idx], _ctx, _ltypes)
                                if fq:
                                    _ltypes[lname] = fn_return_types.get(fq, fq)
                elif node.type == "call_expression":
                    cfn = node.child_by_field_name("function")
                    cargs = _arg_nodes(node.child_by_field_name("arguments"))
                    if cfn is not None:
                        _, _, mname = re.sub(r"\s+", "", _get_node_text(cfn, _src)).rpartition(".")
                        if (
                            mname in ("Route", "Group")
                            and cargs
                            and cargs[-1].type == "func_literal"
                        ):
                            sub_p = (
                                _eval_go_string_expr(cargs[0], _src, _mod, _fimps, pkg_consts)
                                if mname == "Route" and len(cargs) >= 2
                                else ""
                            )
                            fbody = cargs[-1].child_by_field_name("body")
                            if fbody is not None:
                                walk_mounts(fbody, _join_route(route_prefix, sub_p or ""))
                            return
                        prefix_arg: Node | None = None
                        handler_arg: Node | None = None
                        if mname == "Mount" and len(cargs) >= 2:
                            prefix_arg, handler_arg = cargs[0], cargs[1]
                        else:
                            callee_fq = resolve_call(node, _ctx, _ltypes)
                            if callee_fq in mount_wrappers:
                                p_idx, h_idx = mount_wrappers[callee_fq]
                                if p_idx < len(cargs) and h_idx < len(cargs):
                                    prefix_arg, handler_arg = cargs[p_idx], cargs[h_idx]
                        if prefix_arg is not None and handler_arg is not None:
                            pval = _eval_go_string_expr(prefix_arg, _src, _mod, _fimps, pkg_consts)
                            if pval is not None:
                                full_p = _join_route(route_prefix, pval)
                                tfq = resolve_call(handler_arg, _ctx, _ltypes)
                                if tfq is None and handler_arg.type == "identifier":
                                    hname = _get_node_text(handler_arg, _src).strip()
                                    init_node = _linits.get(hname)
                                    init_fn = (
                                        init_node.child_by_field_name("function")
                                        if init_node is not None
                                        and init_node.type == "call_expression"
                                        else None
                                    )
                                    ihead, _, itail = (
                                        re.sub(r"\s+", "", _get_node_text(init_fn, _src))
                                        if init_fn is not None
                                        else ""
                                    ).rpartition(".")
                                    is_chi_router = itail == "NewRouter" and (
                                        "go-chi/chi" in _rimps.get(ihead, "")
                                    )
                                    if init_node is not None and not is_chi_router:
                                        tfq = resolve_call(init_node, _ctx, _ltypes)
                                    if tfq is None:
                                        local_router_mounts[(_fn_fq, hname)] = full_p
                                if tfq:
                                    mount_edges.append((_fn_fq, full_p, tfq))
                for sub in node.named_children:
                    walk_mounts(sub, route_prefix)

            walk_mounts(body, "")

        # Pass 3: propagate mounted prefixes across edges, delegates, and struct Routes() methods.
        def expand_targets(tfq: str) -> list[str]:
            targets = [tfq]
            if tfq in fn_delegates and fn_delegates[tfq] not in targets:
                targets.append(fn_delegates[tfq])
            ret_struct = fn_return_types.get(tfq)
            if ret_struct:
                for mname in ("Routes", "routes", "Router", "Handler"):
                    cand = f"{ret_struct}.{mname}"
                    if cand in all_fn_fqnames and cand not in targets:
                        targets.append(cand)
            return targets

        edges_by_caller: dict[str, list[tuple[str, str]]] = {}
        mounted_targets: set[str] = set()
        for caller_fq, eprefix, tfq in mount_edges:
            edges_by_caller.setdefault(caller_fq, []).append((eprefix, tfq))
            mounted_targets.update(expand_targets(tfq))

        mounted_prefixes_by_fn: dict[str, list[str]] = {}
        queue: list[tuple[str, str, frozenset[str]]] = []
        seen_states: set[tuple[str, str]] = set()

        def enqueue(tfq: str, pfx: str, path: frozenset[str]) -> None:
            targets = expand_targets(tfq)
            if path.intersection(targets):
                return
            child_path = path.union(targets)
            for exp_tfq in targets:
                state = (exp_tfq, pfx)
                if state not in seen_states:
                    seen_states.add(state)
                    queue.append((exp_tfq, pfx, child_path))

        for caller_fq, edges in edges_by_caller.items():
            if caller_fq not in mounted_targets:
                for eprefix, tfq in edges:
                    enqueue(tfq, eprefix, frozenset((caller_fq,)))
        if not queue:
            for caller_fq, eprefix, tfq in mount_edges:
                enqueue(tfq, eprefix, frozenset((caller_fq,)))
        while queue:
            cur_fn, cur_prefix, cur_path = queue.pop(0)
            plist = mounted_prefixes_by_fn.setdefault(cur_fn, [])
            if cur_prefix not in plist:
                plist.append(cur_prefix)
            for eprefix, tfq in edges_by_caller.get(cur_fn, ()):
                enqueue(tfq, _join_route(cur_prefix, eprefix), cur_path)

        return mounted_prefixes_by_fn, local_router_mounts

    def _collect_import_bindings(
        self,
        import_node: Node,
        source_bytes: bytes,
        internal_import_map: dict[str, str],
        local_imports: dict[str, str],
    ) -> list[tuple[Node, str, str]]:
        specs: list[Node] = []
        stack = [import_node]
        while stack:
            cur = stack.pop()
            if cur.type == "import_spec":
                specs.append(cur)
            else:
                stack.extend(reversed(cur.named_children))
        out: list[tuple[Node, str, str]] = []
        for spec in specs:
            raw_path = _unquote_go_string(spec.child_by_field_name("path"), source_bytes)
            if not raw_path:
                continue
            name_node = spec.child_by_field_name("name")
            alias = _get_node_text(name_node, source_bytes).strip() if name_node else ""
            if alias not in (".", "_"):
                local_name = alias or _default_pkg_ident(raw_path)
                if local_name:
                    local_imports[local_name] = internal_import_map.get(raw_path, raw_path)
            out.append((spec, raw_path, alias))
        return out

    def _resolve_type_fqname(
        self, type_text: str, module_name: str, local_imports: dict[str, str]
    ) -> str:
        if "." in type_text:
            head, rest = type_text.split(".", 1)
            if head in local_imports:
                return f"{local_imports[head]}.{rest}"
            return type_text
        return f"{module_name}.{type_text}" if module_name else type_text

    def _analyze_file(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        known_fqnames: set[str],
        known_names: dict[str, str],
        internal_import_map: dict[str, str],
        struct_fields: dict[tuple[str, str], str],
        references: list[dict[str, Any]],
        unresolved_refs: list[dict[str, Any]],
        entrypoints: list[dict[str, Any]],
        facts: list[dict[str, Any]],
        *,
        include_tests: bool = False,
        pkg_consts: dict[tuple[str, str], str] | None = None,
        mounted_prefixes_by_fn: dict[str, list[str]] | None = None,
        local_router_mounts: dict[tuple[str, str], str] | None = None,
    ) -> None:
        consts_map = pkg_consts or {}
        fn_mounts = mounted_prefixes_by_fn or {}
        local_mounts = local_router_mounts or {}
        pkg_name = _extract_go_package(root, source_bytes)
        imported_pkgs = collect_imported_packages(root, "go", source_bytes)
        is_test = not include_tests and is_test_path(rel_path)
        file_imports: dict[str, str] = {}
        raw_imports_by_local: dict[str, str] = {}
        imported_paths: set[str] = set()

        for child in root.named_children:
            if child.type != "import_declaration":
                continue
            for spec, raw_path, alias in self._collect_import_bindings(
                child, source_bytes, internal_import_map, file_imports
            ):
                imported_paths.add(raw_path)
                if alias not in (".", "_"):
                    local_name = alias or _default_pkg_ident(raw_path)
                    if local_name:
                        raw_imports_by_local[local_name] = raw_path
                line = spec.start_point[0] + 1
                col = spec.start_point[1]
                if raw_path in internal_import_map:
                    references.append(
                        {
                            "symbol_fqname": internal_import_map[raw_path],
                            "file_path": rel_path,
                            "line": line,
                            "col": col,
                            "ref_kind": "import",
                            "ref_role": RefRole.IMPORT.value,
                        }
                    )
                else:
                    unresolved_refs.append(
                        {
                            "file_path": rel_path,
                            "line": line,
                            "raw_symbol": raw_path,
                            "language": "go",
                            "ref_kind": "import",
                            "ref_role": RefRole.IMPORT.value,
                        }
                    )

        # Check `func main()` in `package main`
        for child in root.named_children:
            if child.type == "function_declaration":
                fname_node = child.child_by_field_name("name")
                if (
                    not is_test
                    and pkg_name == "main"
                    and fname_node is not None
                    and _get_node_text(fname_node, source_bytes).strip() == "main"
                ):
                    main_fq = f"{module_name}.main" if module_name else "main"
                    entrypoints.append(
                        {
                            "kind": "main",
                            "name": "main",
                            "method": None,
                            "route_or_trigger": "package main",
                            "file_path": rel_path,
                            "line": child.start_point[0] + 1,
                            "col": child.start_point[1],
                            "symbol_fqname": main_fq,
                            "auth_symbols_json": "[]",
                            "confidence": "exact",
                        }
                    )

        has_gin = any("gin-gonic/gin" in p for p in imported_paths)
        has_echo = any("labstack/echo" in p for p in imported_paths)
        has_chi = any("go-chi/chi" in p for p in imported_paths)
        has_net_http = "net/http" in imported_paths
        has_gorilla_mux = any("gorilla/mux" in p for p in imported_paths)
        has_cobra = any("spf13/cobra" in p for p in imported_paths)

        seen_refs: set[tuple[str, int, int, str, str]] = set()
        seen_unresolved: set[tuple[str, int, str]] = set()
        seen_eps: set[tuple[str, int, int, str, str]] = set()

        def add_ref(
            fqname: str, line: int, col: int, ref_kind: str, ref_role: str | None = None
        ) -> None:
            key = (rel_path, line, col, fqname, ref_kind)
            if key not in seen_refs:
                seen_refs.add(key)
                references.append(
                    {
                        "symbol_fqname": fqname,
                        "file_path": rel_path,
                        "line": line,
                        "col": col,
                        "ref_kind": ref_kind,
                        "ref_role": ref_role,
                    }
                )

        def add_unresolved(
            raw_symbol: str, line: int, ref_kind: str, ref_role: str | None = None
        ) -> None:
            key = (rel_path, line, raw_symbol)
            if key not in seen_unresolved:
                seen_unresolved.add(key)
                unresolved_refs.append(
                    {
                        "file_path": rel_path,
                        "line": line,
                        "raw_symbol": raw_symbol,
                        "language": "go",
                        "ref_kind": ref_kind,
                        "ref_role": ref_role,
                    }
                )

        def add_ep(ep: dict[str, Any]) -> None:
            if is_test:
                return
            key = (
                ep["kind"],
                int(ep["line"]),
                int(ep.get("col") or 0),
                str(ep.get("method") or ""),
                str(ep["route_or_trigger"]),
            )
            if key not in seen_eps:
                seen_eps.add(key)
                entrypoints.append(ep)

        def eval_str(node: Node | None) -> str | None:
            return _eval_go_string_expr(node, source_bytes, module_name, file_imports, consts_map)

        def resolve_callee(
            fn_text: str,
            local_types: dict[str, str],
            recv_struct_fq: str | None,
        ) -> tuple[str, bool]:
            """Return ``(resolved_fqname, is_internal)``."""
            return self._resolve_go_callee(
                fn_text,
                module_name,
                file_imports,
                raw_imports_by_local,
                internal_import_map,
                struct_fields,
                known_fqnames,
                known_names,
                local_types,
                recv_struct_fq,
            )

        def resolve_handler(
            arg_node: Node | None,
            enclosing_fq: str | None,
            local_types: dict[str, str],
            recv_struct_fq: str | None,
        ) -> tuple[str, str | None]:
            if arg_node is None:
                return "", enclosing_fq
            if arg_node.type == "func_literal":
                return (
                    enclosing_fq.rsplit(".", 1)[-1] if enclosing_fq else "handler",
                    enclosing_fq,
                )
            txt = re.sub(r"\s+", "", _get_node_text(arg_node, source_bytes))
            if arg_node.type in ("identifier", "selector_expression"):
                fq, is_int = resolve_callee(txt, local_types, recv_struct_fq)
                short = txt.rsplit(".", 1)[-1]
                if is_int:
                    return short, fq
                return short, f"{module_name}.{short}" if module_name else short
            return txt.rsplit(".", 1)[-1], enclosing_fq

        def router_info_from_type(type_text: str) -> str | None:
            low = type_text.lower()
            if "gin.engine" in low or "gin.routergroup" in low:
                return "gin"
            if "echo.echo" in low or "echo.group" in low:
                return "echo"
            if "chi.router" in low or "chi.mux" in low:
                return "chi"
            if "http.servemux" in low or "mux.router" in low:
                return "net_http"
            return None

        def resolve_router_chain(
            expr_node: Node | None,
            routers: dict[str, tuple[str, str]],
            router_auth: dict[str, list[str]],
        ) -> tuple[str, str, list[str]] | None:
            if expr_node is None:
                return None
            if expr_node.type in ("identifier", "selector_expression"):
                txt = re.sub(r"\s+", "", _get_node_text(expr_node, source_bytes))
                if txt in routers:
                    fw, pfx = routers[txt]
                    return (fw, pfx, list(router_auth.get(txt, ())))
                return None
            if expr_node.type == "call_expression":
                fn = expr_node.child_by_field_name("function")
                if fn is None or fn.type != "selector_expression":
                    return None
                operand = fn.child_by_field_name("operand")
                field = fn.child_by_field_name("field")
                if operand is None or field is None:
                    return None
                mname = _get_node_text(field, source_bytes).strip()
                cargs = _arg_nodes(expr_node.child_by_field_name("arguments"))
                base = resolve_router_chain(operand, routers, router_auth)
                if base is None and mname == "Group" and has_gin:
                    base = ("gin", "", [])
                if base is None:
                    return None
                fw, pfx, auth = base
                if mname == "Group":
                    sub = eval_str(cargs[0]) if cargs else ""
                    return (fw, _join_route(pfx, sub or ""), auth)
                if mname in ("Use", "With"):
                    new_auth = list(auth)
                    for m_item in _middleware_names(cargs, source_bytes):
                        if m_item not in new_auth:
                            new_auth.append(m_item)
                    return (fw, pfx, new_auth)
            return None

        def router_info_from_rhs(
            node: Node | None,
            routers: dict[str, tuple[str, str]],
            router_auth: dict[str, list[str]],
        ) -> tuple[str, str, list[str]] | None:
            if node is None or node.type != "call_expression":
                return None
            fn = node.child_by_field_name("function")
            if fn is None:
                return None
            fn_txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
            head, _, tail = fn_txt.rpartition(".")
            resolved_pkg = raw_imports_by_local.get(head, "")
            if fn_txt in ("gin.Default", "gin.New") or (
                "gin-gonic/gin" in resolved_pkg and tail in ("Default", "New")
            ):
                return ("gin", "", [])
            if fn_txt == "echo.New" or ("labstack/echo" in resolved_pkg and tail == "New"):
                return ("echo", "", [])
            if fn_txt == "chi.NewRouter" or ("go-chi/chi" in resolved_pkg and tail == "NewRouter"):
                return ("chi", "", [])
            if fn_txt in ("http.NewServeMux", "mux.NewRouter") or (
                "gorilla/mux" in resolved_pkg and tail == "NewRouter"
            ):
                return ("net_http", "", [])
            return resolve_router_chain(node, routers, router_auth)

        def seed_param_types(
            params_node: Node | None,
            local_types: dict[str, str],
            routers: dict[str, tuple[str, str]],
            base_chi_prefix: str = "",
        ) -> None:
            if params_node is None:
                return
            for pdecl in params_node.named_children:
                if pdecl.type not in ("parameter_declaration", "variadic_parameter_declaration"):
                    continue
                tnode = pdecl.child_by_field_name("type")
                ttext = _unwrap_type_name(tnode, source_bytes)
                if not ttext:
                    continue
                resolved_type = self._resolve_type_fqname(ttext, module_name, file_imports)
                r_fw = router_info_from_type(ttext)
                for sub in pdecl.named_children:
                    if sub.type == "identifier":
                        pname = _get_node_text(sub, source_bytes).strip()
                        if pname and pname != "_":
                            local_types[pname] = resolved_type
                            if r_fw is not None:
                                pfx = base_chi_prefix if r_fw == "chi" else ""
                                routers[pname] = (r_fw, pfx)

        def visit_block(
            node: Node,
            enclosing_fq: str | None,
            recv_struct_fq: str | None,
            local_types: dict[str, str],
            routers: dict[str, tuple[str, str]],
            router_auth: dict[str, list[str]],
            base_mount_prefix: str = "",
        ) -> None:
            # Statements in a block are visited in source order so `v1 := r.Group(...)`
            # and `r.Use(auth)` propagate sequentially.
            if node.type == "short_var_declaration":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and right is not None:
                    lhs_nodes = [c for c in left.named_children if c.type == "identifier"]
                    rhs_nodes = list(right.named_children)
                    for idx, lnode in enumerate(lhs_nodes):
                        lname = _get_node_text(lnode, source_bytes).strip()
                        if not lname or lname == "_":
                            continue
                        rnode = (
                            rhs_nodes[idx]
                            if idx < len(rhs_nodes)
                            else (rhs_nodes[0] if len(rhs_nodes) == 1 else None)
                        )
                        if rnode is None:
                            continue
                        rinfo = router_info_from_rhs(rnode, routers, router_auth)
                        if rinfo is not None:
                            r_fw, r_pfx, r_auth = rinfo
                            if r_fw == "chi" and not r_pfx:
                                if enclosing_fq and (enclosing_fq, lname) in local_mounts:
                                    r_pfx = _join_route(
                                        base_mount_prefix, local_mounts[(enclosing_fq, lname)]
                                    )
                                elif base_mount_prefix:
                                    r_pfx = base_mount_prefix
                            routers[lname] = (r_fw, r_pfx)
                            if r_auth:
                                router_auth[lname] = r_auth
                        unwrapped = (
                            rnode.child_by_field_name("operand")
                            if rnode.type == "unary_expression"
                            else rnode
                        )
                        if unwrapped is not None and unwrapped.type == "call_expression":
                            fn = unwrapped.child_by_field_name("function")
                            if fn is not None:
                                fn_txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
                                fq, _ = resolve_callee(fn_txt, local_types, recv_struct_fq)
                                local_types[lname] = fq
                        elif unwrapped is not None and unwrapped.type == "composite_literal":
                            tnode = unwrapped.child_by_field_name("type")
                            ttext = _unwrap_type_name(tnode, source_bytes)
                            if ttext:
                                local_types[lname] = self._resolve_type_fqname(
                                    ttext, module_name, file_imports
                                )

            elif node.type == "var_spec":
                tnode = node.child_by_field_name("type")
                ttext = _unwrap_type_name(tnode, source_bytes)
                if ttext:
                    resolved = self._resolve_type_fqname(ttext, module_name, file_imports)
                    r_fw = router_info_from_type(ttext)
                    for sub in node.named_children:
                        if sub.type == "identifier":
                            vname = _get_node_text(sub, source_bytes).strip()
                            if vname and vname != "_":
                                local_types[vname] = resolved
                                if r_fw is not None:
                                    routers[vname] = (r_fw, "")

            elif node.type == "composite_literal" and has_cobra:
                tnode = node.child_by_field_name("type")
                ttext = _unwrap_type_name(tnode, source_bytes)
                head = ttext.split(".", 1)[0]
                if ttext == "cobra.Command" or (
                    "spf13/cobra" in raw_imports_by_local.get(head, "")
                    and ttext.endswith(".Command")
                ):
                    use_val: str | None = None
                    run_node: Node | None = None
                    lit_val = node.child_by_field_name("body")
                    if lit_val is not None:
                        for elem in lit_val.named_children:
                            if elem.type != "keyed_element":
                                continue
                            children = elem.named_children
                            if len(children) < 2:
                                continue
                            ktext = _get_node_text(children[0], source_bytes).strip()
                            vnode = children[1]
                            if vnode.type == "literal_element" and vnode.named_children:
                                vnode = vnode.named_children[0]
                            if ktext == "Use":
                                use_val = _unquote_go_string(vnode, source_bytes)
                            elif ktext in ("Run", "RunE"):
                                run_node = vnode
                    if use_val:
                        h_name, h_fq = resolve_handler(
                            run_node, enclosing_fq, local_types, recv_struct_fq
                        )
                        add_ep(
                            {
                                "kind": "cli",
                                "name": h_name or use_val,
                                "method": None,
                                "route_or_trigger": use_val,
                                "file_path": rel_path,
                                "line": node.start_point[0] + 1,
                                "col": node.start_point[1],
                                "symbol_fqname": h_fq or enclosing_fq,
                                "auth_symbols_json": "[]",
                                "confidence": "exact",
                            }
                        )

            elif node.type == "call_expression":
                fn_node = node.child_by_field_name("function")
                args_node = node.child_by_field_name("arguments")
                if fn_node is not None:
                    fn_txt = re.sub(r"\s+", "", _get_node_text(fn_node, source_bytes))
                    line = node.start_point[0] + 1
                    col = node.start_point[1]
                    target_fq, is_internal = resolve_callee(fn_txt, local_types, recv_struct_fq)
                    role_target = (
                        fn_node.child_by_field_name("field") or fn_node
                        if fn_node.type == "selector_expression"
                        else fn_node
                    )
                    ref_role = classify_ast_node(
                        role_target, "go", source_bytes, imported_pkgs
                    ).value
                    add_ref(target_fq, line, col, "call", ref_role)
                    if not is_internal and "." in fn_txt:
                        head = fn_txt.split(".", 1)[0]
                        if (
                            head in raw_imports_by_local
                            or head in local_types
                            or (recv_struct_fq and (recv_struct_fq, head) in struct_fields)
                        ):
                            add_unresolved(target_fq, line, "call", ref_role)

                    args = _arg_nodes(args_node)
                    recv, _, method_name = fn_txt.rpartition(".")

                    # Track `.Use(mw...)` auth middleware on router variables
                    if method_name == "Use" and recv in routers:
                        mw = _middleware_names(args, source_bytes)
                        if mw:
                            existing = router_auth.setdefault(recv, [])
                            for m_item in mw:
                                if m_item not in existing:
                                    existing.append(m_item)

                    # Handle chi `r.Route("/prefix", func(sub chi.Router) { ... })`
                    # and `r.Group(func(sub chi.Router) { ... })`
                    if (
                        method_name in ("Route", "Group")
                        and (recv in routers or has_chi)
                        and args
                        and args[-1].type == "func_literal"
                    ):
                        fn_lit = args[-1]
                        base_fw, base_prefix = routers.get(recv, ("chi", base_mount_prefix))
                        sub_prefix = (
                            eval_str(args[0]) if method_name == "Route" and len(args) >= 2 else ""
                        )
                        joined_prefix = _join_route(base_prefix, sub_prefix or "")
                        sub_routers = dict(routers)
                        sub_auth = {k: list(v) for k, v in router_auth.items()}
                        sub_types = dict(local_types)
                        sub_params = fn_lit.child_by_field_name("parameters")
                        seed_param_types(sub_params, sub_types, sub_routers, joined_prefix)
                        if sub_params is not None:
                            for pdecl in sub_params.named_children:
                                for sub in pdecl.named_children:
                                    if sub.type == "identifier":
                                        sub_name = _get_node_text(sub, source_bytes).strip()
                                        if sub_name:
                                            sub_routers[sub_name] = (base_fw, joined_prefix)
                                            if recv in sub_auth:
                                                sub_auth[sub_name] = list(sub_auth[recv])
                        body = fn_lit.child_by_field_name("body")
                        if body is not None:
                            visit_block(
                                body,
                                enclosing_fq,
                                recv_struct_fq,
                                sub_types,
                                sub_routers,
                                sub_auth,
                                base_mount_prefix,
                            )
                        return

                    self._detect_http_route(
                        node=node,
                        fn_node=fn_node,
                        fn_txt=fn_txt,
                        recv=recv,
                        method_name=method_name,
                        args=args,
                        source_bytes=source_bytes,
                        rel_path=rel_path,
                        enclosing_fq=enclosing_fq,
                        local_types=local_types,
                        recv_struct_fq=recv_struct_fq,
                        routers=routers,
                        router_auth=router_auth,
                        has_gin=has_gin,
                        has_echo=has_echo,
                        has_chi=has_chi,
                        has_net_http=has_net_http,
                        has_gorilla_mux=has_gorilla_mux,
                        raw_imports_by_local=raw_imports_by_local,
                        resolve_handler=resolve_handler,
                        resolve_router_chain=resolve_router_chain,
                        eval_str=eval_str,
                        default_chi_prefix=base_mount_prefix,
                        add_ep=add_ep,
                    )

            for child in node.named_children:
                if child.type in ("function_declaration", "method_declaration"):
                    fn_name_node = child.child_by_field_name("name")
                    fn_name = (
                        _get_node_text(fn_name_node, source_bytes).strip() if fn_name_node else ""
                    )
                    if child.type == "method_declaration":
                        rtype = _receiver_type_name(child, source_bytes)
                        child_struct = (
                            f"{module_name}.{rtype}" if (module_name and rtype) else rtype or None
                        )
                        parts = [p for p in (module_name, rtype, fn_name) if p]
                        child_fq = ".".join(parts) if parts else None
                    else:
                        child_struct = None
                        child_fq = (
                            f"{module_name}.{fn_name}"
                            if (module_name and fn_name)
                            else (fn_name or None)
                        )
                    body = child.child_by_field_name("body")
                    if body is not None:
                        mount_prefixes = (fn_mounts.get(child_fq) if child_fq else None) or [""]
                        for m_prefix in mount_prefixes:
                            fn_types = dict(local_types)
                            fn_routers = dict(routers)
                            fn_auth = {k: list(v) for k, v in router_auth.items()}
                            seed_param_types(
                                child.child_by_field_name("receiver"),
                                fn_types,
                                fn_routers,
                                m_prefix,
                            )
                            seed_param_types(
                                child.child_by_field_name("parameters"),
                                fn_types,
                                fn_routers,
                                m_prefix,
                            )
                            visit_block(
                                body,
                                child_fq,
                                child_struct,
                                fn_types,
                                fn_routers,
                                fn_auth,
                                m_prefix,
                            )
                else:
                    visit_block(
                        child,
                        enclosing_fq,
                        recv_struct_fq,
                        local_types,
                        routers,
                        router_auth,
                        base_mount_prefix,
                    )

        visit_block(root, None, None, {}, {}, {})

        facts.extend(
            extract_facts(
                "go",
                rel_path,
                source_bytes,
                root,
                module_name,
                imports=file_imports,
                known_fqnames=known_fqnames,
                known_names=known_names,
            )
        )

    def _detect_http_route(
        self,
        *,
        node: Node,
        fn_node: Node,
        fn_txt: str,
        recv: str,
        method_name: str,
        args: list[Node],
        source_bytes: bytes,
        rel_path: str,
        enclosing_fq: str | None,
        local_types: dict[str, str],
        recv_struct_fq: str | None,
        routers: dict[str, tuple[str, str]],
        router_auth: dict[str, list[str]],
        has_gin: bool,
        has_echo: bool,
        has_chi: bool,
        has_net_http: bool,
        has_gorilla_mux: bool,
        raw_imports_by_local: dict[str, str],
        resolve_handler: Any,
        resolve_router_chain: Any,
        eval_str: Any,
        default_chi_prefix: str,
        add_ep: Any,
    ) -> None:
        if not args:
            return
        line = node.start_point[0] + 1
        col = node.start_point[1]
        chain_info = (
            resolve_router_chain(fn_node.child_by_field_name("operand"), routers, router_auth)
            if fn_node.type == "selector_expression"
            else None
        )
        if chain_info is not None:
            fw, prefix, auth_syms = chain_info
        else:
            fw, prefix = routers.get(recv, ("", default_chi_prefix if has_chi else ""))
            auth_syms = list(router_auth.get(recv, ()))

        http_methods: list[str] = []
        route_path: str | None = None
        handler_node: Node | None = None
        extra_mw_nodes: list[Node] = []

        # 1. net/http & gorilla/mux: HandleFunc / Handle
        if method_name in ("HandleFunc", "Handle") and (
            fw in ("net_http", "chi")
            or "net/http" in raw_imports_by_local.get(recv, "")
            or (
                (has_net_http or has_gorilla_mux)
                and not fw
                and recv.lower().endswith(("mux", "router", "http"))
            )
        ):
            raw_pat = eval_str(args[0])
            if raw_pat is not None and len(args) >= 2:
                parsed_method, parsed_path = _split_http_pattern(raw_pat)
                http_methods = [parsed_method or "ANY"]
                route_path = _join_route(prefix, parsed_path)
                handler_node = args[1]
                # Check fluent gorilla/mux `.Methods("GET", "POST")` wrapper
                parent = node.parent
                if parent is not None and parent.type == "selector_expression":
                    grand = parent.parent
                    field = parent.child_by_field_name("field")
                    if (
                        grand is not None
                        and grand.type == "call_expression"
                        and field is not None
                        and _get_node_text(field, source_bytes) == "Methods"
                    ):
                        m_args = _arg_nodes(grand.child_by_field_name("arguments"))
                        methods = [
                            m.upper() for a in m_args if (m := _unquote_go_string(a, source_bytes))
                        ]
                        if methods:
                            http_methods = [",".join(methods)]

        # 2. gin: GET/POST/.../Any/Handle/Match
        elif (fw == "gin" or (not fw and has_gin)) and (
            method_name in _GIN_VERBS or method_name in ("Any", "Handle", "Match")
        ):
            if method_name in _GIN_VERBS or method_name == "Any":
                raw_pat = eval_str(args[0])
                if raw_pat is not None and len(args) >= 2:
                    http_methods = ["ANY" if method_name == "Any" else method_name]
                    route_path = _join_route(prefix, raw_pat)
                    handler_node = args[-1]
                    extra_mw_nodes = args[1:-1]
            elif method_name == "Handle" and len(args) >= 3:
                m_str = _unquote_go_string(args[0], source_bytes)
                raw_pat = eval_str(args[1])
                if m_str and raw_pat is not None:
                    http_methods = [m_str.upper()]
                    route_path = _join_route(prefix, raw_pat)
                    handler_node = args[-1]
                    extra_mw_nodes = args[2:-1]
            elif method_name == "Match" and len(args) >= 3:
                raw_pat = eval_str(args[1])
                if raw_pat is not None:
                    methods = re.findall(r'"([A-Za-z]+)"', _get_node_text(args[0], source_bytes))
                    http_methods = [m.upper() for m in methods] if methods else ["ANY"]
                    route_path = _join_route(prefix, raw_pat)
                    handler_node = args[-1]
                    extra_mw_nodes = args[2:-1]

        # 3. echo: GET/POST/.../Any/Add
        elif (fw == "echo" or (not fw and has_echo)) and (
            method_name in _GIN_VERBS or method_name in ("Any", "Add")
        ):
            if method_name in _GIN_VERBS or method_name == "Any":
                raw_pat = eval_str(args[0])
                if raw_pat is not None and len(args) >= 2:
                    http_methods = ["ANY" if method_name == "Any" else method_name]
                    route_path = _join_route(prefix, raw_pat)
                    handler_node = args[1]
                    extra_mw_nodes = args[2:]
            elif method_name == "Add" and len(args) >= 3:
                m_str = _unquote_go_string(args[0], source_bytes)
                raw_pat = eval_str(args[1])
                if m_str and raw_pat is not None:
                    http_methods = [m_str.upper()]
                    route_path = _join_route(prefix, raw_pat)
                    handler_node = args[2]
                    extra_mw_nodes = args[3:]

        # 4. chi: Get/Post/.../Method/MethodFunc
        elif (fw == "chi" or (not fw and has_chi)) and (
            method_name in _CHI_VERBS or method_name in ("Method", "MethodFunc")
        ):
            if method_name in _CHI_VERBS:
                raw_pat = eval_str(args[0])
                if raw_pat is not None and len(args) >= 2:
                    http_methods = [method_name.upper()]
                    route_path = _join_route(prefix, raw_pat)
                    handler_node = args[1]
            elif method_name in ("Method", "MethodFunc") and len(args) >= 3:
                m_str = _unquote_go_string(args[0], source_bytes)
                raw_pat = eval_str(args[1])
                if m_str and raw_pat is not None:
                    http_methods = [m_str.upper()]
                    route_path = _join_route(prefix, raw_pat)
                    handler_node = args[2]

        if not http_methods or route_path is None:
            return

        h_name, h_fq = resolve_handler(handler_node, enclosing_fq, local_types, recv_struct_fq)
        for m_item in _middleware_names(extra_mw_nodes, source_bytes):
            if m_item not in auth_syms:
                auth_syms.append(m_item)

        auth_json = json.dumps(auth_syms)
        for http_method in http_methods:
            add_ep(
                {
                    "kind": "http",
                    "name": h_name or route_path,
                    "method": http_method,
                    "route_or_trigger": route_path,
                    "file_path": rel_path,
                    "line": line,
                    "col": col,
                    "symbol_fqname": h_fq,
                    "auth_symbols_json": auth_json,
                    "confidence": "exact",
                }
            )
