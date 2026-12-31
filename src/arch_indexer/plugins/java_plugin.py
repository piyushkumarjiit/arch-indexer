from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import tree_sitter_java as tsjava
from tree_sitter import Language, Node, Parser

from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
)
from arch_indexer.core.config import (
    DEFAULT_CHUNK_FILES,
    DEFAULT_UNIT_TIMEOUT_SEC,
    get_cache_dir,
    get_jvm_heap_mb,
)
from arch_indexer.core.source_scope import is_test_path
from arch_indexer.core.spring_annotations import (
    MethodSecurityConfig,
    collect_unit_method_security,
    evaluate_method_auth,
)
from arch_indexer.core.spring_security import (
    UnitSecurityModel,
    collect_unit_spring_security,
    evaluate_route_with_chains,
)
from arch_indexer.core.toolchain import (
    EXCLUDED_DIR_NAMES,
    _effective_runtimes,
    check_tool_status,
    get_repo_files,
)
from arch_indexer.facts import extract_facts
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras, parse_with_error_line
from arch_indexer.plugins.base import (
    DEFAULT_FALLBACK_MESSAGE_CHARS,
    FallbackSignal,
    IndexingTier,
    IndexResult,
    IndexUnit,
    LanguagePlugin,
    build_fqname_prefixes,
    build_name_table,
    ecosystem_for_language,
    relations_from_inherits_facts,
)


@dataclass(frozen=True)
class _Tooling:
    launcher: Path
    env: dict[str, str]
    cache_dir: Path
    timeout: float


@dataclass
class _ReactorRun:
    """A reactor-root ``.scip`` and the units still expected to read from it."""

    scip_file: Path
    work_dir: Path
    pending: set[str] = field(default_factory=set)


def _maven_argv(limits: dict[str, Any]) -> list[str]:
    """Maven arguments for a scip-java run.

    ``test-compile`` is only added with ``include_tests``: a unit whose test sources do
    not compile offline then falls back to Tier 2 as a whole, main sources included.
    """
    goal = "test-compile" if limits.get("include_tests") else "compile"
    argv = ["--batch-mode", "clean", goal, "-DskipTests"]
    if not limits.get("maven_online", False):
        argv.append("-o")
    argv.extend(str(arg) for arg in limits.get("maven_args") or ())
    return argv


def _maven_argv_no_clean(limits: dict[str, Any]) -> list[str]:
    """``_maven_argv`` without ``clean``, for hosts whose offline repo lacks maven-clean-plugin."""
    return [arg for arg in _maven_argv(limits) if arg != "clean"]


_CLEAN_PLUGIN_MARKER = "maven-clean-plugin"
_CLEAN_PLUGIN_RESOLUTION_MARKERS = (
    "could not be resolved",
    "has not been downloaded",
    "PluginResolutionException",
)


def _clean_plugin_unresolvable(output: str) -> bool:
    """True only when the clean plugin itself could not be resolved offline.

    Every failing ``clean compile`` run logs the plugin's execution banner
    (``--- maven-clean-plugin:3.2.0:clean (default-clean) @ broken ---``), so the
    plugin name alone must not be read as a resolution failure.
    """
    return _CLEAN_PLUGIN_MARKER in output and any(
        marker in output for marker in _CLEAN_PLUGIN_RESOLUTION_MARKERS
    )


def _reactor_note(message: str) -> None:
    sys.stderr.write(f"Note: Maven reactor mode: {message}\n")


def _gradle_note(message: str) -> None:
    sys.stderr.write(f"Note: Gradle multi-project mode: {message}\n")


_GRADLE_BUILD_FILENAMES = ("build.gradle.kts", "build.gradle")
_GRADLE_SETTINGS_FILENAMES = ("settings.gradle.kts", "settings.gradle")
_GRADLE_UNRESOLVED_PATTERNS = (
    "Could not resolve all files",
    "Could not resolve ",
    "No cached version of",
    "No cached version listing for",
    "not available in offline mode",
    "cannot be downloaded in offline mode",
    "Could not find ",
    "Could not download ",
    "Could not GET ",
)


def _unit_build_tool(unit: IndexUnit) -> str:
    if (
        unit.metadata.get("build_tool") == "gradle"
        or unit.metadata.get("gradle")
        or unit.metadata.get("gradle_root")
    ):
        return "gradle"
    return "maven"


def _gradle_root_dir(unit: IndexUnit) -> Path:
    """The directory Gradle runs from: the ``settings.gradle*`` root when one is known."""
    gradle_root_rel = unit.metadata.get("gradle_root")
    if not gradle_root_rel or gradle_root_rel == ".":
        return unit.root_dir
    return unit.root_dir / gradle_root_rel


def _gradle_project_path(unit: IndexUnit, gradle_root: Path) -> str | None:
    """The ``:sub`` project path of a unit under ``gradle_root``, or ``None`` at the root."""
    project = unit.metadata.get("gradle_project")
    if project:
        return project
    build_file = unit.metadata.get("gradle")
    if not build_file:
        return None
    try:
        rel_parts = (
            (unit.root_dir / build_file).parent.resolve().relative_to(gradle_root.resolve()).parts
        )
    except ValueError:
        return None
    return ":" + ":".join(rel_parts) if rel_parts else None


def _gradle_argv(limits: dict[str, Any], *, gradle_project: str | None = None) -> list[str]:
    """Gradle arguments for a scip-java run."""
    prefix = f"{gradle_project}:" if gradle_project else ""
    tasks = [f"{prefix}clean", f"{prefix}compileJava"]
    if limits.get("include_tests"):
        tasks.append(f"{prefix}compileTestJava")
    argv = ["--no-daemon", *tasks]
    if not limits.get("gradle_online", False):
        argv.append("--offline")
    argv.extend(str(arg) for arg in limits.get("gradle_args") or ())
    return argv


def _summarize_gradle_failure(stderr: str, stdout: str) -> str:
    combined = "\n".join(part for part in (stderr, stdout) if part)
    lines = combined.splitlines()
    captured: list[str] = []
    in_what_went_wrong = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("* What went wrong:"):
            in_what_went_wrong = True
            continue
        if in_what_went_wrong:
            if stripped.startswith("* Try:") or stripped.startswith("* Exception is:"):
                break
            if stripped:
                captured.append(stripped)
        elif stripped.startswith(("> Task ", "FAILURE:", "e: ", "error:")):
            captured.append(stripped)
    if captured:
        summary = "\n".join(captured)
        if len(summary) <= DEFAULT_FALLBACK_MESSAGE_CHARS:
            return summary
        return "…" + summary[-(DEFAULT_FALLBACK_MESSAGE_CHARS - 1) :].lstrip()
    text = " ".join(combined.split())
    if len(text) <= DEFAULT_FALLBACK_MESSAGE_CHARS:
        return text
    return "…" + text[-(DEFAULT_FALLBACK_MESSAGE_CHARS - 1) :].lstrip()


def _parse_gradle_settings(settings_path: Path) -> tuple[str | None, list[tuple[str, str]]]:
    """Extract ``(rootProject.name, [(project_path, rel_dir), ...])`` from settings.gradle*."""
    try:
        raw = settings_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, []
    cleaned = re.sub(r"/\*.*?\*/", "", raw, flags=re.DOTALL)
    cleaned = re.sub(r"//[^\n]*", "", cleaned)

    root_name: str | None = None
    name_match = re.search(r"""rootProject\.name\s*=\s*['"]([^'"]+)['"]""", cleaned)
    if name_match:
        root_name = name_match.group(1).strip() or None

    includes: list[tuple[str, str]] = []
    seen_dirs: set[str] = set()
    for stmt in re.finditer(r"""\binclude\b\s*(?:\(([^)]*)\)|([^\n;]+))""", cleaned):
        arg_text = stmt.group(1) if stmt.group(1) is not None else (stmt.group(2) or "")
        for spec in re.findall(r"""['"]([^'"]+)['"]""", arg_text):
            cleaned_spec = spec.strip()
            rel_sub = cleaned_spec.lstrip(":").replace(":", "/").strip("/")
            if not rel_sub or rel_sub in seen_dirs:
                continue
            seen_dirs.add(rel_sub)
            proj_path = cleaned_spec if cleaned_spec.startswith(":") else f":{cleaned_spec}"
            includes.append((proj_path, rel_sub))

    return root_name, includes


def _has_gradlew(work_dir: Path | None, root_dir: Path) -> bool:
    return any(base is not None and (base / "gradlew").is_file() for base in (work_dir, root_dir))


def _relative_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _scip_document_paths(scip_file: Path) -> set[str]:
    """Relative paths of every document in a SCIP index (empty if unreadable)."""
    from arch_indexer.plugins.scip import iter_scip_file

    try:
        return {msg.relative_path for field_num, msg in iter_scip_file(scip_file) if field_num == 2}
    except Exception:
        return set()


def _summarize_maven_failure(stderr: str, stdout: str) -> str:
    combined = "\n".join(part for part in (stderr, stdout) if part)
    error_lines = [
        line.strip()
        for line in combined.splitlines()
        if "[ERROR]" in line and line.strip() != "[ERROR]"
    ]
    if error_lines:
        return "\n".join(error_lines)
    text = " ".join(combined.split())
    if len(text) <= DEFAULT_FALLBACK_MESSAGE_CHARS:
        return text
    return "…" + text[-(DEFAULT_FALLBACK_MESSAGE_CHARS - 1) :].lstrip()


def _get_node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


_JAVA_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


_VERTX_ROUTE_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "route"}
)
_VERTX_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_VERTX_HANDLER_METHODS = frozenset({"handler", "blockingHandler"})


def _has_vertx_web_import(root: Node, source_bytes: bytes) -> bool:
    """Return True if ``root`` imports ``io.vertx.ext.web`` (explicit or wildcard)."""
    for child in root.children:
        if child.type != "import_declaration":
            continue
        for c in child.children:
            if c.type in ("scoped_identifier", "identifier"):
                sym = _get_node_text(c, source_bytes).strip()
                if sym == "io.vertx.ext.web" or sym.startswith("io.vertx.ext.web."):
                    return True
    return False


def _is_vertx_router_type(type_node: Node | None, source_bytes: bytes) -> bool:
    """Return True if ``type_node`` denotes Vert.x ``Router``."""
    stripped = _strip_java_type_name(type_node, source_bytes)
    return stripped in ("Router", "io.vertx.ext.web.Router")


def _parse_vertx_http_method(arg_node: Node | None, source_bytes: bytes) -> str | None:
    """Extract an HTTP verb from ``HttpMethod.X`` or static-imported ``X``."""
    if arg_node is None:
        return None
    text = _get_node_text(arg_node, source_bytes).strip()
    leaf = text.rsplit(".", 1)[-1].upper()
    return leaf if leaf in _VERTX_HTTP_VERBS else None


def _strip_vertx_mount_prefix(prefix: str) -> str:
    """Normalize a Vert.x sub-router mount prefix by stripping trailing ``/*``."""
    s = prefix.strip()
    if s.endswith("/*"):
        s = s[:-2]
    elif s.endswith("*"):
        s = s[:-1]
    return s.rstrip("/")


def _arg_nodes(invocation: Node) -> list[Node]:
    """Return named argument nodes of a ``method_invocation``."""
    args = invocation.child_by_field_name("arguments")
    return [c for c in args.named_children] if args is not None else []


def _unwrapped_java_node(node: Node | None) -> Node | None:
    cur = node
    while cur is not None and cur.type == "parenthesized_expression":
        cur = next((c for c in cur.named_children), None)
    return cur


def _extract_vertx_routes(
    root: Node,
    source_bytes: bytes,
    rel_path: str,
    pkg_name: str,
    *,
    file_imports: dict[str, str],
    const_imports: dict[str, str],
    wildcard_imports: list[str],
    known_fqnames: set[str],
    known_prefixes: set[str],
    known_names: dict[str, str],
    string_consts: dict[str, str],
    columns: LineColumns,
    entrypoints: list[dict[str, Any]],
) -> None:
    """Extract Vert.x Web HTTP routes, sub-router mounts, and handler fqnames."""
    routes_by_router: dict[str, list[dict[str, Any]]] = {}
    mounts: dict[str, list[tuple[str, str]]] = {}
    child_routers: set[str] = set()

    def add_mount(parent_key: str, prefix: str, child_key: str) -> None:
        mounts.setdefault(parent_key, []).append((prefix, child_key))
        child_routers.add(child_key)

    def resolve_type_name(raw_name: str) -> str:
        if raw_name in file_imports:
            return file_imports[raw_name]
        if pkg_name:
            cand = f"{pkg_name}.{raw_name}"
            if cand in known_fqnames or cand in known_prefixes:
                return cand
        if raw_name in known_names:
            return known_names[raw_name]
        return f"{pkg_name}.{raw_name}" if pkg_name and "." not in raw_name else raw_name

    def resolve_type_node(type_node: Node | None) -> str | None:
        stripped = _strip_java_type_name(type_node, source_bytes)
        if not stripped or stripped == "var":
            return None
        resolved = _resolve_java_type(
            type_node,
            file_imports,
            pkg_name,
            known_fqnames,
            known_prefixes,
            known_names,
            source_bytes,
        )
        return resolved if resolved is not None else stripped

    def eval_str(node: Node | None, current_class: str) -> str | None:
        if node is None:
            return None
        return _eval_string_expr(
            _get_node_text(node, source_bytes),
            string_consts=string_consts,
            file_imports=const_imports,
            wildcard_imports=wildcard_imports,
            pkg_name=pkg_name,
            current_class=current_class,
        )

    def resolve_handler(
        arg_node: Node,
        *,
        current_class: str,
        enclosing_fq: str,
        enclosing_name: str,
        local_types: dict[str, str],
        local_vars: set[str],
        field_types: dict[str, str],
    ) -> tuple[str, str, int, int, int | None]:
        h_node = _unwrapped_java_node(arg_node) or arg_node
        h_line = h_node.start_point[0] + 1
        h_col = columns.col(h_node.start_point[0], h_node.start_point[1])

        if h_node.type == "method_reference":
            named = [c for c in h_node.named_children]
            method_id = named[-1] if named else None
            m_name = _get_node_text(method_id, source_bytes).strip() if method_id else ""
            recv_text = ""
            # Children before '::' hold receiver (either 'this'/'super' or named node)
            for ch in h_node.children:
                if ch.type == "::":
                    break
                if ch.type in ("this", "super") or ch.is_named:
                    recv_text = _get_node_text(ch, source_bytes).strip()
            if recv_text == "this" or not recv_text:
                target_cls = current_class
            else:
                recv_key = recv_text[5:] if recv_text.startswith("this.") else recv_text
                if not recv_text.startswith("this.") and recv_key in local_types:
                    target_cls = local_types[recv_key]
                elif (
                    recv_text.startswith("this.") or recv_key not in local_vars
                ) and recv_key in field_types:
                    target_cls = field_types[recv_key]
                else:
                    target_cls = resolve_type_name(recv_text)
            fq = f"{target_cls}.{m_name}" if target_cls and m_name else (m_name or enclosing_fq)
            return m_name or enclosing_name, fq, h_line, h_col, None

        if h_node.type == "lambda_expression":
            block_fq = f"{enclosing_fq}#L{h_line}" if enclosing_fq else f"#L{h_line}"
            disp = enclosing_name or f"<lambda>@L{h_line}"
            return disp, block_fq, h_line, h_col, h_node.end_point[0] + 1

        if h_node.type == "object_creation_expression":
            if any(c.type == "class_body" for c in h_node.named_children):
                block_fq = f"{enclosing_fq}#L{h_line}" if enclosing_fq else f"#L{h_line}"
                disp = enclosing_name or f"<anon>@L{h_line}"
                return disp, block_fq, h_line, h_col, h_node.end_point[0] + 1
            t_node = h_node.child_by_field_name("type")
            t_name = resolve_type_node(t_node)
            if t_name and t_name.rsplit(".", 1)[-1] != "Handler":
                return "handle", f"{t_name}.handle", h_line, h_col, None

        if h_node.type == "identifier":
            ident = _get_node_text(h_node, source_bytes).strip()
            t_name = local_types.get(ident) if ident in local_vars else field_types.get(ident)
            if t_name and t_name.rsplit(".", 1)[-1] != "Handler":
                return "handle", f"{t_name}.handle", h_line, h_col, None

        return enclosing_name, enclosing_fq, h_line, h_col, None

    def is_static_router_factory(node: Node) -> bool:
        if node.type != "method_invocation":
            return False
        name_node = node.child_by_field_name("name")
        obj_node = node.child_by_field_name("object")
        if name_node is None or obj_node is None:
            return False
        if _get_node_text(name_node, source_bytes).strip() != "router":
            return False
        obj_txt = _get_node_text(obj_node, source_bytes).strip()
        return obj_txt in ("Router", "io.vertx.ext.web.Router")

    def walk_class(class_node: Node, current_class: str) -> None:
        body = class_node.child_by_field_name("body")
        if body is None:
            return
        field_types: dict[str, str] = {}
        router_fields: set[str] = set()
        router_methods: set[str] = set()

        for member in body.named_children:
            if member.type == "field_declaration":
                t_node = member.child_by_field_name("type")
                resolved_t = resolve_type_node(t_node)
                is_r = _is_vertx_router_type(t_node, source_bytes)
                for decl in member.named_children:
                    if decl.type == "variable_declarator":
                        vn = decl.child_by_field_name("name")
                        if vn is not None:
                            vname = _get_node_text(vn, source_bytes).strip()
                            if vname:
                                if resolved_t:
                                    field_types[vname] = resolved_t
                                if is_r:
                                    router_fields.add(vname)
            elif member.type == "method_declaration":
                t_node = member.child_by_field_name("type")
                mn = member.child_by_field_name("name")
                if mn is not None and _is_vertx_router_type(t_node, source_bytes):
                    router_methods.add(_get_node_text(mn, source_bytes).strip())

        def analyze_method(member: Node) -> None:
            mn = member.child_by_field_name("name")
            m_name = _get_node_text(mn, source_bytes).strip() if mn else ""
            enclosing_fq = f"{current_class}.{m_name}" if current_class else m_name
            m_scope = f"{enclosing_fq}@{member.start_byte}"

            local_types: dict[str, str] = {}
            local_vars: set[str] = set()
            router_vars: set[str] = set(router_fields)
            handled_route_nodes: set[tuple[int, int]] = set()
            params = member.child_by_field_name("parameters")
            if params is not None:
                for p in params.named_children:
                    if p.type == "formal_parameter":
                        pt = p.child_by_field_name("type")
                        pn = p.child_by_field_name("name")
                        if pn is not None:
                            pname = _get_node_text(pn, source_bytes).strip()
                            if pname:
                                local_vars.add(pname)
                            rt = resolve_type_node(pt)
                            if rt:
                                local_types[pname] = rt
                            if _is_vertx_router_type(pt, source_bytes):
                                router_vars.add(pname)

            def var_key(vname: str) -> str:
                if vname in router_fields and vname not in local_vars:
                    return f"field:{current_class}:{vname}"
                return f"var:{m_scope}:{vname}"

            def resolve_router_expr(expr: Node | None) -> str | None:
                cur = _unwrapped_java_node(expr)
                if cur is None:
                    return None
                if cur.type == "identifier":
                    name = _get_node_text(cur, source_bytes).strip()
                    return var_key(name) if name in router_vars else None
                if cur.type == "field_access":
                    txt = _get_node_text(cur, source_bytes).strip()
                    if txt.startswith("this."):
                        fname = txt[5:]
                        return f"field:{current_class}:{fname}" if fname in router_fields else None
                if cur.type == "method_invocation":
                    if is_static_router_factory(cur):
                        return f"anon:{cur.start_byte}"
                    mn_node = cur.child_by_field_name("name")
                    obj_node = cur.child_by_field_name("object")
                    if mn_node is not None:
                        callee = _get_node_text(mn_node, source_bytes).strip()
                        obj_txt = _get_node_text(obj_node, source_bytes).strip() if obj_node else ""
                        if callee in router_methods and obj_txt in ("", "this"):
                            return f"ret:{current_class}.{callee}"
                return None

            m_body = member.child_by_field_name("body")
            if m_body is None:
                return
            pending: list[Node] = [m_body]
            while pending:
                n = pending.pop()
                if n.type == "local_variable_declaration":
                    t_node = n.child_by_field_name("type")
                    rt = resolve_type_node(t_node)
                    is_r_type = _is_vertx_router_type(t_node, source_bytes)
                    for decl in n.named_children:
                        if decl.type == "variable_declarator":
                            vn = decl.child_by_field_name("name")
                            init = decl.child_by_field_name("value")
                            if vn is not None:
                                vname = _get_node_text(vn, source_bytes).strip()
                                init_key = resolve_router_expr(init)
                                if vname:
                                    local_vars.add(vname)
                                if rt:
                                    local_types[vname] = rt
                                if is_r_type or init_key is not None:
                                    router_vars.add(vname)
                                    if init_key is not None and init_key != var_key(vname):
                                        add_mount(var_key(vname), "", init_key)
                elif n.type == "assignment_expression":
                    left = _unwrapped_java_node(n.child_by_field_name("left"))
                    right = n.child_by_field_name("right")
                    if left is not None and left.type == "identifier":
                        vname = _get_node_text(left, source_bytes).strip()
                        rkey = resolve_router_expr(right)
                        if rkey is not None:
                            router_vars.add(vname)
                            lkey = var_key(vname)
                            if rkey != lkey:
                                add_mount(lkey, "", rkey)
                    elif left is not None and left.type == "field_access":
                        lkey = resolve_router_expr(left)
                        rkey = resolve_router_expr(right)
                        if lkey is not None and rkey is not None and rkey != lkey:
                            add_mount(lkey, "", rkey)
                elif n.type == "return_statement" and m_name in router_methods:
                    ret_expr = next((c for c in n.named_children), None)
                    rkey = resolve_router_expr(ret_expr)
                    if rkey is not None:
                        add_mount(f"ret:{current_class}.{m_name}", "", rkey)
                elif n.type == "method_invocation":
                    mn_node = n.child_by_field_name("name")
                    m_call = _get_node_text(mn_node, source_bytes).strip() if mn_node else ""
                    if m_call in _VERTX_HANDLER_METHODS:
                        args = _arg_nodes(n)
                        if args:
                            chained_method: str | None = None
                            chained_path: Node | None = None
                            cur = n.child_by_field_name("object")
                            while cur is not None and cur.type == "method_invocation":
                                cname_node = cur.child_by_field_name("name")
                                cname = (
                                    _get_node_text(cname_node, source_bytes).strip()
                                    if cname_node
                                    else ""
                                )
                                cargs = _arg_nodes(cur)
                                if cname in _VERTX_ROUTE_METHODS:
                                    route_node_key = (cur.start_byte, cur.end_byte)
                                    if route_node_key in handled_route_nodes:
                                        break
                                    rkey = resolve_router_expr(cur.child_by_field_name("object"))
                                    if rkey is not None:
                                        http_method = chained_method or "ALL"
                                        path_expr: Node | None = chained_path
                                        if cname != "route":
                                            http_method = cname.upper()
                                            if cargs:
                                                path_expr = cargs[0]
                                        elif len(cargs) == 1:
                                            parsed_m = _parse_vertx_http_method(
                                                cargs[0], source_bytes
                                            )
                                            if parsed_m is not None:
                                                http_method = parsed_m
                                            else:
                                                path_expr = cargs[0]
                                        elif len(cargs) >= 2:
                                            parsed_m = _parse_vertx_http_method(
                                                cargs[0], source_bytes
                                            )
                                            if parsed_m is not None:
                                                http_method = parsed_m
                                            path_expr = cargs[1]
                                        raw_path = eval_str(path_expr, current_class)
                                        if raw_path is not None:
                                            handled_route_nodes.add(route_node_key)
                                            h_name, h_fq, h_line, h_col, b_end = resolve_handler(
                                                args[0],
                                                current_class=current_class,
                                                enclosing_fq=enclosing_fq,
                                                enclosing_name=m_name,
                                                local_types=local_types,
                                                local_vars=local_vars,
                                                field_types=field_types,
                                            )
                                            routes_by_router.setdefault(rkey, []).append(
                                                {
                                                    "name": h_name,
                                                    "method": http_method,
                                                    "path": raw_path,
                                                    "line": h_line,
                                                    "col": h_col,
                                                    "symbol_fqname": h_fq,
                                                    "block_end_line": b_end,
                                                }
                                            )
                                    break
                                if cname == "method" and cargs:
                                    chained_method = (
                                        _parse_vertx_http_method(cargs[0], source_bytes)
                                        or chained_method
                                    )
                                elif cname == "path" and cargs:
                                    chained_path = cargs[0]
                                cur = cur.child_by_field_name("object")
                    elif m_call == "subRouter":
                        args = _arg_nodes(n)
                        if args:
                            ckey = resolve_router_expr(args[0])
                            cur = n.child_by_field_name("object")
                            while cur is not None and cur.type == "method_invocation":
                                cname_node = cur.child_by_field_name("name")
                                cname = (
                                    _get_node_text(cname_node, source_bytes).strip()
                                    if cname_node
                                    else ""
                                )
                                if cname == "route":
                                    pkey = resolve_router_expr(cur.child_by_field_name("object"))
                                    cargs = _arg_nodes(cur)
                                    p_expr = cargs[-1] if cargs else None
                                    raw_prefix = eval_str(p_expr, current_class)
                                    if (
                                        pkey is not None
                                        and ckey is not None
                                        and raw_prefix is not None
                                    ):
                                        add_mount(pkey, _strip_vertx_mount_prefix(raw_prefix), ckey)
                                    break
                                cur = cur.child_by_field_name("object")
                    elif m_call == "mountSubRouter":
                        args = _arg_nodes(n)
                        if len(args) >= 2:
                            pkey = resolve_router_expr(n.child_by_field_name("object"))
                            raw_prefix = eval_str(args[0], current_class)
                            ckey = resolve_router_expr(args[1])
                            if pkey is not None and ckey is not None and raw_prefix is not None:
                                add_mount(pkey, _strip_vertx_mount_prefix(raw_prefix), ckey)

                pending.extend(reversed(n.children))

        for member in body.named_children:
            if member.type in DECLARATION_KINDS:
                nn = member.child_by_field_name("name")
                cname = _get_node_text(nn, source_bytes) if nn else ""
                walk_class(member, f"{current_class}.{cname}" if current_class else cname)
                continue
            if member.type in ("method_declaration", "constructor_declaration"):
                analyze_method(member)

    for top in root.children:
        if top.type in DECLARATION_KINDS:
            nn = top.child_by_field_name("name")
            cname = _get_node_text(nn, source_bytes) if nn else ""
            walk_class(top, f"{pkg_name}.{cname}" if pkg_name else cname)

    visited_routers: set[str] = set()

    def emit_router(rkey: str, prefix: str, active: set[str]) -> None:
        if rkey in active:
            return
        visited_routers.add(rkey)
        next_active = active | {rkey}
        for rt in routes_by_router.get(rkey, ()):
            full_route = _join_route(prefix, rt["path"])
            ep: dict[str, Any] = {
                "kind": "http",
                "name": rt["name"],
                "method": rt["method"],
                "route_or_trigger": full_route,
                "file_path": rel_path,
                "line": rt["line"],
                "col": rt["col"],
                "symbol_fqname": rt["symbol_fqname"],
                "auth_symbols_json": "[]",
                "auth_status": AUTH_STATUS_NOT_DETERMINED,
                "auth_status_reason": AUTH_REASON_FRAMEWORK_NOT_READ,
                "auth_evidence": None,
            }
            if rt["block_end_line"] is not None:
                ep["block_end_line"] = rt["block_end_line"]
            entrypoints.append(ep)
        for mount_prefix, child_key in mounts.get(rkey, ()):
            next_prefix = _join_route(prefix, mount_prefix) if (prefix or mount_prefix) else ""
            emit_router(child_key, next_prefix, next_active)

    all_keys = set(routes_by_router) | set(mounts) | child_routers
    roots = sorted(k for k in all_keys if k not in child_routers)
    for rkey in roots:
        emit_router(rkey, "", set())
    for rkey in sorted(routes_by_router):
        if rkey not in visited_routers:
            emit_router(rkey, "", set())


_WEBFLUX_SERVER_MARKER = "org.springframework.web.reactive.function.server"
_WEBFLUX_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})


def _has_webflux_server_import(root: Node, source_bytes: bytes) -> bool:
    """Return True if the file imports Spring WebFlux functional server types."""
    for child in root.children:
        if child.type == "import_declaration":
            text = _get_node_text(child, source_bytes)
            if _WEBFLUX_SERVER_MARKER in text:
                return True
    return False


def _is_webflux_builder_chain(node: Node, source_bytes: bytes) -> bool:
    """Return True if ``node`` is chained on ``RouterFunctions.route()`` / ``route()``."""
    cur = _unwrapped_java_node(node.child_by_field_name("object"))
    while cur is not None and cur.type == "method_invocation":
        mn = cur.child_by_field_name("name")
        if (
            mn is not None
            and _get_node_text(mn, source_bytes).strip() == "route"
            and not _arg_nodes(cur)
        ):
            obj = cur.child_by_field_name("object")
            obj_txt = _get_node_text(obj, source_bytes).strip() if obj else ""
            if obj_txt in ("", "RouterFunctions") or obj_txt.endswith(".RouterFunctions"):
                return True
        cur = _unwrapped_java_node(cur.child_by_field_name("object"))
    return False


def _extract_webflux_predicate_routes(
    pred_node: Node, source_bytes: bytes
) -> list[tuple[str, Node]]:
    """Extract ``(HTTP_METHOD, path_expr_node)`` pairs from a WebFlux RequestPredicate."""
    pairs: list[tuple[str, Node]] = []
    path_nodes: list[Node] = []
    http_methods: list[str] = []
    stack: list[Node] = [pred_node]
    while stack:
        cur = stack.pop()
        if cur.type == "method_invocation":
            mn = cur.child_by_field_name("name")
            mname = _get_node_text(mn, source_bytes).strip() if mn is not None else ""
            args = _arg_nodes(cur)
            if mname in _WEBFLUX_HTTP_VERBS and args:
                pairs.append((mname, args[0]))
            elif mname == "path" and args:
                path_nodes.append(args[0])
            elif mname == "method" and args:
                verb = _parse_vertx_http_method(args[0], source_bytes)
                if verb:
                    http_methods.append(verb)
        stack.extend(reversed(cur.named_children))
    for pnode in path_nodes:
        if http_methods:
            for verb in http_methods:
                pairs.append((verb, pnode))
        else:
            pairs.append(("ANY", pnode))
    return pairs


def _extract_webflux_routes(
    root: Node,
    source_bytes: bytes,
    rel_path: str,
    pkg_name: str,
    *,
    const_imports: dict[str, str],
    wildcard_imports: list[str],
    string_consts: dict[str, str],
    columns: LineColumns,
    entrypoints: list[dict[str, Any]],
) -> None:
    """Extract Spring WebFlux ``RouterFunctions.route(...)`` functional HTTP routes."""
    seen: set[tuple[str, str, str, int]] = set()
    stack: list[tuple[Node, str, str]] = [(root, "", "")]
    while stack:
        node, current_class, current_method = stack.pop()
        next_class = current_class
        next_method = current_method

        if node.type in DECLARATION_KINDS:
            name_node = node.child_by_field_name("name")
            c_name = _get_node_text(name_node, source_bytes).strip() if name_node else ""
            prefix = current_class or pkg_name
            next_class = f"{prefix}.{c_name}" if prefix else c_name
        elif node.type == "method_declaration":
            name_node = node.child_by_field_name("name")
            m_name = _get_node_text(name_node, source_bytes).strip() if name_node else ""
            next_method = m_name
        elif node.type == "method_invocation":
            mn = node.child_by_field_name("name")
            mname = _get_node_text(mn, source_bytes).strip() if mn is not None else ""
            args = _arg_nodes(node)
            extracted: list[tuple[str, Node]] = []
            if mname in ("route", "andRoute") and len(args) >= 2:
                extracted = _extract_webflux_predicate_routes(args[0], source_bytes)
            elif (
                mname in _WEBFLUX_HTTP_VERBS
                and len(args) >= 2
                and _is_webflux_builder_chain(node, source_bytes)
            ):
                extracted = [(mname, args[0])]

            if extracted:
                line = node.start_point[0] + 1
                col = columns.col(node.start_point[0], node.start_point[1])
                sym_fqname = (
                    f"{current_class}.{current_method}"
                    if (current_class and current_method)
                    else (current_class or current_method)
                )
                for http_method, path_node in extracted:
                    raw_expr = _get_node_text(path_node, source_bytes).strip()
                    resolved = _eval_string_expr(
                        raw_expr,
                        string_consts=string_consts,
                        file_imports=const_imports,
                        wildcard_imports=wildcard_imports,
                        pkg_name=pkg_name,
                        current_class=current_class,
                    )
                    if resolved is None:
                        continue
                    norm_path = resolved if resolved.startswith("/") else f"/{resolved}"
                    dedup_key = (http_method, norm_path, sym_fqname, line)
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)
                    entrypoints.append(
                        {
                            "kind": "http",
                            "name": current_method or "routerFunction",
                            "method": http_method,
                            "route_or_trigger": norm_path,
                            "file_path": rel_path,
                            "line": line,
                            "col": col,
                            "symbol_fqname": sym_fqname,
                            "auth_symbols_json": "[]",
                            "auth_status": AUTH_STATUS_NOT_DETERMINED,
                            "auth_status_reason": AUTH_REASON_FRAMEWORK_NOT_READ,
                            "auth_evidence": None,
                        }
                    )

        stack.extend((child, next_class, next_method) for child in reversed(node.children))


def _collect_unit_controller_hierarchy(
    parsed_files: list[tuple[str, bytes, Node, str]],
    string_consts: dict[str, str],
    known_fqnames: set[str],
    known_names: dict[str, str],
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Collect class-level ``@RequestMapping`` base paths and superclass links across a unit."""
    class_base_paths: dict[str, list[str]] = {}
    class_superclass: dict[str, str] = {}

    for _, source_bytes, root, pkg_name in parsed_files:
        const_imports, wildcard_imports = _collect_import_maps(root, source_bytes)

        stack: list[tuple[Node, str]] = [(root, "")]
        while stack:
            node, current_class = stack.pop()
            next_class = current_class
            if node.type in DECLARATION_KINDS:
                name_node = node.child_by_field_name("name")
                c_name = _get_node_text(name_node, source_bytes).strip() if name_node else ""
                prefix = current_class or pkg_name
                next_class = f"{prefix}.{c_name}" if prefix else c_name

                for ch in node.children:
                    if ch.type == "superclass":
                        raw_sup = _get_node_text(ch, source_bytes).strip()
                        raw_sup = re.sub(r"^extends\s+", "", raw_sup).strip()
                        raw_sup = re.sub(r"<.*>$", "", raw_sup, flags=re.DOTALL).strip()
                        if raw_sup:
                            if "." in raw_sup:
                                head, rest = raw_sup.split(".", 1)
                                if raw_sup in known_fqnames:
                                    resolved_sup = raw_sup
                                elif (
                                    current_class and f"{current_class}.{raw_sup}" in known_fqnames
                                ):
                                    resolved_sup = f"{current_class}.{raw_sup}"
                                elif head in const_imports:
                                    resolved_sup = f"{const_imports[head]}.{rest}"
                                elif pkg_name and f"{pkg_name}.{raw_sup}" in known_fqnames:
                                    resolved_sup = f"{pkg_name}.{raw_sup}"
                                else:
                                    wc_match = next(
                                        (
                                            f"{wc}.{raw_sup}"
                                            for wc in wildcard_imports
                                            if f"{wc}.{raw_sup}" in known_fqnames
                                        ),
                                        None,
                                    )
                                    resolved_sup = wc_match or raw_sup
                            elif current_class and f"{current_class}.{raw_sup}" in known_fqnames:
                                resolved_sup = f"{current_class}.{raw_sup}"
                            elif raw_sup in const_imports:
                                resolved_sup = const_imports[raw_sup]
                            elif pkg_name and f"{pkg_name}.{raw_sup}" in known_fqnames:
                                resolved_sup = f"{pkg_name}.{raw_sup}"
                            else:
                                wc_match = next(
                                    (
                                        f"{wc}.{raw_sup}"
                                        for wc in wildcard_imports
                                        if f"{wc}.{raw_sup}" in known_fqnames
                                    ),
                                    None,
                                )
                                resolved_sup = wc_match or known_names.get(
                                    raw_sup, f"{pkg_name}.{raw_sup}" if pkg_name else raw_sup
                                )
                            class_superclass[next_class] = resolved_sup

                _, declarations = _get_modifiers_and_annotations(node, source_bytes)
                paths_for_class: list[str] = []
                for ann in declarations:
                    ann_match = re.search(
                        r"@RequestMapping\b(?:\s*\((.*)\))?", ann, flags=re.DOTALL
                    )
                    if ann_match:
                        paths = _annotation_paths(
                            ann_match.group(1) or "",
                            string_consts=string_consts,
                            file_imports=const_imports,
                            wildcard_imports=wildcard_imports,
                            pkg_name=pkg_name,
                            current_class=next_class,
                        )
                        for p in paths:
                            norm = p.rstrip("/")
                            if norm not in paths_for_class:
                                paths_for_class.append(norm)
                if paths_for_class:
                    class_base_paths[next_class] = paths_for_class

            stack.extend((child, next_class) for child in reversed(node.children))

    return class_base_paths, class_superclass


def _resolve_class_base_paths(
    class_fqname: str,
    class_base_paths: dict[str, list[str]],
    class_superclass: dict[str, str],
) -> list[str]:
    """Return own or inherited ``@RequestMapping`` base paths for ``class_fqname``."""
    cur: str | None = class_fqname
    visited: set[str] = set()
    while cur and cur not in visited:
        visited.add(cur)
        if cur in class_base_paths:
            return class_base_paths[cur]
        cur = class_superclass.get(cur)
    return [""]


def _split_top_level(text: str, sep: str) -> list[str]:
    """Split ``text`` on ``sep`` outside string/char literals and brackets."""
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    start = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if quote is not None:
            if ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch in ("(", "{", "["):
            depth += 1
        elif ch in (")", "}", "]"):
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


def _extract_path_exprs(annotation_args: str) -> list[str]:
    """Extract all value/path/positional expressions from Spring annotation args."""
    args = annotation_args.strip()
    if not args:
        return []
    parts = _split_top_level(args, ",")
    expr = ""
    for part in parts:
        attr_match = re.match(r"^\s*(?:value|path)\s*=\s*(.+)$", part, flags=re.DOTALL)
        if attr_match:
            expr = attr_match.group(1).strip()
            break
    if not expr:
        first = parts[0].strip()
        if not first or _split_top_level(first, "=") != [first]:
            return []
        expr = first
    if expr.startswith("{") and expr.endswith("}"):
        inner = _split_top_level(expr[1:-1], ",")
        return [item.strip() for item in inner if item.strip()]
    return [expr] if expr else []


def _extract_path_expr(annotation_args: str) -> str:
    """Extract the first value/path/positional expression from Spring annotation args."""
    exprs = _extract_path_exprs(annotation_args)
    return exprs[0] if exprs else ""


def _unquote_java_string(token: str) -> str | None:
    """Unquote a single Java double-quoted string literal, or return None."""
    if len(token) < 2 or token[0] != '"' or token[-1] != '"':
        return None
    inner = token[1:-1]
    out: list[str] = []
    escaped = False
    for ch in inner:
        if escaped:
            out.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            return None
        else:
            out.append(ch)
    return "".join(out)


def _resolve_java_const(
    tok: str,
    *,
    string_consts: dict[str, str],
    file_imports: dict[str, str],
    wildcard_imports: list[str] | tuple[str, ...],
    pkg_name: str,
    current_class: str,
) -> str | None:
    """Resolve a Java constant identifier against unit-scoped string constants."""
    if current_class:
        scope = current_class
        while scope and scope != pkg_name:
            cand = f"{scope}.{tok}"
            if cand in string_consts:
                return string_consts[cand]
            if "." not in scope:
                break
            scope = scope.rsplit(".", 1)[0]

    if tok in file_imports:
        return string_consts.get(file_imports[tok])

    if "." in tok:
        head, rest = tok.split(".", 1)
        if head in file_imports:
            return string_consts.get(f"{file_imports[head]}.{rest}")

    if pkg_name:
        cand = f"{pkg_name}.{tok}"
        if cand in string_consts:
            return string_consts[cand]

    for wc in wildcard_imports:
        cand = f"{wc}.{tok}"
        if cand in string_consts:
            return string_consts[cand]

    return string_consts.get(tok)


def _eval_string_expr(
    expr: str,
    *,
    string_consts: dict[str, str],
    file_imports: dict[str, str],
    wildcard_imports: list[str] | tuple[str, ...],
    pkg_name: str,
    current_class: str,
) -> str | None:
    """Evaluate a Java string literal, constant reference, or '+' concatenation."""
    parts = _split_top_level(expr.strip(), "+")
    if not parts:
        return None
    out: list[str] = []
    for raw in parts:
        tok = raw.strip()
        if not tok:
            return None
        lit = _unquote_java_string(tok)
        if lit is not None:
            out.append(lit)
            continue
        if _JAVA_IDENT_RE.match(tok):
            val = _resolve_java_const(
                tok,
                string_consts=string_consts,
                file_imports=file_imports,
                wildcard_imports=wildcard_imports,
                pkg_name=pkg_name,
                current_class=current_class,
            )
            if val is None:
                return None
            out.append(val)
            continue
        return None
    return "".join(out)


def _collect_import_maps(root: Node, source_bytes: bytes) -> tuple[dict[str, str], list[str]]:
    """Collect explicit and wildcard Java imports from ``root`` for constant lookup."""
    explicit: dict[str, str] = {}
    wildcards: list[str] = []
    for child in root.children:
        if child.type != "import_declaration":
            continue
        has_wildcard = any(c.type == "asterisk" for c in child.children)
        for c in child.children:
            if c.type in ("scoped_identifier", "identifier"):
                raw_sym = _get_node_text(c, source_bytes).strip()
                if has_wildcard:
                    wildcards.append(raw_sym)
                else:
                    explicit[raw_sym.split(".")[-1]] = raw_sym
    return explicit, wildcards


def _is_static_final_string_field(node: Node, source_bytes: bytes) -> bool:
    """Return True if ``node`` is a static-final (or interface) String constant."""
    type_node = node.child_by_field_name("type")
    if type_node is None:
        return False
    type_name = _get_node_text(type_node, source_bytes).strip()
    if type_name not in ("String", "java.lang.String"):
        return False
    if node.type == "constant_declaration":
        return True
    mod_types = {mc.type for c in node.children if c.type == "modifiers" for mc in c.children}
    return "static" in mod_types and "final" in mod_types


def _collect_unit_string_consts(
    parsed_files: list[tuple[str, bytes, Node, str]],
) -> dict[str, str]:
    """Collect ``static final String`` constants across parsed Java ASTs in a unit."""
    string_consts: dict[str, str] = {}
    pending: list[tuple[str, str, dict[str, str], list[str], str, str]] = []

    for _rel_path, source_bytes, root, pkg_name in parsed_files:
        explicit_imports, wildcard_imports = _collect_import_maps(root, source_bytes)
        stack: list[tuple[Node, str]] = [(root, pkg_name)]
        while stack:
            current, scope = stack.pop()
            for child in current.children:
                if child.type in DECLARATION_KINDS:
                    name_node = child.child_by_field_name("name")
                    if name_node is None:
                        continue
                    c_name = _get_node_text(name_node, source_bytes).strip()
                    child_scope = f"{scope}.{c_name}" if scope else c_name
                    body_node = child.child_by_field_name("body")
                    if body_node is not None:
                        stack.append((body_node, child_scope))
                elif child.type in ("field_declaration", "constant_declaration"):
                    if not _is_static_final_string_field(child, source_bytes):
                        continue
                    for decl in child.named_children:
                        if decl.type != "variable_declarator":
                            continue
                        vname_node = decl.child_by_field_name("name")
                        val_node = decl.child_by_field_name("value")
                        if vname_node is None or val_node is None:
                            continue
                        vname = _get_node_text(vname_node, source_bytes).strip()
                        expr = _get_node_text(val_node, source_bytes).strip()
                        fqname = f"{scope}.{vname}" if scope else vname
                        val = _eval_string_expr(
                            expr,
                            string_consts={},
                            file_imports={},
                            wildcard_imports=(),
                            pkg_name=pkg_name,
                            current_class=scope,
                        )
                        if val is not None:
                            string_consts[fqname] = val
                        else:
                            pending.append(
                                (fqname, expr, explicit_imports, wildcard_imports, pkg_name, scope)
                            )
                elif child.type in ("program", "enum_body_declarations"):
                    stack.append((child, scope))

    for _ in range(4):
        if not pending:
            break
        next_pending: list[tuple[str, str, dict[str, str], list[str], str, str]] = []
        progressed = False
        for item in pending:
            fqname, expr, explicit_imports, wildcard_imports, pkg_name, scope = item
            val = _eval_string_expr(
                expr,
                string_consts=string_consts,
                file_imports=explicit_imports,
                wildcard_imports=wildcard_imports,
                pkg_name=pkg_name,
                current_class=scope,
            )
            if val is not None:
                string_consts[fqname] = val
                progressed = True
            else:
                next_pending.append(item)
        pending = next_pending
        if not progressed:
            break

    return string_consts


def _annotation_paths(
    annotation_args: str,
    *,
    string_consts: dict[str, str] | None = None,
    file_imports: dict[str, str] | None = None,
    wildcard_imports: list[str] | tuple[str, ...] = (),
    pkg_name: str = "",
    current_class: str = "",
) -> list[str]:
    """Read all route paths from literal, array, constant reference, or '+' concatenation."""
    exprs = _extract_path_exprs(annotation_args)
    if not exprs:
        return []
    out: list[str] = []
    for expr in exprs:
        resolved = _eval_string_expr(
            expr,
            string_consts=string_consts or {},
            file_imports=file_imports or {},
            wildcard_imports=wildcard_imports,
            pkg_name=pkg_name,
            current_class=current_class,
        )
        if resolved is not None and resolved not in out:
            out.append(resolved)
    return out


def _annotation_path(
    annotation_args: str,
    *,
    string_consts: dict[str, str] | None = None,
    file_imports: dict[str, str] | None = None,
    wildcard_imports: list[str] | tuple[str, ...] = (),
    pkg_name: str = "",
    current_class: str = "",
) -> str:
    """Read a route path from a literal, constant reference, or '+' concatenation."""
    paths = _annotation_paths(
        annotation_args,
        string_consts=string_consts,
        file_imports=file_imports,
        wildcard_imports=wildcard_imports,
        pkg_name=pkg_name,
        current_class=current_class,
    )
    return paths[0] if paths else ""


def _annotation_methods(annotation_args: str) -> list[str]:
    """Read every RequestMethod in a Spring ``method`` attribute, bare or qualified."""
    without_literals = re.sub(r"\"[^\"]*\"|'[^']*'", '""', annotation_args)
    attr_match = re.search(
        r"\bmethod\s*=\s*\{([^}]*)\}|\bmethod\s*=\s*([A-Za-z_.]+)", without_literals
    )
    if not attr_match:
        return []
    value = attr_match.group(1) or attr_match.group(2)
    return re.findall(r"(?:RequestMethod\.)?\b([A-Z]+)\b", value)


_ANNOTATION_NAME_RE = re.compile(r"@(?:[\w.]+\.)?(\w+)")
_JAXRS_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
# annotation simple name -> attributes that name the destination (first present wins)
_LISTENER_ANNOTATIONS: dict[str, tuple[str, ...]] = {
    "KafkaListener": ("topics", "topicPattern", "topicPartitions", "value"),
    "RabbitListener": ("queues", "queuesToDeclare", "bindings", "value"),
    "JmsListener": ("destination", "value"),
}
_LISTENER_HANDLERS = frozenset({"KafkaHandler", "RabbitHandler"})
# Spring application-event listeners; ``classes=`` or the first parameter names the trigger.
_EVENT_ANNOTATIONS = ("TransactionalEventListener", "EventListener")
_SCHEDULE_RE = re.compile(
    r"\b(cron|fixedRateString|fixedDelayString|fixedRate|fixedDelay)\s*=\s*(\"[^\"]*\"|[^,)\s]+)"
)
_RUNNER_RE = re.compile(r"\b(CommandLineRunner|ApplicationRunner)\b")
_GRPC_BASE_RE = re.compile(r"\b(\w+)Grpc\.(?:\w+ImplBase|AsyncService)\b")


def _annotation_name(annotation: str) -> str:
    """The simple name of an annotation, bare or package-qualified."""
    match = _ANNOTATION_NAME_RE.match(annotation)
    return match.group(1) if match else ""


def _annotation_args(annotation: str) -> str:
    """The text between an annotation's outermost parentheses, or empty."""
    start = annotation.find("(")
    end = annotation.rfind(")")
    return annotation[start + 1 : end] if 0 <= start < end else ""


def _annotation_targets(annotation: str, attributes: tuple[str, ...]) -> str:
    """Destinations (topics, queues, ...) a listener annotation names, comma-joined."""
    args = _annotation_args(annotation)
    for attr in attributes:
        if attr == "value":
            match = re.match(r"\s*(\{[^}]*\}|\"[^\"]*\")", args)
        else:
            match = re.search(rf"\b{attr}\s*=\s*(\{{[^}}]*\}}|\"[^\"]*\"|[^,)\s]+)", args)
        if not match:
            continue
        raw = match.group(1)
        literals = re.findall(r"\"([^\"]*)\"", raw)
        return ",".join(literals) if literals else raw.strip("{} ")
    return ""


def _join_route(base: str, sub: str) -> str:
    joined = "/".join(part.strip("/") for part in (base, sub) if part and part.strip("/"))
    return f"/{joined}" if joined else "/"


def _is_main_method(node: Node, source_bytes: bytes, name: str) -> bool:
    """A ``public static void main(String[] args)`` style process entry method."""
    if name != "main":
        return False
    is_static = any(
        mod.type == "static"
        for child in node.children
        if child.type == "modifiers"
        for mod in child.children
    )
    params = node.child_by_field_name("parameters")
    param_text = _get_node_text(params, source_bytes) if params else ""
    return is_static and "String" in param_text


def _event_trigger(node: Node, source_bytes: bytes, annotation: str) -> str:
    """The event type(s) an ``@EventListener`` handles: ``classes=`` else the first parameter."""
    args = _annotation_args(annotation)
    classes = re.search(r"\b(?:classes|value)\s*=\s*\{?([^}=]*?)\}?\s*(?:,|$)", args)
    if classes:
        names = re.findall(r"([\w.]+)\.class\b", classes.group(1))
        if names:
            return ",".join(names)
    elif args.strip():
        names = re.findall(r"([\w.]+)\.class\b", args)
        if names:
            return ",".join(names)
    params = node.child_by_field_name("parameters")
    if params is not None:
        for param in params.named_children:
            if param.type in ("formal_parameter", "spread_parameter"):
                type_text = _get_node_text(param.child_by_field_name("type") or param, source_bytes)
                return re.sub(r"<.*>", "", type_text).strip() or f"@{_annotation_name(annotation)}"
    return f"@{_annotation_name(annotation)}"


def _is_grpc_rpc_handler(node: Node, source_bytes: bytes) -> bool:
    """A generated gRPC handler takes a ``StreamObserver`` parameter."""
    params = node.child_by_field_name("parameters")
    return params is not None and "StreamObserver" in _get_node_text(params, source_bytes)


def _class_entry_context(
    node: Node, source_bytes: bytes, declarations: list[str], class_name: str
) -> dict[str, Any]:
    """Class-level facts that decide which methods are non-HTTP entrypoints."""
    supers = " ".join(
        _get_node_text(child, source_bytes)
        for child in node.children
        if child.type in ("superclass", "super_interfaces")
    )
    names = {_annotation_name(ann): ann for ann in declarations}
    grpc_match = _GRPC_BASE_RE.search(supers)
    grpc_service = None
    if grpc_match:
        grpc_service = grpc_match.group(1)
    elif "GrpcService" in names or "GRpcService" in names:
        grpc_service = class_name.rsplit(".", 1)[-1]
    runner = _RUNNER_RE.search(supers)
    listener = next(
        (
            (name, _annotation_targets(ann, _LISTENER_ANNOTATIONS[name]))
            for name, ann in names.items()
            if name in _LISTENER_ANNOTATIONS
        ),
        None,
    )
    return {
        "spring_boot": "SpringBootApplication" in names,
        "runner": runner.group(1) if runner else None,
        "grpc": grpc_service,
        "jaxrs_path": _annotation_path(_annotation_args(names["Path"])) if "Path" in names else "",
        "listener": listener,
        "is_feign": node.type == "interface_declaration" and "FeignClient" in names,
    }


DECLARATION_KINDS = {
    "class_declaration": "class",
    "interface_declaration": "interface",
    "record_declaration": "record",
    "enum_declaration": "enum",
}


_AUTH_ANNOTATION_RE = re.compile(
    r"@(?:[\w.]+\.)?(PreAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b"
)
_JSR250_AUTH_NAMES = frozenset({"RolesAllowed", "PermitAll", "DenyAll"})


def _auth_annotation_name(annotation: str) -> str | None:
    """The simple name of an authorization annotation, bare or package-qualified."""
    match = _AUTH_ANNOTATION_RE.match(annotation)
    return match.group(1) if match else None


def _auth_override_key(annotation: str) -> str | None:
    """The guard family a method-level annotation overrides on its class."""
    name = _auth_annotation_name(annotation)
    return "JSR250" if name in _JSR250_AUTH_NAMES else name


def _is_auth_annotation(annotation: str) -> bool:
    """Whether an annotation states the authorization of its declaration."""
    return _auth_annotation_name(annotation) is not None


def _is_guard_annotation(annotation: str) -> bool:
    """Whether an annotation restricts access rather than granting it to all."""
    name = _auth_annotation_name(annotation)
    return name is not None and name != "PermitAll"


def _get_modifiers_and_annotations_with_lines(
    node: Node, source_bytes: bytes
) -> tuple[str, list[tuple[str, int]]]:
    """Extract visibility and ``(annotation_text, 1_based_line)`` pairs from modifiers."""
    visibility = "package"
    annotations: list[tuple[str, int]] = []

    for child in node.children:
        if child.type == "modifiers":
            for mod_child in child.children:
                if mod_child.type in ("annotation", "marker_annotation"):
                    annotations.append(
                        (
                            _get_node_text(mod_child, source_bytes).strip(),
                            mod_child.start_point[0] + 1,
                        )
                    )
                elif mod_child.type in ("public", "private", "protected"):
                    visibility = mod_child.type

    return visibility, annotations


def _get_modifiers_and_annotations(node: Node, source_bytes: bytes) -> tuple[str, list[str]]:
    """Extract visibility and annotations from Java modifiers node."""
    visibility, ann_entries = _get_modifiers_and_annotations_with_lines(node, source_bytes)
    return visibility, [ann for ann, _ in ann_entries]


_JAVA_LANGUAGE = Language(tsjava.language())


_ANNOTATION_NODE_TYPES = ("annotation", "marker_annotation")


def _annotation_spans(root: Node, columns: LineColumns) -> list[tuple[int, int, int, int]]:
    """Spans of every outermost annotation (``@Name`` through its argument list).

    Annotation element values are compile-time constants, so no reference inside a span
    is a runtime call; SCIP ingestion uses these spans to stop labelling them ``call``.
    """
    spans: list[tuple[int, int, int, int]] = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _ANNOTATION_NODE_TYPES:
            (sr, sc), (er, ec) = node.start_point, node.end_point
            spans.append((sr + 1, columns.col(sr, sc), er + 1, columns.col(er, ec)))
            continue
        stack.extend(node.children)
    spans.sort()
    return spans


def _extract_package_from_root(root: Node, source_bytes: bytes) -> str:
    for child in root.children:
        if child.type == "package_declaration":
            for sub in child.children:
                if sub.type in ("scoped_identifier", "identifier"):
                    return _get_node_text(sub, source_bytes).strip()
    return ""


def _extract_package_from_source(source_bytes: bytes) -> str:
    tree = Parser(_JAVA_LANGUAGE).parse(source_bytes)
    return _extract_package_from_root(tree.root_node, source_bytes)


_JAVA_METHOD_SCOPE_KINDS = ("method_declaration", "constructor_declaration", "lambda_expression")


def _strip_java_type_name(type_node: Node | None, source_bytes: bytes) -> str:
    if type_node is None:
        return ""
    raw = _get_node_text(type_node, source_bytes).strip()
    if raw.startswith("(") and raw.endswith(")"):
        raw = raw[1:-1].strip()
    declared = raw.split("<", 1)[0].split("[", 1)[0].strip()
    if not declared:
        return ""
    return declared.rsplit(None, 1)[-1]


_EXTERNAL_HTTP_CLIENT_TYPES: dict[str, str] = {
    "RestTemplate": "org.springframework.web.client.RestTemplate",
    "RestClient": "org.springframework.web.client.RestClient",
    "RestClient.Builder": "org.springframework.web.client.RestClient.Builder",
    "WebClient": "org.springframework.web.reactive.function.client.WebClient",
    "WebClient.Builder": "org.springframework.web.reactive.function.client.WebClient.Builder",
    "HttpClient": "java.net.http.HttpClient",
    "HttpClient.Builder": "java.net.http.HttpClient.Builder",
}


def _build_wildcard_pkg_map(types_by_short: dict[str, str]) -> dict[str, dict[str, str]]:
    by_pkg: dict[str, dict[str, str]] = {}
    for short_name, fq_name in types_by_short.items():
        suffix = f".{short_name}"
        if fq_name.endswith(suffix):
            by_pkg.setdefault(fq_name[: -len(suffix)], {})[short_name] = fq_name
    return by_pkg


_EXTERNAL_HTTP_CLIENT_TYPE_SET: frozenset[str] = frozenset(_EXTERNAL_HTTP_CLIENT_TYPES.values())
_EXTERNAL_HTTP_CLIENT_WILDCARD_PKGS: dict[str, dict[str, str]] = _build_wildcard_pkg_map(
    _EXTERNAL_HTTP_CLIENT_TYPES
)
_EXTERNAL_HTTP_PACKAGE_PREFIXES: tuple[str, ...] = (
    "org.springframework.web.client.",
    "org.springframework.web.reactive.function.client.",
    "java.net.http.",
)
_HTTP_CLIENT_STATIC_OR_BUILD_RETURN_TYPES: dict[str, str] = {
    "org.springframework.web.reactive.function.client.WebClient.Builder.build": (
        "org.springframework.web.reactive.function.client.WebClient"
    ),
    "org.springframework.web.reactive.function.client.WebClient.create": (
        "org.springframework.web.reactive.function.client.WebClient"
    ),
    "org.springframework.web.reactive.function.client.WebClient.builder": (
        "org.springframework.web.reactive.function.client.WebClient.Builder"
    ),
    "org.springframework.web.reactive.function.client.WebClient.mutate": (
        "org.springframework.web.reactive.function.client.WebClient.Builder"
    ),
    "org.springframework.web.client.RestClient.Builder.build": (
        "org.springframework.web.client.RestClient"
    ),
    "org.springframework.web.client.RestClient.create": (
        "org.springframework.web.client.RestClient"
    ),
    "org.springframework.web.client.RestClient.builder": (
        "org.springframework.web.client.RestClient.Builder"
    ),
    "org.springframework.web.client.RestClient.mutate": (
        "org.springframework.web.client.RestClient.Builder"
    ),
    "java.net.http.HttpClient.newHttpClient": "java.net.http.HttpClient",
    "java.net.http.HttpClient.newBuilder": "java.net.http.HttpClient.Builder",
    "java.net.http.HttpClient.Builder.build": "java.net.http.HttpClient",
}
_HTTP_CLIENT_VERB_METHODS: frozenset[str] = frozenset(
    {"get", "head", "post", "put", "patch", "delete", "options", "method"}
)
_HTTP_CLIENT_SPEC_TERMINAL_METHODS: frozenset[str] = frozenset(
    {"retrieve", "exchange", "exchangeToMono", "exchangeToFlux"}
)


def _resolve_external_http_type(
    declared: str,
    external_imports: dict[str, str] | None = None,
    wildcard_imports: tuple[str, ...] | list[str] = (),
) -> str | None:
    """Resolve an external HTTP client type only from explicit/wildcard imports or FQN."""
    if not declared:
        return None
    if declared in _EXTERNAL_HTTP_CLIENT_TYPE_SET:
        return declared
    if external_imports:
        if declared in external_imports:
            cand = external_imports[declared]
            if cand in _EXTERNAL_HTTP_CLIENT_TYPE_SET:
                return cand
        if "." in declared:
            head, rest = declared.split(".", 1)
            if head in external_imports:
                cand = f"{external_imports[head]}.{rest}"
                if cand in _EXTERNAL_HTTP_CLIENT_TYPE_SET:
                    return cand
    for pkg in wildcard_imports:
        pkg_map = _EXTERNAL_HTTP_CLIENT_WILDCARD_PKGS.get(pkg)
        if pkg_map and declared in pkg_map:
            return pkg_map[declared]
    return None


def _resolve_external_http_return_type(target_fq: str) -> str | None:
    """Return the next receiver type in a Java HTTP client fluent chain, if known."""
    if not target_fq:
        return None
    if target_fq in _HTTP_CLIENT_STATIC_OR_BUILD_RETURN_TYPES:
        return _HTTP_CLIENT_STATIC_OR_BUILD_RETURN_TYPES[target_fq]
    if "." not in target_fq:
        return None
    owner, method = target_fq.rsplit(".", 1)
    if owner in (
        "org.springframework.web.reactive.function.client.WebClient.Builder",
        "org.springframework.web.client.RestClient.Builder",
        "java.net.http.HttpClient.Builder",
    ):
        return owner
    if owner == "org.springframework.web.reactive.function.client.WebClient":
        if method in _HTTP_CLIENT_VERB_METHODS:
            return "org.springframework.web.reactive.function.client.WebClient.RequestHeadersSpec"
        return None
    if owner == "org.springframework.web.client.RestClient":
        if method in _HTTP_CLIENT_VERB_METHODS:
            return "org.springframework.web.client.RestClient.RequestHeadersSpec"
        return None
    if (
        owner
        in (
            "org.springframework.web.reactive.function.client.WebClient.RequestHeadersSpec",
            "org.springframework.web.client.RestClient.RequestHeadersSpec",
        )
        and method not in _HTTP_CLIENT_SPEC_TERMINAL_METHODS
    ):
        return owner
    return None


def _resolve_java_type(
    type_node: Node | None,
    file_imports: dict[str, str],
    pkg_name: str,
    known_fqnames: set[str],
    known_prefixes: set[str],
    known_names: dict[str, str],
    source_bytes: bytes,
    external_imports: dict[str, str] | None = None,
    wildcard_imports: tuple[str, ...] | list[str] = (),
) -> str | None:
    declared = _strip_java_type_name(type_node, source_bytes)
    if not declared or declared == "var":
        return None
    if declared in file_imports:
        return file_imports[declared]
    if pkg_name:
        cand = f"{pkg_name}.{declared}"
        if cand in known_fqnames or cand in known_prefixes:
            return cand
    ext_type = _resolve_external_http_type(declared, external_imports, ())
    if ext_type is not None:
        return ext_type
    if declared in known_names:
        return known_names[declared]
    ext_wildcard = _resolve_external_http_type(declared, None, wildcard_imports)
    if ext_wildcard is not None:
        return ext_wildcard
    if "." in declared:
        return declared
    return None


_JAVA_LOCAL_CONTAINER_KINDS = (
    "block",
    "constructor_body",
    "switch_block_statement_group",
    "switch_rule",
    "for_statement",
)


@dataclass(frozen=True, slots=True)
class _JavaTypeCtx:
    """Shared resolution context for Java expression, local, and field types."""

    file_imports: dict[str, str]
    pkg_name: str
    known_fqnames: set[str]
    known_prefixes: set[str]
    known_names: dict[str, str]
    fields_by_class: dict[str, dict[str, tuple[str | None, str | None]]]
    method_return_types: dict[str, str]
    method_return_elem_types: dict[str, str]
    source_bytes: bytes
    external_imports: dict[str, str] = field(default_factory=dict)
    wildcard_imports: tuple[str, ...] = ()


def _extract_generic_elem_type(
    type_node: Node | None,
    file_imports: dict[str, str],
    pkg_name: str,
    known_fqnames: set[str],
    known_prefixes: set[str],
    known_names: dict[str, str],
    source_bytes: bytes,
) -> str | None:
    """Return the resolved first generic type argument of ``type_node`` if present."""
    if type_node is None or type_node.type != "generic_type":
        return None
    type_args = next((c for c in type_node.named_children if c.type == "type_arguments"), None)
    if type_args is None:
        return None
    first_arg = next((c for c in type_args.named_children), None)
    if first_arg is None:
        return None
    resolved = _resolve_java_type(
        first_arg,
        file_imports,
        pkg_name,
        known_fqnames,
        known_prefixes,
        known_names,
        source_bytes,
    )
    if resolved is not None:
        return resolved
    return _strip_java_type_name(first_arg, source_bytes) or None


def _collect_unit_method_return_types(
    parsed_files: list[tuple[str, bytes, Node, str]],
    known_fqnames: set[str],
    known_prefixes: set[str],
    known_names: dict[str, str],
) -> tuple[dict[str, str], dict[str, str]]:
    """Collect declared method return types and generic element types across a unit."""
    return_types: dict[str, str] = {}
    return_elem_types: dict[str, str] = {}

    for _rel_path, source_bytes, root, pkg_name in parsed_files:
        file_imports: dict[str, str] = {}
        for child in root.children:
            if child.type == "import_declaration":
                for c in child.children:
                    if c.type in ("scoped_identifier", "identifier"):
                        raw_sym = _get_node_text(c, source_bytes).strip()
                        if raw_sym in known_fqnames or raw_sym in known_prefixes:
                            file_imports[raw_sym.split(".")[-1]] = raw_sym

        stack: list[tuple[Node, str]] = [(root, pkg_name)]
        while stack:
            current, scope = stack.pop()
            for child in current.children:
                if child.type in DECLARATION_KINDS:
                    name_node = child.child_by_field_name("name")
                    if name_node is None:
                        continue
                    c_name = _get_node_text(name_node, source_bytes).strip()
                    child_scope = f"{scope}.{c_name}" if scope else c_name
                    body_node = child.child_by_field_name("body")
                    if body_node is not None:
                        stack.append((body_node, child_scope))
                elif child.type == "method_declaration":
                    name_node = child.child_by_field_name("name")
                    type_node = child.child_by_field_name("type")
                    if name_node is None or type_node is None or type_node.type == "void_type":
                        continue
                    m_name = _get_node_text(name_node, source_bytes).strip()
                    if not m_name:
                        continue
                    fq = f"{scope}.{m_name}" if scope else m_name
                    ret_type = _resolve_java_type(
                        type_node,
                        file_imports,
                        pkg_name,
                        known_fqnames,
                        known_prefixes,
                        known_names,
                        source_bytes,
                    )
                    if ret_type is None:
                        stripped = _strip_java_type_name(type_node, source_bytes)
                        if stripped and stripped != "void":
                            ret_type = stripped
                    if ret_type:
                        return_types[fq] = ret_type
                    elem_type = _extract_generic_elem_type(
                        type_node,
                        file_imports,
                        pkg_name,
                        known_fqnames,
                        known_prefixes,
                        known_names,
                        source_bytes,
                    )
                    if elem_type:
                        return_elem_types[fq] = elem_type
    return return_types, return_elem_types


def _collect_file_field_types(
    root: Node,
    pkg_name: str,
    file_imports: dict[str, str],
    known_fqnames: set[str],
    known_prefixes: set[str],
    known_names: dict[str, str],
    source_bytes: bytes,
    external_imports: dict[str, str] | None = None,
    wildcard_imports: tuple[str, ...] | list[str] = (),
) -> dict[str, dict[str, tuple[str | None, str | None]]]:
    """Collect ``(field_type, elem_type)`` pairs scoped per declaring class."""
    fields_by_class: dict[str, dict[str, tuple[str | None, str | None]]] = {}
    stack: list[tuple[Node, str]] = [(root, "")]
    while stack:
        current, current_class = stack.pop()
        for child in current.children:
            if child.type in DECLARATION_KINDS:
                name_node = child.child_by_field_name("name")
                c_name = _get_node_text(name_node, source_bytes).strip() if name_node else ""
                prefix = current_class or pkg_name
                child_class = f"{prefix}.{c_name}" if prefix else c_name
                body_node = child.child_by_field_name("body")
                if body_node is not None:
                    stack.append((body_node, child_class))
            elif child.type == "field_declaration" and current_class:
                type_node = child.child_by_field_name("type")
                resolved_type = _resolve_java_type(
                    type_node,
                    file_imports,
                    pkg_name,
                    known_fqnames,
                    known_prefixes,
                    known_names,
                    source_bytes,
                    external_imports=external_imports,
                    wildcard_imports=wildcard_imports,
                )
                if resolved_type is None:
                    resolved_type = _strip_java_type_name(type_node, source_bytes)
                elem_type = _extract_generic_elem_type(
                    type_node,
                    file_imports,
                    pkg_name,
                    known_fqnames,
                    known_prefixes,
                    known_names,
                    source_bytes,
                )
                if resolved_type or elem_type:
                    cls_fields = fields_by_class.setdefault(current_class, {})
                    for decl in child.named_children:
                        if decl.type == "variable_declarator":
                            vname_node = decl.child_by_field_name("name")
                            if vname_node is not None:
                                vname = _get_node_text(vname_node, source_bytes).strip()
                                if vname:
                                    cls_fields[vname] = (resolved_type or None, elem_type)
    return fields_by_class


def _lookup_scoped_field_type(
    fields_by_class: dict[str, dict[str, tuple[str | None, str | None]]],
    current_class: str,
    pkg_name: str,
    field_name: str,
) -> tuple[str | None, str | None]:
    """Look up ``(field_type, elem_type)`` in ``current_class`` or its enclosing classes."""
    cls = current_class
    while cls:
        cls_fields = fields_by_class.get(cls)
        if cls_fields is not None and field_name in cls_fields:
            return cls_fields[field_name]
        if "." not in cls:
            break
        cls = cls.rsplit(".", 1)[0]
        if pkg_name and cls == pkg_name:
            break
    return None, None


def _match_java_binding(
    type_node: Node | None,
    name_node: Node | None,
    obj_key: str,
    ctx: _JavaTypeCtx,
) -> tuple[str | None, str | None, bool]:
    if name_node is None or _get_node_text(name_node, ctx.source_bytes).strip() != obj_key:
        return None, None, False
    resolved = _resolve_java_type(
        type_node,
        ctx.file_imports,
        ctx.pkg_name,
        ctx.known_fqnames,
        ctx.known_prefixes,
        ctx.known_names,
        ctx.source_bytes,
        external_imports=ctx.external_imports,
        wildcard_imports=ctx.wildcard_imports,
    )
    elem_type = _extract_generic_elem_type(
        type_node,
        ctx.file_imports,
        ctx.pkg_name,
        ctx.known_fqnames,
        ctx.known_prefixes,
        ctx.known_names,
        ctx.source_bytes,
    )
    if resolved is not None:
        return resolved, elem_type, True
    declared = _strip_java_type_name(type_node, ctx.source_bytes)
    if declared and declared != "var":
        return declared, elem_type, True
    return None, elem_type, True


def _resolve_local_receiver_type(
    call_node: Node,
    obj_key: str,
    current_class: str,
    ctx: _JavaTypeCtx,
    depth: int = 0,
) -> tuple[str | None, str | None, bool]:
    def resolve_var_init(val_node: Node | None) -> tuple[str | None, str | None]:
        if val_node is None or depth >= 16:
            return None, None
        return _resolve_expr_type(val_node, current_class, ctx, depth=depth + 1)

    def contains(container: Node | None) -> bool:
        return (
            container is not None
            and container.start_byte <= call_node.start_byte
            and call_node.end_byte <= container.end_byte
        )

    cur = call_node.parent
    while cur is not None and cur.type not in DECLARATION_KINDS:
        if cur.type in _JAVA_LOCAL_CONTAINER_KINDS:
            for child in reversed(cur.children):
                if (
                    child.type == "local_variable_declaration"
                    and child.end_byte <= call_node.start_byte
                ):
                    type_node = child.child_by_field_name("type")
                    is_var = _strip_java_type_name(type_node, ctx.source_bytes) == "var"
                    for decl in reversed(child.named_children):
                        if decl.type == "variable_declarator":
                            matched_t, matched_elem, found = _match_java_binding(
                                type_node, decl.child_by_field_name("name"), obj_key, ctx
                            )
                            if found:
                                if matched_t is None and is_var:
                                    matched_t, matched_elem = resolve_var_init(
                                        decl.child_by_field_name("value")
                                    )
                                return matched_t, matched_elem, True
        elif cur.type == "enhanced_for_statement":
            if contains(cur.child_by_field_name("body")):
                matched_t, matched_elem, found = _match_java_binding(
                    cur.child_by_field_name("type"), cur.child_by_field_name("name"), obj_key, ctx
                )
                if found:
                    return matched_t, matched_elem, True
        elif cur.type == "try_with_resources_statement":
            resources = cur.child_by_field_name("resources")
            if resources is not None and (
                contains(resources) or contains(cur.child_by_field_name("body"))
            ):
                for res in reversed(resources.named_children):
                    if res.type == "resource" and res.end_byte <= call_node.start_byte:
                        type_node = res.child_by_field_name("type")
                        matched_t, matched_elem, found = _match_java_binding(
                            type_node, res.child_by_field_name("name"), obj_key, ctx
                        )
                        if found:
                            if (
                                matched_t is None
                                and _strip_java_type_name(type_node, ctx.source_bytes) == "var"
                            ):
                                matched_t, matched_elem = resolve_var_init(
                                    res.child_by_field_name("value")
                                )
                            return matched_t, matched_elem, True
        elif cur.type in _JAVA_METHOD_SCOPE_KINDS:
            params = cur.child_by_field_name("parameters")
            if params is not None:
                if params.type == "identifier":
                    if _get_node_text(params, ctx.source_bytes).strip() == obj_key:
                        inferred = _infer_lambda_param_type(
                            cur, current_class, ctx, depth=depth + 1
                        )
                        return inferred, None, True
                elif params.type == "inferred_parameters":
                    for param in params.named_children:
                        if _get_node_text(param, ctx.source_bytes).strip() == obj_key:
                            return None, None, True
                else:
                    for param in params.named_children:
                        if param.type == "formal_parameter":
                            matched_t, matched_elem, found = _match_java_binding(
                                param.child_by_field_name("type"),
                                param.child_by_field_name("name"),
                                obj_key,
                                ctx,
                            )
                            if found:
                                return matched_t, matched_elem, True
        cur = cur.parent
    return None, None, False


def _infer_lambda_param_type(
    lambda_node: Node,
    current_class: str,
    ctx: _JavaTypeCtx,
    depth: int,
) -> str | None:
    """Infer single-parameter lambda type from its enclosing stream/Optional receiver."""
    if depth >= 6:
        return None
    arg_list = lambda_node.parent
    if arg_list is None or arg_list.type != "argument_list":
        return None
    outer_call = arg_list.parent
    if outer_call is None or outer_call.type != "method_invocation":
        return None
    recv = outer_call.child_by_field_name("object")
    if recv is None:
        return None
    _, elem_t = _resolve_expr_type(recv, current_class, ctx, depth=depth + 1)
    return elem_t


def _resolve_expr_type(
    expr_node: Node | None,
    current_class: str,
    ctx: _JavaTypeCtx,
    depth: int = 0,
) -> tuple[str | None, str | None]:
    """Resolve ``(type_fqname, generic_elem_fqname)`` for a Java receiver or initializer."""
    if expr_node is None or depth > 16:
        return None, None
    node = _unwrapped_java_node(expr_node)
    if node is None:
        return None, None

    if node.type in ("cast_expression", "object_creation_expression"):
        t_node = node.child_by_field_name("type")
        resolved = _resolve_java_type(
            t_node,
            ctx.file_imports,
            ctx.pkg_name,
            ctx.known_fqnames,
            ctx.known_prefixes,
            ctx.known_names,
            ctx.source_bytes,
            external_imports=ctx.external_imports,
            wildcard_imports=ctx.wildcard_imports,
        )
        if resolved is None and node.type == "object_creation_expression":
            resolved = _strip_java_type_name(t_node, ctx.source_bytes) or None
        elem_t = _extract_generic_elem_type(
            t_node,
            ctx.file_imports,
            ctx.pkg_name,
            ctx.known_fqnames,
            ctx.known_prefixes,
            ctx.known_names,
            ctx.source_bytes,
        )
        return resolved, elem_t

    if node.type == "this":
        return (current_class or None), None

    if node.type == "identifier":
        ident = _get_node_text(node, ctx.source_bytes).strip()
        if not ident:
            return None, None
        local_t, local_elem, found_local = _resolve_local_receiver_type(
            node, ident, current_class, ctx, depth=depth + 1
        )
        if found_local:
            return local_t, local_elem
        field_t, field_elem = _lookup_scoped_field_type(
            ctx.fields_by_class, current_class, ctx.pkg_name, ident
        )
        if field_t is not None or field_elem is not None:
            return field_t, field_elem
        if ident in ctx.file_imports:
            return ctx.file_imports[ident], None
        if ctx.pkg_name:
            cand = f"{ctx.pkg_name}.{ident}"
            if cand in ctx.known_fqnames or cand in ctx.known_prefixes:
                return cand, None
        ext_type = _resolve_external_http_type(ident, ctx.external_imports, ())
        if ext_type is not None:
            return ext_type, None
        if ident[:1].isupper() and ident in ctx.known_names:
            return ctx.known_names[ident], None
        ext_wildcard = _resolve_external_http_type(ident, None, ctx.wildcard_imports)
        if ext_wildcard is not None:
            return ext_wildcard, None
        return None, None

    if node.type == "field_access":
        text = _get_node_text(node, ctx.source_bytes).strip()
        if text.startswith("this."):
            f_name = text[5:]
            return _lookup_scoped_field_type(
                ctx.fields_by_class, current_class, ctx.pkg_name, f_name
            )
        if text in ctx.known_fqnames or text in ctx.known_prefixes:
            return text, None
        ext_type = _resolve_external_http_type(text, ctx.external_imports, ctx.wildcard_imports)
        if ext_type is not None:
            return ext_type, None
        return None, None

    if node.type == "scoped_identifier":
        text = _get_node_text(node, ctx.source_bytes).strip()
        if text in ctx.known_fqnames or text in ctx.known_prefixes:
            return text, None
        ext_type = _resolve_external_http_type(text, ctx.external_imports, ctx.wildcard_imports)
        if ext_type is not None:
            return ext_type, None
        return None, None

    if node.type == "method_invocation":
        m_name_node = node.child_by_field_name("name")
        m_name = _get_node_text(m_name_node, ctx.source_bytes).strip() if m_name_node else ""
        obj_node = node.child_by_field_name("object")
        if m_name in ("stream", "parallelStream") and obj_node is not None:
            _, obj_elem = _resolve_expr_type(obj_node, current_class, ctx, depth=depth + 1)
            return None, obj_elem
        target_fq = _resolve_invocation_fqname(node, current_class, ctx, depth=depth + 1)
        ret_t = ctx.method_return_types.get(target_fq) or _resolve_external_http_return_type(
            target_fq
        )
        return ret_t, ctx.method_return_elem_types.get(target_fq)

    return None, None


def _resolve_invocation_fqname(
    node: Node,
    current_class: str,
    ctx: _JavaTypeCtx,
    depth: int = 0,
) -> str:
    """Resolve the target ``symbol_fqname`` for a ``method_invocation`` node."""
    name_node = node.child_by_field_name("name")
    m_name = _get_node_text(name_node, ctx.source_bytes).strip() if name_node else ""
    if not m_name:
        return ""
    obj_node = node.child_by_field_name("object")
    if obj_node is not None:
        recv_type, _ = _resolve_expr_type(obj_node, current_class, ctx, depth=depth)
        if recv_type:
            return f"{recv_type}.{m_name}"
        obj_text = _get_node_text(obj_node, ctx.source_bytes).strip()
        return f"{obj_text}.{m_name}"
    if current_class:
        return f"{current_class}.{m_name}"
    if m_name in ctx.known_names:
        return ctx.known_names[m_name]
    return m_name


class JavaPlugin(LanguagePlugin):
    """Tier 2 tree-sitter plugin for Java (Maven & Gradle) per spec section 4."""

    def __init__(self) -> None:
        self.language = _JAVA_LANGUAGE
        self._parser_local = threading.local()
        self._reactor_lock = threading.Lock()
        self._reactor: _ReactorRun | None = None
        self._gradle_reactors: dict[str, _ReactorRun] = {}

    @property
    def parser(self) -> Parser:
        p = getattr(self._parser_local, "parser", None)
        if p is None:
            p = Parser(self.language)
            self._parser_local.parser = p
        return p

    @property
    def name(self) -> str:
        return "java"

    def detect(
        self,
        repo: Path,
        chunk_files: int = DEFAULT_CHUNK_FILES,
        *,
        include_tests: bool = False,
    ) -> list[IndexUnit]:
        """Discover Java units per Maven module (pom.xml) or Gradle subproject."""
        repo_path = repo.resolve()
        files = get_repo_files(repo_path, include_tests=include_tests)
        all_java_files = [repo_path / f for f in files if f.endswith(".java")]

        if not all_java_files:
            return []

        pom_files: list[Path] = []
        gradle_build_by_dir: dict[Path, Path] = {}
        gradle_settings_by_dir: dict[Path, Path] = {}
        for rel in files:
            parts = Path(rel).parts
            if any(excluded in parts for excluded in EXCLUDED_DIR_NAMES):
                continue
            basename = os.path.basename(rel)
            full = repo_path / rel
            if basename == "pom.xml":
                pom_files.append(full)
            elif basename in _GRADLE_BUILD_FILENAMES:
                prev = gradle_build_by_dir.get(full.parent)
                if prev is None or basename == "build.gradle.kts":
                    gradle_build_by_dir[full.parent] = full
            elif basename in _GRADLE_SETTINGS_FILENAMES:
                prev = gradle_settings_by_dir.get(full.parent)
                if prev is None or basename == "settings.gradle.kts":
                    gradle_settings_by_dir[full.parent] = full

        # Parse settings.gradle* for rootProject.name and include(...) subprojects
        settings_root_names: dict[Path, str] = {}
        gradle_project_by_dir: dict[Path, tuple[Path, str]] = {}
        for settings_dir, settings_path in sorted(gradle_settings_by_dir.items()):
            root_name, includes = _parse_gradle_settings(settings_path)
            if root_name:
                settings_root_names[settings_dir] = root_name
            for proj_path, rel_sub in includes:
                sub_dir = (settings_dir / rel_sub).resolve()
                if sub_dir.is_dir() and sub_dir.is_relative_to(repo_path):
                    gradle_project_by_dir[sub_dir] = (settings_dir, proj_path)

        # Build unified candidate list: (module_dir, build_tool, build_file_or_None)
        # Sort deepest first; at the exact same directory, Maven wins over Gradle.
        candidates: list[tuple[Path, str, Path | None]] = [
            (pom.parent, "maven", pom) for pom in pom_files
        ]
        maven_dirs = {pom.parent for pom in pom_files}
        gradle_dirs = set(gradle_build_by_dir) | set(gradle_project_by_dir)
        for gdir in gradle_dirs:
            if gdir in maven_dirs:
                continue
            candidates.append((gdir, "gradle", gradle_build_by_dir.get(gdir)))
        candidates.sort(
            key=lambda item: (
                -len(item[0].parts),
                0 if item[1] == "maven" else 1,
                item[0].as_posix(),
            )
        )

        def find_gradle_root(module_dir: Path) -> Path:
            if module_dir in gradle_project_by_dir:
                return gradle_project_by_dir[module_dir][0]
            current = module_dir
            while current.is_relative_to(repo_path):
                if current in gradle_settings_by_dir:
                    return current
                if current == repo_path:
                    break
                current = current.parent
            return module_dir

        assigned_files: set[Path] = set()
        units: list[IndexUnit] = []

        for module_dir, build_tool, build_file in candidates:
            rel_dir = module_dir.relative_to(repo_path).as_posix()
            unit_name = rel_dir if rel_dir != "." else "root"

            if build_tool == "maven" and build_file is not None:
                try:
                    pom_content = build_file.read_text(encoding="utf-8", errors="replace")
                    pom_without_parent = re.sub(
                        r"<parent\b[^>]*>.*?</parent>", "", pom_content, flags=re.DOTALL
                    )
                    m = re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", pom_without_parent)
                    if m:
                        unit_name = m.group(1).strip()
                except OSError:
                    pass
                metadata: dict[str, Any] = {"pom": str(build_file.relative_to(repo_path))}
            else:
                gradle_root = find_gradle_root(module_dir)
                if rel_dir == "." and gradle_root in settings_root_names:
                    unit_name = settings_root_names[gradle_root]
                gradle_root_rel = (
                    "."
                    if gradle_root == repo_path
                    else gradle_root.relative_to(repo_path).as_posix()
                )
                metadata = {"build_tool": "gradle", "gradle_root": gradle_root_rel}
                if build_file is not None:
                    metadata["gradle"] = build_file.relative_to(repo_path).as_posix()
                if module_dir in gradle_project_by_dir:
                    metadata["gradle_project"] = gradle_project_by_dir[module_dir][1]

            unit_id = f"java:{rel_dir if rel_dir != '.' else 'root'}"
            unit_files = [
                f
                for f in all_java_files
                if f not in assigned_files and f.is_relative_to(module_dir)
            ]
            if unit_files:
                for uf in unit_files:
                    assigned_files.add(uf)
                units.append(
                    IndexUnit(
                        unit_id=unit_id,
                        name=unit_name,
                        language="java",
                        root_dir=repo_path,
                        files=sorted(unit_files),
                        metadata=metadata,
                    )
                )

        remaining = [f for f in all_java_files if f not in assigned_files]
        if remaining:
            units.append(
                IndexUnit(
                    unit_id="java:root",
                    name="root",
                    language="java",
                    root_dir=repo_path,
                    files=sorted(remaining),
                    metadata={"no_manifest": True},
                )
            )

        return sorted(units, key=lambda u: u.unit_id)

    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        """Attempt precise Tier 1 (SCIP) indexing within memory/timeout limits.

        With ``maven_reactor`` or a multi-project Gradle build, a single root run
        may already hold this unit's documents (see :meth:`prepare_tier1`);
        otherwise the unit builds on its own.
        """
        from arch_indexer.plugins.scip import ingest_scip, scip_output_path

        if unit.metadata.get("no_manifest"):
            return FallbackSignal(
                reason="no_manifest",
                message=(
                    f"No build manifest (pom.xml/build.gradle) for unit {unit.unit_id}; "
                    "using Tier 2"
                ),
            )

        with self._reactor_lock:
            reactor: _ReactorRun | None = None
            if self._reactor is not None and unit.unit_id in self._reactor.pending:
                reactor = self._reactor
            elif unit.unit_id in self._gradle_reactors:
                cand = self._gradle_reactors[unit.unit_id]
                if unit.unit_id in cand.pending:
                    reactor = cand
        if reactor is not None:
            reactor_result = self._ingest_from_reactor(
                reactor, unit, limits, symbol_context, definitions
            )
            if reactor_result is not None:
                return reactor_result

        build_tool = _unit_build_tool(unit)
        if build_tool == "gradle":
            work_dir = _gradle_root_dir(unit)
            tooling = self._tier1_tooling(
                unit.root_dir, limits, build_tool="gradle", work_dir=work_dir
            )
        else:
            pom_path = unit.metadata.get("pom")
            work_dir = (unit.root_dir / pom_path).parent if pom_path else unit.root_dir
            tooling = self._tier1_tooling(unit.root_dir, limits, build_tool="maven")

        if isinstance(tooling, FallbackSignal):
            return tooling

        cache_dir = tooling.cache_dir
        scip_file = scip_output_path(limits.get("scip_tmp_dir"), unit, cache_dir)
        scip_file.unlink(missing_ok=True)

        if build_tool == "gradle":
            failure = self._run_scip_java_gradle(
                tooling,
                scip_file,
                work_dir,
                limits,
                tooling.timeout,
                gradle_project=_gradle_project_path(unit, work_dir),
            )
        else:
            failure = self._run_scip_java(tooling, scip_file, work_dir, limits, tooling.timeout)
        if failure is not None:
            return failure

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
        except Exception as e:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="build_failure", message=f"SCIP ingest failed: {e}")

    def _tier1_tooling(
        self,
        root_dir: Path,
        limits: dict[str, Any],
        *,
        build_tool: str = "maven",
        work_dir: Path | None = None,
    ) -> _Tooling | FallbackSignal:
        """Resolve java, Maven/Gradle and the scip-java launcher for a Tier 1 run."""
        cache_dir = get_cache_dir(limits.get("cache_dir"))
        runtimes, java_runtime, _portable = _effective_runtimes(cache_dir, repo_path=root_dir)
        if not runtimes["java"].available:
            return FallbackSignal(
                reason="tool_unavailable",
                message=f"Java runtime unavailable: {runtimes['java'].message}",
            )
        if build_tool == "gradle":
            gradle_rt = runtimes.get("gradle")
            if not _has_gradlew(work_dir, root_dir) and (
                gradle_rt is None or not gradle_rt.available
            ):
                detail = gradle_rt.message if gradle_rt else "gradle executable not found in PATH"
                return FallbackSignal(
                    reason="tool_unavailable",
                    message=f"Gradle runtime unavailable: {detail}",
                )
        elif not runtimes["mvn"].available:
            return FallbackSignal(
                reason="tool_unavailable",
                message=f"Maven runtime unavailable: {runtimes['mvn'].message}",
            )

        runtime_env = java_runtime.env or None
        tool_status = check_tool_status("scip-java", cache_dir=cache_dir, env=runtime_env)
        if not tool_status.installed or not tool_status.install_path:
            return FallbackSignal(
                reason="tool_unavailable",
                message="scip-java launcher is not installed in the cache",
            )

        jvm_heap_mb = get_jvm_heap_mb(limits.get("jvm_max_heap_mb"))
        env = dict(os.environ)
        if java_runtime.env:
            env.update(java_runtime.env)
        env["JAVA_TOOL_OPTIONS"] = f"-Xmx{jvm_heap_mb}m"
        return _Tooling(
            launcher=Path(str(tool_status.install_path)),
            env=env,
            cache_dir=cache_dir,
            timeout=limits.get("unit_timeout_sec", DEFAULT_UNIT_TIMEOUT_SEC),
        )

    def _run_scip_java(
        self,
        tooling: _Tooling,
        scip_file: Path,
        work_dir: Path,
        limits: dict[str, Any],
        timeout: float,
    ) -> FallbackSignal | None:
        """Run scip-java over Maven in ``work_dir``; ``None`` means ``scip_file`` was produced.

        The default argv keeps ``clean``. When an offline run fails because the local
        repository has no ``maven-clean-plugin`` (a repo primed with ``install`` alone), the
        build output directories are removed by hand - what ``clean`` would do - and the
        run is retried once without ``clean``.
        """
        failure, output = self._scip_java_once(
            tooling, scip_file, work_dir, _maven_argv(limits), timeout
        )
        if failure is None:
            return None
        if limits.get("maven_online", False) or not _clean_plugin_unresolvable(output):
            return failure
        targets = ["target/classes"]
        if limits.get("include_tests"):
            targets.append("target/test-classes")
        for target in targets:
            shutil.rmtree(work_dir / target, ignore_errors=True)
        retry_failure, _retry_output = self._scip_java_once(
            tooling, scip_file, work_dir, _maven_argv_no_clean(limits), timeout
        )
        if retry_failure is None:
            return None
        return FallbackSignal(
            reason="maven_clean_plugin_offline",
            message=(
                "maven-clean-plugin is not in the offline Maven repository and the retry "
                f"without clean failed ({retry_failure.reason}): {retry_failure.message}"
            ),
        )

    def _run_scip_java_gradle(
        self,
        tooling: _Tooling,
        scip_file: Path,
        work_dir: Path,
        limits: dict[str, Any],
        timeout: float,
        *,
        gradle_project: str | None = None,
    ) -> FallbackSignal | None:
        """Run scip-java over Gradle in ``work_dir``; ``None`` means ``scip_file`` was produced."""
        failure, _output = self._scip_java_invoke(
            tooling,
            scip_file,
            work_dir,
            "gradle",
            _gradle_argv(limits, gradle_project=gradle_project),
            timeout,
            summarizer=_summarize_gradle_failure,
            unresolved_patterns=_GRADLE_UNRESOLVED_PATTERNS,
            unresolved_reason="gradle_unresolved_artifact",
        )
        return failure

    def _scip_java_once(
        self,
        tooling: _Tooling,
        scip_file: Path,
        work_dir: Path,
        maven_argv: list[str],
        timeout: float,
    ) -> tuple[FallbackSignal | None, str]:
        """One Maven scip-java invocation: ``(failure or None, combined process output)``."""
        missing_patterns = (
            "Could not find artifact",
            "Cannot access central",
            "in offline mode",
            "Could not resolve dependencies",
            "ResolutionException",
            "ArtifactNotFoundException",
            "Non-resolvable parent POM",
        )
        return self._scip_java_invoke(
            tooling,
            scip_file,
            work_dir,
            "maven",
            maven_argv,
            timeout,
            summarizer=_summarize_maven_failure,
            unresolved_patterns=missing_patterns,
            unresolved_reason="maven_unresolved_artifact",
        )

    def _scip_java_invoke(
        self,
        tooling: _Tooling,
        scip_file: Path,
        work_dir: Path,
        build_tool: str,
        build_argv: list[str],
        timeout: float,
        *,
        summarizer: Any,
        unresolved_patterns: tuple[str, ...],
        unresolved_reason: str,
    ) -> tuple[FallbackSignal | None, str]:
        """Execute ``scip-java index --build-tool=<tool>`` and map failures to FallbackSignal."""
        cmd = [
            str(tooling.launcher),
            "index",
            f"--build-tool={build_tool}",
            "--output",
            str(scip_file),
            "--",
            *build_argv,
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work_dir),
                env=tooling.env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="timeout", message=f"Timeout after {timeout}s"), ""
        except OSError as e:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="tool_unavailable", message=str(e)), ""

        out = (proc.stderr or "") + (proc.stdout or "")
        if proc.returncode != 0:
            scip_file.unlink(missing_ok=True)
            summary = summarizer(proc.stderr or "", proc.stdout or "")
            if (
                proc.returncode in (137, -9)
                or "OutOfMemoryError" in out
                or "Java heap space" in out
                or "GC overhead limit exceeded" in out
            ):
                return FallbackSignal(reason="oom_limit", message=summary), out

            if any(pat in out for pat in unresolved_patterns):
                return FallbackSignal(reason=unresolved_reason, message=summary), out

            return FallbackSignal(reason="build_failure", message=summary), out

        if not scip_file.is_file():
            return (
                FallbackSignal(
                    reason="build_failure",
                    message=f"scip-java exited 0 but did not produce {scip_file}",
                ),
                out,
            )
        return None, out

    def prepare_tier1(self, units: list[IndexUnit], limits: dict[str, Any]) -> None:
        """Prepare shared Tier 1 runs for Maven reactors and multi-project Gradle builds."""
        self._discard_reactor()
        self._prepare_maven_reactor(units, limits)
        self._prepare_gradle_reactors(units, limits)

    def _find_maven_reactor_root(
        self, repo_root: Path, maven_units: list[IndexUnit]
    ) -> Path | None:
        """Return the top-level or 1-level-nested Maven reactor root for ``maven_units``."""
        from arch_indexer.core.maven import discover_maven_roots

        resolved_repo = repo_root.resolve()
        for candidate in discover_maven_roots(repo_root):
            root_dir = repo_root if candidate == resolved_repo else repo_root / candidate.name
            root_pom = root_dir / "pom.xml"
            try:
                is_reactor = "<modules>" in root_pom.read_text(encoding="utf-8", errors="replace")
            except OSError:
                is_reactor = False
            if not is_reactor:
                continue
            unit_count = sum(
                1
                for unit in maven_units
                if (unit.root_dir / str(unit.metadata["pom"])).resolve().is_relative_to(candidate)
            )
            if unit_count >= 2:
                return root_dir
        return None

    def _prepare_maven_reactor(self, units: list[IndexUnit], limits: dict[str, Any]) -> None:
        """Index a multi-module Maven reactor with one scip-java invocation unless disabled."""
        from arch_indexer.plugins.scip import scip_output_path

        if "maven_reactor" not in limits:
            return
        maven_reactor = limits["maven_reactor"]
        if maven_reactor is False:
            return
        maven_units = [u for u in units if u.metadata.get("pom")]
        if not maven_units:
            return
        root_dir = self._find_maven_reactor_root(maven_units[0].root_dir, maven_units)
        if root_dir is None:
            if maven_reactor is True:
                _reactor_note("no multi-module root pom.xml; indexing each Maven module separately")
            return

        tooling = self._tier1_tooling(root_dir, limits, build_tool="maven")
        if isinstance(tooling, FallbackSignal):
            _reactor_note(f"{tooling.message}; indexing each Maven module separately")
            return

        scip_file = scip_output_path(
            limits.get("scip_tmp_dir"),
            IndexUnit(
                unit_id="java:reactor", name="reactor", language="java", root_dir=root_dir, files=[]
            ),
            tooling.cache_dir,
        )
        scip_file.unlink(missing_ok=True)
        timeout = tooling.timeout * len(maven_units)
        failure = self._run_scip_java(tooling, scip_file, root_dir, limits, timeout)
        if failure is not None:
            _reactor_note(
                f"reactor-root run failed ({failure.reason}: {failure.message}); "
                "indexing each Maven module separately"
            )
            return

        documents = _scip_document_paths(scip_file)
        covered: set[str] = set()
        for unit in maven_units:
            if any(_relative_posix(f, root_dir) in documents for f in unit.files):
                covered.add(unit.unit_id)
        missing = sorted(u.unit_id for u in maven_units if u.unit_id not in covered)
        if not covered:
            scip_file.unlink(missing_ok=True)
            _reactor_note(
                "reactor-root run exited 0 but produced no per-module documents; "
                "indexing each Maven module separately"
            )
            return
        if missing:
            _reactor_note(
                f"reactor-root output has no documents for {', '.join(missing)}; "
                "those modules are indexed separately"
            )
        self._reactor = _ReactorRun(scip_file=scip_file, work_dir=root_dir, pending=covered)

    def _prepare_gradle_reactors(self, units: list[IndexUnit], limits: dict[str, Any]) -> None:
        """Index multi-project Gradle builds with one root scip-java invocation per root."""
        from arch_indexer.plugins.scip import scip_output_path

        by_root: dict[str, list[IndexUnit]] = {}
        for unit in units:
            if _unit_build_tool(unit) == "gradle":
                gradle_root = str(unit.metadata.get("gradle_root") or ".")
                by_root.setdefault(gradle_root, []).append(unit)

        for gradle_root_rel, group_units in sorted(by_root.items()):
            if len(group_units) < 2:
                continue
            root_dir = group_units[0].root_dir
            work_dir = _gradle_root_dir(group_units[0])
            tooling = self._tier1_tooling(root_dir, limits, build_tool="gradle", work_dir=work_dir)
            if isinstance(tooling, FallbackSignal):
                _gradle_note(f"{tooling.message}; indexing each Gradle subproject separately")
                continue

            scip_file = scip_output_path(
                limits.get("scip_tmp_dir"),
                IndexUnit(
                    unit_id=f"java:gradle:{gradle_root_rel}",
                    name="gradle-root",
                    language="java",
                    root_dir=root_dir,
                    files=[],
                ),
                tooling.cache_dir,
            )
            scip_file.unlink(missing_ok=True)
            timeout = tooling.timeout * len(group_units)
            failure = self._run_scip_java_gradle(tooling, scip_file, work_dir, limits, timeout)
            if failure is not None:
                _gradle_note(
                    f"root run failed ({failure.reason}: {failure.message}); "
                    "indexing each Gradle subproject separately"
                )
                continue

            documents = _scip_document_paths(scip_file)
            covered: set[str] = set()
            for unit in group_units:
                if any(
                    _relative_posix(f, work_dir) in documents
                    or _relative_posix(f, root_dir) in documents
                    for f in unit.files
                ):
                    covered.add(unit.unit_id)
            missing = sorted(u.unit_id for u in group_units if u.unit_id not in covered)
            if not covered:
                scip_file.unlink(missing_ok=True)
                _gradle_note(
                    "root run exited 0 but produced no per-subproject documents; "
                    "indexing each Gradle subproject separately"
                )
                continue
            if missing:
                _gradle_note(
                    f"root output has no documents for {', '.join(missing)}; "
                    "those subprojects are indexed separately"
                )
            run = _ReactorRun(scip_file=scip_file, work_dir=work_dir, pending=covered)
            for uid in covered:
                self._gradle_reactors[uid] = run

    def _discard_reactor_run(self, reactor: _ReactorRun) -> None:
        reactor.scip_file.unlink(missing_ok=True)
        if self._reactor is reactor:
            self._reactor = None
        for uid in [k for k, v in self._gradle_reactors.items() if v is reactor]:
            self._gradle_reactors.pop(uid, None)

    def _discard_reactor(self) -> None:
        if self._reactor is not None:
            self._reactor.scip_file.unlink(missing_ok=True)
        self._reactor = None
        for reactor in list(self._gradle_reactors.values()):
            reactor.scip_file.unlink(missing_ok=True)
        self._gradle_reactors.clear()

    def _ingest_from_reactor(
        self,
        reactor: _ReactorRun,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None,
    ) -> IndexResult | None:
        """Ingest one unit from a shared reactor/multi-project ``.scip``; ``None`` runs alone."""
        from arch_indexer.plugins.scip import ingest_scip, scip_output_path

        unit_copy = scip_output_path(
            limits.get("scip_tmp_dir"), unit, get_cache_dir(limits.get("cache_dir"))
        )
        is_gradle = _unit_build_tool(unit) == "gradle"
        note_fn = _gradle_note if is_gradle else _reactor_note
        with self._reactor_lock:
            if unit.unit_id not in reactor.pending:
                return None
            reactor.pending.discard(unit.unit_id)
            if is_gradle:
                self._gradle_reactors.pop(unit.unit_id, None)
            try:
                shutil.copyfile(reactor.scip_file, unit_copy)
            except OSError as e:
                unit_copy.unlink(missing_ok=True)
                note_fn(f"could not read {unit.unit_id} from root output ({e}); running it alone")
                if not reactor.pending:
                    self._discard_reactor_run(reactor)
                return None
            if not reactor.pending:
                self._discard_reactor_run(reactor)
        try:
            tier2_result = self.index_unit_tier2(
                unit,
                symbol_context=symbol_context,
                definitions=definitions,
                include_tests=bool(limits.get("include_tests")),
            )
            return ingest_scip(
                unit_copy,
                unit,
                work_dir=reactor.work_dir,
                tier2_result=tier2_result,
                symbol_context=symbol_context,
            )
        except Exception as e:
            unit_copy.unlink(missing_ok=True)
            note_fn(f"could not read {unit.unit_id} from root output ({e}); running it alone")
            return None

    def partial_reindex_paths(
        self, path_by_rel: dict[str, Path], changed_rels: list[str]
    ) -> list[str]:
        """Widen partial Tier-2 when Spring security config or guarded controllers change."""
        if not changed_rels or not path_by_rel:
            return changed_rels
        sec_tokens = (
            "EnableMethodSecurity",
            "EnableGlobalMethodSecurity",
            "anonymous(",
            "SecurityFilterChain",
            "WebSecurityConfigurerAdapter",
            "WebSecurityCustomizer",
            "HttpSecurity",
            "@SpringBootApplication",
            "@Configuration",
            "OncePerRequestFilter",
            "GenericFilterBean",
            "SecurityContextHolder",
            "AuthenticationEntryPoint",
            "FilterChain",
        )
        auth_tokens = (
            "PreAuthorize",
            "Secured",
            "RolesAllowed",
            "DenyAll",
            "PermitAll",
            "RequestMapping",
            "GetMapping",
            "PostMapping",
            "PutMapping",
            "DeleteMapping",
            "PatchMapping",
            "RestController",
            "Controller",
            "@Path",
        )

        def _is_sec_or_const(rel: str, text: str) -> bool:
            if any(tok in text for tok in sec_tokens):
                return True
            if any(tok in Path(rel).name.lower() for tok in ("security", "config", "application")):
                return True
            return bool(re.search(r"\bstatic\s+final\s+(?:java\.lang\.)?String\b", text))

        needs_config_files = False
        for rel in changed_rels:
            p = path_by_rel.get(rel)
            if p is None or not p.is_file():
                return sorted(path_by_rel)
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return sorted(path_by_rel)
            if _is_sec_or_const(rel, text):
                return sorted(path_by_rel)
            if any(tok in text for tok in auth_tokens):
                needs_config_files = True

        if not needs_config_files:
            return changed_rels

        selected = set(changed_rels)
        for rel, p in path_by_rel.items():
            if rel in selected or not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _is_sec_or_const(rel, text):
                selected.add(rel)
        return sorted(selected)

    def extract_definitions(
        self, unit: IndexUnit
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Pre-extract all definitions and file records across unit files."""
        repo_root = unit.root_dir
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

            content_str = source_bytes.decode("utf-8", errors="replace")
            lines = content_str.splitlines()
            line_count = len(lines)
            sha256 = hashlib.sha256(source_bytes).hexdigest()

            tree, error_line = parse_with_error_line(self.parser, source_bytes)
            pkg_name = self._extract_package(tree.root_node, source_bytes)

            file_rec: dict[str, Any] = {
                "path": rel_path,
                "language": "java",
                "sha256": sha256,
                "line_count": line_count,
                "module": pkg_name or unit.name,
                "tier": IndexingTier.TIER2.value,
                "fallback_reason": "tool_unavailable",
                "ecosystem": ecosystem_for_language("java"),
            }
            if error_line is not None:
                file_rec["syntax_error_line"] = error_line
            file_records.append(file_rec)

            self._collect_definitions(
                tree.root_node,
                source_bytes,
                rel_path,
                pkg_name,
                symbol_records,
                columns=LineColumns(source_bytes),
            )

        return file_records, symbol_records

    def _extract_package(self, root: Node, source_bytes: bytes) -> str:
        return _extract_package_from_root(root, source_bytes)

    def _collect_definitions(
        self,
        node: Node,
        source_bytes: bytes,
        rel_path: str,
        scope: str,
        symbols: list[dict[str, Any]],
        columns: LineColumns | None = None,
    ) -> None:
        """Collect classes, interfaces, records, enums, and methods in Java AST."""

        def extras(definition: Node) -> dict[str, Any]:
            if columns is None:
                return {}
            return definition_extras("java", definition, source_bytes, columns)

        stack: list[tuple[Node, str]] = [(node, scope)]
        while stack:
            current, scope = stack.pop()
            for child in current.children:
                if child.type in DECLARATION_KINDS:
                    name_node = child.child_by_field_name("name")
                    if not name_node:
                        continue
                    name = _get_node_text(name_node, source_bytes)
                    fqname = f"{scope}.{name}" if scope else name
                    body_node = child.child_by_field_name("body")
                    hashed_node = body_node or child
                    body_hash = hashlib.sha256(
                        source_bytes[hashed_node.start_byte : hashed_node.end_byte]
                    ).hexdigest()
                    visibility, annotations = _get_modifiers_and_annotations(child, source_bytes)

                    symbols.append(
                        {
                            "fqname": fqname,
                            "name": name,
                            "kind": DECLARATION_KINDS[child.type],
                            "file_path": rel_path,
                            "start_line": child.start_point[0] + 1,
                            "end_line": child.end_point[0] + 1,
                            "body_sha256": body_hash,
                            "visibility": visibility,
                            "decorators_json": json.dumps(annotations),
                            **extras(child),
                        }
                    )
                    if body_node is not None:
                        stack.append((body_node, fqname))

                elif child.type in ("method_declaration", "constructor_declaration"):
                    name_node = child.child_by_field_name("name")
                    if not name_node:
                        continue
                    name = _get_node_text(name_node, source_bytes)
                    fqname = f"{scope}.{name}" if scope else name
                    body_node = child.child_by_field_name("body") or child
                    body_hash = hashlib.sha256(
                        source_bytes[body_node.start_byte : body_node.end_byte]
                    ).hexdigest()
                    visibility, annotations = _get_modifiers_and_annotations(child, source_bytes)

                    symbols.append(
                        {
                            "fqname": fqname,
                            "name": name,
                            "kind": "method",
                            "file_path": rel_path,
                            "start_line": child.start_point[0] + 1,
                            "end_line": child.end_point[0] + 1,
                            "body_sha256": body_hash,
                            "visibility": visibility,
                            "decorators_json": json.dumps(annotations),
                            **extras(child),
                        }
                    )

                elif child.type in (
                    "program",
                    "class_body",
                    "interface_body",
                    "enum_body",
                    "enum_body_declarations",
                ):
                    stack.append((child, scope))

    def index_unit_tier2(
        self,
        unit: IndexUnit,
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
        *,
        include_tests: bool = False,
    ) -> IndexResult:
        """Extract definitions, imports, calls, unresolved refs, and Spring entrypoints."""
        repo_root = unit.root_dir
        file_records, symbol_records = (
            definitions if definitions is not None else self.extract_definitions(unit)
        )

        known_fqnames: set[str] = set()
        known_names: dict[str, str] = {}
        known_prefixes: set[str] = set()

        if symbol_context:
            known_fqnames = symbol_context.get("fqnames", {}).get(self.name, set())
            known_names = symbol_context.get("names", {}).get(self.name, {})
            known_prefixes = symbol_context.get("prefixes", {}).get(self.name, set())
        else:
            for s in symbol_records:
                known_fqnames.add(s["fqname"])
            known_names = build_name_table(symbol_records, file_records)
            known_prefixes = build_fqname_prefixes(known_fqnames)

        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        entrypoints: list[dict[str, Any]] = []
        facts: list[dict[str, Any]] = []
        annotation_spans: dict[str, list[tuple[int, int, int, int]]] = {}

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
            pkg_name = self._extract_package(tree.root_node, source_bytes)
            parsed_files.append((rel_path, source_bytes, tree.root_node, pkg_name))

        string_consts = _collect_unit_string_consts(parsed_files)
        class_base_paths, class_superclass = _collect_unit_controller_hierarchy(
            parsed_files,
            string_consts,
            known_fqnames,
            known_names,
        )
        method_return_types, method_return_elem_types = _collect_unit_method_return_types(
            parsed_files,
            known_fqnames,
            known_prefixes,
            known_names,
        )
        non_test_files = [
            item for item in parsed_files if include_tests or not is_test_path(item[0])
        ]
        method_security_config = collect_unit_method_security(non_test_files)
        spring_security_model = collect_unit_spring_security(
            non_test_files, string_consts, unit_root=unit.root_dir
        )

        for rel_path, source_bytes, root, pkg_name in parsed_files:
            spans = _annotation_spans(root, LineColumns(source_bytes))
            if spans:
                annotation_spans[rel_path] = spans

            self._analyze_file(
                root,
                source_bytes,
                rel_path,
                pkg_name,
                known_fqnames,
                known_names,
                known_prefixes,
                references,
                unresolved_refs,
                entrypoints,
                facts,
                include_tests=include_tests,
                string_consts=string_consts,
                method_return_types=method_return_types,
                method_return_elem_types=method_return_elem_types,
                class_base_paths=class_base_paths,
                class_superclass=class_superclass,
                method_security_config=method_security_config,
                spring_security_model=spring_security_model,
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
            annotation_spans=annotation_spans,
        )

    def _collect_non_spring_entrypoints(
        self,
        node: Node,
        source_bytes: bytes,
        annotations: list[str],
        class_ctx: dict[str, Any],
        auth_symbols: list[str],
        where: tuple[str, str, int, str],
        entrypoints: list[dict[str, Any]],
        m_col: int = 0,
        auth_entries: list[tuple[str, str]] | None = None,
        method_security_config: MethodSecurityConfig | None = None,
    ) -> None:
        """Process, scheduled, queue, event, JAX-RS and gRPC entrypoints of one method."""
        m_name, m_fqname, m_line, rel_path = where

        def add(kind: str, method: str | None, trigger: str, auth: list[str] | None = None) -> None:
            ep: dict[str, Any] = {
                "kind": kind,
                "name": m_name,
                "method": method,
                "route_or_trigger": trigger,
                "file_path": rel_path,
                "line": m_line,
                "col": m_col,
                "symbol_fqname": m_fqname,
                "auth_symbols_json": json.dumps(auth or []),
            }
            if kind == "http":
                st, rsn, ev = evaluate_method_auth(
                    auth_entries or [], method_security_config or MethodSecurityConfig()
                )
                ep["auth_status"] = st
                ep["auth_status_reason"] = rsn
                ep["auth_evidence"] = ev
            entrypoints.append(ep)

        by_name = {_annotation_name(ann): ann for ann in annotations}

        if _is_main_method(node, source_bytes, m_name):
            boot = "@SpringBootApplication " if class_ctx.get("spring_boot") else ""
            add("process", None, f"{boot}main(String[])")
        if m_name == "run" and class_ctx.get("runner"):
            add("process", None, str(class_ctx["runner"]))

        if "Scheduled" in by_name:
            schedule = _SCHEDULE_RE.search(_annotation_args(by_name["Scheduled"]))
            trigger = (
                f"{schedule.group(1)}={schedule.group(2).strip(chr(34))}"
                if schedule
                else "@Scheduled"
            )
            add("scheduled", None, trigger)

        for ann_name, attributes in _LISTENER_ANNOTATIONS.items():
            if ann_name in by_name:
                targets = _annotation_targets(by_name[ann_name], attributes)
                add("queue", None, targets or f"@{ann_name}")
        for event_ann in _EVENT_ANNOTATIONS:
            if event_ann in by_name:
                add("event", None, _event_trigger(node, source_bytes, by_name[event_ann]))
                break
        for lifecycle_ann in ("PostConstruct", "PreDestroy"):
            if lifecycle_ann in by_name:
                add("event", None, f"@{lifecycle_ann}")
        listener = class_ctx.get("listener")
        if listener and _LISTENER_HANDLERS & by_name.keys():
            add("queue", None, listener[1] or f"@{listener[0]}")

        verbs = _JAXRS_VERBS & by_name.keys()
        if verbs:
            sub_path = (
                _annotation_path(_annotation_args(by_name["Path"])) if "Path" in by_name else ""
            )
            route = _join_route(class_ctx.get("jaxrs_path") or "", sub_path)
            add("http", ",".join(sorted(verbs)), route, auth_symbols)

        if (
            class_ctx.get("grpc")
            and "Override" in by_name
            and _is_grpc_rpc_handler(node, source_bytes)
        ):
            add("grpc", None, f"{class_ctx['grpc']}/{m_name}")

    def _analyze_file(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        pkg_name: str,
        known_fqnames: set[str],
        known_names: dict[str, str],
        known_prefixes: set[str],
        references: list[dict[str, Any]],
        unresolved_refs: list[dict[str, Any]],
        entrypoints: list[dict[str, Any]],
        facts: list[dict[str, Any]] | None = None,
        *,
        include_tests: bool = False,
        string_consts: dict[str, str] | None = None,
        method_return_types: dict[str, str] | None = None,
        method_return_elem_types: dict[str, str] | None = None,
        class_base_paths: dict[str, list[str]] | None = None,
        class_superclass: dict[str, str] | None = None,
        method_security_config: MethodSecurityConfig | None = None,
        spring_security_model: UnitSecurityModel | None = None,
    ) -> None:
        """Extract imports, call references, Spring annotations and facts."""
        file_imports: dict[str, str] = {}
        external_imports: dict[str, str] = {}
        seen_unresolved_imports: set[str] = set()
        const_imports, wildcard_imports = _collect_import_maps(root, source_bytes)
        columns = LineColumns(source_bytes)
        is_test = not include_tests and is_test_path(rel_path)
        ret_types = method_return_types or {}
        ret_elem_types = method_return_elem_types or {}

        for child in root.children:
            if child.type == "import_declaration":
                line = child.start_point[0] + 1
                col = child.start_point[1]
                imp_text = _get_node_text(child, source_bytes).strip()
                is_static = imp_text.startswith("import static")
                is_wildcard = "*" in imp_text
                for c in child.children:
                    if c.type in ("scoped_identifier", "identifier"):
                        raw_sym = _get_node_text(c, source_bytes).strip()
                        simple_name = raw_sym.split(".")[-1]
                        if raw_sym in known_fqnames or raw_sym in known_prefixes:
                            references.append(
                                {
                                    "symbol_fqname": raw_sym,
                                    "file_path": rel_path,
                                    "line": line,
                                    "col": col,
                                    "ref_kind": "import",
                                }
                            )
                            if not is_static and not is_wildcard:
                                file_imports[simple_name] = raw_sym
                        else:
                            unresolved_refs.append(
                                {
                                    "file_path": rel_path,
                                    "line": line,
                                    "raw_symbol": raw_sym,
                                    "language": "java",
                                    "ref_kind": "import",
                                }
                            )
                            seen_unresolved_imports.add(raw_sym)
                            if not is_static and not is_wildcard:
                                external_imports[simple_name] = raw_sym

        fields_by_class = _collect_file_field_types(
            root,
            pkg_name,
            file_imports,
            known_fqnames,
            known_prefixes,
            known_names,
            source_bytes,
            external_imports=external_imports,
            wildcard_imports=wildcard_imports,
        )
        type_ctx = _JavaTypeCtx(
            file_imports=file_imports,
            pkg_name=pkg_name,
            known_fqnames=known_fqnames,
            known_prefixes=known_prefixes,
            known_names=known_names,
            fields_by_class=fields_by_class,
            method_return_types=ret_types,
            method_return_elem_types=ret_elem_types,
            source_bytes=source_bytes,
            external_imports=external_imports,
            wildcard_imports=tuple(wildcard_imports),
        )

        method_sec_cfg = method_security_config or MethodSecurityConfig()
        walk_stack: list[tuple[Node, str, list[str], list[tuple[str, str]], dict[str, Any]]] = [
            (root, "", [""], [], {})
        ]
        while walk_stack:
            node, current_class, current_base_paths, current_auth, class_ctx = walk_stack.pop()
            child_class = current_class
            child_base_paths = current_base_paths
            child_auth = current_auth
            child_ctx = class_ctx

            # 1. Class tracking
            if node.type in DECLARATION_KINDS:
                name_node = node.child_by_field_name("name")
                c_name = _get_node_text(name_node, source_bytes) if name_node else ""
                prefix = current_class or pkg_name
                child_class = f"{prefix}.{c_name}" if prefix else c_name
                _, decl_entries = _get_modifiers_and_annotations_with_lines(node, source_bytes)
                declarations = [ann for ann, _ in decl_entries]
                child_base_paths = [""]
                child_auth = []
                child_ctx = _class_entry_context(node, source_bytes, declarations, child_class)
                if class_base_paths is not None:
                    child_base_paths = _resolve_class_base_paths(
                        child_class, class_base_paths, class_superclass or {}
                    )
                else:
                    local_base_paths: list[str] = []
                    for ann in declarations:
                        ann_match = re.search(
                            r"@RequestMapping\b(?:\s*\((.*)\))?", ann, flags=re.DOTALL
                        )
                        if ann_match:
                            paths = _annotation_paths(
                                ann_match.group(1) or "",
                                string_consts=string_consts,
                                file_imports=const_imports,
                                wildcard_imports=wildcard_imports,
                                pkg_name=pkg_name,
                                current_class=child_class,
                            )
                            for p in paths:
                                norm = p.rstrip("/")
                                if norm not in local_base_paths:
                                    local_base_paths.append(norm)
                    if local_base_paths:
                        child_base_paths = local_base_paths
                for ann, ann_line in decl_entries:
                    if _is_guard_annotation(ann):
                        child_auth.append((ann, f"{rel_path}:{ann_line}"))

            # 3. Method Calls & Method References
            elif node.type == "method_invocation":
                name_node = node.child_by_field_name("name")
                line = node.start_point[0] + 1
                col = node.start_point[1]
                if name_node:
                    target_fqname = _resolve_invocation_fqname(node, current_class, type_ctx)
                    references.append(
                        {
                            "symbol_fqname": target_fqname,
                            "file_path": rel_path,
                            "line": line,
                            "col": col,
                            "ref_kind": "call",
                        }
                    )
                    if target_fqname.startswith(_EXTERNAL_HTTP_PACKAGE_PREFIXES):
                        ext_pkg = target_fqname.rsplit(".", 1)[0]
                        if ext_pkg not in seen_unresolved_imports:
                            seen_unresolved_imports.add(ext_pkg)
                            unresolved_refs.append(
                                {
                                    "file_path": rel_path,
                                    "line": line,
                                    "raw_symbol": ext_pkg,
                                    "language": "java",
                                    "ref_kind": "type",
                                }
                            )

            elif node.type == "method_reference":
                line = node.start_point[0] + 1
                col = node.start_point[1]
                recv_node: Node | None = None
                method_node: Node | None = None
                seen_sep = False
                for ch in node.children:
                    if ch.type == "::":
                        seen_sep = True
                        continue
                    if not seen_sep:
                        if ch.type in ("this", "super") or ch.is_named:
                            recv_node = ch
                    elif method_node is None and ch.type == "identifier":
                        method_node = ch
                        break
                if method_node is not None and recv_node is not None and recv_node.type != "super":
                    m_name = _get_node_text(method_node, source_bytes).strip()
                    if recv_node.type == "this":
                        target_fqname = f"{current_class}.{m_name}" if current_class else m_name
                    else:
                        recv_type, _ = _resolve_expr_type(recv_node, current_class, type_ctx)
                        if recv_type:
                            target_fqname = f"{recv_type}.{m_name}"
                        else:
                            recv_text = _get_node_text(recv_node, source_bytes).strip()
                            target_fqname = f"{recv_text}.{m_name}"
                    references.append(
                        {
                            "symbol_fqname": target_fqname,
                            "file_path": rel_path,
                            "line": line,
                            "col": col,
                            "ref_kind": "call",
                        }
                    )

            # 4. Spring Entrypoints (@GetMapping, @PostMapping, etc.)
            elif node.type == "method_declaration":
                name_node = node.child_by_field_name("name")
                m_name = _get_node_text(name_node, source_bytes) if name_node else ""
                m_line = node.start_point[0] + 1
                m_col = columns.col(node.start_point[0], node.start_point[1])
                m_fqname = f"{current_class}.{m_name}" if current_class else m_name
                _, ann_entries = _get_modifiers_and_annotations_with_lines(node, source_bytes)
                annotations = [ann for ann, _ in ann_entries]

                method_auth = [
                    (ann, f"{rel_path}:{ann_line}")
                    for ann, ann_line in ann_entries
                    if _is_auth_annotation(ann)
                ]
                method_guards = [
                    (ann, loc) for ann, loc in method_auth if _is_guard_annotation(ann)
                ]
                # A method-level annotation overrides the declaring class's guard of the same
                # family (Spring annotations by simple name, JSR-250 as one family), so
                # method @PermitAll clears inherited guards and guards nothing itself.
                overridden_guards = {_auth_override_key(ann) for ann, _ in method_auth}
                auth_entries = [
                    *(
                        (ann, loc)
                        for ann, loc in current_auth
                        if _auth_override_key(ann) not in overridden_guards
                    ),
                    *method_guards,
                ]
                auth_symbols = [ann for ann, _ in auth_entries]
                auth_status, auth_status_reason, auth_evidence = evaluate_method_auth(
                    auth_entries, method_sec_cfg
                )

                is_feign = bool(class_ctx.get("is_feign"))
                if is_feign:
                    has_mapping = any(
                        re.search(
                            r"@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\b",
                            ann,
                        )
                        for ann in annotations
                    )
                    if has_mapping and not is_test:
                        feign_sym = "org.springframework.cloud.openfeign.FeignClient"
                        if feign_sym not in seen_unresolved_imports:
                            seen_unresolved_imports.add(feign_sym)
                            unresolved_refs.append(
                                {
                                    "file_path": rel_path,
                                    "line": m_line,
                                    "raw_symbol": feign_sym,
                                    "language": "java",
                                    "ref_kind": "type",
                                }
                            )
                        references.append(
                            {
                                "symbol_fqname": f"{feign_sym}.request",
                                "file_path": rel_path,
                                "line": m_line,
                                "col": m_col,
                                "ref_kind": "call",
                                "ref_role": "method_call",
                            }
                        )
                    walk_stack.extend(
                        (child, child_class, child_base_paths, child_auth, child_ctx)
                        for child in reversed(node.children)
                    )
                    continue

                seen_method_routes: set[tuple[str, str]] = set()
                for ann in annotations:
                    spring_match = re.search(
                        r"@(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\b(?:\((.*)\))?",
                        ann,
                        flags=re.DOTALL,
                    )
                    if spring_match and not is_test:
                        ann_type = spring_match.group(1)
                        ann_args = spring_match.group(2) or ""

                        # Determine HTTP methods
                        method_map = {
                            "GetMapping": "GET",
                            "PostMapping": "POST",
                            "PutMapping": "PUT",
                            "DeleteMapping": "DELETE",
                            "PatchMapping": "PATCH",
                        }
                        if ann_type == "RequestMapping":
                            declared_methods = _annotation_methods(ann_args)
                            http_methods = (
                                list(dict.fromkeys(declared_methods))
                                if declared_methods
                                else ["ALL"]
                            )
                        else:
                            http_methods = [method_map[ann_type]]

                        # Extract route paths
                        route_paths = _annotation_paths(
                            ann_args,
                            string_consts=string_consts,
                            file_imports=const_imports,
                            wildcard_imports=wildcard_imports,
                            pkg_name=pkg_name,
                            current_class=current_class,
                        )
                        if not route_paths:
                            route_paths = [""]

                        for base_path in current_base_paths:
                            for route_path in route_paths:
                                full_route = _join_route(base_path, route_path)
                                for http_method in http_methods:
                                    route_key = (http_method, full_route)
                                    if route_key in seen_method_routes:
                                        continue
                                    seen_method_routes.add(route_key)
                                    ep_status, ep_reason, ep_evidence = (
                                        auth_status,
                                        auth_status_reason,
                                        auth_evidence,
                                    )
                                    if (
                                        ep_status != AUTH_STATUS_PROTECTED
                                        and spring_security_model is not None
                                    ):
                                        ch_status, ch_reason, ch_ev = evaluate_route_with_chains(
                                            spring_security_model, http_method, full_route
                                        )
                                        if (
                                            ch_status == AUTH_STATUS_PROTECTED
                                            or ep_reason != AUTH_REASON_UNRESOLVED_GUARD
                                        ):
                                            ep_status, ep_reason, ep_evidence = (
                                                ch_status,
                                                ch_reason,
                                                ch_ev,
                                            )
                                    entrypoints.append(
                                        {
                                            "kind": "http",
                                            "name": m_name,
                                            "method": http_method,
                                            "route_or_trigger": full_route,
                                            "file_path": rel_path,
                                            "line": m_line,
                                            "col": m_col,
                                            "symbol_fqname": m_fqname,
                                            "auth_symbols_json": json.dumps(auth_symbols),
                                            "auth_status": ep_status,
                                            "auth_status_reason": ep_reason,
                                            "auth_evidence": ep_evidence,
                                        }
                                    )

                if not is_test:
                    self._collect_non_spring_entrypoints(
                        node,
                        source_bytes,
                        annotations,
                        class_ctx,
                        auth_symbols,
                        (m_name, m_fqname, m_line, rel_path),
                        entrypoints,
                        m_col,
                        auth_entries=auth_entries,
                        method_security_config=method_sec_cfg,
                    )

            walk_stack.extend(
                (child, child_class, child_base_paths, child_auth, child_ctx)
                for child in reversed(node.children)
            )

        if not is_test and _has_webflux_server_import(root, source_bytes):
            _extract_webflux_routes(
                root,
                source_bytes,
                rel_path,
                pkg_name,
                const_imports=const_imports,
                wildcard_imports=wildcard_imports,
                string_consts=string_consts or {},
                columns=columns,
                entrypoints=entrypoints,
            )

        if not is_test and _has_vertx_web_import(root, source_bytes):
            _extract_vertx_routes(
                root,
                source_bytes,
                rel_path,
                pkg_name,
                file_imports=file_imports,
                const_imports=const_imports,
                wildcard_imports=wildcard_imports,
                known_fqnames=known_fqnames,
                known_prefixes=known_prefixes,
                known_names=known_names,
                string_consts=string_consts or {},
                columns=columns,
                entrypoints=entrypoints,
            )

        if facts is not None:
            facts.extend(
                extract_facts(
                    "java",
                    rel_path,
                    source_bytes,
                    root,
                    pkg_name,
                    imports=file_imports,
                    known_fqnames=known_fqnames,
                    known_names=known_names,
                )
            )
