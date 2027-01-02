from __future__ import annotations

import ast
import configparser
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import tomllib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from itertools import takewhile
from pathlib import Path
from typing import Any

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from arch_indexer.core.ast_roles import (
    PY_ANC_DECORATOR,
    PY_ANC_IMPORT,
    PY_ANC_TYPE,
    RefRole,
    classify_ast_node,
    collect_imported_packages,
)
from arch_indexer.core.auth_resolver import (
    LIBRARY_ASKS,
    LIBRARY_LOGINS,
    GuardRef,
    PythonReader,
    ResolvedTarget,
    resolve_guards,
)
from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_REASON_SETTING_DEPENDENT,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
)
from arch_indexer.core.config import (
    DEFAULT_CHUNK_FILES,
    DEFAULT_UNIT_TIMEOUT_SEC,
    get_cache_dir,
    get_node_heap_mb,
)
from arch_indexer.core.django_orm import OrmBinding, resolve_django_orm_rhs
from arch_indexer.core.django_views import class_logins_with_evidence
from arch_indexer.core.drf_permissions import DrfReader
from arch_indexer.core.drf_views import PATCHES, Cls, Given
from arch_indexer.core.fastapi_login import FastApiLogins
from arch_indexer.core.flask_hooks import HookReader
from arch_indexer.core.outer_decorators import OuterReader
from arch_indexer.core.python_middleware import MiddlewareReg, evaluate_middleware_reg
from arch_indexer.core.receiver_types import python_target_names, unwrap_python_type
from arch_indexer.core.source_scope import in_scope, is_test_path
from arch_indexer.core.toolchain import check_tool_status, get_repo_files
from arch_indexer.facts import extract_facts
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras, parse_with_error_line
from arch_indexer.plugins.base import (
    FallbackSignal,
    IndexingTier,
    IndexResult,
    IndexUnit,
    LanguagePlugin,
    build_name_table,
    ecosystem_for_language,
    module_with_parents,
    relations_from_inherits_facts,
)
from arch_indexer.plugins.py_value_types import (
    PyValueTypes,
    _bound_targets,
    _collect_import_bindings,
    _scope_bindings,
    py_api_signature_hash,
)


def _get_node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


_BUILTIN_BARE_DECORATORS = frozenset({"property", "staticmethod", "classmethod"})


def _dotted_decorator_name(node: Node, source_bytes: bytes) -> str | None:
    """Return dotted name for a bare ``identifier`` or ``attribute`` decorator, else None."""
    cur: Node | None = node
    while cur is not None and cur.type == "attribute":
        cur = cur.child_by_field_name("object")
    if cur is None or cur.type != "identifier":
        return None
    return re.sub(r"\s+", "", _get_node_text(node, source_bytes))


def _collect_module_scope_bindings(
    root: Node, source_bytes: bytes
) -> tuple[dict[str, int], set[str]]:
    """Count module-level defs/classes/assignments and collect assigned names."""
    def_counts: dict[str, int] = {}
    assigned_names: set[str] = set()
    stack: list[Node] = [root]
    while stack:
        cur = stack.pop()
        if cur.type in ("function_definition", "class_definition"):
            name_node = cur.child_by_field_name("name")
            if name_node is not None:
                nm = _get_node_text(name_node, source_bytes).strip()
                if nm:
                    def_counts[nm] = def_counts.get(nm, 0) + 1
            continue
        for target in _bound_targets(cur):
            if target.type == "identifier":
                nm = _get_node_text(target, source_bytes).strip()
                if nm:
                    assigned_names.add(nm)
                    def_counts[nm] = def_counts.get(nm, 0) + 1
        stack.extend(cur.children)
    return def_counts, assigned_names


@dataclass(slots=True, weakref_slot=True)
class _TreeIndex:
    """Per-parsed-file AST parent, enclosing-function, scope, and role-context maps."""

    parent_by_id: dict[int, Node | None]
    enclosing_func_by_id: dict[int, str | None]
    nearest_scope_by_id: dict[int, Node | None]
    anc_flags_by_id: dict[int, int]


def _build_tree_index(root: Node, source_bytes: bytes) -> _TreeIndex:
    """Walk ``root`` once iteratively to map node id -> parent, enclosing func, scope, and flags."""
    parent_by_id: dict[int, Node | None] = {}
    enclosing_func_by_id: dict[int, str | None] = {}
    nearest_scope_by_id: dict[int, Node | None] = {}
    anc_flags_by_id: dict[int, int] = {}
    stack: list[tuple[Node, Node | None, str | None, Node | None, int]] = [
        (root, None, None, None, 0)
    ]
    while stack:
        node, parent, func_name, scope_node, flags = stack.pop()
        nid = node.id
        parent_by_id[nid] = parent
        enclosing_func_by_id[nid] = func_name
        nearest_scope_by_id[nid] = scope_node
        anc_flags_by_id[nid] = flags
        children = node.named_children
        if not children:
            continue
        ntype = node.type
        if ntype == "function_definition":
            name_node = node.child_by_field_name("name")
            child_func = _get_node_text(name_node, source_bytes) if name_node is not None else None
            child_scope: Node | None = node
        elif ntype == "class_definition":
            child_func = func_name
            child_scope = node
        else:
            child_func = func_name
            child_scope = scope_node
        child_flags = flags
        if ntype in ("import_statement", "import_from_statement"):
            child_flags |= PY_ANC_IMPORT
        elif ntype == "decorator":
            child_flags |= PY_ANC_DECORATOR
        elif ntype == "type":
            child_flags |= PY_ANC_TYPE
        for child in children:
            stack.append((child, node, child_func, child_scope, child_flags))
    return _TreeIndex(
        parent_by_id=parent_by_id,
        enclosing_func_by_id=enclosing_func_by_id,
        nearest_scope_by_id=nearest_scope_by_id,
        anc_flags_by_id=anc_flags_by_id,
    )


def _python_ref_role(
    node: Node,
    source_bytes: bytes,
    imported_pkgs: frozenset[str] = frozenset(),
    tree_index: _TreeIndex | None = None,
) -> str:
    target = node.child_by_field_name("function") if node.type == "call" else node
    if target is None:
        target = node
    if target.type == "attribute":
        target = target.child_by_field_name("attribute") or target
    if tree_index is not None:
        return classify_ast_node(
            target,
            "python",
            source_bytes,
            imported_pkgs,
            parent_by_id=tree_index.parent_by_id,
            anc_flags_by_id=tree_index.anc_flags_by_id,
        ).value
    return classify_ast_node(target, "python", source_bytes, imported_pkgs).value


PROJECT_MARKERS = ("pyproject.toml", "setup.py", "setup.cfg")

# Known framework factories (fully qualified, after import resolution) and the kind of
# receiver object they create. A decorator receiver must resolve to one of these.
FRAMEWORK_FACTORIES = {
    "fastapi.FastAPI": "fastapi",
    "fastapi.applications.FastAPI": "fastapi",
    "fastapi.APIRouter": "fastapi",
    "fastapi.routing.APIRouter": "fastapi",
    "flask.Flask": "flask",
    "flask.app.Flask": "flask",
    "flask.Blueprint": "flask",
    "flask.blueprints.Blueprint": "flask",
    "flask_restx.Api": "flask_restx_api",
    "flask_restx.api.Api": "flask_restx_api",
    "flask_restx.Namespace": "flask_restx_ns",
    "flask_restx.namespace.Namespace": "flask_restx_ns",
    "flask_restplus.Api": "flask_restx_api",
    "flask_restplus.api.Api": "flask_restx_api",
    "flask_restplus.Namespace": "flask_restx_ns",
    "flask_restplus.namespace.Namespace": "flask_restx_ns",
    "click.Group": "click",
    "click.core.Group": "click",
    "typer.Typer": "typer",
    "typer.main.Typer": "typer",
    "starlette.applications.Starlette": "starlette",
    "starlette.Starlette": "starlette",
    "ninja.NinjaAPI": "ninja",
    "ninja.Router": "ninja",
    "aiohttp.web.Application": "aiohttp_app",
    "aiohttp.web_app.Application": "aiohttp_app",
    "aiohttp.web.RouteTableDef": "aiohttp_routes",
    "aiohttp.web_routedef.RouteTableDef": "aiohttp_routes",
    "rest_framework.routers.DefaultRouter": "drf_router",
    "rest_framework.routers.SimpleRouter": "drf_router",
}
# The ``click`` module itself is a valid receiver for ``@click.command()``/``@click.group()``.
CLICK_MODULE = "click_module"

HTTP_VERB_ATTRS = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})
RECEIVER_ROUTE_ATTRS = {
    "fastapi": HTTP_VERB_ATTRS | {"route", "api_route"},
    "starlette": frozenset({"route"}),
    "flask": HTTP_VERB_ATTRS | {"route"},
    "flask_restx_api": frozenset({"route"}),
    "flask_restx_ns": frozenset({"route"}),
    "ninja": HTTP_VERB_ATTRS | {"api_route"},
    "aiohttp_routes": HTTP_VERB_ATTRS | {"route", "view"},
}
RECEIVER_CLI_ATTRS = {
    CLICK_MODULE: frozenset({"command", "group"}),
    "click": frozenset({"command", "group"}),
    "typer": frozenset({"command"}),
}
ASGI_LIFECYCLE_KINDS = frozenset({"fastapi", "starlette"})
LIFECYCLE_EVENTS = frozenset({"startup", "shutdown"})
ROUTE_LIKE_ATTRS = HTTP_VERB_ATTRS | {"route", "api_route", "view", "command", "group", "on_event"}
ROUTER_MOUNT_ATTRS = frozenset(
    {
        "include_router",
        "register_blueprint",
        "add_namespace",
        "add_router",
        "add_routes",
        "add_subapp",
    }
)
_SERVICE_HOOK_MAP: dict[str, tuple[str, ...]] = {
    "create": ("to_model_on_create",),
    "create_many": ("to_model_on_create",),
    "update": ("to_model_on_update",),
    "update_many": ("to_model_on_update",),
    "upsert": ("to_model_on_upsert",),
    "upsert_many": ("to_model_on_upsert",),
}


def _is_repository_service_class(class_fq: str, resolver: _Resolver) -> bool:
    """Return True when ``class_fq`` inherits from an advanced_alchemy RepositoryService."""
    visited: set[str] = set()
    queue = [class_fq]
    for _ in range(6):
        if not queue:
            break
        next_q: list[str] = []
        for cur in queue:
            if cur in visited:
                continue
            visited.add(cur)
            leaf = cur.rsplit(".", 1)[-1]
            if leaf.endswith(("RepositoryService", "RepositoryReadService")):
                return True
            next_q.extend(b for b in resolver.class_bases(cur) if b not in visited)
        queue = next_q
    return False


_FLASK_RESTX_RESOURCE_TARGETS = frozenset(
    {
        "flask_restx.Resource",
        "flask_restx.resource.Resource",
        "flask_restplus.Resource",
        "flask_restplus.resource.Resource",
    }
)

DEPENDENCY_MARKERS = frozenset({"Depends", "Security"})
# Code that may leave out the dependency inside it.
_MAYBE = frozenset(
    {
        "conditional_expression",
        "boolean_operator",
        "lambda",
        "list_comprehension",
        "generator_expression",
        "set_comprehension",
        "dictionary_comprehension",
    }
)
MAX_RESOLVE_DEPTH = 8


_SKIP_SCAN_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "dist",
        "build",
    }
)
_IMPORT_TOP_RE = re.compile(r"^\s*(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)


def _norm_src_root(raw: Any) -> tuple[str, ...] | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().replace("\\", "/").strip("/")
    if not cleaned or cleaned == ".":
        return ()
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        return None
    return tuple(parts)


def _add_root(roots: list[tuple[str, ...]], raw: Any) -> None:
    norm = _norm_src_root(raw)
    if norm is not None and norm not in roots:
        roots.append(norm)


def _extract_hatch_roots(roots: list[tuple[str, ...]], section: dict[str, Any]) -> None:
    sources = section.get("sources")
    if isinstance(sources, list):
        for item in sources:
            _add_root(roots, item)
    elif isinstance(sources, dict):
        for src_key, dst_val in sources.items():
            src_parts = _norm_src_root(src_key)
            dst_parts = _norm_src_root(dst_val) if isinstance(dst_val, str) else None
            if src_parts is None:
                continue
            if dst_parts == ():
                if src_parts not in roots:
                    roots.append(src_parts)
            elif (
                dst_parts
                and len(src_parts) >= len(dst_parts)
                and src_parts[-len(dst_parts) :] == dst_parts
            ):
                prefix = src_parts[: len(src_parts) - len(dst_parts)]
                if prefix not in roots:
                    roots.append(prefix)
    packages = section.get("packages")
    if isinstance(packages, list):
        for pkg in packages:
            pkg_parts = _norm_src_root(pkg)
            if pkg_parts is not None:
                parent = pkg_parts[:-1]
                if parent not in roots:
                    roots.append(parent)


def _manifest_source_roots(project_dir: Path) -> list[tuple[str, ...]] | None:
    """Parse Python manifest files in ``project_dir`` for declared source roots."""
    roots: list[tuple[str, ...]] = []
    declared = False

    pyproject = project_dir / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8", errors="replace"))
        except (OSError, tomllib.TOMLDecodeError):
            data = {}
        tool = data.get("tool") if isinstance(data, dict) else None
        if isinstance(tool, dict):
            uv_bb = (
                tool.get("uv", {}).get("build-backend")
                if isinstance(tool.get("uv"), dict)
                else None
            )
            if isinstance(uv_bb, dict) and "module-root" in uv_bb:
                declared = True
                _add_root(roots, uv_bb.get("module-root"))

            st = tool.get("setuptools")
            if isinstance(st, dict):
                pkg_dir = st.get("package-dir")
                if isinstance(pkg_dir, dict):
                    declared = True
                    for k, v in pkg_dir.items():
                        if k == "":
                            _add_root(roots, v)
                        elif isinstance(v, str):
                            vp = _norm_src_root(v)
                            kp = tuple(k.strip().split("."))
                            if vp and len(vp) >= len(kp) and vp[-len(kp) :] == kp:
                                prefix = vp[: len(vp) - len(kp)]
                                if prefix not in roots:
                                    roots.append(prefix)
                find_where = (
                    st.get("packages", {}).get("find", {}).get("where")
                    if isinstance(st.get("packages"), dict)
                    and isinstance(st.get("packages", {}).get("find"), dict)
                    else None
                )
                if isinstance(find_where, str):
                    declared = True
                    _add_root(roots, find_where)
                elif isinstance(find_where, list):
                    declared = True
                    for w in find_where:
                        _add_root(roots, w)

            poetry = tool.get("poetry")
            if isinstance(poetry, dict) and isinstance(poetry.get("packages"), list):
                for entry in poetry["packages"]:
                    if isinstance(entry, dict) and "from" in entry:
                        declared = True
                        _add_root(roots, entry.get("from"))

            hatch_build = (
                tool.get("hatch", {}).get("build") if isinstance(tool.get("hatch"), dict) else None
            )
            if isinstance(hatch_build, dict):
                if "sources" in hatch_build or "packages" in hatch_build:
                    declared = True
                    _extract_hatch_roots(roots, hatch_build)
                targets = hatch_build.get("targets")
                if isinstance(targets, dict):
                    for target_cfg in targets.values():
                        if isinstance(target_cfg, dict) and (
                            "sources" in target_cfg or "packages" in target_cfg
                        ):
                            declared = True
                            _extract_hatch_roots(roots, target_cfg)

            ruff = tool.get("ruff")
            if isinstance(ruff, dict) and isinstance(ruff.get("src"), list):
                declared = True
                for s in ruff["src"]:
                    _add_root(roots, s)

            pyright = tool.get("pyright")
            if isinstance(pyright, dict):
                if isinstance(pyright.get("extraPaths"), list):
                    declared = True
                    for p in pyright["extraPaths"]:
                        _add_root(roots, p)
                if isinstance(pyright.get("executionEnvironments"), list):
                    for env_cfg in pyright["executionEnvironments"]:
                        if isinstance(env_cfg, dict) and isinstance(
                            env_cfg.get("extraPaths"), list
                        ):
                            declared = True
                            for p in env_cfg["extraPaths"]:
                                _add_root(roots, p)

    for ruff_name in ("ruff.toml", ".ruff.toml"):
        ruff_file = project_dir / ruff_name
        if ruff_file.is_file():
            try:
                rdata = tomllib.loads(ruff_file.read_text(encoding="utf-8", errors="replace"))
            except (OSError, tomllib.TOMLDecodeError):
                rdata = {}
            if isinstance(rdata, dict) and isinstance(rdata.get("src"), list):
                declared = True
                for s in rdata["src"]:
                    _add_root(roots, s)

    pyright_json = project_dir / "pyrightconfig.json"
    if pyright_json.is_file():
        try:
            pdata = json.loads(pyright_json.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            pdata = {}
        if isinstance(pdata, dict):
            if isinstance(pdata.get("extraPaths"), list):
                declared = True
                for p in pdata["extraPaths"]:
                    _add_root(roots, p)
            if isinstance(pdata.get("executionEnvironments"), list):
                for env_cfg in pdata["executionEnvironments"]:
                    if isinstance(env_cfg, dict) and isinstance(env_cfg.get("extraPaths"), list):
                        declared = True
                        for p in env_cfg["extraPaths"]:
                            _add_root(roots, p)

    setup_cfg = project_dir / "setup.cfg"
    if setup_cfg.is_file():
        cp = configparser.ConfigParser()
        with contextlib.suppress(OSError, configparser.Error):
            cp.read(setup_cfg, encoding="utf-8")
        if cp.has_option("options", "package_dir"):
            declared = True
            for line in cp.get("options", "package_dir").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    if not k.strip():
                        _add_root(roots, v)
        if cp.has_option("options.packages.find", "where"):
            declared = True
            for item in re.split(r"[\s,]+", cp.get("options.packages.find", "where")):
                if item:
                    _add_root(roots, item)

    if not declared:
        setup_py = project_dir / "setup.py"
        if setup_py.is_file():
            try:
                text = setup_py.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            m = re.search(r'package_dir\s*=\s*\{\s*["\']["\']\s*:\s*["\']([^"\']+)["\']', text)
            if m:
                declared = True
                _add_root(roots, m.group(1))

    return roots if declared else None


def _has_project_marker(directory: Path) -> bool:
    try:
        return any((directory / marker).is_file() for marker in PROJECT_MARKERS)
    except OSError:
        return True


def _fallback_source_roots(project_dir: Path) -> list[tuple[str, ...]]:
    """Infer source roots from the shallowest directory whose child package is imported."""
    pkg_parents: list[tuple[tuple[str, ...], str]] = []
    imported_tops: set[str] = set()
    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in _SKIP_SCAN_DIRS and not _has_project_marker(Path(root) / d)
        ]
        rel_dir = Path(root).relative_to(project_dir)
        dir_parts = () if rel_dir == Path(".") else rel_dir.parts
        for fname in files:
            if not fname.endswith(".py"):
                continue
            if fname == "__init__.py" and dir_parts:
                pkg_parents.append((dir_parts[:-1], dir_parts[-1]))
            try:
                text = (Path(root) / fname).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in _IMPORT_TOP_RE.finditer(text):
                imported_tops.add(m.group(1))

    matched = [
        (d, pkg) for d, pkg in pkg_parents if pkg in imported_tops and pkg not in {"tests", "test"}
    ]
    if not matched:
        matched = [(d, pkg) for d, pkg in pkg_parents if pkg in imported_tops]
    if not matched:
        return []
    min_depth = min(len(d) for d, _ in matched)
    return sorted({d for d, _ in matched if len(d) == min_depth})


def _project_source_roots(
    repo_root: Path,
    root_parts: list[str],
    cache: dict[tuple[str, ...], Any] | None = None,
) -> list[tuple[str, ...]]:
    cache_key = ("__src_roots__", str(repo_root), *root_parts)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    project_dir = repo_root.joinpath(*root_parts) if root_parts else repo_root
    roots = _manifest_source_roots(project_dir)
    if roots is None:
        roots = _fallback_source_roots(project_dir)
    if ("src",) not in roots:
        roots = [*roots, ("src",)]
    if cache is not None:
        cache[cache_key] = roots
    return roots


def _source_root_parts(
    repo_root: Path, rel_path: str, cache: dict[tuple[str, ...], Any] | None = None
) -> list[str]:
    """Find the nearest Python project root for a repository-relative file."""
    parts = [part for part in Path(rel_path).parts if part]
    for i in range(len(parts) - 1, -1, -1):
        dir_parts = tuple(parts[:i])
        cache_key = (str(repo_root), *dir_parts)
        is_root = cache.get(cache_key) if cache is not None else None
        if is_root is None:
            dir_path = repo_root.joinpath(*dir_parts) if dir_parts else repo_root
            is_root = any((dir_path / marker).is_file() for marker in PROJECT_MARKERS)
            if cache is not None:
                cache[cache_key] = is_root
        if is_root:
            return list(dir_parts)
    return []


def _has_top_level_module(
    base: Path, top: str, cache: dict[tuple[str, ...], Any] | None = None
) -> bool:
    """Return True if ``base`` has ``top.py`` or a ``top`` directory holding any ``.py`` file."""
    if (base / f"{top}.py").is_file():
        return True
    cache_key = ("__top_module__", str(base), top)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    module_dir = base / top
    found = module_dir.is_dir() and any(path.is_file() for path in module_dir.rglob("*.py"))
    if cache is not None:
        cache[cache_key] = found
    return found


def _module_info(
    repo_root: Path, rel_path: str, cache: dict[tuple[str, ...], Any] | None = None
) -> tuple[str, str, bool, str]:
    """Derive a file's module identity.

    Returns ``(stored_module, importable_module, is_package, project_root)``.
    ``importable_module`` is the name other code uses to import the file, relative
    to the nearest Python project root (and its configured or inferred source root).
    ``stored_module`` prefixes it with the project root path so modules in sibling
    projects keep unique fqnames.
    """
    mod_path = rel_path[:-3] if rel_path.endswith(".py") else rel_path
    parts = [part for part in mod_path.split("/") if part]
    is_package = bool(parts) and parts[-1] == "__init__"
    if is_package:
        parts = parts[:-1]
    root_parts = _source_root_parts(repo_root, rel_path, cache)
    if root_parts and parts[: len(root_parts)] == root_parts:
        parts = parts[len(root_parts) :]
    src_roots = _project_source_roots(repo_root, root_parts, cache)
    matched_sr = max(
        (sr for sr in src_roots if len(parts) > len(sr) and tuple(parts[: len(sr)]) == sr),
        key=len,
        default=(),
    )
    stored_parts = parts
    if matched_sr:
        parts = parts[len(matched_sr) :]
        project_dir = repo_root.joinpath(*root_parts)
        if not any(
            _has_top_level_module(project_dir.joinpath(*sr), parts[0], cache)
            for sr in ((), *src_roots)
            if sr != matched_sr
        ):
            stored_parts = parts
    importable = ".".join(parts)
    stored = ".".join([*root_parts, *stored_parts])
    return stored, importable, is_package, "/".join(root_parts)


class _ImportMap:
    """Map importable Python module names to stored (path-unique) module names."""

    def __init__(self) -> None:
        self.by_project: dict[str, dict[str, list[tuple[str, tuple[str, ...]]]]] = {}
        self.unique: dict[str, str] = {}
        self.src_root_by_path: dict[str, tuple[str, ...]] = {}
        self.extra_pythonpaths: dict[str, list[tuple[str, ...]]] = {}

    @classmethod
    def build(
        cls,
        repo_root: Path,
        file_records: list[dict[str, Any]],
        cache: dict[tuple[str, ...], bool],
    ) -> _ImportMap:
        result = cls()
        candidates: dict[str, set[str]] = {}
        for record in file_records:
            stored, importable, _, project = _module_info(repo_root, record["path"], cache)
            if not importable:
                continue
            project_map = result.by_project.setdefault(project, {})
            imp_parts = importable.split(".")
            stored_parts = stored.split(".")
            offset = len(stored_parts) - len(imp_parts)
            path_parts = [p for p in record["path"].removesuffix(".py").split("/") if p]
            if path_parts and path_parts[-1] == "__init__":
                path_parts = path_parts[:-1]
            root_len = len(project.split("/")) if project else 0
            src_root = tuple(path_parts[root_len : len(path_parts) - len(imp_parts)])
            result.src_root_by_path[record["path"]] = src_root
            if project not in result.extra_pythonpaths:
                extra_paths: list[tuple[str, ...]] = []
                proj_dir = repo_root / project if project else repo_root
                pyproject = proj_dir / "pyproject.toml"
                if pyproject.is_file():
                    try:
                        pdata = tomllib.loads(
                            pyproject.read_text(encoding="utf-8", errors="replace")
                        )
                    except (OSError, tomllib.TOMLDecodeError):
                        pdata = {}
                    tool = pdata.get("tool") if isinstance(pdata, dict) else None
                    if isinstance(tool, dict):
                        pytest_ini = (
                            tool.get("pytest", {}).get("ini_options")
                            if isinstance(tool.get("pytest"), dict)
                            else None
                        )
                        raw_pp = (
                            pytest_ini.get("pythonpath") if isinstance(pytest_ini, dict) else None
                        )
                        if isinstance(raw_pp, str):
                            raw_pp = [raw_pp]
                        if isinstance(raw_pp, list):
                            for entry in raw_pp:
                                norm = _norm_src_root(entry)
                                if norm and norm not in extra_paths:
                                    extra_paths.append(norm)
                result.extra_pythonpaths[project] = extra_paths
            for i in range(1, len(imp_parts) + 1):
                name = ".".join(imp_parts[:i])
                target = ".".join(stored_parts[: offset + i])
                targets = project_map.setdefault(name, [])
                if all(t != target for t, _ in targets):
                    targets.append((target, src_root))
                    targets.sort()
                candidates.setdefault(name, set()).add(target)
        result.unique = {name: next(iter(t)) for name, t in candidates.items() if len(t) == 1}
        return result

    def translate(self, dotted: str, project: str, importer_path: str = "") -> str:
        """Rewrite an importable dotted name to its stored fqname.

        The importing file's own project wins; otherwise a module name that only
        one project provides is used. When several of the project's modules share
        the importable name, the one under the importing file's own source root
        wins, then the one sharing the longest path prefix with ``importer_path``,
        then the shallowest source root. Unknown names are returned unchanged.
        """
        if not dotted:
            return dotted
        parts = dotted.split(".")
        own = self.by_project.get(project, {})
        importer_parts = importer_path.removesuffix(".py").split("/") if importer_path else []
        importer_root = self.src_root_by_path.get(importer_path)
        for i in range(len(parts), 0, -1):
            targets = own.get(".".join(parts[:i]))
            if targets:
                return ".".join(
                    [_pick_import_target(targets, importer_root, importer_parts), *parts[i:]]
                )
        for rel_dir in self.extra_pythonpaths.get(project, ()):
            for i in range(len(parts), 0, -1):
                targets = own.get(".".join([*rel_dir, *parts[:i]]))
                if targets:
                    return ".".join(
                        [_pick_import_target(targets, importer_root, importer_parts), *parts[i:]]
                    )
        for i in range(len(parts), 0, -1):
            target = self.unique.get(".".join(parts[:i]))
            if target is not None:
                return ".".join([target, *parts[i:]])
        return dotted


def _pick_import_target(
    targets: list[tuple[str, tuple[str, ...]]],
    importer_root: tuple[str, ...] | None,
    importer_parts: list[str],
) -> str:
    """Pick the best matching target module using source-root and prefix tie-breakers."""
    target, _ = max(
        targets,
        key=lambda t: (
            t[1] == importer_root,
            _common_prefix_len(t[0].split("."), importer_parts),
            -len(t[1]),
        ),
    )
    return target


def _common_prefix_len(a: list[str], b: list[str]) -> int:
    n = 0
    for x, y in zip(a, b, strict=False):
        if x != y:
            break
        n += 1
    return n


def _resolve_relative_module(
    module_name: str, is_package: bool, level: int, relative_module: str
) -> str:
    """Resolve a relative import against the importing file's package."""
    package_parts = module_name.split(".") if is_package else module_name.split(".")[:-1]
    drop = level - 1
    if drop > 0:
        package_parts = package_parts[:-drop] if drop <= len(package_parts) else []
    prefix = ".".join(package_parts)
    if prefix and relative_module:
        return f"{prefix}.{relative_module}"
    return prefix or relative_module


def _get_decorators(node: Node, source_bytes: bytes) -> list[str]:
    """Collect decorators on a definition."""
    decorators = []
    parent = node.parent
    if parent and parent.type == "decorated_definition":
        for child in parent.children:
            if child.type == "decorator":
                decorators.append(_get_node_text(child, source_bytes).strip())
    return decorators


def _split_decorator(dec: Node, source_bytes: bytes) -> tuple[str, str, Node | None] | None:
    """Split ``@recv.attr(...)``/``@recv.attr`` into ``(receiver, attr, call_node)``."""
    expr = next((c for c in dec.named_children if c.type != "comment"), None)
    call_node = None
    if expr is not None and expr.type == "call":
        call_node = expr
        expr = expr.child_by_field_name("function")
    if expr is None or expr.type != "attribute":
        return None
    obj = expr.child_by_field_name("object")
    attr = expr.child_by_field_name("attribute")
    if obj is None or attr is None:
        return None
    receiver = re.sub(r"\s+", "", _get_node_text(obj, source_bytes))
    if not re.fullmatch(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)*", receiver):
        return None
    return receiver, _get_node_text(attr, source_bytes), call_node


def _first_argument(call: Node, source_bytes: bytes, keyword: str) -> Node | None:
    """Return a call's first positional argument, or the named keyword argument."""
    args = call.child_by_field_name("arguments")
    if args is None:
        return None
    for arg in args.named_children:
        if arg.type == "keyword_argument":
            name = arg.child_by_field_name("name")
            if name is not None and _get_node_text(name, source_bytes) == keyword:
                return arg.child_by_field_name("value")
        elif arg.type != "comment":
            return arg
    return None


def _has_node_type(node: Node, node_type: str) -> bool:
    stack = [node]
    while stack:
        curr = stack.pop()
        if curr.type == node_type:
            return True
        stack.extend(curr.children)
    return False


def _resolve_fstring_module_constants(
    node: Node | None, source_bytes: bytes, facts: _ModuleFacts
) -> str | None:
    """Resolve an f-string only when every interpolation is a module-level string constant."""
    if node is None:
        return None
    lit = _extract_string_literal(node, source_bytes)
    if lit is not None:
        return lit
    if node.type == "concatenated_string":
        parts: list[str] = []
        for child in node.named_children:
            if child.type == "comment":
                continue
            part = _resolve_fstring_module_constants(child, source_bytes, facts)
            if part is None:
                return None
            parts.append(part)
        return "".join(parts) if parts else None
    if node.type != "string":
        return None
    parts = []
    raw = False
    for child in node.children:
        if child.type == "string_start":
            prefix = _get_node_text(child, source_bytes).lower()
            if "b" in prefix:
                return None
            raw = "r" in prefix
        elif child.type == "string_content":
            content = _string_content_value(child, source_bytes, raw)
            if content is None:
                return None
            parts.append(content)
        elif child.type == "interpolation":
            if any(c.type in ("format_specifier", "type_conversion") for c in child.children):
                return None
            expr = child.child_by_field_name("expression")
            if expr is None or expr.type != "identifier":
                return None
            name = _get_node_text(expr, source_bytes)
            if name in facts.rebound:
                return None
            val = facts.string_constants.get(name)
            if val is None:
                return None
            parts.append(val)
    return "".join(parts)


def _parse_drf_router_routes(
    routes_node: Node, source_bytes: bytes
) -> tuple[list[tuple[str, dict[str, str]]], list[tuple[str, bool]]] | None:
    """Parse literal ``routes = [Route(...), DynamicRoute(...)]`` on a DRF router subclass."""
    if routes_node.type not in ("list", "tuple"):
        return None
    static_routes: list[tuple[str, dict[str, str]]] = []
    dynamic_routes: list[tuple[str, bool]] = []
    for elem in routes_node.named_children:
        if elem.type == "comment":
            continue
        if elem.type != "call":
            return None
        fn_node = elem.child_by_field_name("function")
        if fn_node is None:
            return None
        fn_short = _get_node_text(fn_node, source_bytes).rsplit(".", 1)[-1]
        url_tpl = _get_call_kwarg_string(elem, source_bytes, ("url",))
        if url_tpl is None:
            url_tpl = _extract_string_literal(_nth_positional_arg(elem, 0), source_bytes)
        if url_tpl is None:
            return None
        if fn_short == "Route":
            map_node = _get_call_kwarg(elem, source_bytes, ("mapping",)) or _nth_positional_arg(
                elem, 1
            )
            if map_node is None or map_node.type != "dictionary":
                return None
            mapping: dict[str, str] = {}
            for pair in map_node.named_children:
                if pair.type != "pair":
                    continue
                k = _extract_string_literal(pair.child_by_field_name("key"), source_bytes)
                v = _extract_string_literal(pair.child_by_field_name("value"), source_bytes)
                if k and v:
                    mapping[k.strip().upper()] = v.strip()
            if not mapping:
                return None
            static_routes.append((url_tpl, mapping))
        elif fn_short == "DynamicRoute":
            det_node = _get_call_kwarg(elem, source_bytes, ("detail",))
            if det_node is None:
                det_node = _nth_positional_arg(elem, 2)
            is_det = (
                det_node is not None and _get_node_text(det_node, source_bytes).strip() == "True"
            )
            dynamic_routes.append((url_tpl, is_det))
        else:
            return None
    return (static_routes, dynamic_routes) if (static_routes or dynamic_routes) else None


def _record_django_url_link(
    facts: _ModuleFacts, var_name: str, right: Node, source_bytes: bytes
) -> None:
    """Link ``var_name`` to a router/api ``.urls`` attribute (direct or aliased)."""
    r_unwrapped = right
    if r_unwrapped.type == "subscript":
        r_unwrapped = r_unwrapped.child_by_field_name("value") or r_unwrapped
    if r_unwrapped.type == "attribute":
        r_obj = r_unwrapped.child_by_field_name("object")
        r_attr = r_unwrapped.child_by_field_name("attribute")
        if (
            r_obj is not None
            and r_obj.type == "identifier"
            and r_attr is not None
            and _get_node_text(r_attr, source_bytes) == "urls"
        ):
            facts.ninja_url_links.append((var_name, _get_node_text(r_obj, source_bytes)))
    elif r_unwrapped.type == "identifier":
        r_name = _get_node_text(r_unwrapped, source_bytes)
        for prev_var, prev_api in facts.ninja_url_links:
            if prev_var == r_name:
                facts.ninja_url_links.append((var_name, prev_api))
                break


def _expand_drf_route_url(url_tpl: str, clean_reg: str, url_path: str | None = None) -> str:
    """Substitute DRF router URL template placeholders and normalize to a route path."""
    path = _normalize_django_route(url_tpl, is_regex=True)
    path = path.replace("{trailing_slash}", "/").replace("{lookup}", "{pk}")
    path = path.replace("{prefix}", clean_reg)
    if url_path is not None:
        path = path.replace("{url_path}", url_path)
    return _join_route_paths(re.sub(r"/{2,}", "/", path))


def _extract_string_literal(node: Node | None, source_bytes: bytes) -> str | None:
    """Return the string value of a non-interpolated string literal AST node."""
    if node is None or node.type not in ("string", "concatenated_string"):
        return None
    if _has_node_type(node, "interpolation"):
        return None
    try:
        value = ast.literal_eval(f"({_get_node_text(node, source_bytes)})")
    except (SyntaxError, ValueError):
        return None
    return value if isinstance(value, str) else None


def _string_content_value(node: Node, source_bytes: bytes, raw: bool) -> str | None:
    """Return the literal text of an f-string ``string_content`` node with escapes applied."""
    parts: list[str] = []
    pos = node.start_byte
    for child in node.children:
        parts.append(source_bytes[pos : child.start_byte].decode("utf-8", errors="replace"))
        text = _get_node_text(child, source_bytes)
        if child.type == "escape_interpolation":
            parts.append(text[0])
        elif child.type == "escape_sequence" and not raw:
            try:
                parts.append(ast.literal_eval(f'"{text}"'))
            except (SyntaxError, ValueError):
                return None
        else:
            parts.append(text)
        pos = child.end_byte
    parts.append(source_bytes[pos : node.end_byte].decode("utf-8", errors="replace"))
    return "".join(parts)


def _get_call_kwarg(
    call_node: Node, source_bytes: bytes, kwarg_names: tuple[str, ...]
) -> Node | None:
    """Return the value node of the first matching keyword argument in a call."""
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return None
    for child in args.named_children:
        if child.type == "keyword_argument":
            name_node = child.child_by_field_name("name")
            if name_node and _get_node_text(name_node, source_bytes) in kwarg_names:
                return child.child_by_field_name("value")
    return None


def _get_call_kwarg_string(
    call_node: Node, source_bytes: bytes, kwarg_names: tuple[str, ...]
) -> str | None:
    """Return the literal string value of a named keyword argument in a call."""
    return _extract_string_literal(
        _get_call_kwarg(call_node, source_bytes, kwarg_names), source_bytes
    )


def _nth_positional_arg(call_node: Node, index: int) -> Node | None:
    """Return the ``index``-th (0-based) positional argument AST node of a call, if any."""
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return None
    pos = 0
    for child in args.named_children:
        if child.type in ("keyword_argument", "dictionary_splat", "list_splat", "comment"):
            continue
        if pos == index:
            return child
        pos += 1
    return None


def _first_positional_string_arg(call_node: Node, source_bytes: bytes) -> str | None:
    """Return the first positional string literal argument of a call, if any."""
    return _extract_string_literal(_nth_positional_arg(call_node, 0), source_bytes)


def _extract_pyproject_scripts(
    repo_root: Path,
    file_records: list[dict[str, Any]],
    symbol_records: list[dict[str, Any]],
    *,
    include_tests: bool,
) -> list[dict[str, Any]]:
    """Extract ``[project.scripts]`` and ``[tool.poetry.scripts]`` CLI entrypoints."""
    if not any(in_scope(f["path"], include_tests) for f in file_records if f.get("path")):
        return []

    root_pyproject = repo_root / "pyproject.toml"
    if not root_pyproject.is_file():
        return []

    sym_by_fq = {s["fqname"]: s for s in symbol_records if s.get("fqname")}
    mod_to_file = {
        f["module"]: f["path"] for f in file_records if f.get("module") and f.get("path")
    }
    results: list[dict[str, Any]] = []
    seen_scripts: set[tuple[str, str]] = set()

    try:
        data = tomllib.loads(root_pyproject.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return results

    script_tables: list[dict[str, Any]] = []
    proj_scripts = data.get("project", {}).get("scripts")
    if isinstance(proj_scripts, dict):
        script_tables.append(proj_scripts)
    poetry_scripts = data.get("tool", {}).get("poetry", {}).get("scripts")
    if isinstance(poetry_scripts, dict):
        script_tables.append(poetry_scripts)

    for table in script_tables:
        for script_name, target_spec in sorted(table.items()):
            if not isinstance(script_name, str) or not isinstance(target_spec, str):
                continue
            spec = target_spec.strip()
            if not spec:
                continue
            if ":" in spec:
                mod_part, _, attr_part = spec.partition(":")
                mod_part = mod_part.strip()
                attr_part = attr_part.strip()
                target_fq = f"{mod_part}.{attr_part}" if mod_part and attr_part else mod_part
            else:
                mod_part = spec
                target_fq = spec

            key = (script_name, target_fq)
            if key in seen_scripts:
                continue
            seen_scripts.add(key)

            sym = sym_by_fq.get(target_fq)
            if sym is not None:
                file_path = sym["file_path"]
                line = int(sym["start_line"])
            elif mod_part in mod_to_file:
                file_path = mod_to_file[mod_part]
                line = 1
            else:
                continue

            if not in_scope(file_path, include_tests):
                continue

            results.append(
                {
                    "kind": "cli",
                    "name": script_name,
                    "method": None,
                    "route_or_trigger": script_name,
                    "file_path": file_path,
                    "line": line,
                    "symbol_fqname": target_fq,
                    "auth_symbols_json": "[]",
                }
            )
    return results


def _join_route_paths(*parts: str | None) -> str:
    """Combine route prefix parts and route path into a normalized route path."""
    cleaned = [p for p in parts if p is not None and p != ""]
    if not cleaned:
        return "/"
    path = ""
    for p in cleaned:
        if not path:
            path = p if p.startswith("/") else f"/{p}"
        else:
            if path.endswith("/") and p.startswith("/"):
                path = path[:-1] + p
            elif not path.endswith("/") and not p.startswith("/"):
                path = f"{path}/{p}"
            else:
                path = f"{path}{p}"
    return path if path.startswith("/") else f"/{path}"


_DJANGO_PATH_TARGETS = frozenset({"django.urls.path", "django.urls.conf.path"})
_DJANGO_RE_PATH_TARGETS = frozenset(
    {"django.urls.re_path", "django.urls.conf.re_path", "django.conf.urls.url"}
)
_DJANGO_INCLUDE_TARGETS = frozenset(
    {"django.urls.include", "django.urls.conf.include", "django.conf.urls.include"}
)
_DJANGO_URL_RESOLVER_TARGETS = frozenset(
    {"django.urls.resolvers.URLResolver", "django.urls.URLResolver"}
)
_DJANGO_CBV_DEFAULT_VERBS: dict[str, tuple[str, ...]] = {
    "TemplateView": ("GET",),
    "RedirectView": ("GET",),
    "ListView": ("GET",),
    "DetailView": ("GET",),
    "FormView": ("GET", "POST"),
    "CreateView": ("GET", "POST"),
    "UpdateView": ("GET", "POST"),
    "DeleteView": ("POST", "DELETE"),
    "ListAPIView": ("GET",),
    "CreateAPIView": ("POST",),
    "RetrieveAPIView": ("GET",),
    "UpdateAPIView": ("PUT", "PATCH"),
    "DestroyAPIView": ("DELETE",),
    "ListCreateAPIView": ("GET", "POST"),
    "RetrieveUpdateAPIView": ("GET", "PUT", "PATCH"),
    "RetrieveDestroyAPIView": ("GET", "DELETE"),
    "RetrieveUpdateDestroyAPIView": ("GET", "PUT", "PATCH", "DELETE"),
}
_DRF_VIEWSET_METHOD_VERBS: dict[str, str] = {
    "list": "GET",
    "create": "POST",
    "retrieve": "GET",
    "update": "PUT",
    "partial_update": "PATCH",
    "destroy": "DELETE",
}
_DRF_LIST = {"GET": "list", "POST": "create"}
_DRF_DETAIL = {"GET": "retrieve", "PUT": "update", "PATCH": "partial_update", "DELETE": "destroy"}
_AIOHTTP_ADD_ATTRS = frozenset(
    {
        "add_get",
        "add_post",
        "add_put",
        "add_delete",
        "add_patch",
        "add_head",
        "add_options",
        "add_route",
        "add_view",
        "add_static",
    }
)
_DJANGO_BASE_COMMAND_TARGETS = frozenset(
    {
        "django.core.management.BaseCommand",
        "django.core.management.base.BaseCommand",
        "django.core.management.base.LabelCommand",
        "django.core.management.base.AppCommand",
    }
)
_DJANGO_AUTH_WRAPPERS = frozenset(
    {"login_required", "permission_required", "staff_member_required", "user_passes_test"}
)
_PY_IMPORT_RE = re.compile(
    r"^\s*(?:from\s+([\w.]+\s+import\s+(?:\([^)]*\)|.*))|import\s+(.+))", re.MULTILINE
)
# A route in a file without any of these cannot depend on another file's guards.
_ROUTE_MARKER_RE = re.compile(r"^\s*@|urlpatterns|add_url_rule|\.register\(", re.MULTILINE)
_DJANGO_REFUSALS = {"HttpResponseNotAllowed", "HttpResponseBadRequest", "HttpResponseNotFound"}
_DJANGO_CONVERTER_RE = re.compile(r"<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>")
_DJANGO_NAMED_GROUP_RE = re.compile(r"\(\?P<([A-Za-z_][A-Za-z0-9_]*)>")


def _is_management_command_path(rel_path: str) -> bool:
    """Return True for Django ``*/management/commands/<name>.py`` command modules."""
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
    return (
        len(parts) >= 3
        and parts[-3] == "management"
        and parts[-2] == "commands"
        and parts[-1].endswith(".py")
        and not parts[-1].startswith("_")
    )


def _has_django_url_imports(bindings: dict[str, str]) -> bool:
    """Return True when module imports reference ``django.urls`` or ``django.conf.urls``."""
    return any(
        v == "django" or v.startswith(("django.urls", "django.conf.urls"))
        for v in bindings.values()
    )


def _collect_django_pattern_calls(node: Node) -> list[Node]:
    """Collect ``call`` nodes inside a list/tuple (or ``+`` concatenation) of URL patterns."""
    calls: list[Node] = []
    stack = [node]
    while stack:
        curr = stack.pop()
        if curr.type == "call":
            calls.append(curr)
        elif curr.type in ("list", "tuple", "parenthesized_expression"):
            stack.extend(reversed(curr.named_children))
        elif curr.type == "binary_operator":
            op = curr.child_by_field_name("operator")
            if op is not None and op.type == "+":
                right = curr.child_by_field_name("right")
                left = curr.child_by_field_name("left")
                if right is not None:
                    stack.append(right)
                if left is not None:
                    stack.append(left)
    return calls


def _unwrap_django_include_arg(node: Node) -> Node:
    """Strip parentheses and an ``(patterns, app_name)`` tuple from an ``include`` argument."""
    curr = node
    while curr.type == "parenthesized_expression" and curr.named_children:
        curr = curr.named_children[0]
    if curr.type == "tuple" and curr.named_children:
        curr = curr.named_children[0]
        while curr.type == "parenthesized_expression" and curr.named_children:
            curr = curr.named_children[0]
    return curr


def _add_django_pattern_calls(
    facts: _ModuleFacts, var_name: str, calls: list[Node], source_bytes: bytes
) -> None:
    """Register pattern ``calls`` under ``var_name`` plus nested inline ``include([...])`` lists."""
    facts.django_pattern_nodes.setdefault(var_name, []).extend(calls)
    stack = list(calls)
    while stack:
        call = stack.pop()
        view = _get_call_kwarg(call, source_bytes, ("view",))
        if view is None:
            view = _nth_positional_arg(call, 1)
        if view is None or view.type != "call":
            continue
        fn = view.child_by_field_name("function")
        if fn is None or _get_node_text(fn, source_bytes).rsplit(".", 1)[-1] != "include":
            continue
        arg = _get_call_kwarg(view, source_bytes, ("arg",))
        if arg is None:
            arg = _nth_positional_arg(view, 0)
        if arg is None:
            continue
        inner = _unwrap_django_include_arg(arg)
        if inner.type not in ("list", "tuple"):
            continue
        key = f"__inline_{inner.start_byte}"
        if key in facts.django_pattern_nodes:
            continue
        inner_calls = _collect_django_pattern_calls(inner)
        if inner_calls:
            facts.django_pattern_nodes[key] = inner_calls
            stack.extend(inner_calls)


def _decorator_wrapper_names(
    definition: Node, source_bytes: bytes, *, class_level: bool = False
) -> list[str]:
    return [
        n
        for n, _ in _decorator_wrapper_names_with_lines(
            definition, source_bytes, class_level=class_level
        )
    ]


def _decorator_wrapper_names_with_lines(
    definition: Node, source_bytes: bytes, *, class_level: bool = False
) -> list[tuple[str, int]]:
    """``(text, 1-based line)`` of decorators, unwrapping ``method_decorator(x, ...)``.

    With ``class_level`` only ``method_decorator(x, name="dispatch")`` counts, since a
    class decorator naming any other method does not guard the whole view.
    """
    parent = definition.parent
    if parent is None or parent.type != "decorated_definition":
        return []
    names: list[tuple[str, int]] = []
    for dec in parent.children:
        if dec.type != "decorator":
            continue
        expr = next((c for c in dec.named_children if c.type != "comment"), None)
        items = [] if class_level else [expr]
        if expr is not None and expr.type == "call":
            fn = expr.child_by_field_name("function")
            if fn is not None and _get_node_text(fn, source_bytes).endswith("method_decorator"):
                if class_level:
                    name_arg = _get_call_kwarg(expr, source_bytes, ("name",))
                    if name_arg is None:
                        name_arg = _nth_positional_arg(expr, 1)
                    if (
                        name_arg is None
                        or _extract_string_literal(name_arg, source_bytes) != "dispatch"
                    ):
                        continue
                arg0 = _nth_positional_arg(expr, 0)
                if arg0 is None:
                    arg0 = _get_call_kwarg(expr, source_bytes, ("decorator",))
                if arg0 is not None and arg0.type in ("list", "tuple"):
                    items = list(arg0.named_children)
                else:
                    items = [arg0]
        for item in items:
            if item is not None and item.type in ("identifier", "attribute", "call"):
                names.append((_get_node_text(item, source_bytes), dec.start_point[0] + 1))
    return names


def _replace_named_regex_groups(pattern: str) -> str:
    """Replace balanced ``(?P<name>...)`` regex groups with ``{name}``."""
    out: list[str] = []
    idx = 0
    n = len(pattern)
    while idx < n:
        match = _DJANGO_NAMED_GROUP_RE.search(pattern, idx)
        if match is None:
            out.append(pattern[idx:])
            break
        out.append(pattern[idx : match.start()])
        name = match.group(1)
        pos = match.end()
        depth = 1
        in_class = False
        while pos < n and depth > 0:
            ch = pattern[pos]
            if ch == "\\":
                pos += 2
                continue
            if ch == "[" and not in_class:
                in_class = True
            elif ch == "]" and in_class:
                in_class = False
            elif not in_class:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            pos += 1
        if depth == 0:
            out.append(f"{{{name}}}")
            idx = pos
        else:
            out.append(match.group(0))
            idx = match.end()
    return "".join(out)


def _normalize_django_route(raw: str, *, is_regex: bool) -> str:
    """Normalize Django ``path`` converters and ``re_path``/``url`` regex groups to ``{param}``."""
    route = raw
    if is_regex:
        if route.startswith("^"):
            route = route[1:]
        if route.endswith("$"):
            route = route[:-1]
        if route.endswith("/?"):
            route = f"{route[:-2]}/"
        route = route.replace("\\/", "/").replace("\\.", ".")
        route = _replace_named_regex_groups(route)
        if "(?:" in route:
            route = re.sub(r"\(\?:|\)\??", "", route)
    return _DJANGO_CONVERTER_RE.sub(r"{\1}", route)


def _dependency_calls(node: Node | None, source_bytes: bytes) -> list[tuple[str, str, Node]]:
    """Find FastAPI ``Depends(x)``/``Security(x)`` calls under a node.

    Returns ``(marker, dependency_text, call_node)``; ``dependency_text`` is empty for
    ``Depends()`` with no explicit dependency. ``marker`` is ``?`` when it may not apply.
    """
    found: list[tuple[str, str, Node]] = []
    if node is None:
        return found
    stack = [(node, False)]
    while stack:
        current, maybe = stack.pop()
        maybe = maybe or current.type in _MAYBE
        if current.type == "call":
            fn = current.child_by_field_name("function")
            callee = re.sub(r"\s+", "", _get_node_text(fn, source_bytes)) if fn else ""
            if callee.rsplit(".", 1)[-1] in DEPENDENCY_MARKERS:
                marker = "?" if maybe else callee
                arg = _first_argument(current, source_bytes, "dependency")
                text = _get_node_text(arg, source_bytes).strip() if arg is not None else ""
                found.append((marker, text, current))
        stack.extend((c, maybe) for c in reversed(current.children))
    found.sort(key=lambda item: item[2].start_byte)
    return found


def _annotation_names(params: Node | None, source_bytes: bytes) -> list[tuple[str, Node]]:
    """Names used in parameter type annotations (``user: CurrentUser`` -> ``CurrentUser``).

    ``Depends(...)``/``Security(...)`` calls inside annotations are skipped; they are
    found by :func:`_dependency_calls`.
    """
    names: list[tuple[str, Node]] = []
    if params is None:
        return names
    for param in params.named_children:
        if param.type not in ("typed_parameter", "typed_default_parameter"):
            continue
        type_node = param.child_by_field_name("type")
        stack = [type_node] if type_node is not None else []
        while stack:
            current = stack.pop()
            if current.type in ("identifier", "attribute"):
                text = re.sub(r"\s+", "", _get_node_text(current, source_bytes))
                names.append((text, current))
            elif current.type != "call":
                stack.extend(reversed(current.named_children))
    names.sort(key=lambda item: item[1].start_byte)
    return names


_DJANGO_DECORATOR_METHODS: dict[str, tuple[str, ...]] = {
    "require_GET": ("GET",),
    "require_POST": ("POST",),
    "require_safe": ("GET", "HEAD"),
}


def _extract_django_decorator_methods(expr: Node, source_bytes: bytes) -> list[str]:
    """Extract HTTP methods from a Django decorator expression or URLconf wrapper."""
    if expr.type == "call":
        fn = expr.child_by_field_name("function")
        short = _get_node_text(fn, source_bytes).rsplit(".", 1)[-1] if fn else ""
        if short in _DJANGO_DECORATOR_METHODS:
            return list(_DJANGO_DECORATOR_METHODS[short])
        if short == "require_http_methods":
            arg0 = _get_call_kwarg(
                expr, source_bytes, ("request_method_list",)
            ) or _nth_positional_arg(expr, 0)
            if arg0 is not None and arg0.type in ("list", "tuple", "set"):
                methods: list[str] = []
                for elem in arg0.named_children:
                    lit = _extract_string_literal(elem, source_bytes)
                    if lit and lit.strip().lower() in HTTP_VERB_ATTRS:
                        up = lit.strip().upper()
                        if up not in methods:
                            methods.append(up)
                return methods
        return []
    short = _get_node_text(expr, source_bytes).rsplit(".", 1)[-1]
    if short in _DJANGO_DECORATOR_METHODS:
        return list(_DJANGO_DECORATOR_METHODS[short])
    return []


def _extract_django_fbv_methods(func_node: Node, source_bytes: bytes) -> list[str]:
    """Infer handled HTTP methods for a Django FBV from decorators or ``request.method``."""
    parent = func_node.parent
    if parent is not None and parent.type == "decorated_definition":
        for dec in parent.children:
            if dec.type != "decorator":
                continue
            dec_expr = next((c for c in dec.named_children if c.type != "comment"), None)
            if dec_expr is None:
                continue
            dec_methods = _extract_django_decorator_methods(dec_expr, source_bytes)
            if dec_methods:
                return dec_methods

    req_names = {"request"}
    params = func_node.child_by_field_name("parameters")
    if params is not None:
        for p in params.named_children:
            if p.type == "comment":
                continue
            if p.type == "identifier":
                req_names.add(_get_node_text(p, source_bytes))
            elif p.type in ("typed_parameter", "default_parameter", "typed_default_parameter"):
                pname = p.child_by_field_name("name") or next(
                    (c for c in p.named_children if c.type == "identifier"), None
                )
                if pname is not None:
                    req_names.add(_get_node_text(pname, source_bytes))
            break

    checked_verbs: list[str] = []
    has_405 = False
    body = func_node.child_by_field_name("body")
    stack: list[Node] = [body] if body is not None else []
    while stack:
        curr = stack.pop()
        if curr.type in ("function_definition", "class_definition"):
            continue
        if (
            curr.type == "identifier"
            and _get_node_text(curr, source_bytes) == "HttpResponseNotAllowed"
        ):
            has_405 = True
        elif curr.type == "keyword_argument":
            kname = curr.child_by_field_name("name")
            kval = curr.child_by_field_name("value")
            if (
                kname is not None
                and kval is not None
                and _get_node_text(kname, source_bytes) in ("status", "status_code")
                and _get_node_text(kval, source_bytes).strip() == "405"
            ):
                has_405 = True
        elif curr.type == "comparison_operator":
            is_req_method = any(
                c.type == "attribute"
                and re.sub(r"\s+", "", _get_node_text(c, source_bytes))
                in {f"{r}.method" for r in req_names}
                for c in curr.named_children
            )
            if is_req_method:
                for c in curr.named_children:
                    nodes = c.named_children if c.type in ("list", "tuple", "set") else [c]
                    for item in nodes:
                        lit = _extract_string_literal(item, source_bytes)
                        if lit and lit.strip().lower() in HTTP_VERB_ATTRS:
                            up = lit.strip().upper()
                            if up not in checked_verbs:
                                checked_verbs.append(up)
        stack.extend(reversed(curr.children))

    if not checked_verbs:
        return []
    if not has_405 and "GET" not in checked_verbs:
        return ["GET", *checked_verbs]
    return checked_verbs


def _function_dependencies(
    func_node: Node, source_bytes: bytes
) -> tuple[list[tuple[str, str]], list[str]]:
    """A function's signature ``(marker, dependency)`` pairs and annotation names."""
    params = func_node.child_by_field_name("parameters")
    direct = [(marker, text) for marker, text, _ in _dependency_calls(params, source_bytes)]
    return direct, [name for name, _ in _annotation_names(params, source_bytes)]


def _is_auth_signal_node(node: Node, source_bytes: bytes) -> bool:
    """Return whether ``node`` itself reads headers/cookies/session or checks 401/403."""
    if node.type == "call":
        fn = node.child_by_field_name("function")
        if fn is not None and fn.type in ("identifier", "attribute"):
            fn_txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
            return fn_txt.rsplit(".", 1)[-1] in ("Header", "Cookie")
        return False
    if node.type == "attribute":
        attr_n = node.child_by_field_name("attribute")
        return attr_n is not None and _get_node_text(attr_n, source_bytes) in (
            "headers",
            "cookies",
            "session",
            "HTTP_401_UNAUTHORIZED",
            "HTTP_403_FORBIDDEN",
        )
    return (
        node.type == "integer"
        and _get_node_text(node, source_bytes) in ("401", "403")
        or node.type == "identifier"
        and _get_node_text(node, source_bytes) in ("HTTP_401_UNAUTHORIZED", "HTTP_403_FORBIDDEN")
    )


def _node_reads_auth_signals(root: Node, source_bytes: bytes) -> bool:
    """Return whether any node under ``root`` reads auth-related request signals or 401/403."""
    stack = [root]
    while stack:
        curr = stack.pop()
        if _is_auth_signal_node(curr, source_bytes):
            return True
        stack.extend(curr.children)
    return False


def _head(decorator: str) -> str:
    """The first name in a decorator's text: ``auth`` for ``auth.login_required(role="x")``."""
    return re.split(r"\W", decorator, maxsplit=1)[0]


def _names_bound_in(scope: Node, source_bytes: bytes) -> set[str]:
    """Names a function or class body binds: parameters, nested definitions and assignments."""
    found: set[str] = set()
    fields = {
        "function_definition": "name",
        "class_definition": "name",
        "assignment": "left",
        "augmented_assignment": "left",
        "for_statement": "left",
        "as_pattern": "alias",
        "named_expression": "name",
    }
    for param in getattr(scope.child_by_field_name("parameters"), "named_children", []):
        # Only the parameter's own name: its annotation and default are not bound here.
        name = param.child_by_field_name("name")
        if name is None and param.type == "typed_parameter":
            name = param.named_children[0] if param.named_children else None
        found.update(re.findall(r"\w+", _get_node_text(name or param, source_bytes)))
    body = scope.child_by_field_name("body")
    todo = [body] if body is not None else []
    while todo:
        n = todo.pop()
        name = n.child_by_field_name(fields[n.type]) if n.type in fields else None
        if n.type in ("import_statement", "import_from_statement"):
            parts = [c for c in n.named_children if c.type in ("dotted_name", "aliased_import")]
        else:
            parts = [name] if name is not None else []
        for part in parts:
            found.update(re.findall(r"\w+", _get_node_text(part, source_bytes)))
        # A nested function, class or lambda binds its own names, not this scope's.
        if n.type not in ("function_definition", "class_definition", "lambda"):
            todo += n.named_children
    return found


def _unless_shadowed(marker: str, text: str, call: Node, source_bytes: bytes) -> str:
    """``marker``, or ``?`` when a function or class around ``call`` has its own such name."""
    scope = call.parent
    while scope is not None:
        if scope.type in ("function_definition", "class_definition") and (
            {_head(marker), _head(text)} & _names_bound_in(scope, source_bytes)
        ):
            return "?"
        scope = scope.parent
    return marker


def _record_rebinds(facts: _ModuleFacts, node: Node, source_bytes: bytes) -> None:
    """Mark names that a loop, ``with``, walrus, ``del``, ``global`` or write may replace."""
    if node.type == "wildcard_import":
        facts.rebound.update(facts.bindings, facts.variables, facts.functions, facts.classes)
    fields = {"for_statement": "left", "as_pattern": "alias", "named_expression": "name"}
    fields |= {"assignment": "left", "augmented_assignment": "left"}
    whole = {"global_statement", "delete_statement", "case_pattern"}
    if node.type in fields:
        left = node.child_by_field_name(fields[node.type])
        todo = [left] if left is not None else []
    else:
        todo = node.named_children if node.type in whole else []
    plain = node.type == "assignment" and bool(todo) and todo[0].type == "identifier"
    while todo:
        n = todo.pop()
        text = re.sub(r"\s+", "", _get_node_text(n, source_bytes))
        if n.type == "attribute":
            facts.rebound.add(text)
        elif n.type == "subscript":
            if m := re.match(r"(?:vars\()?(\w+)(?:\)|\.__dict__)\[", text):
                facts.rebound.add(m[1])
        elif n.type == "identifier":
            if not plain or any(
                text in d for d in (facts.bindings, facts.functions, facts.classes)
            ):
                facts.rebound.add(text)
        else:
            todo += n.named_children


def _dispatched_views_flow(
    body: Node | None, source_bytes: bytes, first_param: str | None, pnames: set[str]
) -> tuple[list[str], bool] | None:
    """Return ``(views, terminates)`` for a body of ``if`` and ``return view(first_param, ...)``."""
    if not first_param:
        return None
    views: list[str] = []
    terminates = False
    for n in body.named_children if body is not None else ():
        if n.type == "comment":
            continue
        if terminates:
            return None
        if n.type == "return_statement":
            call = n.named_children[0] if n.named_children else n
            fn = call.child_by_field_name("function") if call.type == "call" else None
            if fn is not None and _get_node_text(fn, source_bytes) in _DJANGO_REFUSALS:
                terminates = True
                continue
            args = call.child_by_field_name("arguments") if fn is not None else None
            if (
                args is None
                or not args.named_children
                or _get_node_text(args.named_children[0], source_bytes) != first_param
                or any(a.type != "identifier" for a in args.named_children)
            ):
                return None
            callee = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
            if callee.split(".", 1)[0] in pnames:
                return None
            views.append(callee)
            terminates = True
        elif n.type == "if_statement":
            branches = [n, *n.children_by_field_name("alternative")]
            has_else = any(br.type == "else_clause" for br in branches)
            all_term = has_else
            for br in branches:
                block = br.child_by_field_name("consequence") or br.child_by_field_name("body")
                res = _dispatched_views_flow(block, source_bytes, first_param, pnames)
                if res is None:
                    return None
                views += res[0]
                all_term = all_term and res[1]
            terminates = all_term
        else:
            return None
    return views, terminates


def _dispatched_views(
    body: Node | None, source_bytes: bytes, first_param: str | None, params: Node | None = None
) -> list[str] | None:
    """Views called by a body where every path ends in ``return view(first_param, ...)``."""
    pnames: set[str] = set()
    for p in params.named_children if params is not None else ():
        pn = (
            p
            if p.type == "identifier"
            else p.child_by_field_name("name")
            or next((c for c in p.named_children if c.type == "identifier"), None)
        )
        if pn is not None:
            pnames.add(_get_node_text(pn, source_bytes))
    res = _dispatched_views_flow(body, source_bytes, first_param, pnames)
    return res[0] if res is not None and res[1] else None


@dataclass
class _FunctionFacts:
    """Module-level function facts used for receiver and auth resolution."""

    decorators: list[tuple[str, str]] = field(default_factory=list)
    # ``(marker, dependency_text)`` for each signature ``Depends``/``Security`` call
    dependencies: list[tuple[str, str]] = field(default_factory=list)
    # names used in parameter annotations; may be ``Annotated`` dependency aliases
    annotations: list[str] = field(default_factory=list)
    # callee texts of calls in the body; used to follow parser builder functions
    calls: list[str] = field(default_factory=list)
    # HTTP methods handled by a Django FBV (from @require_* decorators or request.method)
    http_methods: list[str] = field(default_factory=list)
    # Whether the function reads headers, cookies, session, or 401/403 status codes
    reads_auth_signals: bool = False
    # decorator source texts without ``@``, outermost first
    decorator_texts: list[str] = field(default_factory=list)
    # decorator source text without ``@`` -> 1-based line number
    decorator_lines: dict[str, int] = field(default_factory=dict)
    # views a Django view hands the request to, when it does nothing else
    dispatches_to: list[str] = field(default_factory=list)


@dataclass
class _ModuleFacts:
    """Names a Python module binds, gathered without resolving anything."""

    module: str
    importable: str
    is_package: bool
    project: str
    source_bytes: bytes = b""
    # local name -> importable dotted target of an import
    bindings: dict[str, str] = field(default_factory=dict)
    # module-level ``name = callee(...)`` -> callee text (None when not a call)
    variables: dict[str, str | None] = field(default_factory=dict)
    # module-level ``NAME = "/literal"`` -> string value
    string_constants: dict[str, str] = field(default_factory=dict)
    # module-level ``NAME = <expr>`` AST nodes for non-literal string expressions
    string_const_nodes: dict[str, Node] = field(default_factory=dict)
    # ``(class_name, attr_name)`` -> default value AST node
    class_attr_nodes: dict[tuple[str, str], Node] = field(default_factory=dict)
    # ``name = callee(...)`` in any scope (covers app factories such as ``create_app``)
    scoped_calls: dict[str, str] = field(default_factory=dict)
    # ``(func_name, var_name) -> callee`` for function-local variables
    local_vars: dict[tuple[str, str], str | None] = field(default_factory=dict)
    # ``(func_name, var_name)`` -> literal prefix / AST node / deps for local routers
    local_router_prefixes: dict[tuple[str, str], str] = field(default_factory=dict)
    local_router_prefix_nodes: dict[tuple[str, str], Node] = field(default_factory=dict)
    local_router_dependencies: dict[tuple[str, str], list[tuple[str, str]]] = field(
        default_factory=dict
    )
    # ``func_name -> ("var", var_name) | ("call", callee)`` for factory return targets
    factory_returns: dict[str, tuple[str, str]] = field(default_factory=dict)
    functions: dict[str, _FunctionFacts] = field(default_factory=dict)
    # module-level ``Alias = Annotated[T, Depends(x)]`` -> ``(marker, dependency_text)``
    aliases: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    # every other module-level definition (classes)
    other_names: set[str] = field(default_factory=set)
    # module-level class name -> base class texts (security scheme subclass detection)
    classes: dict[str, list[str]] = field(default_factory=dict)
    # module-level class name -> wrapper names from class and ``dispatch`` decorators
    class_decorators: dict[str, list[str]] = field(default_factory=dict)
    # module-level class name -> {wrapper_text: 1-based line}
    class_decorator_lines: dict[str, dict[str, int]] = field(default_factory=dict)
    # ``router = APIRouter(prefix=...)`` -> literal prefix (``url_prefix`` for Flask)
    router_prefixes: dict[str, str] = field(default_factory=dict)
    # ``router = APIRouter(prefix=<expr>)`` AST nodes for non-literal prefixes
    router_prefix_nodes: dict[str, Node] = field(default_factory=dict)
    # ``router = APIRouter(dependencies=[...])`` -> ``(marker, dependency_text)``
    router_dependencies: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    # qualname (``fn`` or ``Cls.method``) -> ``(is_class_factory, raw_type_text)``
    return_types: dict[str, tuple[bool, str]] = field(default_factory=dict)
    # module-level Django URL pattern lists (``urlpatterns``, etc.) -> call nodes
    django_pattern_nodes: dict[str, list[Node]] = field(default_factory=dict)
    # modules star-imported at module level (``from x import *``)
    star_imports: set[str] = field(default_factory=set)
    # module-level names bound more than once (duplicate import/def/reassignment)
    rebound: set[str] = field(default_factory=set)

    def replaced(self, name: str) -> bool:
        """Whether ``name``, or the name it starts with, may not be what its import or def says."""
        return name in self.rebound or name.split(".", 1)[0] in self.rebound

    # module-level class name -> defined method names
    class_methods: dict[str, set[str]] = field(default_factory=dict)
    # module-level class name -> literal http_method_names restriction (None if dynamic)
    class_http_method_names: dict[str, frozenset[str] | None] = field(default_factory=dict)
    # module-level ViewSet class name -> [(method_name, [verbs], detail, url_path)]
    drf_actions: dict[str, list[tuple[str, list[str], bool, str]]] = field(default_factory=dict)
    # DRF router.register(prefix, viewset) calls: (router_var, prefix_or_node, viewset_node, line)
    drf_registrations: list[tuple[str, str | Node, Node, int]] = field(default_factory=list)
    # Ninja api.urls -> urlpatterns links: (var_name, api_var_name)
    ninja_url_links: list[tuple[str, str]] = field(default_factory=list)
    # helper function name -> first parameter name (for helper-mounted routes)
    first_params: dict[str, str] = field(default_factory=dict)
    # Django ModelAdmin.get_urls() pattern calls: class_name -> list[Node]
    admin_get_urls: dict[str, list[Node]] = field(default_factory=dict)
    # Django admin.register(Model, AdminCls) calls: (model_name, admin_cls_expr)
    admin_registrations: list[tuple[str, str]] = field(default_factory=list)
    # 1-based definition line for module-level functions/classes and ``Class.method``
    symbol_lines: dict[str, int] = field(default_factory=dict)
    # ``(receiver_name, func_scope, kind, target_text, line)`` for app middlewares & hooks
    middleware_registrations: list[tuple[str, str | None, str, str, int]] = field(
        default_factory=list
    )


def _unwrap_return_type(node: Node, source: bytes) -> tuple[bool, str] | None:
    """Extract ``(is_class_factory, type_text)`` from a Python return-type annotation."""
    if node.type == "type" and node.named_children:
        return _unwrap_return_type(node.named_children[0], source)
    if node.type == "string":
        text = _get_node_text(node, source).strip()
        if len(text) >= 2 and text[0] in ("'", '"') and text[-1] == text[0]:
            inner = text[1:-1].strip()
            if inner and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", inner):
                return False, inner
        return None
    if node.type == "binary_operator":
        for child in node.named_children:
            if child.type != "none":
                res = _unwrap_return_type(child, source)
                if res is not None:
                    return res
        return None
    if node.type in ("subscript", "generic_type"):
        if node.type == "subscript":
            val = node.child_by_field_name("value")
            sub = node.child_by_field_name("subscript")
            args = (
                [c for c in sub.named_children if c.type != "none"]
                if sub is not None and sub.type == "tuple"
                else ([sub] if sub is not None else [])
            )
        else:
            if len(node.named_children) < 2:
                return None
            val, sub = node.named_children[0], node.named_children[1]
            args = [c for c in sub.named_children if c.type != "none"]
        base = _get_node_text(val, source).rsplit(".", 1)[-1] if val is not None else ""
        if base in ("Type", "type"):
            for arg in args:
                inner = unwrap_python_type(arg, source)
                if inner:
                    return True, inner
            return None
        if base in (
            "Optional",
            "Annotated",
            "Union",
            "AsyncIterator",
            "Iterator",
            "AsyncGenerator",
            "Generator",
            "AbstractAsyncContextManager",
            "AbstractContextManager",
            "AsyncContextManager",
            "ContextManager",
        ):
            for arg in args:
                res = _unwrap_return_type(arg, source)
                if res is not None:
                    return res
            return None
        outer = unwrap_python_type(val, source) if val is not None else None
        return (False, outer) if outer else None
    t = unwrap_python_type(node, source)
    return (False, t) if t else None


def _enclosing_local_bindings(
    call_node: Node,
    source_bytes: bytes,
    parent_by_id: Mapping[int, Node | None] | None = None,
) -> dict[str, str | None]:
    """Collect local variable bindings in ``call_node``'s enclosing function before it."""
    func = parent_by_id.get(call_node.id) if parent_by_id is not None else call_node.parent
    while func is not None and func.type != "function_definition":
        func = parent_by_id.get(func.id) if parent_by_id is not None else func.parent
    if func is None:
        return {}
    bindings: dict[str, str | None] = {}
    params = func.child_by_field_name("parameters")
    if params is not None:
        for param in params.named_children:
            if param.type == "identifier":
                bindings[_get_node_text(param, source_bytes)] = None
            elif param.type in ("typed_parameter", "default_parameter", "typed_default_parameter"):
                pname = param.child_by_field_name("name")
                if pname is None:
                    pname = next((c for c in param.named_children if c.type == "identifier"), None)
                if pname is not None and pname.type == "identifier":
                    bindings[_get_node_text(pname, source_bytes)] = None
    body = func.child_by_field_name("body")
    if body is None:
        return bindings
    stack = [body]
    assignments: list[Node] = []
    while stack:
        curr = stack.pop()
        if curr.type in ("function_definition", "class_definition", "lambda"):
            continue
        if curr.type == "assignment" and curr.end_byte <= call_node.start_byte:
            assignments.append(curr)
        stack.extend(curr.children)
    assignments.sort(key=lambda n: n.start_byte)
    for assign in assignments:
        assigned = _assignment_call(assign, source_bytes)
        if assigned is not None:
            var_name, _, callee = assigned
            bindings[var_name] = callee
    return bindings


def _assignment_call(node: Node, source_bytes: bytes) -> tuple[str, int, str | None] | None:
    """For ``name = value``/``name: T = value`` return ``(name, line, callee_or_None)``."""
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or left.type != "identifier" or right is None:
        return None
    callee = None
    if right.type == "call":
        fn = right.child_by_field_name("function")
        if fn is not None and fn.type in ("identifier", "attribute"):
            callee = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
    return _get_node_text(left, source_bytes), node.start_point[0] + 1, callee


def _import_bindings(
    node: Node, source_bytes: bytes, importable: str, is_package: bool
) -> list[tuple[str, str]]:
    """Return ``(local_name, importable_target)`` pairs bound by an import statement."""
    pairs: list[tuple[str, str]] = []
    if node.type == "import_statement":
        for child in node.children:
            if child.type == "dotted_name":
                raw = _get_node_text(child, source_bytes)
                head = raw.split(".", 1)[0]
                pairs.append((head, head))
            elif child.type == "aliased_import":
                orig = child.child_by_field_name("name")
                alias = child.child_by_field_name("alias")
                if orig is not None:
                    raw = _get_node_text(orig, source_bytes)
                    if alias is not None:
                        pairs.append((_get_node_text(alias, source_bytes), raw))
                    else:
                        head = raw.split(".", 1)[0]
                        pairs.append((head, head))
        return pairs
    mod_node = node.child_by_field_name("module_name")
    rel_mod, dots = "", 0
    if mod_node is not None:
        if mod_node.type == "relative_import":
            for c in mod_node.children:
                if c.type == "import_prefix":
                    dots = len(_get_node_text(c, source_bytes))
                elif c.type == "dotted_name":
                    rel_mod = _get_node_text(c, source_bytes)
        else:
            rel_mod = _get_node_text(mod_node, source_bytes)
    base = _resolve_relative_module(importable, is_package, dots, rel_mod) if dots else rel_mod
    for child in node.children:
        if child.type == "dotted_name" and child != mod_node:
            name = _get_node_text(child, source_bytes)
            pairs.append((name, f"{base}.{name}" if base else name))
        elif child.type == "aliased_import":
            orig = child.child_by_field_name("name")
            alias = child.child_by_field_name("alias")
            if orig is not None:
                name = _get_node_text(orig, source_bytes)
                local = _get_node_text(alias, source_bytes) if alias is not None else name
                pairs.append((local, f"{base}.{name}" if base else name))
    return pairs


def _enclosing_func_name(
    node: Node,
    source_bytes: bytes,
    enclosing_func_by_id: Mapping[int, str | None] | None = None,
) -> str | None:
    """Return the immediate enclosing function name for ``node``, or ``None`` at module level."""
    if enclosing_func_by_id is not None and node.id in enclosing_func_by_id:
        return enclosing_func_by_id[node.id]
    curr = node.parent
    while curr is not None:
        if curr.type == "function_definition":
            name_node = curr.child_by_field_name("name")
            return _get_node_text(name_node, source_bytes) if name_node is not None else None
        curr = curr.parent
    return None


def _record_router_init_facts(
    right: Node,
    callee: str | None,
    source_bytes: bytes,
    facts: _ModuleFacts,
    prefix_map: dict[Any, str],
    prefix_node_map: dict[Any, Node],
    deps_map: dict[Any, list[tuple[str, str]]],
    key: Any,
) -> None:
    """Extract literal/expression prefix and dependencies from a router/app constructor call."""
    prefix_node = _get_call_kwarg(right, source_bytes, ("prefix", "url_prefix"))
    if prefix_node is not None:
        prefix = _extract_string_literal(prefix_node, source_bytes)
        if prefix is not None:
            prefix_map.setdefault(key, prefix)
        else:
            prefix_node_map.setdefault(key, prefix_node)
    elif callee is not None:
        callee_root, _, callee_rest = callee.partition(".")
        bound = facts.bindings.get(callee_root, callee_root)
        resolved_callee = f"{bound}.{callee_rest}" if callee_rest else bound
        if FRAMEWORK_FACTORIES.get(resolved_callee) == "flask_restx_ns":
            ns_path_node = _get_call_kwarg(right, source_bytes, ("path",))
            if ns_path_node is not None:
                ns_path = _extract_string_literal(ns_path_node, source_bytes)
                if ns_path is not None:
                    prefix_map.setdefault(key, ns_path)
                else:
                    prefix_node_map.setdefault(key, ns_path_node)
            else:
                ns_name_node = _get_call_kwarg(
                    right, source_bytes, ("name",)
                ) or _nth_positional_arg(right, 0)
                ns_name = _extract_string_literal(ns_name_node, source_bytes)
                if ns_name is not None:
                    prefix_map.setdefault(key, f"/{ns_name.lstrip('/')}")
    deps_val = _get_call_kwarg(right, source_bytes, ("dependencies",))
    if deps_val is not None:
        deps = [
            (_unless_shadowed(m, t, n, source_bytes), t)
            for m, t, n in _dependency_calls(deps_val, source_bytes)
        ]
        if deps:
            deps_map.setdefault(key, deps)
    mw_val = _get_call_kwarg(right, source_bytes, ("middleware",))
    if mw_val is not None and mw_val.type in ("list", "tuple"):
        recv_name = key[1] if isinstance(key, tuple) else key
        mw_scope = key[0] if isinstance(key, tuple) else None
        for elem in mw_val.named_children:
            if elem.type != "call":
                continue
            cls_node = _get_call_kwarg(elem, source_bytes, ("cls",)) or _nth_positional_arg(elem, 0)
            if cls_node is not None and cls_node.type in ("identifier", "attribute"):
                cls_txt = re.sub(r"\s+", "", _get_node_text(cls_node, source_bytes))
                if cls_txt:
                    facts.middleware_registrations.append(
                        (recv_name, mw_scope, "init_middleware", cls_txt, elem.start_point[0] + 1)
                    )


def _gather_module_facts(
    root: Node,
    source_bytes: bytes,
    module: str,
    importable: str,
    is_package: bool,
    project: str,
) -> _ModuleFacts:
    """Collect the imports, variables, functions, classes and router facts a module defines."""
    facts = _ModuleFacts(module, importable, is_package, project, source_bytes=source_bytes)
    stack: list[tuple[Node, bool, str | None, str | None]] = [(root, True, None, None)]
    while stack:
        node, module_level, class_scope, func_scope = stack.pop()
        if module_level or node.type == "global_statement":
            _record_rebinds(facts, node, source_bytes)
        if node.type in ("import_statement", "import_from_statement"):
            if node.type == "import_from_statement" and any(
                c.type == "wildcard_import" for c in node.children
            ):
                mod_node = node.child_by_field_name("module_name")
                if mod_node is not None:
                    facts.star_imports.add(_get_node_text(mod_node, source_bytes))
                if module_level:
                    _record_rebinds(facts, node.named_children[-1], source_bytes)
            for local, target in _import_bindings(node, source_bytes, importable, is_package):
                if (
                    facts.bindings.get(local, target) != target  # the same import binds the same
                    or local in facts.variables
                    or local in facts.functions
                    or local in facts.classes
                ):
                    facts.rebound.add(local)
                facts.bindings.setdefault(local, target)
            continue
        if node.type == "assignment":
            assigned = _assignment_call(node, source_bytes)
            if assigned is not None:
                name, _, callee = assigned
                right = node.child_by_field_name("right")
                if module_level:
                    if (
                        name in facts.variables
                        or name in facts.bindings
                        or name in facts.functions
                        or name in facts.classes
                    ):
                        facts.rebound.add(name)
                    facts.variables.setdefault(name, callee)
                    const_str = _extract_string_literal(right, source_bytes)
                    if const_str is not None:
                        facts.string_constants.setdefault(name, const_str)
                    elif right is not None:
                        facts.string_const_nodes.setdefault(name, right)
                    if right is not None and right.type == "subscript":
                        deps = [
                            (marker, text)
                            for marker, text, _ in _dependency_calls(right, source_bytes)
                        ]
                        if deps:
                            facts.aliases.setdefault(name, deps)
                    elif right is not None and right.type == "call":
                        _record_router_init_facts(
                            right,
                            callee,
                            source_bytes,
                            facts,
                            facts.router_prefixes,
                            facts.router_prefix_nodes,
                            facts.router_dependencies,
                            name,
                        )
                elif func_scope is not None:
                    facts.local_vars.setdefault((func_scope, name), callee)
                    if right is not None and right.type == "call":
                        _record_router_init_facts(
                            right,
                            callee,
                            source_bytes,
                            facts,
                            facts.local_router_prefixes,
                            facts.local_router_prefix_nodes,
                            facts.local_router_dependencies,
                            (func_scope, name),
                        )
                elif class_scope is not None and right is not None:
                    attr_node = right
                    if (
                        right.type == "call"
                        and callee
                        and callee.rsplit(".", 1)[-1] in ("Field", "field")
                    ):
                        default_arg = _get_call_kwarg(right, source_bytes, ("default",))
                        if default_arg is None:
                            default_arg = _nth_positional_arg(right, 0)
                        if default_arg is not None:
                            attr_node = default_arg
                    facts.class_attr_nodes.setdefault((class_scope, name), attr_node)
                if callee is not None:
                    facts.scoped_calls.setdefault(name, callee)
            if module_level:
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and right is not None:
                    var_name: str | None = None
                    if left.type == "identifier":
                        var_name = _get_node_text(left, source_bytes)
                    elif left.type == "subscript":
                        sub_val = left.child_by_field_name("value")
                        if sub_val is not None and sub_val.type == "identifier":
                            var_name = _get_node_text(sub_val, source_bytes)
                    if var_name is not None:
                        if _has_django_url_imports(facts.bindings):
                            calls = _collect_django_pattern_calls(right)
                            if calls:
                                _add_django_pattern_calls(facts, var_name, calls, source_bytes)
                        # Track ``urls = api.urls`` / ``urlpatterns = urls[0]`` / ``api.urls[0]``
                        _record_django_url_link(facts, var_name, right, source_bytes)
        elif node.type == "augmented_assignment" and module_level:
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                var_name = _get_node_text(left, source_bytes)
                if _has_django_url_imports(facts.bindings):
                    calls = _collect_django_pattern_calls(right)
                    if calls:
                        _add_django_pattern_calls(facts, var_name, calls, source_bytes)
                _record_django_url_link(facts, var_name, right, source_bytes)
        elif node.type == "call" and class_scope is None:
            fn_node = node.child_by_field_name("function")
            if fn_node is not None and fn_node.type == "attribute":
                obj_node = fn_node.child_by_field_name("object")
                attr_node = fn_node.child_by_field_name("attribute")
                if obj_node is not None and attr_node is not None:
                    attr_txt = _get_node_text(attr_node, source_bytes)
                    if (
                        module_level
                        and obj_node.type == "identifier"
                        and attr_txt in ("append", "extend", "insert")
                        and _has_django_url_imports(facts.bindings)
                    ):
                        arg = _nth_positional_arg(node, 1 if attr_txt == "insert" else 0)
                        if arg is not None:
                            calls = _collect_django_pattern_calls(arg)
                            if calls:
                                var_name = _get_node_text(obj_node, source_bytes)
                                _add_django_pattern_calls(facts, var_name, calls, source_bytes)
                    elif module_level and attr_txt == "register":
                        prefix_node = _get_call_kwarg(
                            node, source_bytes, ("prefix",)
                        ) or _nth_positional_arg(node, 0)
                        vs_node = _get_call_kwarg(
                            node, source_bytes, ("viewset",)
                        ) or _nth_positional_arg(node, 1)
                        prefix_str = _extract_string_literal(prefix_node, source_bytes)
                        is_fstring_prefix = (
                            prefix_str is None
                            and prefix_node is not None
                            and prefix_node.type in ("string", "concatenated_string")
                            and _has_node_type(prefix_node, "interpolation")
                        )
                        if (
                            obj_node.type in ("identifier", "attribute")
                            and (prefix_str is not None or is_fstring_prefix)
                            and vs_node is not None
                        ):
                            facts.drf_registrations.append(
                                (
                                    re.sub(r"\s+", "", _get_node_text(obj_node, source_bytes)),
                                    prefix_str if prefix_str is not None else prefix_node,
                                    vs_node,
                                    node.start_point[0] + 1,
                                )
                            )
                        else:
                            a0 = _nth_positional_arg(node, 0)
                            a1 = _nth_positional_arg(node, 1)
                            if (
                                a0 is not None
                                and a0.type in ("identifier", "attribute")
                                and a1 is not None
                                and a1.type in ("identifier", "attribute")
                            ):
                                facts.admin_registrations.append(
                                    (
                                        _get_node_text(a0, source_bytes).rsplit(".", 1)[-1],
                                        re.sub(r"\s+", "", _get_node_text(a1, source_bytes)),
                                    )
                                )
                    elif attr_txt == "add_middleware" and (
                        node.parent is None or node.parent.type != "decorator"
                    ):
                        cls_node = _get_call_kwarg(
                            node, source_bytes, ("middleware_class",)
                        ) or _nth_positional_arg(node, 0)
                        if (
                            obj_node.type in ("identifier", "attribute")
                            and cls_node is not None
                            and cls_node.type in ("identifier", "attribute")
                        ):
                            facts.middleware_registrations.append(
                                (
                                    re.sub(r"\s+", "", _get_node_text(obj_node, source_bytes)),
                                    func_scope,
                                    "add_middleware",
                                    re.sub(r"\s+", "", _get_node_text(cls_node, source_bytes)),
                                    node.start_point[0] + 1,
                                )
                            )
                    elif attr_txt == "before_request" and (
                        node.parent is None or node.parent.type != "decorator"
                    ):
                        fn_arg = _get_call_kwarg(node, source_bytes, ("f",)) or _nth_positional_arg(
                            node, 0
                        )
                        if (
                            obj_node.type in ("identifier", "attribute")
                            and fn_arg is not None
                            and fn_arg.type in ("identifier", "attribute")
                        ):
                            facts.middleware_registrations.append(
                                (
                                    re.sub(r"\s+", "", _get_node_text(obj_node, source_bytes)),
                                    func_scope,
                                    "before_request",
                                    re.sub(r"\s+", "", _get_node_text(fn_arg, source_bytes)),
                                    node.start_point[0] + 1,
                                )
                            )
        elif node.type == "function_definition" and class_scope is None and not module_level:
            parent = node.parent
            name_node = node.child_by_field_name("name")
            if (
                parent is not None
                and parent.type == "decorated_definition"
                and name_node is not None
                and func_scope is not None
            ):
                inner_name = _get_node_text(name_node, source_bytes)
                for dec in parent.children:
                    if dec.type != "decorator":
                        continue
                    split = _split_decorator(dec, source_bytes)
                    if split is None:
                        continue
                    recv_txt, attr_txt, *_ = split
                    if attr_txt == "middleware":
                        dec_call = next((c for c in dec.named_children if c.type == "call"), None)
                        mw_arg = (
                            _get_call_kwarg(dec_call, source_bytes, ("middleware_type",))
                            or _nth_positional_arg(dec_call, 0)
                            if dec_call is not None
                            else None
                        )
                        if _extract_string_literal(mw_arg, source_bytes) == "http":
                            facts.middleware_registrations.append(
                                (
                                    recv_txt,
                                    func_scope,
                                    "http_middleware",
                                    f"{func_scope}::{inner_name}",
                                    dec.start_point[0] + 1,
                                )
                            )
                    elif attr_txt == "before_request":
                        facts.middleware_registrations.append(
                            (
                                recv_txt,
                                func_scope,
                                "before_request",
                                f"{func_scope}::{inner_name}",
                                dec.start_point[0] + 1,
                            )
                        )
        elif node.type == "function_definition" and (module_level or class_scope is not None):
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                fn_name = _get_node_text(name_node, source_bytes)
                qual = f"{class_scope}.{fn_name}" if class_scope else fn_name
                facts.symbol_lines.setdefault(qual, node.start_point[0] + 1)
                ret_node = node.child_by_field_name("return_type")
                if ret_node is not None:
                    ret_info = _unwrap_return_type(ret_node, source_bytes)
                    if ret_info is not None:
                        facts.return_types.setdefault(qual, ret_info)
                if module_level:
                    params_node = node.child_by_field_name("parameters")
                    if params_node is not None:
                        for pchild in params_node.named_children:
                            if pchild.type in (
                                "identifier",
                                "typed_parameter",
                                "typed_default_parameter",
                            ):
                                pname_node = (
                                    pchild
                                    if pchild.type == "identifier"
                                    else (
                                        pchild.child_by_field_name("name")
                                        or next(
                                            (
                                                c
                                                for c in pchild.named_children
                                                if c.type == "identifier"
                                            ),
                                            None,
                                        )
                                    )
                                )
                                if pname_node is not None:
                                    pname = _get_node_text(pname_node, source_bytes)
                                    facts.first_params.setdefault(fn_name, pname)
                                    ptype = pchild.child_by_field_name("type")
                                    if ptype is not None:
                                        pt_info = _unwrap_return_type(ptype, source_bytes)
                                        if pt_info is not None and not pt_info[0]:
                                            facts.scoped_calls.setdefault(pname, pt_info[1])
                                    break
                        for pchild in params_node.named_children:
                            if pchild.type in ("typed_parameter", "typed_default_parameter"):
                                pname_node = pchild.child_by_field_name("name") or next(
                                    (c for c in pchild.named_children if c.type == "identifier"),
                                    None,
                                )
                                ptype = pchild.child_by_field_name("type")
                                if pname_node is not None and ptype is not None:
                                    pt_info = _unwrap_return_type(ptype, source_bytes)
                                    if pt_info is not None and not pt_info[0]:
                                        facts.scoped_calls.setdefault(
                                            _get_node_text(pname_node, source_bytes), pt_info[1]
                                        )
                    ffacts = _FunctionFacts()
                    parent = node.parent
                    if parent is not None and parent.type == "decorated_definition":
                        for dec in parent.children:
                            if dec.type == "decorator":
                                text = _get_node_text(dec, source_bytes)
                                clean_dec = text.lstrip("@ ").strip()
                                ffacts.decorator_texts.append(clean_dec)
                                ffacts.decorator_lines.setdefault(clean_dec, dec.start_point[0] + 1)
                                split = _split_decorator(dec, source_bytes)
                                if split is not None:
                                    ffacts.decorators.append((split[0], split[1]))
                                else:
                                    dec_expr = next(
                                        (c for c in dec.named_children if c.type != "comment"),
                                        None,
                                    )
                                    if dec_expr is not None and dec_expr.type == "call":
                                        dec_expr = dec_expr.child_by_field_name("function")
                                    if dec_expr is not None and dec_expr.type == "identifier":
                                        ffacts.decorators.append(
                                            ("", _get_node_text(dec_expr, source_bytes))
                                        )
                                if class_scope is None and split is not None:
                                    recv_txt, attr_txt, *_ = split
                                    if attr_txt == "middleware":
                                        dec_call = next(
                                            (c for c in dec.named_children if c.type == "call"),
                                            None,
                                        )
                                        mw_arg = (
                                            _get_call_kwarg(
                                                dec_call, source_bytes, ("middleware_type",)
                                            )
                                            or _nth_positional_arg(dec_call, 0)
                                            if dec_call is not None
                                            else None
                                        )
                                        if _extract_string_literal(mw_arg, source_bytes) == "http":
                                            facts.middleware_registrations.append(
                                                (
                                                    recv_txt,
                                                    None,
                                                    "http_middleware",
                                                    fn_name,
                                                    dec.start_point[0] + 1,
                                                )
                                            )
                                    elif attr_txt == "before_request":
                                        facts.middleware_registrations.append(
                                            (
                                                recv_txt,
                                                None,
                                                "before_request",
                                                fn_name,
                                                dec.start_point[0] + 1,
                                            )
                                        )
                    ffacts.dependencies, ffacts.annotations = _function_dependencies(
                        node, source_bytes
                    )
                    ffacts.http_methods = _extract_django_fbv_methods(node, source_bytes)
                    ffacts.dispatches_to = (
                        _dispatched_views(
                            node.child_by_field_name("body"),
                            source_bytes,
                            facts.first_params.get(fn_name),
                            node.child_by_field_name("parameters"),
                        )
                        or []
                    )
                    seen_calls: set[str] = set()
                    f_stack = [node]
                    while f_stack:
                        f_curr = f_stack.pop()
                        if _is_auth_signal_node(f_curr, source_bytes):
                            ffacts.reads_auth_signals = True
                        if f_curr.type == "call":
                            fn = f_curr.child_by_field_name("function")
                            if fn is not None and fn.type in ("identifier", "attribute"):
                                fn_txt = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
                                if fn_txt and fn_txt not in seen_calls:
                                    seen_calls.add(fn_txt)
                                    ffacts.calls.append(fn_txt)
                                if fn_txt.endswith(".register"):
                                    a0 = _nth_positional_arg(f_curr, 0)
                                    a1 = _nth_positional_arg(f_curr, 1)
                                    if (
                                        a0 is not None
                                        and a0.type in ("identifier", "attribute")
                                        and a1 is not None
                                        and a1.type in ("identifier", "attribute")
                                    ):
                                        facts.admin_registrations.append(
                                            (
                                                _get_node_text(a0, source_bytes).rsplit(".", 1)[-1],
                                                re.sub(
                                                    r"\s+", "", _get_node_text(a1, source_bytes)
                                                ),
                                            )
                                        )
                        f_stack.extend(f_curr.children)
                    if (
                        fn_name in facts.functions
                        or fn_name in facts.bindings
                        or fn_name in facts.variables
                        or fn_name in facts.classes
                    ):
                        facts.rebound.add(fn_name)
                    facts.functions.setdefault(fn_name, ffacts)
        elif node.type == "class_definition" and module_level:
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                cls_name = _get_node_text(name_node, source_bytes)
                facts.symbol_lines.setdefault(cls_name, node.start_point[0] + 1)
                if (
                    cls_name in facts.classes
                    or cls_name in facts.bindings
                    or cls_name in facts.variables
                    or cls_name in facts.functions
                ):
                    facts.rebound.add(cls_name)
                facts.other_names.add(cls_name)
                bases: list[str] = []
                superclasses_node = node.child_by_field_name("superclasses")
                if superclasses_node is not None:
                    for c in superclasses_node.named_children:
                        if c.type in ("identifier", "attribute"):
                            bases.append(_get_node_text(c, source_bytes))
                        elif c.type == "subscript":
                            val = c.child_by_field_name("value")
                            if val is not None and val.type in ("identifier", "attribute"):
                                bases.append(_get_node_text(val, source_bytes))
                facts.classes[cls_name] = bases
                body = node.child_by_field_name("body")
                cls_dec_pairs = _decorator_wrapper_names_with_lines(
                    node, source_bytes, class_level=True
                )
                cls_decs = [d for d, _ in cls_dec_pairs]
                cls_dec_lines = {d: ln for d, ln in cls_dec_pairs}
                methods_set = facts.class_methods.setdefault(cls_name, set())
                for member in body.named_children if body is not None else ():
                    if member.type == "function_definition":
                        mname = member.child_by_field_name("name")
                        if mname is not None:
                            m_txt = _get_node_text(mname, source_bytes)
                            methods_set.add(m_txt)
                            if m_txt == "get_urls" and _has_django_url_imports(facts.bindings):
                                gcalls: list[Node] = []
                                gst = [member]
                                while gst:
                                    gc = gst.pop()
                                    if gc.type == "call":
                                        gcalls.append(gc)
                                    gst.extend(reversed(gc.children))
                                facts.admin_get_urls[cls_name] = gcalls
                        continue
                    if member.type == "expression_statement":
                        assign = next(
                            (c for c in member.named_children if c.type == "assignment"),
                            None,
                        )
                        if assign is not None:
                            left = assign.child_by_field_name("left")
                            right = assign.child_by_field_name("right")
                            if (
                                left is not None
                                and left.type == "identifier"
                                and _get_node_text(left, source_bytes) == "http_method_names"
                                and right is not None
                            ):
                                methods = _extract_http_method_names(right, source_bytes)
                                facts.class_http_method_names[cls_name] = methods
                        continue
                    member_def = member.child_by_field_name("definition")
                    if member.type == "decorated_definition" and member_def is not None:
                        member_name = member_def.child_by_field_name("name")
                        if member_name is not None:
                            mname_txt = _get_node_text(member_name, source_bytes)
                            if member_def.type == "function_definition":
                                methods_set.add(mname_txt)
                                for dec in member.children:
                                    if dec.type != "decorator":
                                        continue
                                    split = _split_decorator(dec, source_bytes)
                                    act_call: Node | None = None
                                    if (
                                        split is not None
                                        and split[1] == "action"
                                        and split[2] is not None
                                    ):
                                        act_call = split[2]
                                    elif split is None:
                                        d_expr = next(
                                            (c for c in dec.named_children if c.type != "comment"),
                                            None,
                                        )
                                        if d_expr is not None and d_expr.type == "call":
                                            d_fn = d_expr.child_by_field_name("function")
                                            if (
                                                d_fn is not None
                                                and _get_node_text(d_fn, source_bytes).rsplit(
                                                    ".", 1
                                                )[-1]
                                                == "action"
                                            ):
                                                act_call = d_expr
                                    if act_call is not None:
                                        detail_n = _get_call_kwarg(
                                            act_call, source_bytes, ("detail",)
                                        )
                                        is_detail = (
                                            detail_n is not None
                                            and _get_node_text(detail_n, source_bytes) == "True"
                                        )
                                        methods_n = _get_call_kwarg(
                                            act_call, source_bytes, ("methods",)
                                        )
                                        act_verbs: list[str] = []
                                        if methods_n is not None and methods_n.type in (
                                            "list",
                                            "tuple",
                                            "set",
                                        ):
                                            for elem in methods_n.named_children:
                                                mv = _extract_string_literal(elem, source_bytes)
                                                if mv and mv.strip().isalpha():
                                                    act_verbs.append(mv.strip().upper())
                                        if not act_verbs:
                                            act_verbs = ["GET"]
                                        url_path = (
                                            _get_call_kwarg_string(
                                                act_call, source_bytes, ("url_path",)
                                            )
                                            or mname_txt
                                        )
                                        facts.drf_actions.setdefault(cls_name, []).append(
                                            (mname_txt, act_verbs, is_detail, url_path)
                                        )
                            if mname_txt == "dispatch":
                                bound_cls = _names_bound_in(node, source_bytes)
                                for d, ln in _decorator_wrapper_names_with_lines(
                                    member_def, source_bytes
                                ):
                                    if _head(d) not in bound_cls:
                                        cls_decs.append(d)
                                        cls_dec_lines.setdefault(d, ln)
                if cls_decs:
                    facts.class_decorators[cls_name] = cls_decs
                    facts.class_decorator_lines[cls_name] = cls_dec_lines
                if body is not None:
                    stack.append((body, False, cls_name, None))
                continue
        elif node.type == "return_statement" and func_scope is not None:
            ret_expr = next((c for c in node.named_children if c.type != "comment"), None)
            if ret_expr is not None:
                if ret_expr.type == "identifier":
                    facts.factory_returns.setdefault(
                        func_scope, ("var", _get_node_text(ret_expr, source_bytes))
                    )
                elif ret_expr.type == "call":
                    rfn = ret_expr.child_by_field_name("function")
                    if rfn is not None and rfn.type in ("identifier", "attribute"):
                        facts.factory_returns.setdefault(
                            func_scope,
                            ("call", re.sub(r"\s+", "", _get_node_text(rfn, source_bytes))),
                        )
        nested = module_level and node.type not in ("function_definition", "class_definition")
        child_cls = (
            class_scope
            if node.type in ("decorated_definition", "block", "expression_statement")
            else None
        )
        child_func = func_scope
        if node.type == "function_definition":
            fn_n = node.child_by_field_name("name")
            child_func = _get_node_text(fn_n, source_bytes) if fn_n is not None else None
        stack.extend((child, nested, child_cls, child_func) for child in reversed(node.children))
    return facts


# Resolution targets: ("internal", module, name), ("module", module, ""),
# ("external", dotted, "").
_Target = tuple[str, str, str]
# (parent router target, mount attribute, literal prefix, mount-level dependencies)
_MountRecord = tuple[_Target | None, str, str | None, list[tuple[str, str, str]]]


def _map_evidence(ev: str, paths: dict[str, str]) -> str:
    """Map a ``module:line`` evidence string to ``file_path:line``; never leak a module name."""
    if not ev:
        return ""
    mod, sep, line = ev.rpartition(":")
    if not sep or not line.isdigit():
        return ""
    if mod in paths:
        return f"{paths[mod]}:{line}"
    if mod in paths.values():
        return ev
    return ""


def _merge_auth_pairs(pairs: list[tuple[str, str]]) -> tuple[list[str], list[str]]:
    """Deduplicate ``(symbol, evidence)`` pairs by symbol, preserving order."""
    seen: dict[str, str] = {}
    for sym, ev in pairs:
        if sym not in seen or (not seen[sym] and ev):
            seen[sym] = ev
    return list(seen.keys()), list(seen.values())


class _Resolver:
    """Resolve Python names across files through imports, without pattern matching."""

    def __init__(
        self,
        parser: Parser,
        repo_root: Path,
        file_records: list[dict[str, Any]],
        translate: Callable[[str, str, str], str],
        root_cache: dict[tuple[str, ...], bool],
    ) -> None:
        self.parser = parser
        self.repo_root = repo_root
        self.translate = translate
        self.root_cache = root_cache
        self.paths = {r["module"]: r["path"] for r in file_records if r.get("module")}
        self.cache: dict[str, _ModuleFacts | None] = {}
        self.mounts: dict[_Target, list[_MountRecord]] = {}
        self._base_cache: dict[str, list[str]] = {}
        self._return_type_cache: dict[str, tuple[bool, str] | None] = {}
        self._guard_reader = PythonReader()
        self._neutral: dict[tuple[str, str, bool], bool] = {}
        self._local_names: dict[tuple[str, int], set[str]] = {}
        self._drf: DrfReader | None = None
        self._drf_cache: dict[tuple[str | None, ...], tuple[list[str], list[str], str | None]] = {}

    def replaced(self, module: str, name: str, depth: int = 0) -> bool:
        """Whether any module ``name`` is imported through may have replaced it."""
        facts = self.facts(module)
        if facts is None or depth > MAX_RESOLVE_DEPTH:
            return depth > MAX_RESOLVE_DEPTH
        head, _, rest = name.partition(".")
        if facts.replaced(name) or (bound := facts.bindings.get(head)) is None:
            return facts.replaced(name)
        dotted = self.translate(bound, facts.project, self.paths.get(facts.module, ""))
        parts = (f"{dotted}.{rest}" if rest else dotted).split(".")
        for i in range(len(parts) - 1, 0, -1):
            if (mod := ".".join(parts[:i])) in self.paths:
                return self.replaced(mod, ".".join(parts[i:]), depth + 1)
        return False

    def guard_target(self, name: str, module: str) -> ResolvedTarget | None:
        """Resolve a guard or helper name; the login resolver's ``file_path`` is a module here."""
        mod_facts = self.facts(module)
        if self.replaced(module, name):
            return None
        obj, _, attr = name.rpartition(".")
        if attr == "login_required" and (t := self.resolve_django_symbol(module, obj)):
            facts = self.facts(t[1]) if t[0] == "internal" else None
            if facts is not None and t[2] in facts.rebound:
                return None
            callee = facts.variables.get(t[2]) if facts else None
            cls = self.resolve(t[1], callee) if callee else None
            if cls and cls[0] == "external" and cls[1].startswith("flask_httpauth."):
                return ResolvedTarget("library", library_name="flask_httpauth", options={})
        target = self.login_target(module, name)
        if target is None and mod_facts is not None:
            if name in {"request", "session", "g", "abort"} and "flask" in mod_facts.star_imports:
                return ResolvedTarget("library", library_name=f"flask.{name}")
            if name == "current_user" and "flask_login" in mod_facts.star_imports:
                return ResolvedTarget("library", library_name="flask_login.current_user")
            return None
        if target is None or target[0] == "module":
            return None
        if target[0] == "external":
            return ResolvedTarget("library", library_name=target[1])
        facts = self.facts(target[1])
        if facts is not None and target[2] in facts.rebound:
            return None
        source = facts.source_bytes if facts else None
        return ResolvedTarget("function", None, target[1], source, target[2])

    def login_target(self, module: str, name: str, depth: int = 0) -> _Target | None:
        """Resolve a guard name; a module next to the importing script wins over a library."""
        target = self.resolve_django_symbol(module, name)
        if target is not None and target[0] == "external":
            mod, _, symbol = target[1].rpartition(".")
            beside = ".".join([*module.split(".")[:-1], mod])
            if beside in self.paths:
                if depth > MAX_RESOLVE_DEPTH or self.replaced(beside, symbol):
                    return None
                return self.login_target(beside, symbol, depth + 1)
        return target

    def library_login(self, module: str, name: str) -> str | None:
        """The library login decorator that ``name`` surely is, not one of the project's own."""
        facts = self.facts(module)
        if facts is None or self.replaced(module, name):
            return None
        head = _head(name)
        if re.search(rb"\b(globals|locals|exec)\s*\(", facts.source_bytes) or re.search(
            rf"\bsetattr\s*\(\s*{re.escape(head)}\b".encode(), facts.source_bytes
        ):
            return None
        known = LIBRARY_LOGINS | LIBRARY_ASKS.keys()
        target = self.login_target(module, name)
        if target is not None:
            return target[1] if target[0] == "external" and target[1] in known else None
        pkg = module.split(".")[:-1]
        mods = facts.star_imports - {"flask"}
        if any(m in self.paths or ".".join([*pkg, m]) in self.paths for m in mods):
            return None
        stars = {f"{m}.{name}" for m in mods}
        return min(stars) if stars and stars <= known else None

    @cached_property
    def hooks(self) -> HookReader:
        """The Flask request hooks of the whole project."""
        found = {m: self.facts(m) for m, path in self.paths.items() if not is_test_path(path)}
        return HookReader(self, {m: f.source_bytes for m, f in found.items() if f})

    @cached_property
    def outer_reader(self) -> OuterReader:
        return OuterReader(self)

    def neutral(self, module: str, text: str, flask: bool = False) -> bool:
        """Whether a decorator surely leaves the login guards below it in force."""
        key = (module, text, flask)
        if key not in self._neutral:
            vet = self.hooks.harmless if flask else None
            self._neutral[key] = self.outer_reader.neutral(module, text, vet)
        return self._neutral[key]

    def login_guards(self, module: str, decorators: list[str], flask: bool = False) -> list[str]:
        """The decorators among ``decorators`` that always refuse an anonymous caller.

        ``decorators`` is in source order. One that may undo a guard hides every one below it.
        """
        return [s for s, _ in self.login_guards_with_evidence(module, decorators, flask)]

    def login_guards_with_evidence(
        self,
        module: str,
        decorators: list[str],
        flask: bool = False,
        dec_lines: dict[str, str] | None = None,
    ) -> list[tuple[str, str]]:
        """Like :meth:`login_guards`, returning ``(symbol, file:line)`` pairs."""
        for i, text in enumerate(decorators[:-1]):
            if not self.neutral(module, text, flask) and not self.login_guards(
                module, [text], flask
            ):
                decorators = decorators[: i + 1]
                break
        self._guard_reader.vet = self.hooks.harmless if flask and decorators else None
        try:
            guards, guard_raw, known = [], {}, []
            for text in decorators:
                head = re.split(r"[(#]", text, maxsplit=1)[0]
                name = re.sub(r"\s+", "", head)
                called = text[len(head) :].lstrip().startswith("(")
                lib = self.library_login(module, name)
                guard = GuardRef(name, module, text if called else None)
                if lib is None:
                    guards.append(guard)
                    guard_raw.setdefault(name, text)
                elif lib in LIBRARY_LOGINS or self._asks(lib, guard):
                    at = (dec_lines or {}).get(text, "") or (dec_lines or {}).get(name, "")
                    known.append((lib.rpartition(".")[2], at))
            res = resolve_guards(guards, self.guard_target, reader=self._guard_reader)
            pairs: list[tuple[str, str]] = []
            for idx, sym in enumerate(res.auth_symbols):
                raw_ev = res.auth_evidence[idx] if idx < len(res.auth_evidence) else ""
                ev = _map_evidence(raw_ev, self.paths)
                if not ev and dec_lines:
                    t = self.guard_target(sym, module)
                    if t is not None and t.kind == "library":
                        raw_t = guard_raw.get(sym, sym)
                        ev = dec_lines.get(raw_t, "") or dec_lines.get(sym, "")
                pairs.append((sym, ev))
            syms, evs = _merge_auth_pairs([*pairs, *known])
            return list(zip(syms, evs, strict=True))
        finally:
            self._guard_reader.vet = None

    def _asks(self, lib: str, guard: GuardRef) -> bool:
        """Whether the argument of a library decorator refuses a stranger."""

        def target(name: str, module: str) -> ResolvedTarget | None:
            if name == guard.name:
                return ResolvedTarget("library", library_name=lib, options={})
            return self.guard_target(name, module)

        return bool(resolve_guards([guard], target, reader=self._guard_reader).auth_symbols)

    def class_guards(self, cls: Cls, only: str = "") -> list[str]:
        """Login decorators on a Django view class or its ``dispatch``, or the one called so."""
        return [s for s, _ in self.class_guards_with_evidence(cls, only)]

    def class_guards_with_evidence(self, cls: Cls, only: str = "") -> list[tuple[str, str]]:
        """Like :meth:`class_guards`, returning ``(symbol, file:line)`` pairs."""
        facts = self.facts(cls[0])
        texts = facts.class_decorators.get(cls[1], []) if facts else []
        fp = self.paths.get(cls[0], "")
        raw_lines = facts.class_decorator_lines.get(cls[1], {}) if facts else {}
        dec_lines = {t: f"{fp}:{ln}" for t, ln in raw_lines.items()} if fp else {}
        name = re.compile(rf"([\w.]+\.)?({'|'.join(_DJANGO_AUTH_WRAPPERS)})\b")
        return self.login_guards_with_evidence(
            cls[0],
            [t for t in texts if name.match(t) and only in {"", re.sub(r"\s+", "", t)}],
            dec_lines=dec_lines,
        )

    def bound_locally(self, module: str, node: Node, name: str) -> bool:
        """Whether a function or class around ``node`` has its own ``name``."""
        facts, scope = self.facts(module), node.parent
        while facts is not None and scope is not None:
            if scope.type in ("function_definition", "class_definition"):
                key = (module, scope.start_byte)
                if key not in self._local_names:
                    self._local_names[key] = _names_bound_in(scope, facts.source_bytes)
                if name in self._local_names[key]:
                    return True
            scope = scope.parent
        return False

    def django_view_guards(self, module: str, name: str) -> list[str]:
        """Login decorators on a Django view function."""
        return [s for s, _ in self.django_view_guards_with_evidence(module, name)]

    def django_view_guards_with_evidence(self, module: str, name: str) -> list[tuple[str, str]]:
        """Like :meth:`django_view_guards`, returning ``(symbol, file:line)`` pairs."""
        facts = self.facts(module)
        if facts is None or name in facts.rebound or (fn := facts.functions.get(name)) is None:
            return []
        fp = self.paths.get(module, "")
        dec_lines = {t: f"{fp}:{ln}" for t, ln in fn.decorator_lines.items()} if fp else {}
        return self.login_guards_with_evidence(module, fn.decorator_texts, dec_lines=dec_lines)

    def drf_reader(self) -> DrfReader:
        """The reader for Django REST views, with the project's settings files loaded."""
        if self._drf is None:
            drf = DrfReader(self.guard_target, self._drf_dotted, [])
            for module, path in self.paths.items():
                fp = self.repo_root / path
                raw = fp.read_bytes() if fp.is_file() and not is_test_path(path) else b""
                drf.texts[module] = raw
                drf.patched |= {(a or b).decode() for a, b in PATCHES.findall(raw)}
                if b"__set_name__" in raw and PATCHES.search(raw):
                    drf.patched.add("*")
                if re.search(rb"\bREST_FRAMEWORK\b", raw):
                    drf.settings.append(module)
                    drf._decl(module, "", raw)
            drf.learn()
            for module, raw in drf.texts.items():
                drf._decl(module, "", raw)
                drf.look(module)
            self._drf = drf
        return self._drf

    def _drf_dotted(self, name: str) -> Cls | None:
        """The class a settings string such as ``"app.permissions.IsOwner"`` names."""
        mod, _, cls = name.rpartition(".")
        for settings in self.drf_reader().settings:
            facts = self.facts(settings)
            target = self.resolve_django_module(mod, facts) if facts and mod else None
            if target and target[0] == "module" and (found := self.facts(target[1])):
                if found.replaced(cls):
                    return None
                self.drf_reader()._decl(target[1], "", found.source_bytes)
                return target[1], cls
        return "", name

    def drf_login(
        self, view: Cls, method: str, action: str | None = None, given: Given = ("", [])
    ) -> tuple[list[str], str | None]:
        """Permissions of a Django REST view that always refuse an anonymous caller."""
        syms, _, reason = self.drf_login_with_evidence(view, method, action, given)
        return syms, reason

    def drf_login_with_evidence(
        self, view: Cls, method: str, action: str | None = None, given: Given = ("", [])
    ) -> tuple[list[str], list[str], str | None]:
        """Like :meth:`drf_login`, also returning mapped ``file:line`` evidence."""
        key = (*view, method, action, given[0], *(f"{k}={v.text!r}" for k, v in given[1]))
        if key not in self._drf_cache:
            facts = self.facts(view[0])
            if facts is None or facts.replaced(view[1]):
                return [], [], None
            target = ResolvedTarget("function", None, view[0], facts.source_bytes, view[1])
            syms, raw_evs, reason = self.drf_reader().login_with_evidence(
                target, method, action, given
            )
            evs = [_map_evidence(ev, self.paths) for ev in raw_evs]
            self._drf_cache[key] = (syms, evs, reason)
        return self._drf_cache[key]

    def raw_return_type(self, fqname: str) -> tuple[bool, str] | None:
        """Return raw ``(is_class_factory, type_text)`` annotation for ``fqname``."""
        mod_name, sep, local_qual = fqname.rpartition(".")
        if not sep:
            return None
        if mod_name not in self.paths and "." in mod_name:
            mod2, sep2, cls_name = mod_name.rpartition(".")
            if sep2 and mod2 in self.paths:
                mod_name = mod2
                local_qual = f"{cls_name}.{local_qual}"
        facts = self.facts(mod_name)
        return facts.return_types.get(local_qual) if facts is not None else None

    def resolve_class_attr_class(
        self, class_fq: str, attr: str, known_fqnames: set[str]
    ) -> str | None:
        """Resolve a class attribute assigned a constructor call (e.g. ``objects = Mgr()``)."""
        visited: set[str] = set()
        queue = [class_fq]
        for _ in range(6):
            if not queue:
                break
            next_queue: list[str] = []
            for cur_fq in queue:
                if cur_fq in visited:
                    continue
                visited.add(cur_fq)
                m_name, sep, c_name = cur_fq.rpartition(".")
                if not sep:
                    continue
                facts = self.facts(m_name)
                if facts is not None and (c_name, attr) in facts.class_attr_nodes:
                    attr_node = facts.class_attr_nodes[(c_name, attr)]
                    if attr_node.type == "call":
                        fn_n = attr_node.child_by_field_name("function")
                        if fn_n is not None and fn_n.type in ("identifier", "attribute"):
                            fn_text = _get_node_text(fn_n, facts.source_bytes).strip()
                            target = self.resolve(m_name, fn_text)
                            cls_fq = self.fqname(target, "")
                            if cls_fq and cls_fq in known_fqnames and self.is_class(cls_fq):
                                return cls_fq
                    return None
                next_queue.extend(b for b in self.class_bases(cur_fq) if b not in visited)
            queue = next_queue
        return None

    def resolve_return_type(self, fqname: str, known_fqnames: set[str]) -> tuple[bool, str] | None:
        """Resolve ``fqname``'s return annotation to ``(is_class_factory, class_fq)``."""
        if fqname in self._return_type_cache:
            return self._return_type_cache[fqname]
        result: tuple[bool, str] | None = None
        mod_name, sep, local_qual = fqname.rpartition(".")
        if sep:
            if mod_name not in self.paths and "." in mod_name:
                mod2, sep2, cls_name = mod_name.rpartition(".")
                if sep2 and mod2 in self.paths:
                    mod_name = mod2
                    local_qual = f"{cls_name}.{local_qual}"
            facts = self.facts(mod_name)
            if facts is not None:
                ret = facts.return_types.get(local_qual)
                if ret is not None:
                    is_factory, type_text = ret
                    target = self.resolve(mod_name, type_text)
                    cls_fq = self.fqname(target, "")
                    if cls_fq and cls_fq in known_fqnames and self.is_class(cls_fq):
                        result = (is_factory, cls_fq)
        self._return_type_cache[fqname] = result
        return result

    def is_class(self, fqname: str) -> bool:
        """Return True when ``fqname`` refers to a known module-level class."""
        mod_name, sep, cls_name = fqname.rpartition(".")
        if not sep or not cls_name:
            return False
        facts = self.facts(mod_name)
        return facts is not None and cls_name in facts.classes

    def class_bases(self, class_fq: str) -> list[str]:
        """Resolve direct base class fqnames for ``class_fq``."""
        cached = self._base_cache.get(class_fq)
        if cached is not None:
            return cached
        mod_name, sep, cls_name = class_fq.rpartition(".")
        if not sep or not cls_name:
            self._base_cache[class_fq] = []
            return []
        facts = self.facts(mod_name)
        if facts is None or cls_name not in facts.classes:
            self._base_cache[class_fq] = []
            return []
        bases: list[str] = []
        for base_text in facts.classes[cls_name]:
            target = self.resolve(mod_name, base_text)
            bases.append(self.fqname(target, f"{mod_name}.{base_text}"))
        self._base_cache[class_fq] = bases
        return bases

    def resolve_class_member(self, class_fq: str, attr: str, known_fqnames: set[str]) -> str | None:
        """Resolve ``class_fq.attr`` directly or via unambiguous inherited bases."""
        direct = f"{class_fq}.{attr}"
        if direct in known_fqnames:
            return direct
        visited = {class_fq}
        queue = [b for b in self.class_bases(class_fq) if b not in visited]
        for _ in range(6):
            if not queue:
                break
            next_queue: list[str] = []
            matches: list[str] = []
            for base_fq in queue:
                if base_fq in visited:
                    continue
                visited.add(base_fq)
                cand = f"{base_fq}.{attr}"
                if cand in known_fqnames:
                    matches.append(cand)
                else:
                    next_queue.extend(b for b in self.class_bases(base_fq) if b not in visited)
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                return None
            queue = next_queue
        return None

    def facts(self, module: str) -> _ModuleFacts | None:
        if module not in self.cache:
            self.cache[module] = None
            path = self.paths.get(module)
            if path is not None:
                try:
                    source_bytes = (self.repo_root / path).read_bytes()
                except OSError:
                    return None
                stored, importable, is_package, project = _module_info(
                    self.repo_root, path, self.root_cache
                )
                tree = self.parser.parse(source_bytes)
                self.cache[module] = _gather_module_facts(
                    tree.root_node, source_bytes, stored, importable, is_package, project
                )
        return self.cache[module]

    def resolve(self, module: str, text: str, depth: int = 0) -> _Target | None:
        """Resolve a (dotted) name as seen from inside ``module``."""
        facts = self.facts(module)
        if facts is None or not text or depth > MAX_RESOLVE_DEPTH:
            return None
        head, _, rest = text.partition(".")
        if head in facts.variables or head in facts.functions or head in facts.other_names:
            # Attributes of a local object are not followed.
            return None if rest else ("internal", module, head)
        target = facts.bindings.get(head)
        if target is None:
            return None
        dotted = self.translate(target, facts.project, self.paths.get(facts.module, ""))
        return self.resolve_dotted(f"{dotted}.{rest}" if rest else dotted, depth + 1)

    def resolve_dotted(self, dotted: str, depth: int = 0) -> _Target | None:
        parts = dotted.split(".")
        for i in range(len(parts), 0, -1):
            module = ".".join(parts[:i])
            if module in self.paths:
                rest = ".".join(parts[i:])
                if not rest:
                    return ("module", module, "")
                return self.resolve(module, rest, depth)
        return ("external", dotted, "")

    def _resolve_instance_class(self, module: str, obj_text: str) -> tuple[str, str] | None:
        """Resolve a class or class-instance expression to ``(cls_module, cls_name)``."""
        obj_target = self.resolve(module, obj_text)
        if obj_target is not None and obj_target[0] == "internal":
            obj_mod, obj_name = obj_target[1], obj_target[2]
            obj_facts = self.facts(obj_mod)
            if obj_facts is None:
                return None
            if obj_name in obj_facts.classes:
                return (obj_mod, obj_name)
            callee = obj_facts.variables.get(obj_name)
            callee_mod = obj_mod
        elif obj_target is None and "." not in obj_text:
            mod_facts = self.facts(module)
            callee = mod_facts.scoped_calls.get(obj_text) if mod_facts is not None else None
            callee_mod = module
        else:
            return None

        if not callee:
            return None
        callee_target = self.resolve(callee_mod, callee)
        if callee_target is None or callee_target[0] != "internal":
            return None
        c_mod, c_name = callee_target[1], callee_target[2]
        c_facts = self.facts(c_mod)
        if c_facts is None:
            return None
        if c_name in c_facts.classes:
            return (c_mod, c_name)
        ret = c_facts.return_types.get(c_name)
        if ret is not None:
            ret_target = self.resolve(c_mod, ret[1])
            if ret_target is not None and ret_target[0] == "internal":
                r_facts = self.facts(ret_target[1])
                if r_facts is not None and ret_target[2] in r_facts.classes:
                    return (ret_target[1], ret_target[2])
        return None

    def _resolve_class_attr_string(
        self, cls_mod: str, cls_name: str, attr: str, depth: int
    ) -> str | None:
        """Resolve a string attribute default on ``cls_mod.cls_name`` or its bases."""
        cls_fq = f"{cls_mod}.{cls_name}"
        visited: set[str] = set()
        queue = [cls_fq]
        for _ in range(6):
            if not queue:
                break
            next_queue: list[str] = []
            for cur_fq in queue:
                if cur_fq in visited:
                    continue
                visited.add(cur_fq)
                m_name, sep, c_name = cur_fq.rpartition(".")
                if not sep:
                    continue
                facts = self.facts(m_name)
                if facts is not None and (c_name, attr) in facts.class_attr_nodes:
                    return self.resolve_string_expr(
                        m_name,
                        facts.class_attr_nodes[(c_name, attr)],
                        facts.source_bytes,
                        depth + 1,
                    )
                next_queue.extend(b for b in self.class_bases(cur_fq) if b not in visited)
            queue = next_queue
        return None

    def resolve_string_constant(self, module: str, expr_text: str, depth: int = 0) -> str | None:
        """Resolve a module-level, imported, or class/instance string constant expression."""
        if depth > MAX_RESOLVE_DEPTH or not expr_text:
            return None
        target = self.resolve(module, expr_text)
        if target is not None and target[0] == "internal":
            facts = self.facts(target[1])
            if facts is None:
                return None
            if target[2] in facts.string_constants:
                return facts.string_constants[target[2]]
            expr_node = facts.string_const_nodes.get(target[2])
            if expr_node is not None:
                return self.resolve_string_expr(target[1], expr_node, facts.source_bytes, depth + 1)
            return None

        obj_text, dot, attr = expr_text.rpartition(".")
        if not dot or not attr:
            return None
        cls_info = self._resolve_instance_class(module, obj_text)
        if cls_info is None:
            return None
        return self._resolve_class_attr_string(cls_info[0], cls_info[1], attr, depth)

    def resolve_string_expr(
        self, module: str, node: Node | None, source_bytes: bytes, depth: int = 0
    ) -> str | None:
        """Resolve a string literal, constant/attribute ref, f-string, or ``+`` concat."""
        if node is None or depth > MAX_RESOLVE_DEPTH:
            return None
        while node is not None and node.type == "parenthesized_expression":
            node = node.named_children[0] if node.named_children else None
        if node is None:
            return None

        lit = _extract_string_literal(node, source_bytes)
        if lit is not None:
            return lit

        if node.type == "concatenated_string":
            parts: list[str] = []
            for child in node.named_children:
                if child.type == "comment":
                    continue
                part = self.resolve_string_expr(module, child, source_bytes, depth + 1)
                if part is None:
                    return None
                parts.append(part)
            return "".join(parts) if parts else None

        if node.type == "string":
            parts = []
            raw = False
            for child in node.children:
                if child.type == "string_start":
                    prefix = _get_node_text(child, source_bytes).lower()
                    if "b" in prefix:
                        return None
                    raw = "r" in prefix
                elif child.type == "string_content":
                    content = _string_content_value(child, source_bytes, raw)
                    if content is None:
                        return None
                    parts.append(content)
                elif child.type == "interpolation":
                    if any(
                        c.type in ("format_specifier", "type_conversion") for c in child.children
                    ):
                        return None
                    expr = child.child_by_field_name("expression")
                    val = self.resolve_string_expr(module, expr, source_bytes, depth + 1)
                    if val is None:
                        return None
                    parts.append(val)
            return "".join(parts)

        if node.type == "binary_operator":
            op = node.child_by_field_name("operator")
            if op is not None and _get_node_text(op, source_bytes) == "+":
                left_val = self.resolve_string_expr(
                    module, node.child_by_field_name("left"), source_bytes, depth + 1
                )
                if left_val is None:
                    return None
                right_val = self.resolve_string_expr(
                    module, node.child_by_field_name("right"), source_bytes, depth + 1
                )
                if right_val is None:
                    return None
                return left_val + right_val
            return None

        if node.type in ("identifier", "attribute"):
            expr_text = re.sub(r"\s+", "", _get_node_text(node, source_bytes))
            return self.resolve_string_constant(module, expr_text, depth + 1)

        return None

    def resolve_route_path_expr(
        self, module: str, node: Node | None, source_bytes: bytes
    ) -> str | None:
        """Resolve a route path expression, stripping an unresolvable prefix in ``prefix + lit``."""
        resolved = self.resolve_string_expr(module, node, source_bytes)
        if resolved is not None:
            return resolved
        curr = node
        while curr is not None and curr.type == "parenthesized_expression":
            curr = curr.named_children[0] if curr.named_children else None
        if curr is not None and curr.type == "binary_operator":
            op = curr.child_by_field_name("operator")
            if op is not None and _get_node_text(op, source_bytes) == "+":
                right_val = self.resolve_string_expr(
                    module, curr.child_by_field_name("right"), source_bytes
                )
                if right_val is not None:
                    return right_val
        return None

    def resolve_django_module(self, mod_str: str, facts: _ModuleFacts) -> _Target | None:
        """Resolve a Django dotted module path, stripping a package-root prefix if needed."""
        translated = self.translate(mod_str, facts.project, self.paths.get(facts.module, ""))
        target = self.resolve_dotted(translated)
        if target is not None and target[0] in ("module", "internal"):
            return target
        if "." in mod_str:
            pkg, rest = mod_str.split(".", 1)
            t2 = self.translate(rest, facts.project, self.paths.get(facts.module, ""))
            cand = self.resolve_dotted(t2)
            if cand is not None and cand[0] in ("module", "internal"):
                cand_path = self.paths.get(cand[1], "").replace("\\", "/")
                if pkg == facts.project or cand_path.startswith(f"{pkg}/"):
                    return cand
        return target

    def _resolve_star_import_symbol(
        self, module: str, sym: str, depth: int = 0, seen: frozenset[str] = frozenset()
    ) -> _Target | None:
        """Follow ``from <mod> import *`` chains to the module defining ``sym``."""
        if depth > MAX_RESOLVE_DEPTH or module in seen:
            return None
        facts = self.facts(module)
        if facts is None:
            return None
        if sym in facts.classes or sym in facts.functions or sym in facts.variables:
            return ("internal", module, sym)
        if not facts.star_imports:
            return None
        next_seen = seen | {module}
        for raw_mod in sorted(facts.star_imports):
            if raw_mod.startswith("."):
                dots = len(raw_mod) - len(raw_mod.lstrip("."))
                tail = raw_mod[dots:]
                pkg_parts = facts.importable.split(".")
                if not facts.is_package:
                    pkg_parts = pkg_parts[:-1]
                up = dots - 1
                if up > len(pkg_parts):
                    continue
                base = pkg_parts[: len(pkg_parts) - up] if up else pkg_parts
                abs_mod = ".".join([*base, tail]) if tail else ".".join(base)
            else:
                abs_mod = raw_mod
            cand_t = self.resolve_django_module(abs_mod, facts)
            if cand_t is None or cand_t[0] not in ("module", "internal"):
                continue
            cand_mod = cand_t[1]
            hit = self._resolve_star_import_symbol(cand_mod, sym, depth + 1, next_seen)
            if hit is not None:
                return hit
            cand_facts = self.facts(cand_mod)
            if cand_facts is not None and sym in cand_facts.bindings:
                res = self.resolve_django_symbol(cand_mod, sym, depth + 1)
                if res is not None and res[0] == "internal":
                    return res
        return None

    def resolve_django_symbol(self, module: str, text: str, depth: int = 0) -> _Target | None:
        """Resolve ``text`` in ``module``, falling back to package-root stripped Django modules."""
        if depth > MAX_RESOLVE_DEPTH:
            return None
        target = self.resolve(module, text, depth)
        if target is not None and target[0] == "internal":
            return target
        if target is None and "." not in text:
            star_hit = self._resolve_star_import_symbol(module, text, depth + 1)
            if star_hit is not None:
                return star_hit
        mod_facts = self.facts(module)
        if mod_facts is None:
            return target
        fq = target[1] if target is not None and target[0] == "external" else ""
        if not fq:
            head, *rest = text.split(".", 1)
            bound = mod_facts.bindings.get(head)
            if bound:
                fq = f"{bound}.{rest[0]}" if rest else bound
        if "." in fq:
            mod_part, sym_part = fq.rsplit(".", 1)
            pkg_t = self.resolve_django_module(mod_part, mod_facts)
            if pkg_t is not None and pkg_t[0] in ("module", "internal"):
                star_hit = self._resolve_star_import_symbol(pkg_t[1], sym_part, depth + 1)
                if star_hit is not None:
                    return star_hit
                pkg_facts = self.facts(pkg_t[1])
                if pkg_t[1] != module and pkg_facts is not None and sym_part in pkg_facts.bindings:
                    bound_hit = self.resolve_django_symbol(pkg_t[1], sym_part, depth + 1)
                    if bound_hit is not None and bound_hit[0] == "internal":
                        return bound_hit
                return ("internal", pkg_t[1], sym_part)
            stripped_hit = self._resolve_stripped_prefix_symbol(mod_part, sym_part, module, depth)
            if stripped_hit is not None:
                return stripped_hit
        return target

    def _resolve_stripped_prefix_symbol(
        self, mod_part: str, sym_part: str, module: str, depth: int
    ) -> _Target | None:
        """Resolve ``pkg.rest`` imports whose leading package is outside the indexed tree.

        Only succeeds when ``rest`` is an internal module that defines or re-exports ``sym_part``,
        so unrelated external imports never get attributed to local files.
        """
        if "." not in mod_part:
            return None
        rest = mod_part.split(".", 1)[1]
        cand = self.resolve_dotted(rest)
        if cand is None or cand[0] not in ("module", "internal") or cand[1] == module:
            return None
        star_hit = self._resolve_star_import_symbol(cand[1], sym_part, depth + 1)
        if star_hit is not None:
            return star_hit
        cand_facts = self.facts(cand[1])
        if cand_facts is not None and sym_part in cand_facts.bindings:
            bound_hit = self.resolve_django_symbol(cand[1], sym_part, depth + 1)
            if bound_hit is not None and bound_hit[0] == "internal":
                return bound_hit
        return None

    def resolve_factory_return(self, target: _Target, depth: int = 0) -> _Target | None:
        """Resolve an internal factory function target to its returned router/app target."""
        if target[0] != "internal" or depth > MAX_RESOLVE_DEPTH:
            return None
        facts = self.facts(target[1])
        if facts is None:
            return None
        ret = facts.factory_returns.get(target[2])
        if ret is None:
            return None
        ret_kind, ret_val = ret
        if ret_kind == "var":
            if (target[2], ret_val) in facts.local_vars:
                callee = facts.local_vars[(target[2], ret_val)]
                if callee:
                    fn_t = self.resolve_django_symbol(target[1], callee, depth + 1)
                    if fn_t is not None and fn_t[0] == "internal":
                        sub_ret = self.resolve_factory_return(fn_t, depth + 1)
                        if sub_ret is not None:
                            return sub_ret
                return ("internal", target[1], f"{target[2]}::{ret_val}")
            sym_t = self.resolve_django_symbol(target[1], ret_val, depth + 1)
            return sym_t if sym_t is not None and sym_t[0] == "internal" else None
        if ret_kind == "call":
            fn_t = self.resolve_django_symbol(target[1], ret_val, depth + 1)
            if fn_t is not None and fn_t[0] == "internal":
                return self.resolve_factory_return(fn_t, depth + 1)
        return None

    def _resolve_local_target(
        self, module: str, receiver: str, func_scope: str | None, depth: int = 0
    ) -> _Target | None:
        """Resolve a function-local variable to its local or factory-returned target."""
        if func_scope is None or "." in receiver:
            return None
        facts = self.facts(module)
        if facts is None or (func_scope, receiver) not in facts.local_vars:
            return None
        callee = facts.local_vars[(func_scope, receiver)]
        if callee:
            fn_t = self.resolve_django_symbol(module, callee, depth + 1)
            if fn_t is not None and fn_t[0] == "internal":
                ret_t = self.resolve_factory_return(fn_t, depth + 1)
                if ret_t is not None:
                    return ret_t
        return ("internal", module, f"{func_scope}::{receiver}")

    def resolve_mount_target(
        self, module: str, receiver: str, func_scope: str | None = None
    ) -> _Target | None:
        """Resolve ``receiver`` to a mount-graph target, including factory locals and helpers."""
        local_t = self._resolve_local_target(module, receiver, func_scope)
        if local_t is not None:
            return local_t
        target = self.resolve_django_symbol(module, receiver)
        if target is not None:
            return target
        if "." not in receiver:
            cand: _Target = ("internal", module, receiver)
            if cand in self.mounts:
                return cand
            facts = self.facts(module)
            if facts is not None and receiver in facts.first_params.values():
                return cand
        return None

    def is_url_resolver_class(
        self, target: _Target | None, seen: frozenset[tuple[str, str]] = frozenset()
    ) -> bool:
        """Return True when ``target`` is or subclasses ``django.urls.resolvers.URLResolver``."""
        if target is None:
            return False
        if target[0] == "external":
            return target[1] in _DJANGO_URL_RESOLVER_TARGETS
        if target[0] != "internal":
            return False
        key = (target[1], target[2])
        if key in seen:
            return False
        cls_facts = self.facts(target[1])
        if cls_facts is None:
            return False
        for base in cls_facts.classes.get(target[2], ()):
            if self.is_url_resolver_class(
                self.resolve_django_symbol(target[1], base), seen | {key}
            ):
                return True
        return False

    def factory_kind(self, module: str, callee: str, depth: int = 0) -> str | None:
        """Kind of the object a factory call creates, or ``None`` when unresolved."""
        target = self.resolve_django_symbol(module, callee, depth + 1)
        if target is None:
            return None
        if target[0] == "external":
            return FRAMEWORK_FACTORIES.get(target[1])
        if target[0] != "internal" or depth > MAX_RESOLVE_DEPTH:
            return None
        stack = [(target[1], target[2])]
        seen: set[tuple[str, str]] = set()
        while stack:
            mod_k, cls_k = stack.pop()
            if (mod_k, cls_k) in seen:
                continue
            seen.add((mod_k, cls_k))
            cls_facts = self.facts(mod_k)
            if cls_facts is None:
                continue
            for base in cls_facts.classes.get(cls_k, ()):
                bt = self.resolve_django_symbol(mod_k, base, depth + 1)
                if bt is not None and bt[0] == "external":
                    fk = FRAMEWORK_FACTORIES.get(bt[1])
                    if fk in ("ninja", "drf_router"):
                        return fk
                elif bt is not None and bt[0] == "internal":
                    stack.append((bt[1], bt[2]))
        return None

    def drf_router_routes(
        self, target: _Target
    ) -> tuple[list[tuple[str, dict[str, str]]], list[tuple[str, bool]]] | None:
        """Return parsed ``(static_routes, dynamic_routes)`` for a DRF router subclass."""
        if target[0] != "internal":
            return None
        facts = self.facts(target[1])
        if facts is None:
            return None
        if "::" in target[2]:
            fn_name, _, var_name = target[2].partition("::")
            callee = facts.local_vars.get((fn_name, var_name))
        else:
            callee = facts.variables.get(target[2])
        if not callee:
            return None
        cls_t = self.resolve_django_symbol(target[1], callee)
        if cls_t is None or cls_t[0] != "internal":
            return None
        queue: list[tuple[str, str]] = [(cls_t[1], cls_t[2])]
        seen: set[tuple[str, str]] = set()
        while queue:
            mod_k, cls_k = queue.pop(0)
            if (mod_k, cls_k) in seen:
                continue
            seen.add((mod_k, cls_k))
            cls_facts = self.facts(mod_k)
            if cls_facts is None:
                continue
            routes_node = cls_facts.class_attr_nodes.get((cls_k, "routes"))
            if routes_node is not None:
                return _parse_drf_router_routes(routes_node, cls_facts.source_bytes)
            for base in cls_facts.classes.get(cls_k, ()):
                bt = self.resolve_django_symbol(mod_k, base)
                if bt is not None and bt[0] == "internal" and (bt[1], bt[2]) not in seen:
                    queue.append((bt[1], bt[2]))
        return None

    def target_kind(self, target: _Target, depth: int = 0) -> str | None:
        """Classify a resolved target as a framework receiver kind.

        ``None`` when the target does not resolve to a known framework receiver.
        """
        kind, where, name = target
        if kind == "external":
            return CLICK_MODULE if where == "click" else None
        if kind != "internal":
            return None
        facts = self.facts(where)
        if facts is None:
            return None
        if "::" in name:
            fn_name, _, var_name = name.partition("::")
            callee = facts.local_vars.get((fn_name, var_name))
            if not callee:
                return None
            fk = self.factory_kind(where, callee, depth)
            if fk is not None:
                return fk
            if depth < MAX_RESOLVE_DEPTH:
                fn_t = self.resolve_django_symbol(where, callee, depth + 1)
                if fn_t is not None and fn_t[0] == "internal":
                    ret_t = self.resolve_factory_return(fn_t, depth + 1)
                    if ret_t is not None:
                        return self.target_kind(ret_t, depth + 1)
            return None
        if name in facts.variables:
            callee = facts.variables[name]
            return self.factory_kind(where, callee, depth) if callee else None
        function = facts.functions.get(name)
        if function is not None:
            for receiver, attr in function.decorators:
                if attr == "group" and self.receiver_kind(
                    where, receiver, depth + 1, scoped=False
                ) in (CLICK_MODULE, "click"):
                    return "click"
        return None

    def receiver_kind(
        self,
        module: str,
        receiver: str,
        depth: int = 0,
        scoped: bool = True,
        func_scope: str | None = None,
    ) -> str | None:
        """Kind of a decorator receiver; ``None`` when it cannot be resolved."""
        facts = self.facts(module)
        if facts is None or depth > MAX_RESOLVE_DEPTH:
            return None
        local_t = self._resolve_local_target(module, receiver, func_scope, depth)
        if local_t is not None:
            tk = self.target_kind(local_t, depth)
            if tk is not None:
                return tk
        callee = facts.scoped_calls.get(receiver)
        if scoped and callee is not None and receiver not in facts.variables:
            return self.factory_kind(module, callee, depth)
        target = self.resolve_django_symbol(module, receiver, depth)
        return None if target is None else self.target_kind(target, depth)

    def record_mount(
        self,
        parent_target: _Target | None,
        target: _Target,
        mount_kind: str,
        prefix: str | None,
        deps: list[tuple[str, str, str]],
    ) -> None:
        """Record that ``parent_target`` mounts ``target`` with an optional ``prefix`` and deps."""
        mounts = self.mounts.setdefault(target, [])
        entry = (parent_target, mount_kind, prefix, deps)
        if entry not in mounts:
            mounts.append(entry)

    def get_router_prefix(self, target: _Target) -> str:
        if target[0] != "internal":
            return ""
        facts = self.facts(target[1])
        if facts is None:
            return ""
        if "::" in target[2]:
            fn_name, _, var_name = target[2].partition("::")
            key = (fn_name, var_name)
            prefix = facts.local_router_prefixes.get(key)
            if prefix is not None:
                return prefix
            prefix_node = facts.local_router_prefix_nodes.get(key)
            if prefix_node is not None:
                resolved = self.resolve_string_expr(target[1], prefix_node, facts.source_bytes)
                if resolved is not None:
                    facts.local_router_prefixes[key] = resolved
                    return resolved
            return ""
        prefix = facts.router_prefixes.get(target[2])
        if prefix is not None:
            return prefix
        prefix_node = facts.router_prefix_nodes.get(target[2])
        if prefix_node is not None:
            resolved = self.resolve_string_expr(target[1], prefix_node, facts.source_bytes)
            if resolved is not None:
                facts.router_prefixes[target[2]] = resolved
                return resolved
        return ""

    def get_router_dependencies(self, target: _Target) -> list[tuple[str, str, str]]:
        if target[0] != "internal":
            return []
        facts = self.facts(target[1])
        if facts is None:
            return []
        if "::" in target[2]:
            fn_name, _, var_name = target[2].partition("::")
            raw_deps = facts.local_router_dependencies.get((fn_name, var_name), [])
        else:
            raw_deps = facts.router_dependencies.get(target[2], [])
        return [(marker, text, target[1]) for marker, text in raw_deps]

    def get_effective_mount_variants(
        self, target: _Target, visited: frozenset[_Target] = frozenset()
    ) -> list[tuple[list[str], list[tuple[str, str, str]], list[_Target]]]:
        """Resolve a router's prefixes, dependencies, and mount chain per mount variant.

        Flask's ``register_blueprint(url_prefix=...)`` overrides the blueprint's own
        ``url_prefix`` (only an omitted value falls back to it), whereas FastAPI's
        ``include_router(prefix=...)`` prepends to ``APIRouter(prefix=...)``.
        """
        if target in visited or target[0] != "internal":
            return [([], [], [])]

        def_prefix = self.get_router_prefix(target)
        def_deps = self.get_router_dependencies(target)

        mount_list = self.mounts.get(target)
        if not mount_list:
            prefixes = [def_prefix] if def_prefix else []
            return [(prefixes, def_deps, [target])]

        variants: list[tuple[list[str], list[tuple[str, str, str]], list[_Target]]] = []
        for parent_target, mount_kind, mount_prefix, mount_deps in mount_list:
            if parent_target is not None and parent_target[0] == "internal":
                parent_variants = self.get_effective_mount_variants(
                    parent_target, visited | {target}
                )
            else:
                parent_variants = [([], [], [])]

            for parent_prefixes, parent_deps, parent_chain in parent_variants:
                prefixes = [*parent_prefixes]
                if mount_kind in ("register_blueprint", "add_namespace"):
                    effective = def_prefix if mount_prefix is None else mount_prefix
                    if effective:
                        prefixes.append(effective)
                else:
                    if mount_prefix:
                        prefixes.append(mount_prefix)
                    if def_prefix:
                        prefixes.append(def_prefix)
                variants.append(
                    (prefixes, parent_deps + mount_deps + def_deps, [*parent_chain, target])
                )

        return variants

    def get_effective_prefixes_and_deps(
        self, target: _Target, visited: frozenset[_Target] = frozenset()
    ) -> list[tuple[list[str], list[tuple[str, str, str]]]]:
        """Resolve a router's prefixes and dependencies across all mount chains."""
        return [
            (prefixes, deps)
            for prefixes, deps, _ in self.get_effective_mount_variants(target, visited)
        ]

    @cached_property
    def app_middlewares(self) -> dict[_Target, list[MiddlewareReg]]:
        """Map resolved app/router targets to their registered middlewares/hooks."""
        out: dict[_Target, list[MiddlewareReg]] = {}
        for mod, path in self.paths.items():
            if is_test_path(path):
                continue
            facts = self.facts(mod)
            if facts is None or not facts.middleware_registrations:
                continue
            for recv_name, fscope, kind, target_text, line in facts.middleware_registrations:
                target = self.resolve_mount_target(mod, recv_name, func_scope=fscope)
                if target is None or target[0] != "internal":
                    continue
                out.setdefault(target, []).append(
                    MiddlewareReg(mod, kind, target_text, line, func_scope=fscope)
                )
        return out

    def mount_chain_middlewares(
        self,
        module: str,
        receiver: str,
        func_scope: str | None = None,
        chain: list[_Target] | None = None,
    ) -> list[MiddlewareReg]:
        """Collect all middlewares/``before_request`` hooks along ``receiver``'s mount chain."""
        if chain is not None:
            found: list[MiddlewareReg] = []
            seen_regs: set[MiddlewareReg] = set()
            for cur in reversed(chain):
                if cur[0] != "internal":
                    continue
                for reg in self.app_middlewares.get(cur, ()):
                    if reg not in seen_regs:
                        seen_regs.add(reg)
                        found.append(reg)
            return found
        target = self.resolve_mount_target(module, receiver, func_scope=func_scope)
        if target is None or target[0] != "internal":
            return []
        found = []
        seen_regs = set()
        stack = [target]
        visited: set[_Target] = set()
        while stack:
            cur = stack.pop()
            if cur in visited or cur[0] != "internal":
                continue
            visited.add(cur)
            for reg in self.app_middlewares.get(cur, ()):
                if reg not in seen_regs:
                    seen_regs.add(reg)
                    found.append(reg)
            for parent_target, _, _, _ in self.mounts.get(cur, []):
                if parent_target is not None and parent_target[0] == "internal":
                    stack.append(parent_target)
        return found

    def mount_chain_deps_mutated(
        self,
        module: str,
        receiver: str,
        func_scope: str | None = None,
        chain: list[_Target] | None = None,
    ) -> bool:
        if chain is not None:
            return any(
                cur[0] == "internal" and self.fastapi.deps_mutated_target(cur) for cur in chain
            )
        target = self.resolve_mount_target(module, receiver, func_scope=func_scope)
        if target is None or target[0] != "internal":
            return self.fastapi.deps_mutated(module, receiver)
        stack = [target]
        visited: set[_Target] = set()
        while stack:
            cur = stack.pop()
            if cur in visited or cur[0] != "internal":
                continue
            visited.add(cur)
            if self.fastapi.deps_mutated_target(cur):
                return True
            for parent_target, _, _, _ in self.mounts.get(cur, []):
                if parent_target is not None and parent_target[0] == "internal":
                    stack.append(parent_target)
        return False

    def get_effective_route_variants(
        self, module: str, receiver: str, route_path: str, func_scope: str | None = None
    ) -> list[tuple[str, list[tuple[str, str, str]], list[_Target]]]:
        target = self.resolve_mount_target(module, receiver, func_scope=func_scope)
        if target is None or target[0] != "internal":
            return [(route_path, [], [])]
        return [
            (_join_route_paths(*prefixes, route_path), deps, chain)
            for prefixes, deps, chain in self.get_effective_mount_variants(target)
        ]

    def get_effective_route_paths_and_deps(
        self, module: str, receiver: str, route_path: str, func_scope: str | None = None
    ) -> list[tuple[str, list[tuple[str, str, str]]]]:
        return [
            (full_path, deps)
            for full_path, deps, _ in self.get_effective_route_variants(
                module, receiver, route_path, func_scope=func_scope
            )
        ]

    def is_django_command_class(
        self,
        module: str,
        class_name: str,
        seen: frozenset[tuple[str, str]] = frozenset(),
    ) -> bool:
        """Return True if ``module.class_name`` subclasses Django's ``BaseCommand``."""
        key = (module, class_name)
        if key in seen:
            return False
        facts = self.facts(module)
        if facts is None:
            return False
        for base in facts.classes.get(class_name, ()):
            base_target = self.resolve(module, base)
            if base_target is None:
                continue
            if base_target[0] == "external" and base_target[1] in _DJANGO_BASE_COMMAND_TARGETS:
                return True
            if base_target[0] == "internal" and self.is_django_command_class(
                base_target[1], base_target[2], seen | {key}
            ):
                return True
        return False

    def is_flask_restx_resource_class(
        self,
        module: str,
        class_name: str,
        seen: frozenset[tuple[str, str]] = frozenset(),
    ) -> bool:
        """Return True if ``module.class_name`` subclasses Flask-RESTX/RESTPlus ``Resource``."""
        key = (module, class_name)
        if key in seen:
            return False
        facts = self.facts(module)
        if facts is None:
            return False
        for base in facts.classes.get(class_name, ()):
            base_target = self.resolve(module, base)
            if base_target is None:
                continue
            if base_target[0] == "external" and base_target[1] in _FLASK_RESTX_RESOURCE_TARGETS:
                return True
            if base_target[0] == "internal" and self.is_flask_restx_resource_class(
                base_target[1], base_target[2], seen | {key}
            ):
                return True
        return False

    def resolve_dependency_fqname(self, module: str, text: str) -> str:
        """Resolve a dependency expression (stripping call arguments) to an fqname."""
        symbol = text.split("(", 1)[0].strip() if "(" in text else text
        return self.fqname(self.resolve(module, symbol), symbol)

    def _is_argparse_target(
        self,
        module: str,
        callee_text: str,
        seen: frozenset[tuple[str, str]] = frozenset(),
    ) -> bool:
        """Whether calling ``callee_text`` in ``module`` constructs an argparse.ArgumentParser."""
        target = self.resolve(module, callee_text)
        if target is None:
            return False
        if target[0] == "external":
            return target[1] == "argparse.ArgumentParser"
        if target[0] != "internal":
            return False
        key = (target[1], target[2])
        if key in seen:
            return False
        facts = self.facts(target[1])
        if facts is None:
            return False
        func = facts.functions.get(target[2])
        if func is None:
            return False
        next_seen = seen | {key}
        return any(
            self._is_argparse_target(target[1], call_fn, next_seen) for call_fn in func.calls
        )

    def _is_argparse_variable(self, module: str, var_name: str) -> bool:
        facts = self.facts(module)
        if facts is None:
            return False
        callee = facts.variables.get(var_name)
        return bool(callee) and self._is_argparse_target(module, callee)

    def is_argparse_receiver(
        self,
        module: str,
        parse_call: Node,
        source_bytes: bytes,
        parent_by_id: Mapping[int, Node | None] | None = None,
    ) -> bool:
        """Whether ``parse_call``'s receiver is an ArgumentParser or builder result."""
        fn_node = parse_call.child_by_field_name("function")
        if fn_node is None or fn_node.type != "attribute":
            return False
        expr_node = fn_node.child_by_field_name("object")
        if expr_node is None:
            return False
        if expr_node.type == "call":
            fn = expr_node.child_by_field_name("function")
            if fn is None or fn.type not in ("identifier", "attribute"):
                return False
            callee_text = re.sub(r"\s+", "", _get_node_text(fn, source_bytes))
            return self._is_argparse_target(module, callee_text)
        if expr_node.type in ("identifier", "attribute"):
            text = re.sub(r"\s+", "", _get_node_text(expr_node, source_bytes))
            local_bindings = _enclosing_local_bindings(
                parse_call, source_bytes, parent_by_id=parent_by_id
            )
            head = text.split(".", 1)[0]
            if head in local_bindings:
                if expr_node.type == "identifier":
                    callee = local_bindings[head]
                    return bool(callee) and self._is_argparse_target(module, callee)
                return False
            target = self.resolve(module, text)
            if target is not None and target[0] == "internal":
                return self._is_argparse_variable(target[1], target[2])
        return False

    def alias_dependencies(self, module: str, name: str) -> list[tuple[str, str, str]]:
        """``(marker, dependency_text, alias_module)`` for an ``Annotated`` alias name."""
        target = self.resolve(module, name)
        if target is None or target[0] != "internal":
            return []
        facts = self.facts(target[1])
        deps = facts.aliases.get(target[2], []) if facts is not None else []
        return [(marker, text, target[1]) for marker, text in deps]

    def function_dependencies(
        self, module: str, function: _FunctionFacts
    ) -> list[tuple[str, str, str]]:
        """``(marker, dependency_text, module_to_resolve_in)`` for a function's
        signature, including dependencies declared through ``Annotated`` aliases."""
        found = [(marker, text, module) for marker, text in function.dependencies]
        for name in function.annotations:
            found.extend(self.alias_dependencies(module, name))
        return found

    def parameter_dependencies(self, module: str, param: Node) -> list[tuple[str, str, str]]:
        """What one parameter depends on, as :meth:`function_dependencies` gives it."""
        facts = self.facts(module)
        source = facts.source_bytes if facts else b""
        found = [(marker, text, module) for marker, text, _ in _dependency_calls(param, source)]
        node = param.child_by_field_name("type")
        name = re.sub(r"\s+", "", _get_node_text(node, source)) if node is not None else ""
        return found + self.alias_dependencies(module, name)

    @cached_property
    def fastapi(self) -> FastApiLogins:
        """The FastAPI login dependencies of the whole project."""
        found = {m: self.facts(m) for m, path in self.paths.items() if not is_test_path(path)}
        return FastApiLogins(self, {m: f.source_bytes for m, f in found.items() if f})

    def is_auth_dependency(self, module: str, marker: str, text: str) -> bool:
        """Whether ``Depends(x)`` or ``Security(x)`` surely refuses a caller with no login."""
        return self.auth_dependency_evidence(module, marker, text)[0]

    def auth_dependency_evidence(self, module: str, marker: str, text: str) -> tuple[bool, str]:
        """Like :meth:`is_auth_dependency`, also returning mapped ``file:line`` evidence."""
        if not self.fastapi.marker(module, marker):
            return False, ""
        ok, raw_ev = self.fastapi.refuses_with_evidence(module, text)
        return ok, (_map_evidence(raw_ev, self.paths) if ok else "")

    def classify_fastapi_dependency(
        self,
        module: str,
        text: str,
        path: frozenset[tuple[str, str]] = frozenset(),
    ) -> str | None:
        """Return ``None`` if a FastAPI dependency is proven non-login, else a reason."""
        if not text:
            return AUTH_REASON_UNRESOLVED_GUARD
        if "(" in text:
            return AUTH_REASON_UNRESOLVED_GUARD
        target = self.resolve(module, text)
        if target is None:
            return AUTH_REASON_UNRESOLVED_GUARD
        if target[0] == "external":
            if target[1].rsplit(".", 1)[-1] == "OAuth2PasswordRequestForm":
                return None
            return AUTH_REASON_UNRESOLVED_GUARD
        if target[0] != "internal":
            return AUTH_REASON_UNRESOLVED_GUARD
        key = (target[1], target[2])
        if key in path:
            return None
        facts = self.facts(target[1])
        function = facts.functions.get(target[2]) if facts is not None else None
        if function is None or function.reads_auth_signals:
            return AUTH_REASON_UNRESOLVED_GUARD
        for marker, dep, where in self.function_dependencies(target[1], function):
            if marker.rsplit(".", 1)[-1] != "Depends":
                return AUTH_REASON_UNRESOLVED_GUARD
            sub_reason = self.classify_fastapi_dependency(where, dep, path | {key})
            if sub_reason is not None:
                return sub_reason
        return None

    @staticmethod
    def fqname(target: _Target | None, fallback: str) -> str:
        if target is None:
            return fallback
        kind, where, name = target
        return f"{where}.{name}" if kind == "internal" else where


class _VarScope:
    """Lexical variable-to-class binding scope keyed by effective source byte offset."""

    def __init__(self, parent: _VarScope | None = None) -> None:
        self.parent = parent
        self.bindings: dict[str, list[tuple[int, str | None, bool, bool]]] = {}

    def bind(
        self,
        name: str,
        class_fq: str | None,
        effective_byte: int,
        *,
        is_factory: bool = False,
        is_queryset: bool = False,
    ) -> None:
        if name:
            self.bindings.setdefault(name, []).append(
                (effective_byte, class_fq, is_factory, is_queryset)
            )

    def lookup_local_entry(self, name: str, at_byte: int) -> tuple[bool, int, str | None]:
        entries = self.bindings.get(name)
        if entries:
            matched = [e for e in entries if e[0] <= at_byte]
            if matched:
                b, cls_fq, is_f, is_qs = matched[-1]
                return True, b, (None if (is_f or is_qs) else cls_fq)
        return False, -1, None

    def lookup_local(self, name: str, at_byte: int) -> tuple[bool, str | None]:
        found, _, cls_fq = self.lookup_local_entry(name, at_byte)
        return found, cls_fq

    def lookup(self, name: str, at_byte: int) -> tuple[bool, str | None]:
        found, cls_fq = self.lookup_local(name, at_byte)
        if found:
            return True, cls_fq
        if self.parent is not None:
            return self.parent.lookup(name, at_byte)
        return False, None

    def lookup_factory(self, name: str, at_byte: int) -> tuple[bool, str | None]:
        """Look up a class-factory (``Type[Cls]``) variable binding."""
        entries = self.bindings.get(name)
        if entries:
            matched = [e for e in entries if e[0] <= at_byte]
            if matched:
                _, cls_fq, is_f, _ = matched[-1]
                return True, (cls_fq if is_f else None)
        if self.parent is not None:
            return self.parent.lookup_factory(name, at_byte)
        return False, None

    def lookup_queryset(self, name: str, at_byte: int) -> tuple[bool, str | None]:
        """Look up a Django ``QuerySet[Model]`` variable binding."""
        entries = self.bindings.get(name)
        if entries:
            matched = [e for e in entries if e[0] <= at_byte]
            if matched:
                _, cls_fq, _, is_qs = matched[-1]
                return True, (cls_fq if is_qs else None)
        if self.parent is not None:
            return self.parent.lookup_queryset(name, at_byte)
        return False, None


def _extract_django_pattern_call(
    call_node: Node,
    module_name: str,
    source_bytes: bytes,
    resolver: _Resolver,
) -> tuple[str, Node] | None:
    """Extract ``(normalized_route, view_node)`` from a Django URL pattern or resolver call."""
    fn_node = call_node.child_by_field_name("function")
    if fn_node is None:
        return None
    fn_text = re.sub(r"\s+", "", _get_node_text(fn_node, source_bytes))
    target = resolver.resolve_django_symbol(module_name, fn_text)
    if target is None:
        return None
    if target[0] == "external" and target[1] in _DJANGO_PATH_TARGETS:
        is_regex = False
    elif target[0] == "external" and target[1] in _DJANGO_RE_PATH_TARGETS:
        is_regex = True
    elif resolver.is_url_resolver_class(target):
        pat_node = _get_call_kwarg(call_node, source_bytes, ("pattern",)) or _nth_positional_arg(
            call_node, 0
        )
        urlconf_node = _get_call_kwarg(
            call_node, source_bytes, ("urlconf_name",)
        ) or _nth_positional_arg(call_node, 1)
        if pat_node is None or urlconf_node is None:
            return None
        is_regex = False
        if pat_node.type == "call":
            p_fn = pat_node.child_by_field_name("function")
            if (
                p_fn is not None
                and _get_node_text(p_fn, source_bytes).rsplit(".", 1)[-1] == "RegexPattern"
            ):
                is_regex = True
            pat_node = _nth_positional_arg(pat_node, 0)
        raw_pat = _extract_string_literal(pat_node, source_bytes) or resolver.resolve_string_expr(
            module_name, pat_node, source_bytes
        )
        if raw_pat is None:
            return None
        return _normalize_django_route(raw_pat, is_regex=is_regex), urlconf_node
    else:
        return None

    route_node = _get_call_kwarg(call_node, source_bytes, ("route", "regex"))
    if route_node is None:
        route_node = _nth_positional_arg(call_node, 0)
    view_node = _get_call_kwarg(call_node, source_bytes, ("view",))
    if view_node is None:
        view_node = _nth_positional_arg(call_node, 1)
    if route_node is None or view_node is None:
        return None

    raw_route = _extract_string_literal(route_node, source_bytes)
    if raw_route is None:
        raw_route = resolver.resolve_string_expr(module_name, route_node, source_bytes)
    if raw_route is None and is_regex and route_node.type == "string":
        # f-string regex like ``rf"^(?P<id>{HexUUIDConverter.regex})/$"``: replace
        # unresolvable ``{expr}`` inside named groups with ``[^/]+`` so group names survive.
        raw_route = _extract_fstring_regex_fallback(route_node, module_name, source_bytes, resolver)
    if raw_route is None:
        return None
    return _normalize_django_route(raw_route, is_regex=is_regex), view_node


def _extract_fstring_regex_fallback(
    node: Node, module_name: str, source_bytes: bytes, resolver: _Resolver
) -> str | None:
    """Fallback for f-string ``re_path`` patterns with unresolvable regex interpolations."""
    parts: list[str] = []
    raw = False
    for child in node.children:
        if child.type == "string_start":
            raw = "r" in _get_node_text(child, source_bytes).lower()
        elif child.type == "string_content":
            content = _string_content_value(child, source_bytes, raw)
            if content is None:
                return None
            parts.append(content)
        elif child.type == "interpolation":
            expr = child.child_by_field_name("expression")
            val = resolver.resolve_string_expr(module_name, expr, source_bytes)
            parts.append(val if val is not None else "[^/]+")
    return "".join(parts) if parts else None


def _django_include_arg(
    node: Node,
    module_name: str,
    source_bytes: bytes,
    resolver: _Resolver,
) -> Node | None:
    """Return the target argument node if ``node`` is a Django ``include(...)`` or resolver."""
    if node.type == "attribute":
        txt = re.sub(r"\s+", "", _get_node_text(node, source_bytes))
        if txt.endswith(".urls"):
            recv_t = resolver.resolve_django_symbol(module_name, txt[: -len(".urls")])
            if (
                recv_t is not None
                and recv_t[0] == "internal"
                and resolver.target_kind(recv_t) in ("drf_router", "ninja")
            ):
                return node
        return None
    if node.type != "call":
        return None
    fn_node = node.child_by_field_name("function")
    if fn_node is None:
        return None
    fn_text = re.sub(r"\s+", "", _get_node_text(fn_node, source_bytes))
    target = resolver.resolve_django_symbol(module_name, fn_text)
    if target is not None and target[0] == "external" and target[1] in _DJANGO_INCLUDE_TARGETS:
        arg = _get_call_kwarg(node, source_bytes, ("arg",))
        return arg if arg is not None else _nth_positional_arg(node, 0)
    if resolver.is_url_resolver_class(target):
        return _get_call_kwarg(node, source_bytes, ("urlconf_name",)) or _nth_positional_arg(
            node, 1
        )
    return None


def _resolve_django_include_targets(
    arg_node: Node,
    module_name: str,
    source_bytes: bytes,
    resolver: _Resolver,
    facts: _ModuleFacts,
) -> list[_Target]:
    """Resolve ``include(...)`` target(s) to ``("internal", mod, pattern_var)`` targets."""
    curr = _unwrap_django_include_arg(arg_node)

    mod_str = _extract_string_literal(curr, source_bytes)
    if mod_str is None and curr.type not in ("list", "tuple"):
        mod_str = resolver.resolve_string_expr(module_name, curr, source_bytes)
    if mod_str is not None:
        target = resolver.resolve_django_module(mod_str, facts)
        if target is not None and target[0] == "module":
            return [("internal", target[1], "urlpatterns")]
        if target is not None and target[0] == "internal":
            return [target]
        return []

    if curr.type in ("list", "tuple"):
        inline_key = f"__inline_{curr.start_byte}"
        if inline_key in facts.django_pattern_nodes:
            return [("internal", module_name, inline_key)]
        return []

    if curr.type in ("identifier", "attribute"):
        txt = re.sub(r"\s+", "", _get_node_text(curr, source_bytes))
        if curr.type == "attribute" and txt.endswith(".urls"):
            recv_txt = txt[: -len(".urls")]
            recv_t = resolver.resolve_django_symbol(module_name, recv_txt)
            if recv_t is not None and recv_t[0] == "internal":
                rk = resolver.target_kind(recv_t)
                if rk in ("drf_router", "ninja"):
                    return [recv_t]
        if "." not in txt and txt in facts.django_pattern_nodes:
            return [("internal", module_name, txt)]
        target = resolver.resolve(module_name, txt)
        if target is not None and target[0] == "external":
            mod_t = resolver.resolve_django_module(target[1], facts)
            if mod_t is not None and mod_t[0] in ("module", "internal"):
                target = mod_t
            else:
                target = resolver.resolve_django_symbol(module_name, txt)
        if target is not None and target[0] == "module":
            return [("internal", target[1], "urlpatterns")]
        if target is not None and target[0] == "internal":
            return [target]
    return []


def _django_as_view_target(node: Node, source_bytes: bytes) -> Node | None:
    """Return ``X`` when ``node`` is an ``X.as_view(...)`` call."""
    if node.type != "call":
        return None
    fn_node = node.child_by_field_name("function")
    if fn_node is None or fn_node.type != "attribute":
        return None
    attr_node = fn_node.child_by_field_name("attribute")
    if attr_node is None or _get_node_text(attr_node, source_bytes) != "as_view":
        return None
    return fn_node.child_by_field_name("object")


def _extract_http_method_names(node: Node, source_bytes: bytes) -> frozenset[str] | None:
    """Return uppercased HTTP verbs from a literal ``http_method_names`` sequence, or ``None``."""
    if node.type not in ("list", "tuple", "set"):
        return None
    verbs: set[str] = set()
    for elem in node.named_children:
        if elem.type == "comment":
            continue
        lit = _extract_string_literal(elem, source_bytes)
        if lit is None:
            return None
        norm = lit.strip().lower()
        if norm in HTTP_VERB_ATTRS:
            verbs.add(norm.upper())
    return frozenset(verbs) if verbs else None


def _cbv_class_verbs(
    target_mod: str,
    target_name: str,
    resolver: _Resolver,
) -> list[str]:
    """Derive concrete HTTP verbs from a Django/DRF/aiohttp CBV class hierarchy."""
    found: set[str] = set()
    restriction: frozenset[str] | None = None
    restriction_decided = False
    seen: set[tuple[str, str]] = set()

    def _walk(cls_key: tuple[str, str]) -> None:
        nonlocal restriction, restriction_decided
        cls_facts = resolver.facts(cls_key[0])
        if cls_key in seen or cls_facts is None:
            return
        seen.add(cls_key)
        if not restriction_decided and cls_key[1] in cls_facts.class_http_method_names:
            restriction = cls_facts.class_http_method_names[cls_key[1]]
            restriction_decided = True
        for m in cls_facts.class_methods.get(cls_key[1], ()):
            if m in HTTP_VERB_ATTRS:
                found.add(m.upper())
        for base in cls_facts.classes.get(cls_key[1], ()):
            base_short = base.rsplit(".", 1)[-1]
            if base_short in _DJANGO_CBV_DEFAULT_VERBS:
                found.update(_DJANGO_CBV_DEFAULT_VERBS[base_short])
            base_target = resolver.resolve_django_symbol(cls_key[0], base)
            if base_target is not None and base_target[0] == "internal":
                _walk((base_target[1], base_target[2]))

    _walk((target_mod, target_name))
    if restriction is not None:
        found &= restriction
    order = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
    ordered = [v for v in order if v in found]
    return ordered or ["ANY"]


def _resolve_django_view(
    view_node: Node,
    module_name: str,
    source_bytes: bytes,
    resolver: _Resolver,
) -> tuple[str, str, list[str], list[str], list[str]] | None:
    """Resolve a Django view or CBV to ``(name, fqname, auth_symbols, auth_evidence, methods)``."""
    curr = view_node
    auth_pairs: list[tuple[str, str]] = []
    wrapper_methods: list[str] = []
    wrappers: list[str] = []
    wrapper_lines: dict[str, str] = {}
    url_path = resolver.paths.get(module_name, "")
    for _ in range(6):
        if curr.type != "call":
            break
        fn_node = curr.child_by_field_name("function")
        if fn_node is None:
            break
        if _django_as_view_target(curr, source_bytes) is not None:
            break
        args_node = curr.child_by_field_name("arguments")
        call_args = (
            [c for c in args_node.named_children if c.type != "comment"] if args_node else []
        )
        if len(call_args) != 1 or call_args[0].type == "keyword_argument":
            break
        text = _get_node_text(fn_node, source_bytes)
        wrappers.append(text)
        if url_path:
            wrapper_lines.setdefault(text, f"{url_path}:{fn_node.start_point[0] + 1}")
        if not wrapper_methods:
            wrapper_methods = _extract_django_decorator_methods(fn_node, source_bytes)
        curr = call_args[0]

    auth_pairs += resolver.login_guards_with_evidence(
        module_name, wrappers, dec_lines=wrapper_lines
    )
    # A URLconf wrapper that may undo a guard hides those of the view too.
    kept = all(resolver.neutral(module_name, w) for w in wrappers)

    as_view_actions: list[str] = []
    as_view_target = _django_as_view_target(curr, source_bytes)
    if as_view_target is not None:
        arg0 = _nth_positional_arg(curr, 0)
        if arg0 is not None and arg0.type == "dictionary":
            for pair in arg0.named_children:
                if pair.type == "pair":
                    k = _extract_string_literal(pair.child_by_field_name("key"), source_bytes)
                    if k and k.strip().lower() in HTTP_VERB_ATTRS:
                        as_view_actions.append(k.strip().upper())
        curr = as_view_target
    if curr.type not in ("identifier", "attribute"):
        return None
    txt = re.sub(r"\s+", "", _get_node_text(curr, source_bytes))
    if as_view_target is None and txt.endswith(".urls"):
        return None
    trusted = kept and not resolver.replaced(module_name, txt)
    target = resolver.resolve_django_symbol(module_name, txt)
    if target is not None and target[0] == "external":
        short = target[1].rsplit(".", 1)[-1]
        if as_view_target is not None and short in _DJANGO_CBV_DEFAULT_VERBS:
            auth_symbols, auth_evidence = _merge_auth_pairs(auth_pairs)
            return (
                short,
                target[1],
                auth_symbols,
                auth_evidence,
                wrapper_methods or list(_DJANGO_CBV_DEFAULT_VERBS[short]),
            )
    if target is None or target[0] != "internal":
        return None
    target_mod, target_name = target[1], target[2]
    target_facts = resolver.facts(target_mod)
    is_cbv = as_view_target is not None or (
        target_facts is not None and target_name in target_facts.classes
    )
    trusted = trusted and not (target_facts is not None and target_facts.replaced(target_name))
    if target_facts is not None and trusted:
        guards = resolver.django_view_guards_with_evidence(target_mod, target_name)
        fn_facts = target_facts.functions.get(target_name)
        if not guards and fn_facts is not None:
            views = [
                None if resolver.replaced(target_mod, v) else resolver.resolve(target_mod, v)
                for v in fn_facts.dispatches_to
            ]
            found = [
                resolver.django_view_guards_with_evidence(v[1], v[2]) if v else [] for v in views
            ]
            guards = [p for pairs in found for p in pairs] if all(found) else []
        auth_pairs.extend(guards)
    if is_cbv and trusted:
        given = {k for k, _ in _as_view_call(view_node, source_bytes)}
        view = target_mod, target_name
        logins = class_logins_with_evidence(
            resolver.drf_reader(), view, resolver.class_guards_with_evidence, given
        )
        auth_pairs.extend(
            (sym, _map_evidence(ev, resolver.paths) if ev else "") for sym, ev in logins
        )
    auth_symbols, auth_evidence = _merge_auth_pairs(auth_pairs)
    if as_view_actions:
        methods = as_view_actions
    elif wrapper_methods:
        methods = wrapper_methods
    elif is_cbv:
        methods = _cbv_class_verbs(target_mod, target_name, resolver)
    elif (
        target_facts is not None
        and (target_fn := target_facts.functions.get(target_name)) is not None
        and target_fn.http_methods
    ):
        methods = list(target_fn.http_methods)
    else:
        methods = ["ANY"]
    return (
        target_name.rsplit(".", 1)[-1],
        f"{target_mod}.{target_name}",
        auth_symbols,
        auth_evidence,
        methods,
    )


def _drf_status(symbols: list[str], reason: str | None) -> dict[str, str | None]:
    if symbols:
        return {"auth_status": AUTH_STATUS_PROTECTED}
    return {
        "auth_status": AUTH_STATUS_NOT_DETERMINED if reason else None,
        "auth_status_reason": reason,
    }


def _as_view_call(node: Node, source_bytes: bytes) -> list[tuple[str, Node]]:
    """The keyword arguments of the ``as_view()`` call in ``node``; ``()`` marks each wrapper."""
    given: list[tuple[str, Node]] = []
    while node.type == "call" and _django_as_view_target(node, source_bytes) is None:
        wrapper, inner = node.child_by_field_name("function"), _nth_positional_arg(node, 0)
        if wrapper is None or inner is None:
            return [("*", node)]
        given.append(("()", wrapper))
        node = inner
    args = node.child_by_field_name("arguments")
    for a in args.named_children if args is not None else ():
        name, value = a.child_by_field_name("name"), a.child_by_field_name("value")
        if a.type == "keyword_argument" and name is not None and value is not None:
            given.append((_get_node_text(name, source_bytes), value))
        elif a.type in {"dictionary_splat", "list_splat"}:
            given.append(("*", a))
    return given


def _scan_django_includes(module_name: str, resolver: _Resolver) -> None:
    """Record ``django_include`` mounts from a module's ``urlpatterns``/pattern lists."""
    facts = resolver.facts(module_name)
    if facts is None:
        return
    for var_name, api_var in facts.ninja_url_links:
        if var_name != "urlpatterns" and var_name not in facts.django_pattern_nodes:
            continue
        api_target = resolver.resolve_django_symbol(module_name, api_var)
        if api_target is not None and api_target[0] == "internal":
            resolver.record_mount(
                ("internal", module_name, var_name), api_target, "django_include", "", []
            )
    if not facts.django_pattern_nodes:
        return
    for var_name, call_nodes in facts.django_pattern_nodes.items():
        parent_target: _Target = ("internal", module_name, var_name)
        for call_node in call_nodes:
            extracted = _extract_django_pattern_call(
                call_node, module_name, facts.source_bytes, resolver
            )
            if extracted is None:
                continue
            prefix, view_node = extracted
            inc_arg = _django_include_arg(
                view_node, module_name, facts.source_bytes, resolver
            ) or _django_include_arg(call_node, module_name, facts.source_bytes, resolver)
            if inc_arg is None:
                continue
            for child_target in _resolve_django_include_targets(
                inc_arg, module_name, facts.source_bytes, resolver, facts
            ):
                resolver.record_mount(parent_target, child_target, "django_include", prefix, [])


class PythonPlugin(LanguagePlugin):
    """Tier 2 tree-sitter plugin for Python per spec section 4."""

    def __init__(self) -> None:
        self.language = Language(tspython.language())
        self._parser_local = threading.local()
        self._root_cache: dict[tuple[str, ...], bool] = {}
        self._mount_lock = threading.Lock()
        self._mount_cache: dict[
            tuple[str, tuple[tuple[str, str], ...]], dict[_Target, list[_MountRecord]]
        ] = {}

    @property
    def parser(self) -> Parser:
        p = getattr(self._parser_local, "parser", None)
        if p is None:
            p = Parser(self.language)
            self._parser_local.parser = p
        return p

    @property
    def name(self) -> str:
        return "python"

    def api_signature_hash(self, rel: str, data: bytes) -> str | None:
        """Return a hash of a Python file's cross-file type surface."""
        tree = self.parser.parse(data)
        return py_api_signature_hash(tree.root_node)

    def importers_of(
        self,
        rels: Iterable[str],
        path_by_rel: dict[str, Path],
        *,
        cache: dict[str, bytes] | None = None,
    ) -> set[str]:
        """Return direct and indirect importers of ``rels`` matched by module stem."""
        seed = list(rels)
        if not seed:
            return set()

        def _stem(rel: str) -> str:
            parts = rel.removesuffix(".py").removesuffix("/__init__").split("/")
            return parts[-1]

        importers: dict[str, set[str]] = {}
        for rel, path in path_by_rel.items():
            if cache is not None and rel in cache:
                raw = cache[rel]
            else:
                try:
                    raw = path.read_bytes() if path.is_file() else b""
                except OSError:
                    raw = b""
                if cache is not None:
                    cache[rel] = raw
            text = raw.decode("utf-8", errors="replace")
            for names in _PY_IMPORT_RE.findall(text):
                for name in re.findall(r"\w+", "".join(names)):
                    importers.setdefault(name, set()).add(rel)
        found, todo = set(seed), seed
        while todo:
            new = importers.get(_stem(todo.pop()), set()) - found
            found |= new
            todo += new
        return found

    def partial_reindex_paths(
        self,
        path_by_rel: dict[str, Path],
        changed_rels: list[str],
        *,
        api_changed_rels: list[str] | None = None,
    ) -> list[str]:
        """Add files that import a changed file, directly or not: their guards may differ."""
        cache: dict[str, bytes] = {}
        found = self.importers_of(changed_rels, path_by_rel, cache=cache)
        routed = set(changed_rels) | {
            rel
            for rel in found
            if _ROUTE_MARKER_RE.search(cache.get(rel, b"").decode("utf-8", errors="replace"))
        }
        api_rels = changed_rels if api_changed_rels is None else api_changed_rels
        api_found = self.importers_of(api_rels, path_by_rel, cache=cache)
        return sorted((found & routed) | api_found)

    def detect(
        self,
        repo: Path,
        chunk_files: int = DEFAULT_CHUNK_FILES,
        *,
        include_tests: bool = False,
    ) -> list[IndexUnit]:
        """Discover Python packages / units in repo per spec section 4.1."""
        if chunk_files <= 0:
            raise ValueError("chunk_files must be a positive integer")
        repo_path = repo.resolve()
        files = get_repo_files(repo_path, include_tests=include_tests)
        py_files = [repo_path / f for f in files if f.endswith(".py")]

        if not py_files:
            return []

        # Group by top-level package or root directory
        groups: dict[str, list[Path]] = {}
        for full_path in py_files:
            rel = full_path.relative_to(repo_path).as_posix()
            parts = rel.split("/")
            if len(parts) == 1:
                pkg_key = "root"
            elif parts[0] == "src" and len(parts) > 2:
                pkg_key = f"src.{parts[1]}"
            elif parts[0] == "src":
                pkg_key = "src"
            else:
                pkg_key = parts[0]

            groups.setdefault(pkg_key, []).append(full_path)

        units: list[IndexUnit] = []
        for pkg_name in sorted(groups.keys()):
            # One unit per package regardless of ``chunk_files``: each unit is a separate
            # scip-python run, so splitting a package would silently drop every call edge
            # that crosses a chunk boundary. ``chunk_files`` is still validated above.
            units.append(
                IndexUnit(
                    unit_id=f"python:{pkg_name}",
                    name=pkg_name,
                    language="python",
                    root_dir=repo_path,
                    files=sorted(groups[pkg_name]),
                )
            )

        return units

    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        """Attempt precise Tier 1 (SCIP) indexing within memory/timeout limits."""
        from arch_indexer.plugins.scip import scip_output_path

        cache_dir = get_cache_dir(limits.get("cache_dir"))
        tool_status = check_tool_status("scip-python", cache_dir=cache_dir)
        if not tool_status.installed or not tool_status.install_path:
            return FallbackSignal(
                reason="tool_unavailable",
                message="scip-python is not installed in the cache",
            )
        node_cmd = shutil.which("node")
        if not node_cmd:
            return FallbackSignal(
                reason="tool_unavailable",
                message="node executable not found in PATH",
            )

        scip_file = scip_output_path(limits.get("scip_tmp_dir"), unit, cache_dir)
        scip_file.unlink(missing_ok=True)

        node_heap_mb = get_node_heap_mb(limits.get("node_max_heap_mb"))
        env = dict(os.environ)
        env["NODE_OPTIONS"] = f"--max-old-space-size={node_heap_mb}"
        timeout = limits.get("unit_timeout_sec", DEFAULT_UNIT_TIMEOUT_SEC)

        cmd = [
            str(tool_status.install_path),
            "index",
            "--cwd",
            str(unit.root_dir),
            "--output",
            str(scip_file),
        ]
        if unit.name != "root" and unit.files:
            try:
                root_resolved = unit.root_dir.resolve()
                common_dir = Path(os.path.commonpath([str(f.resolve().parent) for f in unit.files]))
                rel_parent = common_dir.relative_to(root_resolved).as_posix()
                if rel_parent and rel_parent != ".":
                    cmd.extend(["--target-only", rel_parent])
            except ValueError:
                pass

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(unit.root_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="timeout", message=f"Timeout after {timeout}s")
        except OSError as e:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="tool_unavailable", message=str(e))

        if proc.returncode != 0:
            scip_file.unlink(missing_ok=True)
            out = (proc.stderr or "") + (proc.stdout or "")
            if proc.returncode in (137, -9) or "JavaScript heap out of memory" in out:
                return FallbackSignal(reason="oom_limit", message=out)
            return FallbackSignal(reason="build_failure", message=out)

        if not scip_file.is_file():
            return FallbackSignal(
                reason="build_failure",
                message=f"scip-python exited 0 but did not produce {scip_file}",
            )

        tier2_result = self.index_unit_tier2(
            unit,
            symbol_context=symbol_context,
            definitions=definitions,
            include_tests=bool(limits.get("include_tests")),
        )
        try:
            from arch_indexer.plugins.scip import ingest_scip

            return ingest_scip(
                scip_file,
                unit,
                tier2_result=tier2_result,
                symbol_context=symbol_context,
            )
        except Exception as e:
            scip_file.unlink(missing_ok=True)
            return FallbackSignal(reason="build_failure", message=f"SCIP ingest failed: {e}")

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

            module_name, _, _, _ = _module_info(repo_root, rel_path, self._root_cache)
            tree, error_line = parse_with_error_line(self.parser, source_bytes)

            file_rec: dict[str, Any] = {
                "path": rel_path,
                "language": "python",
                "sha256": sha256,
                "line_count": line_count,
                "module": module_name,
                "tier": IndexingTier.TIER2.value,
                "fallback_reason": "tool_unavailable",
                "ecosystem": ecosystem_for_language("python"),
                "api_hash": py_api_signature_hash(tree.root_node),
            }
            if error_line is not None:
                file_rec["syntax_error_line"] = error_line
            file_records.append(file_rec)

            columns = LineColumns(source_bytes)
            self._collect_definitions(
                tree.root_node,
                source_bytes,
                rel_path,
                module_name,
                symbol_records,
                columns=columns,
            )
            self._collect_variables(
                tree.root_node,
                source_bytes,
                rel_path,
                module_name,
                symbol_records,
                columns=columns,
            )

        return file_records, symbol_records

    @staticmethod
    def _extras(node: Node, source_bytes: bytes, columns: LineColumns | None) -> dict[str, Any]:
        if columns is None:
            return {}
        return definition_extras("python", node, source_bytes, columns)

    def _collect_variables(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        symbols: list[dict[str, Any]],
        columns: LineColumns | None = None,
    ) -> None:
        """Record module-level ``name = callee(...)`` assignments as ``variable`` symbols.

        Plain value assignments (constants) are not symbols.
        """
        seen: set[str] = set()
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type in ("function_definition", "class_definition", "lambda"):
                continue
            if node.type == "assignment":
                assigned = _assignment_call(node, source_bytes)
                if assigned is not None and assigned[2] and assigned[0] not in seen:
                    name, line, _ = assigned
                    seen.add(name)
                    symbols.append(
                        {
                            "fqname": f"{module_name}.{name}" if module_name else name,
                            "name": name,
                            "kind": "variable",
                            "file_path": rel_path,
                            "start_line": line,
                            "end_line": node.end_point[0] + 1,
                            "body_sha256": hashlib.sha256(
                                source_bytes[node.start_byte : node.end_byte]
                            ).hexdigest(),
                            "visibility": "private" if name.startswith("_") else "public",
                            "decorators_json": "[]",
                            **self._extras(node, source_bytes, columns),
                        }
                    )
                continue
            stack.extend(reversed(node.children))

    def _collect_definitions(
        self,
        node: Node,
        source_bytes: bytes,
        rel_path: str,
        scope: str,
        symbols: list[dict[str, Any]],
        in_class: bool = False,
        columns: LineColumns | None = None,
    ) -> None:
        """Iteratively collect classes, functions, and methods."""
        stack: list[tuple[Node, str, bool]] = [(node, scope, in_class)]
        while stack:
            current, scope, in_class = stack.pop()
            for child in current.children:
                if child.type == "class_definition":
                    name_node = child.child_by_field_name("name")
                    if not name_node:
                        continue
                    name = _get_node_text(name_node, source_bytes)
                    fqname = f"{scope}.{name}" if scope else name
                    body = child.child_by_field_name("body")
                    body_node = body or child
                    body_hash = hashlib.sha256(
                        source_bytes[body_node.start_byte : body_node.end_byte]
                    ).hexdigest()
                    visibility = (
                        "private"
                        if name.startswith("_")
                        and not (name.startswith("__") and name.endswith("__"))
                        else "public"
                    )
                    decorators = _get_decorators(child, source_bytes)

                    symbols.append(
                        {
                            "fqname": fqname,
                            "name": name,
                            "kind": "class",
                            "file_path": rel_path,
                            "start_line": child.start_point[0] + 1,
                            "end_line": child.end_point[0] + 1,
                            "body_sha256": body_hash,
                            "visibility": visibility,
                            "decorators_json": json.dumps(decorators),
                            **self._extras(child, source_bytes, columns),
                        }
                    )
                    # Traverse class body for methods
                    if body is not None:
                        stack.append((body, fqname, True))

                elif child.type == "function_definition":
                    name_node = child.child_by_field_name("name")
                    if not name_node:
                        continue
                    name = _get_node_text(name_node, source_bytes)
                    fqname = f"{scope}.{name}" if scope else name
                    kind = "method" if in_class else "function"
                    body = child.child_by_field_name("body")
                    body_node = body or child
                    body_hash = hashlib.sha256(
                        source_bytes[body_node.start_byte : body_node.end_byte]
                    ).hexdigest()
                    visibility = (
                        "private"
                        if name.startswith("_")
                        and not (name.startswith("__") and name.endswith("__"))
                        else "public"
                    )
                    decorators = _get_decorators(child, source_bytes)

                    symbols.append(
                        {
                            "fqname": fqname,
                            "name": name,
                            "kind": kind,
                            "file_path": rel_path,
                            "start_line": child.start_point[0] + 1,
                            "end_line": child.end_point[0] + 1,
                            "body_sha256": body_hash,
                            "visibility": visibility,
                            "decorators_json": json.dumps(decorators),
                            **self._extras(child, source_bytes, columns),
                        }
                    )
                    if body is not None:
                        stack.append((body, fqname, False))

                elif child.type in ("decorated_definition", "block", "module"):
                    stack.append((child, scope, in_class))

    def _collect_router_mounts(
        self,
        repo_root: Path,
        file_records: list[dict[str, Any]],
        all_file_records: list[dict[str, Any]],
        parsed_by_path: dict[str, tuple[str, bytes, Node]],
        resolver: _Resolver,
        *,
        include_tests: bool = False,
    ) -> None:
        """Record mounts from every non-test Python file, once per repository content state.

        A mount may live in a different unit (e.g. ``main.py`` mounting a router from
        another package or chunk), so the scan covers the whole repository and its
        result is cached across the units of a single index run, keyed by each file's
        path and SHA-256 so edited mount files invalidate the cache.
        """
        records = {r["path"]: r for r in [*all_file_records, *file_records]}
        key = (
            str(repo_root),
            include_tests,
            tuple((p, records[p].get("sha256", "")) for p in sorted(records)),
        )
        with self._mount_lock:
            cached = self._mount_cache.get(key)
            if cached is not None:
                resolver.mounts = {target: list(entries) for target, entries in cached.items()}
                return

            for rel_path in sorted(records):
                if not include_tests and is_test_path(rel_path):
                    continue
                if rel_path in parsed_by_path:
                    m_name, src_bytes, root_node = parsed_by_path[rel_path]
                else:
                    try:
                        src_bytes = (repo_root / rel_path).read_bytes()
                    except OSError:
                        continue
                    if (
                        b"include_router" not in src_bytes
                        and b"register_blueprint" not in src_bytes
                        and b"add_namespace" not in src_bytes
                        and b"init_app" not in src_bytes
                        and b"Api(" not in src_bytes
                        and b"add_subapp" not in src_bytes
                        and b"add_router" not in src_bytes
                        and not (
                            b"django" in src_bytes
                            and (b"urlpatterns" in src_bytes or b"include" in src_bytes)
                        )
                    ):
                        continue
                    m_name, importable, is_package, project = _module_info(
                        repo_root, rel_path, self._root_cache
                    )
                    root_node = self.parser.parse(src_bytes).root_node
                    if m_name not in resolver.cache:
                        resolver.cache[m_name] = _gather_module_facts(
                            root_node, src_bytes, m_name, importable, is_package, project
                        )
                self._scan_router_mounts(root_node, src_bytes, rel_path, m_name, resolver)

            self._mount_cache[key] = {
                target: list(entries) for target, entries in resolver.mounts.items()
            }

    def _scan_router_mounts(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        resolver: _Resolver,
        *,
        tree_index: _TreeIndex | None = None,
    ) -> None:
        cached_tree_index: _TreeIndex | None = tree_index

        def _get_tree_index() -> _TreeIndex:
            nonlocal cached_tree_index
            if cached_tree_index is None:
                cached_tree_index = _build_tree_index(root, source_bytes)
            return cached_tree_index

        stack = [root]
        while stack:
            node = stack.pop()
            if node.type == "assignment":
                assigned = _assignment_call(node, source_bytes)
                right = node.child_by_field_name("right")
                if (
                    assigned is not None
                    and right is not None
                    and right.type == "call"
                    and assigned[2] is not None
                    and resolver.factory_kind(module_name, assigned[2]) == "flask_restx_api"
                ):
                    app_arg = _first_argument(right, source_bytes, "app")
                    if app_arg is not None and app_arg.type in ("identifier", "attribute"):
                        parent_target = resolver.resolve(
                            module_name, _get_node_text(app_arg, source_bytes)
                        )
                        if (
                            parent_target is not None
                            and parent_target[0] == "internal"
                            and resolver.target_kind(parent_target) in ("flask", "flask_restx_api")
                        ):
                            api_target = ("internal", module_name, assigned[0])
                            resolver.record_mount(parent_target, api_target, "api_attach", None, [])
            elif node.type == "call":
                fn_node = node.child_by_field_name("function")
                if fn_node is not None:
                    fn_text = _get_node_text(fn_node, source_bytes).strip()
                    receiver, _, attr = fn_text.rpartition(".")
                    if (
                        attr == "init_app"
                        and receiver
                        and resolver.receiver_kind(module_name, receiver) == "flask_restx_api"
                    ):
                        app_arg = _first_argument(node, source_bytes, "app")
                        if app_arg is not None and app_arg.type in ("identifier", "attribute"):
                            parent_target = resolver.resolve(
                                module_name, _get_node_text(app_arg, source_bytes)
                            )
                            api_target = resolver.resolve(module_name, receiver)
                            if (
                                parent_target is not None
                                and parent_target[0] == "internal"
                                and api_target is not None
                                and api_target[0] == "internal"
                                and resolver.target_kind(parent_target) == "flask"
                            ):
                                resolver.record_mount(
                                    parent_target, api_target, "api_attach", None, []
                                )
                    else:
                        self._record_router_mount(
                            node,
                            fn_text,
                            source_bytes,
                            rel_path,
                            module_name,
                            resolver,
                            [],
                            record_ref=False,
                            tree_index=tree_index,
                            get_tree_index=_get_tree_index if tree_index is None else None,
                        )
            stack.extend(reversed(node.children))
        _scan_django_includes(module_name, resolver)

    def index_unit_tier2(
        self,
        unit: IndexUnit,
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
        *,
        include_tests: bool = False,
    ) -> IndexResult:
        """Extract definitions, imports, calls, unresolved refs, and entrypoints."""
        repo_root = unit.root_dir
        file_records, symbol_records = (
            definitions if definitions is not None else self.extract_definitions(unit)
        )

        # Build symbol table for cross-file resolution if not provided
        known_fqnames: set[str] = set()
        known_names: dict[str, str] = {}
        known_modules: set[str] = set()
        all_file_records = file_records

        if symbol_context:
            known_fqnames = symbol_context.get("fqnames", {}).get(self.name, set())
            known_names = symbol_context.get("names", {}).get(self.name, {})
            known_modules = symbol_context.get("modules", {}).get(self.name, set())
            all_file_records = symbol_context.get("file_records", {}).get(self.name, file_records)
        else:
            for s in symbol_records:
                known_fqnames.add(s["fqname"])
            known_names = build_name_table(symbol_records, file_records)
            for f in file_records:
                known_modules.update(module_with_parents(f["module"]))

        import_map = _ImportMap.build(repo_root, all_file_records, self._root_cache)
        resolver = _Resolver(
            self.parser, repo_root, all_file_records, import_map.translate, self._root_cache
        )

        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        entrypoints: list[dict[str, Any]] = []
        facts: list[dict[str, Any]] = []

        parsed_files: list[tuple[Path, str, str, str, bool, str, bytes, Node]] = []
        for full_path in unit.files:
            try:
                rel_path = full_path.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = str(full_path)

            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue

            module_name, importable, is_package, project = _module_info(
                repo_root, rel_path, self._root_cache
            )

            tree = self.parser.parse(source_bytes)
            resolver.cache[module_name] = _gather_module_facts(
                tree.root_node, source_bytes, module_name, importable, is_package, project
            )
            parsed_files.append(
                (
                    full_path,
                    rel_path,
                    module_name,
                    importable,
                    is_package,
                    project,
                    source_bytes,
                    tree.root_node,
                )
            )

        parsed_by_path = {
            rel_path: (module_name, source_bytes, root_node)
            for (
                _,
                rel_path,
                module_name,
                _,
                _,
                _,
                source_bytes,
                root_node,
            ) in parsed_files
        }
        self._collect_router_mounts(
            repo_root,
            file_records,
            all_file_records,
            parsed_by_path,
            resolver,
            include_tests=include_tests,
        )
        value_types = PyValueTypes(resolver, known_fqnames, parsed_by_path)
        del parsed_by_path

        local_classes = {s["fqname"] for s in symbol_records if s.get("kind") == "class"}

        reexport_relations: list[dict[str, Any]] = []
        seen_reexports: set[tuple[str, str]] = set()
        for (
            _,
            rel_path,
            module_name,
            importable,
            is_package,
            project,
            source_bytes,
            root_node,
        ) in parsed_files:
            raw_parts = [p for p in rel_path.removesuffix(".py").split("/") if p]
            if raw_parts and raw_parts[-1] == "__init__":
                raw_parts = raw_parts[:-1]
            raw_module = ".".join(raw_parts)
            mod_parts = module_name.split(".") if module_name else []
            if (
                raw_module
                and module_name
                and raw_module != module_name
                and len(raw_parts) > len(mod_parts)
                and raw_parts[-len(mod_parts) :] == mod_parts
            ):
                stripped_parts = raw_parts[: len(raw_parts) - len(mod_parts)]
                is_pkg_root = (repo_root.joinpath(*stripped_parts) / "__init__.py").is_file()
                if is_pkg_root or stripped_parts[0] not in ("src", "lib"):
                    pair = (raw_module, module_name)
                    if pair not in seen_reexports:
                        seen_reexports.add(pair)
                        reexport_relations.append(
                            {
                                "source_fqname": raw_module,
                                "target_fqname": module_name,
                                "kind": "reexports",
                                "file_path": rel_path,
                                "line": 1,
                                "tier": IndexingTier.TIER2.value,
                            }
                        )
            tree_index = _build_tree_index(root_node, source_bytes)
            self._analyze_file(
                root_node,
                source_bytes,
                rel_path,
                module_name,
                importable,
                is_package,
                lambda dotted, project=project, rel_path=rel_path: import_map.translate(
                    dotted, project, rel_path
                ),
                resolver,
                known_fqnames,
                known_names,
                known_modules,
                references,
                unresolved_refs,
                entrypoints,
                facts,
                local_classes=local_classes,
                include_tests=include_tests,
                tree_index=tree_index,
                value_types=value_types,
            )
            del tree_index

        entrypoints.extend(
            _extract_pyproject_scripts(
                repo_root,
                file_records,
                symbol_records,
                include_tests=include_tests,
            )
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
            symbol_relations=relations_from_inherits_facts(facts) + reexport_relations,
        )

    def _extract_route_urls(
        self,
        call_node: Node | None,
        source_bytes: bytes,
        resolver: _Resolver,
        module_name: str,
    ) -> list[str]:
        """Extract one or more route URL arguments from a ``.route(...)`` call."""
        if call_node is None:
            return ["/"]
        args = call_node.child_by_field_name("arguments")
        if args is None:
            return ["/"]
        urls: list[str] = []
        saw_keyword = False
        for child in args.named_children:
            if child.type == "comment":
                continue
            if child.type == "keyword_argument":
                saw_keyword = True
                kname = child.child_by_field_name("name")
                if kname is not None and _get_node_text(kname, source_bytes) in ("path", "rule"):
                    val = child.child_by_field_name("value")
                    resolved = resolver.resolve_string_expr(module_name, val, source_bytes)
                    if resolved is not None:
                        urls.append(resolved)
            elif not saw_keyword and child.type not in ("list_splat", "dictionary_splat"):
                resolved = resolver.resolve_string_expr(module_name, child, source_bytes)
                if resolved is not None:
                    urls.append(resolved)
        return urls or ["/"]

    def _route_entrypoints(
        self,
        func_node: Node,
        call_node: Node | None,
        receiver: str,
        attr: str,
        decorators: list[str],
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        func_name: str,
        func_fqname: str,
        resolver: _Resolver,
        references: list[dict[str, Any]],
        dependency_refs: set[tuple[int, int, str]],
        *,
        method_override: str | None = None,
        raw_path_override: str | None = None,
        tree_index: _TreeIndex | None = None,
    ) -> list[dict[str, Any]]:
        """Build ``http`` entrypoints for every mount path of a resolved route decorator."""
        raw_route_path = "/"
        method_name = method_override or attr.upper()
        func_scope = _enclosing_func_name(
            func_node, source_bytes, tree_index.enclosing_func_by_id if tree_index else None
        )
        recv_kind = (
            resolver.receiver_kind(module_name, receiver, func_scope=func_scope)
            if call_node is not None
            else None
        )
        if raw_path_override is not None:
            raw_route_path = raw_path_override
        elif call_node is not None:
            if recv_kind == "aiohttp_routes" and attr == "route":
                m_node = _get_call_kwarg(
                    call_node, source_bytes, ("method",)
                ) or _nth_positional_arg(call_node, 0)
                m_val = _extract_string_literal(m_node, source_bytes)
                if m_val:
                    cleaned = m_val.strip().upper()
                    method_name = "ANY" if cleaned == "*" else cleaned
                elif method_override is None:
                    method_name = "ANY"
                path_node = _get_call_kwarg(
                    call_node, source_bytes, ("path",)
                ) or _nth_positional_arg(call_node, 1)
            else:
                args = call_node.child_by_field_name("arguments")
                path_node = None
                if args is not None:
                    saw_keyword = False
                    for child in args.named_children:
                        if child.type == "comment":
                            continue
                        if child.type == "keyword_argument":
                            saw_keyword = True
                            kname = child.child_by_field_name("name")
                            if kname is not None and _get_node_text(kname, source_bytes) in (
                                "path",
                                "rule",
                            ):
                                path_node = child.child_by_field_name("value")
                                break
                        elif not saw_keyword and child.type not in (
                            "list_splat",
                            "dictionary_splat",
                        ):
                            path_node = child
                            break
            extracted_path = resolver.resolve_route_path_expr(module_name, path_node, source_bytes)
            if extracted_path is not None:
                raw_route_path = extracted_path

        if method_override is None and attr == "view":
            method_name = "ANY"
        elif (
            method_override is None
            and recv_kind != "aiohttp_routes"
            and call_node is not None
            and attr in ("route", "api_route")
        ):
            # ``.route``/``.api_route`` declare methods=['GET', 'POST'] (or tuple/set form)
            methods_node = _get_call_kwarg(call_node, source_bytes, ("methods",))
            declared: list[str] = []
            if methods_node is not None and methods_node.type in ("list", "tuple", "set"):
                for elem in methods_node.named_children:
                    if elem.type == "comment":
                        continue
                    method_val = _extract_string_literal(elem, source_bytes)
                    if method_val is not None:
                        cleaned = method_val.strip()
                        if cleaned and cleaned.isalpha():
                            declared.append(cleaned.upper())
            method_name = ",".join(declared) or "GET"
        elif (
            method_override is None
            and recv_kind != "aiohttp_routes"
            and attr in ("route", "api_route")
        ):
            method_name = "GET"

        route_variants = resolver.get_effective_route_variants(
            module_name, receiver, raw_route_path, func_scope=func_scope
        )

        # Dependencies come from the decorator (``dependencies=[...]``), the signature
        # (including ``Annotated`` aliases), and router-level dependencies (from
        # ``APIRouter(dependencies=[...])`` and ``include_router(..., dependencies=[...])``).
        # Each direct dependency is persisted as a ``call`` reference; auth is resolved.
        base_auth_pairs: list[tuple[str, str]] = []
        # A decorator above ``@app.route`` wraps a function the route never calls.
        if call_node is not None:
            route_text = _get_node_text(call_node, source_bytes).strip()
            while decorators and decorators[0].lstrip("@ ").strip() != route_text:
                decorators = decorators[1:]
            decorators = decorators[1:]
        params = func_node.child_by_field_name("parameters")
        raw_deps = _dependency_calls(call_node, source_bytes)
        on_route = [node for _marker, _text, node in raw_deps]
        raw_deps += _dependency_calls(params, source_bytes)
        below = [d.lstrip("@ ") for d in decorators]
        sees_params = recv_kind != "fastapi" or (
            not any(resolver.bound_locally(module_name, func_node, _head(d)) for d in below)
            and resolver.fastapi.keeps_signature(module_name, below)
        )
        found: list[tuple[str, str, str, Node]] = [
            (marker, text, module_name, node) for marker, text, node in raw_deps if text
        ]
        shadowed_alias = False
        for name, name_node in _annotation_names(params, source_bytes):
            alias_deps = resolver.alias_dependencies(module_name, name)
            if resolver.bound_locally(module_name, func_node, _head(name)):
                if alias_deps:
                    shadowed_alias = True
                continue
            found.extend((marker, text, where, name_node) for marker, text, where in alias_deps)
        for marker, text, where, anchor in found:
            if not text:
                continue
            symbol_fqname = resolver.resolve_dependency_fqname(where, text)
            ref_key = (anchor.start_point[0], anchor.start_point[1], symbol_fqname)
            if ref_key not in dependency_refs:
                dependency_refs.add(ref_key)
                references.append(
                    {
                        "symbol_fqname": symbol_fqname,
                        "file_path": rel_path,
                        "line": anchor.start_point[0] + 1,
                        "col": anchor.start_point[1],
                        "ref_kind": "call",
                        "ref_role": _python_ref_role(anchor, source_bytes, tree_index=tree_index),
                    }
                )
            if (
                not any(s == text for s, _ in base_auth_pairs)
                and (sees_params or anchor in on_route)
                and not (
                    where == module_name
                    and (
                        resolver.bound_locally(module_name, func_node, _head(marker))
                        or resolver.bound_locally(module_name, func_node, _head(text))
                    )
                )
            ):
                ok_dep, dep_ev = resolver.auth_dependency_evidence(where, marker, text)
                if ok_dep:
                    if not dep_ev and where == module_name:
                        dep_ev = f"{rel_path}:{anchor.start_point[0] + 1}"
                    base_auth_pairs.append((text, dep_ev))

        guards = [d.lstrip("@ ") for d in decorators]
        dec_lines: dict[str, str] = {}
        if func_node.parent is not None and func_node.parent.type == "decorated_definition":
            for dec_child in func_node.parent.children:
                if dec_child.type == "decorator":
                    d_txt = _get_node_text(dec_child, source_bytes).lstrip("@ ").strip()
                    dec_lines.setdefault(d_txt, f"{rel_path}:{dec_child.start_point[0] + 1}")
        flask = recv_kind in ("flask", "flask_restx_api", "flask_restx_ns")
        sure = list(
            takewhile(
                lambda g: not resolver.bound_locally(module_name, func_node, _head(g)), guards
            )
        )
        if not flask:
            only = re.compile(r"([\w.]+\.)?login_required")
            guards = [g for g in guards if only.match(g)]
            login_guards = (
                [
                    (g, ev)
                    for g, ev in resolver.login_guards_with_evidence(
                        module_name, sure, flask, dec_lines=dec_lines
                    )
                    if only.match(g)
                ]
                if any(only.match(g) for g in sure)
                else []
            )
        else:
            login_guards = resolver.login_guards_with_evidence(
                module_name, sure, flask, dec_lines=dec_lines
            )
        # A request hook that may sign every caller in makes each of these guards let them pass.
        signed_in = bool(flask and login_guards) and resolver.hooks.signs_in(
            module_name, receiver, func_node
        )
        if not signed_in:
            for guard, ev in login_guards:
                if all(s != guard for s, _ in base_auth_pairs):
                    base_auth_pairs.append((guard, ev))

        entries: list[dict[str, Any]] = []
        seen_routes: set[tuple[str, tuple[str, ...]]] = set()
        for route_path, router_deps, mount_chain in route_variants:
            auth_pairs = list(base_auth_pairs)
            deps_cancelled = recv_kind == "fastapi" and resolver.mount_chain_deps_mutated(
                module_name, receiver, func_scope=func_scope, chain=mount_chain
            )
            effective_router_deps = [] if deps_cancelled else router_deps
            for marker, text, where in effective_router_deps:
                if text and all(s != text for s, _ in auth_pairs):
                    ok_dep, dep_ev = resolver.auth_dependency_evidence(where, marker, text)
                    if ok_dep:
                        auth_pairs.append((text, dep_ev))

            mw_unresolved_reason: str | None = None
            if recv_kind in ("fastapi", "starlette", "flask", "flask_restx_api", "flask_restx_ns"):
                bad_exc = (
                    recv_kind in ("fastapi", "starlette") and resolver.fastapi.bad_exception_handler
                )
                for reg in resolver.mount_chain_middlewares(
                    module_name, receiver, func_scope=func_scope, chain=mount_chain
                ):
                    outcome = evaluate_middleware_reg(
                        resolver,
                        reg,
                        route_path,
                        method_name,
                        bad_exception_handler=bad_exc,
                    )
                    if outcome.verdict == "protected":
                        ev = (
                            _map_evidence(outcome.evidence, resolver.paths)
                            or f"{rel_path}:{reg.line}"
                        )
                        if all(s != outcome.symbol for s, _ in auth_pairs):
                            auth_pairs.append((outcome.symbol, ev))
                    elif outcome.verdict == "setting_dependent":
                        mw_unresolved_reason = AUTH_REASON_SETTING_DEPENDENT
                    elif outcome.verdict == "unresolved" and mw_unresolved_reason is None:
                        mw_unresolved_reason = outcome.reason or AUTH_REASON_UNRESOLVED_GUARD

            auth_symbols, auth_evidence = _merge_auth_pairs(auth_pairs)
            route_key = (route_path, tuple(auth_symbols))
            if route_key in seen_routes:
                continue
            seen_routes.add(route_key)
            auth_status: str | None = None
            auth_status_reason: str | None = None
            # ``Security(f)`` says that ``f`` is meant as a login check, not that it is one.
            meant = [text for m, text, _w, _a in found if m.rsplit(".", 1)[-1] == "Security"]
            meant += [
                text
                for m, text, _w in effective_router_deps
                if m.rsplit(".", 1)[-1] == "Security" and text
            ]
            if auth_symbols:
                auth_status = AUTH_STATUS_PROTECTED
            elif meant:
                auth_symbols = list(dict.fromkeys(meant))
                auth_evidence = []
                auth_status = AUTH_STATUS_NOT_DETERMINED
                auth_status_reason = AUTH_REASON_UNRESOLVED_GUARD
            elif signed_in:
                auth_status = AUTH_STATUS_NOT_DETERMINED
                auth_status_reason = AUTH_REASON_UNRESOLVED_GUARD
            elif mw_unresolved_reason is not None:
                auth_status = AUTH_STATUS_NOT_DETERMINED
                auth_status_reason = mw_unresolved_reason
            elif recv_kind in ("fastapi", "starlette"):
                handler_facts = resolver.facts(module_name)
                rel_fn = (
                    func_fqname[len(module_name) + 1 :]
                    if func_fqname.startswith(f"{module_name}.")
                    else func_name
                )
                h_fn = handler_facts.functions.get(rel_fn) if handler_facts is not None else None
                reads_signals = (
                    h_fn.reads_auth_signals
                    if h_fn is not None
                    else _node_reads_auth_signals(func_node, source_bytes)
                )
                unread = (
                    reads_signals
                    or bool(guards)
                    or shadowed_alias
                    or (deps_cancelled and bool(router_deps))
                )
                reason: str | None = AUTH_REASON_UNRESOLVED_GUARD if unread else None
                if reason is None:
                    all_deps = (
                        [
                            (text if m.rsplit(".", 1)[-1] == "Depends" else "", where)
                            for m, text, where, _a in found
                        ]
                        + [(text, module_name) for _m, text, _n in raw_deps if not text]
                        + [
                            (text if m.rsplit(".", 1)[-1] == "Depends" else "", where)
                            for m, text, where in effective_router_deps
                        ]
                    )
                    for dep_text, dep_where in all_deps:
                        reason = resolver.classify_fastapi_dependency(dep_where, dep_text)
                        if reason is not None:
                            break
                if reason is not None:
                    auth_status = AUTH_STATUS_NOT_DETERMINED
                    auth_status_reason = reason
                else:
                    auth_status = AUTH_STATUS_PUBLIC
            else:
                auth_status = AUTH_STATUS_NOT_DETERMINED
                if guards:
                    auth_status_reason = AUTH_REASON_UNRESOLVED_GUARD
                elif flask:
                    auth_status_reason = AUTH_REASON_NO_GUARD_DECORATOR
                else:
                    auth_status_reason = AUTH_REASON_FRAMEWORK_NOT_READ
            entries.append(
                {
                    "kind": "http",
                    "name": func_name,
                    "method": method_name,
                    "route_or_trigger": route_path,
                    "file_path": rel_path,
                    "line": func_node.start_point[0] + 1,
                    "symbol_fqname": func_fqname,
                    "auth_symbols_json": json.dumps(auth_symbols),
                    "auth_evidence": (
                        json.dumps(auth_evidence) if auth_status == AUTH_STATUS_PROTECTED else None
                    ),
                    "auth_status": auth_status,
                    "auth_status_reason": auth_status_reason,
                }
            )
        return entries

    def _record_router_mount(
        self,
        call: Node,
        fn_text: str,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        resolver: _Resolver,
        references: list[dict[str, Any]],
        record_ref: bool = True,
        record_mount: bool = True,
        tree_index: _TreeIndex | None = None,
        get_tree_index: Callable[[], _TreeIndex] | None = None,
    ) -> None:
        """Record ``app.include_router(r)``/``register_blueprint(bp)`` with selectable effects.

        ``record_ref`` adds the readability edge and dependency ``call`` refs for the
        analyzing unit, while ``record_mount`` records the parent/prefix/deps relation
        used to resolve a router's effective routes and auth; the two call sites pass
        exactly one of them.
        """

        def _func_scope() -> str | None:
            idx = (
                tree_index
                if tree_index is not None
                else (get_tree_index() if get_tree_index is not None else None)
            )
            return _enclosing_func_name(
                call, source_bytes, idx.enclosing_func_by_id if idx is not None else None
            )

        receiver, _, attr = fn_text.rpartition(".")
        if not receiver or attr not in ROUTER_MOUNT_ATTRS:
            # Check helper-mounted routes: ``register_routes(app)`` where ``app`` is aiohttp_app
            if record_mount:
                fn_t = resolver.resolve_django_symbol(module_name, fn_text)
                if fn_t is not None and fn_t[0] == "internal":
                    fn_facts = resolver.facts(fn_t[1])
                    first_p = fn_facts.first_params.get(fn_t[2]) if fn_facts is not None else None
                    arg0 = _nth_positional_arg(call, 0)
                    if first_p and arg0 is not None and arg0.type in ("identifier", "attribute"):
                        func_scope = _func_scope()
                        arg_txt = _get_node_text(arg0, source_bytes)
                        arg_t = resolver.resolve_mount_target(
                            module_name, arg_txt, func_scope=func_scope
                        )
                        if (
                            arg_t is not None
                            and arg_t[0] == "internal"
                            and resolver.receiver_kind(module_name, arg_txt, func_scope=func_scope)
                            in ("aiohttp_app", "ninja", "fastapi")
                            and arg_t != ("internal", fn_t[1], first_p)
                        ):
                            resolver.record_mount(
                                arg_t, ("internal", fn_t[1], first_p), "helper_mount", "", []
                            )
            return
        if attr == "add_routes" and receiver.endswith(".router"):
            receiver = receiver[: -len(".router")]
        func_scope = _func_scope()
        recv_kind = resolver.receiver_kind(module_name, receiver, func_scope=func_scope)
        if recv_kind not in RECEIVER_ROUTE_ATTRS and recv_kind != "aiohttp_app":
            return

        if attr in ("add_router", "add_subapp"):
            arg_kw = ("router",) if attr == "add_router" else ("subapp",)
            arg = _get_call_kwarg(call, source_bytes, arg_kw) or _nth_positional_arg(call, 1)
            prefix_node = _get_call_kwarg(call, source_bytes, ("prefix",)) or _nth_positional_arg(
                call, 0
            )
        else:
            if attr == "include_router":
                first_arg_name = "router"
            elif attr == "add_namespace":
                first_arg_name = "ns"
            elif attr == "add_routes":
                first_arg_name = "routes"
            else:
                first_arg_name = "blueprint"
            arg = _first_argument(call, source_bytes, first_arg_name)
            if attr == "add_namespace":
                prefix_node = _get_call_kwarg(call, source_bytes, ("path",)) or _nth_positional_arg(
                    call, 1
                )
            elif attr == "add_routes":
                prefix_node = None
            else:
                prefix_node = _get_call_kwarg(call, source_bytes, ("prefix", "url_prefix"))

        if arg is None:
            return
        target: _Target | None = None
        if arg.type in ("identifier", "attribute"):
            if func_scope is not None and arg.type == "identifier":
                target = resolver.resolve_mount_target(
                    module_name, _get_node_text(arg, source_bytes), func_scope=func_scope
                )
            if target is None:
                target = resolver.resolve_django_symbol(
                    module_name, _get_node_text(arg, source_bytes)
                )
        elif arg.type == "call":
            arg_fn = arg.child_by_field_name("function")
            if arg_fn is not None and arg_fn.type in ("identifier", "attribute"):
                fn_t = resolver.resolve_django_symbol(
                    module_name, re.sub(r"\s+", "", _get_node_text(arg_fn, source_bytes))
                )
                if fn_t is not None and fn_t[0] == "internal":
                    target = resolver.resolve_factory_return(fn_t)
        elif attr == "add_router":
            mod_attr = _extract_string_literal(arg, source_bytes)
            if mod_attr and "." in mod_attr:
                mod_part, var_part = mod_attr.rsplit(".", 1)
                mod_facts = resolver.facts(module_name)
                if mod_facts is not None:
                    mod_t = resolver.resolve_django_module(mod_part, mod_facts)
                    if mod_t is not None and mod_t[0] in ("module", "internal"):
                        target = ("internal", mod_t[1], var_part)
        if target is None or target[0] != "internal":
            return
        t_kind = resolver.target_kind(target)
        if t_kind not in RECEIVER_ROUTE_ATTRS and t_kind != "aiohttp_app":
            return
        if record_ref and arg.type in ("identifier", "attribute") and "::" not in target[2]:
            references.append(
                {
                    "symbol_fqname": resolver.fqname(target, ""),
                    "file_path": rel_path,
                    "line": arg.start_point[0] + 1,
                    "col": arg.start_point[1],
                    "ref_kind": "read",
                    "ref_role": _python_ref_role(arg, source_bytes, tree_index=tree_index),
                }
            )

        parent_target = resolver.resolve_mount_target(module_name, receiver, func_scope=func_scope)
        if parent_target is None and recv_kind == "ninja":
            mod_facts = resolver.facts(module_name)
            if mod_facts is not None:
                ninja_vars = [
                    vn
                    for vn, c in mod_facts.variables.items()
                    if resolver.factory_kind(module_name, c) == "ninja"
                ]
                if len(ninja_vars) == 1:
                    parent_target = ("internal", module_name, ninja_vars[0])
        prefix = resolver.resolve_string_expr(module_name, prefix_node, source_bytes)
        mount_deps: list[tuple[str, str, str]] = []
        deps_val = _get_call_kwarg(call, source_bytes, ("dependencies",))
        if deps_val is not None:
            for m, t, n in _dependency_calls(deps_val, source_bytes):
                mount_deps.append((_unless_shadowed(m, t, n, source_bytes), t, module_name))
                if t and record_ref:
                    sym_fq = resolver.resolve_dependency_fqname(module_name, t)
                    references.append(
                        {
                            "symbol_fqname": sym_fq,
                            "file_path": rel_path,
                            "line": n.start_point[0] + 1,
                            "col": n.start_point[1],
                            "ref_kind": "call",
                            "ref_role": _python_ref_role(n, source_bytes, tree_index=tree_index),
                        }
                    )
        if record_mount:
            resolver.record_mount(parent_target, target, attr, prefix, mount_deps)

    def _analyze_file(
        self,
        root: Node,
        source_bytes: bytes,
        rel_path: str,
        module_name: str,
        importable_module: str,
        is_package: bool,
        translate: Callable[[str], str],
        resolver: _Resolver,
        known_fqnames: set[str],
        known_names: dict[str, str],
        known_modules: set[str],
        references: list[dict[str, Any]],
        unresolved_refs: list[dict[str, Any]],
        entrypoints: list[dict[str, Any]],
        facts: list[dict[str, Any]] | None = None,
        *,
        local_classes: set[str] | None = None,
        include_tests: bool = False,
        tree_index: _TreeIndex | None = None,
        value_types: PyValueTypes | None = None,
    ) -> None:
        """Extract imports, call references, entrypoints and facts for a Python file."""
        if tree_index is None:
            tree_index = _build_tree_index(root, source_bytes)
        enclosing_func_by_id = tree_index.enclosing_func_by_id
        columns = LineColumns(source_bytes)
        imported_pkgs = collect_imported_packages(root, "python", source_bytes)
        mod_import_conflicts = _collect_import_bindings(root)
        mod_def_counts, mod_assigned_names = _collect_module_scope_bindings(root, source_bytes)
        file_imports: dict[str, str] = {}  # local_alias -> target_fqname
        file_import_conflicts: set[str] = set()
        bound_names: set[str] = set()
        argparse_modules: set[str] = set()  # local names bound to the argparse module
        argument_parser_names: set[str] = set()  # local names bound to ArgumentParser
        parser_constructed = False
        has_subparsers = False
        argparse_parse_calls: list[tuple[Node, str | None, int]] = []
        add_parser_calls: list[tuple[Node, str, str | None, int]] = []
        is_test = not include_tests and is_test_path(rel_path)
        module_var_scope = _VarScope(parent=None)
        app_key_types: dict[str, str] = {}

        def _extract_subscript_key(sub_node: Node | None) -> str | None:
            if sub_node is None or sub_node.type != "subscript":
                return None
            key_n = sub_node.child_by_field_name("subscript")
            if key_n is not None and key_n.type == "string":
                raw = _get_node_text(key_n, source_bytes).strip()
                if len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
                    return raw[1:-1]
            return None

        unit_classes = local_classes or set()
        class_attr_types: dict[str, dict[str, str | None]] = {}
        class_body_bindings: dict[str, set[str]] = {}

        def is_argument_parser(fn_text: str) -> bool:
            if "." not in fn_text:
                return fn_text in argument_parser_names
            head, _, attr = fn_text.rpartition(".")
            return attr == "ArgumentParser" and head in argparse_modules

        def add_entrypoint(entry: dict[str, Any]) -> None:
            # Test code (mock.patch, fixtures, helper apps) never yields entrypoints.
            if not is_test:
                entrypoints.append(entry)

        def resolve_symbol_fqname(name_text: str, scopes: tuple[str, ...], *, default: str) -> str:
            for alias in sorted(file_imports, key=len, reverse=True):
                if name_text == alias or name_text.startswith(f"{alias}."):
                    return file_imports[alias] + name_text[len(alias) :]
            for cur_scope in scopes:
                local_fqname = f"{cur_scope}.{name_text}" if cur_scope else name_text
                if local_fqname in known_fqnames:
                    return local_fqname
            if name_text.split(".", 1)[0] not in bound_names and name_text in known_names:
                return known_names[name_text]
            return default

        def is_known_class(fqname: str) -> bool:
            return fqname in unit_classes or resolver.is_class(fqname)

        def resolve_type_binding(
            type_node: Node | None, scopes: tuple[str, ...]
        ) -> tuple[bool, str | None]:
            if type_node is None:
                return False, None
            ret = _unwrap_return_type(type_node, source_bytes)
            if ret is None:
                return False, None
            is_factory, type_text = ret
            resolved = resolve_symbol_fqname(type_text, scopes, default="")
            if resolved and is_known_class(resolved):
                return is_factory, resolved
            return False, None

        def resolve_type_class(type_node: Node | None, scopes: tuple[str, ...]) -> str | None:
            is_factory, cls_fq = resolve_type_binding(type_node, scopes)
            return None if is_factory else cls_fq

        def lookup_class_attr(class_fq: str, attr_name: str) -> str | None:
            if class_fq in class_attr_types and attr_name in class_attr_types[class_fq]:
                return class_attr_types[class_fq][attr_name]
            visited = {class_fq}
            queue = list(resolver.class_bases(class_fq))
            for _ in range(6):
                if not queue:
                    break
                next_q: list[str] = []
                for base_fq in queue:
                    if base_fq in visited:
                        continue
                    visited.add(base_fq)
                    if base_fq in class_attr_types and attr_name in class_attr_types[base_fq]:
                        return class_attr_types[base_fq][attr_name]
                    next_q.extend(resolver.class_bases(base_fq))
                queue = next_q
            return None

        def lookup_var_class(
            name: str,
            var_scope: _VarScope | None,
            class_fq: str | None,
            at_byte: int,
        ) -> str | None:
            if name.startswith("self.") and name.count(".") == 1:
                self_attr = name[5:]
                scope_cur = var_scope
                while scope_cur is not None:
                    found_attr, attr_byte, attr_cls = scope_cur.lookup_local_entry(name, at_byte)
                    found_self, self_byte, self_cls = scope_cur.lookup_local_entry("self", at_byte)
                    if found_attr and found_self:
                        if self_byte > attr_byte:
                            return (
                                lookup_class_attr(self_cls, self_attr)
                                if self_cls is not None
                                else None
                            )
                        return attr_cls
                    if found_attr:
                        return attr_cls
                    if found_self:
                        return (
                            lookup_class_attr(self_cls, self_attr) if self_cls is not None else None
                        )
                    scope_cur = scope_cur.parent
                return lookup_class_attr(class_fq, self_attr) if class_fq is not None else None
            if var_scope is not None:
                found, cls_fq = var_scope.lookup(name, at_byte)
                if found:
                    return cls_fq
            if name in ("self", "cls") and class_fq is not None:
                return class_fq
            return None

        def lookup_var_factory(
            name: str,
            var_scope: _VarScope | None,
            at_byte: int,
        ) -> str | None:
            if var_scope is not None:
                found, cls_fq = var_scope.lookup_factory(name, at_byte)
                if found:
                    return cls_fq
            return None

        def resolve_orm_binding(
            rhs_node: Node | None,
            scopes: tuple[str, ...],
            var_scope: _VarScope | None,
            at_byte: int,
        ) -> OrmBinding | None:
            return resolve_django_orm_rhs(
                rhs_node,
                source_bytes,
                resolve_symbol_fn=lambda t: resolve_symbol_fqname(t, scopes, default=t),
                is_known_class_fn=is_known_class,
                class_bases_fn=resolver.class_bases,
                resolve_manager_class_fn=lambda m, a: resolver.resolve_class_attr_class(
                    m, a, known_fqnames
                ),
                resolve_class_member_fn=lambda c, a: resolver.resolve_class_member(
                    c, a, known_fqnames
                ),
                resolve_return_type_fn=lambda fq: resolver.resolve_return_type(fq, known_fqnames),
                raw_return_type_fn=resolver.raw_return_type,
                lookup_queryset_fn=(
                    (lambda name: var_scope.lookup_queryset(name, at_byte)[1])
                    if var_scope is not None
                    else (lambda _name: None)
                ),
                resolve_external_symbol_fn=lambda t: resolver.fqname(
                    resolver.resolve(module_name, t), t
                ),
            )

        def resolve_rhs_binding(
            rhs_node: Node | None,
            scopes: tuple[str, ...],
            class_fq: str | None,
            var_scope: _VarScope | None,
            at_byte: int,
            *,
            allow_non_factory_return: bool = False,
        ) -> tuple[bool, str | None]:
            if rhs_node is not None and rhs_node.type == "await" and rhs_node.named_children:
                rhs_node = rhs_node.named_children[0]
            if rhs_node is None:
                return False, None
            if rhs_node.type == "call":
                fn_n = rhs_node.child_by_field_name("function")
                if fn_n is not None and fn_n.type in ("identifier", "attribute"):
                    callee_t = _get_node_text(fn_n, source_bytes).strip()
                    factory_cls = lookup_var_factory(callee_t, var_scope, at_byte)
                    if factory_cls is not None:
                        return False, factory_cls
                    callee_fq = resolve_call_target(callee_t, scopes, class_fq, var_scope, at_byte)
                    if callee_fq and is_known_class(callee_fq):
                        return False, callee_fq
                    ret = resolver.resolve_return_type(callee_fq, known_fqnames)
                    if ret is not None and (ret[0] or allow_non_factory_return):
                        return ret
                return False, None
            if rhs_node.type in ("identifier", "attribute"):
                rhs_text = _get_node_text(rhs_node, source_bytes).strip()
                factory_cls = lookup_var_factory(rhs_text, var_scope, at_byte)
                if factory_cls is not None:
                    return True, factory_cls
                return False, lookup_var_class(rhs_text, var_scope, class_fq, at_byte)
            return False, None

        def bind_function_params(
            func_node: Node,
            func_scope: _VarScope,
            scopes: tuple[str, ...],
            class_fq: str | None,
        ) -> None:
            params_node = func_node.child_by_field_name("parameters")
            if params_node is None:
                return
            for param in params_node.named_children:
                p_name: str | None = None
                p_type_node: Node | None = None
                is_splat = False
                if param.type == "identifier":
                    p_name = _get_node_text(param, source_bytes).strip()
                elif param.type in ("list_splat_pattern", "dictionary_splat_pattern"):
                    is_splat = True
                    for sub in param.named_children:
                        if sub.type == "identifier":
                            p_name = _get_node_text(sub, source_bytes).strip()
                            break
                elif param.type in (
                    "default_parameter",
                    "typed_parameter",
                    "typed_default_parameter",
                ):
                    for child in param.named_children:
                        if child.type == "identifier" and p_name is None:
                            p_name = _get_node_text(child, source_bytes).strip()
                        elif (
                            child.type in ("list_splat_pattern", "dictionary_splat_pattern")
                            and p_name is None
                        ):
                            is_splat = True
                            for sub in child.named_children:
                                if sub.type == "identifier":
                                    p_name = _get_node_text(sub, source_bytes).strip()
                                    break
                        elif child.type == "type":
                            p_type_node = child
                if not p_name:
                    continue
                if is_splat:
                    func_scope.bind(p_name, None, param.end_byte)
                elif p_name in ("self", "cls") and class_fq is not None:
                    func_scope.bind(p_name, class_fq, param.end_byte)
                else:
                    is_factory, cls_fq = resolve_type_binding(p_type_node, scopes)
                    func_scope.bind(p_name, cls_fq, param.end_byte, is_factory=is_factory)

        def collect_class_attrs(
            class_node: Node, class_fq: str, scopes: tuple[str, ...]
        ) -> dict[str, str | None]:
            attrs: dict[str, str | None] = {}
            init_assigned: set[str] = set()
            poisoned: set[str] = set()
            other_assigns: list[tuple[str, str | None]] = []
            body = class_node.child_by_field_name("body")
            if body is None:
                return attrs

            def _record_init_attr(
                attr_name: str,
                attr_cls: str | None,
                *,
                is_none_literal: bool = False,
            ) -> None:
                if attr_name in poisoned:
                    return
                if is_none_literal:
                    attrs.setdefault(attr_name, None)
                    return
                if attr_cls is None:
                    poisoned.add(attr_name)
                    attrs[attr_name] = None
                    return
                if attr_name in init_assigned and attrs.get(attr_name) != attr_cls:
                    poisoned.add(attr_name)
                    attrs[attr_name] = None
                    return
                init_assigned.add(attr_name)
                attrs[attr_name] = attr_cls

            def _non_assign_targets(wn: Node) -> tuple[list[str], int] | None:
                if wn.type == "for_statement":
                    left_n = wn.child_by_field_name("left")
                    eff = left_n.end_byte if left_n is not None else wn.end_byte
                    return python_target_names(left_n, source_bytes), eff
                if wn.type == "augmented_assignment":
                    return (
                        python_target_names(wn.child_by_field_name("left"), source_bytes),
                        wn.end_byte,
                    )
                if wn.type == "as_pattern":
                    return (
                        python_target_names(wn.child_by_field_name("alias"), source_bytes),
                        wn.end_byte,
                    )
                if wn.type == "delete_statement":
                    tgts: list[str] = []
                    for ch in wn.named_children:
                        tgts.extend(python_target_names(ch, source_bytes))
                    return tgts, wn.end_byte
                if wn.type == "named_expression":
                    return (
                        python_target_names(wn.child_by_field_name("name"), source_bytes),
                        wn.end_byte,
                    )
                return None

            for stmt in body.named_children:
                is_static = False
                if stmt.type == "expression_statement" and stmt.named_children:
                    inner = stmt.named_children[0]
                elif stmt.type == "decorated_definition":
                    is_static = any(
                        _get_node_text(d, source_bytes).strip() == "@staticmethod"
                        for d in stmt.named_children
                        if d.type == "decorator"
                    )
                    inner = stmt.child_by_field_name("definition") or stmt
                else:
                    inner = stmt
                if inner.type == "assignment":
                    targets = python_target_names(inner.child_by_field_name("left"), source_bytes)
                    if len(targets) == 1 and "." not in targets[0]:
                        cls_fq = resolve_type_class(inner.child_by_field_name("type"), scopes)
                        if cls_fq is not None:
                            attrs[targets[0]] = cls_fq
                elif inner.type == "function_definition" and not is_static:
                    fn_name_n = inner.child_by_field_name("name")
                    fn_body = inner.child_by_field_name("body")
                    if fn_name_n is None or fn_body is None:
                        continue
                    fn_name = _get_node_text(fn_name_n, source_bytes).strip()
                    is_init = fn_name == "__init__"
                    fn_scope = _VarScope()
                    fn_scopes = (f"{class_fq}.{fn_name}", *scopes)
                    bind_function_params(inner, fn_scope, fn_scopes, class_fq)

                    def _clear_fn_targets(
                        targets: list[str],
                        eff_byte: int,
                        scope: _VarScope = fn_scope,
                    ) -> None:
                        for tgt in targets:
                            clean = tgt.lstrip("*")
                            if clean.startswith("self.") and clean.count(".") == 1:
                                attr_name = clean[5:]
                                poisoned.add(attr_name)
                                attrs[attr_name] = None
                            elif "." not in clean:
                                scope.bind(clean, None, eff_byte)

                    def _assign_single(
                        left_n: Node,
                        type_n: Node | None,
                        right_n: Node | None,
                        start_byte: int,
                        end_byte: int,
                        scope: _VarScope = fn_scope,
                        scopes_ctx: tuple[str, ...] = fn_scopes,
                        in_init: bool = is_init,
                    ) -> bool:
                        targets = python_target_names(left_n, source_bytes)
                        if len(targets) != 1 or left_n.type not in ("identifier", "attribute"):
                            return False
                        tgt = targets[0]
                        is_factory, cls_fq = resolve_type_binding(type_n, scopes_ctx)
                        if cls_fq is None:
                            is_factory, cls_fq = resolve_rhs_binding(
                                right_n,
                                scopes_ctx,
                                class_fq,
                                scope,
                                start_byte,
                            )
                        if tgt.startswith("self.") and tgt.count(".") == 1:
                            attr_name = tgt[5:]
                            attr_cls = None if is_factory else cls_fq
                            is_none_lit = (
                                attr_cls is None and right_n is not None and right_n.type == "none"
                            )
                            if in_init:
                                _record_init_attr(
                                    attr_name,
                                    attr_cls,
                                    is_none_literal=is_none_lit,
                                )
                            elif is_none_lit:
                                attrs.setdefault(attr_name, None)
                            else:
                                other_assigns.append((attr_name, attr_cls))
                        elif "." not in tgt:
                            scope.bind(tgt, cls_fq, end_byte, is_factory=is_factory)
                        return True

                    def _handle_assignment(assign_node: Node) -> list[Node]:
                        chain_lefts: list[tuple[Node | None, Node | None]] = []
                        cur: Node | None = assign_node
                        while cur is not None and cur.type == "assignment":
                            chain_lefts.append(
                                (
                                    cur.child_by_field_name("left"),
                                    cur.child_by_field_name("type"),
                                )
                            )
                            cur = cur.child_by_field_name("right")
                        last_right = cur
                        for left_n, type_n in chain_lefts:
                            if left_n is not None and _assign_single(
                                left_n,
                                type_n,
                                last_right,
                                assign_node.start_byte,
                                assign_node.end_byte,
                            ):
                                continue
                            if (
                                left_n is not None
                                and left_n.type in ("pattern_list", "tuple_pattern", "list_pattern")
                                and last_right is not None
                                and last_right.type in ("tuple", "list", "expression_list")
                            ):
                                l_items = left_n.named_children
                                r_items = last_right.named_children
                                if (
                                    l_items
                                    and len(l_items) == len(r_items)
                                    and all(c.type in ("identifier", "attribute") for c in l_items)
                                    and not any(
                                        c.type in ("list_splat", "dictionary_splat")
                                        for c in r_items
                                    )
                                ):
                                    for l_item, r_item in zip(l_items, r_items, strict=True):
                                        _assign_single(
                                            l_item,
                                            None,
                                            r_item,
                                            assign_node.start_byte,
                                            assign_node.end_byte,
                                        )
                                    continue
                            _clear_fn_targets(
                                python_target_names(left_n, source_bytes),
                                assign_node.end_byte,
                            )
                        next_nodes = [left_n for left_n, _ in chain_lefts if left_n is not None]
                        if last_right is not None:
                            next_nodes.append(last_right)
                        return next_nodes

                    w_stack = [fn_body]
                    while w_stack:
                        wn = w_stack.pop()
                        if wn.type in ("function_definition", "class_definition"):
                            continue
                        if wn.type == "assignment":
                            w_stack.extend(reversed(_handle_assignment(wn)))
                            continue
                        mutated = _non_assign_targets(wn)
                        if mutated is not None:
                            _clear_fn_targets(*mutated)
                        w_stack.extend(reversed(wn.children))
            # A self.<attr> assignment outside __init__ keeps the link only when it
            # rebinds the same known type; anything else makes the attr unknown.
            for attr_name, attr_cls in other_assigns:
                if attr_cls is None or attrs.get(attr_name) != attr_cls:
                    poisoned.add(attr_name)
                    attrs[attr_name] = None
            return attrs

        def resolve_call_target(
            fn_text: str,
            scopes: tuple[str, ...],
            class_fq: str | None,
            var_scope: _VarScope | None,
            at_byte: int,
        ) -> str:
            if "." in fn_text:
                recv_text, _, attr_name = fn_text.rpartition(".")
                recv_cls = lookup_var_class(recv_text, var_scope, class_fq, at_byte)
                if recv_cls is None:
                    sub_m = re.search(r"""\[(["'])([^"']+)\1\]$""", recv_text)
                    if sub_m:
                        recv_cls = app_key_types.get(sub_m.group(2))
                recv_head = recv_text.split(".", 1)[0]
                is_shadowed = var_scope is not None and (
                    var_scope.lookup(recv_text, at_byte)[0]
                    or var_scope.lookup(recv_head, at_byte)[0]
                )
                if recv_cls is None and not is_shadowed:
                    mod_facts = resolver.facts(module_name)
                    if mod_facts is not None and (
                        (recv_text in mod_facts.variables and "." not in recv_text)
                        or recv_head in mod_facts.bindings
                    ):
                        inst = resolver._resolve_instance_class(module_name, recv_text)
                        if inst is not None:
                            recv_cls = f"{inst[0]}.{inst[1]}"
                if recv_cls is None and value_types is not None:
                    recv_cls = value_types.resolve_receiver(
                        rel_path,
                        root,
                        recv_text,
                        scopes,
                        class_fq,
                        var_scope,
                        at_byte,
                        lookup_var_class_fn=lookup_var_class,
                        resolve_symbol_fn=resolve_symbol_fqname,
                        is_known_class_fn=is_known_class,
                    )
                if recv_cls is not None:
                    member_fq = resolver.resolve_class_member(recv_cls, attr_name, known_fqnames)
                    if member_fq is not None:
                        return member_fq
                    for hook_name in _SERVICE_HOOK_MAP.get(attr_name, ()):
                        if _is_repository_service_class(recv_cls, resolver):
                            hook_fq = resolver.resolve_class_member(
                                recv_cls, hook_name, known_fqnames
                            )
                            if hook_fq is not None:
                                return hook_fq
                elif recv_text == "super()" and class_fq is not None:
                    for hook_name in _SERVICE_HOOK_MAP.get(attr_name, ()):
                        if _is_repository_service_class(class_fq, resolver):
                            hook_fq = resolver.resolve_class_member(
                                class_fq, hook_name, known_fqnames
                            )
                            if hook_fq is not None:
                                return hook_fq
            return resolve_symbol_fqname(fn_text, scopes, default=fn_text)

        def record_import(raw_symbol: str, local_name: str, line: int, col: int) -> None:
            """Store an import as a reference when it is internal, else as unresolved."""
            target = translate(raw_symbol)
            resolved_target: str | None = None
            if target in known_fqnames or target in known_modules:
                resolved_target = target
            else:
                res = resolver.resolve_dotted(target)
                if res is None or res[0] not in ("internal", "module"):
                    mod_facts = resolver.facts(module_name)
                    if mod_facts is not None:
                        res = resolver.resolve_django_module(raw_symbol, mod_facts)
                if res is not None and res[0] == "internal":
                    cand = f"{res[1]}.{res[2]}" if res[2] else res[1]
                    if cand not in known_fqnames and res[2]:
                        hop = resolver.resolve(res[1], res[2])
                        if hop is not None and hop[0] == "internal":
                            cand = f"{hop[1]}.{hop[2]}" if hop[2] else hop[1]
                        elif hop is not None and hop[0] == "module":
                            cand = hop[1]
                    if cand in known_fqnames or cand in known_modules:
                        resolved_target = cand
                elif res is not None and res[0] == "module" and res[1] in known_modules:
                    resolved_target = res[1]
            if resolved_target is not None:
                references.append(
                    {
                        "symbol_fqname": resolved_target,
                        "file_path": rel_path,
                        "line": line,
                        "col": col,
                        "ref_kind": "import",
                        "ref_role": RefRole.IMPORT.value,
                    }
                )
                if (
                    local_name.split(".", 1)[0] not in mod_import_conflicts
                    and local_name not in file_import_conflicts
                ):
                    if local_name in file_imports and file_imports[local_name] != resolved_target:
                        file_imports.pop(local_name, None)
                        file_import_conflicts.add(local_name)
                    else:
                        file_imports[local_name] = resolved_target
            else:
                unresolved_refs.append(
                    {
                        "file_path": rel_path,
                        "line": line,
                        "raw_symbol": raw_symbol,
                        "language": "python",
                        "ref_kind": "import",
                        "ref_role": RefRole.IMPORT.value,
                    }
                )

        pre_stack: list[tuple[Node, bool]] = [(root, False)]
        while pre_stack:
            pn, in_class_body = pre_stack.pop()
            if pn.type == "assignment" and not in_class_body:
                sub_key = _extract_subscript_key(pn.child_by_field_name("left"))
                right_n = pn.child_by_field_name("right")
                if sub_key is not None and right_n is not None:
                    if right_n.type == "await" and right_n.named_children:
                        right_n = right_n.named_children[0]
                    if right_n.type == "call":
                        fn_n = right_n.child_by_field_name("function")
                        if fn_n is not None and fn_n.type in ("identifier", "attribute"):
                            callee_t = _get_node_text(fn_n, source_bytes).strip()
                            tgt = resolver.resolve(module_name, callee_t)
                            if tgt is not None and tgt[0] == "internal":
                                callee_fq = f"{tgt[1]}.{tgt[2]}" if tgt[2] else tgt[1]
                                if is_known_class(callee_fq):
                                    app_key_types[sub_key] = callee_fq
                                else:
                                    ret = resolver.resolve_return_type(callee_fq, known_fqnames)
                                    if ret is not None and not ret[0]:
                                        app_key_types[sub_key] = ret[1]
                    elif right_n.type in ("identifier", "attribute"):
                        rhs_t = _get_node_text(right_n, source_bytes).strip()
                        inst = resolver._resolve_instance_class(module_name, rhs_t)
                        if inst is not None:
                            app_key_types[sub_key] = f"{inst[0]}.{inst[1]}"
            next_in_class = (
                True
                if pn.type == "class_definition"
                else (False if pn.type == "function_definition" else in_class_body)
            )
            for c in reversed(pn.children):
                pre_stack.append((c, next_in_class))

        stack: list[
            tuple[Node, str, tuple[str, ...], str | None, int, str | None, _VarScope | None]
        ] = [(root, module_name, (module_name,), None, 1, None, module_var_scope)]
        while stack:
            (
                node,
                scope,
                lexical_scopes,
                enclosing_func_fq,
                enclosing_func_line,
                enclosing_class_fq,
                var_scope,
            ) = stack.pop()
            child_scope = scope
            child_lexical_scopes = lexical_scopes
            child_func_fq = enclosing_func_fq
            child_func_line = enclosing_func_line
            child_class_fq = enclosing_class_fq
            child_var_scope = var_scope
            lookup_scopes = (
                (scope, *lexical_scopes)
                if enclosing_func_fq is None and scope != lexical_scopes[0]
                else lexical_scopes
            )

            # 1. Imports
            if node.type == "import_statement":
                line = node.start_point[0] + 1
                col = node.start_point[1]
                for child in node.children:
                    if child.type == "dotted_name":
                        raw_sym = _get_node_text(child, source_bytes)
                        bound_names.add(raw_sym.split(".", 1)[0])
                        if raw_sym == "argparse":
                            argparse_modules.add(raw_sym)
                        record_import(raw_sym, raw_sym, line, col)
                    elif child.type == "aliased_import":
                        orig_node = child.child_by_field_name("name")
                        alias_node = child.child_by_field_name("alias")
                        if orig_node:
                            raw_sym = _get_node_text(orig_node, source_bytes)
                            if alias_node:
                                alias = _get_node_text(alias_node, source_bytes)
                                bound_names.add(alias)
                            else:
                                alias = raw_sym
                                bound_names.add(raw_sym.split(".", 1)[0])
                            if raw_sym == "argparse":
                                argparse_modules.add(alias)
                            record_import(raw_sym, alias, line, col)

            elif node.type == "import_from_statement":
                line = node.start_point[0] + 1
                col = node.start_point[1]
                mod_name_node = node.child_by_field_name("module_name")
                rel_mod = ""
                relative_dots = 0
                if mod_name_node:
                    if mod_name_node.type == "relative_import":
                        for c in mod_name_node.children:
                            if c.type == "import_prefix":
                                relative_dots = len(_get_node_text(c, source_bytes))
                            elif c.type == "dotted_name":
                                rel_mod = _get_node_text(c, source_bytes)
                    else:
                        rel_mod = _get_node_text(mod_name_node, source_bytes)

                if relative_dots > 0:
                    resolved_mod = _resolve_relative_module(
                        importable_module, is_package, relative_dots, rel_mod
                    )
                else:
                    resolved_mod = rel_mod

                from_argparse = resolved_mod == "argparse"

                for child in node.children:
                    if child.type == "dotted_name" and child != mod_name_node:
                        sym_name = _get_node_text(child, source_bytes)
                        bound_names.add(sym_name)
                        if from_argparse and sym_name == "ArgumentParser":
                            argument_parser_names.add(sym_name)
                        full_sym = f"{resolved_mod}.{sym_name}" if resolved_mod else sym_name
                        record_import(full_sym, sym_name, line, col)
                    elif child.type == "aliased_import":
                        orig_node = child.child_by_field_name("name")
                        alias_node = child.child_by_field_name("alias")
                        if orig_node:
                            sym_name = _get_node_text(orig_node, source_bytes)
                            alias = (
                                _get_node_text(alias_node, source_bytes) if alias_node else sym_name
                            )
                            bound_names.add(alias)
                            if from_argparse and sym_name == "ArgumentParser":
                                argument_parser_names.add(alias)
                            full_sym = f"{resolved_mod}.{sym_name}" if resolved_mod else sym_name
                            record_import(full_sym, alias, line, col)

            # 1b. Assignments
            elif node.type == "assignment":
                right = node.child_by_field_name("right")
                if var_scope is not None and (
                    enclosing_func_fq is not None or enclosing_class_fq is None
                ):
                    eff_byte = 0 if enclosing_func_fq is None else node.end_byte
                    left_n = node.child_by_field_name("left")
                    sub_key = _extract_subscript_key(left_n)
                    if sub_key is not None and right is not None:
                        is_f, cls_fq = resolve_rhs_binding(
                            right, lookup_scopes, enclosing_class_fq, var_scope, node.start_byte
                        )
                        if cls_fq is not None and not is_f:
                            app_key_types[sub_key] = cls_fq
                    targets = python_target_names(left_n, source_bytes)
                    if (
                        len(targets) == 1
                        and left_n is not None
                        and left_n.type in ("identifier", "attribute")
                    ):
                        tgt = targets[0]
                        if "." not in tgt or (tgt.startswith("self.") and tgt.count(".") == 1):
                            is_factory, cls_fq = resolve_type_binding(
                                node.child_by_field_name("type"), lookup_scopes
                            )
                            is_queryset = False
                            if cls_fq is None:
                                is_factory, cls_fq = resolve_rhs_binding(
                                    right,
                                    lookup_scopes,
                                    enclosing_class_fq,
                                    var_scope,
                                    node.start_byte,
                                )
                            if cls_fq is None:
                                orm = resolve_orm_binding(
                                    right, lookup_scopes, var_scope, node.start_byte
                                )
                                if orm is not None and orm.kind == "instance":
                                    cls_fq = orm.model_fq
                                elif orm is not None and orm.kind == "queryset":
                                    cls_fq, is_queryset = orm.model_fq, True
                            if (
                                cls_fq is None
                                and value_types is not None
                                and enclosing_func_fq is not None
                                and not value_types.is_changed(rel_path, root, tgt, node.start_byte)
                            ):
                                cls_fq = value_types.resolve_call_return(
                                    right,
                                    lookup_scopes,
                                    enclosing_class_fq,
                                    var_scope,
                                    resolve_call_target_fn=resolve_call_target,
                                )
                                if (
                                    cls_fq is None
                                    and right is not None
                                    and right.type == "attribute"
                                ):
                                    right_text = _get_node_text(right, source_bytes).strip()
                                    if "(" not in right_text and lookup_var_class(
                                        right_text.split(".", 1)[0],
                                        var_scope,
                                        enclosing_class_fq,
                                        node.start_byte,
                                    ):
                                        cls_fq = value_types.resolve_receiver(
                                            rel_path,
                                            root,
                                            right_text,
                                            lookup_scopes,
                                            enclosing_class_fq,
                                            var_scope,
                                            node.start_byte,
                                            lookup_var_class_fn=lookup_var_class,
                                            resolve_symbol_fn=resolve_symbol_fqname,
                                            is_known_class_fn=is_known_class,
                                        )
                            if enclosing_func_fq is not None or cls_fq is not None:
                                var_scope.bind(
                                    tgt,
                                    cls_fq,
                                    eff_byte,
                                    is_factory=is_factory,
                                    is_queryset=is_queryset,
                                )
                    else:
                        orm = resolve_orm_binding(right, lookup_scopes, var_scope, node.start_byte)
                        first_cls = (
                            orm.model_fq if orm is not None and orm.kind == "tuple0" else None
                        )
                        if (
                            first_cls is None
                            and value_types is not None
                            and enclosing_func_fq is not None
                            and targets
                            and not value_types.is_changed(
                                rel_path, root, targets[0], node.start_byte
                            )
                        ):
                            first_cls = value_types.resolve_call_return(
                                right,
                                lookup_scopes,
                                enclosing_class_fq,
                                var_scope,
                                resolve_call_target_fn=resolve_call_target,
                                inner="tuple",
                            )
                        for idx, tgt in enumerate(targets):
                            clean_tgt = tgt.lstrip("*")
                            if clean_tgt.startswith("self.") and clean_tgt.count(".") == 1:
                                var_scope.bind(clean_tgt, None, eff_byte)
                            elif "." not in clean_tgt:
                                var_scope.bind(clean_tgt, first_cls if idx == 0 else None, eff_byte)
                if right is not None and right.type == "call":
                    fn_node = right.child_by_field_name("function")
                    if fn_node is not None and fn_node.type in ("identifier", "attribute"):
                        callee_text = re.sub(r"\s+", "", _get_node_text(fn_node, source_bytes))
                        if resolver.factory_kind(module_name, callee_text) in RECEIVER_ROUTE_ATTRS:
                            deps_val = _get_call_kwarg(right, source_bytes, ("dependencies",))
                            if deps_val is not None:
                                for _marker, t, n in _dependency_calls(deps_val, source_bytes):
                                    if t:
                                        sym_fq = resolver.resolve_dependency_fqname(module_name, t)
                                        references.append(
                                            {
                                                "symbol_fqname": sym_fq,
                                                "file_path": rel_path,
                                                "line": n.start_point[0] + 1,
                                                "col": n.start_point[1],
                                                "ref_kind": "call",
                                                "ref_role": _python_ref_role(
                                                    n, source_bytes, imported_pkgs, tree_index
                                                ),
                                            }
                                        )

            elif (
                node.type in ("augmented_assignment", "delete_statement")
                and var_scope is not None
                and (enclosing_func_fq is not None or enclosing_class_fq is None)
            ):
                eff_byte = 0 if enclosing_func_fq is None else node.end_byte
                tgt_nodes = (
                    [node.child_by_field_name("left")]
                    if node.type == "augmented_assignment"
                    else list(node.named_children)
                )
                for tgt_n in tgt_nodes:
                    for tgt in python_target_names(tgt_n, source_bytes):
                        clean_tgt = tgt.lstrip("*")
                        if "." not in clean_tgt or (
                            clean_tgt.startswith("self.") and clean_tgt.count(".") == 1
                        ):
                            var_scope.bind(clean_tgt, None, eff_byte)

            elif (
                node.type == "named_expression"
                and var_scope is not None
                and (enclosing_func_fq is not None or enclosing_class_fq is None)
            ):
                eff_byte = 0 if enclosing_func_fq is None else node.end_byte
                nm_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if nm_node is not None and val_node is not None:
                    nm_text = _get_node_text(nm_node, source_bytes).strip()
                    cls_fq: str | None = None
                    if value_types is not None and not value_types.is_changed(
                        rel_path, root, nm_text, node.start_byte
                    ):
                        cls_fq = value_types.resolve_call_return(
                            val_node,
                            lookup_scopes,
                            enclosing_class_fq,
                            var_scope,
                            resolve_call_target_fn=resolve_call_target,
                        )
                    var_scope.bind(nm_text, cls_fq, eff_byte)

            # 2. Calls
            elif node.type == "call":
                fn_node = node.child_by_field_name("function")
                if fn_node:
                    fn_text = _get_node_text(fn_node, source_bytes).strip()
                    line = node.start_point[0] + 1
                    col = node.start_point[1]
                    _, _, called_attr = fn_text.rpartition(".")
                    if is_argument_parser(fn_text):
                        parser_constructed = True
                    if called_attr in ("parse_args", "parse_known_args"):
                        argparse_parse_calls.append((node, enclosing_func_fq, enclosing_func_line))
                    elif called_attr == "add_subparsers":
                        has_subparsers = True
                    elif called_attr == "add_parser":
                        subcmd = _first_positional_string_arg(
                            node, source_bytes
                        ) or _get_call_kwarg_string(node, source_bytes, ("name",))
                        if subcmd:
                            add_parser_calls.append(
                                (node, subcmd, enclosing_func_fq, enclosing_func_line)
                            )

                    target_fqname = resolve_call_target(
                        fn_text,
                        lookup_scopes,
                        enclosing_class_fq,
                        var_scope,
                        node.start_byte,
                    )

                    references.append(
                        {
                            "symbol_fqname": target_fqname,
                            "file_path": rel_path,
                            "line": line,
                            "col": col,
                            "ref_kind": "call",
                            "ref_role": _python_ref_role(
                                node, source_bytes, imported_pkgs, tree_index
                            ),
                        }
                    )
                    self._record_router_mount(
                        node,
                        fn_text,
                        source_bytes,
                        rel_path,
                        module_name,
                        resolver,
                        references,
                        record_mount=False,
                        tree_index=tree_index,
                    )

                    if fn_node.type in ("identifier", "attribute"):
                        callee_text = re.sub(r"\s+", "", fn_text)
                        if resolver.factory_kind(module_name, callee_text) in ASGI_LIFECYCLE_KINDS:
                            lifespan_node = _get_call_kwarg(node, source_bytes, ("lifespan",))
                            if lifespan_node is not None and lifespan_node.type in (
                                "identifier",
                                "attribute",
                            ):
                                ident = _get_node_text(lifespan_node, source_bytes).strip()
                                add_entrypoint(
                                    {
                                        "kind": "event",
                                        "name": ident,
                                        "method": None,
                                        "route_or_trigger": "lifespan",
                                        "file_path": rel_path,
                                        "line": lifespan_node.start_point[0] + 1,
                                        "symbol_fqname": resolve_symbol_fqname(
                                            ident, lookup_scopes, default=f"{module_name}.{ident}"
                                        ),
                                        "auth_symbols_json": "[]",
                                    }
                                )
                        elif called_attr == "add_event_handler" and fn_node.type == "attribute":
                            obj_node = fn_node.child_by_field_name("object")
                            if obj_node is not None:
                                recv = re.sub(r"\s+", "", _get_node_text(obj_node, source_bytes))
                                if (
                                    resolver.receiver_kind(module_name, recv)
                                    in ASGI_LIFECYCLE_KINDS
                                ):
                                    ev = _first_positional_string_arg(
                                        node, source_bytes
                                    ) or _get_call_kwarg_string(node, source_bytes, ("event_type",))
                                    handler_node = _get_call_kwarg(
                                        node, source_bytes, ("func",)
                                    ) or _nth_positional_arg(node, 1)
                                    if (
                                        ev in LIFECYCLE_EVENTS
                                        and handler_node is not None
                                        and handler_node.type in ("identifier", "attribute")
                                    ):
                                        ident = _get_node_text(handler_node, source_bytes).strip()
                                        add_entrypoint(
                                            {
                                                "kind": "event",
                                                "name": ident,
                                                "method": None,
                                                "route_or_trigger": f"on_event:{ev}",
                                                "file_path": rel_path,
                                                "line": handler_node.start_point[0] + 1,
                                                "symbol_fqname": resolve_symbol_fqname(
                                                    ident,
                                                    lookup_scopes,
                                                    default=f"{module_name}.{ident}",
                                                ),
                                                "auth_symbols_json": "[]",
                                            }
                                        )

            elif node.type == "decorator":
                dec_expr = next((c for c in node.named_children if c.type != "comment"), None)
                if dec_expr is not None and dec_expr.type != "call":
                    fn_text = _dotted_decorator_name(dec_expr, source_bytes)
                    if (
                        fn_text
                        and fn_text not in _BUILTIN_BARE_DECORATORS
                        and not fn_text.endswith(".setter")
                    ):
                        head = fn_text.split(".", 1)[0]
                        uncertain = (
                            head in mod_import_conflicts
                            or head in file_import_conflicts
                            or fn_text in file_import_conflicts
                            or head in mod_assigned_names
                            or mod_def_counts.get(head, 0) > 1
                            or (head in bound_names and mod_def_counts.get(head, 0) > 0)
                        )
                        if (
                            not uncertain
                            and enclosing_func_fq is None
                            and enclosing_class_fq is not None
                            and head in class_body_bindings.get(enclosing_class_fq, ())
                        ):
                            uncertain = True
                        if (
                            not uncertain
                            and var_scope is not None
                            and var_scope is not module_var_scope
                        ):
                            if (
                                var_scope is not None
                                and var_scope.lookup(head, dec_expr.start_byte)[0]
                            ):
                                uncertain = True
                            elif value_types is not None:
                                scope_info = value_types._scope_info(
                                    rel_path, root, dec_expr.start_byte
                                )
                                if (
                                    head in scope_info["params"]
                                    or scope_info["assigned_counts"].get(head, 0) > 0
                                ):
                                    uncertain = True
                        if not uncertain:
                            target_fqname = resolve_call_target(
                                fn_text,
                                lookup_scopes,
                                enclosing_class_fq,
                                var_scope,
                                dec_expr.start_byte,
                            )
                            if target_fqname not in known_fqnames:
                                res = resolver.resolve_dotted(target_fqname)
                                if res is not None and res[0] == "internal":
                                    cand = f"{res[1]}.{res[2]}" if res[2] else res[1]
                                    if cand not in known_fqnames and res[2]:
                                        hop = resolver.resolve(res[1], res[2])
                                        if hop is not None and hop[0] == "internal":
                                            cand = f"{hop[1]}.{hop[2]}" if hop[2] else hop[1]
                                    if cand in known_fqnames:
                                        target_fqname = cand
                            if target_fqname in known_fqnames:
                                references.append(
                                    {
                                        "symbol_fqname": target_fqname,
                                        "file_path": rel_path,
                                        "line": dec_expr.start_point[0] + 1,
                                        "col": dec_expr.start_point[1],
                                        "ref_kind": "call",
                                        "ref_role": _python_ref_role(
                                            dec_expr, source_bytes, imported_pkgs, tree_index
                                        ),
                                    }
                                )

            # 3. Entrypoint detection
            # 3a. Decorated functions (FastAPI, Flask, click, typer). A decorator is an
            # entrypoint only when its receiver resolves to an object created by a known
            # framework factory; unresolvable receivers are recorded as unresolved refs.
            elif node.type == "decorated_definition" and not is_test:
                func_node = None
                class_node = None
                decorator_nodes: list[Node] = []
                for c in node.children:
                    if c.type == "decorator":
                        decorator_nodes.append(c)
                    elif c.type == "function_definition":
                        func_node = c
                    elif c.type == "class_definition":
                        class_node = c

                if class_node:
                    cls_name_node = class_node.child_by_field_name("name")
                    cls_name = _get_node_text(cls_name_node, source_bytes) if cls_name_node else ""
                    if cls_name and resolver.is_flask_restx_resource_class(module_name, cls_name):
                        cls_body = class_node.child_by_field_name("body")
                        cls_methods: list[tuple[str, Node, list[str]]] = []
                        for member in cls_body.named_children if cls_body is not None else ():
                            member_decs: list[str] = []
                            member_def: Node | None = member
                            if member.type == "decorated_definition":
                                member_def = None
                                for mc in member.children:
                                    if mc.type == "decorator":
                                        member_decs.append(_get_node_text(mc, source_bytes).strip())
                                    elif mc.type == "function_definition":
                                        member_def = mc
                            if member_def is not None and member_def.type == "function_definition":
                                mname_node = member_def.child_by_field_name("name")
                                mname = (
                                    _get_node_text(mname_node, source_bytes) if mname_node else ""
                                )
                                if mname in HTTP_VERB_ATTRS:
                                    cls_methods.append((mname, member_def, member_decs))
                        if cls_methods:
                            cls_decorators = [
                                _get_node_text(d, source_bytes).strip() for d in decorator_nodes
                            ]
                            cls_fqname = f"{scope}.{cls_name}" if scope else cls_name
                            dependency_refs: set[tuple[int, int, str]] = set()
                            for dec_node in decorator_nodes:
                                split = _split_decorator(dec_node, source_bytes)
                                if split is None or split[1] != "route":
                                    continue
                                receiver, attr, call_node = split
                                kind = resolver.receiver_kind(module_name, receiver)
                                if kind not in ("flask_restx_ns", "flask_restx_api"):
                                    continue
                                route_urls = self._extract_route_urls(
                                    call_node, source_bytes, resolver, module_name
                                )
                                for route_url in route_urls:
                                    for mname, mnode, mdecs in cls_methods:
                                        for entry in self._route_entrypoints(
                                            mnode,
                                            call_node,
                                            receiver,
                                            attr,
                                            [*cls_decorators, *mdecs],
                                            source_bytes,
                                            rel_path,
                                            module_name,
                                            f"{cls_name}.{mname}",
                                            f"{cls_fqname}.{mname}",
                                            resolver,
                                            references,
                                            dependency_refs,
                                            method_override=mname.upper(),
                                            raw_path_override=route_url,
                                        ):
                                            add_entrypoint(entry)
                    if cls_name:
                        cls_decorators = [
                            _get_node_text(d, source_bytes).strip() for d in decorator_nodes
                        ]
                        cls_fqname = f"{scope}.{cls_name}" if scope else cls_name
                        view_dep_refs: set[tuple[int, int, str]] = set()
                        for dec_node in decorator_nodes:
                            split = _split_decorator(dec_node, source_bytes)
                            if split is None or split[1] != "view":
                                continue
                            receiver, attr, call_node = split
                            if resolver.receiver_kind(module_name, receiver) != "aiohttp_routes":
                                continue
                            p_node = (
                                _get_call_kwarg(call_node, source_bytes, ("path",))
                                or _nth_positional_arg(call_node, 0)
                                if call_node is not None
                                else None
                            )
                            raw_p = resolver.resolve_route_path_expr(
                                module_name, p_node, source_bytes
                            )
                            for verb in _cbv_class_verbs(module_name, cls_name, resolver):
                                for entry in self._route_entrypoints(
                                    class_node,
                                    call_node,
                                    receiver,
                                    attr,
                                    cls_decorators,
                                    source_bytes,
                                    rel_path,
                                    module_name,
                                    cls_name,
                                    cls_fqname,
                                    resolver,
                                    references,
                                    view_dep_refs,
                                    method_override=verb,
                                    raw_path_override=raw_p if raw_p is not None else "/",
                                ):
                                    add_entrypoint(entry)

                if func_node:
                    name_node = func_node.child_by_field_name("name")
                    func_name = _get_node_text(name_node, source_bytes) if name_node else ""
                    func_line = func_node.start_point[0] + 1
                    func_fqname = f"{scope}.{func_name}" if scope else func_name
                    decorators = [_get_node_text(d, source_bytes).strip() for d in decorator_nodes]
                    dependency_refs: set[tuple[int, int, str]] = set()

                    for dec_node in decorator_nodes:
                        dec_expr = next(
                            (c for c in dec_node.named_children if c.type != "comment"), None
                        )
                        dec_call = (
                            dec_expr if dec_expr is not None and dec_expr.type == "call" else None
                        )
                        dec_fn = (
                            dec_call.child_by_field_name("function")
                            if dec_call is not None
                            else dec_expr
                        )
                        if dec_fn is not None:
                            dec_fn_text = re.sub(r"\s+", "", _get_node_text(dec_fn, source_bytes))
                            dec_head, dec_sep, dec_tail = dec_fn_text.partition(".")
                            dec_mod_facts = resolver.facts(module_name)
                            dec_bindings = dec_mod_facts.bindings if dec_mod_facts else {}
                            if dec_sep:
                                bound_head = dec_bindings.get(dec_head) or file_imports.get(
                                    dec_head, ""
                                )
                                resolved_dec = f"{bound_head}.{dec_tail}" if bound_head else ""
                            else:
                                resolved_dec = dec_bindings.get(dec_fn_text) or file_imports.get(
                                    dec_fn_text, ""
                                )
                            if resolved_dec == "litestar_queues.task" or (
                                resolved_dec.startswith("litestar_queues.")
                                and resolved_dec.endswith(".task")
                            ):
                                task_name = (
                                    (
                                        _first_positional_string_arg(dec_call, source_bytes)
                                        or _get_call_kwarg_string(dec_call, source_bytes, ("name",))
                                    )
                                    if dec_call is not None
                                    else None
                                ) or func_name
                                cron_expr = (
                                    _get_call_kwarg_string(dec_call, source_bytes, ("cron",))
                                    if dec_call is not None
                                    else None
                                )
                                add_entrypoint(
                                    {
                                        "kind": "cron" if cron_expr else "queue_consumer",
                                        "name": func_name,
                                        "method": None,
                                        "route_or_trigger": cron_expr or task_name,
                                        "file_path": rel_path,
                                        "line": func_line,
                                        "symbol_fqname": func_fqname,
                                        "auth_symbols_json": "[]",
                                    }
                                )
                                continue
                        split = _split_decorator(dec_node, source_bytes)
                        if split is None or split[1] not in ROUTE_LIKE_ATTRS:
                            continue
                        receiver, attr, call_node = split
                        kind = resolver.receiver_kind(
                            module_name,
                            receiver,
                            func_scope=_enclosing_func_name(
                                func_node, source_bytes, enclosing_func_by_id
                            ),
                        )
                        if kind is None:
                            unresolved_refs.append(
                                {
                                    "file_path": rel_path,
                                    "line": dec_node.start_point[0] + 1,
                                    "raw_symbol": f"{receiver}.{attr}",
                                    "language": "python",
                                    "ref_role": RefRole.DECORATOR.value,
                                }
                            )
                            continue

                        if attr in RECEIVER_ROUTE_ATTRS.get(kind, ()):
                            for entry in self._route_entrypoints(
                                func_node,
                                call_node,
                                receiver,
                                attr,
                                decorators,
                                source_bytes,
                                rel_path,
                                module_name,
                                func_name,
                                func_fqname,
                                resolver,
                                references,
                                dependency_refs,
                                tree_index=tree_index,
                            ):
                                add_entrypoint(entry)
                        elif (
                            attr == "on_event"
                            and kind in ASGI_LIFECYCLE_KINDS
                            and call_node is not None
                        ):
                            ev = _first_positional_string_arg(
                                call_node, source_bytes
                            ) or _get_call_kwarg_string(call_node, source_bytes, ("event_type",))
                            if ev in LIFECYCLE_EVENTS:
                                add_entrypoint(
                                    {
                                        "kind": "event",
                                        "name": func_name,
                                        "method": None,
                                        "route_or_trigger": f"on_event:{ev}",
                                        "file_path": rel_path,
                                        "line": func_line,
                                        "symbol_fqname": func_fqname,
                                        "auth_symbols_json": "[]",
                                    }
                                )
                        elif attr in RECEIVER_CLI_ATTRS.get(kind, ()):
                            cmd_name = (
                                (
                                    _first_positional_string_arg(call_node, source_bytes)
                                    or _get_call_kwarg_string(call_node, source_bytes, ("name",))
                                )
                                if call_node is not None
                                else None
                            ) or func_name
                            add_entrypoint(
                                {
                                    "kind": "cli",
                                    "name": cmd_name,
                                    "method": None,
                                    "route_or_trigger": cmd_name,
                                    "file_path": rel_path,
                                    "line": func_line,
                                    "symbol_fqname": func_fqname,
                                    "auth_symbols_json": "[]",
                                }
                            )

            # 3b. if __name__ == "__main__":
            elif node.type == "if_statement":
                cond = node.child_by_field_name("condition")
                if cond:
                    cond_text = (
                        _get_node_text(cond, source_bytes).replace(" ", "").replace("'", '"')
                    )
                    if '__name__=="__main__"' in cond_text or '"__main__"==__name__' in cond_text:
                        add_entrypoint(
                            {
                                "kind": "main",
                                "name": "__main__",
                                "method": None,
                                "route_or_trigger": '__name__ == "__main__"',
                                "file_path": rel_path,
                                "line": node.start_point[0] + 1,
                                "col": columns.col(node.start_point[0], node.start_point[1]),
                                "block_end_line": node.end_point[0] + 1,
                                "symbol_fqname": f"{module_name}.__main__",
                                "auth_symbols_json": "[]",
                            }
                        )

            elif (
                node.type == "with_item" and var_scope is not None and enclosing_func_fq is not None
            ):
                for child in node.named_children:
                    if child.type == "as_pattern" and len(child.named_children) >= 2:
                        val_n = child.named_children[0]
                        alias_n = child.named_children[1]
                        targets = python_target_names(alias_n, source_bytes)
                        if (
                            len(targets) == 1
                            and "." not in targets[0]
                            and not targets[0].startswith("*")
                        ):
                            is_factory, cls_fq = resolve_rhs_binding(
                                val_n,
                                lookup_scopes,
                                enclosing_class_fq,
                                var_scope,
                                node.start_byte,
                                allow_non_factory_return=True,
                            )
                            var_scope.bind(targets[0], cls_fq, node.end_byte, is_factory=is_factory)
                        else:
                            for tgt in targets:
                                clean_tgt = tgt.lstrip("*")
                                if "." not in clean_tgt or (
                                    clean_tgt.startswith("self.") and clean_tgt.count(".") == 1
                                ):
                                    var_scope.bind(clean_tgt, None, node.end_byte)

            elif (
                node.type == "for_statement"
                and var_scope is not None
                and enclosing_func_fq is not None
            ):
                left_n = node.child_by_field_name("left")
                if left_n is not None:
                    targets = python_target_names(left_n, source_bytes)
                    iter_cls: str | None = None
                    if (
                        len(targets) == 1
                        and "." not in targets[0]
                        and not targets[0].startswith("*")
                    ):
                        orm = resolve_orm_binding(
                            node.child_by_field_name("right"),
                            lookup_scopes,
                            var_scope,
                            node.start_byte,
                        )
                        if orm is not None and orm.kind == "queryset":
                            iter_cls = orm.model_fq
                    for idx, tgt in enumerate(targets):
                        clean_tgt = tgt.lstrip("*")
                        if clean_tgt.startswith("self.") and clean_tgt.count(".") == 1:
                            var_scope.bind(clean_tgt, None, left_n.end_byte)
                        elif "." not in clean_tgt:
                            var_scope.bind(
                                clean_tgt, iter_cls if idx == 0 else None, left_n.end_byte
                            )

            elif (
                node.type == "except_clause"
                and var_scope is not None
                and enclosing_func_fq is not None
            ):
                for child in node.named_children:
                    if child.type == "as_pattern":
                        alias_n = child.child_by_field_name("alias")
                        for tgt in python_target_names(alias_n, source_bytes):
                            clean_tgt = tgt.lstrip("*")
                            if "." not in clean_tgt or (
                                clean_tgt.startswith("self.") and clean_tgt.count(".") == 1
                            ):
                                var_scope.bind(clean_tgt, None, child.end_byte)

            elif node.type == "lambda":
                child_var_scope = _VarScope(parent=var_scope)
                bind_function_params(node, child_var_scope, child_lexical_scopes, None)

            elif node.type in (
                "list_comprehension",
                "set_comprehension",
                "dictionary_comprehension",
                "generator_expression",
            ):
                child_var_scope = _VarScope(parent=var_scope)
                for child in node.named_children:
                    if child.type == "for_in_clause":
                        left_n = child.child_by_field_name("left")
                        for tgt in python_target_names(left_n, source_bytes):
                            if "." not in tgt:
                                child_var_scope.bind(tgt, None, node.start_byte)

            elif node.type in ("function_definition", "class_definition"):
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    def_name = _get_node_text(name_node, source_bytes)
                    if var_scope is not None and enclosing_func_fq is not None:
                        var_scope.bind(def_name, None, node.start_byte)
                    child_scope = f"{scope}.{def_name}"
                    if node.type == "function_definition":
                        child_lexical_scopes = (child_scope, *lexical_scopes)
                        child_func_fq = child_scope
                        child_func_line = node.start_point[0] + 1
                        child_var_scope = _VarScope(parent=var_scope)
                        bind_function_params(
                            node,
                            child_var_scope,
                            child_lexical_scopes,
                            enclosing_class_fq if enclosing_func_fq is None else None,
                        )
                    else:
                        child_func_fq = None
                        child_func_line = 1
                        child_class_fq = child_scope
                        if (
                            not is_test
                            and enclosing_func_fq is None
                            and child_scope == f"{module_name}.Command"
                            and _is_management_command_path(rel_path)
                            and resolver.is_django_command_class(module_name, "Command")
                        ):
                            cmd_symbol = child_scope
                            cmd_line = node.start_point[0] + 1
                            cmd_body = node.child_by_field_name("body")
                            cmd_methods: dict[str, Node] = {}
                            for member in cmd_body.named_children if cmd_body else ():
                                if member.type == "decorated_definition":
                                    member = member.child_by_field_name("definition") or member
                                member_name = member.child_by_field_name("name")
                                if member.type == "function_definition" and member_name:
                                    cmd_methods.setdefault(
                                        _get_node_text(member_name, source_bytes), member
                                    )
                            for handler in ("handle", "handle_label", "handle_app_config"):
                                if handler in cmd_methods:
                                    cmd_symbol = f"{child_scope}.{handler}"
                                    cmd_line = cmd_methods[handler].start_point[0] + 1
                                    break
                            cmd_name = Path(rel_path).stem
                            add_entrypoint(
                                {
                                    "kind": "cli",
                                    "name": cmd_name,
                                    "method": None,
                                    "route_or_trigger": cmd_name,
                                    "file_path": rel_path,
                                    "line": cmd_line,
                                    "symbol_fqname": cmd_symbol,
                                    "auth_symbols_json": "[]",
                                }
                            )
                        cls_body = node.child_by_field_name("body")
                        class_body_bindings[child_class_fq] = (
                            set(_scope_bindings(cls_body)) if cls_body is not None else set()
                        )
                        class_attr_types[child_class_fq] = collect_class_attrs(
                            node, child_class_fq, (child_class_fq, *lexical_scopes)
                        )

            stack.extend(
                (
                    child,
                    child_scope,
                    child_lexical_scopes,
                    child_func_fq,
                    child_func_line,
                    child_class_fq,
                    child_var_scope,
                )
                for child in reversed(node.children)
            )

        # 3c. Argparse CLI detection: the file builds an ``ArgumentParser`` and parses
        # argv with it, or calls parse_args on an imported ArgumentParser / builder.
        matched_parse: tuple[Node, str | None, int] | None = None
        if parser_constructed and argparse_parse_calls:
            matched_parse = argparse_parse_calls[0]
        elif argparse_parse_calls:
            for call_n, fn_fq, fn_line in argparse_parse_calls:
                if resolver.is_argparse_receiver(
                    module_name, call_n, source_bytes, parent_by_id=tree_index.parent_by_id
                ):
                    matched_parse = (call_n, fn_fq, fn_line)
                    break

        if matched_parse is not None:
            call_n, fn_fq, fn_line = matched_parse
            add_entrypoint(
                {
                    "kind": "cli",
                    "name": Path(rel_path).stem,
                    "method": None,
                    "route_or_trigger": "argparse",
                    "file_path": rel_path,
                    "line": fn_line if fn_fq else (call_n.start_point[0] + 1),
                    "symbol_fqname": fn_fq,
                    "auth_symbols_json": "[]",
                }
            )

        # 3d. Argparse subcommands (``subparsers.add_parser("<name>")``)
        if add_parser_calls and (
            argparse_modules or argument_parser_names or has_subparsers or parser_constructed
        ):
            for call_n, subcmd, fn_fq, _fn_line in add_parser_calls:
                add_entrypoint(
                    {
                        "kind": "cli",
                        "name": subcmd,
                        "method": None,
                        "route_or_trigger": subcmd,
                        "file_path": rel_path,
                        "line": call_n.start_point[0] + 1,
                        "symbol_fqname": fn_fq,
                        "auth_symbols_json": "[]",
                    }
                )

        # 3e. Django urlpatterns (path / re_path / url / include)
        if not is_test:
            mod_facts = resolver.facts(module_name)
            if mod_facts is not None and mod_facts.django_pattern_nodes:
                for var_name, call_nodes in list(mod_facts.django_pattern_nodes.items()):
                    target: _Target = ("internal", module_name, var_name)
                    if var_name != "urlpatterns" and target not in resolver.mounts:
                        continue
                    prefix_variants = resolver.get_effective_prefixes_and_deps(target)
                    for call_node in call_nodes:
                        extracted = _extract_django_pattern_call(
                            call_node, module_name, source_bytes, resolver
                        )
                        if extracted is None:
                            continue
                        norm_route, view_node = extracted
                        if _django_include_arg(
                            view_node, module_name, source_bytes, resolver
                        ) or _django_include_arg(call_node, module_name, source_bytes, resolver):
                            continue
                        resolved_view = _resolve_django_view(
                            view_node, module_name, source_bytes, resolver
                        )
                        if resolved_view is None:
                            continue
                        (
                            handler_name,
                            handler_fqname,
                            auth_symbols,
                            auth_evidence,
                            methods,
                        ) = resolved_view
                        view_key = tuple(handler_fqname.rsplit(".", 1))
                        given = _get_node_text(view_node, source_bytes)
                        names = re.findall(r"[^\W\d][\w.]*", given.replace(".as_view", ""))
                        swapped = any(resolver.replaced(module_name, x) for x in names)
                        args = module_name, _as_view_call(view_node, source_bytes)
                        view_mod, view_sym = (
                            handler_fqname.rsplit(".", 1)
                            if "." in handler_fqname
                            else ("", handler_fqname)
                        )
                        target_file = resolver.paths.get(view_mod, rel_path)
                        target_facts = resolver.facts(view_mod) if target_file != rel_path else None
                        target_line = (
                            target_facts.symbol_lines.get(view_sym, call_node.start_point[0] + 1)
                            if target_facts is not None
                            else call_node.start_point[0] + 1
                        )
                        seen_paths: set[tuple[str, str]] = set()
                        for prefixes, _ in prefix_variants:
                            full_route = _join_route_paths(*prefixes, norm_route)
                            for m in methods:
                                if (m, full_route) in seen_paths:
                                    continue
                                seen_paths.add((m, full_route))
                                symbols, evidences, reason = auth_symbols, auth_evidence, None
                                if not (symbols or swapped):
                                    symbols, evidences, reason = resolver.drf_login_with_evidence(
                                        view_key, m, given=args
                                    )
                                add_entrypoint(
                                    {
                                        "kind": "http",
                                        "name": handler_name,
                                        "method": m,
                                        "route_or_trigger": full_route,
                                        "file_path": target_file,
                                        "source_file": rel_path
                                        if target_file != rel_path
                                        else None,
                                        "line": target_line,
                                        "symbol_fqname": handler_fqname,
                                        "auth_symbols_json": json.dumps(symbols),
                                        "auth_evidence": (
                                            json.dumps(evidences) if symbols else None
                                        ),
                                        **_drf_status(symbols, reason),
                                    }
                                )

            # 3e-2. DRF router.register(prefix, viewset)
            if mod_facts is not None and mod_facts.drf_registrations:
                for router_var, reg_prefix, vs_node, reg_line in mod_facts.drf_registrations:
                    r_target = resolver.resolve_django_symbol(module_name, router_var)
                    if (
                        r_target is None
                        or r_target[0] != "internal"
                        or resolver.target_kind(r_target) != "drf_router"
                    ):
                        continue
                    reg_prefix_str = (
                        reg_prefix
                        if isinstance(reg_prefix, str)
                        else _resolve_fstring_module_constants(reg_prefix, source_bytes, mod_facts)
                    )
                    if reg_prefix_str is None:
                        continue
                    custom_routes = resolver.drf_router_routes(r_target)
                    r_prefixes = resolver.get_effective_prefixes_and_deps(r_target)
                    vs_txt = re.sub(r"\s+", "", _get_node_text(vs_node, source_bytes))
                    vs_t = resolver.resolve_django_symbol(module_name, vs_txt)
                    if vs_t is None or vs_t[0] != "internal":
                        continue
                    vs_mod, vs_name = vs_t[1], vs_t[2]
                    vs_fq = f"{vs_mod}.{vs_name}"
                    vs_short = vs_name.rsplit(".", 1)[-1]
                    list_verbs: list[str] = []
                    detail_verbs: list[str] = []
                    viewset_actions: set[str] = set()
                    actions: list[tuple[str, list[str], bool, str]] = []
                    vs_stack = [(vs_mod, vs_name)]
                    vs_seen: set[tuple[str, str]] = set()
                    while vs_stack:
                        ck = vs_stack.pop()
                        cf = resolver.facts(ck[0])
                        if ck in vs_seen or cf is None:
                            continue
                        vs_seen.add(ck)
                        for m in cf.class_methods.get(ck[1], ()):
                            viewset_actions.add(m)
                            if m in ("list", "create"):
                                v = _DRF_VIEWSET_METHOD_VERBS[m]
                                if v not in list_verbs:
                                    list_verbs.append(v)
                            elif m in ("retrieve", "update", "partial_update", "destroy"):
                                v = _DRF_VIEWSET_METHOD_VERBS[m]
                                if v not in detail_verbs:
                                    detail_verbs.append(v)
                        actions.extend(cf.drf_actions.get(ck[1], ()))
                        for base in cf.classes.get(ck[1], ()):
                            bs = base.rsplit(".", 1)[-1]
                            if bs == "ModelViewSet":
                                viewset_actions.update(_DRF_VIEWSET_METHOD_VERBS)
                                for v in ("GET", "POST"):
                                    if v not in list_verbs:
                                        list_verbs.append(v)
                                for v in ("GET", "PUT", "PATCH", "DELETE"):
                                    if v not in detail_verbs:
                                        detail_verbs.append(v)
                            elif bs == "ReadOnlyModelViewSet":
                                viewset_actions.update(("list", "retrieve"))
                                if "GET" not in list_verbs:
                                    list_verbs.append("GET")
                                if "GET" not in detail_verbs:
                                    detail_verbs.append("GET")
                            bt = resolver.resolve_django_symbol(ck[0], base)
                            if bt is not None and bt[0] == "internal":
                                vs_stack.append((bt[1], bt[2]))
                    clean_reg = _normalize_django_route(reg_prefix_str, is_regex=True).strip("/")
                    base_p = f"/{clean_reg}/" if clean_reg else "/"
                    det_p = f"/{clean_reg}/{{pk}}/" if clean_reg else "/{pk}/"
                    if custom_routes is not None:
                        static_routes, dynamic_routes = custom_routes
                        specs: list[tuple[str, str, str, str, str]] = [
                            (
                                _expand_drf_route_url(url_tpl, clean_reg),
                                verb,
                                vs_short,
                                vs_fq,
                                act_name,
                            )
                            for url_tpl, mapping in static_routes
                            for verb, act_name in mapping.items()
                            if act_name in viewset_actions
                        ]
                        for act_n, act_vs, is_det, up in actions:
                            norm_up = _normalize_django_route(up, is_regex=True).strip("/")
                            for url_tpl, dyn_det in dynamic_routes:
                                if dyn_det != is_det:
                                    continue
                                sub_p = _expand_drf_route_url(url_tpl, clean_reg, url_path=norm_up)
                                for v in act_vs:
                                    specs.append((sub_p, v, act_n, f"{vs_fq}.{act_n}", act_n))
                    else:
                        specs = (
                            [(base_p, v, vs_short, vs_fq, _DRF_LIST[v]) for v in list_verbs]
                            + [(det_p, v, vs_short, vs_fq, _DRF_DETAIL[v]) for v in detail_verbs]
                            + [
                                (
                                    _join_route_paths(
                                        det_p if is_det else base_p,
                                        f"{up.strip('/')}/",
                                    ),
                                    v,
                                    act_n,
                                    f"{vs_fq}.{act_n}",
                                    act_n,
                                )
                                for act_n, act_vs, is_det, up in actions
                                for v in act_vs
                            ]
                        )
                    vs_target_file = resolver.paths.get(vs_mod, rel_path)
                    vs_facts = resolver.facts(vs_mod) if vs_target_file != rel_path else None
                    for prefixes, _ in r_prefixes:
                        for sub_p, v, nm, fq, act in specs:
                            symbols, evidences, reason = [], [], None
                            if not resolver.replaced(module_name, vs_txt):
                                symbols, evidences, reason = resolver.drf_login_with_evidence(
                                    (vs_mod, vs_name), v, act
                                )
                            sym_key = (
                                f"{vs_name}.{act}"
                                if vs_facts is not None
                                and act
                                and f"{vs_name}.{act}" in vs_facts.symbol_lines
                                else vs_name
                            )
                            vs_line = (
                                vs_facts.symbol_lines.get(sym_key, reg_line)
                                if vs_facts is not None
                                else reg_line
                            )
                            add_entrypoint(
                                {
                                    "kind": "http",
                                    "name": nm,
                                    "method": v,
                                    "route_or_trigger": _join_route_paths(*prefixes, sub_p),
                                    "file_path": vs_target_file,
                                    "source_file": (
                                        rel_path if vs_target_file != rel_path else None
                                    ),
                                    "line": vs_line,
                                    "symbol_fqname": fq,
                                    "auth_symbols_json": json.dumps(symbols),
                                    "auth_evidence": json.dumps(evidences) if symbols else None,
                                    **_drf_status(symbols, reason),
                                }
                            )

            # 3f. aiohttp imperative routes (app.router.add_* and routes.static)
            has_aiohttp_import = mod_facts is not None and any(
                b == "aiohttp" or b.startswith("aiohttp.") for b in mod_facts.bindings.values()
            )
            aio_stack: list[Node] = [root]
            while aio_stack:
                an = aio_stack.pop()
                if an.type == "call":
                    afn = an.child_by_field_name("function")
                    if afn is not None and afn.type == "attribute":
                        afn_text = re.sub(r"\s+", "", _get_node_text(afn, source_bytes))
                        arecv, _, aattr = afn_text.rpartition(".")
                        aio_func_scope = _enclosing_func_name(
                            an, source_bytes, enclosing_func_by_id
                        )
                        is_router_add = aattr in _AIOHTTP_ADD_ATTRS and arecv.endswith(".router")
                        is_routes_static = (
                            aattr == "static"
                            and resolver.receiver_kind(
                                module_name, arecv, func_scope=aio_func_scope
                            )
                            == "aiohttp_routes"
                        )
                        if is_router_add or is_routes_static:
                            app_recv = arecv[: -len(".router")] if is_router_add else arecv
                            app_kind = resolver.receiver_kind(
                                module_name, app_recv, func_scope=aio_func_scope
                            )
                            app_t = resolver.resolve_mount_target(
                                module_name, app_recv, func_scope=aio_func_scope
                            )
                            is_mounted = app_t is not None and app_t in resolver.mounts
                            if (is_routes_static and app_kind == "aiohttp_routes") or (
                                is_router_add
                                and (
                                    app_kind == "aiohttp_app"
                                    or (app_kind is None and (is_mounted or has_aiohttp_import))
                                )
                            ):
                                methods_list: list[str] = []
                                p_node: Node | None = None
                                h_node: Node | None = None
                                if aattr == "add_route":
                                    m_n = _get_call_kwarg(
                                        an, source_bytes, ("method",)
                                    ) or _nth_positional_arg(an, 0)
                                    m_s = _extract_string_literal(m_n, source_bytes)
                                    if m_s:
                                        mc = m_s.strip().upper()
                                        methods_list = ["ANY" if mc == "*" else mc]
                                    p_node = _get_call_kwarg(
                                        an, source_bytes, ("path",)
                                    ) or _nth_positional_arg(an, 1)
                                    h_node = _get_call_kwarg(
                                        an, source_bytes, ("handler",)
                                    ) or _nth_positional_arg(an, 2)
                                elif aattr in ("add_static", "static"):
                                    methods_list = ["GET"]
                                    p_node = _get_call_kwarg(
                                        an, source_bytes, ("prefix",)
                                    ) or _nth_positional_arg(an, 0)
                                elif aattr == "add_view":
                                    p_node = _get_call_kwarg(
                                        an, source_bytes, ("path",)
                                    ) or _nth_positional_arg(an, 0)
                                    h_node = _get_call_kwarg(
                                        an, source_bytes, ("handler",)
                                    ) or _nth_positional_arg(an, 1)
                                    if h_node is not None and h_node.type in (
                                        "identifier",
                                        "attribute",
                                    ):
                                        ht = resolver.resolve_django_symbol(
                                            module_name,
                                            re.sub(
                                                r"\s+", "", _get_node_text(h_node, source_bytes)
                                            ),
                                        )
                                        if ht is not None and ht[0] == "internal":
                                            methods_list = _cbv_class_verbs(ht[1], ht[2], resolver)
                                    if not methods_list:
                                        methods_list = ["ANY"]
                                else:
                                    methods_list = [aattr[4:].upper()]
                                    p_node = _get_call_kwarg(
                                        an, source_bytes, ("path",)
                                    ) or _nth_positional_arg(an, 0)
                                    h_node = _get_call_kwarg(
                                        an, source_bytes, ("handler",)
                                    ) or _nth_positional_arg(an, 1)
                                raw_p = resolver.resolve_route_path_expr(
                                    module_name, p_node, source_bytes
                                )
                                is_plain_lit = (
                                    p_node is not None
                                    and _extract_string_literal(p_node, source_bytes) is not None
                                )
                                if (
                                    is_router_add
                                    and aattr not in ("add_route", "add_view", "add_static")
                                    and is_plain_lit
                                    and not is_mounted
                                    and (app_t is None or "::" not in app_t[2])
                                    and app_kind == "aiohttp_app"
                                    and app_recv
                                    in (
                                        resolver.facts(module_name).variables
                                        if resolver.facts(module_name)
                                        else {}
                                    )
                                ):
                                    continue
                                if raw_p is not None and methods_list:
                                    h_name = aattr
                                    h_fq = f"{module_name}.{aattr}"
                                    if h_node is not None and h_node.type in (
                                        "identifier",
                                        "attribute",
                                    ):
                                        htxt = re.sub(
                                            r"\s+", "", _get_node_text(h_node, source_bytes)
                                        )
                                        ht = resolver.resolve_django_symbol(module_name, htxt)
                                        h_name = htxt.rsplit(".", 1)[-1]
                                        if ht is not None and ht[0] == "internal":
                                            h_fq = f"{ht[1]}.{ht[2]}"
                                    for full_p, _ in resolver.get_effective_route_paths_and_deps(
                                        module_name, app_recv, raw_p, func_scope=aio_func_scope
                                    ):
                                        for m in methods_list:
                                            add_entrypoint(
                                                {
                                                    "kind": "http",
                                                    "name": h_name,
                                                    "method": m,
                                                    "route_or_trigger": full_p,
                                                    "file_path": rel_path,
                                                    "line": an.start_point[0] + 1,
                                                    "symbol_fqname": h_fq,
                                                    "auth_symbols_json": "[]",
                                                }
                                            )
                aio_stack.extend(reversed(an.children))

            # 3g. Django ModelAdmin.get_urls() registered via admin_site.register(Model, Admin)
            if mod_facts is not None and mod_facts.admin_registrations:
                for model_name, admin_cls_txt in mod_facts.admin_registrations:
                    at = resolver.resolve_django_symbol(module_name, admin_cls_txt)
                    if at is None or at[0] != "internal":
                        continue
                    af = resolver.facts(at[1])
                    if af is None or at[2] not in af.admin_get_urls:
                        continue
                    mod_parts = at[1].split(".")
                    if "admin" in mod_parts and mod_parts.index("admin") > 0:
                        app_lbl = mod_parts[mod_parts.index("admin") - 1]
                    elif len(mod_parts) >= 2:
                        app_lbl = mod_parts[-2]
                    else:
                        app_lbl = mod_parts[0]
                    admin_prefix = f"/admin/{app_lbl}/{model_name.lower()}/"
                    for cnode in af.admin_get_urls[at[2]]:
                        ext = _extract_django_pattern_call(cnode, at[1], af.source_bytes, resolver)
                        if ext is None:
                            continue
                        n_route, v_node = ext
                        while v_node.type == "call":
                            inner_v = _nth_positional_arg(v_node, 0)
                            if inner_v is None:
                                break
                            v_node = inner_v
                        if v_node.type not in ("identifier", "attribute"):
                            continue
                        vtxt = re.sub(r"\s+", "", _get_node_text(v_node, af.source_bytes))
                        h_nm = vtxt.rsplit(".", 1)[-1]
                        target_file = resolver.paths.get(at[1], rel_path)
                        add_entrypoint(
                            {
                                "kind": "http",
                                "name": h_nm,
                                "method": "ANY",
                                "route_or_trigger": _join_route_paths(admin_prefix, n_route),
                                "file_path": target_file,
                                "source_file": rel_path if target_file != rel_path else None,
                                "line": cnode.start_point[0] + 1,
                                "symbol_fqname": f"{at[1]}.{at[2]}.{h_nm}",
                                "auth_symbols_json": "[]",
                            }
                        )

        if facts is not None:
            facts.extend(
                extract_facts(
                    "python",
                    rel_path,
                    source_bytes,
                    root,
                    module_name,
                    imports=file_imports,
                    known_fqnames=known_fqnames,
                    known_names=known_names,
                    parent_by_id=tree_index.parent_by_id,
                    nearest_scope_by_id=tree_index.nearest_scope_by_id,
                )
            )
