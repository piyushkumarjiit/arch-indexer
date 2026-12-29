# SPDX-License-Identifier: FSL-1.1-ALv2
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tomllib
from pathlib import Path, PurePosixPath
from typing import Any

import tree_sitter_rust as tsrust
from tree_sitter import Language, Node, Parser

from arch_indexer.core.ast_roles import flat_children
from arch_indexer.core.config import DEFAULT_CHUNK_FILES
from arch_indexer.core.source_scope import is_test_path
from arch_indexer.core.toolchain import EXCLUDED_DIR_NAMES, get_repo_files
from arch_indexer.facts import extract_facts
from arch_indexer.facts.columns import LineColumns
from arch_indexer.facts.definitions import definition_extras, parse_with_error_line
from arch_indexer.facts.extract import (
    _RUST_CHAIN_WRAPPERS,
    _rust_rewrite_path,
    _rust_unwrap_type,
    _rust_use_paths,
)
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
_METHOD_PATH_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/[^\s()]+)(?:\s+\([^)]+\))?$"
)
_STR_SLICE_TYPE_RE = re.compile(
    r"^(?:&\s*(?:'[a-z_]+\s+)?)?\[\s*&\s*(?:'[a-z_]+\s+)?str(?:\s*;[^\]]+)?\s*\]$"
)
# Stdlib modules that are boundaries (``builtin:cargo.std.fs``), so their calls are
# emitted as unresolved refs even though ``std`` is never an external crate.
_STD_BOUNDARY_MODULES = ("std.fs",)
_SQLX_BACKENDS = ("postgres", "mysql", "sqlite")
_SQLX_BACKEND_PREFIXES = ("pg", "postgres", "mysql", "sqlite")
_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "any"})
_AXUM_PARAM_RE = re.compile(r"(?<=/):([A-Za-z_][A-Za-z0-9_]*)")
_AXUM_WILD_RE = re.compile(r"(?<=/)\*([A-Za-z_][A-Za-z0-9_]*)")
_RawRoute = tuple[str, str, str, str | None, str, int, int]


def _join_rust_route(prefix: str, path: str) -> str:
    """Join and normalize Rust HTTP route segments (including ``:id`` -> ``{id}``)."""
    parts = [p.strip("/") for p in (prefix, path) if p and p.strip("/")]
    route = "/" + "/".join(parts) if parts else "/"
    return _AXUM_WILD_RE.sub(r"{*\1}", _AXUM_PARAM_RE.sub(r"{\1}", route))


def _unquote_rust_str(node: Node | None, source_bytes: bytes) -> str | None:
    if node is None:
        return None
    if node.type == "string_literal":
        for child in node.named_children:
            if child.type == "string_content":
                return _node_text(child, source_bytes)
        txt = _node_text(node, source_bytes)
        return txt[1:-1] if len(txt) >= 2 and txt.startswith('"') and txt.endswith('"') else None
    if node.type == "raw_string_literal":
        m = re.match(r'^r#*"(.*)"#*$', _node_text(node, source_bytes), re.DOTALL)
        return m.group(1) if m else None
    return None


def _preceding_attributes(node: Node) -> list[Node]:
    attrs: list[Node] = []
    cur = node.prev_named_sibling
    while cur is not None:
        if cur.type == "attribute_item":
            attrs.append(cur)
        elif cur.type not in ("line_comment", "block_comment"):
            break
        cur = cur.prev_named_sibling
    attrs.reverse()
    return attrs


def _unwrap_generic_fn(node: Node | None) -> Node | None:
    """Unwrap tree-sitter ``generic_function`` turbofish wrappers to their inner callee."""
    while node is not None and node.type == "generic_function":
        node = node.child_by_field_name("function")
    return node


def _unwrap_call_chain(
    node: Node | None, source_bytes: bytes
) -> list[tuple[Node, str, list[Node]]]:
    """Unwind ``base.m1(a).m2(b)`` into ``[(call_node, method_or_fn, args), ...]`` in order."""
    chain: list[tuple[Node, str, list[Node]]] = []
    cur = node
    while cur is not None and cur.type == "call_expression":
        fn_node = _unwrap_generic_fn(cur.child_by_field_name("function"))
        args_node = cur.child_by_field_name("arguments")
        args = (
            [c for c in args_node.named_children if c.type not in ("line_comment", "block_comment")]
            if args_node is not None
            else []
        )
        if fn_node is not None and fn_node.type == "field_expression":
            chain.append(
                (cur, _node_text(fn_node.child_by_field_name("field"), source_bytes), args)
            )
            cur = fn_node.child_by_field_name("value")
        else:
            chain.append((cur, _node_text(fn_node, source_bytes), args))
            break
    chain.reverse()
    return chain


def _strip_turbofish(text: str) -> str:
    """Strip Rust ``::<...>`` turbofish type arguments from a function/method path."""
    if "::<" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("::<", i):
            depth = 1
            j = i + 3
            while j < n and depth > 0:
                ch = text[j]
                if ch == "<":
                    depth += 1
                elif ch == ">":
                    depth -= 1
                j += 1
            if depth == 0:
                i = j
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _add_workspace_path_deps(
    cargo_toml: Path,
    data: dict[str, Any],
    repo_path: Path,
    out: set[Path],
) -> None:
    """Add any in-repo ``path = "..."`` Cargo dependencies of ``cargo_toml`` to ``out``."""
    tables: list[Any] = []
    ws = data.get("workspace")
    if isinstance(ws, dict):
        tables.append(ws.get("dependencies"))
    sections = ("dependencies", "dev-dependencies", "build-dependencies")
    tables.extend(data.get(sec) for sec in sections)
    target = data.get("target")
    if isinstance(target, dict):
        for cfg in target.values():
            if isinstance(cfg, dict):
                tables.extend(cfg.get(sec) for sec in sections)
    for table in tables:
        if not isinstance(table, dict):
            continue
        for spec in table.values():
            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                dep_toml = (cargo_toml.parent / spec["path"].strip() / "Cargo.toml").resolve()
                if dep_toml.is_relative_to(repo_path) and dep_toml.is_file():
                    out.add(dep_toml)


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


def _cargo_dependencies(
    data: dict[str, Any], workspace_data: dict[str, Any]
) -> dict[str, list[str]]:
    """Map each declared dependency's crate identifier (``-`` -> ``_``) to its features.

    A ``{ workspace = true }`` dependency also gets the features its entry declares under
    the workspace root's ``[workspace.dependencies]``.
    """
    ws = workspace_data.get("workspace")
    ws_deps = ws.get("dependencies") if isinstance(ws, dict) else None
    ws_deps = ws_deps if isinstance(ws_deps, dict) else {}
    tables: list[Any] = []
    sections = ("dependencies", "dev-dependencies", "build-dependencies")
    tables.extend(data.get(sec) for sec in sections)
    target = data.get("target")
    if isinstance(target, dict):
        for cfg in target.values():
            if isinstance(cfg, dict):
                tables.extend(cfg.get(sec) for sec in sections)
    deps: dict[str, set[str]] = {}
    for table in tables:
        if not isinstance(table, dict):
            continue
        for name, spec in table.items():
            features = deps.setdefault(str(name).strip().replace("-", "_"), set())
            specs = [spec]
            if isinstance(spec, dict) and spec.get("workspace") is True:
                specs.append(ws_deps.get(name))
            for sp in specs:
                if isinstance(sp, dict) and isinstance(sp.get("features"), list):
                    features.update(f for f in sp["features"] if isinstance(f, str))
    return {name: sorted(features) for name, features in sorted(deps.items())}


def _external_call_ref(
    sym: str, external_crates: set[str], sqlx_backend: str, rel_path: str, line: int
) -> dict[str, Any] | None:
    """Return the unresolved call ref for ``sym``, or ``None`` when ``sym`` is not external.

    ``raw_symbol`` keeps the source call path. A ``sqlx`` call that names no backend gets a
    ``boundary_symbol`` qualified with the crate's single enabled sqlx backend feature so
    it classifies as that database.
    """
    head, _, rest = sym.partition(".")
    if head not in external_crates and not any(
        sym == mod or sym.startswith(f"{mod}.") for mod in _STD_BOUNDARY_MODULES
    ):
        return None
    ref: dict[str, Any] = {
        "file_path": rel_path,
        "line": line,
        "raw_symbol": sym,
        "language": "rust",
        "ref_kind": "call",
        "ref_role": "method_call",
    }
    if head == "sqlx" and sqlx_backend and not rest.lower().startswith(_SQLX_BACKEND_PREFIXES):
        ref["boundary_symbol"] = f"sqlx.{sqlx_backend}.{rest}" if rest else f"sqlx.{sqlx_backend}"
    return ref


def _parse_cargo_manifest(cargo_path: Path) -> tuple[str, list[str], dict[str, Any]]:
    """Return ``(crate_ident, workspace_members, manifest_data)`` from a ``Cargo.toml``."""
    try:
        data = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    except Exception:
        return "", [], {}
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
    return crate_name, members, data


def _custom_target_roots(
    crate_dir: Path, crate_ident: str, manifest_data: dict[str, Any]
) -> list[tuple[Path, str]]:
    """Return ``(target_root_dir, target_crate_ident)`` for custom ``[lib]``/``[[bin]]`` paths."""
    targets: list[tuple[dict[str, Any], str]] = []
    lib_cfg = manifest_data.get("lib")
    if isinstance(lib_cfg, dict):
        targets.append((lib_cfg, "lib.rs"))
    bin_cfgs = manifest_data.get("bin")
    if isinstance(bin_cfgs, list):
        targets.extend((b, "main.rs") for b in bin_cfgs if isinstance(b, dict))

    roots: list[tuple[Path, str]] = []
    seen_dirs: set[Path] = set()
    for cfg, expected_file in targets:
        raw_path = cfg.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            continue
        target_file = (crate_dir / raw_path.strip()).resolve()
        target_root = target_file.parent
        if (
            target_file.name != expected_file
            or not target_root.is_relative_to(crate_dir)
            or target_root in (crate_dir, crate_dir / "src")
            or target_root in seen_dirs
        ):
            continue
        raw_name = cfg.get("name")
        target_ident = (
            raw_name.strip().replace("-", "_")
            if isinstance(raw_name, str) and raw_name.strip()
            else crate_ident
        )
        seen_dirs.add(target_root)
        roots.append((target_root, target_ident))
    return sorted(roots, key=lambda item: (-len(item[0].parts), item[0].as_posix()))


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


def _collect_external_macro_calls(
    root: Node,
    source_bytes: bytes,
    rel_path: str,
    external_crates: set[str],
    sqlx_backend: str,
    explicit_imports: dict[str, str],
    unresolved_refs: list[dict[str, Any]],
) -> None:
    """Emit call-site unresolved refs for external macro invocations (e.g. ``sqlx::query!``)."""
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "macro_invocation":
            macro_node = node.child_by_field_name("macro")
            macro_text = _node_text(macro_node, source_bytes)
            if "::" in macro_text:
                target_sym = macro_text.replace("::", ".").strip(".")
            elif macro_text in explicit_imports:
                target_sym = explicit_imports[macro_text]
            else:
                target_sym = ""
            ref = _external_call_ref(
                target_sym, external_crates, sqlx_backend, rel_path, node.start_point[0] + 1
            )
            if ref:
                unresolved_refs.append(ref)
        stack.extend(reversed(node.children))


class _RustRouteCollector:
    """Collects CLI ``main`` and Axum/Actix-web HTTP route entrypoints across a Rust unit."""

    def __init__(
        self,
        crate_name: str,
        ws_crates: dict[str, str],
        known_fqnames: set[str],
        known_names: dict[str, str],
        *,
        emit_http: bool = True,
    ) -> None:
        self.crate_name = crate_name
        self.ws_crates = ws_crates
        self.known_fqnames = known_fqnames
        self.known_names = known_names
        self.emit_http = emit_http
        self.direct_entrypoints: list[dict[str, Any]] = []
        self.fn_router_routes: dict[str, list[_RawRoute]] = {}
        self.fn_router_mounts: dict[str, list[tuple[str, str]]] = {}
        self.mounted_router_fns: set[str] = set()
        self.const_strs: dict[str, str] = {}
        self._src: bytes = b""
        self._rel: str = ""
        self._imp: dict[str, str] = {}
        self._file_crates: set[str] = set()
        self._impl_type: str | None = None
        self._locals: dict[str, tuple[list[_RawRoute], list[tuple[str, str]]]] = {}
        self._mounted_locals: set[str] = set()

    def collect_consts(self, container: Node, mod: str, source_bytes: bytes) -> None:
        """Collect ``const NAME: &str = "...";`` string bindings in ``container``."""
        for child in container.named_children:
            ctype = child.type
            if ctype == "const_item":
                cname = _node_text(child.child_by_field_name("name"), source_bytes)
                val = _unquote_rust_str(child.child_by_field_name("value"), source_bytes)
                if cname and val is not None:
                    self.const_strs[f"{mod}.{cname}"] = val
            elif ctype == "impl_item":
                tname = _rust_unwrap_type(child.child_by_field_name("type"), source_bytes)
                if tname and (body := child.child_by_field_name("body")):
                    for elem in body.named_children:
                        if elem.type == "const_item":
                            cname = _node_text(elem.child_by_field_name("name"), source_bytes)
                            val = _unquote_rust_str(elem.child_by_field_name("value"), source_bytes)
                            if cname and val is not None:
                                self.const_strs[f"{mod}.{tname}.{cname}"] = val
            elif (
                ctype == "mod_item"
                and (body := child.child_by_field_name("body"))
                and (submod := _node_text(child.child_by_field_name("name"), source_bytes))
            ):
                self.collect_consts(body, f"{mod}.{submod}", source_bytes)

    def _resolve_path_str(self, node: Node | None, mod: str) -> str | None:
        lit = _unquote_rust_str(node, self._src)
        if lit is not None:
            return lit
        if node is None or node.type not in ("identifier", "scoped_identifier"):
            return None
        raw = _node_text(node, self._src).strip()
        if not raw:
            return None
        cands: list[str] = []
        if "::" in raw:
            head, tail = raw.split("::", 1)
            if head == "Self" and self._impl_type:
                cands.append(f"{mod}.{self._impl_type}.{tail.replace('::', '.')}")
            if head in self._imp:
                cands.append(f"{self._imp[head]}.{tail.replace('::', '.')}")
            resolved, _ = _resolve_rust_use(raw, mod, self.crate_name, self.ws_crates)
            if resolved:
                cands.append(resolved)
            cands.extend(
                (f"{mod}.{raw.replace('::', '.')}", f"{self.crate_name}.{raw.replace('::', '.')}")
            )
        else:
            cands.append(f"{mod}.{raw}")
            if raw in self._imp:
                cands.append(self._imp[raw])
        for cand in cands:
            if cand in self.const_strs:
                return self.const_strs[cand]
        return None

    def _resolve_handler(self, expr: Node, mod: str) -> tuple[str, str | None]:
        raw = _strip_turbofish(_node_text(expr, self._src).strip())
        if not raw or expr.type == "closure_expression":
            return "", None
        short = raw.rsplit("::", 1)[-1]
        cands: list[str] = []
        if "::" in raw:
            head, tail = raw.split("::", 1)
            if head == "Self" and self._impl_type:
                cands.append(f"{mod}.{self._impl_type}.{tail.replace('::', '.')}")
            if head in self._imp:
                cands.append(f"{self._imp[head]}.{tail.replace('::', '.')}")
            resolved, _ = _resolve_rust_use(raw, mod, self.crate_name, self.ws_crates)
            if resolved:
                cands.append(resolved)
            cands.extend(
                (f"{mod}.{raw.replace('::', '.')}", f"{self.crate_name}.{raw.replace('::', '.')}")
            )
        else:
            if raw in self._imp:
                cands.append(self._imp[raw])
            cands.append(f"{mod}.{raw}")
            if raw in self.known_names:
                cands.append(self.known_names[raw])
        for cand in cands:
            if cand in self.known_fqnames:
                return short, cand
        return short, cands[0] if cands else f"{mod}.{short}"

    def _actix_attr_name(self, raw_attr: str) -> str | None:
        cleaned = raw_attr.strip().lstrip(":")
        if "::" in cleaned:
            head, attr_name = cleaned.rsplit("::", 1)
            root = head.split("::", 1)[0]
            resolved_root = self._imp.get(root, root)
            if resolved_root == "actix_web" or resolved_root.startswith("actix_web."):
                return attr_name
            return None
        resolved = self._imp.get(cleaned)
        if resolved is not None:
            if resolved == "actix_web" or resolved.startswith("actix_web."):
                return cleaned
            return None
        if "rocket" in self._file_crates and "actix_web" not in self._file_crates:
            return None
        return cleaned

    def _collect_actix_attrs(self, fn_node: Node, fn_name: str, fn_fq: str) -> None:
        for attr_item in _preceding_attributes(fn_node):
            attr = next((c for c in attr_item.named_children if c.type == "attribute"), None)
            if attr is None or not attr.named_children:
                continue
            attr_name = self._actix_attr_name(_node_text(attr.named_children[0], self._src))
            if not attr_name:
                continue
            args_node = attr.child_by_field_name("arguments")
            if args_node is None:
                continue
            tokens = [
                c for c in args_node.children if c.type not in ("line_comment", "block_comment")
            ]
            first_str = next(
                (s for c in tokens if (s := _unquote_rust_str(c, self._src)) is not None), None
            )
            if first_str is None:
                continue
            methods: list[str] = []
            if attr_name == "route":
                for idx, c in enumerate(tokens[:-2]):
                    if (
                        c.type == "identifier"
                        and _node_text(c, self._src) == "method"
                        and _node_text(tokens[idx + 1], self._src) == "="
                        and (ms := _unquote_rust_str(tokens[idx + 2], self._src))
                    ):
                        methods.append(ms.upper())
            elif attr_name in _HTTP_METHODS:
                methods = [attr_name.upper()]
            ln, cl = attr_item.start_point[0] + 1, attr_item.start_point[1]
            for m in methods:
                self.fn_router_routes.setdefault(fn_fq, []).append(
                    (m, first_str, fn_name, fn_fq, self._rel, ln, cl)
                )

    def _local_var_from_arg(self, arg: Node) -> str | None:
        cur = arg
        while cur.type == "reference_expression":
            inner = cur.child_by_field_name("value")
            if inner is None:
                return None
            cur = inner
        if cur.type == "identifier":
            name = _node_text(cur, self._src)
            if name in self._locals:
                return name
        return None

    def _extract_method_router(
        self, spec: Node, mod: str, _depth: int = 0
    ) -> list[tuple[str, str, str | None, int, int]]:
        """Extract ``[(METHOD, handler_name, handler_fq, line, col)]`` from a route spec."""
        if _depth > 4:
            return []
        if spec.type == "identifier":
            return list(self._method_routers.get(_node_text(spec, self._src), []))
        chain = _unwrap_call_chain(spec, self._src)
        if not chain:
            return []
        specs: list[tuple[str, str, str | None, int, int]] = []
        base_node, _, base_args = chain[0]
        fn_0 = _unwrap_generic_fn(base_node.child_by_field_name("function"))
        is_non_router_field_call = False
        if fn_0 is not None and fn_0.type == "field_expression":
            recv = fn_0.child_by_field_name("value")
            if (
                recv is not None
                and recv.type == "identifier"
                and (v := _node_text(recv, self._src)) in self._method_routers
            ):
                specs.extend(self._method_routers[v])
            else:
                is_non_router_field_call = True
        if not is_non_router_field_call:
            actix_m: str | None = None
            for m_call, mn, m_args in chain:
                ms = mn.rsplit("::", 1)[-1]
                if ms in _HTTP_METHODS and not m_args:
                    actix_m = ms.upper()
                elif m_args and ((ms == "to" and actix_m) or ms in _HTTP_METHODS):
                    method = actix_m if ms == "to" and actix_m else ms.upper()
                    hn, hfq = self._resolve_handler(m_args[0], mod)
                    specs.append(
                        (method, hn or "", hfq, m_call.start_point[0] + 1, m_call.start_point[1])
                    )
                    actix_m = None
        if not specs and spec.type == "call_expression":
            for arg in base_args:
                specs.extend(self._extract_method_router(arg, mod, _depth + 1))
        return specs

    def _collect_router_expr(
        self, expr: Node, prefix: str, mod: str, unconsumed: list[Node]
    ) -> tuple[list[_RawRoute], list[tuple[str, str]]] | None:
        if expr.type == "identifier":
            var = _node_text(expr, self._src)
            if var not in self._locals:
                return None
            self._mounted_locals.add(var)
            rts, mnts = self._locals[var]
            return (
                [
                    (m, _join_rust_route(prefix, p), hn, hfq, fp, ln, cl)
                    for m, p, hn, hfq, fp, ln, cl in rts
                ],
                [(tfq, _join_rust_route(prefix, mp)) for tfq, mp in mnts],
            )
        chain = _unwrap_call_chain(expr, self._src)
        if not chain:
            return None
        base_node, raw_base_fn, base_args = chain[0]
        base_fn = _strip_turbofish(raw_base_fn)
        is_axum_new = base_fn.endswith(("Router::new", "Router::default"))
        is_actix_app = base_fn.endswith("App::new")
        is_actix_scope = base_fn.endswith("web::scope") or base_fn == "scope"
        is_actix_res = base_fn.endswith("web::resource") or base_fn == "resource"
        fn_0 = _unwrap_generic_fn(base_node.child_by_field_name("function"))
        base_var: str | None = None
        if fn_0 is not None and fn_0.type == "field_expression":
            recv = fn_0.child_by_field_name("value")
            if (
                recv is not None
                and recv.type == "identifier"
                and (v := _node_text(recv, self._src)) in self._locals
            ):
                base_var = v
        cur_prefix = prefix
        base_fn_fq: str | None = None
        if (is_actix_scope or is_actix_res) and base_args:
            if p := self._resolve_path_str(base_args[0], mod):
                cur_prefix = _join_rust_route(prefix, p)
        elif not (is_axum_new or is_actix_app or base_var):
            if (
                fn_0 is not None
                and fn_0.type in ("identifier", "scoped_identifier")
                and base_fn.rsplit("::", 1)[-1] not in _HTTP_METHODS
            ):
                _, tfq = self._resolve_handler(fn_0, mod)
                if tfq and tfq in self.known_fqnames:
                    base_fn_fq = tfq
            elif (
                fn_0 is not None
                and fn_0.type == "field_expression"
                and self._impl_type
                and _node_text(fn_0.child_by_field_name("value"), self._src) == "self"
            ):
                method_name = _node_text(fn_0.child_by_field_name("field"), self._src)
                m_cand = f"{mod}.{self._impl_type}.{method_name}"
                if m_cand in self.known_fqnames:
                    base_fn_fq = m_cand
            if base_fn_fq is None:
                return None
            unconsumed.extend(base_args)
        routes: list[_RawRoute] = []
        mounts: list[tuple[str, str]] = []
        if base_var:
            rts, mnts = self._locals[base_var]
            routes.extend(
                (m, _join_rust_route(cur_prefix, p), hn, hfq, fp, ln, cl)
                for m, p, hn, hfq, fp, ln, cl in rts
            )
            mounts.extend((tfq, _join_rust_route(cur_prefix, mp)) for tfq, mp in mnts)
            self._mounted_locals.add(base_var)
        elif base_fn_fq:
            mounts.append((base_fn_fq, cur_prefix))
            for arg in base_args:
                if (arg_var := self._local_var_from_arg(arg)) is not None:
                    rts, mnts = self._locals[arg_var]
                    routes.extend(
                        (m, _join_rust_route(cur_prefix, p), hn, hfq, fp, ln, cl)
                        for m, p, hn, hfq, fp, ln, cl in rts
                    )
                    mounts.extend((tfq, _join_rust_route(cur_prefix, mp)) for tfq, mp in mnts)
                    self._mounted_locals.add(arg_var)
        for _call, mname, args in chain if base_var else chain[1:]:
            if mname == "route":
                route_str, spec = (
                    ("", args[0])
                    if is_actix_res and len(args) == 1
                    else (
                        (self._resolve_path_str(args[0], mod), args[1])
                        if len(args) >= 2
                        else (None, None)
                    )
                )
                if route_str is None or spec is None:
                    continue
                full_path = _join_rust_route(cur_prefix, route_str)
                for method, hn, hfq, ln, cl in self._extract_method_router(spec, mod):
                    routes.append((method, full_path, hn or full_path, hfq, self._rel, ln, cl))
            elif mname in ("nest", "merge"):
                sub_p = (
                    self._resolve_path_str(args[0], mod)
                    if mname == "nest" and len(args) >= 2
                    else ("" if mname == "merge" and args else None)
                )
                sub_expr = (
                    args[1]
                    if mname == "nest" and len(args) >= 2
                    else (args[0] if mname == "merge" and args else None)
                )
                if (
                    sub_p is not None
                    and sub_expr is not None
                    and (
                        sub := self._collect_router_expr(
                            sub_expr, _join_rust_route(cur_prefix, sub_p), mod, unconsumed
                        )
                    )
                    is not None
                ):
                    routes.extend(sub[0])
                    mounts.extend(sub[1])
            elif mname == "service" and args:
                svc = args[0]
                svc_fn = _unwrap_generic_fn(svc)
                if (
                    svc_fn is not None
                    and svc_fn.type in ("identifier", "scoped_identifier")
                    and not (
                        svc_fn.type == "identifier"
                        and _node_text(svc_fn, self._src) in self._locals
                    )
                ):
                    _, tfq = self._resolve_handler(svc_fn, mod)
                    if tfq:
                        mounts.append((tfq, cur_prefix))
                elif (
                    sub := self._collect_router_expr(svc, cur_prefix, mod, unconsumed)
                ) is not None:
                    routes.extend(sub[0])
                    mounts.extend(sub[1])
            else:
                unconsumed.extend(args)
        return routes, mounts

    def _seed_router_params(self, fn_node: Node | None) -> None:
        if fn_node is None:
            return
        params = fn_node.child_by_field_name("parameters")
        if params is None:
            return
        for param in params.named_children:
            if param.type != "parameter":
                continue
            if _rust_unwrap_type(param.child_by_field_name("type"), self._src) != "Router":
                continue
            pat = param.child_by_field_name("pattern")
            if pat is not None and pat.type == "mut_pattern":
                pat = next((c for c in pat.named_children if c.type == "identifier"), None)
            if (
                pat is not None
                and pat.type == "identifier"
                and (pname := _node_text(pat, self._src))
            ):
                self._locals[pname] = ([], [])

    def _scan_block(self, block: Node, fn_fq: str, mod: str, fn_node: Node | None = None) -> None:
        self._locals, self._mounted_locals = {}, set()
        self._method_routers: dict[str, list[tuple[str, str, str | None, int, int]]] = {}
        self._seed_router_params(fn_node)
        direct_routes: list[_RawRoute] = []
        fn_mounts: list[tuple[str, str]] = []

        def handle(expr: Node, target_var: str | None = None) -> bool:
            unconsumed: list[Node] = []
            res = self._collect_router_expr(expr, "", mod, unconsumed)
            if res is None:
                return False
            if target_var is not None:
                self._locals[target_var] = res
                self._mounted_locals.discard(target_var)
            else:
                mut_arg_vars = [
                    v
                    for node in unconsumed
                    if node.type == "reference_expression"
                    and (v := self._local_var_from_arg(node)) is not None
                ]
                if (
                    expr.type == "call_expression"
                    and expr.parent is not None
                    and expr.parent.type == "expression_statement"
                    and len(mut_arg_vars) == 1
                ):
                    arg_var = mut_arg_vars[0]
                    self._locals[arg_var] = res
                    self._mounted_locals.discard(arg_var)
                else:
                    direct_routes.extend(res[0])
                    fn_mounts.extend(res[1])
            for node in unconsumed:
                visit(node)
            return True

        def visit(node: Node) -> None:
            ntype = node.type
            if ntype in (
                "function_item",
                "struct_item",
                "enum_item",
                "trait_item",
                "impl_item",
                "mod_item",
            ):
                return
            if ntype == "let_declaration":
                pat, val = node.child_by_field_name("pattern"), node.child_by_field_name("value")
                if val is not None:
                    if (
                        pat is not None
                        and pat.type == "identifier"
                        and val.type
                        in (
                            "call_expression",
                            "identifier",
                        )
                    ):
                        target_name = _node_text(pat, self._src)
                        if val.type == "call_expression" and self._try_collect_array_map_routes(
                            val, fn_fq, mod, direct_routes
                        ):
                            return
                        if handle(val, target_name):
                            return
                        if mr := self._extract_method_router(val, mod):
                            self._method_routers[target_name] = mr
                        for child in val.named_children:
                            visit(child)
                        return
                    visit(val)
                return
            if ntype == "assignment_expression":
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if right is not None:
                    if (
                        left is not None
                        and left.type == "identifier"
                        and right.type
                        in (
                            "call_expression",
                            "identifier",
                        )
                    ):
                        target_name = _node_text(left, self._src)
                        if right.type == "call_expression" and self._try_collect_array_map_routes(
                            right, fn_fq, mod, direct_routes
                        ):
                            return
                        if handle(right, target_name):
                            return
                        if mr := self._extract_method_router(right, mod):
                            self._method_routers[target_name] = mr
                        for child in right.named_children:
                            visit(child)
                        return
                    visit(right)
                return
            if ntype == "macro_invocation":
                self._collect_macro_format_routes(node, fn_fq, mod, direct_routes)
                return
            if ntype == "call_expression":
                if self._try_collect_array_map_routes(node, fn_fq, mod, direct_routes):
                    return
                if handle(node):
                    return
            for child in flat_children(node):
                visit(child)

        for stmt in block.named_children:
            visit(stmt)
        for var, (rts, mnts) in self._locals.items():
            if var not in self._mounted_locals:
                direct_routes.extend(rts)
                fn_mounts.extend(mnts)
        if direct_routes:
            self.fn_router_routes.setdefault(fn_fq, []).extend(direct_routes)
        if fn_mounts:
            self.fn_router_mounts.setdefault(fn_fq, []).extend(fn_mounts)
            self.mounted_router_fns.update(tfq for tfq, _ in fn_mounts if tfq != fn_fq)

    def collect_file(
        self,
        container: Node,
        mod: str,
        rel_path: str,
        source_bytes: bytes,
        imports: dict[str, str],
        file_crates: set[str] | None = None,
    ) -> None:
        self._src, self._rel, self._imp = source_bytes, rel_path, imports
        self._file_crates = file_crates or set()
        self._collect_container(container, mod)

    def _try_collect_array_map_routes(
        self, node: Node, fn_fq: str, mod: str, out: list[_RawRoute]
    ) -> bool:
        fn_node = node.child_by_field_name("function")
        if fn_node is None or fn_node.type != "field_expression":
            return False
        if _node_text(fn_node.child_by_field_name("field"), self._src) != "map":
            return False
        recv = fn_node.child_by_field_name("value")
        args = node.child_by_field_name("arguments")
        if recv is None or recv.type != "array_expression" or args is None:
            return False
        vals = [
            s
            for item in recv.named_children
            if (s := _unquote_rust_str(item, self._src)) is not None
        ]
        closure = next((c for c in args.named_children if c.type == "closure_expression"), None)
        if not vals or closure is None:
            return False
        params = closure.child_by_field_name("parameters")
        body = closure.child_by_field_name("body")
        if params is None or body is None:
            return False
        p_ids = [
            _node_text(p, self._src)
            for p in params.named_children
            if p.type == "identifier" and _node_text(p, self._src)
        ]
        if len(p_ids) != 1:
            return False
        before = len(out)
        self._collect_macro_format_routes(body, fn_fq, mod, out, extra_vars={p_ids[0]: vals})
        return len(out) > before

    def _collect_macro_format_routes(
        self,
        node: Node,
        fn_fq: str,
        mod: str,
        out: list[_RawRoute],
        extra_vars: dict[str, list[str]] | None = None,
        in_format: bool = False,
    ) -> None:
        if node.type == "string_literal":
            if not in_format:
                return
            if (tpl := _unquote_rust_str(node, self._src)) is not None:

                def _resolve_const(m: re.Match[str]) -> str:
                    cname = m.group(1)
                    if (val := self.const_strs.get(f"{mod}.{cname}")) is not None:
                        return val
                    if (imp := self._imp.get(cname)) and (
                        val := self.const_strs.get(imp)
                    ) is not None:
                        return val
                    return m.group(0)

                resolved = re.sub(
                    r"(?<!\{)\{([A-Z_][A-Z0-9_]*)\}(?!\})",
                    _resolve_const,
                    tpl,
                )
                candidates = [resolved]
                if extra_vars:
                    for vname, vals in extra_vars.items():
                        tok = "{" + vname + "}"
                        if tok in resolved:
                            candidates = [c.replace(tok, v) for c in candidates for v in vals]
                for cand in candidates:
                    cand_norm = cand.replace("{{", "{").replace("}}", "}")
                    if mp := _METHOD_PATH_RE.match(cand_norm.strip()):
                        out.append(
                            (
                                mp.group(1),
                                mp.group(2),
                                fn_fq.rsplit(".", 1)[-1],
                                fn_fq,
                                self._rel,
                                node.start_point[0] + 1,
                                node.start_point[1],
                            )
                        )
            return
        if node.type == "macro_invocation":
            macro_node = node.child_by_field_name("macro")
            is_fmt = (
                macro_node is not None
                and _node_text(macro_node, self._src).rsplit("::", 1)[-1] == "format"
            )
            for child in node.named_children:
                self._collect_macro_format_routes(
                    child, fn_fq, mod, out, extra_vars, in_format=in_format or is_fmt
                )
            return
        if node.type == "token_tree" and not in_format:
            children = node.children
            for idx, child in enumerate(children):
                child_in_format = (
                    child.type == "token_tree"
                    and idx >= 2
                    and children[idx - 1].type == "!"
                    and children[idx - 2].type == "identifier"
                    and _node_text(children[idx - 2], self._src) == "format"
                )
                if child.is_named:
                    self._collect_macro_format_routes(
                        child, fn_fq, mod, out, extra_vars, in_format=child_in_format
                    )
            return
        for child in node.named_children:
            self._collect_macro_format_routes(
                child, fn_fq, mod, out, extra_vars, in_format=in_format
            )

    def _collect_const_endpoint_routes(self, node: Node, mod: str) -> None:
        if node.type == "string_literal":
            if (raw := _unquote_rust_str(node, self._src)) and (
                mp := _METHOD_PATH_RE.match(raw.strip())
            ):
                method, path = mp.group(1), mp.group(2)
                self.direct_entrypoints.append(
                    {
                        "kind": "http",
                        "name": f"{method} {path}",
                        "method": method,
                        "route_or_trigger": path,
                        "file_path": self._rel,
                        "line": node.start_point[0] + 1,
                        "col": node.start_point[1],
                        "symbol_fqname": mod,
                        "auth_symbols_json": "[]",
                        "confidence": "high",
                    }
                )
            return
        for child in node.named_children:
            self._collect_const_endpoint_routes(child, mod)

    def _collect_container(self, container: Node, mod: str) -> None:
        for child in container.named_children:
            if any(
                "cfg(test)" in _node_text(a, self._src).replace(" ", "")
                for a in _preceding_attributes(child)
            ):
                continue
            if child.type == "function_item":
                fn_name = _node_text(child.child_by_field_name("name"), self._src)
                if not fn_name:
                    continue
                fn_fq = f"{mod}.{fn_name}"
                if fn_name == "main":
                    self.direct_entrypoints.append(
                        {
                            "kind": "main",
                            "name": "main",
                            "method": None,
                            "route_or_trigger": f"crate {self.crate_name}",
                            "file_path": self._rel,
                            "line": child.start_point[0] + 1,
                            "col": child.start_point[1],
                            "symbol_fqname": fn_fq,
                            "auth_symbols_json": "[]",
                            "confidence": "exact",
                        }
                    )
                if self.emit_http:
                    self._collect_actix_attrs(child, fn_name, fn_fq)
                    if body := child.child_by_field_name("body"):
                        self._scan_block(body, fn_fq, mod, fn_node=child)
            elif self.emit_http and child.type == "impl_item":
                tname = _rust_unwrap_type(child.child_by_field_name("type"), self._src)
                if tname and (body := child.child_by_field_name("body")):
                    prev_impl = self._impl_type
                    self._impl_type = tname
                    try:
                        for elem in body.named_children:
                            if any(
                                "cfg(test)" in _node_text(a, self._src).replace(" ", "")
                                for a in _preceding_attributes(elem)
                            ):
                                continue
                            if elem.type == "function_item":
                                mname = _node_text(elem.child_by_field_name("name"), self._src)
                                if not mname:
                                    continue
                                m_fq = f"{mod}.{tname}.{mname}"
                                self._collect_actix_attrs(elem, mname, m_fq)
                                if m_body := elem.child_by_field_name("body"):
                                    self._scan_block(m_body, m_fq, mod, fn_node=elem)
                    finally:
                        self._impl_type = prev_impl
            elif self.emit_http and child.type == "const_item":
                ctype_txt = _node_text(child.child_by_field_name("type"), self._src).strip()
                if _STR_SLICE_TYPE_RE.match(ctype_txt) and (
                    val := child.child_by_field_name("value")
                ):
                    self._collect_const_endpoint_routes(val, mod)
            elif (
                child.type == "mod_item"
                and (body := child.child_by_field_name("body"))
                and (submod := _node_text(child.child_by_field_name("name"), self._src))
            ):
                self._collect_container(body, f"{mod}.{submod}")

    def finalize(self) -> list[dict[str, Any]]:
        entrypoints = list(self.direct_entrypoints)
        seen: set[tuple[Any, ...]] = {
            (
                e["kind"],
                e.get("method"),
                e["route_or_trigger"],
                e["file_path"],
                e["line"],
                e.get("symbol_fqname"),
            )
            for e in entrypoints
        }

        def add_http(
            m: str, route: str, hn: str, hfq: str | None, fp: str, ln: int, cl: int
        ) -> None:
            key = ("http", m, route, fp, ln, hfq)
            if key not in seen:
                seen.add(key)
                entrypoints.append(
                    {
                        "kind": "http",
                        "name": hn or route,
                        "method": m,
                        "route_or_trigger": route,
                        "file_path": fp,
                        "line": ln,
                        "col": cl,
                        "symbol_fqname": hfq,
                        "auth_symbols_json": "[]",
                        "confidence": "exact",
                    }
                )

        def emit_fn_router(fn_fq: str, prefix: str, visited: set[str]) -> None:
            if fn_fq in visited:
                return
            visited.add(fn_fq)
            for m, raw_p, hn, hfq, fp, ln, cl in self.fn_router_routes.get(fn_fq, ()):
                add_http(m, _join_rust_route(prefix, raw_p), hn, hfq, fp, ln, cl)
            for sub_fq, sub_prefix in self.fn_router_mounts.get(fn_fq, ()):
                emit_fn_router(sub_fq, _join_rust_route(prefix, sub_prefix), visited)
            visited.discard(fn_fq)

        for fn_fq in sorted(set(self.fn_router_routes) | set(self.fn_router_mounts)):
            if fn_fq not in self.mounted_router_fns:
                emit_fn_router(fn_fq, "", set())
        return sorted(
            entrypoints,
            key=lambda e: (
                e["file_path"],
                e["line"],
                e["kind"],
                e.get("method") or "",
                e["route_or_trigger"],
            ),
        )


def _last_rust_ident(node: Node | None, src: bytes) -> str:
    if node is None or node.type == "identifier":
        return _node_text(node, src) if node else ""
    stack, last = [node], ""
    while stack:
        cur = stack.pop()
        if cur.type == "identifier" and (t := _node_text(cur, src)) not in (
            "Some",
            "Ok",
            "Err",
            "None",
        ):
            last = t
        elif cur.type != "identifier":
            stack.extend(reversed(cur.named_children))
    return last


def _iter_rust_fns(
    container: Node, mod_fq: str, src: bytes, cls: str | None = None, imp: Node | None = None
):
    for ch in container.named_children:
        if ch.type == "function_item" and (name := _node_text(ch.child_by_field_name("name"), src)):
            yield ch, mod_fq, cls, (f"{cls}.{name}" if cls else f"{mod_fq}.{name}"), imp
        elif ch.type == "impl_item" and (body := ch.child_by_field_name("body")):
            if tname := _rust_unwrap_type(ch.child_by_field_name("type"), src):
                yield from _iter_rust_fns(body, mod_fq, src, f"{mod_fq}.{tname}", ch)
        elif (
            ch.type == "mod_item"
            and (body := ch.child_by_field_name("body"))
            and (sub := _node_text(ch.child_by_field_name("name"), src))
        ):
            yield from _iter_rust_fns(body, f"{mod_fq}.{sub}", src)


class _RustReachIndex:
    """Resolves Rust turbofish, re-exports, trait bounds, return types, and macro calls."""

    def __init__(
        self,
        known: set[str],
        names: dict[str, str],
        reexp: dict[str, str],
        fields: dict[tuple[str, str], str],
        crate: str,
        ws: dict[str, str],
        method_fqnames: set[str],
    ) -> None:
        self.known, self.names, self.reexp, self.fields, self.crate, self.ws = (
            known,
            names,
            reexp,
            fields,
            crate,
            ws,
        )
        self.fn_ret: dict[str, str] = {}
        tails: dict[tuple[str, str], str | None] = {}
        methods: dict[str, str | None] = {}
        for fq in known:
            if "." not in fq:
                continue
            cr, _, rest = fq.partition(".")
            parts = rest.split(".")
            for i in range(1, len(parts)):
                k = (cr, ".".join(parts[i:]))
                tails[k] = fq if k not in tails else None
            if fq in method_fqnames and ".tests." not in fq and not fq.startswith("tests."):
                methods[parts[-1]] = fq if parts[-1] not in methods else None
        self.tails = {k: v for k, v in tails.items() if v is not None}
        self.uniq = {k: v for k, v in methods.items() if v is not None}

    def resolve_fq(self, cand: str | None) -> str | None:
        cur = cand
        for _ in range(6):
            if not cur or cur in self.known:
                return cur or None
            nxt = self.reexp.get(cur)
            if not nxt or nxt == cur:
                break
            cur = nxt
        if cur and "." in cur:
            cr, _, tail = cur.partition(".")
            if (cr, tail) in self.tails:
                return self.tails[(cr, tail)]
            if "." in tail:
                sub, _, rest = tail.partition(".")
                if f"{cr}_{sub}" in self.ws:
                    return self.resolve_fq(f"{cr}_{sub}.{rest}")
        return None

    def resolve_path(self, raw: str, mod: str, imp: dict[str, str]) -> str | None:
        clean = _strip_turbofish(raw.strip()).replace("::", ".")
        if not clean:
            return None
        head, _, rest = clean.partition(".")
        suf = f".{rest}" if rest else ""
        cands = [_rust_rewrite_path(clean, mod, self.crate, self.ws)]
        if head in imp:
            t = imp[head] + suf
            cands.extend([_rust_rewrite_path(t, mod, self.crate, self.ws), t])
        cands.append(f"{mod}.{clean}")
        if head in self.names:
            cands.append(self.names[head] + suf)
        return next((h for c in cands if (h := self.resolve_fq(c))), None)

    def collect_fn_returns(self, root: Node, mod: str, src: bytes, imp: dict[str, str]) -> None:
        for fn, fmod, _cls, enc, _imp in _iter_rust_fns(root, mod, src):
            if (ret := fn.child_by_field_name("return_type")) is not None:
                raw = _rust_unwrap_type(ret, src, keep_scope=True, unwrap_wrappers=True)
                if raw and (rfq := self.resolve_path(raw, fmod, imp)):
                    self.fn_ret[enc] = rfq

    def _bounds(
        self, node: Node | None, mod: str, src: bytes, imp: dict[str, str]
    ) -> dict[str, str]:
        out: dict[str, str] = {}
        tp = node.child_by_field_name("type_parameters") if node else None
        for p in tp.named_children if tp else ():
            pname = (
                _node_text(
                    next((c for c in p.named_children if c.type == "type_identifier"), None), src
                )
                if p.type == "constrained_type_parameter"
                else ""
            )
            tb = (
                next((c for c in p.named_children if c.type == "trait_bounds"), None)
                if pname
                else None
            )
            for bc in tb.named_children if tb else ():
                if bc.type in ("type_identifier", "scoped_type_identifier", "generic_type"):
                    raw = _rust_unwrap_type(bc, src, keep_scope=True, unwrap_wrappers=True)
                    if raw and (tfq := self.resolve_path(raw, mod, imp)):
                        out[pname] = tfq
                        break
        return out

    def _expr_type(self, node: Node | None) -> str | None:
        cur = node
        while cur is not None and cur.type in (
            "reference_expression",
            "try_expression",
            "await_expression",
            "parenthesized_expression",
        ):
            cur = cur.child_by_field_name("value") or (
                cur.named_children[0] if cur.named_children else None
            )
        if cur is None:
            return None
        if cur.type in ("identifier", "self"):
            return self._cls if (n := _node_text(cur, self._src)) == "self" else self._loc.get(n)
        if cur.type == "struct_expression":
            raw = _rust_unwrap_type(cur.child_by_field_name("name"), self._src, keep_scope=True)
            return self.resolve_path(raw, self._mod, self._imp) if raw else None
        if cur.type == "field_expression":
            bfq = self._expr_type(cur.child_by_field_name("value"))
            fld = _node_text(cur.child_by_field_name("field"), self._src)
            return self.fields.get((bfq, fld)) if (bfq and fld) else None
        if cur.type == "call_expression":
            fn = _unwrap_generic_fn(cur.child_by_field_name("function"))
            if (
                fn
                and fn.type == "field_expression"
                and f"{_strip_turbofish(_node_text(fn.child_by_field_name('field'), self._src))}()"
                in _RUST_CHAIN_WRAPPERS
            ):
                return self._expr_type(fn.child_by_field_name("value"))
            callee = self._call_target(cur)
            return self.fn_ret.get(callee) if callee else None
        return None

    def _call_target(self, node: Node) -> str | None:
        fn = _unwrap_generic_fn(node.child_by_field_name("function"))
        if fn is None:
            return None
        if fn.type == "field_expression":
            m = _strip_turbofish(_node_text(fn.child_by_field_name("field"), self._src))
            if not m:
                return None
            rfq = self._expr_type(fn.child_by_field_name("value"))
            return self.resolve_fq(f"{rfq}.{m}") if rfq else self.uniq.get(m)
        raw = _strip_turbofish(_node_text(fn, self._src))
        if "::" in raw and (h := raw.split("::", 1)[0]) in self._bnd:
            return self.resolve_fq(f"{self._bnd[h]}.{raw.split('::', 1)[1].replace('::', '.')}")
        return self.resolve_path(raw, self._mod, self._imp)

    def _scan_macro(
        self,
        tt: Node | None,
        rel: str,
        enc: str,
        seen: set[tuple[str, int, str, str]],
        out: list[dict[str, Any]],
    ) -> None:
        chs = (
            [c for c in tt.children if c.type not in ("line_comment", "block_comment")]
            if tt
            else []
        )
        for i, ch in enumerate(chs):
            if ch.type == "token_tree":
                self._scan_macro(ch, rel, enc, seen, out)
            elif (
                ch.type in ("identifier", "scoped_identifier")
                and (i == 0 or chs[i - 1].type not in (".", "::"))
                and i + 1 < len(chs)
                and chs[i + 1].type == "token_tree"
                and self._src[chs[i + 1].start_byte : chs[i + 1].start_byte + 1] == b"("
                and (tgt := self.resolve_path(_node_text(ch, self._src), self._mod, self._imp))
            ):
                line = ch.start_point[0] + 1
                if (k := (rel, line, enc, tgt)) not in seen:
                    seen.add(k)
                    out.append(
                        {
                            "file_path": rel,
                            "line": line,
                            "col": ch.start_point[1],
                            "symbol_fqname": tgt,
                            "ref_kind": "call",
                            "enclosing_fqname": enc,
                            "ref_role": "method_call",
                        }
                    )

    def collect_extra_calls(
        self,
        root: Node,
        mod: str,
        rel: str,
        src: bytes,
        imp: dict[str, str],
        seen: set[tuple[str, int, str, str]],
        out: list[dict[str, Any]],
    ) -> None:
        self._src, self._imp = src, imp
        for fn, fmod, cls, enc, imp_n in _iter_rust_fns(root, mod, src):
            if (body := fn.child_by_field_name("body")) is None:
                continue
            self._mod, self._cls = fmod, cls
            self._bnd = {**self._bounds(imp_n, fmod, src, imp), **self._bounds(fn, fmod, src, imp)}
            self._loc: dict[str, str] = {}
            for p in (
                fn.child_by_field_name("parameters").named_children
                if fn.child_by_field_name("parameters")
                else ()
            ):
                if p.type == "parameter":
                    pn = _last_rust_ident(p.child_by_field_name("pattern"), src)
                    rt = _rust_unwrap_type(
                        p.child_by_field_name("type"), src, keep_scope=True, unwrap_wrappers=True
                    )
                    if pn and rt and (tfq := self.resolve_path(rt, fmod, imp)):
                        self._loc[pn] = tfq
            stack = [body]
            while stack:
                cur = stack.pop()
                if (
                    cur.type in ("let_declaration", "let_condition")
                    and (vn := _last_rust_ident(cur.child_by_field_name("pattern"), src))
                    and (val := cur.child_by_field_name("value"))
                    and (tfq := self._expr_type(val))
                ):
                    self._loc[vn] = tfq
                elif cur.type == "call_expression":
                    if tgt := self._call_target(cur):
                        line = cur.start_point[0] + 1
                        if (k := (rel, line, enc, tgt)) not in seen:
                            seen.add(k)
                            out.append(
                                {
                                    "file_path": rel,
                                    "line": line,
                                    "col": cur.start_point[1],
                                    "symbol_fqname": tgt,
                                    "ref_kind": "call",
                                    "enclosing_fqname": enc,
                                    "ref_role": "method_call",
                                }
                            )
                elif cur.type == "macro_invocation":
                    self._scan_macro(
                        cur.child_by_field_name("token_tree")
                        or next((c for c in cur.named_children if c.type == "token_tree"), None),
                        rel,
                        enc,
                        seen,
                        out,
                    )
                stack.extend(reversed(cur.named_children))


class RustPlugin(LanguagePlugin):
    """Tier-2 Tree-sitter Rust language plugin."""

    def __init__(self) -> None:
        self._parser = Parser(_RUST_LANGUAGE)

    @property
    def name(self) -> str:
        return "rust"

    @staticmethod
    def _workspace_root_data(
        cargo_toml: Path,
        repo_path: Path,
        manifests: dict[Path, tuple[str, list[str], dict[str, Any]]],
    ) -> dict[str, Any]:
        """Return the manifest data of the nearest enclosing ``[workspace]`` root, if any."""
        for directory in (cargo_toml.parent, *cargo_toml.parent.parents):
            data = manifests.get(directory / "Cargo.toml", ("", [], {}))[2]
            if isinstance(data.get("workspace"), dict):
                return data
            if directory == repo_path:
                break
        return {}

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
        manifests: dict[Path, tuple[str, list[str], dict[str, Any]]] = {
            ct: _parse_cargo_manifest(ct) for ct in cargo_tomls
        }
        for ct, (_cname, members, _data) in list(manifests.items()):
            for pat in members:
                if not pat or Path(pat).is_absolute():
                    continue
                norm = PurePosixPath(pat).as_posix()
                # Path.glob rejects an empty pattern; "." names the root itself.
                match_dirs = [ct.parent] if norm == "." else ct.parent.glob(norm)
                for match_dir in match_dirs:
                    member_toml = (match_dir / "Cargo.toml").resolve()
                    if (
                        member_toml.is_relative_to(repo_path)
                        and member_toml.is_file()
                        and member_toml not in manifests
                    ):
                        manifests[member_toml] = _parse_cargo_manifest(member_toml)

        pkg_tomls = sorted(
            [ct for ct, (cname, _, _) in manifests.items() if cname],
            key=lambda p: (-len(p.parts), p.as_posix()),
        )
        root_toml = (repo_path / "Cargo.toml").resolve()
        root_data = manifests.get(root_toml, ("", [], {}))[2]
        is_root_ws = isinstance(root_data.get("workspace"), dict)
        ws_member_tomls: set[Path] = set()
        if is_root_ws:
            ws_member_tomls.add(root_toml)
            ws_cfg = root_data["workspace"]
            ws_exclude_dirs: set[Path] = set()
            for ex_pat in ws_cfg.get("exclude") or ():
                if isinstance(ex_pat, str) and ex_pat.strip() and not Path(ex_pat).is_absolute():
                    norm_ex = PurePosixPath(ex_pat.strip()).as_posix()
                    ex_dirs = (
                        [root_toml.parent] if norm_ex == "." else root_toml.parent.glob(norm_ex)
                    )
                    for d in ex_dirs:
                        ws_exclude_dirs.add(d.resolve())
            for pat in manifests[root_toml][1]:
                if not pat or Path(pat).is_absolute():
                    continue
                norm = PurePosixPath(pat).as_posix()
                match_dirs = [root_toml.parent] if norm == "." else root_toml.parent.glob(norm)
                for d in match_dirs:
                    mt = (d / "Cargo.toml").resolve()
                    if (
                        mt.is_relative_to(repo_path)
                        and mt.is_file()
                        and not any(mt.is_relative_to(ex_dir) for ex_dir in ws_exclude_dirs)
                    ):
                        ws_member_tomls.add(mt)
            worklist = list(ws_member_tomls)
            while worklist:
                mt = worklist.pop()
                mt_data = manifests[mt][2] if mt in manifests else _parse_cargo_manifest(mt)[2]
                discovered: set[Path] = set()
                _add_workspace_path_deps(mt, mt_data, repo_path, discovered)
                new_deps = discovered - ws_member_tomls
                if new_deps:
                    ws_member_tomls.update(new_deps)
                    worklist.extend(new_deps)

        custom_roots_by_toml = {
            ct: _custom_target_roots(ct.parent, manifests[ct][0], manifests[ct][2])
            for ct in pkg_tomls
        }
        ws_crates = {manifests[ct][0]: manifests[ct][0] for ct in pkg_tomls if manifests[ct][0]}
        for roots in custom_roots_by_toml.values():
            for _, target_ident in roots:
                ws_crates[target_ident] = target_ident
        assigned: set[Path] = set()
        units: list[IndexUnit] = []
        for ct in pkg_tomls:
            crate_dir = ct.parent
            crate_ident = manifests[ct][0]
            cargo_rel = ct.relative_to(repo_path).as_posix()
            cargo_deps = _cargo_dependencies(
                manifests[ct][2], self._workspace_root_data(ct, repo_path, manifests)
            )
            for target_dir, target_ident in [
                *custom_roots_by_toml[ct],
                (crate_dir, crate_ident),
            ]:
                unit_files = [
                    f for f in all_rs if f not in assigned and f.is_relative_to(target_dir)
                ]
                if not unit_files:
                    continue
                assigned.update(unit_files)
                rel_dir = target_dir.relative_to(repo_path).as_posix()
                unit_key = rel_dir if rel_dir != "." else "root"
                meta: dict[str, Any] = {
                    "cargo_toml": cargo_rel,
                    "unit_dir": rel_dir,
                    "crate_name": target_ident,
                    "workspace_crates": ws_crates,
                    "cargo_dependencies": cargo_deps,
                }
                if is_root_ws and ct.resolve() not in ws_member_tomls:
                    meta["non_workspace_nested_pkg"] = True
                units.append(
                    IndexUnit(
                        unit_id=f"rust:{unit_key}",
                        name=target_ident,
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
            tree, error_line = parse_with_error_line(self._parser, source_bytes)
            module_name = _module_for_rust_file(rel_path, unit_dir_rel, crate_name)
            file_rec: dict[str, Any] = {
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
            if error_line is not None:
                file_rec["syntax_error_line"] = error_line
            file_records.append(file_rec)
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
        attrs = [_node_text(a, source_bytes) for a in _preceding_attributes(node)]
        return {
            "fqname": fqname,
            "name": name,
            "kind": kind,
            "file_path": rel_path,
            "start_line": node.start_point[0] + 1,
            "end_line": node.end_point[0] + 1,
            "body_sha256": sha,
            "visibility": _visibility_for_rust_node(node, source_bytes),
            "decorators_json": json.dumps(attrs),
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
        """Attempt Tier 1 Rust indexing via ``rust-analyzer scip`` when cargo + tool exist."""
        from arch_indexer.plugins.scip import run_scip_tool_tier1

        cargo_rel = unit.metadata.get("cargo_toml") if isinstance(unit.metadata, dict) else None
        work_dir = (unit.root_dir / cargo_rel).parent if cargo_rel else unit.root_dir
        if not (work_dir / "Cargo.toml").is_file():
            work_dir = unit.root_dir
        return run_scip_tool_tier1(
            unit,
            tool_name="rust-analyzer",
            runtime_name="cargo",
            work_dir=work_dir,
            cmd_builder=lambda exe, out: [str(exe), "scip", ".", "--output", str(out)],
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
        reexports: list[dict[str, Any]],
    ) -> None:
        local_submods = {
            _node_text(c.child_by_field_name("name"), source_bytes)
            for c in container.children
            if c.type == "mod_item"
        } - {""}
        for child in container.children:
            if child.type == "use_declaration":
                arg = child.child_by_field_name("argument")
                if arg is None:
                    continue
                is_pub = any(c.type == "visibility_modifier" for c in child.children)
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
                    reexport_target = target if is_internal else None
                    if not is_internal and target.split(".", 1)[0] in local_submods:
                        reexport_target = f"{current_module}.{target}"
                    if is_pub and reexport_target and alias != "_" and local and local != "*":
                        source_fqname = f"{current_module}.{local}"
                        if source_fqname != reexport_target:
                            reexports.append(
                                {
                                    "source_fqname": source_fqname,
                                    "target_fqname": reexport_target,
                                    "kind": "reexports",
                                    "file_path": rel_path,
                                    "line": line,
                                    "tier": IndexingTier.TIER2.value,
                                }
                            )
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
            elif child.type == "extern_crate_declaration":
                if not any(c.type == "visibility_modifier" for c in child.children):
                    continue
                name = _node_text(child.child_by_field_name("name"), source_bytes)
                if not name or name not in ws_crates:
                    continue
                alias = _node_text(child.child_by_field_name("alias"), source_bytes)
                if alias == "_":
                    continue
                local = alias or name
                target = ws_crates[name]
                source_fqname = f"{current_module}.{local}"
                if source_fqname != target:
                    reexports.append(
                        {
                            "source_fqname": source_fqname,
                            "target_fqname": target,
                            "kind": "reexports",
                            "file_path": rel_path,
                            "line": child.start_point[0] + 1,
                            "tier": IndexingTier.TIER2.value,
                        }
                    )
            elif child.type == "mod_item":
                submod = _node_text(child.child_by_field_name("name"), source_bytes)
                if submod:
                    explicit_imports.setdefault(submod, f"{current_module}.{submod}")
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
                        reexports,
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

    @staticmethod
    def _resolve_rust_type_fq(
        raw_type: str,
        module_name: str,
        explicit_imports: dict[str, str],
        crate_name: str,
        ws_crates: dict[str, str],
        known_fqnames: set[str],
        known_names: dict[str, str],
    ) -> str | None:
        head, _, rest = raw_type.partition(".")
        suffix = f".{rest}" if rest else ""
        candidates: list[str] = []
        rewritten = _rust_rewrite_path(raw_type, module_name, crate_name, ws_crates)
        if rewritten:
            candidates.append(rewritten)
        if head in explicit_imports:
            imp_target = explicit_imports[head] + suffix
            imp_rewritten = _rust_rewrite_path(imp_target, module_name, crate_name, ws_crates)
            if imp_rewritten:
                candidates.append(imp_rewritten)
            candidates.append(imp_target)
        candidates.append(f"{module_name}.{raw_type}")
        if head in known_names:
            candidates.append(known_names[head] + suffix)
        for cand in candidates:
            if cand in known_fqnames:
                return cand
        return None

    def _collect_struct_fields(
        self,
        container: Node,
        module_name: str,
        source_bytes: bytes,
        explicit_imports: dict[str, str],
        crate_name: str,
        ws_crates: dict[str, str],
        known_fqnames: set[str],
        known_names: dict[str, str],
        out: dict[tuple[str, str], str],
    ) -> None:
        for child in container.named_children:
            if child.type == "struct_item":
                sname = _node_text(child.child_by_field_name("name"), source_bytes)
                body = child.child_by_field_name("body")
                if not sname or body is None:
                    continue
                struct_fq = f"{module_name}.{sname}"
                if body.type == "field_declaration_list":
                    for fdecl in body.named_children:
                        if fdecl.type != "field_declaration":
                            continue
                        fname = _node_text(fdecl.child_by_field_name("name"), source_bytes)
                        raw_type = _rust_unwrap_type(
                            fdecl.child_by_field_name("type"),
                            source_bytes,
                            keep_scope=True,
                            unwrap_wrappers=True,
                        )
                        if not fname or not raw_type:
                            continue
                        resolved = self._resolve_rust_type_fq(
                            raw_type,
                            module_name,
                            explicit_imports,
                            crate_name,
                            ws_crates,
                            known_fqnames,
                            known_names,
                        )
                        if resolved:
                            out[(struct_fq, fname)] = resolved
                elif body.type == "ordered_field_declaration_list":
                    idx = 0
                    for elem in body.named_children:
                        if elem.type in (
                            "visibility_modifier",
                            "attribute_item",
                            "line_comment",
                            "block_comment",
                        ):
                            continue
                        raw_type = _rust_unwrap_type(
                            elem, source_bytes, keep_scope=True, unwrap_wrappers=True
                        )
                        if raw_type:
                            resolved = self._resolve_rust_type_fq(
                                raw_type,
                                module_name,
                                explicit_imports,
                                crate_name,
                                ws_crates,
                                known_fqnames,
                                known_names,
                            )
                            if resolved:
                                out[(struct_fq, str(idx))] = resolved
                        idx += 1
            elif (
                child.type == "mod_item"
                and (body := child.child_by_field_name("body"))
                and (submod := _node_text(child.child_by_field_name("name"), source_bytes))
            ):
                self._collect_struct_fields(
                    body,
                    f"{module_name}.{submod}",
                    source_bytes,
                    explicit_imports,
                    crate_name,
                    ws_crates,
                    known_fqnames,
                    known_names,
                    out,
                )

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
        cargo_deps = dict(unit.metadata.get("cargo_dependencies") or {})
        external_crates = {
            dep
            for dep in cargo_deps
            if dep not in ws_crates and dep not in _STD_CRATES and dep != crate_name
        }
        sqlx_backends = [b for b in _SQLX_BACKENDS if b in cargo_deps.get("sqlx", ())]
        sqlx_backend = sqlx_backends[0] if len(sqlx_backends) == 1 else ""
        references: list[dict[str, Any]] = []
        unresolved_refs: list[dict[str, Any]] = []
        reexports: list[dict[str, Any]] = []
        facts: list[dict[str, Any]] = []
        route_collector = _RustRouteCollector(
            crate_name,
            ws_crates,
            known_fqnames,
            known_names,
            emit_http=not bool(unit.metadata.get("non_workspace_nested_pkg")),
        )
        pending_route_files: list[tuple[Node, str, str, bytes, dict[str, str], set[str]]] = []

        parsed_files: list[tuple[str, bytes, Any, str, dict[str, str], set[str]]] = []
        struct_fields: dict[tuple[str, str], str] = {}
        for full_path in unit.files:
            rel_path = _rel_to(full_path, repo_root)
            try:
                source_bytes = full_path.read_bytes()
            except OSError:
                continue
            tree = self._parser.parse(source_bytes)
            module_name = _module_for_rust_file(rel_path, unit_dir_rel, crate_name)
            explicit_imports: dict[str, str] = {}
            ref_start = len(unresolved_refs)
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
                reexports,
            )
            file_crates = {
                str(r["raw_symbol"])
                for r in unresolved_refs[ref_start:]
                if r.get("ref_kind") == "import"
            }
            self._collect_struct_fields(
                tree.root_node,
                module_name,
                source_bytes,
                explicit_imports,
                crate_name,
                ws_crates,
                known_fqnames,
                known_names,
                struct_fields,
            )
            parsed_files.append(
                (rel_path, source_bytes, tree, module_name, explicit_imports, file_crates)
            )

        for (
            rel_path,
            source_bytes,
            tree,
            module_name,
            explicit_imports,
            file_crates,
        ) in parsed_files:
            file_facts = extract_facts(
                "rust",
                rel_path,
                source_bytes,
                tree,
                module_name,
                imports=explicit_imports,
                known_fqnames=known_fqnames,
                known_names=known_names,
                crate_name=crate_name,
                workspace_crates=ws_crates,
                field_types=struct_fields,
            )
            facts.extend(file_facts)
            for fact in file_facts:
                if fact.get("kind") != "call":
                    continue
                fq = fact.get("name_fqname")
                if fq and fq in known_fqnames:
                    references.append(
                        {
                            "file_path": rel_path,
                            "line": int(fact.get("line") or 1),
                            "col": int(fact.get("col") or 0),
                            "symbol_fqname": fq,
                            "ref_kind": "call",
                            "enclosing_fqname": fact.get("enclosing_fqname") or module_name,
                            "ref_role": "method_call",
                        }
                    )
                    continue
                raw_text = str(fact.get("name_text") or "")
                if fq:
                    call_sym = fq
                elif "::" in raw_text:
                    call_sym = raw_text.split("(", 1)[0].replace("::", ".").strip(".")
                else:
                    continue
                ref = _external_call_ref(
                    call_sym, external_crates, sqlx_backend, rel_path, int(fact.get("line") or 1)
                )
                if ref:
                    unresolved_refs.append(ref)
            _collect_external_macro_calls(
                tree.root_node,
                source_bytes,
                rel_path,
                external_crates,
                sqlx_backend,
                explicit_imports,
                unresolved_refs,
            )
            if include_tests or not is_test_path(rel_path):
                route_collector.collect_consts(tree.root_node, module_name, source_bytes)
                pending_route_files.append(
                    (
                        tree.root_node,
                        module_name,
                        rel_path,
                        source_bytes,
                        explicit_imports,
                        file_crates,
                    )
                )

        for root_node, mod_name, rel_path, src_bytes, exp_imps, f_crates in pending_route_files:
            route_collector.collect_file(
                root_node, mod_name, rel_path, src_bytes, exp_imps, f_crates
            )

        reexport_map = {r["source_fqname"]: r["target_fqname"] for r in reexports}
        unit_fqnames = {s["fqname"] for s in symbol_records}
        method_fqnames = {s["fqname"] for s in symbol_records if s.get("kind") == "method"} | {
            fq
            for fq in known_fqnames - unit_fqnames
            if "." in fq
            and (parent := fq.rsplit(".", 1)[0]) in known_fqnames
            and parent.rsplit(".", 1)[-1][:1].isupper()
        }
        reach_idx = _RustReachIndex(
            known_fqnames,
            known_names,
            reexport_map,
            struct_fields,
            crate_name,
            ws_crates,
            method_fqnames,
        )
        for _rel, src_bytes, tree, mod_name, exp_imps, _fc in parsed_files:
            reach_idx.collect_fn_returns(tree.root_node, mod_name, src_bytes, exp_imps)

        seen_call_refs: set[tuple[str, int, str, str]] = {
            (r["file_path"], int(r["line"]), str(r["enclosing_fqname"]), str(r["symbol_fqname"]))
            for r in references
            if r.get("ref_kind") == "call"
        }
        for rel_path, src_bytes, tree, mod_name, exp_imps, _fc in parsed_files:
            reach_idx.collect_extra_calls(
                tree.root_node, mod_name, rel_path, src_bytes, exp_imps, seen_call_refs, references
            )

        relations = relations_from_inherits_facts(facts) + reexports
        seen_rels: set[tuple[str, str, str]] = set()
        deduped_rels: list[dict[str, Any]] = []
        for rel in relations:
            key = (rel["source_fqname"], rel["target_fqname"], rel["kind"])
            if key not in seen_rels:
                seen_rels.add(key)
                deduped_rels.append(rel)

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
            entrypoints=route_collector.finalize(),
            infra_artifacts=[],
            facts=facts,
            symbol_relations=deduped_rels,
        )
