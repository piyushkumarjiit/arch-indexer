# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic Tier-1 SCIP route enrichment (strictly 0-LLM).

Enriches Tier-2-derived entrypoints using SCIP's cross-file semantic graph:
1. Inherited interface/base-class routes & auth guards via ``symbol_relations``.
2. Cross-file constant path resolution via SCIP ``references`` + static AST/literal reads.
3. Cross-file router variable mounting (``include_router``, ``app.use``, ``r.Mount``).
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    combine_auth_status_pairs,
    resolve_route_auth_status,
)

_ROUTE_KINDS = frozenset({"http", "http_route", "websocket", "graphql", "rpc"})
_INHERIT_KINDS = frozenset({"implements", "extends", "overrides"})
_SEP_CHARS = (".", "#", "::")
_MAX_CONST_LINE_LEN = 4096

# Possessive quantifiers and non-overlapping trailing semicolon/whitespace groups prevent ReDoS.
_CONST_ASSIGN_RE = re.compile(
    r"""^\s*+(?:export\s++(?=[A-Za-z_]))?+(?:(?:public|private|protected|static|final|readonly|const|let|var|val)\s++(?=[A-Za-z_]))*+"""
    r"""(?:[A-Za-z_][A-Za-z0-9_<>\[\]]*+\s++(?=[A-Za-z_]))?+([A-Za-z_][A-Za-z0-9_]*+)\s*+(?::[^=\n]++)?=\s*+"""
    r"""(['"`])([^'"`]*+)\2\s*+(?:;\s*+)?(?:(?://|#).*)?$"""
)
_PY_MOUNT_RE = re.compile(
    r"""include_router\s*\(\s*([^,\)]+?)\s*,[^)]*?prefix\s*=\s*(['"])([^'"]+)\2"""
)
_TS_MOUNT_RE = re.compile(r"""\.use\s*\(\s*(['"`])([^'"`]+)\1\s*,\s*([A-Za-z_$][A-Za-z0-9_$.]*)""")
_GO_MOUNT_RE = re.compile(r"""\.Mount\s*\(\s*(['"])([^'"]+)\1\s*,\s*([A-Za-z_][A-Za-z0-9_.]*)""")


def _normalize_path(path: str) -> str:
    """Collapse repeated slashes in an HTTP path while preserving protocol prefixes."""
    if not path:
        return "/"
    if "://" in path:
        scheme, rest = path.split("://", 1)
        return f"{scheme}://{re.sub(r'/+', '/', rest)}"
    collapsed = re.sub(r"/+", "/", path)
    if not collapsed.startswith("/") and "{" not in collapsed[:1]:
        collapsed = "/" + collapsed
    return collapsed


def _join_prefix(prefix: str, route: str) -> str:
    """Prepend mount/constant prefix onto route without duplicating an existing prefix."""
    p = "/" + prefix.strip("/") if prefix.strip("/") else ""
    if not p:
        return _normalize_path(route)
    r = route if route.startswith("/") else f"/{route}"
    if r == p or r.startswith(p + "/"):
        return _normalize_path(r)
    if r == "/":
        return p
    return _normalize_path(f"{p}{r}")


def _parse_auth(ep: dict[str, Any]) -> list[str]:
    """Decode auth_symbols_json safely into a list of strings."""
    raw = ep.get("auth_symbols_json")
    if not raw:
        return []
    if isinstance(raw, list):
        return [str(x) for x in raw if x]
    try:
        parsed = json.loads(raw)
        return [str(x) for x in parsed if x] if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _effective_auth_status(ep: dict[str, Any]) -> str | None:
    if ep.get("auth_status") or _parse_auth(ep):
        return resolve_route_auth_status(ep)
    return None


def _merge_auth(existing: list[str], extra: list[str]) -> list[str]:
    """Merge auth symbol lists preserving order and removing duplicates."""
    seen = set(existing)
    merged = list(existing)
    for item in extra:
        if item not in seen:
            seen.add(item)
            merged.append(item)
    return merged


def _safe_read_lines(unit_root: Path | None, rel_path: str) -> list[str]:
    """Read lines from a unit-relative path safely without escaping unit_root."""
    if unit_root is None or not rel_path:
        return []
    try:
        root_res = unit_root.resolve()
        target = (root_res / rel_path).resolve()
        if not target.is_relative_to(root_res) or not target.is_file():
            return []
        return target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _read_static_string_constant(
    unit_root: Path | None, sym: dict[str, Any], file_cache: dict[str, list[str]]
) -> str | None:
    """Extract a static string literal value for a constant symbol (no code execution)."""
    rel_path = sym.get("file_path", "")
    if rel_path not in file_cache:
        file_cache[rel_path] = _safe_read_lines(unit_root, rel_path)
    lines = file_cache[rel_path]
    if not lines:
        return None

    name = sym.get("name", "")
    start = max(1, int(sym.get("start_line") or 1))
    end = min(len(lines), int(sym.get("end_line") or start))

    if rel_path.endswith(".py"):
        snippet = "\n".join(lines[max(0, start - 1) : min(len(lines), end + 1)])
        try:
            for node in ast.walk(ast.parse(snippet)):
                if isinstance(node, ast.Assign):
                    targets = node.targets
                elif isinstance(node, ast.AnnAssign):
                    targets = [node.target]
                else:
                    continue
                if (
                    any(isinstance(t, ast.Name) and t.id == name for t in targets)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    return node.value.value
        except (SyntaxError, RecursionError):
            pass

    for idx in range(max(0, start - 1), min(len(lines), end + 1)):
        line = lines[idx]
        if len(line) > _MAX_CONST_LINE_LEN or "=" not in line:
            continue
        m = _CONST_ASSIGN_RE.match(line)
        if m and m.group(1) == name:
            return m.group(3)
    return None


def _owner_fqname(sym: dict[str, Any]) -> str | None:
    """Return enclosing class/interface fqname for a method symbol."""
    parent = sym.get("parent_fqname")
    if parent:
        return str(parent)
    fq = str(sym.get("fqname") or "")
    name = str(sym.get("name") or "")
    for sep in _SEP_CHARS:
        suffix = f"{sep}{name}"
        if fq.endswith(suffix):
            return fq[: -len(suffix)]
        # SCIP method descriptors like com/acme/Greeter#greet().
        if f"{sep}{name}(" in fq:
            return fq.split(f"{sep}{name}(", 1)[0]
    return None


def _propagate_inherited_routes(
    entrypoints: list[dict[str, Any]],
    symbols: list[dict[str, Any]],
    symbol_relations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Propagate interface/superclass route entrypoints & auth guards to concrete methods."""
    if not entrypoints or not symbol_relations:
        return entrypoints

    sym_by_fq = {s["fqname"]: s for s in symbols if s.get("fqname")}
    methods_by_owner: dict[str, dict[str, dict[str, Any]]] = {}
    for sym in symbols:
        if sym.get("kind") in ("method", "function"):
            owner = _owner_fqname(sym)
            if owner and sym.get("name"):
                methods_by_owner.setdefault(owner, {})[sym["name"]] = sym

    children_of: dict[str, set[str]] = {}
    method_overrides: dict[str, set[str]] = {}
    for rel in symbol_relations:
        kind = rel.get("kind")
        src = rel.get("source_fqname")
        tgt = rel.get("target_fqname")
        if kind not in _INHERIT_KINDS or not src or not tgt:
            continue
        if kind == "overrides":
            method_overrides.setdefault(tgt, set()).add(src)
        else:
            children_of.setdefault(tgt, set()).add(src)

    if not children_of and not method_overrides:
        return entrypoints

    def _descendant_classes(base_fq: str) -> list[str]:
        seen: set[str] = set()
        stack = sorted(children_of.get(base_fq, ()))
        out: list[str] = []
        while stack:
            cur = stack.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            out.append(cur)
            for nxt in sorted(children_of.get(cur, ())):
                if nxt not in seen:
                    stack.append(nxt)
        return out

    by_sym_and_route: dict[tuple[str, str | None, str], int] = {}
    dedup_keys: set[tuple[str, int, str | None, str]] = set()
    result = [dict(ep) for ep in entrypoints]
    for idx, ep in enumerate(result):
        fq = ep.get("symbol_fqname") or ""
        route = ep.get("route_or_trigger", "")
        if fq:
            by_sym_and_route[(fq, ep.get("method"), route)] = idx
        dedup_keys.add((ep.get("file_path", ""), int(ep.get("line") or 0), ep.get("method"), route))

    for ep in list(result):
        base_fq = ep.get("symbol_fqname") or ""
        if not base_fq:
            continue
        base_sym = sym_by_fq.get(base_fq)
        base_name = (base_sym.get("name") if base_sym else None) or ep.get("name", "")
        base_owner = (
            _owner_fqname(base_sym)
            if base_sym
            else _owner_fqname({"fqname": base_fq, "name": base_name})
        )

        target_method_fqs: list[str] = sorted(method_overrides.get(base_fq, ()))
        if base_owner:
            for cls_fq in _descendant_classes(base_owner):
                cls_sym = sym_by_fq.get(cls_fq)
                if cls_sym and cls_sym.get("kind") == "interface":
                    continue
                m_sym = methods_by_owner.get(cls_fq, {}).get(base_name)
                if m_sym and m_sym.get("fqname"):
                    target_method_fqs.append(m_sym["fqname"])

        base_auth = _parse_auth(ep)
        for impl_fq in dict.fromkeys(target_method_fqs):
            impl_sym = sym_by_fq.get(impl_fq)
            if not impl_sym:
                continue
            route_key = (impl_fq, ep.get("method"), ep.get("route_or_trigger", ""))
            existing_idx = by_sym_and_route.get(route_key)
            if existing_idx is not None:
                existing_ep = result[existing_idx]
                base_status = _effective_auth_status(ep)
                existing_status = _effective_auth_status(existing_ep)
                if base_auth:
                    merged = _merge_auth(_parse_auth(existing_ep), base_auth)
                    existing_ep["auth_symbols_json"] = json.dumps(merged)
                if base_status is not None or existing_status is not None:
                    st, rsn = combine_auth_status_pairs(
                        [
                            (base_status, ep.get("auth_status_reason")),
                            (existing_status, existing_ep.get("auth_status_reason")),
                        ]
                    )
                    existing_ep["auth_status"] = st
                    existing_ep["auth_status_reason"] = rsn
                continue

            dkey = (
                impl_sym.get("file_path", ""),
                int(impl_sym.get("start_line") or 0),
                *route_key[1:],
            )
            if dkey in dedup_keys:
                continue
            dedup_keys.add(dkey)

            base_status = _effective_auth_status(ep)
            inherited_reason = (
                combine_auth_status_pairs([(base_status, ep.get("auth_status_reason"))])[1]
                if base_status is not None
                else None
            )
            new_ep: dict[str, Any] = {
                "kind": ep["kind"],
                "name": impl_sym.get("name") or ep.get("name", ""),
                "method": ep.get("method"),
                "route_or_trigger": ep["route_or_trigger"],
                "file_path": impl_sym["file_path"],
                "line": impl_sym["start_line"],
                "symbol_fqname": impl_fq,
                "auth_symbols_json": json.dumps(base_auth),
                "auth_status": base_status,
                "auth_status_reason": inherited_reason,
                "confidence": "exact",
                "rule_id": "scip:inherited_route",
            }
            if impl_sym.get("start_col") is not None:
                new_ep["col"] = impl_sym["start_col"]
            by_sym_and_route[route_key] = len(result)
            result.append(new_ep)

    return result


def _registration_line_range(src_lines: list[str], ep_line: int) -> tuple[int, int]:
    """Return inclusive 1-based (start_line, ep_line) for an entrypoint's own registration lines."""
    if not src_lines or ep_line < 1:
        return (ep_line, ep_line)
    start = ep_line
    min_line = max(1, ep_line - 6)
    pending_depth = 0
    for ln in range(ep_line - 1, min_line - 1, -1):
        if ln > len(src_lines):
            continue
        stripped = src_lines[ln - 1].strip()
        if not stripped:
            break
        if pending_depth == 0 and stripped.startswith(("@", "#[", "[")):
            start = ln
            continue
        if stripped.startswith(("#", "//")) and not stripped.startswith("#["):
            continue
        opens = stripped.count("(") + stripped.count("[")
        closes = stripped.count(")") + stripped.count("]")
        pending_depth += closes - opens
        if pending_depth < 0:
            break
        if pending_depth == 0:
            if stripped.startswith(("@", "#[", "[")):
                start = ln
                continue
            break
    return (start, ep_line)


def _matches_router_symbol(tsym: dict[str, Any], router_leaf: str) -> bool:
    """Return True when target symbol name or delimited fqname suffix matches router_leaf."""
    if not router_leaf:
        return False
    if tsym.get("name") == router_leaf:
        return True
    fq = str(tsym.get("fqname") or "")
    return fq == router_leaf or any(
        fq.endswith(f"{sep}{router_leaf}")
        or fq.endswith(f"{sep}{router_leaf}()")
        or fq.endswith(f"{sep}{router_leaf}().")
        for sep in _SEP_CHARS
    )


def _resolve_constant_paths(
    entrypoints: list[dict[str, Any]],
    symbols: list[dict[str, Any]],
    references: list[dict[str, Any]],
    unit_root: Path | None,
    file_cache: dict[str, list[str]],
) -> list[dict[str, Any]]:
    """Resolve cross-file constant path placeholders/prefixes via SCIP references."""
    if not entrypoints or not references or unit_root is None:
        return entrypoints

    sym_by_fq = {s["fqname"]: s for s in symbols if s.get("fqname")}
    refs_by_file: dict[str, list[dict[str, Any]]] = {}
    for ref in references:
        fp = ref.get("file_path")
        if fp:
            refs_by_file.setdefault(fp, []).append(ref)

    const_val_cache: dict[str, str | None] = {}
    out: list[dict[str, Any]] = []
    for ep in entrypoints:
        route = ep.get("route_or_trigger", "")
        fp = ep.get("file_path", "")
        ep_line = int(ep.get("line") or 0)
        file_refs = refs_by_file.get(fp, ())
        if not file_refs or not route or ep_line < 1:
            out.append(ep)
            continue

        if fp not in file_cache:
            file_cache[fp] = _safe_read_lines(unit_root, fp)
        src_lines = file_cache[fp]
        reg_start, reg_end = _registration_line_range(src_lines, ep_line)

        resolved_consts: dict[str, str] = {}
        for ref in file_refs:
            rline = int(ref.get("line") or 0)
            if not (reg_start <= rline <= reg_end):
                continue
            target_fq = ref.get("symbol_fqname") or ""
            target_sym = sym_by_fq.get(target_fq)
            if not target_sym:
                continue
            if target_fq not in const_val_cache:
                const_val_cache[target_fq] = _read_static_string_constant(
                    unit_root, target_sym, file_cache
                )
            val = const_val_cache[target_fq]
            if val is not None and target_sym.get("name"):
                resolved_consts[target_sym["name"]] = val

        if not resolved_consts:
            out.append(ep)
            continue

        new_route = route
        for cname, cval in resolved_consts.items():
            for pat in (f"${{{cname}}}", f"{{{cname}}}", f"<{cname}>"):
                if pat in new_route:
                    new_route = new_route.replace(pat, cval)
            if new_route == cname or new_route.endswith(f".{cname}"):
                new_route = cval

        if new_route == route and route.startswith("/") and src_lines:
            window = "\n".join(src_lines[max(0, reg_start - 1) : min(len(src_lines), reg_end)])
            for cname, cval in resolved_consts.items():
                if re.search(
                    rf"\b{re.escape(cname)}\b\s*(?:\+|\}})\s*['\"`]?{re.escape(route)}",
                    window,
                ):
                    new_route = _join_prefix(cval, new_route)
                    break

        changed = new_route != route
        out.append({**ep, "route_or_trigger": _normalize_path(new_route)} if changed else ep)
    return out


def _propagate_router_mounts(
    entrypoints: list[dict[str, Any]],
    symbols: list[dict[str, Any]],
    references: list[dict[str, Any]],
    unit_root: Path | None,
    file_cache: dict[str, list[str]],
) -> list[dict[str, Any]]:
    """Propagate parent mount prefixes onto routes owned by imported router variables."""
    if not entrypoints or not references or unit_root is None:
        return entrypoints

    sym_by_fq = {s["fqname"]: s for s in symbols if s.get("fqname")}
    refs_by_file_line: dict[tuple[str, int], list[dict[str, Any]]] = {}
    candidate_files: set[str] = set()
    for ref in references:
        fp = ref.get("file_path")
        ln = int(ref.get("line") or 0)
        if fp and ln:
            refs_by_file_line.setdefault((fp, ln), []).append(ref)
            candidate_files.add(fp)

    mounts_by_target: dict[tuple[str, str], list[tuple[str, str | None, str]]] = {}
    mounted_routers_in_file: dict[str, list[str]] = {}
    func_ranges: dict[tuple[str, str], tuple[int, int]] = {}
    for fp in sorted(candidate_files):
        if fp not in file_cache:
            file_cache[fp] = _safe_read_lines(unit_root, fp)
        lines = file_cache[fp]
        for idx, line_text in enumerate(lines, start=1):
            if not any(t in line_text for t in ("include_router", ".use(", ".Mount(")):
                continue
            line_refs = refs_by_file_line.get((fp, idx), ())
            if not line_refs:
                continue

            mount_match: tuple[str, str, int, int, str | None] | None = None
            for regex in (_PY_MOUNT_RE, _TS_MOUNT_RE, _GO_MOUNT_RE):
                m = regex.search(line_text)
                if m:
                    if regex is _PY_MOUNT_RE:
                        prefix_val = m.group(3)
                        router_group = 1
                    else:
                        prefix_val = m.group(2)
                        router_group = 3
                    raw_router = m.group(router_group)
                    leading_ws = len(raw_router) - len(raw_router.lstrip())
                    expr_start = m.start(router_group) + leading_ws
                    expr_text = raw_router.strip()
                    expr_end = expr_start + len(expr_text)
                    recv_match = re.search(
                        r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\.?\s*$",
                        line_text[: m.start()],
                    )
                    parent_recv = recv_match.group(1) if recv_match else None
                    mount_match = (prefix_val, expr_text, expr_start, expr_end, parent_recv)
                    break
            if not mount_match:
                continue

            prefix, router_expr, expr_start, expr_end, parent_recv = mount_match
            router_leaf = router_expr.split(".")[-1].rstrip("()")
            for ref in line_refs:
                rcol = ref.get("col")
                if rcol is not None and not (expr_start <= int(rcol) < expr_end):
                    continue
                tsym = sym_by_fq.get(ref.get("symbol_fqname") or "")
                if not tsym or tsym.get("file_path") in (None, "", fp):
                    continue
                if _matches_router_symbol(tsym, router_leaf):
                    target_fp = tsym["file_path"]
                    target_name = str(tsym.get("name") or router_leaf)
                    key = (target_fp, target_name)
                    mounts_by_target.setdefault(key, []).append((fp, parent_recv, prefix))
                    if target_name not in mounted_routers_in_file.setdefault(target_fp, []):
                        mounted_routers_in_file[target_fp].append(target_name)
                    if (
                        tsym.get("kind") == "function"
                        and tsym.get("start_line")
                        and tsym.get("end_line")
                    ):
                        func_ranges[key] = (int(tsym["start_line"]), int(tsym["end_line"]))
                    break

    if not mounts_by_target:
        return entrypoints

    def _effective_prefixes(
        target_fp: str, target_router: str, seen: set[tuple[str, str]]
    ) -> list[str]:
        key = (target_fp, target_router)
        if key in seen or key not in mounts_by_target:
            return []
        seen.add(key)
        prefixes: list[str] = []
        for parent_fp, parent_recv, prefix in mounts_by_target[key]:
            parents = _effective_prefixes(parent_fp, parent_recv, seen) if parent_recv else []
            prefixes.extend([_join_prefix(pp, prefix) for pp in parents] or [prefix])
        return prefixes

    out: list[dict[str, Any]] = []
    for ep in entrypoints:
        fp = ep.get("file_path", "")
        route = ep.get("route_or_trigger", "")
        kind = ep.get("kind", "")
        router_names = mounted_routers_in_file.get(fp)
        if router_names and (kind in _ROUTE_KINDS or route.startswith("/")):
            if fp not in file_cache:
                file_cache[fp] = _safe_read_lines(unit_root, fp)
            src_lines = file_cache[fp]
            ep_line = int(ep.get("line") or 0)
            reg_start, reg_end = _registration_line_range(src_lines, ep_line)
            reg_text = (
                "\n".join(src_lines[max(0, reg_start - 1) : min(len(src_lines), reg_end)])
                if src_lines and ep_line >= 1
                else ""
            )

            matched_router: str | None = None
            for rname in router_names:
                if reg_text and re.search(rf"\b{re.escape(rname)}\s*\.", reg_text):
                    matched_router = rname
                    break
                frange = func_ranges.get((fp, rname))
                if frange and frange[0] <= ep_line <= frange[1]:
                    matched_router = rname
                    break
            if matched_router is None and not reg_text and len(router_names) == 1:
                matched_router = router_names[0]

            if matched_router is not None:
                prefixes = _effective_prefixes(fp, matched_router, set())
                if prefixes:
                    updated = dict(ep)
                    updated["route_or_trigger"] = _join_prefix(prefixes[0], route)
                    out.append(updated)
                    continue
        out.append(ep)
    return out


def enrich_scip_entrypoints(
    entrypoints: list[dict[str, Any]],
    *,
    symbols: list[dict[str, Any]],
    references: list[dict[str, Any]],
    symbol_relations: list[dict[str, Any]],
    unit_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Deterministically enrich Tier-2 entrypoints using SCIP relations and references.

    Returns a new list of entrypoint dicts without mutating inputs. When SCIP
    relations/references provide no applicable enrichment, returns entrypoints
    byte-identical to the input.
    """
    if not entrypoints:
        return []

    file_cache: dict[str, list[str]] = {}
    enriched = _propagate_inherited_routes(entrypoints, symbols, symbol_relations)
    enriched = _resolve_constant_paths(enriched, symbols, references, unit_root, file_cache)
    enriched = _propagate_router_mounts(enriched, symbols, references, unit_root, file_cache)
    return enriched
