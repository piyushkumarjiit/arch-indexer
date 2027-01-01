"""Zero-config OpenAPI 3.x / Swagger 2.x RouteSource and unit-scoped route deduplication."""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Protocol

import yaml

from arch_indexer.core.auth_status import (
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_OPTIONAL,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
)
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.source_scope import is_test_path, is_vendor_path
from arch_indexer.core.store import stash_superseded_entrypoints

logger = logging.getLogger(__name__)

_HTTP_METHODS = frozenset({"get", "put", "post", "delete", "options", "head", "patch", "trace"})
_SPEC_EXTS = frozenset({".yaml", ".yml", ".json"})
_MAX_SPEC_BYTES = 2 * 1024 * 1024
_IGNORE_DIRS = (
    frozenset(
        {
            ".git",
            ".hg",
            ".svn",
            "node_modules",
            "vendor",
            "target",
            "dist",
            "build",
            ".venv",
            "venv",
        }
    )
    | frozenset(
        {"__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", "coverage", ".next"}
    )
    | frozenset({".nuxt", "testdata", "fixtures"})
)
_SKIP_FILES = (
    frozenset(
        {"package.json", "package-lock.json", "tsconfig.json", "jsconfig.json", "composer.json"}
    )
    | frozenset({"renovate.json", "docker-compose.yml", "docker-compose.yaml", "mkdocs.yml"})
    | frozenset({".eslintrc.json", ".prettierrc.json"})
)
_API_SUFFIXES = ("Api", "ApiDelegate", "ServerInterface", "StrictServerInterface")
_CTRL_DEC_RE = re.compile(r"@?(?:RestController|Controller|RequestMapping|Path|Route)\b")
_DEC_PATH_RE = re.compile(
    r"@?(?:RequestMapping|Path|Controller|Route)\s*\(\s*"
    r'(?:(?:value|path)\s*=\s*)?(?:\{\s*)?["\']([^"\']+)["\']'
)
_PLACEHOLDER_RE = re.compile(r"\$\{[^}:]*(?::([^}]*))?\}")
_AIP_RE = re.compile(r"\{[A-Za-z0-9_.]+=([^}]+)\}")
_META_KEYS = ("tsconfig", "go_mod", "pom", "gradle", "cargo_toml")
_EXT_KEYS = ("x-eov-operation-handler", "x-swagger-router-controller", "x-handler", "x-mojo-to")


class RouteSource(Protocol):
    """Post-merge repo-wide route extractor invoked after unit indexing."""

    def extract_routes(
        self, repo_root: Path, conn: sqlite3.Connection, units: list[IndexUnit]
    ) -> list[dict[str, Any]]: ...


def canonical_route_path(path: str) -> str:
    """Normalize an HTTP route path (including AIP-127 templates) for deduplication."""
    cleaned = (path or "").strip().split("?", 1)[0].split("#", 1)[0]
    if not cleaned:
        return "/"
    parts = [
        "{param}"
        if (seg[0], seg[-1]) in {("{", "}"), ("<", ">"), ("[", "]")}
        or seg.startswith(":")
        or seg in {"*", "**"}
        else seg
        for seg in _AIP_RE.sub(lambda m: m.group(1), cleaned).split("/")
        if seg
    ]
    return "/" + "/".join(parts) if parts else "/"


def compose_route_path(prefix: str, path: str) -> str:
    """Compose ``prefix`` and ``path`` without duplicating a shared leading prefix."""
    p = "/" + "/".join(s for s in (path or "").strip().split("/") if s)
    pre = "/" + "/".join(s for s in (prefix or "").strip().split("/") if s)
    if pre == "/" or p == pre or p.startswith(pre + "/"):
        return p
    return pre if p == "/" else pre + p


def _unit_dir_sort_key(item: tuple[str, str]) -> tuple[int, str]:
    return (-len(item[0]), item[1])


class _UnitScopeResolver:
    """Map repo-relative file paths to their owning IndexUnit.unit_id."""

    def __init__(self, repo_root: Path, conn: sqlite3.Connection, units: list[IndexUnit]) -> None:
        self._file_to_unit: dict[str, str] = {
            str(p): str(u)
            for p, u in conn.execute("SELECT path, unit_id FROM files WHERE unit_id IS NOT NULL")
            if not str(u).startswith("infra:")
        }
        root_res = repo_root.resolve()
        dirs: set[tuple[str, str]] = set()
        for u in units:
            if u.language == "infra" or u.unit_id.startswith("infra:"):
                continue
            rels: list[str] = []
            for f in u.files:
                try:
                    rel = f.resolve().relative_to(root_res).as_posix()
                except ValueError:
                    rel = f.as_posix().lstrip("./")
                self._file_to_unit.setdefault(rel, u.unit_id)
                rels.append(rel)
            pre = self._dir_prefix(u, root_res, rels)
            if pre is not None:
                dirs.add((pre, u.unit_id))
        self._unit_dirs = sorted(dirs, key=_unit_dir_sort_key)

    @staticmethod
    def _dir_prefix(unit: IndexUnit, root_res: Path, rels: list[str]) -> str | None:
        uroot = unit.root_dir.resolve()
        if uroot != root_res and uroot.is_relative_to(root_res):
            return uroot.relative_to(root_res).as_posix()
        for k in _META_KEYS:
            if isinstance(v := unit.metadata.get(k), str) and v:
                parent = Path(v).parent.as_posix()
                return "" if parent == "." else parent
        if unit.unit_id.endswith(":root"):
            return ""
        if rels:
            parents = [Path(r).parent.as_posix() for r in rels]
            common = "" if "." in parents else os.path.commonpath(parents)
            return "" if common == "." else common
        return None

    def units_for_path(self, rel_path: str) -> tuple[set[str], bool]:
        if (direct := self._file_to_unit.get(rel_path)) is not None:
            return {direct}, any(p == "" and u == direct for p, u in self._unit_dirs)
        best_len, matched = -1, set()
        for pre, uid in self._unit_dirs:
            if pre == "" or rel_path == pre or rel_path.startswith(pre + "/"):
                best_len = len(pre) if best_len == -1 else best_len
                if len(pre) == best_len:
                    matched.add(uid)
                else:
                    break
        return matched, best_len == 0

    def unit_for_file(self, rel_path: str) -> str:
        matched, _ = self.units_for_path(rel_path)
        return min(matched) if matched else "."


def _entrypoint_dedup_key(
    ep: dict[str, Any],
    resolver: _UnitScopeResolver,
    sym_files: dict[str, str],
) -> tuple[str, str, str]:
    sym_fq = ep.get("symbol_fqname")
    fp = sym_files.get(str(sym_fq), str(ep["file_path"])) if sym_fq else str(ep["file_path"])
    return (
        resolver.unit_for_file(fp),
        str(ep.get("method") or "ANY").strip().upper() or "ANY",
        canonical_route_path(str(ep.get("route_or_trigger") or "")),
    )


def deduplicate_route_entrypoints(
    existing_eps: list[dict[str, Any]],
    candidate_eps: list[dict[str, Any]],
    *,
    repo_root: Path,
    conn: sqlite3.Connection,
    units: list[IndexUnit],
) -> list[dict[str, Any]]:
    """Deduplicate ``candidate_eps`` by ``(unit_scope, method, canonical_path)`` and ``.``."""
    resolver = _UnitScopeResolver(repo_root, conn, units)
    sym_files = {
        str(fq): str(fp) for fq, fp in conn.execute("SELECT fqname, file_path FROM symbols")
    }

    def _index_best(
        rows: list[dict[str, Any]],
    ) -> tuple[dict[tuple[str, str, str], dict[str, Any]], list[dict[str, Any]]]:
        best: dict[tuple[str, str, str], dict[str, Any]] = {}
        passthrough: list[dict[str, Any]] = []
        for ep in rows:
            if ep.get("kind") != "http":
                passthrough.append(ep)
                continue
            key = _entrypoint_dedup_key(ep, resolver, sym_files)
            prev = best.get(key)
            if prev is None or (not prev.get("symbol_fqname") and ep.get("symbol_fqname")):
                best[key] = ep
        return best, passthrough

    existing_by_key, _ = _index_best(existing_eps)
    best_candidates, to_insert = _index_best(candidate_eps)

    # Collapse repo-wide (unit='.') candidates against unit-scoped candidates for the same route.
    cand_by_route: dict[tuple[str, str], list[tuple[str, dict[str, Any]]]] = {}
    for (unit_scope, method, cpath), ep in best_candidates.items():
        cand_by_route.setdefault((method, cpath), []).append((unit_scope, ep))

    filtered_candidates: dict[tuple[str, str, str], dict[str, Any]] = {}
    for (method, cpath), entries in cand_by_route.items():
        unit_entries = [(u, ep) for u, ep in entries if u != "."]
        root_entries = [(u, ep) for u, ep in entries if u == "."]
        if unit_entries and root_entries:
            root_ep = root_entries[0][1]
            unit_has_handler = any(ep.get("symbol_fqname") for _, ep in unit_entries)
            if root_ep.get("symbol_fqname") and not unit_has_handler:
                filtered_candidates[(".", method, cpath)] = root_ep
                continue
            for u, ep in unit_entries:
                filtered_candidates[(u, method, cpath)] = ep
        else:
            for u, ep in entries:
                filtered_candidates[(u, method, cpath)] = ep

    existing_by_route: dict[tuple[str, str], list[tuple[str, dict[str, Any]]]] = {}
    for (unit_scope, method, cpath), ep in existing_by_key.items():
        existing_by_route.setdefault((method, cpath), []).append((unit_scope, ep))

    for (unit_scope, method, cpath), ep in filtered_candidates.items():
        route_key = (method, cpath)
        if unit_scope != ".":
            ex = existing_by_key.get((unit_scope, method, cpath))
            if ex is not None:
                if not ex.get("symbol_fqname") and ep.get("symbol_fqname"):
                    to_insert.append(ep)
                continue
            root_ex = existing_by_key.get((".", method, cpath))
            if root_ex is not None:
                if not root_ex.get("symbol_fqname") and ep.get("symbol_fqname"):
                    to_insert.append(ep)
                continue
            to_insert.append(ep)
        else:
            matches = existing_by_route.get(route_key, [])
            if not matches or (
                ep.get("symbol_fqname") and all(not ex.get("symbol_fqname") for _, ex in matches)
            ):
                to_insert.append(ep)
    return to_insert


def delete_superseded_handlerless_entrypoints(
    conn: sqlite3.Connection,
    new_routes: list[dict[str, Any]],
    *,
    repo_root: Path,
    units: list[IndexUnit],
) -> None:
    """Delete persisted handlerless HTTP entrypoints upgraded by handler-bearing ``new_routes``."""
    upgrading = [ep for ep in new_routes if ep.get("kind") == "http" and ep.get("symbol_fqname")]
    if not upgrading:
        return
    resolver = _UnitScopeResolver(repo_root, conn, units)
    sym_files = {
        str(fq): str(fp) for fq, fp in conn.execute("SELECT fqname, file_path FROM symbols")
    }
    upgrading_by_route: dict[tuple[str, str], set[str]] = {}
    for ep in upgrading:
        unit_scope, method, cpath = _entrypoint_dedup_key(ep, resolver, sym_files)
        upgrading_by_route.setdefault((method, cpath), set()).add(unit_scope)

    superseded_ids: list[int] = []
    for row_id, method_val, route_val, fp_val in conn.execute(
        "SELECT id, method, route_or_trigger, file_path FROM entrypoints "
        "WHERE kind = 'http' AND (symbol_fqname IS NULL OR symbol_fqname = '')"
    ):
        method = str(method_val or "ANY").strip().upper() or "ANY"
        cpath = canonical_route_path(str(route_val or ""))
        up_units = upgrading_by_route.get((method, cpath))
        if not up_units:
            continue
        ex_unit = resolver.unit_for_file(str(fp_val))
        if ex_unit in up_units or ex_unit == "." or "." in up_units:
            superseded_ids.append(int(row_id))

    if superseded_ids:
        with conn:
            stash_superseded_entrypoints(conn, superseded_ids)
            conn.executemany(
                "DELETE FROM entrypoints WHERE id = ?",
                [(rid,) for rid in superseded_ids],
            )


def discover_openapi_specs(repo_root: Path) -> list[tuple[str, dict[str, Any], str]]:
    """Discover OpenAPI 3.x / Swagger 2.x spec files under ``repo_root``."""
    specs: list[tuple[str, dict[str, Any], str]] = []
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORE_DIRS and not d.startswith("."))
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fname.lower() in _SKIP_FILES or fpath.suffix.lower() not in _SPEC_EXTS:
                continue
            rel = fpath.relative_to(repo_root).as_posix()
            if is_test_path(rel) or is_vendor_path(rel):
                continue
            try:
                if fpath.stat().st_size > _MAX_SPEC_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "openapi" not in text and "swagger" not in text:
                continue
            try:
                doc = json.loads(text) if fpath.suffix.lower() == ".json" else yaml.safe_load(text)
            except (json.JSONDecodeError, yaml.YAMLError):
                continue
            if isinstance(doc, dict) and isinstance(doc.get("paths"), dict):
                oas, swg = str(doc.get("openapi") or ""), str(doc.get("swagger") or "")
                if oas.startswith("3.") or swg.startswith("2."):
                    specs.append((rel, doc, text))
    return specs


def _is_excluded(owner: str) -> bool:
    return owner.endswith(("Client", "ClientImpl", "Stub")) or owner.startswith("Unimplemented")


def _norm_qual(value: str) -> str:
    return re.sub(r"::|[:/]", ".", value.strip()).strip(".")


def _ctrl_base_path(decorators_json: str | None) -> str:
    if not decorators_json:
        return ""
    try:
        decs = json.loads(decorators_json)
    except json.JSONDecodeError:
        decs = [decorators_json]
    for d in decs if isinstance(decs, list) else ():
        if m := _DEC_PATH_RE.search(str(d)):
            return _PLACEHOLDER_RE.sub(lambda p: p.group(1) or "", m.group(1)).strip()
    return ""


def _build_handler_index(conn: sqlite3.Connection, resolver: _UnitScopeResolver) -> dict[str, Any]:
    symbols = [
        dict(r)
        for r in conn.execute(
            "SELECT fqname, name, kind, file_path, decorators_json FROM symbols "
            "WHERE kind IN ('class', 'struct', 'function', 'method') "
            "ORDER BY file_path, start_line, fqname"
        )
    ]
    impls: dict[str, list[str]] = {}
    for src, tgt in conn.execute(
        "SELECT source_fqname, target_fqname FROM symbol_relations "
        "WHERE kind IN ('implements', 'extends', 'inherits')"
    ):
        impls.setdefault(str(src), []).append(str(tgt).split("<", 1)[0])

    ctrl_classes: dict[str, str] = {}
    for s in symbols:
        fp = str(s["file_path"])
        if s["kind"] not in ("class", "struct") or is_test_path(fp) or is_vendor_path(fp):
            continue
        if _is_excluded(str(s["name"])):
            continue
        fq = str(s["fqname"])
        if any(t.endswith(_API_SUFFIXES) for t in impls.get(fq, ())) or _CTRL_DEC_RE.search(
            str(s.get("decorators_json") or "")
        ):
            ctrl_classes[fq] = _ctrl_base_path(s.get("decorators_json"))

    ctrl_methods: dict[str, list[tuple[dict[str, Any], str]]] = {}
    by_name: dict[str, list[dict[str, Any]]] = {}
    all_callables: list[tuple[str, dict[str, Any]]] = []
    for s in symbols:
        fp = str(s["file_path"])
        if s["kind"] not in ("function", "method") or is_test_path(fp) or is_vendor_path(fp):
            continue
        fq = str(s["fqname"])
        parent_fq = (
            fq.rsplit("::", 1)[0] if "::" in fq else (fq.rsplit(".", 1)[0] if "." in fq else "")
        )
        parent_name = parent_fq.rsplit("::", 1)[-1].rsplit(".", 1)[-1] if parent_fq else ""
        if _is_excluded(parent_name or str(s["name"])):
            continue
        s["unit_id"] = resolver.unit_for_file(fp)
        by_name.setdefault(str(s["name"]), []).append(s)
        all_callables.append((_norm_qual(fq), s))
        if s["kind"] == "method" and parent_fq in ctrl_classes:
            ctrl_methods.setdefault(str(s["name"]), []).append((s, ctrl_classes[parent_fq]))

    ep_sql = (
        "SELECT method, route_or_trigger, file_path FROM entrypoints "
        "WHERE kind = 'http' AND (rule_id IS NULL OR rule_id LIKE 'scip:%')"
    )
    plugin_routes = {
        (
            resolver.unit_for_file(str(fp)),
            str(m or "ANY").strip().upper() or "ANY",
            canonical_route_path(str(rt)),
        )
        for m, rt, fp in conn.execute(ep_sql)
        if not is_test_path(str(fp)) and not is_vendor_path(str(fp))
    }
    return {"ctrl": ctrl_methods, "by_name": by_name, "all": all_callables, "plugin": plugin_routes}


def _scope(cands: list[Any], getter: Any, spec_units: set[str], allow_cross: bool) -> list[Any]:
    in_unit = [c for c in cands if getter(c) in spec_units]
    return in_unit if in_unit else (cands if allow_cross else [])


def _path_names(file_path: str, hint: str) -> bool:
    stem = file_path.rsplit(".", 1)[0] if "." in file_path.rsplit("/", 1)[-1] else file_path
    return any(p == hint or p.endswith("/" + hint) for p in (file_path, stem))


def _sole(cands: list[Any], fqname_of: Any) -> Any:
    return cands[0] if len({fqname_of(c) for c in cands}) == 1 else None


def _link_operation(
    op: dict[str, Any],
    path_item: dict[str, Any],
    hidx: dict[str, Any],
    spec_units: set[str],
    allow_cross: bool,
) -> tuple[str | None, bool, str, str]:
    op_id = op["operationId"].strip() if isinstance(op.get("operationId"), str) else ""
    if op_id:
        hits = _scope(
            hidx["ctrl"].get(op_id, []), lambda x: x[0]["unit_id"], spec_units, allow_cross
        )
        if hits:
            return str(hits[0][0]["fqname"]), True, hits[0][1], str(hits[0][0]["file_path"] or "")

    ext = next(
        (
            str(v).strip()
            for k in _EXT_KEYS
            for v in (op.get(k), path_item.get(k))
            if isinstance(v, str) and v.strip()
        ),
        "",
    )
    if ext:
        mod_hint, target = ext.split("#", 1) if "#" in ext else (ext, op_id)
        if target:
            hint = mod_hint.strip().replace("\\", "/").lower().removeprefix("./").strip("/")
            hnorm = _norm_qual(hint)
            matched = [
                s
                for s in hidx["by_name"].get(target, [])
                if _path_names(str(s["file_path"]).lower(), hint)
                or (
                    hnorm
                    and (mod := _norm_qual(str(s["fqname"])).lower().rsplit(".", 1)[0])
                    and (mod == hnorm or mod.endswith("." + hnorm))
                )
            ]
            scoped = _scope(matched, lambda s: s["unit_id"], spec_units, allow_cross)
            if hit := _sole(scoped, lambda s: s["fqname"]):
                return str(hit["fqname"]), False, "", ""

    if op_id and ("." in op_id or ":" in op_id) and "." in (op_norm := _norm_qual(op_id)):
        suf = "." + op_norm
        matched = [s for fq_n, s in hidx["all"] if fq_n == op_norm or fq_n.endswith(suf)]
        scoped = _scope(matched, lambda s: s["unit_id"], spec_units, allow_cross)
        if hit := _sole(scoped, lambda s: s["fqname"]):
            return str(hit["fqname"]), False, "", ""

    return None, False, "", ""


def _relative_server_prefix(doc: dict[str, Any]) -> str:
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        url = str(servers[0].get("url") or "").strip()
        return url if url.startswith("/") and not url.startswith("//") else ""
    base = str(doc.get("basePath") or "").strip()
    return base if base.startswith("/") and not base.startswith("//") else ""


def _find_line(text: str, spec_path: str, operation_id: str | None) -> int:
    """Locate 1-based line number using whole-key anchored regexes."""
    if operation_id and operation_id.strip():
        esc = re.escape(operation_id.strip())
        pat = re.compile(
            rf"""(?:^[ \t]*|[,{{][ \t]*)["']?operationId["']?[ \t]*:[ \t]*"""
            rf"""(?:"{esc}"|'{esc}'|{esc})(?=[ \t]*(?:[,}}\r\n#]|$))""",
            re.MULTILINE,
        )
        if m := pat.search(text):
            return text.count("\n", 0, m.start()) + 1
    if spec_path:
        esc_p = re.escape(spec_path)
        pat = re.compile(
            rf"""(?:^[ \t]*|[,{{][ \t]*)(?:"{esc_p}"|'{esc_p}'|{esc_p})[ \t]*:""",
            re.MULTILINE,
        )
        if m := pat.search(text):
            return text.count("\n", 0, m.start()) + 1
    return 1


def _extract_security_schemes(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Collect OpenAPI 3.x securitySchemes and Swagger 2.x securityDefinitions."""
    schemes: dict[str, dict[str, Any]] = {}
    components = doc.get("components")
    if isinstance(components, dict) and isinstance(components.get("securitySchemes"), dict):
        for name, val in components["securitySchemes"].items():
            if isinstance(name, str) and name.strip() and isinstance(val, dict):
                schemes[name.strip()] = val
    if isinstance(doc.get("securityDefinitions"), dict):
        for name, val in doc["securityDefinitions"].items():
            if isinstance(name, str) and name.strip() and isinstance(val, dict):
                schemes.setdefault(name.strip(), val)
    return schemes


def _extract_operation_auth_symbols(
    doc: dict[str, Any],
    op: dict[str, Any],
    schemes: dict[str, dict[str, Any]],
) -> list[str]:
    """Resolve effective operation/top-level OpenAPI security into sorted auth symbols."""
    raw_sec = op["security"] if "security" in op else doc.get("security")
    if not isinstance(raw_sec, list) or not raw_sec:
        return []
    symbols: set[str] = set()
    for req in raw_sec:
        if not isinstance(req, dict):
            continue
        if len(req) == 0:
            return []
        for scheme_name in req:
            if not isinstance(scheme_name, str) or not scheme_name.strip():
                continue
            name = scheme_name.strip()
            if schemes and name not in schemes:
                continue
            symbols.add(name)
    return sorted(symbols)


def _load_spring_context_paths(conn: sqlite3.Connection) -> list[dict[str, str]]:
    """Load non-test Spring ``context_path`` artifacts ordered most-specific first."""
    has_tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='infra_artifacts'"
    ).fetchone()
    if not has_tbl:
        return []
    out: list[dict[str, str]] = []
    for fp, raw_json in conn.execute(
        "SELECT file_path, summary_json FROM infra_artifacts WHERE kind = 'gateway_route'"
    ):
        if is_test_path(str(fp or "")):
            continue
        try:
            item = json.loads(raw_json)
        except (TypeError, ValueError):
            continue
        if not isinstance(item, dict) or item.get("type") != "context_path":
            continue
        pfx = "/" + str(item.get("prefix") or "").strip("/")
        if pfx == "/" or item.get("service_root") is None:
            continue
        root = str(item["service_root"]).replace("\\", "/").strip("/")
        out.append({"service_root": "" if root == "." else root, "prefix": pfx})
    out.sort(key=lambda c: len(c["service_root"]), reverse=True)
    return out


def _apply_context_path(path: str, file_path: str, context_paths: list[dict[str, str]]) -> str:
    """Prepend matching Spring ``server.servlet.context-path`` when not already present."""
    if not context_paths:
        return path
    norm_file = file_path.replace("\\", "/").lstrip("./")
    for cp in context_paths:
        root = cp["service_root"]
        if root == "" or norm_file == root or norm_file.startswith(root + "/"):
            pfx = cp["prefix"]
            if path == pfx or path.startswith(pfx + "/"):
                return path
            return compose_route_path(pfx, path)
    return path


class OpenAPIRouteSource:
    """Extract HTTP entrypoints from OpenAPI 3.x / Swagger 2.x specs."""

    def extract_routes(
        self, repo_root: Path, conn: sqlite3.Connection, units: list[IndexUnit]
    ) -> list[dict[str, Any]]:
        specs = discover_openapi_specs(repo_root)
        if not specs:
            return []
        resolver = _UnitScopeResolver(repo_root, conn, units)
        hidx = _build_handler_index(conn, resolver)
        context_paths = _load_spring_context_paths(conn)
        results: list[dict[str, Any]] = []

        for rel_path, doc, text in specs:
            spec_units, is_root = resolver.units_for_path(rel_path)
            allow_cross = (not spec_units) or is_root
            rel_pre = _relative_server_prefix(doc)
            sec_schemes = _extract_security_schemes(doc)
            spec_routes: list[dict[str, Any]] = []
            activated = False

            for spec_path, path_item in doc.get("paths", {}).items():
                if not isinstance(spec_path, str) or not isinstance(path_item, dict):
                    continue
                for m_raw, op in path_item.items():
                    if (m_low := str(m_raw).lower()) not in _HTTP_METHODS or not isinstance(
                        op, dict
                    ):
                        continue
                    method = m_low.upper()
                    sym_fq, is_ctrl, ctrl_base, ctrl_file = _link_operation(
                        op, path_item, hidx, spec_units, allow_cross
                    )
                    full_path = compose_route_path(ctrl_base if is_ctrl else rel_pre, spec_path)
                    if is_ctrl:
                        full_path = _apply_context_path(
                            full_path, ctrl_file or rel_path, context_paths
                        )
                    if sym_fq is not None or any(
                        (u, method, canonical_route_path(full_path)) in hidx["plugin"]
                        for u in spec_units
                    ):
                        activated = True
                    op_id = op.get("operationId") if isinstance(op.get("operationId"), str) else ""
                    auth_syms = _extract_operation_auth_symbols(doc, op, sec_schemes)
                    raw_sec = op["security"] if "security" in op else doc.get("security")
                    has_empty = isinstance(raw_sec, list) and any(
                        isinstance(r, dict) and len(r) == 0 for r in raw_sec
                    )
                    has_scheme = isinstance(raw_sec, list) and any(
                        isinstance(r, dict) and len(r) > 0 for r in raw_sec
                    )
                    if auth_syms:
                        auth_status = AUTH_STATUS_PROTECTED
                    elif isinstance(raw_sec, list) and (
                        len(raw_sec) == 0 or (has_empty and not has_scheme)
                    ):
                        auth_status = AUTH_STATUS_PUBLIC
                    elif has_empty and has_scheme:
                        auth_status = AUTH_STATUS_OPTIONAL
                    else:
                        auth_status = AUTH_STATUS_NOT_DETERMINED
                    spec_routes.append(
                        {
                            "kind": "http",
                            "name": op_id.strip() or f"{method} {full_path}",
                            "method": method,
                            "route_or_trigger": full_path,
                            "file_path": rel_path,
                            "line": _find_line(text, spec_path, op_id or None),
                            "col": 0,
                            "block_end_line": None,
                            "symbol_fqname": sym_fq,
                            "auth_symbols_json": json.dumps(auth_syms),
                            "auth_status": auth_status,
                            "auth_status_reason": (
                                AUTH_REASON_NO_GUARD_DECORATOR
                                if auth_status == AUTH_STATUS_NOT_DETERMINED
                                else None
                            ),
                            "confidence": "exact" if sym_fq is not None else "heuristic",
                            "rule_id": "route_source:openapi",
                        }
                    )

            if not activated:
                logger.info("spec_openapi: skipped %s (no_verified_server_handler)", rel_path)
                continue
            results.extend(spec_routes)
        return results
