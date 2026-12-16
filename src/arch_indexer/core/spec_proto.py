"""Zero-config Protobuf (google.api.http) RouteSource and AIP-127 path normalization."""

from __future__ import annotations

import logging
import os
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.source_scope import is_test_path, is_vendor_path
from arch_indexer.core.spec_openapi import (
    _IGNORE_DIRS,
    _UnitScopeResolver,
    canonical_route_path,
)

logger = logging.getLogger(__name__)

_MAX_PROTO_BYTES = 2 * 1024 * 1024
_HTTP_VERB_FIELDS = frozenset({"get", "post", "put", "delete", "patch"})
_AIP_VAR_RE = re.compile(r"\{([A-Za-z0-9_.]+)=([^}]+)\}")
_GENERATED_SUFFIXES = (".pb.go", ".pb.gw.go", ".connect.go", "_pb2.py", "_pb2_grpc.py")
_CODE_EXTS = frozenset({".go", ".java", ".kt", ".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".cs"})


@dataclass(frozen=True)
class HttpBinding:
    method: str
    path: str
    line: int


@dataclass(frozen=True)
class ProtoRpc:
    name: str
    http_bindings: tuple[HttpBinding, ...]
    line: int


@dataclass(frozen=True)
class ProtoService:
    name: str
    rpcs: tuple[ProtoRpc, ...]
    line: int


@dataclass(frozen=True)
class ProtoFile:
    package: str
    services: tuple[ProtoService, ...]


def normalize_aip_path(template: str) -> str:
    """Normalize an AIP-127 path template (e.g. ``/api/v1/{name=memos/*}``)."""
    raw = (template or "").strip()
    if not raw:
        return "/"

    def _replace_var(match: re.Match[str]) -> str:
        short_var = match.group(1).rsplit(".", 1)[-1]
        segs = match.group(2).split("/")
        wild_idxs = [i for i, seg in enumerate(segs) if seg in {"*", "**"}]
        if not wild_idxs:
            return match.group(2)
        for idx in wild_idxs[:-1]:
            segs[idx] = "{param}"
        segs[wild_idxs[-1]] = f"{{{short_var}}}"
        return "/".join(segs)

    normalized = _AIP_VAR_RE.sub(_replace_var, raw)
    return normalized if normalized.startswith("/") else "/" + normalized


def _tokenize_proto(text: str) -> list[tuple[str, str, int]]:
    """Tokenize a ``.proto`` file, stripping comments while preserving 1-based line numbers."""
    tokens: list[tuple[str, str, int]] = []
    n = len(text)
    i = 0
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch.isspace():
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            chunk = text[i:] if end == -1 else text[i : end + 2]
            line += chunk.count("\n")
            i = n if end == -1 else end + 2
        elif ch in ('"', "'"):
            quote = ch
            start_line = line
            i += 1
            buf: list[str] = []
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    if text[i + 1] == "\n":
                        line += 1
                    i += 2
                else:
                    if text[i] == "\n":
                        line += 1
                    buf.append(text[i])
                    i += 1
            if i < n:
                i += 1
            val = "".join(buf)
            if tokens and tokens[-1][0] == "STR":
                prev_val, prev_line = tokens[-1][1], tokens[-1][2]
                tokens[-1] = ("STR", prev_val + val, prev_line)
            else:
                tokens.append(("STR", val, start_line))
        elif ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            tokens.append(("IDENT", text[i:j], line))
            i = j
        elif ch in "{}();:=,.[]<>":
            tokens.append(("SYM", ch, line))
            i += 1
        else:
            i += 1
    return tokens


def _find_matching(tokens: list[tuple[str, str, int]], open_idx: int, close_sym: str) -> int:
    open_sym = tokens[open_idx][1]
    depth = 1
    i = open_idx + 1
    while i < len(tokens):
        if tokens[i][0] == "SYM":
            if tokens[i][1] == open_sym:
                depth += 1
            elif tokens[i][1] == close_sym:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return len(tokens) - 1


def _parse_http_rule(tokens: list[tuple[str, str, int]], start: int, end: int) -> list[HttpBinding]:
    """Parse the body of a ``google.api.http`` rule or ``additional_bindings`` block."""
    bindings: list[HttpBinding] = []
    i = start
    while i < end:
        kind, val, line = tokens[i]
        if kind != "IDENT":
            i += 1
            continue
        if val in _HTTP_VERB_FIELDS:
            j = i + 1
            if j < end and tokens[j] == ("SYM", ":", tokens[j][2]):
                j += 1
            if j < end and tokens[j][0] == "STR":
                bindings.append(HttpBinding(method=val.upper(), path=tokens[j][1], line=line))
                i = j + 1
                continue
        elif val == "custom":
            j = i + 1
            if j < end and tokens[j][1] in {":", "="}:
                j += 1
            if j < end and tokens[j][1] == "{":
                c_end = _find_matching(tokens, j, "}")
                c_kind, c_path = "", ""
                k = j + 1
                while k < c_end:
                    if tokens[k][0] == "IDENT" and tokens[k][1] in {"kind", "path"}:
                        fk = tokens[k][1]
                        vk = k + 1
                        if vk < c_end and tokens[vk][1] in {":", "="}:
                            vk += 1
                        if vk < c_end and tokens[vk][0] == "STR":
                            if fk == "kind":
                                c_kind = tokens[vk][1].strip().upper()
                            else:
                                c_path = tokens[vk][1]
                            k = vk + 1
                            continue
                    k += 1
                if c_kind and c_path:
                    bindings.append(HttpBinding(method=c_kind, path=c_path, line=line))
                i = c_end + 1
                continue
        elif val == "additional_bindings":
            j = i + 1
            if j < end and tokens[j][1] in {":", "="}:
                j += 1
            if j < end and tokens[j][1] == "{":
                b_end = _find_matching(tokens, j, "}")
                bindings.extend(_parse_http_rule(tokens, j + 1, b_end))
                i = b_end + 1
                continue
            if j < end and tokens[j][1] == "[":
                arr_end = _find_matching(tokens, j, "]")
                k = j + 1
                while k < arr_end:
                    if tokens[k][1] == "{":
                        b_end = _find_matching(tokens, k, "}")
                        bindings.extend(_parse_http_rule(tokens, k + 1, b_end))
                        k = b_end + 1
                    else:
                        k += 1
                i = arr_end + 1
                continue
        i += 1
    return bindings


def _parse_rpc_options(
    tokens: list[tuple[str, str, int]], start: int, end: int
) -> list[HttpBinding]:
    bindings: list[HttpBinding] = []
    i = start
    while i < end:
        if (
            tokens[i] == ("IDENT", "option", tokens[i][2])
            and i + 1 < end
            and tokens[i + 1][1] == "("
        ):
            p_end = _find_matching(tokens, i + 1, ")")
            opt_name = "".join(t[1] for t in tokens[i + 2 : p_end]).lstrip(".")
            eq_idx = p_end + 1
            if opt_name == "google.api.http" and eq_idx < end:
                if tokens[eq_idx][1] == "=" and eq_idx + 1 < end and tokens[eq_idx + 1][1] == "{":
                    b_end = _find_matching(tokens, eq_idx + 1, "}")
                    bindings.extend(_parse_http_rule(tokens, eq_idx + 2, b_end))
                    i = b_end + 1
                    continue
                if (
                    tokens[eq_idx][1] == "."
                    and eq_idx + 3 < end
                    and tokens[eq_idx + 1][0] == "IDENT"
                    and tokens[eq_idx + 1][1] in _HTTP_VERB_FIELDS
                    and tokens[eq_idx + 2][1] == "="
                    and tokens[eq_idx + 3][0] == "STR"
                ):
                    bindings.append(
                        HttpBinding(
                            method=tokens[eq_idx + 1][1].upper(),
                            path=tokens[eq_idx + 3][1],
                            line=tokens[eq_idx + 1][2],
                        )
                    )
                    i = eq_idx + 4
                    continue
        i += 1
    return bindings


def parse_proto_text(text: str) -> ProtoFile:
    """Parse ``package``, ``service``, ``rpc``, and ``google.api.http`` options."""
    tokens = _tokenize_proto(text)
    package = ""
    services: list[ProtoService] = []
    i = 0
    n = len(tokens)
    while i < n:
        kind, val, line = tokens[i]
        if kind == "IDENT" and val == "package":
            j = i + 1
            parts: list[str] = []
            while j < n and tokens[j][1] != ";":
                parts.append(tokens[j][1])
                j += 1
            package = "".join(parts)
            i = j + 1
        elif kind == "IDENT" and val == "service" and i + 1 < n and tokens[i + 1][0] == "IDENT":
            svc_name = tokens[i + 1][1]
            j = i + 2
            while j < n and tokens[j][1] != "{":
                j += 1
            if j >= n:
                break
            s_end = _find_matching(tokens, j, "}")
            rpcs: list[ProtoRpc] = []
            k = j + 1
            while k < s_end:
                if tokens[k][0] == "IDENT" and tokens[k][1] == "rpc" and k + 1 < s_end:
                    rpc_name = tokens[k + 1][1]
                    rpc_line = tokens[k][2]
                    m = k + 2
                    while m < s_end and tokens[m][1] not in {"{", ";"}:
                        m += 1
                    if m < s_end and tokens[m][1] == "{":
                        r_end = _find_matching(tokens, m, "}")
                        http_b = _parse_rpc_options(tokens, m + 1, r_end)
                        rpcs.append(
                            ProtoRpc(name=rpc_name, http_bindings=tuple(http_b), line=rpc_line)
                        )
                        k = r_end + 1
                    else:
                        rpcs.append(ProtoRpc(name=rpc_name, http_bindings=(), line=rpc_line))
                        k = m + 1
                else:
                    k += 1
            services.append(ProtoService(name=svc_name, rpcs=tuple(rpcs), line=line))
            i = s_end + 1
        elif tokens[i][1] == "{":
            i = _find_matching(tokens, i, "}") + 1
        else:
            i += 1
    return ProtoFile(package=package, services=tuple(services))


def discover_proto_files(repo_root: Path) -> list[tuple[str, ProtoFile]]:
    """Discover and parse ``.proto`` files containing ``google.api.http`` under ``repo_root``."""
    results: list[tuple[str, ProtoFile]] = []
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORE_DIRS and not d.startswith("."))
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix.lower() != ".proto":
                continue
            rel = fpath.relative_to(repo_root).as_posix()
            if is_test_path(rel) or is_vendor_path(rel):
                continue
            try:
                if fpath.stat().st_size > _MAX_PROTO_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "google.api.http" not in text:
                continue
            parsed = parse_proto_text(text)
            if any(r.http_bindings for s in parsed.services for r in s.rpcs):
                results.append((rel, parsed))
    return results


def _is_generated_or_excluded_file(fp: str) -> bool:
    return (
        fp.endswith(_GENERATED_SUFFIXES)
        or ".generated." in fp
        or is_test_path(fp)
        or is_vendor_path(fp)
    )


def _is_excluded_symbol(owner_or_name: str) -> bool:
    return owner_or_name.startswith("Unimplemented") or owner_or_name.endswith(
        ("Client", "ClientImpl", "Stub", "ImplBase")
    )


def _detect_wired_services(
    repo_root: Path, conn: sqlite3.Connection, service_names: set[str]
) -> set[str]:
    """Identify which protobuf service names have non-test server wiring in the repo."""
    if not service_names:
        return set()
    wired: set[str] = set()
    svc_alt = "|".join(re.escape(s) for s in sorted(service_names))
    wire_re = re.compile(
        rf"\b(?:Register({svc_alt})(?:Handler(?:FromEndpoint|Server|Client)?|Server)"
        rf"|New({svc_alt})Handler"
        rf"|add_({svc_alt})Servicer_to_server"
        rf"|({svc_alt})(?:ImplBase|Servicer|Server))\b"
    )

    for src, tgt, fp in conn.execute(
        "SELECT source_fqname, target_fqname, file_path FROM symbol_relations "
        "WHERE kind IN ('implements', 'extends', 'inherits')"
    ):
        if _is_generated_or_excluded_file(str(fp)):
            continue
        src_name = str(src).split("<", 1)[0].rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        if _is_excluded_symbol(src_name):
            continue
        base = str(tgt).split("<", 1)[0].rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        for svc in service_names:
            if base in {
                f"{svc}Server",
                f"Unimplemented{svc}Server",
                f"{svc}Handler",
                f"{svc}ImplBase",
                f"{svc}Servicer",
            }:
                wired.add(svc)

    for (fp,) in conn.execute("SELECT path FROM files"):
        rel = str(fp)
        if _is_generated_or_excluded_file(rel) or Path(rel).suffix.lower() not in _CODE_EXTS:
            continue
        try:
            text = (repo_root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in wire_re.finditer(text):
            for grp in m.groups():
                if grp:
                    wired.add(grp)
        if wired == service_names:
            break
    return wired


def _build_callable_index(
    conn: sqlite3.Connection, resolver: _UnitScopeResolver
) -> tuple[dict[str, list[dict[str, Any]]], set[tuple[str, str, str]]]:
    by_name: dict[str, list[dict[str, Any]]] = {}
    for row in conn.execute(
        "SELECT fqname, name, kind, file_path FROM symbols "
        "WHERE kind IN ('function', 'method') ORDER BY file_path, start_line, fqname"
    ):
        fp = str(row["file_path"])
        if _is_generated_or_excluded_file(fp):
            continue
        fq = str(row["fqname"])
        parent_fq = (
            fq.rsplit("::", 1)[0] if "::" in fq else (fq.rsplit(".", 1)[0] if "." in fq else "")
        )
        parent_name = parent_fq.rsplit("::", 1)[-1].rsplit(".", 1)[-1] if parent_fq else ""
        if _is_excluded_symbol(parent_name or str(row["name"])):
            continue
        rec = dict(row)
        rec["unit_id"] = resolver.unit_for_file(fp)
        by_name.setdefault(str(row["name"]).lower(), []).append(rec)

    plugin_routes = {
        (
            resolver.unit_for_file(str(fp)),
            str(m or "ANY").strip().upper() or "ANY",
            canonical_route_path(str(rt)),
        )
        for m, rt, fp in conn.execute(
            "SELECT method, route_or_trigger, file_path FROM entrypoints WHERE kind = 'http'"
        )
        if not _is_generated_or_excluded_file(str(fp))
    }
    return by_name, plugin_routes


def _link_rpc_handler(
    rpc_name: str,
    by_name: dict[str, list[dict[str, Any]]],
    proto_units: set[str],
    allow_cross: bool,
) -> str | None:
    cands = by_name.get(rpc_name.lower(), [])
    if not cands:
        return None
    in_unit = [c for c in cands if c["unit_id"] in proto_units]
    scoped = in_unit if in_unit else (cands if allow_cross else [])
    fqs = {str(c["fqname"]) for c in scoped}
    return next(iter(fqs)) if len(fqs) == 1 else None


class ProtoRouteSource:
    """Extract HTTP entrypoints from ``.proto`` ``google.api.http`` annotations."""

    def extract_routes(
        self, repo_root: Path, conn: sqlite3.Connection, units: list[IndexUnit]
    ) -> list[dict[str, Any]]:
        protos = discover_proto_files(repo_root)
        if not protos:
            return []

        all_svcs = {
            svc.name
            for _, pf in protos
            for svc in pf.services
            if any(r.http_bindings for r in svc.rpcs)
        }
        if not all_svcs:
            return []

        resolver = _UnitScopeResolver(repo_root, conn, units)
        by_name, existing_routes = _build_callable_index(conn, resolver)
        wired_svcs = _detect_wired_services(repo_root, conn, all_svcs)
        results: list[dict[str, Any]] = []

        for rel_path, pf in protos:
            proto_units, is_root = resolver.units_for_path(rel_path)
            allow_cross = (not proto_units) or is_root

            for svc in pf.services:
                svc_routes: list[dict[str, Any]] = []
                corroborated = svc.name in wired_svcs

                for rpc in svc.rpcs:
                    if not rpc.http_bindings:
                        continue
                    sym_fq = _link_rpc_handler(rpc.name, by_name, proto_units, allow_cross)
                    if sym_fq is not None:
                        corroborated = True
                    for b in rpc.http_bindings:
                        norm_path = normalize_aip_path(b.path)
                        if any(
                            (u, b.method, canonical_route_path(norm_path)) in existing_routes
                            for u in proto_units
                        ):
                            corroborated = True
                        svc_routes.append(
                            {
                                "kind": "http",
                                "name": f"{svc.name}.{rpc.name}",
                                "method": b.method,
                                "route_or_trigger": norm_path,
                                "file_path": rel_path,
                                "line": b.line,
                                "col": 0,
                                "block_end_line": None,
                                "symbol_fqname": sym_fq,
                                "auth_symbols_json": "[]",
                                "confidence": "exact" if sym_fq is not None else "heuristic",
                                "rule_id": "route_source:proto",
                            }
                        )

                if not corroborated:
                    logger.info(
                        "spec_proto: skipped %s service %s (no_verified_server_wiring)",
                        rel_path,
                        svc.name,
                    )
                    continue
                results.extend(svc_routes)
        return results
