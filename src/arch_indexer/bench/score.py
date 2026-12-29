"""Blind-key scorer and mechanical adjudication for arch-indexer benchmarks.

General scoring conventions (never repo-specific):
- Route method ``ANY`` (or ``*`` / ``ALL``) matches any HTTP method on the same
  normalized path (1-to-1 greedy match), supporting wildcard mounts/gateways.
- Parameter placeholders (``{id}``, ``:id``, ``<id>``, ``[id]``, ``[...slug]``)
  normalize to ``*``; trailing ``/`` is stripped (except ``/``). Mount prefixes
  are NEVER stripped.
- Items whose ``note`` contains ``"default false"`` (case-insensitive) or whose
  ``file`` is under ``examples/`` / ``example/`` are filtered out of scope.
- ``build_script`` entrypoints (e.g. Cargo ``build.rs``) are excluded from
  runtime entrypoint scoring.
- Connect RPC and REST routes are retained as distinct ``(method, path)`` pairs;
  exact ``(method, normalized_path)`` duplicates in a key are deduplicated.
- Author sink/store canonicals (``azure_blob``, ``spring-data-jpa``, ``gemini``,
  ``email``, ``cache``, ``vector_store``) map to scorer canonicals.
- ``not_dead_module`` targets (``mod:<dotted.path>``) normalize ``.`` and ``/``
  separators when matching emitted ``dead_modules``.
- Local OS primitives (``env``, ``filesystem``, ``stdout``, ``subprocess``,
  ``libc:*``, ...; see ``LOCAL_OS_PRIMITIVES``) are never external sinks: on
  both key and emitted sides they are scored as ``local_os_primitives``.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import statistics
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from arch_indexer.checks.ai_audit import _MUTATING_METHODS
from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    combine_auth_statuses,
    resolve_route_auth_status,
    split_http_methods,
)
from arch_indexer.core.bundle import build_flows
from arch_indexer.core.entrypoints import list_entrypoints

VALID_AUTH_LEVELS: frozenset[str] = frozenset({"required", "optional", "conditional", "none"})
KEY_SCHEMA_VERSIONS: frozenset[str] = frozenset({"2.1", "2.2"})
LOCAL_OS_PRIMITIVES: frozenset[str] = frozenset(
    {
        "env",
        "filesystem",
        "go_plugin",
        "mmap",
        "stdin",
        "stdout",
        "stderr",
        "subprocess",
        "unix_socket",
    }
)


def is_local_os_primitive(canonical: str | None) -> bool:
    """Return True when ``canonical`` is a local OS primitive rather than a network/cloud sink."""
    c = (canonical or "").strip().lower()
    c = c[4:] if c.startswith("ext:") else c
    c = c[:-2] if c.endswith(":*") else c
    return c in LOCAL_OS_PRIMITIVES or c.startswith("libc:")


def validate_key_schema(key_data: Mapping[str, Any], *, require_v22: bool = True) -> list[str]:
    """Validate a blind key dict against schema v2.1 / v2.2; return list of error strings."""
    errors: list[str] = []
    ver = str(key_data.get("schema_version") or "").strip()
    is_v22 = ver == "2.2" or require_v22
    if (require_v22 and ver != "2.2") or (not require_v22 and ver not in KEY_SCHEMA_VERSIONS):
        errors.append(f"invalid schema_version {ver!r}")

    ex = key_data.get("exhaustive")
    if not isinstance(ex, Mapping):
        errors.append("exhaustive must be a mapping")
    else:
        for flag in ("data_stores", "external_sinks"):
            if not isinstance(ex.get(flag), bool):
                errors.append(f"exhaustive.{flag} must be a boolean")
            elif is_v22 and ex.get(flag) is not True:
                errors.append(f"exhaustive.{flag} must be true in schema v2.2")
        for flag in ("http_routes", "entrypoints"):
            if flag in ex and not isinstance(ex[flag], bool):
                errors.append(f"exhaustive.{flag} must be a boolean")

    def _chk_list(name: str, req: bool) -> list[Any]:
        val = key_data.get(name)
        if val is None:
            if req:
                errors.append(f"{name} must be a list in schema v2.2")
            return []
        if not isinstance(val, list):
            errors.append(f"{name} must be a list")
            return []
        return val

    for sec, req in (
        ("data_stores", is_v22),
        ("external_sinks", is_v22),
        ("local_os_primitives", False),
    ):
        for i, it in enumerate(_chk_list(sec, req)):
            if not isinstance(it, Mapping):
                errors.append(f"{sec}[{i}] must be an object")
                continue
            canon = str(it.get("canonical") or "").strip()
            if not canon or not str(it.get("file") or "").strip():
                errors.append(f"{sec}[{i}] requires canonical and file")
            if is_v22 and sec == "external_sinks" and canon and is_local_os_primitive(canon):
                errors.append(f"external_sinks[{i}] {canon!r} is a local OS primitive")
            if sec == "local_os_primitives" and canon and not is_local_os_primitive(canon):
                errors.append(f"local_os_primitives[{i}] {canon!r} is not a local OS primitive")

    for i, it in enumerate(_chk_list("fe_be_links", is_v22)):
        if not isinstance(it, Mapping) or not (
            (it.get("fe_file") or it.get("source_file") or it.get("file"))
            and (it.get("be_path") or it.get("path") or it.get("route"))
        ):
            errors.append(f"fe_be_links[{i}] requires fe_file and be_path")

    for i, it in enumerate(_chk_list("visual_flows", is_v22)):
        if not isinstance(it, Mapping):
            errors.append(f"visual_flows[{i}] must be an object")
            continue
        ent = it.get("entry")
        has_ent = (isinstance(ent, str) and bool(ent.strip())) or (
            isinstance(ent, Mapping)
            and any(ent.get(k) for k in ("id", "entry_id", "path", "symbol", "file"))
        )
        if not str(it.get("id") or "").strip() or (not has_ent and not it.get("entry_id")):
            errors.append(f"visual_flows[{i}] requires id and entry")
        if not it.get("ends_at") and not (isinstance(it.get("steps"), list) and it["steps"]):
            errors.append(f"visual_flows[{i}] requires ends_at or non-empty steps")

    for i, it in enumerate(_chk_list("http_routes", False)):
        if isinstance(it, Mapping) and "auth_level" in it and it["auth_level"] is not None:
            level = it["auth_level"]
            if not isinstance(level, str) or level not in VALID_AUTH_LEVELS:
                errors.append(f"http_routes[{i}] has invalid auth_level {level!r}")

    return errors


_CANONICAL_ALIASES: dict[str, frozenset[str]] = {
    "azure_blob": frozenset({"azure-blob", "azure_blob"}),
    "spring-data-jpa": frozenset({"jpa", "spring-data-jpa"}),
    "gemini": frozenset({"google-genai", "gemini"}),
    "email": frozenset({"smtp", "sendgrid", "mailgun", "ses", "resend", "email"}),
    "cache": frozenset({"redis", "memcached", "cache"}),
    "vector_store": frozenset(
        {"faiss", "chroma", "qdrant", "pinecone", "weaviate", "lancedb", "pgvector", "vector_store"}
    ),
    "sql": frozenset(
        {
            "sql",
            "sqlalchemy",
            "django-orm",
            "gorm",
            "jpa",
            "jdbc",
            "knex",
            "typeorm",
            "prisma",
            "mybatis",
            "sqlx",
            "diesel",
            "efcore",
            "dapper",
            "sea_orm",
            "seaorm",
        }
    ),
    "redbean-node": frozenset({"redbean", "redbean-node"}),
    "seaorm": frozenset({"sea_orm", "seaorm"}),
}


def verify_key_sha256(key_path: Path, expected_sha256: str) -> dict[str, Any]:
    """Verify SHA-256 of ``key_path`` against ``expected_sha256`` and return parsed JSON."""
    if not expected_sha256:
        raise ValueError(f"Missing expected key_sha256 for {key_path}")
    raw = key_path.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256.strip().lower():
        raise ValueError(f"key_sha256 mismatch for {key_path}: {expected_sha256} != {actual}")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Key file {key_path} must contain a JSON object")
    return data


def normalize_route_path(path: str) -> str:
    """Normalize an HTTP route path without ever stripping mount prefixes."""
    cleaned = (path or "").strip().split("?", 1)[0].split("#", 1)[0]
    if not cleaned:
        return "/"
    parts = [
        "*"
        if (
            (seg[0] == "{" and seg[-1] == "}")
            or (seg[0] == "<" and seg[-1] == ">")
            or (seg[0] == "[" and seg[-1] == "]")
            or seg.startswith(":")
        )
        else seg
        for seg in cleaned.split("/")
        if seg
    ]
    return "/" + "/".join(parts) if parts else "/"


def _norm_method(method: str | None) -> str:
    m = (method or "ANY").strip().upper()
    return "ANY" if m in {"*", "ALL", "ANY", ""} else m


_EP_DISAMBIG_RE = re.compile(r"@[^@]+:\d+(?:#\d+)?$")


def _strip_ep_disambig(node_id: str) -> str:
    return _EP_DISAMBIG_RE.sub("", node_id) if node_id.startswith("ep:") else node_id


def _parse_ep_id(node_id: str) -> tuple[str, str] | None:
    if not node_id.startswith("ep:"):
        return None
    parts = _strip_ep_disambig(node_id).split(":", 2)
    if len(parts) != 3:
        return None
    return parts[1], parts[2]


def _norm_sym(sym: str | None) -> str:
    if not sym:
        return ""
    s = sym.strip()
    if s.startswith("sym:"):
        s = s[4:]
    elif (ep := _parse_ep_id(s)) is not None:
        s = ep[1]
    s = s.replace("(*)", "").replace("()", "")
    return s.replace("::", ".").replace("/", ".").strip(".").lower()


_CALL_WRAPPED = re.compile(r"^([\w.]*\w)\(([^()]*)\)$")
_GO_FUNC_SUFFIX_RE = re.compile(r"\.func\d*$")
_SYNTHETIC_HANDLER_RE = re.compile(r"(?:#l(\d+)(?:$|[^\d])|^<block>:[^:]+:(\d+):)", re.I)
_ANON_KEY_HANDLER_RE = re.compile(
    r"(?:^|\.)anonymous(?:@([^:]+):(\d+))?$|<anonymous>|<inline>|<closure>|<lambda>",
    re.I,
)
_DIR_INDEX_SEGMENTS = frozenset({"index", "__init__", "mod"})


def _strip_dir_index_segments(sym: str) -> str:
    # Drop non-leaf directory-index segments (`a.index.b` -> `a.b`) so key symbols written
    # against an index module match the indexer's canonical module name. The leaf and any
    # symbol whose parent would become empty (e.g. `index.b`) are kept unchanged.
    parts = sym.split(".")
    if len(parts) < 3:
        return sym
    parent = [p for p in parts[:-1] if p not in _DIR_INDEX_SEGMENTS]
    return ".".join([*parent, parts[-1]]) if parent else sym


def _segments_match(ks: str, es: str) -> bool:
    e_leaf = es.rsplit(".", 1)[-1]
    if "." not in ks or ks == "main.main":
        return e_leaf == ks.rsplit(".", 1)[-1]
    if es == ks or es.endswith("." + ks) or ("." in es and ks.endswith("." + es)):
        return True
    ks_s, es_s = _strip_dir_index_segments(ks), _strip_dir_index_segments(es)
    if ks_s == ks and es_s == es:
        return False
    return es_s == ks_s or es_s.endswith("." + ks_s) or ("." in es_s and ks_s.endswith("." + es_s))


def _symbols_match(k_sym: str | None, e_sym: str | None) -> bool:
    ks, es = _norm_sym(k_sym), _norm_sym(e_sym)
    if not ks or not es:
        return True
    if _segments_match(ks, es):
        return True
    if _GO_FUNC_SUFFIX_RE.search(ks):
        stripped = _GO_FUNC_SUFFIX_RE.sub("", ks)
        if "." in stripped and _segments_match(stripped, es):
            return True
    call = _CALL_WRAPPED.match(ks)
    return bool(call) and any(
        _segments_match(c, es) for c in (call.group(2).strip("."), call.group(1)) if c
    )


def _norm_file(path: str | None) -> str:
    return (path or "").replace("\\", "/").lstrip("./").lower()


def _files_match(kf: str | None, ef: str | None) -> bool:
    kn, en = _norm_file(kf), _norm_file(ef)
    if not kn or not en:
        return False
    return kn == en or en.endswith("/" + kn) or kn.endswith("/" + en)


def _synthetic_handler_match(kr: dict[str, Any], er: dict[str, Any]) -> bool:
    """Match synthetic handlers by file and line.

    Covers any symbol carrying a ``#L<n>`` line suffix (e.g. ``<module>#L<n>``,
    ``<async IIFE>#L<n>``, ``Type.Method#L<n>``, ``mod#L<n>@scope``) and
    ``<block>:<file>:<line>:...`` spans.
    """
    e_sym = str(er.get("_s") or "")
    m_syn = _SYNTHETIC_HANDLER_RE.search(_norm_sym(e_sym))
    if m_syn is None:
        return False
    emitted_line = int(m_syn.group(1) or m_syn.group(2))
    e_file = er.get("file_path") or er.get("file")
    if not e_file and e_sym.startswith("<block>:"):
        parts = e_sym.split(":", 2)
        if len(parts) >= 2:
            e_file = parts[1]
    k_sym = str(kr.get("handler_symbol") or "").strip()
    m_anon = _ANON_KEY_HANDLER_RE.search(k_sym)
    if m_anon is not None:
        if m_anon.group(1) and m_anon.group(2):
            return (
                _files_match(m_anon.group(1), e_file)
                and abs(int(m_anon.group(2)) - emitted_line) <= 1
            )
        key_file = kr.get("file")
        key_line = kr.get("line")
        if key_file and not _files_match(key_file, e_file):
            return False
        if key_line is not None and abs(int(key_line) - emitted_line) > 1:
            return False
        return bool(key_file or key_line is not None)
    key_file = kr.get("file")
    key_line = kr.get("line")
    if not key_file or key_line is None:
        return False
    return _files_match(key_file, e_file) and abs(int(key_line) - emitted_line) <= 8


def _is_example_path(path: str | None) -> bool:
    fp = _norm_file(path)
    return fp.startswith(("examples/", "example/")) or "/examples/" in fp or "/example/" in fp


def _in_scope(item: dict[str, Any]) -> bool:
    note = item.get("note")
    if isinstance(note, str) and "default false" in note.lower():
        return False
    return not _is_example_path(item.get("file"))


def _norm_mod(target: str | None) -> str:
    s = (target or "").strip().lower()
    return (s[4:] if s.startswith("mod:") else s).replace("\\", "/").replace("/", ".").strip(".")


def _canonical_candidates(canonical: str) -> frozenset[str]:
    c = (canonical or "").strip().lower()
    if c.endswith(":*"):
        c = c[:-2]
    if c in _CANONICAL_ALIASES:
        return _CANONICAL_ALIASES[c]
    if c.startswith("ext:host:"):
        host = c[9:]
        return frozenset({c, f"ext:{host}", host})
    if c.startswith("ext:"):
        host = c[4:]
        return frozenset({c, f"ext:host:{host}", host})
    if c.startswith("svc:"):
        return frozenset({c, "http", "ext:http"})
    return frozenset({c, c.replace("_", "-")})


def _pr(tp: int, fp: int, fn: int, *, with_precision: bool = True) -> dict[str, Any]:
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    prec = (
        (round(tp / (tp + fp), 4) if tp + fp > 0 else (1.0 if tp + fn == 0 else 0.0))
        if with_precision
        else None
    )
    return {"tp": tp, "fp": fp, "fn": fn, "recall": recall, "precision": prec}


def _load_emitted(db_path: Path | None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if db_path is None or not db_path.exists():
        return [], []
    with sqlite3.connect(str(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        has_ep = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entrypoints'"
        ).fetchone()
        rows = list_entrypoints(conn) if has_ep else []
    http = [r for r in rows if str(r.get("kind") or "").strip().lower() == "http"]
    other = [
        r for r in rows if str(r.get("kind") or "").strip().lower() not in {"http", "api_call"}
    ]
    return http, other


def _handler_matches(kr: dict[str, Any], er: dict[str, Any]) -> bool:
    return _symbols_match(kr.get("handler_symbol"), er["_s"]) or _synthetic_handler_match(kr, er)


def _normalize_key_routes(
    key_routes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    out_of_scope: list[dict[str, Any]] = []
    duplicate_count = 0
    for r in key_routes:
        pair = (_norm_method(r.get("method")), normalize_route_path(str(r.get("path") or "")))
        norm = {**r, "_m": pair[0], "_p": pair[1]}
        if not _in_scope(r):
            out_of_scope.append(norm)
        elif pair not in seen:
            seen.add(pair)
            deduped.append(norm)
        else:
            duplicate_count += 1
    stats = {
        "total": len(key_routes),
        "out_of_scope": len(out_of_scope),
        "duplicates": duplicate_count,
        "in_scope": len(deduped),
    }
    return deduped, out_of_scope, stats


def _normalize_emitted_routes(emitted_routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for e in emitted_routes:
        path = normalize_route_path(str(e.get("route_or_trigger") or e.get("path") or ""))
        handler = str(e.get("symbol_fqname") or e.get("handler_symbol") or "")
        for method in split_http_methods(e.get("method")):
            normalized.append(
                {
                    **e,
                    "_m": method,
                    "_p": path,
                    "_s": handler,
                }
            )
    return normalized


def _method_path_matches(
    kr: Mapping[str, Any], er: Mapping[str, Any], *, exact: bool = False
) -> bool:
    if kr["_p"] != er["_p"]:
        return False
    if exact:
        return kr["_m"] == er["_m"]
    return "ANY" in {kr["_m"], er["_m"]} or kr["_m"] == er["_m"]


def _resolve_auth_level(route: Mapping[str, Any]) -> str | None:
    if "auth_level" in route and route["auth_level"] is not None:
        raw = route["auth_level"]
        if not isinstance(raw, str) or raw not in VALID_AUTH_LEVELS:
            raise ValueError(
                f"Invalid auth_level {raw!r}; expected one of {sorted(VALID_AUTH_LEVELS)}"
            )
        return raw
    if "auth_expected" in route and route["auth_expected"] is not None:
        ae = route["auth_expected"]
        if not isinstance(ae, bool):
            raise ValueError(f"Invalid auth_expected {ae!r}; expected boolean")
        return "required" if ae else "none"
    return None


def _match_http_routes(
    key_routes: list[dict[str, Any]],
    emitted_routes: list[dict[str, Any]],
    *,
    method_path_only: bool = False,
) -> tuple[dict[str, Any], int, int]:
    deduped, out_of_scope, _ = _normalize_key_routes(key_routes)
    emitted = _normalize_emitted_routes(emitted_routes)

    def _route_match(
        kr: dict[str, Any], er: dict[str, Any], exact: bool, require_handler: bool
    ) -> bool:
        return _method_path_matches(kr, er, exact=exact) and (
            not require_handler or _handler_matches(kr, er)
        )

    mk: set[int] = set()
    me: set[int] = set()
    matched_pairs: list[tuple[int, int]] = []
    passes = (
        ((True, True), (True, False), (False, True), (False, False))
        if method_path_only
        else ((True, True), (False, True))
    )
    for exact, require_handler in passes:
        for ki, kr in enumerate(deduped):
            if ki in mk:
                continue
            for ei, er in enumerate(emitted):
                if ei not in me and _route_match(kr, er, exact, require_handler):
                    mk.add(ki)
                    me.add(ei)
                    matched_pairs.append((ki, ei))
                    break
    neutral = {
        ei
        for ei, er in enumerate(emitted)
        if ei not in me
        and (
            _is_example_path(er.get("file_path") or er.get("file"))
            or any(_route_match(kr, er, False, not method_path_only) for kr in out_of_scope)
        )
    }
    handler_matched = sum(
        1 for ki, ei in matched_pairs if _handler_matches(deduped[ki], emitted[ei])
    )
    pr = _pr(len(mk), len(emitted) - len(me) - len(neutral), len(deduped) - len(mk))
    return pr, handler_matched, len(matched_pairs)


def _score_http_routes(
    key_routes: list[dict[str, Any]],
    emitted_routes: list[dict[str, Any]],
    *,
    method_path_only: bool = False,
) -> dict[str, Any]:
    pr, _, _ = _match_http_routes(key_routes, emitted_routes, method_path_only=method_path_only)
    return pr


_ENTRYPOINT_KIND_ALIASES = {"management_command": "cli"}


def _score_entrypoints(
    key_eps: list[dict[str, Any]], emitted_eps: list[dict[str, Any]]
) -> dict[str, Any]:
    def _kind(ep: dict[str, Any]) -> str:
        kind = str(ep.get("kind") or "").strip().lower()
        return _ENTRYPOINT_KIND_ALIASES.get(kind, kind)

    def _ep_match(ke: dict[str, Any], ee: dict[str, Any]) -> bool:
        if _kind(ee) != _kind(ke):
            return False
        kfile, kline, ksym = _norm_file(ke.get("file")), int(ke.get("line") or 0), ke.get("symbol")
        esym = ee.get("symbol_fqname") or ee.get("symbol")
        sym_ok = bool(_norm_sym(ksym) and _norm_sym(esym) and _symbols_match(ksym, esym))
        efile, eline = (
            _norm_file(ee.get("file_path") or ee.get("file")),
            int(ee.get("line") or 0),
        )
        return sym_ok or bool(kfile and efile == kfile and kline > 0 and abs(kline - eline) <= 8)

    runtime = [e for e in key_eps if str(e.get("kind") or "").strip().lower() != "build_script"]
    filtered = [e for e in runtime if _in_scope(e)]
    out_of_scope = [e for e in runtime if not _in_scope(e)]
    me: set[int] = set()
    for ke in filtered:
        for ei, ee in enumerate(emitted_eps):
            if ei not in me and _ep_match(ke, ee):
                me.add(ei)
                break
    neutral = {
        ei
        for ei, ee in enumerate(emitted_eps)
        if ei not in me
        and (
            _is_example_path(ee.get("file_path") or ee.get("file"))
            or any(_ep_match(ke, ee) for ke in out_of_scope)
        )
    }
    return _pr(len(me), len(emitted_eps) - len(me) - len(neutral), len(filtered) - len(me))


def _extract_boundaries(
    graph: dict[str, Any], prefix: str, graph_keys: tuple[str, ...]
) -> list[tuple[str, str, str]]:
    f2m = {
        _norm_file(f.get("path")): _norm_mod(f.get("module_id"))
        for f in graph.get("files", ())
        if isinstance(f, dict)
    }
    nmap = {
        str(n["id"]): (_norm_mod(n.get("module_id")), _norm_file(n.get("file")))
        for n in graph.get("nodes", ())
        if isinstance(n, dict) and n.get("id")
    }
    out: list[tuple[str, str, str]] = []
    for edge in graph.get("edges", ()):
        if not isinstance(edge, dict):
            continue
        tgt = str(edge.get("target") or "").lower()
        if tgt.startswith(prefix):
            canon = tgt[len(prefix) :] if not tgt.startswith("ext:host:") else tgt
        elif (
            prefix == "ext:"
            and tgt.startswith("svc:")
            and str(edge.get("kind") or "").lower() == "http_request"
            and not str(edge.get("source") or "").lower().startswith("file:")
        ):
            canon = "http"
        else:
            continue
        nmod, nfile = nmap.get(str(edge.get("source") or ""), ("", ""))
        fp = _norm_file(edge.get("file")) or nfile
        out.append((canon, fp, f2m.get(fp, "") or nmod))
    located = {(c, f) for c, f, _ in out}
    for gk in graph_keys:
        for rec in graph.get(gk, ()):
            if not isinstance(rec, dict):
                continue
            canon = str(rec.get("canonical") or rec.get("id") or "").lower()
            if prefix == "ext:" and canon.startswith("svc:"):
                canon = "http"
            elif canon.startswith(prefix) and not canon.startswith("ext:host:"):
                canon = canon[len(prefix) :]
            for ev in rec.get("evidence") or ():
                path, _, line = str(ev).rpartition(":")
                fp = _norm_file(path if path and line.isdigit() else str(ev))
                if fp and (canon, fp) not in located:
                    out.append((canon, fp, f2m.get(fp, "")))
    return out


def _extract_leaves_system_stores(graph: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Extract ``data_stores`` entries that also carry ``leaves_system=True``."""
    f2m = {
        _norm_file(f.get("path")): _norm_mod(f.get("module_id"))
        for f in graph.get("files", ())
        if isinstance(f, dict)
    }
    out: list[tuple[str, str, str]] = []
    for rec in graph.get("data_stores", ()):
        if not isinstance(rec, dict) or rec.get("leaves_system") is not True:
            continue
        canon = str(rec.get("canonical") or rec.get("id") or "").lower()
        if canon.startswith("ds:"):
            canon = canon[3:]
        for ev in rec.get("evidence") or ():
            path, _, line = str(ev).rpartition(":")
            fp = _norm_file(path if path and line.isdigit() else str(ev))
            if fp:
                out.append((canon, fp, f2m.get(fp, "")))
    return out


def _score_boundaries(
    key_items: list[dict[str, Any]],
    emitted: list[tuple[str, str, str]],
    *,
    f2m: dict[str, str],
    exhaustive: bool,
    dual_emitted: list[tuple[str, str, str]] = (),
    dual_ignore_fp_items: list[dict[str, Any]] = (),
) -> dict[str, Any]:
    filtered = [i for i in key_items if _in_scope(i)]
    out_of_scope = [i for i in key_items if not _in_scope(i)]
    distinct = set(emitted) | set(dual_emitted)
    dual_only = set(dual_emitted) - set(emitted)

    def _matches(i: dict[str, Any], ec: str, ef: str, em: str) -> bool:
        kf = _norm_file(i.get("file"))
        km = f2m.get(kf, "")
        return ec in _canonical_candidates(str(i.get("canonical") or "")) and (
            (bool(kf) and ef == kf) or (bool(km) and em == km)
        )

    tp = sum(1 for i in filtered if any(_matches(i, *e) for e in distinct))
    fp = (
        sum(
            1
            for e in distinct
            if (e[1] or e[2])
            and not _is_example_path(e[1])
            and not any(_matches(i, *e) for i in (*filtered, *out_of_scope))
            and not (e in dual_only and any(_matches(i, *e) for i in dual_ignore_fp_items))
        )
        if exhaustive
        else 0
    )
    res = _pr(tp, fp, len(filtered) - tp, with_precision=exhaustive)
    if exhaustive:
        res["fp_rate"] = round(fp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    return res


def _score_audit(
    key_data: dict[str, Any], audit: dict[str, Any] | None
) -> tuple[dict[str, Any], int]:
    if not audit:
        return _pr(0, 0, 0, with_precision=False), 0
    adj: dict[tuple[str, str], str] = {}
    for e in key_data.get("adjudicated", ()):
        if isinstance(e, dict):
            fc, rk = str(e.get("finding_class") or "").strip(), str(e.get("key") or "").strip()
            if fc == "dead_modules":
                rk = _norm_mod(rk)
            elif (
                fc in {"unprotected_mutating_routes", "dead_fe_routes", "unwired_handlers"}
                and len(rk.split(None, 1)) == 2
            ):
                m, p = rk.split(None, 1)
                rk = f"{_norm_method(m)} {normalize_route_path(p)}"
            adj[(fc, rk)] = str(e.get("verdict") or "").strip().upper()

    ai = audit.get("ai_audit") if isinstance(audit.get("ai_audit"), dict) else {}
    emitted = [
        (fc, f"{_norm_method(i.get('method'))} {normalize_route_path(str(i.get('route') or ''))}")
        for fc in ("unprotected_mutating_routes", "dead_fe_routes", "unwired_handlers")
        for i in ai.get(fc, ())
        if isinstance(i, dict)
    ]
    emitted += [
        ("potential_secrets", f"{_norm_file(i.get('file'))}:{i.get('line', 0)}")
        for i in ai.get("potential_secrets", ())
        if isinstance(i, dict)
    ]
    emitted += [
        ("dead_modules", _norm_mod(i.get("module_id")))
        for i in audit.get("dead_modules", ())
        if isinstance(i, dict)
    ]
    emitted += [
        ("orphan_entrypoints", str(i.get("node_id") or ""))
        for i in audit.get("orphan_entrypoints", ())
        if isinstance(i, dict)
    ]

    tp = sum(1 for k in emitted if adj.get(k) == "TP")
    fp = sum(1 for k in emitted if adj.get(k) == "FP")
    unadj = len(emitted) - tp - fp
    m = (
        _pr(tp, fp, 0)
        if (tp + fp > 0 or (unadj == 0 and not emitted))
        else {"tp": 0, "fp": 0, "fn": 0, "recall": None, "precision": None}
    )
    m["unadjudicated_count"] = unadj
    return m, unadj


def _score_login(
    key_routes: list[dict[str, Any]],
    emitted_routes: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Score login detection by matching each distinct key route against all emitted rows."""
    for r in key_routes:
        _resolve_auth_level(r)
    deduped, _, label_stats = _normalize_key_routes(key_routes)
    emitted = _normalize_emitted_routes(emitted_routes)

    tp = fp = fn = 0
    required_count = public_count = optional_count = conditional_count = 0
    missed_shown_public = missed_not_determined = missed_route_not_found = (
        public_shown_protected
    ) = 0

    for kr in deduped:
        level = _resolve_auth_level(kr)
        if level is None:
            continue
        matching = [er for er in emitted if _method_path_matches(kr, er, exact=False)]
        route_found = len(matching) > 0
        statuses = [resolve_route_auth_status(er) for er in matching]
        shown_protected = AUTH_STATUS_PROTECTED in statuses

        if level == "required":
            required_count += 1
            if shown_protected:
                tp += 1
            else:
                fn += 1
                if not route_found:
                    missed_route_not_found += 1
                # A row without a stored status keeps its old meaning: shown without a login.
                elif (
                    any(er.get("auth_status") for er in matching)
                    and combine_auth_statuses(statuses) == AUTH_STATUS_NOT_DETERMINED
                ):
                    missed_not_determined += 1
                else:
                    missed_shown_public += 1
        elif level == "none":
            public_count += 1
            if shown_protected:
                fp += 1
                public_shown_protected += 1
        elif level == "optional":
            optional_count += 1
        elif level == "conditional":
            conditional_count += 1

    details = {
        "labels": label_stats,
        "counts": {
            "required": required_count,
            "public": public_count,
            "optional": optional_count,
            "conditional": conditional_count,
        },
        "missed_shown_public": missed_shown_public,
        "missed_not_determined": missed_not_determined,
        "missed_route_not_found": missed_route_not_found,
        "public_shown_protected": public_shown_protected,
    }
    return _pr(tp, fp, fn), details


def _check_neg_controls(
    controls: list[dict[str, Any]],
    audit: dict[str, Any] | None,
    *,
    emitted_routes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    empty_reasons = {
        "file_skipped": 0,
        "route_not_found": 0,
        "shown_protected": 0,
        "non_mutating": 0,
    }
    if not controls:
        return {
            "total": 0,
            "passed": 0,
            "allowlist_passed": 0,
            "not_tested": 0,
            "not_tested_reasons": empty_reasons,
            "not_tested_details": [],
            "failed": 0,
            "failures": [],
        }
    dead = {
        _norm_mod(m.get(k))
        for m in (audit or {}).get("dead_modules", ())
        if isinstance(m, dict)
        for k in ("module_id", "name", "path")
        if m.get(k)
    }
    unprot = {
        (_norm_method(r.get("method")), normalize_route_path(str(r.get("route") or "")))
        for r in ((audit or {}).get("ai_audit") or {}).get("unprotected_mutating_routes", ())
        if isinstance(r, dict)
    }
    norm_eroutes = _normalize_emitted_routes(emitted_routes) if emitted_routes is not None else None
    files_with_login: set[str] = (
        {
            fp
            for er in norm_eroutes
            if resolve_route_auth_status(er) == AUTH_STATUS_PROTECTED
            and (fp := _norm_file(er.get("file_path") or er.get("file")))
        }
        if norm_eroutes is not None
        else set()
    )

    passed = 0
    allowlist_passed = 0
    not_tested: list[dict[str, Any]] = []
    not_tested_reasons = dict(empty_reasons)
    fails: list[dict[str, Any]] = []
    for nc in controls:
        kind = str(nc.get("kind") or "")
        if kind == "not_dead_module":
            if _norm_mod(nc.get("target")) in dead:
                fails.append({"id": nc.get("id"), "kind": kind, "target": nc.get("target")})
            else:
                passed += 1
        elif kind == "not_unprotected_route":
            m0 = _norm_method(nc.get("method"))
            p0 = normalize_route_path(str(nc.get("path") or ""))
            if m0 not in _MUTATING_METHODS and m0 != "ANY":
                not_tested.append(
                    {
                        "id": nc.get("id"),
                        "kind": kind,
                        "method": m0,
                        "path": p0,
                        "reason": "non_mutating",
                    }
                )
                not_tested_reasons["non_mutating"] += 1
                continue
            if any("ANY" in {m, m0} or m == m0 for m, p in unprot if p == p0):
                fails.append({"id": nc.get("id"), "kind": kind, "path": p0})
                continue
            if norm_eroutes is None:
                passed += 1
                allowlist_passed += 1
                continue
            nc_key = {"_m": m0, "_p": p0}
            matching = [er for er in norm_eroutes if _method_path_matches(nc_key, er, exact=False)]
            mutating = [er for er in matching if er["_m"] in _MUTATING_METHODS]
            if not matching:
                reason = "route_not_found"
            elif not mutating:
                reason = "non_mutating"
            elif any(resolve_route_auth_status(er) == AUTH_STATUS_PROTECTED for er in mutating):
                reason = "shown_protected"
            elif not any(
                (fp := _norm_file(er.get("file_path") or er.get("file"))) and fp in files_with_login
                for er in mutating
            ):
                reason = "file_skipped"
            else:
                passed += 1
                allowlist_passed += 1
                continue
            not_tested.append(
                {"id": nc.get("id"), "kind": kind, "method": m0, "path": p0, "reason": reason}
            )
            not_tested_reasons[reason] += 1
        else:
            passed += 1
    return {
        "total": len(controls),
        "passed": passed,
        "allowlist_passed": allowlist_passed,
        "not_tested": len(not_tested),
        "not_tested_reasons": not_tested_reasons,
        "not_tested_details": not_tested,
        "failed": len(fails),
        "failures": fails,
    }


def _f1_score(recall: float | None, precision: float | None) -> float | None:
    if recall is None or precision is None:
        return None
    return (
        round(2.0 * precision * recall / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )


def _score_fe_be_links(
    key_links: list[dict[str, Any]], graph: Mapping[str, Any], *, with_precision: bool = True
) -> dict[str, Any]:
    nodes = {
        str(n["id"]): n for n in graph.get("nodes", ()) if isinstance(n, Mapping) and n.get("id")
    }
    emitted: list[dict[str, str]] = []
    seen_e: set[tuple[str, str, str]] = set()
    for edge in graph.get("edges", ()):
        if not isinstance(edge, Mapping) or edge.get("kind") != "http_request":
            continue
        tid = str(edge.get("target") or "")
        tn = nodes.get(tid, {})
        meta = tn.get("metadata") if isinstance(tn.get("metadata"), Mapping) else {}
        fe_file = _norm_file(
            str(edge.get("file") or nodes.get(str(edge.get("source") or ""), {}).get("file") or "")
        )
        m, r = str(meta.get("method") or "").strip(), str(meta.get("route") or "").strip()
        if (not m or not r) and (ep := _parse_ep_id(tid)) is not None:
            m, r = m or ep[0], r or ep[1]
        sig = (fe_file, _norm_method(m), normalize_route_path(r))
        if fe_file and r and sig not in seen_e:
            seen_e.add(sig)
            emitted.append({"file": sig[0], "m": sig[1], "p": sig[2]})

    deduped, seen_k, oos = [], set(), []
    for it in key_links:
        ff = _norm_file(str(it.get("fe_file") or it.get("source_file") or it.get("file") or ""))
        bp = normalize_route_path(str(it.get("be_path") or it.get("path") or it.get("route") or ""))
        mm = _norm_method(it.get("method"))
        norm = {"file": ff, "m": mm, "p": bp}
        if not _in_scope({"file": ff, "note": it.get("note")}):
            oos.append(norm)
        elif (ff, mm, bp) not in seen_k:
            seen_k.add((ff, mm, bp))
            deduped.append(norm)

    def _m(kl: dict[str, str], el: dict[str, str], exact: bool) -> bool:
        return (
            kl["p"] == el["p"]
            and _files_match(kl["file"], el["file"])
            and (
                kl["m"] == el["m"] if exact else ("ANY" in {kl["m"], el["m"]} or kl["m"] == el["m"])
            )
        )

    mk, me = set(), set()
    for exact in (True, False):
        for ki, kl in enumerate(deduped):
            if ki not in mk:
                for ei, el in enumerate(emitted):
                    if ei not in me and _m(kl, el, exact):
                        mk.add(ki)
                        me.add(ei)
                        break
    neutral = {
        ei
        for ei, el in enumerate(emitted)
        if ei not in me and (_is_example_path(el["file"]) or any(_m(kl, el, False) for kl in oos))
    }
    fp = len(emitted) - len(me) - len(neutral) if with_precision else 0
    res = _pr(len(mk), fp, len(deduped) - len(mk), with_precision=with_precision)
    res["f1"] = _f1_score(res["recall"], res["precision"])
    return res


def _flow_ends_match(key_end: str, emitted_end: str) -> bool:
    ke, ee = key_end.strip().lower(), emitted_end.strip().lower()
    if not ke or ke == ee:
        return True
    if ke.startswith("ext:") and ee.startswith("ext:"):
        return ee in _canonical_candidates(ke) or ee[4:] in _canonical_candidates(ke[4:])
    for pfx in ("ds:", "res:"):
        if ke.startswith(pfx) and ee.startswith(pfx):
            return ee[len(pfx) :] in _canonical_candidates(ke[len(pfx) :])
    if ke.startswith(("ds:", "ext:", "res:")):
        return False
    return ee.split(":", 1)[-1] in _canonical_candidates(ke)


def _is_steppable_flow(kf: Mapping[str, Any], ef: Mapping[str, Any]) -> bool:
    steps = ef.get("steps")
    if (
        not isinstance(steps, list)
        or not steps
        or any(not isinstance(s, Mapping) or not str(s.get("node_id") or "").strip() for s in steps)
    ):
        return False
    entry, eid, s0 = kf.get("entry"), str(ef.get("entry_id") or ""), steps[0]
    eid_base = _strip_ep_disambig(eid)
    s0_id = str(s0.get("node_id") or "")
    s0_base = _strip_ep_disambig(s0_id)
    if isinstance(entry, str):
        if entry.strip() not in {eid, eid_base, s0_id, s0_base}:
            return False
    elif isinstance(entry, Mapping):
        if entry.get("id") or entry.get("entry_id"):
            if str(entry.get("id") or entry.get("entry_id")).strip() not in {eid, eid_base}:
                return False
        elif entry.get("path"):
            ep = _parse_ep_id(eid)
            if ep is None or normalize_route_path(ep[1]) != normalize_route_path(
                str(entry["path"])
            ):
                return False
            km, em = _norm_method(entry.get("method")), _norm_method(ep[0])
            if not ("ANY" in {km, em} or km == em):
                return False
        elif not (entry.get("file") or entry.get("symbol")):
            return False
        if entry.get("file") and not _files_match(str(entry["file"]), str(s0.get("file") or "")):
            return False
        if entry.get("symbol") and not _symbols_match(
            str(entry["symbol"]), str(s0.get("node_id") or "")
        ):
            return False
    elif str(kf.get("entry_id") or "").strip() not in {eid, eid_base}:
        return False

    if ef.get("end_reason") == "no-outgoing-edges" and len(steps) < 2:
        return False
    ke = str(kf.get("ends_at") or "").strip()
    ee = str(ef.get("ends_at") or steps[-1].get("node_id") or "").strip()
    if ke and not _flow_ends_match(ke, ee):
        return False
    snodes = [str(s.get("node_id") or "").lower() for s in steps]
    sfiles = [_norm_file(str(s.get("file") or "")) for s in steps]
    req_steps = [
        *(kf.get("via") or ()),
        *(kf.get("required_steps") or ()),
        *(kf.get("steps") or ()),
    ]
    for r in req_steps:
        rv = (
            (r.get("node_id") or r.get("file") or r.get("symbol") or "")
            if isinstance(r, Mapping)
            else r
        )
        rs = str(rv).strip().lower()
        if rs and not any(rs in n or rs == f for n, f in zip(snodes, sfiles, strict=True)):
            return False
    return True


def _score_visual_flows(
    key_flows: list[dict[str, Any]], emitted_flows: list[dict[str, Any]]
) -> dict[str, Any]:
    filtered = [f for f in key_flows if _in_scope(f)]
    matched = sum(1 for kf in filtered if any(_is_steppable_flow(kf, ef) for ef in emitted_flows))
    res = _pr(matched, 0, len(filtered) - matched, with_precision=False)
    res["denominator"] = len(filtered)
    return res


def score_repo(
    key_data: dict[str, Any],
    *,
    graph: dict[str, Any],
    db_path: Path | None = None,
    audit_payload: dict[str, Any] | None = None,
    overview_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score indexed outputs for one repo against its verified blind key."""
    eroutes, eeps = _load_emitted(db_path)
    f2m = {
        _norm_file(f.get("path")): _norm_mod(f.get("module_id"))
        for f in graph.get("files", ())
        if isinstance(f, dict)
    }
    ex = key_data.get("exhaustive") or {}
    is_v22 = str(key_data.get("schema_version") or "").strip() == "2.2"
    ds_exhaustive = is_v22 or bool(ex.get("data_stores", False))
    ext_exhaustive = is_v22 or bool(ex.get("external_sinks", False))
    raw_key_sinks = list(key_data.get("external_sinks", []))
    key_ext_sinks = [s for s in raw_key_sinks if not is_local_os_primitive(s.get("canonical"))]
    key_os_sinks = list(key_data.get("local_os_primitives", [])) + [
        s for s in raw_key_sinks if is_local_os_primitive(s.get("canonical"))
    ]
    raw_emitted_sinks = _extract_boundaries(
        graph, "ext:", ("external_sinks", "unlinked_external_sinks")
    )
    emitted_ext_sinks = [e for e in raw_emitted_sinks if not is_local_os_primitive(e[0])]
    emitted_os_sinks = [e for e in raw_emitted_sinks if is_local_os_primitive(e[0])]
    raw_flows = (
        overview_payload.get("flows")
        if isinstance(overview_payload, Mapping) and "flows" in overview_payload
        else graph.get("flows")
    )
    if isinstance(raw_flows, (list, tuple)):
        emitted_flows = list(raw_flows)
    elif key_data.get("visual_flows") and graph.get("nodes"):
        emitted_flows = build_flows(graph)
    else:
        emitted_flows = []
    audit_scores, unadj = _score_audit(key_data, audit_payload)
    changelog = key_data.get("key_changelog", [])
    key_routes = key_data.get("http_routes", [])
    http_scores, _, _ = _match_http_routes(key_routes, eroutes, method_path_only=False)
    http_mp_scores, handler_matched, handler_total = _match_http_routes(
        key_routes, eroutes, method_path_only=True
    )
    login_scores, login_details = _score_login(key_routes, eroutes)
    handler_accuracy = round(handler_matched / handler_total, 4) if handler_total > 0 else None
    raw_diags = graph.get("coverage_diagnostics")
    http_diags = [
        d
        for d in (raw_diags if isinstance(raw_diags, (list, tuple)) else ())
        if isinstance(d, Mapping) and d.get("reason") != "file_scan_skipped"
    ]
    low_http_recall = (http_scores["tp"] + http_scores["fn"]) > 0 and http_scores["recall"] < 0.50
    silent_miss = low_http_recall and len(http_diags) == 0
    diagnosed_miss = low_http_recall and len(http_diags) > 0
    fe_be_present = "fe_be_links" in key_data or is_v22
    fe_be_exhaustive = fe_be_present and ex.get("fe_be_links") is not False
    return {
        "scores": {
            "http_routes": http_scores,
            "http_routes_method_path_only": http_mp_scores,
            "login": login_scores,
            "entrypoints": _score_entrypoints(key_data.get("entrypoints", []), eeps),
            "data_stores": _score_boundaries(
                key_data.get("data_stores", []),
                _extract_boundaries(graph, "ds:", ("data_stores",)),
                f2m=f2m,
                exhaustive=ds_exhaustive,
            ),
            "external_sinks": _score_boundaries(
                key_ext_sinks,
                emitted_ext_sinks,
                f2m=f2m,
                exhaustive=ext_exhaustive,
            ),
            "local_os_primitives": _score_boundaries(
                key_os_sinks,
                emitted_os_sinks,
                f2m=f2m,
                exhaustive=bool(ex.get("local_os_primitives", ext_exhaustive)),
            ),
            "fe_be_links": _score_fe_be_links(
                key_data.get("fe_be_links", []),
                graph,
                with_precision=fe_be_exhaustive,
            ),
            "visual_flows": _score_visual_flows(
                key_data.get("visual_flows", []),
                emitted_flows,
            ),
            "audit_hygiene": audit_scores,
        },
        "login_details": login_details,
        "dual_property_scores": {
            "external_sinks": _score_boundaries(
                key_ext_sinks,
                emitted_ext_sinks,
                f2m=f2m,
                exhaustive=ext_exhaustive,
                dual_emitted=_extract_leaves_system_stores(graph),
                dual_ignore_fp_items=key_data.get("data_stores", []),
            ),
        },
        "handler_accuracy": handler_accuracy,
        "handler_accuracy_counts": {"matched": handler_matched, "total": handler_total},
        "negative_controls": _check_neg_controls(
            key_data.get("negative_controls", []), audit_payload, emitted_routes=eroutes
        ),
        "unadjudicated_count": unadj,
        "key_changelog_count": len(changelog) if isinstance(changelog, list) else 0,
        "silent_miss": silent_miss,
        "diagnosed_miss": diagnosed_miss,
    }


SCORE_CATEGORIES: tuple[str, ...] = (
    "http_routes",
    "http_routes_method_path_only",
    "login",
    "entrypoints",
    "data_stores",
    "external_sinks",
    "local_os_primitives",
    "fe_be_links",
    "visual_flows",
    "audit_hygiene",
)


def _compute_category_totals(
    results: Mapping[str, Mapping[str, Any]],
    cat: str,
    *,
    container_key: str = "scores",
) -> dict[str, Any]:
    r_tp = r_fn = p_tp = p_fp = 0
    repo_recalls: list[tuple[str, float]] = []
    macro_precisions: list[float] = []
    has_recall = cat != "audit_hygiene"
    for slug, repo in results.items():
        scores = repo.get(container_key)
        if not isinstance(scores, Mapping):
            continue
        s = scores.get(cat)
        if not isinstance(s, Mapping):
            continue
        tp, fp, fn = int(s.get("tp") or 0), int(s.get("fp") or 0), int(s.get("fn") or 0)
        r_tp += tp
        r_fn += fn
        if s.get("precision") is not None:
            p_tp += tp
            p_fp += fp
        if has_recall and (tp + fn) > 0 and isinstance(s.get("recall"), (int, float)):
            repo_recalls.append((str(slug), float(s["recall"])))
        if (
            s.get("precision") is not None
            and isinstance(s.get("precision"), (int, float))
            and ((tp + fn) > 0 or (tp + fp) > 0)
        ):
            macro_precisions.append(float(s["precision"]))

    macro_recalls = [r for _, r in repo_recalls]
    r_denom = (r_tp + r_fn) if has_recall else 0
    micro_r = round(r_tp / r_denom, 4) if r_denom > 0 else None
    micro_p = round(p_tp / (p_tp + p_fp), 4) if (p_tp + p_fp) > 0 else None
    macro_r = round(sum(macro_recalls) / len(macro_recalls), 4) if macro_recalls else None
    macro_p = round(sum(macro_precisions) / len(macro_precisions), 4) if macro_precisions else None
    median_r = round(statistics.median(macro_recalls), 4) if macro_recalls else None
    projects_at_90 = sum(1 for r in macro_recalls if r >= 0.90)
    worst_pair = min(repo_recalls, key=lambda pair: (pair[1], pair[0])) if repo_recalls else None
    fp_rate = (
        round(p_fp / (p_tp + p_fp), 4)
        if (p_tp + p_fp) > 0
        else (0.0 if len(macro_precisions) > 0 else None)
    )
    return {
        "tp": r_tp,
        "fp": p_fp,
        "fn": r_fn,
        "micro_recall": micro_r,
        "micro_precision": micro_p,
        "micro_f1": _f1_score(micro_r, micro_p),
        "macro_recall": macro_r,
        "macro_precision": macro_p,
        "macro_f1": _f1_score(macro_r, macro_p),
        "median_recall": median_r,
        "projects_at_90": projects_at_90,
        "worst_recall": round(worst_pair[1], 4) if worst_pair else None,
        "worst_project": worst_pair[0] if worst_pair else None,
        "fp_rate": fp_rate,
        "repos_scored_recall": len(macro_recalls),
        "repos_scored_precision": len(macro_precisions),
    }


def compute_totals(results: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Compute micro and macro totals across repos, excluding empty categories from macro."""
    categories = {cat: _compute_category_totals(results, cat) for cat in SCORE_CATEGORIES}
    dual_ext = _compute_category_totals(
        results, "external_sinks", container_key="dual_property_scores"
    )

    h_matched = h_total = 0
    macro_ha: list[float] = []
    reach_passed = reach_total = 0
    macro_reach: list[float] = []
    login_labels = {"total": 0, "out_of_scope": 0, "duplicates": 0, "in_scope": 0}
    login_counts = {"required": 0, "public": 0, "optional": 0, "conditional": 0}
    login_missed_public = 0
    login_missed_not_determined = 0
    login_missed_not_found = 0
    login_public_protected = 0
    for repo in results.values():
        ld = repo.get("login_details")
        if isinstance(ld, Mapping):
            lbl = ld.get("labels")
            if isinstance(lbl, Mapping):
                for k in login_labels:
                    login_labels[k] += int(lbl.get(k) or 0)
            cnt = ld.get("counts")
            if isinstance(cnt, Mapping):
                for k in login_counts:
                    login_counts[k] += int(cnt.get(k) or 0)
            login_missed_public += int(ld.get("missed_shown_public") or 0)
            login_missed_not_determined += int(ld.get("missed_not_determined") or 0)
            login_missed_not_found += int(ld.get("missed_route_not_found") or 0)
            login_public_protected += int(ld.get("public_shown_protected") or 0)
        ha = repo.get("handler_accuracy")
        if isinstance(ha, (int, float)):
            macro_ha.append(float(ha))
        hac = repo.get("handler_accuracy_counts")
        if isinstance(hac, Mapping):
            h_matched += int(hac.get("matched") or 0)
            h_total += int(hac.get("total") or 0)
        reach = repo.get("reach")
        if isinstance(reach, Mapping) and int(reach.get("queries_total") or 0) > 0:
            qt = int(reach["queries_total"])
            qp = int(reach.get("queries_passed") or 0)
            reach_total += qt
            reach_passed += qp
            macro_reach.append(qp / qt)

    return {
        "categories": categories,
        "dual_property": {"external_sinks": dual_ext},
        "handler_accuracy": {
            "matched": h_matched,
            "total": h_total,
            "micro": round(h_matched / h_total, 4) if h_total > 0 else None,
            "macro": round(sum(macro_ha) / len(macro_ha), 4) if macro_ha else None,
            "repos_scored": len(macro_ha),
        },
        "reach": {
            "passed": reach_passed,
            "total": reach_total,
            "micro_recall": round(reach_passed / reach_total, 4) if reach_total > 0 else None,
            "macro_recall": (
                round(sum(macro_reach) / len(macro_reach), 4) if macro_reach else None
            ),
            "repos_scored": len(macro_reach),
        },
        "coverage": {
            "silent_miss_count": sum(1 for r in results.values() if r.get("silent_miss") is True),
            "diagnosed_miss_count": sum(
                1 for r in results.values() if r.get("diagnosed_miss") is True
            ),
        },
        "login": {
            "labels": login_labels,
            "counts": login_counts,
            "missed_shown_public": login_missed_public,
            "missed_not_determined": login_missed_not_determined,
            "missed_route_not_found": login_missed_not_found,
            "public_shown_protected": login_public_protected,
        },
    }


def format_login_summary(payload: Mapping[str, Any]) -> str:
    """Format per-repo and total login breakdown (exclusions, misses, FPs, optional/cond)."""
    repos = payload.get("repos")
    if not isinstance(repos, Mapping):
        return ""
    lines: list[str] = []
    for slug in sorted(repos):
        repo = repos[slug]
        if not isinstance(repo, Mapping):
            continue
        ld = repo.get("login_details")
        if not isinstance(ld, Mapping):
            continue
        lbl = ld.get("labels") or {}
        cnt = ld.get("counts") or {}
        scores = (repo.get("scores") or {}).get("login") or {}
        tp = int(scores.get("tp") or 0)
        req = int(cnt.get("required") or 0)
        pub = int(cnt.get("public") or 0)
        opt = int(cnt.get("optional") or 0)
        cond = int(cnt.get("conditional") or 0)
        msp = int(ld.get("missed_shown_public") or 0)
        mnd = int(ld.get("missed_not_determined") or 0)
        mnf = int(ld.get("missed_route_not_found") or 0)
        psp = int(ld.get("public_shown_protected") or 0)
        lines.append(
            f"  {slug}: login {tp}/{req} "
            f"(labels={int(lbl.get('total') or 0)}, oos={int(lbl.get('out_of_scope') or 0)}, "
            f"dup={int(lbl.get('duplicates') or 0)}, in_scope={int(lbl.get('in_scope') or 0)}; "
            f"missed_shown_public={msp}, missed_not_determined={mnd}, "
            f"missed_route_not_found={mnf}, "
            f"public_shown_protected={psp}/{pub}, optional={opt}, conditional={cond})"
        )
    totals_login = (payload.get("totals") or {}).get("login")
    if isinstance(totals_login, Mapping) and (totals_login.get("labels") or {}).get("total", 0) > 0:
        lbl = totals_login.get("labels") or {}
        cnt = totals_login.get("counts") or {}
        cat_login = ((payload.get("totals") or {}).get("categories") or {}).get("login") or {}
        tp = int(cat_login.get("tp") or 0)
        req = int(cnt.get("required") or 0)
        pub = int(cnt.get("public") or 0)
        opt = int(cnt.get("optional") or 0)
        cond = int(cnt.get("conditional") or 0)
        msp = int(totals_login.get("missed_shown_public") or 0)
        mnd = int(totals_login.get("missed_not_determined") or 0)
        mnf = int(totals_login.get("missed_route_not_found") or 0)
        psp = int(totals_login.get("public_shown_protected") or 0)
        lines.append(
            f"  TOTAL: login {tp}/{req} "
            f"(labels={int(lbl.get('total') or 0)}, oos={int(lbl.get('out_of_scope') or 0)}, "
            f"dup={int(lbl.get('duplicates') or 0)}, in_scope={int(lbl.get('in_scope') or 0)}; "
            f"missed_shown_public={msp}, missed_not_determined={mnd}, "
            f"missed_route_not_found={mnf}, "
            f"public_shown_protected={psp}/{pub}, optional={opt}, conditional={cond})"
        )
    if not lines:
        return ""
    return "Login summary:\n" + "\n".join(lines)


def _format_category_line(label: str, c: Mapping[str, Any]) -> str | None:
    if c.get("median_recall") is None and c.get("fp_rate") is None:
        return None
    med = f"{float(c['median_recall']) * 100:.1f}%" if c.get("median_recall") is not None else "-"
    at90 = int(c.get("projects_at_90") or 0)
    total_r = int(c.get("repos_scored_recall") or 0)
    worst_p = c.get("worst_project") or "-"
    worst_r = f"{float(c['worst_recall']) * 100:.1f}%" if c.get("worst_recall") is not None else "-"
    fp_part = ""
    if c.get("fp_rate") is not None:
        fp_part = f", fp={int(c.get('fp') or 0)} ({float(c['fp_rate']) * 100:.1f}%)"
    return f"  {label}: median={med}, >=90%={at90}/{total_r}, worst={worst_p} ({worst_r}){fp_part}"


def format_totals_summary(payload: Mapping[str, Any]) -> str:
    """Format per-category median, >=90% count, worst project, and exhaustive FP rate."""
    totals = payload.get("totals") or {}
    cats = totals.get("categories")
    if not isinstance(cats, Mapping):
        return ""
    dual_ext = (totals.get("dual_property") or {}).get("external_sinks")
    lines: list[str] = []
    for cat in SCORE_CATEGORIES:
        c = cats.get(cat)
        if not isinstance(c, Mapping):
            continue
        line = _format_category_line(cat, c)
        if line is not None:
            lines.append(line)
        if cat == "external_sinks" and isinstance(dual_ext, Mapping):
            dual_line = _format_category_line("external_sinks (with leaves_system)", dual_ext)
            if dual_line is not None:
                lines.append(dual_line)
    if not lines:
        return ""
    return "Per-project summary:\n" + "\n".join(lines)
