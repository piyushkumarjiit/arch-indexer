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
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from arch_indexer.core.entrypoints import list_entrypoints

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


def _norm_sym(sym: str | None) -> str:
    if not sym:
        return ""
    s = sym.strip().replace("(*)", "").replace("()", "")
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


def _match_http_routes(
    key_routes: list[dict[str, Any]],
    emitted_routes: list[dict[str, Any]],
    *,
    method_path_only: bool = False,
) -> tuple[dict[str, Any], int, int]:
    deduped, seen = [], set()
    out_of_scope = []
    for r in key_routes:
        pair = (_norm_method(r.get("method")), normalize_route_path(str(r.get("path") or "")))
        norm = {**r, "_m": pair[0], "_p": pair[1]}
        if not _in_scope(r):
            out_of_scope.append(norm)
        elif pair not in seen:
            seen.add(pair)
            deduped.append(norm)
    emitted = [
        {
            **e,
            "_m": _norm_method(e.get("method")),
            "_p": normalize_route_path(str(e.get("route_or_trigger") or e.get("path") or "")),
            "_s": str(e.get("symbol_fqname") or e.get("handler_symbol") or ""),
        }
        for e in emitted_routes
    ]

    def _route_match(
        kr: dict[str, Any], er: dict[str, Any], exact: bool, require_handler: bool
    ) -> bool:
        if kr["_p"] != er["_p"]:
            return False
        m_ok = (
            kr["_m"] == er["_m"]
            if exact
            else ("ANY" in {kr["_m"], er["_m"]} or kr["_m"] == er["_m"])
        )
        return m_ok and (not require_handler or _handler_matches(kr, er))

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
        if isinstance(edge, dict) and str(edge.get("target") or "").lower().startswith(prefix):
            tgt = str(edge["target"]).lower()
            canon = tgt[len(prefix) :] if not tgt.startswith("ext:host:") else tgt
            nmod, nfile = nmap.get(str(edge.get("source") or ""), ("", ""))
            fp = _norm_file(edge.get("file")) or nfile
            out.append((canon, fp, f2m.get(fp, "") or nmod))
    located = {(c, f) for c, f, _ in out}
    for gk in graph_keys:
        for rec in graph.get(gk, ()):
            if not isinstance(rec, dict):
                continue
            canon = str(rec.get("canonical") or rec.get("id") or "").lower()
            if canon.startswith(prefix) and not canon.startswith("ext:host:"):
                canon = canon[len(prefix) :]
            for ev in rec.get("evidence") or ():
                path, _, line = str(ev).rpartition(":")
                fp = _norm_file(path if path and line.isdigit() else str(ev))
                if fp and (canon, fp) not in located:
                    out.append((canon, fp, f2m.get(fp, "")))
    return out


def _score_boundaries(
    key_items: list[dict[str, Any]],
    emitted: list[tuple[str, str, str]],
    *,
    f2m: dict[str, str],
    exhaustive: bool,
) -> dict[str, Any]:
    filtered = [i for i in key_items if _in_scope(i)]
    out_of_scope = [i for i in key_items if not _in_scope(i)]
    distinct = set(emitted)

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
        )
        if exhaustive
        else 0
    )
    return _pr(tp, fp, len(filtered) - tp, with_precision=exhaustive)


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


def _check_neg_controls(
    controls: list[dict[str, Any]], audit: dict[str, Any] | None
) -> dict[str, Any]:
    if not controls:
        return {"total": 0, "passed": 0, "failed": 0, "failures": []}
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
    fails = []
    for nc in controls:
        kind = str(nc.get("kind") or "")
        if kind == "not_dead_module" and _norm_mod(nc.get("target")) in dead:
            fails.append({"id": nc.get("id"), "kind": kind, "target": nc.get("target")})
        elif kind == "not_unprotected_route":
            m0, p0 = _norm_method(nc.get("method")), normalize_route_path(str(nc.get("path") or ""))
            if any("ANY" in {m, m0} or m == m0 for m, p in unprot if p == p0):
                fails.append({"id": nc.get("id"), "kind": kind, "path": p0})
    return {
        "total": len(controls),
        "passed": len(controls) - len(fails),
        "failed": len(fails),
        "failures": fails,
    }


def score_repo(
    key_data: dict[str, Any],
    *,
    graph: dict[str, Any],
    db_path: Path | None = None,
    audit_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score indexed outputs for one repo against its verified blind key."""
    eroutes, eeps = _load_emitted(db_path)
    f2m = {
        _norm_file(f.get("path")): _norm_mod(f.get("module_id"))
        for f in graph.get("files", ())
        if isinstance(f, dict)
    }
    ex = key_data.get("exhaustive") or {}
    audit_scores, unadj = _score_audit(key_data, audit_payload)
    changelog = key_data.get("key_changelog", [])
    key_routes = key_data.get("http_routes", [])
    http_scores, _, _ = _match_http_routes(key_routes, eroutes, method_path_only=False)
    http_mp_scores, handler_matched, handler_total = _match_http_routes(
        key_routes, eroutes, method_path_only=True
    )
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
    return {
        "scores": {
            "http_routes": http_scores,
            "http_routes_method_path_only": http_mp_scores,
            "entrypoints": _score_entrypoints(key_data.get("entrypoints", []), eeps),
            "data_stores": _score_boundaries(
                key_data.get("data_stores", []),
                _extract_boundaries(graph, "ds:", ("data_stores",)),
                f2m=f2m,
                exhaustive=bool(ex.get("data_stores", False)),
            ),
            "external_sinks": _score_boundaries(
                key_data.get("external_sinks", []),
                _extract_boundaries(graph, "ext:", ("external_sinks", "unlinked_external_sinks")),
                f2m=f2m,
                exhaustive=bool(ex.get("external_sinks", False)),
            ),
            "audit_hygiene": audit_scores,
        },
        "handler_accuracy": handler_accuracy,
        "handler_accuracy_counts": {"matched": handler_matched, "total": handler_total},
        "negative_controls": _check_neg_controls(
            key_data.get("negative_controls", []), audit_payload
        ),
        "unadjudicated_count": unadj,
        "key_changelog_count": len(changelog) if isinstance(changelog, list) else 0,
        "silent_miss": silent_miss,
        "diagnosed_miss": diagnosed_miss,
    }


SCORE_CATEGORIES: tuple[str, ...] = (
    "http_routes",
    "http_routes_method_path_only",
    "entrypoints",
    "data_stores",
    "external_sinks",
    "audit_hygiene",
)


def compute_totals(results: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Compute micro and macro totals across repos, excluding empty categories from macro."""
    categories: dict[str, dict[str, Any]] = {}
    for cat in SCORE_CATEGORIES:
        r_tp = r_fn = p_tp = p_fp = 0
        macro_recalls: list[float] = []
        macro_precisions: list[float] = []
        has_recall = cat != "audit_hygiene"
        for repo in results.values():
            scores = repo.get("scores")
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
                macro_recalls.append(float(s["recall"]))
            if (
                s.get("precision") is not None
                and isinstance(s.get("precision"), (int, float))
                and ((tp + fn) > 0 or (tp + fp) > 0)
            ):
                macro_precisions.append(float(s["precision"]))

        r_denom = (r_tp + r_fn) if has_recall else 0
        categories[cat] = {
            "tp": r_tp,
            "fp": p_fp,
            "fn": r_fn,
            "micro_recall": round(r_tp / r_denom, 4) if r_denom > 0 else None,
            "micro_precision": round(p_tp / (p_tp + p_fp), 4) if (p_tp + p_fp) > 0 else None,
            "macro_recall": (
                round(sum(macro_recalls) / len(macro_recalls), 4) if macro_recalls else None
            ),
            "macro_precision": (
                round(sum(macro_precisions) / len(macro_precisions), 4)
                if macro_precisions
                else None
            ),
            "repos_scored_recall": len(macro_recalls),
            "repos_scored_precision": len(macro_precisions),
        }

    h_matched = h_total = 0
    macro_ha: list[float] = []
    reach_passed = reach_total = 0
    macro_reach: list[float] = []
    for repo in results.values():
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
    }
