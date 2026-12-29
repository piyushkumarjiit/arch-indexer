# SPDX-License-Identifier: FSL-1.1-ALv2
"""AI-code audit diagnostics.

Covers noise-filtered violations, dead FE routes, unwired BE handlers,
unprotected mutating routes, and potential secrets.
"""

from __future__ import annotations

import json
import re
import sqlite3
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from arch_indexer.core.auth_status import (
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    load_allow_anonymous_routes,
    parse_auth_symbols,
    resolve_route_auth_status,
    split_http_methods,
)
from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.entrypoints import list_entrypoints
from arch_indexer.core.masking import _PEM_BEGIN_RE, _PEM_END_RE, find_secrets
from arch_indexer.core.route_link import normalise_route, score
from arch_indexer.core.source_scope import in_scope, is_test_path
from arch_indexer.core.store import IndexStore

_INFRA_EXACT = frozenset({"/health", "/metrics", "/actuator"})
_INFRA_PREFIXES = ("/actuator/", "/swagger", "/openapi")
_INFRA_HEALTH_SEGMENTS = frozenset({"health", "healthz", "livez", "readyz", "ping"})
_EXTERNAL_ORIGIN_PREFIXES = ("http://", "https://", "ws://", "wss://", "//")
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_LOGIN_NAME_RE = re.compile(
    r"auth|jwt|oidc|rbac|acl|role|perm|require|verify|token|session|policy|login", re.IGNORECASE
)
_PUBLIC_AUTH_INFRA_SEGMENTS = frozenset(
    {
        "login",
        "logout",
        "auth",
        "oauth",
        "register",
        "signup",
        "token",
        "refresh",
        "health",
        "webhook",
        "events",
        "callback",
    }
)
_PUBLIC_AUTH_COMPOUND_SEGMENTS = frozenset(
    {
        "reset-password",
        "password-reset",
        "forgot-password",
        "password-forgot",
        "password-recovery",
        "recover-password",
    }
)
_PUBLIC_AUTH_SEGMENT_PAIRS = frozenset(
    {
        ("reset", "password"),
        ("password", "reset"),
        ("forgot", "password"),
        ("password", "forgot"),
        ("recover", "password"),
        ("password", "recover"),
        ("recovery", "password"),
        ("password", "recovery"),
    }
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_HIGH_CONFIDENCE_SECRET_KINDS = frozenset(
    {
        "aws_access_key",
        "github_token",
        "openai_or_stripe_key",
        "slack_token",
        "google_api_key",
        "private_key",
    }
)
_SECRET_SCAN_MAX_BYTES = 262_144


def _edge_key(
    mapping: Mapping[str, Any],
    source_key: str,
    target_key: str,
    kind_key: str,
) -> tuple[str, str, str, str, int]:
    return (
        str(mapping.get(source_key) or ""),
        str(mapping.get(target_key) or ""),
        str(mapping.get(kind_key) or "calls"),
        str(mapping.get("file") or ""),
        int(mapping.get("line") or 0),
    )


def filter_noise_rule_violations(
    violations: Sequence[Mapping[str, Any]],
    graph: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Filter out rule violations backed exclusively by ``signal == 'noise'`` edges.

    Preserves ``evidence`` edges and any ``(source, target, kind, file, line)`` key
    that also has a non-noise (``arch``) edge in ``graph['edges']``.
    """
    noise: set[tuple[str, str, str, str, int]] = set()
    arch: set[tuple[str, str, str, str, int]] = set()
    for edge in graph.get("edges", ()):
        if not isinstance(edge, Mapping):
            continue
        key = _edge_key(edge, "source", "target", "kind")
        meta = edge.get("metadata")
        if isinstance(meta, Mapping) and meta.get("signal") == "noise":
            noise.add(key)
        else:
            arch.add(key)
    noise_only = noise - arch
    return [
        dict(v)
        for v in violations
        if v.get("edge_kind") == "evidence"
        or _edge_key(v, "source_node", "target_node", "edge_kind") not in noise_only
    ]


def _is_infra_path(route: str) -> bool:
    path = route.split("?", 1)[0].strip().lower()
    if len(path) > 1:
        path = path.rstrip("/")
    if path in _INFRA_EXACT or any(path.startswith(p) for p in _INFRA_PREFIXES):
        return True
    segs = normalise_route(path)
    return bool(segs and segs[-1] in _INFRA_HEALTH_SEGMENTS)


def classify_fe_route(
    route: str,
) -> Literal["app_route", "external_origin", "unresolved_template", "infra"]:
    """Classify a frontend route into app, external origin, unresolved template, or infra."""
    stripped = route.strip()
    if stripped.lower().startswith(_EXTERNAL_ORIGIN_PREFIXES):
        return "external_origin"
    if _is_infra_path(stripped):
        return "infra"
    if stripped != "/" and sum(1 for seg in normalise_route(stripped) if seg != "*") == 0:
        return "unresolved_template"
    return "app_route"


def _methods_compatible(fe_method: str, be_method: str) -> bool:
    return fe_method in ("", "ANY") or be_method in ("", "ANY") or fe_method == be_method


def _wildcard_rescue(
    fe_m: str,
    fe_r: str,
    be_candidates: Sequence[Mapping[str, Any]],
    *,
    cap: int = 5,
) -> tuple[bool, list[str], str | None]:
    """Suppress a wildcard FE route if it matches >=1 non-weak BE route; wire BE up to ``cap``."""
    segs = normalise_route(fe_r.strip())
    if "*" not in segs or sum(1 for seg in segs if seg != "*") < 2:
        return (False, [], None)
    matches: list[Mapping[str, Any]] = []
    for b in be_candidates:
        if not _methods_compatible(fe_m, str(b.get("method") or "")):
            continue
        res = score(segs, normalise_route(str(b.get("route") or "").strip()))
        if res is not None and not res.get("weak"):
            matches.append(b)
    if not matches:
        return (False, [], None)
    if len(matches) > cap:
        note = (
            f"wildcard FE route {fe_m} {fe_r} matched {len(matches)} BE routes "
            f"(>{cap}); BE wiring skipped"
        )
        return (True, [], note)
    be_ids = [str(b[k]) for b in matches for k in ("id", "graph_id") if b.get(k)]
    return (True, be_ids, None)


def _has_indexed_files(graph: Mapping[str, Any], conn: sqlite3.Connection | None) -> bool:
    if graph.get("files"):
        return True
    if conn is not None and _has_table(conn, "files"):
        return conn.execute("SELECT 1 FROM files LIMIT 1").fetchone() is not None
    return False


def _norm_method(method: Any) -> str:
    return str(method or "").strip().upper() or "ANY"


def _has_table(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _route_matches(fe_method: str, fe_route: str, be_method: str, be_route: str) -> bool:
    if not _methods_compatible(fe_method, be_method):
        return False
    fe_stripped, be_stripped = fe_route.strip(), be_route.strip()
    if fe_stripped == "/" and be_stripped == "/":
        return True
    res = score(normalise_route(fe_stripped), normalise_route(be_stripped))
    return res is not None and not res.get("weak")


def _fetch_wired_be_symbols(conn: sqlite3.Connection, fqs: Sequence[str]) -> set[str]:
    unique = sorted({fq for fq in fqs if fq})
    if not unique:
        return set()
    placeholders = ", ".join("?" for _ in unique)
    wired: set[str] = set()
    if _has_table(conn, "call_edges"):
        rows = conn.execute(
            "SELECT DISTINCT callee_fqname FROM call_edges "
            f"WHERE callee_fqname IN ({placeholders}) AND edge_kind != 'registers'",
            unique,
        )
        wired.update(str(r["callee_fqname"]) for r in rows)
    if _has_table(conn, "references"):
        rows = conn.execute(
            f'SELECT symbol_fqname, file_path FROM "references" '
            f"WHERE symbol_fqname IN ({placeholders}) AND ref_kind = 'call'",
            unique,
        )
        # Test-file references mark a handler as exercised/wired even without prod callers.
        wired.update(
            str(r["symbol_fqname"])
            for r in rows
            if r["file_path"] and not in_scope(str(r["file_path"]), include_tests=False)
        )
    return wired


def _collect_be_http_entrypoints(
    conn: sqlite3.Connection | None,
    graph: Mapping[str, Any],
    has_ep_table: bool,
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    by_loc: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    by_loc_noln: dict[tuple[str, str, str], dict[str, Any]] = {}

    def _add(eid: str, gid: str, method: str, route: str, fq: str, fp: str, ln: int) -> None:
        row: dict[str, Any] = {
            "id": eid,
            "graph_id": gid,
            "method": method,
            "route": route,
            "symbol_fqname": fq,
            "file": fp,
            "line": ln,
        }
        if eid:
            seen_ids.add(eid)
        if fp and route:
            by_loc[(fp, method, route, ln)] = row
            by_loc_noln.setdefault((fp, method, route), row)
        candidates.append(row)

    if conn is not None and has_ep_table:
        for ep in list_entrypoints(conn, kind="http"):
            fp = str(ep.get("file_path") or "")
            if fp and not in_scope(fp, include_tests=False):
                continue
            _add(
                str(ep.get("id") or ""),
                "",
                _norm_method(ep.get("method")),
                str(ep.get("route_or_trigger") or ""),
                str(ep.get("symbol_fqname") or ""),
                fp,
                int(ep.get("line") or 0),
            )

    for node in graph.get("nodes", ()):
        if not isinstance(node, Mapping) or node.get("kind") != "entrypoint":
            continue
        meta = node.get("metadata") if isinstance(node.get("metadata"), Mapping) else {}
        if str(meta.get("kind") or "http") != "http":
            continue
        ep_id = str(node.get("id") or "")
        fp = str(node.get("file") or "")
        if (ep_id and ep_id in seen_ids) or (fp and not in_scope(fp, include_tests=False)):
            continue
        method = _norm_method(meta.get("method"))
        route = str(meta.get("route") or node.get("symbol") or "")
        ln = int(node.get("line") or 0)
        existing = by_loc.get((fp, method, route, ln)) or (
            by_loc_noln.get((fp, method, route)) if ln == 0 else by_loc.get((fp, method, route, 0))
        )
        if existing is not None:
            if ep_id:
                existing["graph_id"] = ep_id
                seen_ids.add(ep_id)
            continue
        _add(
            ep_id,
            ep_id,
            method,
            route,
            str(meta.get("symbol_fqname") or node.get("symbol") or ""),
            fp,
            ln,
        )
    return candidates


def _is_static_public_asset(fe_r: str, fp: str, repo_root: Path | None) -> bool:
    """Return True when an unlinked relative FE route resolves to ``<fe_root>/public/<path>``."""
    if repo_root is None:
        return False
    raw = fe_r.strip()
    if not raw or raw.startswith(("http://", "https://", "//")):
        return False
    rel_route = raw.lstrip("/").split("?", 1)[0].split("#", 1)[0].strip()
    if not rel_route or ".." in Path(rel_route).parts:
        return False
    parents = (Path(fp).parent, *Path(fp).parent.parents) if fp else (Path("."),)
    return any((repo_root / parent / "public" / rel_route).is_file() for parent in parents)


def _collect_fe_findings(
    nodes: list[Mapping[str, Any]],
    fe_linked: set[str],
    be_linked: set[str],
    conn: sqlite3.Connection | None,
    has_ep_table: bool,
    be_candidates: list[dict[str, Any]],
    include_infra: bool,
    *,
    repo_root: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], list[tuple[str, str]], int]:
    dead_fe: list[dict[str, Any]] = []
    unresolved_fe: list[dict[str, Any]] = []
    limitations: list[str] = []
    api_calls: list[tuple[str, str]] = []
    in_repo_fe_count = 0

    def _process(fe_id: str, fe_m: str, fe_r: str, fp: str, ln: int, *, is_linked: bool) -> None:
        nonlocal in_repo_fe_count
        cls = classify_fe_route(fe_r)
        if (
            not is_linked
            and cls != "external_origin"
            and _is_static_public_asset(fe_r, fp, repo_root)
        ):
            cls = "static_asset"
        if cls not in ("external_origin", "static_asset"):
            in_repo_fe_count += 1
        if is_linked:
            return
        if cls in ("external_origin", "static_asset") or (cls == "infra" and not include_infra):
            return
        entry = {"id": fe_id, "method": fe_m, "route": fe_r, "file": fp, "line": ln}
        if cls == "unresolved_template" or fe_r.strip().startswith("${"):
            unresolved_fe.append(entry)
            return
        if cls == "app_route":
            rescued, be_ids, note = _wildcard_rescue(fe_m, fe_r, be_candidates)
            if rescued:
                be_linked.update(be_ids)
                if note:
                    limitations.append(note)
                return
        dead_fe.append(entry)

    if nodes:
        for node in nodes:
            if node.get("kind") != "frontend_caller":
                continue
            fp = str(node.get("file") or "")
            if fp and not in_scope(fp, include_tests=False):
                continue
            fe_id = str(node.get("id") or "")
            meta = node.get("metadata") if isinstance(node.get("metadata"), Mapping) else {}
            _process(
                fe_id,
                _norm_method(meta.get("method")),
                str(meta.get("route") or node.get("symbol") or ""),
                fp,
                int(node.get("line") or 0),
                is_linked=fe_id in fe_linked,
            )
    elif conn is not None and has_ep_table:
        for ep in list_entrypoints(conn, kind="api_call"):
            fp = str(ep.get("file_path") or "")
            if fp and not in_scope(fp, include_tests=False):
                continue
            fe_m = _norm_method(ep.get("method"))
            fe_r = str(ep.get("route_or_trigger") or "")
            cls = classify_fe_route(fe_r)
            can_link = (
                cls != "external_origin"
                and (cls != "infra" or include_infra)
                and cls != "unresolved_template"
                and not fe_r.strip().startswith("${")
            )
            matched = False
            if can_link:
                fe_segs = normalise_route(fe_r.strip())
                if "*" in fe_segs:
                    exact_be_ids = [
                        str(b[k])
                        for b in be_candidates
                        if _methods_compatible(fe_m, str(b.get("method") or ""))
                        and normalise_route(str(b.get("route") or "").strip()) == fe_segs
                        for k in ("id", "graph_id")
                        if b.get(k)
                    ]
                    if exact_be_ids:
                        be_linked.update(exact_be_ids)
                        matched = True
                else:
                    api_calls.append((fe_m, fe_r))
                    matched = any(
                        _route_matches(fe_m, fe_r, b["method"], b["route"]) for b in be_candidates
                    )
            _process(
                str(ep.get("id") or ""),
                fe_m,
                fe_r,
                fp,
                int(ep.get("line") or 0),
                is_linked=matched,
            )
    return dead_fe, unresolved_fe, limitations, api_calls, in_repo_fe_count


def _parse_auth_symbols(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw if x]
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
    except ValueError:
        return []
    if isinstance(parsed, list):
        return [str(x) for x in parsed if x]
    return []


def _norm_segment(seg: str) -> str:
    return _CAMEL_BOUNDARY_RE.sub(r"\1-\2", seg).replace("_", "-").lower()


def _is_public_allowlisted_route(route: str) -> bool:
    path = route.split("?", 1)[0].strip()
    segs = [s for s in path.split("/") if s]
    if any(seg.lower() in _PUBLIC_AUTH_INFRA_SEGMENTS for seg in segs):
        return True
    norm_segs = [_norm_segment(seg) for seg in segs]
    if any(seg in _PUBLIC_AUTH_COMPOUND_SEGMENTS for seg in norm_segs):
        return True
    return any(
        (norm_segs[i], norm_segs[i + 1]) in _PUBLIC_AUTH_SEGMENT_PAIRS
        for i in range(len(norm_segs) - 1)
    )


def _load_allow_anonymous_routes(conn: sqlite3.Connection | None) -> set[tuple[str, str, str]]:
    """Return ``{(file_path, method, route)}`` for routes explicitly marked allow-anonymous."""
    return load_allow_anonymous_routes(conn)


def _has_unproven_login_guard(ep: Mapping[str, Any]) -> bool:
    """Whether a guard is named like a login check but could not be proven to be one."""
    return (
        ep.get("auth_status") == AUTH_STATUS_NOT_DETERMINED
        and ep.get("auth_status_reason") == AUTH_REASON_UNRESOLVED_GUARD
        and any(_LOGIN_NAME_RE.search(s) for s in parse_auth_symbols(ep.get("auth_symbols_json")))
    )


def _collect_unprotected_mutating_routes(
    conn: sqlite3.Connection | None,
    has_ep_table: bool,
) -> tuple[list[dict[str, Any]], int, int, int]:
    """Flag unguarded mutating HTTP routes in files where a sibling has a login check.

    A guard only named like a login check counts as a sign that the file uses login. Its own
    route is not flagged, because it has a guard, and it is not counted as protected.
    """
    if conn is None or not has_ep_table:
        return [], 0, 0, 0
    by_file: dict[str, list[dict[str, Any]]] = {}
    for ep in list_entrypoints(conn, kind="http"):
        fp = str(ep.get("file_path") or "")
        if not fp or not in_scope(fp, include_tests=False):
            continue
        by_file.setdefault(fp, []).append(ep)

    allow_anon_routes = _load_allow_anonymous_routes(conn)
    findings: list[dict[str, Any]] = []
    routes_not_determined = 0
    files_skipped_no_login = 0
    public_mutating_without_login = 0
    for fp, eps in by_file.items():
        for ep in eps:
            if (
                resolve_route_auth_status(ep, allow_anonymous_routes=allow_anon_routes)
                == AUTH_STATUS_NOT_DETERMINED
            ):
                routes_not_determined += 1
        protected_count = sum(
            1
            for ep in eps
            if resolve_route_auth_status(ep, allow_anonymous_routes=allow_anon_routes)
            == AUTH_STATUS_PROTECTED
        )
        if protected_count == 0 and not any(_has_unproven_login_guard(ep) for ep in eps):
            files_skipped_no_login += 1
            for ep in eps:
                method = _norm_method(ep.get("method"))
                methods = split_http_methods(method)
                if not any(m in _MUTATING_METHODS for m in methods):
                    continue
                route = str(ep.get("route_or_trigger") or "")
                if (fp, method, route) in allow_anon_routes or any(
                    (fp, m, route) in allow_anon_routes for m in methods
                ):
                    continue
                if _is_public_allowlisted_route(route):
                    continue
                public_mutating_without_login += 1
            continue
        for ep in eps:
            if (
                resolve_route_auth_status(ep, allow_anonymous_routes=allow_anon_routes)
                == AUTH_STATUS_PROTECTED
            ) or _has_unproven_login_guard(ep):
                continue
            method = _norm_method(ep.get("method"))
            methods = split_http_methods(method)
            if not any(m in _MUTATING_METHODS for m in methods):
                continue
            route = str(ep.get("route_or_trigger") or "")
            if (fp, method, route) in allow_anon_routes or any(
                (fp, m, route) in allow_anon_routes for m in methods
            ):
                continue
            if _is_public_allowlisted_route(route):
                continue
            findings.append(
                {
                    "id": str(ep.get("id") or ""),
                    "method": method,
                    "route": route,
                    "symbol_fqname": str(ep.get("symbol_fqname") or ""),
                    "file": fp,
                    "line": int(ep.get("line") or 0),
                    "protected_siblings": protected_count,
                }
            )
    findings.sort(key=lambda r: (r["file"], r["line"], r["method"], r["route"]))
    return (
        findings,
        routes_not_determined,
        files_skipped_no_login,
        public_mutating_without_login,
    )


def _load_index_unread_files(
    conn: sqlite3.Connection | None,
    *,
    include_tests: bool = False,
) -> list[dict[str, Any]]:
    if conn is None or not _has_table(conn, "meta"):
        return []
    row = conn.execute("SELECT value FROM meta WHERE key = 'unread_files_json'").fetchone()
    if not row or not row[0]:
        return []
    try:
        parsed = json.loads(str(row[0]))
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    out: list[dict[str, Any]] = []
    for item in parsed:
        if not isinstance(item, Mapping):
            continue
        fp = str(item.get("file") or "")
        reason = str(item.get("reason") or "")
        if not fp or not reason:
            continue
        if reason != "unreadable_dir":
            if not in_scope(fp, include_tests=include_tests):
                continue
            if not include_tests and is_test_path(fp):
                continue
        entry: dict[str, Any] = {
            "file": fp,
            "check": str(item.get("check") or "index"),
            "reason": reason,
        }
        if item.get("line") is not None:
            entry["line"] = int(item["line"])
        out.append(entry)
    return out


def _collect_potential_secrets(
    conn: sqlite3.Connection | None,
    repo_root: Path | None,
    *,
    include_tests: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Scan indexed in-scope files for high-confidence secrets without leaking values."""
    if conn is None or repo_root is None or not _has_table(conn, "files"):
        return [], []
    rows = conn.execute("SELECT path FROM files ORDER BY path").fetchall()
    findings: list[dict[str, Any]] = []
    unread: list[dict[str, Any]] = []
    for row in rows:
        fp = str(row[0] or "")
        if not fp or not in_scope(fp, include_tests=include_tests):
            continue
        if not include_tests and is_test_path(fp):
            continue
        full_path = repo_root / fp
        try:
            st = full_path.stat()
            if not stat.S_ISREG(st.st_mode):
                unread.append({"file": fp, "check": "secrets", "reason": "unreadable"})
                continue
            if st.st_size > _SECRET_SCAN_MAX_BYTES:
                unread.append({"file": fp, "check": "secrets", "reason": "too_large"})
                continue
            raw_bytes = full_path.read_bytes()
        except FileNotFoundError:
            unread.append({"file": fp, "check": "secrets", "reason": "missing"})
            continue
        except OSError:
            unread.append({"file": fp, "check": "secrets", "reason": "unreadable"})
            continue
        if b"\x00" in raw_bytes:
            unread.append({"file": fp, "check": "secrets", "reason": "binary"})
            continue
        text = raw_bytes.decode("utf-8", errors="replace")
        in_pem = False
        for hit in find_secrets(text, file_path=fp):
            kind = str(hit.get("kind") or "")
            if kind not in _HIGH_CONFIDENCE_SECRET_KINDS:
                continue
            match_text = str(hit.get("match_text") or "")
            if kind == "openai_or_stripe_key" and match_text.startswith("pk_live_"):
                continue
            if kind == "private_key":
                is_end = bool(_PEM_END_RE.search(match_text))
                if in_pem:
                    if is_end:
                        in_pem = False
                    continue
                if _PEM_BEGIN_RE.search(match_text) and not is_end:
                    in_pem = True
            findings.append(
                {
                    "file": fp,
                    "line": int(hit.get("line") or 0),
                    "kind": kind,
                }
            )
    findings.sort(key=lambda r: (r["file"], r["line"], r["kind"]))
    return findings, unread


def _evaluate_audit(
    graph: Mapping[str, Any],
    conn: sqlite3.Connection | None,
    include_infra: bool,
    *,
    repo_root: Path | None = None,
    include_tests: bool = False,
) -> dict[str, Any]:
    nodes = [n for n in graph.get("nodes", ()) if isinstance(n, Mapping)]
    edges = [e for e in graph.get("edges", ()) if isinstance(e, Mapping)]
    has_ep_table = conn is not None and _has_table(conn, "entrypoints")

    fe_linked = {
        str(e["source"]) for e in edges if e.get("kind") == "http_request" and e.get("source")
    }
    be_linked = {
        str(e["target"])
        for e in edges
        if e.get("target")
        and (
            e.get("kind") == "http_request"
            or (
                e.get("kind") == "calls"
                and e.get("source")
                and str(e["source"]) != str(e["target"])
            )
        )
    }

    be_candidates = _collect_be_http_entrypoints(conn, graph, has_ep_table)
    dead_fe, unresolved_fe, limitations, api_calls, in_repo_fe_count = _collect_fe_findings(
        nodes,
        fe_linked,
        be_linked,
        conn,
        has_ep_table,
        be_candidates,
        include_infra,
        repo_root=repo_root,
    )

    if _has_indexed_files(graph, conn) and in_repo_fe_count == 0:
        unwired_handlers: list[dict[str, Any]] = []
        limitations.append("0 in-repo frontend callers; unwired_handlers skipped")
    else:
        wired = (
            _fetch_wired_be_symbols(
                conn, [c["symbol_fqname"] for c in be_candidates if c["symbol_fqname"]]
            )
            if conn is not None
            else set()
        )
        has_graph = bool(nodes)
        unwired_handlers = [
            {k: ep[k] for k in ("id", "method", "route", "symbol_fqname", "file", "line")}
            for ep in be_candidates
            if (include_infra or not _is_infra_path(ep["route"]))
            and ep["id"] not in be_linked
            and not (ep["graph_id"] and ep["graph_id"] in be_linked)
            and not (
                not has_graph
                and api_calls
                and any(_route_matches(m, r, ep["method"], ep["route"]) for m, r in api_calls)
            )
            and not (ep["symbol_fqname"] and ep["symbol_fqname"] in wired)
        ]

    dead_fe.sort(key=lambda r: (r["file"], r["line"], r["method"], r["route"], r["id"]))
    unresolved_fe.sort(key=lambda r: (r["file"], r["line"], r["method"], r["route"], r["id"]))
    unwired_handlers.sort(
        key=lambda r: (r["file"], r["line"], r["method"], r["route"], r["symbol_fqname"])
    )
    (
        unprotected_mutating_routes,
        routes_not_determined,
        files_skipped_no_login,
        public_mutating_without_login,
    ) = _collect_unprotected_mutating_routes(conn, has_ep_table)
    potential_secrets, secret_unread = _collect_potential_secrets(
        conn, repo_root, include_tests=include_tests
    )
    index_unread = _load_index_unread_files(conn, include_tests=include_tests)
    deduped_unread: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in [*index_unread, *secret_unread]:
        key = (str(item["file"]), str(item["check"]), str(item["reason"]))
        deduped_unread.setdefault(key, item)
    unread_files = [deduped_unread[k] for k in sorted(deduped_unread)]
    if conn is None:
        not_run = ["secrets", "unprotected_routes"]
    elif repo_root is None:
        not_run = ["secrets"]
    else:
        not_run = []
    raw_diags = graph.get("coverage_diagnostics")
    coverage_diagnostics = [
        dict(d)
        for d in (raw_diags if isinstance(raw_diags, (list, tuple)) else ())
        if isinstance(d, Mapping)
    ]
    for diag in coverage_diagnostics:
        fw = diag.get("framework")
        if fw:
            detail = str(fw)
        else:
            kind = str(diag.get("phase") or "unknown")
            file_path = str(diag.get("file") or "")
            size_bytes = diag.get("size_bytes")
            if file_path and size_bytes is not None:
                detail = f"{kind}: {file_path}, {size_bytes} bytes"
            elif file_path:
                detail = f"{kind}: {file_path}"
            else:
                detail = kind
        limitations.append(
            f"{diag.get('unit_id', 'repo')}: {diag.get('reason', 'unknown')} ({detail})"
        )
    return {
        "include_infra": include_infra,
        "index_db_used": conn is not None,
        "dead_fe_routes": dead_fe,
        "unresolved_fe_routes": unresolved_fe,
        "unwired_handlers": unwired_handlers,
        "unprotected_mutating_routes": unprotected_mutating_routes,
        "routes_not_determined": routes_not_determined,
        "files_skipped_no_login": files_skipped_no_login,
        "public_mutating_routes_in_files_without_login": public_mutating_without_login,
        "potential_secrets": potential_secrets,
        "unread_files": unread_files,
        "files_not_checked": len({str(u["file"]) for u in unread_files}),
        "not_run": not_run,
        "coverage_diagnostics": coverage_diagnostics,
        "limitations": limitations,
        "summary": {
            "dead_fe_routes": len(dead_fe),
            "unwired_handlers": len(unwired_handlers),
            "total_dead_routes": len(dead_fe) + len(unwired_handlers),
            "unprotected_mutating_routes": len(unprotected_mutating_routes),
            "potential_secrets": len(potential_secrets),
        },
    }


def run_ai_audit(
    graph: Mapping[str, Any],
    repo_path: str | Path,
    *,
    cache_dir: str | Path | None = None,
    include_infra: bool = False,
    include_tests: bool = False,
) -> dict[str, Any]:
    """Run AI-code audit diagnostics over ``graph`` and optional ``index.db``.

    Falls back cleanly to ``graph``-only analysis when ``index.db`` is absent.
    """
    repo_root = Path(repo_path)
    index_db = RepoCachePaths.from_repo(repo_root, cache_dir_override=cache_dir).index_db
    if index_db.is_file():
        with IndexStore(index_db, read_only=True) as store:
            return _evaluate_audit(
                graph,
                store.conn,
                include_infra,
                repo_root=repo_root,
                include_tests=include_tests,
            )
    return _evaluate_audit(
        graph, None, include_infra, repo_root=repo_root, include_tests=include_tests
    )
