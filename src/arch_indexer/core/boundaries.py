# SPDX-License-Identifier: FSL-1.1-ALv2
"""Boundary collection, repository-store inference, and Java send-wrapper attribution."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from arch_indexer.core.ast_roles import RefRole
from arch_indexer.core.config_wiring import (
    _URL_LITERAL_RE,
    is_non_host_url_literal,
    is_user_agent_url_literal,
)
from arch_indexer.core.graph_rules import BUILTIN_BOUNDARY_RULES, BoundaryRuleIndex
from arch_indexer.core.module_identity import REVERSE_DOMAIN_TLDS
from arch_indexer.core.rule_engine import BoundaryRule, is_request_call, stored_rule_id
from arch_indexer.enclosing import resolve_enclosing_symbol

_REVERSE_DOMAIN_TLDS = REVERSE_DOMAIN_TLDS
_GLOBAL_HTTP_CALLEES = frozenset({"fetch", "window.fetch", "globalThis.fetch", "self.fetch"})
_GLOBAL_JS_FS_CALLEES = frozenset({"Bun.file", "Bun.write", "Bun.Archive.write"})
_GLOBAL_PY_FS_CALLEES = frozenset({"open"})
_NODE_FS_PACKAGES = frozenset({"node:fs", "node:fs/promises", "fs", "fs/promises"})
_NODE_FS_CALLS = frozenset(
    {
        "readFile",
        "readFileSync",
        "writeFile",
        "writeFileSync",
        "appendFile",
        "appendFileSync",
        "unlink",
        "unlinkSync",
        "rm",
        "rmSync",
        "rmdir",
        "rmdirSync",
        "mkdir",
        "mkdirSync",
        "readdir",
        "readdirSync",
        "copyFile",
        "copyFileSync",
        "rename",
        "renameSync",
        "createReadStream",
        "createWriteStream",
        "open",
        "stat",
        "statSync",
        "access",
        "accessSync",
    }
)
_PATHLIB_IO_METHODS = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "mkdir", "rmdir"}
)
_JS_TS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
_enclosing_symbol = resolve_enclosing_symbol


def _is_js_ts_file(file_path: str, ecos: dict[str, str]) -> bool:
    eco = ecos.get(file_path)
    if eco is not None:
        return eco == "npm"
    return file_path.endswith(_JS_TS_SUFFIXES)


def _graph_token_classifier(
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None,
    classifier: BoundaryRuleIndex | None,
):
    active_classifier = classifier if classifier is not None else BoundaryRuleIndex(rules)

    def classify(token: str, ecosystem: str | None = None) -> tuple[str, str, str, str, str] | None:
        return active_classifier.classify_token_rule(token, ecosystem=ecosystem)

    return classify


_BOUNDARY_PREFIXES = ("ds:", "ext:", "svc:", "res:")


def _dedup_boundary_edges(raw_edges: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse duplicate boundary edges per ``(source, target, kind)``.

    Non-boundary edges are returned unchanged; boundary edges (target prefixed
    with ``ds:``, ``ext:``, ``svc:``, or ``res:``) keep their earliest site as
    ``file``/``line`` and record ``metadata.site_count`` and up to 5 sorted
    ``metadata.sites`` (``path:line``).
    """
    non_boundary: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for edge in raw_edges:
        if edge["target"].startswith(_BOUNDARY_PREFIXES):
            key = (edge["source"], edge["target"], edge["kind"])
            grouped.setdefault(key, []).append(edge)
        else:
            non_boundary.append(edge)

    deduped: list[dict[str, Any]] = list(non_boundary)
    for group in grouped.values():
        group.sort(key=lambda e: (e.get("file") or "", int(e.get("line") or 0)))
        earliest = dict(group[0])
        site_keys = sorted(
            {
                (e["file"], int(e["line"]))
                for e in group
                if e.get("file") and e.get("line") is not None
            }
        )[:5]
        sites = [f"{path}:{line}" for path, line in site_keys]
        meta = dict(earliest.get("metadata") or {})
        meta["site_count"] = len(group)
        meta["sites"] = sites
        earliest["metadata"] = meta
        deduped.append(earliest)
    return deduped


_DUAL_PROPERTY_KINDS: frozenset[str] = frozenset(
    {"queue", "filesystem", "object", "object_store", "file_store"}
)


def boundary_properties(boundary: str, canonical: str, *, kind: str = "") -> tuple[bool, bool]:
    """Return ``(stores_data, leaves_system)`` properties for a boundary."""
    if boundary != "datastore":
        return False, True
    k = kind.strip().lower()
    c = canonical.strip().lower()
    if k in _DUAL_PROPERTY_KINDS and c != "filesystem":
        return True, True
    return True, False


def _boundary_id(boundary: str, canonical: str) -> str:
    """Deterministic graph id for a data store or external sink."""
    return ("ds:" if boundary == "datastore" else "ext:") + canonical


def _record_boundary_evidence(
    boundaries: dict[str, dict[str, Any]],
    classified: tuple[str, str, str, str, str],
    file_path: str,
    line: int,
) -> str:
    boundary, kind, canonical, label, rule_id = classified
    target_id = _boundary_id(boundary, canonical)
    stores_data, leaves_system = boundary_properties(boundary, canonical, kind=kind)
    record = boundaries.setdefault(
        target_id,
        {
            "boundary": boundary,
            "kind": kind,
            "canonical": canonical,
            "label": label,
            "evidence": set(),
            "call_evidence": set(),
            "rule_ids": set(),
            "stores_data": stores_data,
            "leaves_system": leaves_system,
        },
    )
    record["evidence"].add(f"{file_path}:{line}")
    record["rule_ids"].add(rule_id)
    return target_id


def _boundary_candidate(
    source_fqname: str,
    classified: tuple[str, str, str, str, str],
    file_path: str,
    line: int,
    token: str,
) -> dict[str, Any]:
    boundary, kind, canonical, _label, _rule_id = classified
    return {
        "source_fqname": source_fqname,
        "target": _boundary_id(boundary, canonical),
        "boundary": boundary,
        "canonical": canonical,
        "boundary_kind": kind,
        "file": file_path,
        "line": line,
        "token": token,
    }


def _external_root(symbol: str) -> str:
    """Package prefix that identifies a symbol as coming from an external import."""
    parts = [part for part in re.split(r"[./@]", symbol) if part]
    if not parts:
        return ""
    head = parts[0].lower()
    if head in _REVERSE_DOMAIN_TLDS and len(parts) > 1:
        return ".".join(parts[:2]).lower()
    return head


def _is_exception_type_token(token: str) -> bool:
    """Return True when ``token`` names an Exception, Error, or Throwable type."""
    base = token.split("#", 1)[0].split("(", 1)[0].rstrip(".")
    leaf = base.rsplit(".", 1)[-1].rsplit("/", 1)[-1]
    return bool(leaf) and leaf[0].isupper() and leaf.endswith(("Exception", "Error", "Throwable"))


def _is_suppressed_http_site(
    target_id: str, file_path: str, line: int, suppressed_http_sites: set[tuple[str, int]]
) -> bool:
    """Return True when a relative-URL ``api_call`` entrypoint already owns the site."""
    return target_id == "ext:http" and (file_path, int(line)) in suppressed_http_sites


def _is_suppressed_call_edge(
    token: str, kind: str, rule_id: str, request_rules: dict[str, BoundaryRule]
) -> bool:
    """Return True when a classified call token must not emit a boundary edge."""
    request_rule = request_rules.get(rule_id)
    if request_rule is not None and not is_request_call(request_rule, token):
        return True
    return kind in ("http_api", "llm_api") and _is_exception_type_token(token)


def _unwrap_arg_literal(raw: str) -> str | None:
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return None


def _parse_json_value(raw: Any) -> Any:
    if raw is None or isinstance(raw, (list, dict)):
        return raw
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _read_quoted_literal(s: str, start: int) -> tuple[str, int]:
    """Read a quoted JS/TS string literal at ``start``; return ``(value, next_index)``."""
    quote = s[start]
    i = start + 1
    n = len(s)
    buf: list[str] = []
    while i < n:
        ch = s[i]
        if ch == "\\":
            if i + 1 < n:
                buf.append(s[i + 1])
                i += 2
                continue
            i += 1
            break
        if ch == quote:
            return "".join(buf), i + 1
        buf.append(ch)
        i += 1
    return "".join(buf), n


def _extract_object_literal_kwargs(text: str, kwarg_names: set[str]) -> list[str]:
    """Extract top-level string-literal property values from a JS/TS object-literal argument."""
    s = text.lstrip()
    if not s.startswith("{"):
        return []
    results: list[str] = []
    n = len(s)
    i = 1
    depth = 1
    expect_key = True
    while i < n and depth > 0:
        ch = s[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "/":
                nl = s.find("\n", i + 2)
                i = n if nl == -1 else nl + 1
                continue
            if nxt == "*":
                end = s.find("*/", i + 2)
                i = n if end == -1 else end + 2
                continue
        if depth == 1 and expect_key:
            expect_key = False
            key: str | None = None
            if ch in ("'", '"'):
                key, i = _read_quoted_literal(s, i)
            elif ch.isalpha() or ch in ("_", "$"):
                j = i + 1
                while j < n and (s[j].isalnum() or s[j] in ("_", "$")):
                    j += 1
                key = s[i:j]
                i = j
            if key is not None:
                while i < n and s[i] in (" ", "\t", "\r", "\n"):
                    i += 1
                if i < n and s[i] == ":":
                    i += 1
                    while i < n and s[i] in (" ", "\t", "\r", "\n"):
                        i += 1
                    if i < n and s[i] in ("'", '"'):
                        val, i = _read_quoted_literal(s, i)
                        val_s = val.strip()
                        if key in kwarg_names and val_s:
                            results.append(val_s)
                continue
        if ch in ("'", '"', "`"):
            _, i = _read_quoted_literal(s, i)
            continue
        if ch in ("{", "[", "("):
            depth += 1
        elif ch in ("}", "]", ")"):
            depth -= 1
        elif ch == "," and depth == 1:
            expect_key = True
        i += 1
    return results


def _resolve_arg_value(
    item: dict[str, Any], file_path: str, literal_consts: dict[tuple[str, str], str]
) -> str | None:
    arg_kind = item.get("kind")
    arg_text = str(item.get("text") or "")
    if arg_kind == "literal":
        return _unwrap_arg_literal(arg_text)
    if arg_kind == "ref":
        return literal_consts.get((file_path, arg_text.strip()))
    return None


def collect_call_arg_site_overrides(
    fact_rows: list[dict[str, Any]],
    *,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    classifier: BoundaryRuleIndex | None = None,
    eco_by_file: dict[str, str | None] | None = None,
) -> dict[tuple[str, int], tuple[tuple[str, str, str, str, str], str]]:
    """Classify ``call`` facts matching ``call_arg`` boundary rules by ``(file_path, line)``."""
    active_rules = BUILTIN_BOUNDARY_RULES if rules is None else tuple(rules)
    call_arg_rules = [r for r in active_rules if r.match_type == "call_arg"]
    if not call_arg_rules or not fact_rows:
        return {}

    kwarg_names = {kw for r in call_arg_rules for kw in r.kwarg_names} or {"service_name"}
    active_classifier = classifier if classifier is not None else BoundaryRuleIndex(active_rules)
    ecos = eco_by_file or {}

    literal_consts: dict[tuple[str, str], str] = {}
    for fact in fact_rows:
        if fact.get("kind") != "literal_const":
            continue
        name = str(fact.get("name_text") or "").strip()
        if not name:
            continue
        payload = _parse_json_value(fact.get("args_json"))
        if isinstance(payload, dict) and isinstance(payload.get("value"), str):
            literal_consts[(str(fact["file_path"]), name)] = payload["value"]

    overrides: dict[tuple[str, int], tuple[tuple[str, str, str, str, str], str]] = {}
    for fact in fact_rows:
        if fact.get("kind") != "call":
            continue
        args = _parse_json_value(fact.get("args_json"))
        if not isinstance(args, list) or not args:
            continue
        file_path = str(fact["file_path"])
        candidates: list[str] = []
        for item in args:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if isinstance(name, str) and name in kwarg_names:
                val = _resolve_arg_value(item, file_path, literal_consts)
                if val:
                    candidates.append(val)
        for item in args:
            if isinstance(item, dict) and item.get("kind") == "other":
                candidates.extend(
                    _extract_object_literal_kwargs(str(item.get("text") or ""), kwarg_names)
                )
        for item in args:
            if isinstance(item, dict) and item.get("pos") == 0 and not item.get("name"):
                val = _resolve_arg_value(item, file_path, literal_consts)
                if val:
                    candidates.append(val)
        if not candidates:
            continue

        line = int(fact["line"])
        eco = ecos.get(file_path)
        matched = False
        for candidate in candidates:
            for callee in (fact.get("name_fqname"), fact.get("name_text")):
                callee_s = str(callee or "").strip()
                if not callee_s:
                    continue
                classified = active_classifier.classify_call_arg_rule(
                    callee_s, candidate, ecosystem=eco
                )
                if classified is not None:
                    overrides[(file_path, line)] = (classified, callee_s)
                    matched = True
                    break
            if matched:
                break
    return overrides


_GO_HTTP_NEW_REQUEST_SYMS: frozenset[str] = frozenset(
    {"net/http.NewRequest", "net/http.NewRequestWithContext"}
)
_GO_HTTP_SEND_METHOD_SUFFIXES: tuple[str, ...] = (".Do", ".RoundTrip")
_GO_LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})


def _is_go_http_send_callee(
    sym: str,
    file_path: str,
    go_http_files: set[str],
    args: list[Any] | None = None,
) -> bool:
    """Return True when ``sym`` is a ``Do``/``RoundTrip`` call in a ``net/http`` file."""
    if file_path not in go_http_files or not sym.endswith(_GO_HTTP_SEND_METHOD_SUFFIXES):
        return False
    if sym.startswith("net/http."):
        return True
    if sym.startswith("sync."):
        return False
    return bool(
        args is not None
        and len(args) == 1
        and isinstance(args[0], dict)
        and args[0].get("kind") == "ref"
    )


def _json_list_safe(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if not isinstance(raw, str) or not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


def _json_dict_safe(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _extract_go_newrequest_host(
    callee: str,
    args: list[Any],
    file_path: str,
    const_urls_by_file: dict[str, dict[str, str]],
) -> str | None:
    """Extract a host from a literal or constant URL argument, or None if dynamic."""
    url_pos = 2 if callee == "net/http.NewRequestWithContext" else 1
    url_arg = next((a for a in args if isinstance(a, dict) and a.get("pos") == url_pos), None)
    if url_arg is None:
        return None
    kind = url_arg.get("kind")
    text = str(url_arg.get("text") or "")
    candidate_texts: list[str] = []
    if kind == "literal":
        candidate_texts.append(text)
    elif kind == "ref":
        const_val = const_urls_by_file.get(file_path, {}).get(text)
        if const_val is not None:
            candidate_texts.append(const_val)
    elif kind == "other":
        candidate_texts.append(text)
        file_consts = const_urls_by_file.get(file_path, {})
        for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", text):
            if ident in file_consts:
                candidate_texts.append(file_consts[ident])
    for cand in candidate_texts:
        if is_user_agent_url_literal(cand):
            continue
        m = _URL_LITERAL_RE.search(cand)
        if not m:
            continue
        if is_non_host_url_literal(m.group(0), full_literal=cand):
            continue
        parsed = urlparse(m.group(0))
        if parsed.hostname:
            host = parsed.hostname.lower()
            return None if host in _GO_LOCAL_HOSTS else host
    return None


def _go_newrequest_url_var(callee: str, args: list[Any]) -> str | None:
    """Name the variable that carries the URL, when the URL is a plain variable."""
    url_pos = 2 if callee == "net/http.NewRequestWithContext" else 1
    url_arg = next((a for a in args if isinstance(a, dict) and a.get("pos") == url_pos), {})
    text = str(url_arg.get("text") or "")
    return text if url_arg.get("kind") == "ref" and text.isidentifier() else None


def _analyze_go_new_request_sites(
    fact_rows: Iterable[dict[str, Any]],
    ref_rows: Iterable[dict[str, Any]],
    unresolved_rows: Iterable[dict[str, Any]],
    go_http_files: set[str],
) -> tuple[
    set[tuple[str, int]],
    set[tuple[str, int]],
    dict[tuple[str, int], tuple[str | None, str | None]],
]:
    """Prove which Go ``net/http.NewRequest*`` calls are sent via ``Do``/``RoundTrip``.

    Returns ``(proved_sites, suppressed_do_sites, hosts_by_site)``; the last maps a site to its
    host and to the variable that carries its URL.
    """
    const_urls_by_file: dict[str, dict[str, str]] = {}
    calls_by_enclosing: dict[str, list[dict[str, Any]]] = {}
    go_calls: list[dict[str, Any]] = []
    calls_by_callee: dict[str, list[dict[str, Any]]] = {}
    ref_callee_at_site: dict[tuple[str, int], str] = {}

    for row in ref_rows:
        fp = str(row.get("file_path") or "")
        if fp.endswith(".go") and not fp.endswith("_test.go") and row.get("ref_kind") == "call":
            sym = str(row.get("symbol_fqname") or "")
            if sym.endswith(_GO_HTTP_SEND_METHOD_SUFFIXES):
                ref_callee_at_site[(fp, int(row.get("line") or 0))] = sym
    for row in unresolved_rows:
        fp = str(row.get("file_path") or "")
        if fp.endswith(".go") and not fp.endswith("_test.go") and row.get("ref_kind") == "call":
            sym = str(row.get("raw_symbol") or "")
            if sym.endswith(_GO_HTTP_SEND_METHOD_SUFFIXES):
                ref_callee_at_site.setdefault((fp, int(row.get("line") or 0)), sym)

    for fact in fact_rows:
        fp = str(fact.get("file_path") or "")
        if not fp.endswith(".go") or fp.endswith("_test.go"):
            continue
        fkind = fact.get("kind")
        if fkind == "literal_const":
            extra = _json_dict_safe(fact.get("args_json"))
            val = extra.get("value")
            if isinstance(val, str):
                name_fq = str(fact.get("name_fqname") or "")
                short = name_fq.rsplit(".", 1)[-1] if name_fq else ""
                if short:
                    const_urls_by_file.setdefault(fp, {})[short] = val
        elif fkind == "call":
            line_no = int(fact.get("line") or 0)
            callee = str(fact.get("name_fqname") or "")
            if not callee:
                callee = ref_callee_at_site.get((fp, line_no), "")
            parsed_call = {
                "file_path": fp,
                "line": line_no,
                "callee": callee,
                "enclosing": str(fact.get("enclosing_fqname") or ""),
                "args": _json_list_safe(fact.get("args_json")),
                "params": list(
                    _json_dict_safe(fact.get("extra_json")).get("enclosing_params") or ()
                ),
            }
            go_calls.append(parsed_call)
            calls_by_callee.setdefault(callee, []).append(parsed_call)
            if parsed_call["enclosing"]:
                calls_by_enclosing.setdefault(parsed_call["enclosing"], []).append(parsed_call)

    # 1. Fixed-point: which functions send a parameter via http.Client.Do / RoundTrip?
    send_param_indices: dict[str, set[int]] = {}
    for call in go_calls:
        enc = call["enclosing"]
        if not enc or not _is_go_http_send_callee(
            call["callee"], call["file_path"], go_http_files, call["args"]
        ):
            continue
        args = call["args"]
        if not args or not isinstance(args[0], dict) or args[0].get("kind") != "ref":
            continue
        arg_name = str(args[0].get("text") or "")
        if arg_name in call["params"]:
            send_param_indices.setdefault(enc, set()).add(call["params"].index(arg_name))

    for _ in range(_SEND_WRAPPER_MAX_DEPTH):
        changed = False
        for call in go_calls:
            enc = call["enclosing"]
            p_indices = send_param_indices.get(call["callee"])
            if not enc or not p_indices:
                continue
            args = call["args"]
            for p_idx in p_indices:
                arg = next((a for a in args if isinstance(a, dict) and a.get("pos") == p_idx), None)
                if arg is None or arg.get("kind") != "ref":
                    continue
                arg_name = str(arg.get("text") or "")
                if arg_name in call["params"]:
                    enc_idx = call["params"].index(arg_name)
                    if enc_idx not in send_param_indices.get(enc, ()):
                        send_param_indices.setdefault(enc, set()).add(enc_idx)
                        changed = True
        if not changed:
            break

    def _is_local_newreq_arg(arg: Any, enclosing_params: list[str]) -> bool:
        if not isinstance(arg, dict) or arg.get("kind") != "ref" or arg.get("ref_fqname"):
            return False
        return str(arg.get("text") or "") not in enclosing_params

    def _is_call_arg_of(arg: Any, send_call: dict[str, Any], callee_call: dict[str, Any]) -> bool:
        """True when ``arg`` is the very call ``callee_call``, e.g. ``c.Do(build())``."""
        if not isinstance(arg, dict) or arg.get("kind") != "other":
            return False
        if send_call["file_path"] != callee_call["file_path"]:
            return False
        if callee_call["line"] < send_call["line"]:
            return False
        short = re.escape(callee_call["callee"].rsplit(".", 1)[-1])
        text = str(arg.get("text") or "")
        return re.fullmatch(rf"(?:[\w.]*\.)?{short}\s*\(.*\)", text, re.S) is not None

    # 2. Identify functions that send a request returned from a callee (transitively).
    def _func_sends_callee_return(callee_fq: str, seen: set[str] | None = None) -> bool:
        visited = seen or set()
        if not callee_fq or callee_fq in visited:
            return False
        visited.add(callee_fq)
        for call in calls_by_callee.get(callee_fq, ()):
            caller = call["enclosing"]
            if not caller:
                continue
            caller_calls = calls_by_enclosing.get(caller, ())
            # Direct Do/RoundTrip in caller on return value or after calling callee_fq
            for other in caller_calls:
                o_args = other["args"]
                if _is_go_http_send_callee(
                    other["callee"], other["file_path"], go_http_files, o_args
                ):
                    if (
                        o_args
                        and isinstance(o_args[0], dict)
                        and (
                            o_args[0].get("ref_fqname") == callee_fq
                            or _is_call_arg_of(o_args[0], other, call)
                            or (
                                other["line"] >= call["line"]
                                and _is_local_newreq_arg(o_args[0], call["params"])
                            )
                        )
                    ):
                        return True
                elif other["callee"] in send_param_indices:
                    for p_idx in send_param_indices[other["callee"]]:
                        arg = next(
                            (a for a in o_args if isinstance(a, dict) and a.get("pos") == p_idx),
                            None,
                        )
                        if arg and (
                            arg.get("ref_fqname") == callee_fq
                            or _is_call_arg_of(arg, other, call)
                            or (
                                other["line"] >= call["line"]
                                and _is_local_newreq_arg(arg, call["params"])
                            )
                        ):
                            return True
            if _func_sends_callee_return(caller, visited):
                return True
        return False

    proved_sites: set[tuple[str, int]] = set()
    suppressed_do_sites: set[tuple[str, int]] = set()
    hosts_by_site: dict[tuple[str, int], tuple[str | None, str | None]] = {}

    # Suppress Do/RoundTrip when sending an httptest.NewRequest built in the same function.
    for _enc, enc_calls in calls_by_enclosing.items():
        has_httptest = any(c["callee"] == "net/http/httptest.NewRequest" for c in enc_calls)
        has_net_http_newreq = any(
            c["file_path"] in go_http_files and c["callee"] in _GO_HTTP_NEW_REQUEST_SYMS
            for c in enc_calls
        )
        if has_httptest and not has_net_http_newreq:
            for c in enc_calls:
                if _is_go_http_send_callee(c["callee"], c["file_path"], go_http_files, c["args"]):
                    suppressed_do_sites.add((c["file_path"], c["line"]))

    for call in go_calls:
        fp = call["file_path"]
        if fp not in go_http_files or call["callee"] not in _GO_HTTP_NEW_REQUEST_SYMS:
            continue
        enc = call["enclosing"]
        enc_calls = calls_by_enclosing.get(enc, ()) if enc else ()
        same_func_do_sites: list[tuple[str, int]] = []
        sent_in_or_via_func = False
        has_serve_http = any(c["callee"].endswith(".ServeHTTP") for c in enc_calls)
        for other in enc_calls:
            if other["line"] < call["line"]:
                continue
            o_args = other["args"]
            if _is_go_http_send_callee(other["callee"], other["file_path"], go_http_files, o_args):
                if o_args and _is_local_newreq_arg(o_args[0], call["params"]):
                    sent_in_or_via_func = True
                    same_func_do_sites.append((other["file_path"], other["line"]))
            elif other["callee"] in send_param_indices:
                for p_idx in send_param_indices[other["callee"]]:
                    arg = next(
                        (a for a in o_args if isinstance(a, dict) and a.get("pos") == p_idx),
                        None,
                    )
                    if _is_local_newreq_arg(arg, call["params"]):
                        sent_in_or_via_func = True
                        break

        if has_serve_http and not sent_in_or_via_func:
            continue
        if not sent_in_or_via_func and not (enc and _func_sends_callee_return(enc)):
            continue

        site = (fp, call["line"])
        proved_sites.add(site)
        suppressed_do_sites.update(same_func_do_sites)
        hosts_by_site[site] = (
            _extract_go_newrequest_host(call["callee"], call["args"], fp, const_urls_by_file),
            _go_newrequest_url_var(call["callee"], call["args"]),
        )

    return proved_sites, suppressed_do_sites, hosts_by_site


def _is_shadowed_fetch_call(
    fact: dict[str, Any],
    symbols_by_fqname: dict[str, dict[str, Any]],
) -> bool:
    """Return True when a bare ``fetch(...)`` call is shadowed by a local or module binding."""
    extra = _json_dict_safe(fact.get("extra_json"))
    params = extra.get("enclosing_params")
    if isinstance(params, list) and "fetch" in params:
        return True
    name_fq = str(fact.get("name_fqname") or "")
    sym = symbols_by_fqname.get(name_fq)
    if sym is None:
        return False
    if sym.get("kind") == "method":
        return False
    if "." in name_fq:
        parent = symbols_by_fqname.get(name_fq.rsplit(".", 1)[0])
        if parent is not None and parent.get("kind") == "class":
            return False
    return True


def _collect_boundaries(
    ref_rows: list[dict[str, Any]],
    unresolved_rows: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    *,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    classifier: BoundaryRuleIndex | None = None,
    eco_by_file: dict[str, str | None] | None = None,
    suppressed_http_sites: set[tuple[str, int]] | None = None,
    call_arg_overrides: dict[tuple[str, int], tuple[tuple[str, str, str, str, str], str]]
    | None = None,
    fact_rows: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Detect data stores/sinks and symbol-to-boundary candidates.

    ``type`` and ``import`` references add evidence only and never emit edge candidates.
    When the matched rule lists ``request_calls``, only those calls emit candidates; other
    uses of the client (builders, config, response handling) add evidence only.
    Legacy ``unresolved_refs`` with ``ref_kind IS NULL`` at a ``(file_path, line)`` where
    ``references`` has a ``type``/``import`` row are likewise suppressed from edge emission.
    Classification depends only on ``(token, ecosystem)`` for the given rules, so results
    are memoized in a ``BoundaryRuleIndex`` shared across the ``build_graph`` run.
    """
    boundaries: dict[str, dict[str, Any]] = {}
    candidates: list[dict[str, Any]] = []
    ecos = eco_by_file or {}
    suppressed_http = suppressed_http_sites or set()
    site_overrides = call_arg_overrides or {}
    seen_call_arg_sites: set[tuple[str, int]] = set()
    classify = _graph_token_classifier(rules, classifier)
    active_rules = BUILTIN_BOUNDARY_RULES if rules is None else tuple(rules)
    request_rules = {stored_rule_id(rule): rule for rule in active_rules if rule.request_calls}
    type_import_sites = {
        (row["file_path"], int(row["line"]))
        for row in ref_rows
        if row.get("ref_kind") in ("type", "import")
    }
    shadowed_fetch_sites = {
        (str(fact["file_path"]), int(fact["line"]))
        for fact in (fact_rows or ())
        if fact.get("kind") == "call"
        and str(fact.get("name_text") or "").strip() == "fetch"
        and _is_shadowed_fetch_call(fact, symbols_by_fqname)
    }

    def consider(
        token: str,
        file_path: str,
        line: int,
        *,
        ref_kind: str | None,
        ref_role: str | None = None,
        allow_edge: bool,
        classify_as: str | None = None,
    ) -> None:
        override = site_overrides.get((file_path, int(line)))
        is_override = override is not None and (
            token == override[1]
            or token.startswith((f"{override[1]}.", f"{override[1]}("))
            or token.endswith(f".{override[1]}")
            or f".{override[1]}." in token
            or f".{override[1]}(" in token
        )
        if is_override:
            classified = override[0]
        else:
            effective_token = classify_as or (
                "fetch"
                if token in _GLOBAL_HTTP_CALLEES and _is_js_ts_file(file_path, ecos)
                else token
            )
            classified = classify(effective_token, ecos.get(file_path))
        if classified is None:
            return
        boundary, kind, canonical, _label, rule_id = classified
        target_id = _boundary_id(boundary, canonical)
        if _is_suppressed_http_site(target_id, file_path, line, suppressed_http):
            return
        _record_boundary_evidence(boundaries, classified, file_path, line)

        if not allow_edge:
            return
        is_constructor_only = False
        if ref_role is not None and ref_role != RefRole.UNKNOWN:
            allowed_roles = (
                (RefRole.METHOD_CALL, RefRole.CONSTRUCTOR_CALL)
                if is_override
                else (RefRole.METHOD_CALL,)
            )
            if ref_role not in allowed_roles:
                if ref_role == RefRole.CONSTRUCTOR_CALL:
                    is_constructor_only = True
                else:
                    return
        else:
            if ref_kind in ("type", "import"):
                return
            if ref_kind != "call" and file_path.endswith(_CALL_ONLY_BOUNDARY_SUFFIXES):
                return
            if ref_kind is not None and ref_kind != "call" and file_path.endswith(".py"):
                return
        if _is_suppressed_call_edge(classify_as or token, kind, rule_id, request_rules):
            return
        if ref_kind is None and (file_path, int(line)) in type_import_sites:
            return
        boundaries[target_id].setdefault("call_evidence", set()).add(f"{file_path}:{line}")
        if is_constructor_only:
            return
        if is_override:
            seen_call_arg_sites.add((file_path, int(line)))

        symbol = _enclosing_symbol(symbols_by_file, file_path, line)
        if symbol is not None:
            cand = _boundary_candidate(symbol["fqname"], classified, file_path, line, token)
            site = (file_path, int(line))
            if site in go_new_request_hosts:
                cand["go_newrequest_host_checked"] = True
                cand["go_newrequest_host"], cand["go_newrequest_url_var"] = go_new_request_hosts[
                    site
                ]
            candidates.append(cand)

    external_roots = {_external_root(row["raw_symbol"]) for row in unresolved_rows}
    # `import fs from "node:fs"` binds the same module as `"fs"`; register the bare root
    # so `fs.writeFileSync(...)` is treated like it is for a plain `"fs"` import.
    external_roots |= {
        _external_root(raw[len("node:") :])
        for raw in (str(row["raw_symbol"]) for row in unresolved_rows)
        if raw.startswith("node:")
    }
    node_fs_files: set[str] = set()
    pathlib_files: set[str] = set()
    go_http_files: set[str] = set()
    for row in unresolved_rows:
        if row.get("ref_kind") != "import":
            continue
        raw = str(row.get("raw_symbol") or "")
        fp = row["file_path"]
        if raw in _NODE_FS_PACKAGES or raw.startswith(("node:fs/", "fs/")):
            node_fs_files.add(fp)
        elif raw == "pathlib" or raw.startswith("pathlib."):
            pathlib_files.add(fp)
        elif fp.endswith(".go") and not fp.endswith("_test.go") and raw == "net/http":
            go_http_files.add(fp)
    if fact_rows:
        for fact in fact_rows:
            if fact.get("kind") != "import":
                continue
            fp = str(fact.get("file_path") or "")
            if (
                fp.endswith(".go")
                and not fp.endswith("_test.go")
                and str(fact.get("name_fqname") or "") == "net/http"
            ):
                go_http_files.add(fp)

    go_proved_newreq_sites, go_suppressed_do_sites, go_new_request_hosts = (
        _analyze_go_new_request_sites(fact_rows or (), ref_rows, unresolved_rows, go_http_files)
        if go_http_files and fact_rows
        else (set(), set(), {})
    )

    for row in ref_rows:
        fqname = row["symbol_fqname"]
        if fqname in symbols_by_fqname:
            continue
        fp = row["file_path"]
        line_no = int(row["line"])
        if fqname == "fetch" and (fp, line_no) in shadowed_fetch_sites:
            continue
        if fp.endswith(".go") and (
            (
                (fp, line_no) in go_suppressed_do_sites
                and str(fqname).endswith(_GO_HTTP_SEND_METHOD_SUFFIXES)
            )
            or (fp.endswith("_test.go") and str(fqname).startswith("net/http."))
        ):
            continue
        ref_kind = row.get("ref_kind")
        classify_as: str | None = None
        should_consider = _external_root(fqname) in external_roots or (
            fp.endswith(".cs") and fqname.startswith("System.Net.Http.")
        )
        if ref_kind == "call":
            if _is_js_ts_file(fp, ecos) and (
                fqname in _GLOBAL_HTTP_CALLEES or fqname in _GLOBAL_JS_FS_CALLEES
            ):
                should_consider = True
            elif _is_js_ts_file(fp, ecos) and fp in node_fs_files and fqname in _NODE_FS_CALLS:
                should_consider = True
                classify_as = f"node:fs.{fqname}"
            elif fp.endswith(".py") and fqname in _GLOBAL_PY_FS_CALLEES:
                should_consider = True
                classify_as = "python.open"
            elif (
                fp.endswith(".py")
                and fp in pathlib_files
                and "." in fqname
                and fqname.rsplit(".", 1)[-1] in _PATHLIB_IO_METHODS
            ):
                should_consider = True
                classify_as = "python.pathlib.io"
        if classify_as is not None and classify(fqname, ecos.get(fp)) is not None:
            classify_as = None
        if should_consider:
            consider(
                fqname,
                fp,
                line_no,
                ref_kind=ref_kind,
                ref_role=row.get("ref_role"),
                allow_edge=True,
                classify_as=classify_as,
            )
    for row in unresolved_rows:
        raw_sym = row["raw_symbol"]
        fp = row["file_path"]
        line_no = int(row["line"])
        if fp.endswith(".go") and (
            (
                (fp, line_no) in go_suppressed_do_sites
                and str(raw_sym).endswith(_GO_HTTP_SEND_METHOD_SUFFIXES)
            )
            or (fp.endswith("_test.go") and str(raw_sym).startswith("net/http."))
        ):
            continue
        rk = row.get("ref_kind")
        if raw_sym == "fetch" and (fp, line_no) in shadowed_fetch_sites:
            continue
        b_sym = row.get("boundary_symbol")
        if (
            b_sym is None
            and rk == "call"
            and raw_sym in _GO_HTTP_NEW_REQUEST_SYMS
            and (fp, line_no) in go_proved_newreq_sites
            and classify(raw_sym, ecos.get(fp)) is None
        ):
            b_sym = "net/http.Client.Do"
        consider(
            raw_sym,
            fp,
            line_no,
            ref_kind=rk,
            ref_role=row.get("ref_role"),
            allow_edge=True,
            classify_as=b_sym,
        )
    for (file_path, line), (classified, callee) in site_overrides.items():
        if (file_path, line) in seen_call_arg_sites:
            continue
        boundary, kind, canonical, _label, rule_id = classified
        target_id = _boundary_id(boundary, canonical)
        if _is_suppressed_http_site(target_id, file_path, line, suppressed_http):
            continue
        if _is_suppressed_call_edge(callee, kind, rule_id, request_rules):
            continue
        _record_boundary_evidence(boundaries, classified, file_path, line)
        boundaries[target_id].setdefault("call_evidence", set()).add(f"{file_path}:{line}")
        symbol = _enclosing_symbol(symbols_by_file, file_path, line)
        if symbol is not None:
            candidates.append(
                _boundary_candidate(symbol["fqname"], classified, file_path, line, callee)
            )
    return boundaries, candidates


# A send wrapper is at most this many in-repo methods deep: the method that issues the
# request call plus up to two parameter-forwarding layers above it.
_SEND_WRAPPER_MAX_DEPTH = 3

# A request-call hit: the classified boundary tuple plus the token that triggered it.
_SendWrapperHit = tuple[tuple[str, str, str, str, str], str]


def _forwards_enclosing_param(fact: dict[str, Any]) -> bool:
    """True when a call fact passes one of its enclosing method's parameters as a bare argument."""
    try:
        extra = json.loads(fact.get("extra_json") or "{}")
        args = json.loads(fact.get("args_json") or "[]")
    except (TypeError, ValueError):
        return False
    params = set(extra.get("enclosing_params") or ()) if isinstance(extra, dict) else set()
    if not params or not isinstance(args, list):
        return False
    return any(
        isinstance(arg, dict) and arg.get("kind") == "ref" and arg.get("text") in params
        for arg in args
    )


def _java_send_wrapper_candidates(
    fact_rows: list[dict[str, Any]],
    ref_rows: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    *,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    classifier: BoundaryRuleIndex | None = None,
    eco_by_file: dict[str, str | None] | None = None,
    boundaries: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Attribute requests issued inside in-repo Java wrappers to the wrappers' callers.

    Applies to any boundary rule defining ``request_calls``; only Java call facts
    participate, so the allowlists on the Python and Go client rules gate direct edges
    only.
    A wrapper is an in-repo Java method whose call fact hits one of a rule's
    ``request_calls`` and passes one of the method's own parameters as an argument
    (``OtdsRestClient.send(request, action)`` -> ``HttpClient.send(request, ...)``). Methods
    that forward a parameter into a wrapper are wrappers too, up to
    ``_SEND_WRAPPER_MAX_DEPTH`` levels. Every in-repo Java ``call`` reference to a wrapper
    from another symbol emits a boundary candidate for each distinct request target the
    wrapper reaches at the call site, so the caller owns the boundary edge.
    The candidate token stays the request call so edge kinds match the direct case.
    """
    active_rules = BUILTIN_BOUNDARY_RULES if rules is None else tuple(rules)
    request_rules = {stored_rule_id(rule): rule for rule in active_rules if rule.request_calls}
    if not request_rules:
        return []
    classify = _graph_token_classifier(rules, classifier)
    ecos = eco_by_file or {}

    forwarding_calls: list[dict[str, Any]] = [
        fact
        for fact in fact_rows
        if fact.get("kind") == "call"
        and str(fact.get("file_path") or "").endswith(_JAVA_SOURCE_SUFFIXES)
        and fact.get("name_fqname")
        and fact.get("enclosing_fqname") in symbols_by_fqname
        and _forwards_enclosing_param(fact)
    ]

    wrappers: dict[str, dict[_SendWrapperHit, None]] = {}
    for fact in forwarding_calls:
        token = str(fact["name_fqname"])
        classified = classify(token, ecos.get(fact["file_path"]))
        if classified is None:
            continue
        rule = request_rules.get(classified[4])
        if rule is None or not is_request_call(rule, token):
            continue
        hits = wrappers.setdefault(str(fact["enclosing_fqname"]), {})
        hits.setdefault((classified, token), None)

    frontier = {enclosing: dict(hits) for enclosing, hits in wrappers.items()}
    for _ in range(_SEND_WRAPPER_MAX_DEPTH - 1):
        layer: dict[str, dict[_SendWrapperHit, None]] = {}
        for fact in forwarding_calls:
            enclosing = str(fact["enclosing_fqname"])
            known = wrappers.get(enclosing, {})
            for hit in frontier.get(str(fact["name_fqname"]), {}):
                if hit not in known:
                    layer.setdefault(enclosing, {}).setdefault(hit, None)
        if not layer:
            break
        for enclosing, hits in layer.items():
            wrappers.setdefault(enclosing, {}).update(hits)
        frontier = layer

    candidates: list[dict[str, Any]] = []
    for row in ref_rows:
        wrapper = row["symbol_fqname"]
        hits = wrappers.get(wrapper)
        if not hits or row.get("ref_kind") != "call":
            continue
        file_path = row["file_path"]
        if not file_path.endswith(_JAVA_SOURCE_SUFFIXES):
            continue
        line = int(row["line"])
        symbol = _enclosing_symbol(symbols_by_file, file_path, line)
        if symbol is None or symbol["fqname"] == wrapper:
            continue
        for hit in hits:
            (boundary, kind, canonical, label, rule_id), token = hit
            target_id = _boundary_id(boundary, canonical)
            if boundaries is not None:
                stores_data, leaves_system = boundary_properties(boundary, canonical, kind=kind)
                rec = boundaries.setdefault(
                    target_id,
                    {
                        "boundary": boundary,
                        "kind": kind,
                        "canonical": canonical,
                        "label": label,
                        "evidence": set(),
                        "rule_ids": set(),
                        "stores_data": stores_data,
                        "leaves_system": leaves_system,
                    },
                )
                rec["evidence"].add(f"{file_path}:{line}")
                rec["rule_ids"].add(rule_id)
            candidates.append(
                {
                    "source_fqname": symbol["fqname"],
                    "target": target_id,
                    "boundary": boundary,
                    "canonical": canonical,
                    "boundary_kind": kind,
                    "file": file_path,
                    "line": line,
                    "token": token,
                    "via": wrapper,
                }
            )
    return candidates


_SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
_SQL_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_SQL_CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:[\"`]?[a-zA-Z_][\w$]*[\"`]?\.)?[\"`]?([a-zA-Z_][\w$]*)[\"`]?\s*\(",
    re.IGNORECASE,
)
_SQL_VECTOR_COL_RE = re.compile(
    r"(?:^|,)\s*[\"`]?[a-zA-Z_][\w$]*[\"`]?\s+(?:public\.|pg_catalog\.)?(?:vector|halfvec|sparsevec)\b",
    re.IGNORECASE | re.MULTILINE,
)
_SQL_ALTER_VECTOR_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?"
    r"(?:[\"`]?[a-zA-Z_][\w$]*[\"`]?\.)?[\"`]?([a-zA-Z_][\w$]*)[\"`]?\s+"
    r"(?:ADD|ALTER)\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[\"`]?[a-zA-Z_][\w$]*[\"`]?\s+"
    r"(?:(?:TYPE|SET\s+DATA\s+TYPE)\s+)?(?:public\.|pg_catalog\.)?(?:vector|halfvec|sparsevec)\b",
    re.IGNORECASE,
)
_JPA_VECTOR_COL_RE = re.compile(
    r"""@Column\s*\([^)]*\bcolumnDefinition\s*=\s*["'][^"']*\b(?:vector|halfvec|sparsevec)\b[^"']*["']""",
    re.IGNORECASE,
)
_JPA_TABLE_NAME_RE = re.compile(r"""@Table\s*\([^)]*\bname\s*=\s*["']([^"']+)["']""")
_JPA_SOURCE_SUFFIXES = (".java", ".kt")
_JAVA_SOURCE_SUFFIXES = (".java",)
# SCIP Java reports a declared type occurrence as a plain read; keep accepting the
# derived ``type`` kind for producers that do set it.
_DECL_REF_KINDS = ("type", "read")
# scip-java gives every method/constructor occurrence a ``().`` descriptor, so a Java
# reference that is not ``call`` (field/param/return type, annotation, qualifier,
# instanceof) never issues a boundary request and emits evidence only.
_CALL_ONLY_BOUNDARY_SUFFIXES = (".java", ".go", ".rs", ".cs")
_SPRING_DATA_REPO_PREFIXES = (
    "org.springframework.data.repository.",
    "org.springframework.data.jpa.repository.",
)


def _extract_vector_tables_from_sql(text: str) -> set[str]:
    """Return lowercased table names that declare a pgvector column in SQL."""
    cleaned = _SQL_BLOCK_COMMENT_RE.sub(" ", _SQL_LINE_COMMENT_RE.sub(" ", text))
    tables: set[str] = set()
    for m in _SQL_CREATE_TABLE_RE.finditer(cleaned):
        tname = m.group(1).lower()
        idx = m.end()
        depth = 1
        while idx < len(cleaned) and depth > 0:
            ch = cleaned[idx]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            idx += 1
        body = cleaned[m.end() : idx - 1]
        if _SQL_VECTOR_COL_RE.search(body):
            tables.add(tname)
    for m in _SQL_ALTER_VECTOR_RE.finditer(cleaned):
        tables.add(m.group(1).lower())
    return tables


def _repo_declares_vector_entity(header: str, vector_entities: set[str]) -> bool:
    """Return True if the repository declaration header names a vector entity."""
    if not re.search(r"\b(?:extends|implements)\b|:", header):
        return False
    for gen in re.finditer(r"<([^<>]+)>", header):
        for arg in re.split(r"[,\s]+", gen.group(1).strip()):
            if arg and arg in vector_entities:
                return True
    return False


_MAX_BOUNDARY_SCAN_BYTES = 2 * 1024 * 1024
_DECL_HEADER_RE = re.compile(r"\b(?:class|interface)\s+(\w+)\b")


def _declaration_headers_by_name(src_text: str) -> dict[str, str]:
    """Map each declared class/interface name to its joined header text in one pass."""
    matches = list(_DECL_HEADER_RE.finditer(src_text))
    grouped: dict[str, list[str]] = {}
    for i, m in enumerate(matches):
        next_start = matches[i + 1].start() if i + 1 < len(matches) else len(src_text)
        brace_idx = src_text.find("{", m.end(), next_start)
        header_end = brace_idx if brace_idx != -1 else next_start
        grouped.setdefault(m.group(1), []).append(src_text[m.end() : header_end])
    return {name: "\n".join(parts) for name, parts in grouped.items()}


_IDENT_CHARS_RE = re.compile(r"[A-Za-z0-9_$]+")
_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _source_line(lines: list[str], line_no: int) -> str | None:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return None


def _prev_nonspace(lines: list[str], line_no: int, col: int) -> tuple[int, int] | None:
    """Return the 0-based ``(line_index, col)`` of the last non-space char before ``col``."""
    li = line_no - 1
    ci = col
    while li >= 0:
        line = lines[li]
        ci -= 1
        while ci >= 0 and line[ci].isspace():
            ci -= 1
        if ci >= 0:
            return li, ci
        li -= 1
        if li >= 0:
            ci = len(lines[li])
    return None


def _ident_start(lines: list[str], line_no: int, col: int) -> int:
    """Walk a 0-based identifier end position back to its start on the same line."""
    line = _source_line(lines, line_no)
    if line is None:
        return col
    i = col
    while i >= 0 and (line[i].isalnum() or line[i] in "_$"):
        i -= 1
    return i + 1


def _exact_receiver(
    lines: list[str], line_no: int, col: int, callee_name: str
) -> tuple[str, int, int] | None:
    """Return ``(name, line, col)`` of the identifier directly left of the callee token."""
    line = _source_line(lines, line_no)
    if line is None or not callee_name or not line.startswith(callee_name, col):
        return None
    pos = _prev_nonspace(lines, line_no, col)
    if pos is None:
        return None
    li, ci = pos
    if lines[li][ci] != ".":
        return None
    if ci > 0 and lines[li][ci - 1] == "?":
        ci -= 1
    pos = _prev_nonspace(lines, li + 1, ci)
    if pos is None:
        return None
    li, ci = pos
    start = _ident_start(lines, li + 1, ci)
    name = lines[li][start : ci + 1]
    if not _IDENT_RE.fullmatch(name):
        return None
    return name, li + 1, start


def _member_access_qualifier(lines: list[str], line_no: int, col: int) -> str | None:
    """Return the identifier before the member-access dot preceding ``col``.

    ``None`` means the identifier is not preceded by a dot at all.
    """
    pos = _prev_nonspace(lines, line_no, col)
    if pos is None:
        return None
    li, ci = pos
    if lines[li][ci] != ".":
        return None
    pos = _prev_nonspace(lines, li + 1, ci)
    if pos is None:
        return ""
    li, ci = pos
    start = _ident_start(lines, li + 1, ci)
    name = lines[li][start : ci + 1]
    return name if _IDENT_RE.fullmatch(name) else ""


def _type_simple_name(fqname: str) -> str:
    return fqname.rsplit(".", 1)[-1]


def _skip_generic_args(text: str, idx: int) -> int:
    """Advance past balanced ``<...>`` type arguments starting at ``idx``, if present."""
    if idx >= len(text) or text[idx] != "<":
        return idx
    depth = 0
    while idx < len(text):
        if text[idx] == "<":
            depth += 1
        elif text[idx] == ">":
            depth -= 1
            if depth == 0:
                return idx + 1
        idx += 1
    return idx


def _declares_typed_ident(line: str, col: int, type_name: str, ident: str) -> bool:
    """Return True when ``type_name ident`` or ``ident: Type`` matches at ``col``."""
    rest = line[col:]
    if not rest.startswith(type_name):
        return False
    i = len(type_name)
    if i < len(rest) and _IDENT_CHARS_RE.match(rest, i):
        return False
    i = _skip_generic_args(rest, i)

    # Java-style: ``Type[<...>] ident [; = , )]``
    java_i = i
    while java_i < len(rest) and rest[java_i].isspace():
        java_i += 1
    if java_i > i and rest.startswith(ident, java_i):
        j = java_i + len(ident)
        if j >= len(rest) or not _IDENT_CHARS_RE.match(rest, j):
            while j < len(rest) and rest[j].isspace():
                j += 1
            if j >= len(rest) or rest[j] in ";=,)":
                return True

    # Kotlin-style: ``ident: Type[<...>][?] [; = , ) { //]``
    prefix = line[:col].rstrip()
    if not prefix.endswith(":"):
        return False
    before_colon = prefix[:-1].rstrip()
    if not before_colon.endswith(ident):
        return False
    start = len(before_colon) - len(ident)
    if start > 0 and _IDENT_CHARS_RE.match(before_colon[start - 1]):
        return False
    kt_i = i
    if kt_i < len(rest) and rest[kt_i] == "?":
        kt_i += 1
    while kt_i < len(rest) and rest[kt_i].isspace():
        kt_i += 1
    return kt_i >= len(rest) or rest[kt_i] in ";=,){" or rest[kt_i:].startswith("//")


def _repository_stores(
    symbol_rows: list[dict[str, Any]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    symbol_relations: list[dict[str, Any]],
    ref_rows: list[dict[str, Any]],
    infra_rows: list[dict[str, Any]],
    *,
    repo: Path,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None,
    classifier: BoundaryRuleIndex | None = None,
    eco_by_file: dict[str, str | None],
    boundaries: dict[str, dict[str, Any]],
    skipped_files: list[dict[str, Any]] | None = None,
    unresolved_rows: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Propagate datastore classifications across in-repo repository interfaces."""
    direct_evidence = _snapshot_direct_store_evidence(boundaries)
    classify = _graph_token_classifier(rules, classifier)
    # Map pgvector columns from SQL migrations to detect pgvector JPA entities.
    vector_tables: set[str] = set()
    seen_sql_files: set[str] = set()
    seen_skipped: set[str] = set()
    lines_cache: dict[str, list[str]] = {}

    def read_text(rel_path: str) -> str | None:
        path = repo / rel_path
        try:
            file_size = path.stat().st_size
        except OSError:
            return None
        if file_size > _MAX_BOUNDARY_SCAN_BYTES:
            if skipped_files is not None and rel_path not in seen_skipped:
                seen_skipped.add(rel_path)
                skipped_files.append(
                    {
                        "reason": "file_scan_skipped",
                        "file": rel_path,
                        "size_bytes": file_size,
                        "limit_bytes": _MAX_BOUNDARY_SCAN_BYTES,
                        "phase": "repository_stores",
                    }
                )
            return None
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def read_lines(rel_path: str) -> list[str]:
        if rel_path not in lines_cache:
            text = read_text(rel_path)
            lines_cache[rel_path] = text.splitlines() if text is not None else []
        return lines_cache[rel_path]

    for row in infra_rows:
        if row.get("kind") != "sql_migration":
            continue
        sql_rel = row.get("file_path")
        if not sql_rel or sql_rel in seen_sql_files:
            continue
        seen_sql_files.add(sql_rel)
        sql_text = read_text(sql_rel)
        if sql_text is None:
            continue
        vector_tables.update(_extract_vector_tables_from_sql(sql_text))

    # Scan entity annotations (@Table, @Column(columnDefinition="...vector...")) for vectors.
    vector_entities: set[str] = set()
    repo_headers: dict[str, str] = {}
    entity_syms_by_file: dict[str, list[dict[str, Any]]] = {}
    for sym in symbol_rows:
        if sym["kind"] not in ("class", "interface"):
            continue
        if not sym["file_path"].endswith(_JPA_SOURCE_SUFFIXES):
            continue
        entity_syms_by_file.setdefault(sym["file_path"], []).append(sym)
    for rel_path, entity_syms in entity_syms_by_file.items():
        text = read_text(rel_path)
        if text is None:
            continue
        has_vector_column = _JPA_VECTOR_COL_RE.search(text) is not None
        tmatch = _JPA_TABLE_NAME_RE.search(text)
        table_name = tmatch.group(1).lower() if tmatch else None
        headers_by_name = _declaration_headers_by_name(text)
        for sym in entity_syms:
            header = headers_by_name.get(sym["name"])
            if header:
                repo_headers[sym["fqname"]] = header
            if has_vector_column or (table_name is not None and table_name in vector_tables):
                vector_entities.add(sym["name"])
                vector_entities.add(sym["fqname"])

    # Repositories: in-repo types extending/implementing/embedding an external datastore base.
    repo_stores: dict[str, list[tuple[str, str, str, str, str]]] = {}
    for rel in symbol_relations:
        if rel.get("kind") not in ("implements", "extends", "embeds"):
            continue
        from_fq = rel.get("source_fqname") or ""
        to_fq = rel.get("target_fqname") or ""
        if from_fq not in symbols_by_fqname:
            continue
        if to_fq in symbols_by_fqname:
            continue
        from_sym = symbols_by_fqname[from_fq]
        classified = classify(to_fq, eco_by_file.get(from_sym["file_path"]))
        if (
            classified is None
            and from_sym["file_path"].endswith(".cs")
            and to_fq in ("DbContext", "IdentityDbContext")
        ):
            classified = classify("Microsoft.EntityFrameworkCore.DbContext", "nuget")
        if classified is None or classified[0] != "datastore":
            continue
        repo_stores.setdefault(from_fq, []).append(classified)
        target_id = _boundary_id(classified[0], classified[2])
        rec = boundaries.setdefault(
            target_id,
            {
                "boundary": classified[0],
                "kind": classified[1],
                "canonical": classified[2],
                "label": classified[3],
                "evidence": set(),
                "rule_ids": set(),
            },
        )
        rec["evidence"].add(f"{from_sym['file_path']}:{from_sym['start_line']}")
        rec["rule_ids"].add(classified[4])

        # Check if generic type arg on extends/implements mentions a pgvector entity.
        header = repo_headers.get(from_fq)
        if vector_entities and header and _repo_declares_vector_entity(header, vector_entities):
            pgv = ("datastore", "vector_store", "pgvector", "pgvector", "builtin:pgvector")
            repo_stores[from_fq].append(pgv)

    # Java @Mapper (MyBatis) and @Cacheable/@CachePut/@CacheEvict (Spring Cache) seeding.
    imports_by_file: dict[str, set[str]] = {}
    for row in ref_rows:
        if row.get("ref_kind") == "import" and row.get("file_path") and row.get("symbol_fqname"):
            imports_by_file.setdefault(row["file_path"], set()).add(str(row["symbol_fqname"]))
    for row in unresolved_rows or ():
        if (
            row.get("ref_kind") in (None, "import")
            and row.get("file_path")
            and row.get("raw_symbol")
        ):
            imports_by_file.setdefault(row["file_path"], set()).add(str(row["raw_symbol"]))

    annotation_candidates: list[dict[str, Any]] = []
    for sym in symbol_rows:
        raw_decs = sym.get("decorators_json")
        if not raw_decs:
            continue
        try:
            decs = json.loads(raw_decs) if isinstance(raw_decs, str) else raw_decs
        except (TypeError, ValueError):
            continue
        if not isinstance(decs, list) or not decs:
            continue
        ann_names = {str(dec).strip().lstrip("@").split("(", 1)[0].strip() for dec in decs if dec}
        fp = sym["file_path"]
        line_no = int(sym["start_line"])
        file_imports = imports_by_file.get(fp, ())
        if sym.get("kind") in ("interface", "class") and (
            "org.apache.ibatis.annotations.Mapper" in ann_names
            or (
                "Mapper" in ann_names
                and any(
                    imp.startswith(("org.apache.ibatis.", "org.mybatis."))
                    or imp in ("org.apache.ibatis", "org.mybatis")
                    for imp in file_imports
                )
            )
        ):
            mybatis_cls = ("datastore", "sql", "mybatis", "MyBatis", "builtin:maven.mybatis")
            fq = sym["fqname"]
            if mybatis_cls not in repo_stores.get(fq, ()):
                repo_stores.setdefault(fq, []).append(mybatis_cls)
            _record_boundary_evidence(boundaries, mybatis_cls, fp, line_no)

        if sym.get("kind") in ("method", "class", "interface") and (
            bool(
                ann_names
                & {
                    "org.springframework.cache.annotation.Cacheable",
                    "org.springframework.cache.annotation.CachePut",
                    "org.springframework.cache.annotation.CacheEvict",
                }
            )
            or (
                bool(ann_names & {"Cacheable", "CachePut", "CacheEvict"})
                and any(
                    imp.startswith("org.springframework.cache.")
                    or imp == "org.springframework.cache"
                    for imp in file_imports
                )
            )
        ):
            cache_cls = (
                "datastore",
                "cache",
                "cache",
                "Spring Cache",
                "builtin:org.springframework.cache",
            )
            _record_boundary_evidence(boundaries, cache_cls, fp, line_no)
            if sym.get("kind") == "method":
                annotation_candidates.append(
                    _boundary_candidate(sym["fqname"], cache_cls, fp, line_no, "@Cacheable")
                )

    if not repo_stores:
        candidates = list(annotation_candidates)
        candidates.extend(
            _in_repo_store_wrappers(
                symbol_rows,
                symbols_by_fqname,
                symbols_by_file,
                ref_rows,
                symbol_relations=symbol_relations,
                boundaries=boundaries,
                direct_evidence=direct_evidence,
            )
        )
        return candidates

    # Collect methods declared directly on repository types and inherited repository calls.
    method_to_repo: dict[str, str] = {}
    for sym in symbol_rows:
        if sym["kind"] not in ("method", "function"):
            continue
        fq = sym["fqname"]
        owner = fq.rsplit(".", 1)[0] if "." in fq else ""
        if owner in repo_stores:
            method_to_repo[fq] = owner

    field_symbols_by_fqname: dict[str, dict[str, Any]] = {
        sym["fqname"]: sym for sym in symbol_rows if sym["kind"] in ("variable", "field")
    }
    refs_by_file_line: dict[tuple[str, int], list[dict[str, Any]]] = {}
    refs_by_file_pos: dict[tuple[str, int, int], list[dict[str, Any]]] = {}
    type_refs_by_file: dict[str, list[dict[str, Any]]] = {}
    for r in ref_rows:
        refs_by_file_line.setdefault((r["file_path"], int(r["line"])), []).append(r)
        refs_by_file_pos.setdefault(
            (r["file_path"], int(r["line"]), int(r.get("col") or 0)), []
        ).append(r)
        if r.get("ref_kind") in _DECL_REF_KINDS:
            type_refs_by_file.setdefault(r["file_path"], []).append(r)

    field_repo_fq: dict[str, str] = {}
    for field_fq, field_sym in field_symbols_by_fqname.items():
        if not field_sym["file_path"].endswith(_JPA_SOURCE_SUFFIXES):
            continue
        start = int(field_sym["start_line"])
        end = int(field_sym.get("end_line") or start)
        typed_refs: list[tuple[int, dict[str, Any]]] = []
        for line_no in range(start, end + 1):
            for dr in refs_by_file_line.get((field_sym["file_path"], line_no), ()):
                if dr.get("ref_kind") in _DECL_REF_KINDS and dr["symbol_fqname"] in repo_stores:
                    typed_refs.append((line_no, dr))
        if not typed_refs:
            continue
        lines = read_lines(field_sym["file_path"])
        for line_no, dr in typed_refs:
            line_text = _source_line(lines, line_no)
            if line_text is None:
                continue
            type_fq = dr["symbol_fqname"]
            if _declares_typed_ident(
                line_text, int(dr.get("col") or 0), _type_simple_name(type_fq), field_sym["name"]
            ):
                field_repo_fq[field_fq] = type_fq
                break

    def resolve_inherited_receiver(row: dict[str, Any], caller: dict[str, Any]) -> str | None:
        lines = read_lines(row["file_path"])
        callee_name = _type_simple_name(row["symbol_fqname"])
        receiver = _exact_receiver(lines, int(row["line"]), int(row.get("col") or 0), callee_name)
        if receiver is None:
            return None
        recv_name, recv_line, recv_col = receiver
        for dr in refs_by_file_pos.get((row["file_path"], recv_line, recv_col), ()):
            if dr.get("ref_kind") != "read":
                continue
            field_repo = field_repo_fq.get(dr["symbol_fqname"])
            if field_repo is not None:
                return field_repo
        if _member_access_qualifier(lines, recv_line, recv_col) not in (None, "this"):
            return None
        call_line = int(row["line"])
        local_refs = sorted(
            (
                tr
                for tr in type_refs_by_file.get(row["file_path"], ())
                if int(caller["start_line"]) <= int(tr["line"]) <= call_line
            ),
            key=lambda tr: int(tr["line"]),
            reverse=True,
        )
        for tr in local_refs:
            type_fq = tr["symbol_fqname"]
            if type_fq not in repo_stores:
                continue
            line_text = _source_line(lines, int(tr["line"]))
            if line_text is None:
                continue
            if _declares_typed_ident(
                line_text, int(tr.get("col") or 0), _type_simple_name(type_fq), recv_name
            ):
                return type_fq
        return None

    candidates: list[dict[str, Any]] = list(annotation_candidates)
    for row in ref_rows:
        if row.get("ref_kind") != "call":
            continue
        target_fq = row["symbol_fqname"]
        repo_fq = method_to_repo.get(target_fq)
        if repo_fq is None and "." in target_fq:
            owner_prefix = target_fq.rsplit(".", 1)[0]
            if owner_prefix in repo_stores:
                repo_fq = owner_prefix
        caller: dict[str, Any] | None = None
        if repo_fq is None and target_fq.startswith(_SPRING_DATA_REPO_PREFIXES):
            caller = _enclosing_symbol(symbols_by_file, row["file_path"], int(row["line"]))
            if caller is not None:
                repo_fq = resolve_inherited_receiver(row, caller)
        if repo_fq is None:
            continue
        if caller is None:
            caller = _enclosing_symbol(symbols_by_file, row["file_path"], int(row["line"]))
        if caller is None or caller["fqname"] == target_fq:
            continue
        for boundary, kind, canonical, label, rule_id in repo_stores[repo_fq]:
            target_id = _boundary_id(boundary, canonical)
            rec = boundaries.setdefault(
                target_id,
                {
                    "boundary": boundary,
                    "kind": kind,
                    "canonical": canonical,
                    "label": label,
                    "evidence": set(),
                    "rule_ids": set(),
                },
            )
            rec["evidence"].add(f"{row['file_path']}:{row['line']}")
            rec["rule_ids"].add(rule_id)
            candidates.append(
                {
                    "source_fqname": caller["fqname"],
                    "target": target_id,
                    "boundary": boundary,
                    "canonical": canonical,
                    "boundary_kind": kind,
                    "file": row["file_path"],
                    "line": int(row["line"]),
                    "token": target_fq,
                }
            )

    candidates.extend(
        _in_repo_store_wrappers(
            symbol_rows,
            symbols_by_fqname,
            symbols_by_file,
            ref_rows,
            symbol_relations=symbol_relations,
            boundaries=boundaries,
            direct_evidence=direct_evidence,
            exclude_types=set(repo_stores),
        )
    )
    return candidates


_STORE_VAR_EXACT = frozenset(
    {
        "db",
        "database",
        "store",
        "sqlite",
        "pool",
        "conn",
        "repo",
        "storage",
        "kv",
        "cache",
        "prisma",
        "knex",
        "redis",
        "clickhouse",
        "mongo",
        "mongoose",
        "client",
        "datasource",
        "sequelize",
    }
)
_STORE_VAR_SUFFIXES = ("_db", "db", "_store", "store", "_pool", "pool")
_STORE_TYPE_SUFFIXES = (
    "store",
    "db",
    "database",
    "repo",
    "repository",
    "dao",
    "storage",
    "sqlite",
    "pool",
    "cache",
    "kv",
)


def _is_store_var_name(name: str) -> bool:
    low = name.lower()
    return low in _STORE_VAR_EXACT or low.endswith(_STORE_VAR_SUFFIXES)


def _is_store_type_name(name: str) -> bool:
    low = name.lower()
    return low.endswith(_STORE_TYPE_SUFFIXES)


def _file_lang_group(file_path: str) -> str:
    low = file_path.lower()
    if low.endswith(".py"):
        return "py"
    if low.endswith(_JS_TS_SUFFIXES):
        return "js"
    if low.endswith(".rs"):
        return "rs"
    if low.endswith(".go"):
        return "go"
    if low.endswith((".java", ".kt", ".scala")):
        return "jvm"
    if low.endswith(".cs"):
        return "cs"
    return Path(low).suffix


def _parent_dir(file_path: str) -> str:
    return file_path.rsplit("/", 1)[0] if "/" in file_path else ""


def _snapshot_direct_store_evidence(
    boundaries: dict[str, dict[str, Any]],
) -> dict[str, set[str]]:
    snapshot: dict[str, set[str]] = {}
    for target_id, rec in boundaries.items():
        if rec.get("boundary") != "datastore" or target_id == "ds:sql-schema":
            continue
        if "call_evidence" in rec:
            snapshot[target_id] = set(rec.get("call_evidence") or ())
        else:
            snapshot[target_id] = set(rec.get("evidence") or ())
    return snapshot


def _is_store_var_for_files(name: str, file_stores: list[tuple[str, str, str, str, str]]) -> bool:
    if not _is_store_var_name(name):
        return False
    return not (
        name.lower() == "client" and not any(item[1] != "filesystem" for item in file_stores)
    )


def _merge_store_items(
    dst: list[tuple[str, str, str, str, str]],
    src: Iterable[tuple[str, str, str, str, str]],
) -> None:
    for item in src:
        if item not in dst:
            dst.append(item)


def _in_repo_store_wrappers(
    symbol_rows: list[dict[str, Any]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    ref_rows: list[dict[str, Any]],
    *,
    symbol_relations: list[dict[str, Any]] | None = None,
    boundaries: dict[str, dict[str, Any]],
    direct_evidence: dict[str, set[str]] | None = None,
    exclude_types: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Propagate in-repo datastore wrappers (classes/structs/singletons) to their call sites."""
    if not boundaries:
        return []

    evidence_by_target = (
        direct_evidence
        if direct_evidence is not None
        else _snapshot_direct_store_evidence(boundaries)
    )
    call_sites = {
        (row["file_path"], int(row["line"])) for row in ref_rows if row.get("ref_kind") == "call"
    }
    non_call_sites = {
        (row["file_path"], int(row["line"]))
        for row in ref_rows
        if row.get("ref_kind") in ("type", "import")
    } - call_sites

    stores_by_file: dict[str, list[tuple[str, str, str, str, str]]] = {}
    stores_by_symbol: dict[str, list[tuple[str, str, str, str, str]]] = {}
    for target_id, rec in boundaries.items():
        if rec.get("boundary") != "datastore" or target_id == "ds:sql-schema":
            continue
        ev_items = evidence_by_target.get(target_id)
        if not ev_items:
            continue
        rule_ids = sorted(rec.get("rule_ids") or ())
        rule_id = rule_ids[0] if rule_ids else "builtin:inferred"
        classified = (
            rec["boundary"],
            rec["kind"],
            rec["canonical"],
            rec["label"],
            rule_id,
        )
        for ev in ev_items:
            fp, _, line_s = str(ev).rpartition(":")
            if not fp or not line_s.isdigit():
                continue
            line_num = int(line_s)
            if (fp, line_num) in non_call_sites:
                continue
            stores_by_file.setdefault(fp, [])
            if classified not in stores_by_file[fp]:
                stores_by_file[fp].append(classified)
            sym = _enclosing_symbol(symbols_by_file, fp, line_num)
            if sym is not None:
                stores_by_symbol.setdefault(sym["fqname"], [])
                if classified not in stores_by_symbol[sym["fqname"]]:
                    stores_by_symbol[sym["fqname"]].append(classified)

    if not stores_by_file:
        return []

    # Aggregate method-level store evidence onto enclosing types, then propagate
    # across in-repo embeds/extends/implements edges up to 2 hops.
    for sym in symbol_rows:
        if sym["kind"] not in ("class", "struct", "interface"):
            continue
        fq = sym["fqname"]
        prefix = fq + "."
        agg = stores_by_symbol.setdefault(fq, [])
        for sym_fq, cls_list in list(stores_by_symbol.items()):
            if sym_fq.startswith(prefix):
                _merge_store_items(agg, cls_list)
        if not agg:
            stores_by_symbol.pop(fq, None)

    if symbol_relations:
        for _hop in range(2):
            changed = False
            for rel in symbol_relations:
                kind = rel.get("kind")
                if kind not in ("embeds", "extends", "implements"):
                    continue
                src = rel.get("source_fqname") or ""
                tgt = rel.get("target_fqname") or ""
                if src not in symbols_by_fqname or tgt not in symbols_by_fqname:
                    continue
                if kind in ("embeds", "extends") and tgt in stores_by_symbol:
                    before = len(stores_by_symbol.get(src, ()))
                    _merge_store_items(stores_by_symbol.setdefault(src, []), stores_by_symbol[tgt])
                    if len(stores_by_symbol[src]) > before:
                        changed = True
                if (
                    kind == "implements"
                    and symbols_by_fqname[tgt].get("kind") == "interface"
                    and src in stores_by_symbol
                ):
                    before = len(stores_by_symbol.get(tgt, ()))
                    _merge_store_items(stores_by_symbol.setdefault(tgt, []), stores_by_symbol[src])
                    if len(stores_by_symbol[tgt]) > before:
                        changed = True
            if not changed:
                break

    excluded = exclude_types or set()
    store_types: dict[str, list[tuple[str, str, str, str, str]]] = {}
    store_types_by_lang_name: dict[tuple[str, str], list[str]] = {}
    all_type_counts: dict[tuple[str, str], int] = {}
    for sym in symbol_rows:
        if sym["kind"] not in ("class", "struct", "interface"):
            continue
        lang = _file_lang_group(sym["file_path"])
        key = (lang, sym["name"])
        all_type_counts[key] = all_type_counts.get(key, 0) + 1
        fq = sym["fqname"]
        if fq in excluded or not _is_store_type_name(sym["name"]):
            continue
        matched: list[tuple[str, str, str, str, str]] = list(stores_by_symbol.get(fq, ()))
        prefix = fq + "."
        for sym_fq, cls_list in stores_by_symbol.items():
            if sym_fq.startswith(prefix):
                for item in cls_list:
                    if item not in matched:
                        matched.append(item)
        if matched:
            store_types[fq] = matched
            store_types_by_lang_name.setdefault(key, []).append(fq)

    mod_to_store_file: dict[str, str] = {}
    for fp in stores_by_file:
        stem = fp.rsplit(".", 1)[0]
        mod_to_store_file[stem.replace("/", ".")] = fp
    for sym in symbol_rows:
        fp = sym["file_path"]
        if fp in stores_by_file and "." in sym["fqname"]:
            mod_to_store_file.setdefault(sym["fqname"].rsplit(".", 1)[0], fp)

    store_vars: dict[str, tuple[str, list[tuple[str, str, str, str, str]]]] = {}
    for sym in symbol_rows:
        fp = sym["file_path"]
        if sym["kind"] not in ("variable", "field", "constant"):
            continue
        if fp not in stores_by_file:
            continue
        file_stores = stores_by_file[fp]
        if not _is_store_var_for_files(sym["name"], file_stores):
            continue
        store_vars[sym["fqname"]] = (fp, file_stores)

    if not store_types and not store_vars and not mod_to_store_file:
        return []

    imported_by_file: dict[str, dict[str, list[str]]] = {}
    for row in ref_rows:
        if row.get("ref_kind") == "import":
            fq = row["symbol_fqname"]
            simple = fq.rsplit(".", 1)[-1]
            imported_by_file.setdefault(row["file_path"], {}).setdefault(simple, []).append(fq)

    candidates: list[dict[str, Any]] = []
    for row in ref_rows:
        if row.get("ref_kind") != "call":
            continue
        target_fq = row["symbol_fqname"]
        fp = row["file_path"]
        line = int(row["line"])
        matched_stores: list[tuple[str, str, str, str, str]] | None = None

        if target_fq in store_types:
            # A resolved reference to the wrapper type itself (e.g. Python's
            # ``app.todo_store.TodoStore(...)``, whose fqname is dotted).
            if symbols_by_fqname[target_fq]["file_path"] != fp:
                matched_stores = store_types[target_fq]
        elif "." in target_fq:
            owner = target_fq.rsplit(".", 1)[0]
            if owner in store_vars and store_vars[owner][0] != fp:
                matched_stores = store_vars[owner][1]
            elif owner in store_types and symbols_by_fqname[owner]["file_path"] != fp:
                matched_stores = stores_by_symbol.get(target_fq) or store_types[owner]
            else:
                # Handle chained client calls like ``prisma.website.findUnique`` where
                # a dotted prefix of ``owner`` is an exported store singleton.
                prefix = owner
                while "." in prefix:
                    prefix = prefix.rsplit(".", 1)[0]
                    if prefix in store_vars and store_vars[prefix][0] != fp:
                        matched_stores = store_vars[prefix][1]
                        break
                if matched_stores is None and "." in owner:
                    mod_prefix, _, var_name = owner.rpartition(".")
                    mod_file = mod_to_store_file.get(mod_prefix)
                    if (
                        mod_file
                        and mod_file != fp
                        and _is_store_var_for_files(var_name, stores_by_file[mod_file])
                    ):
                        matched_stores = stores_by_file[mod_file]
                if matched_stores is None:
                    head = target_fq.split(".", 1)[0]
                    for imp_fq in imported_by_file.get(fp, {}).get(head, ()):
                        if imp_fq in store_vars and store_vars[imp_fq][0] != fp:
                            matched_stores = store_vars[imp_fq][1]
                            break
                        if imp_fq in store_types and symbols_by_fqname[imp_fq]["file_path"] != fp:
                            matched_stores = store_types[imp_fq]
                            break
        else:
            lang = _file_lang_group(fp)
            imported_fqs = imported_by_file.get(fp, {}).get(target_fq, ())
            resolved_type: str | None = None
            if imported_fqs:
                for imp_fq in imported_fqs:
                    if imp_fq in store_types:
                        resolved_type = imp_fq
                        break
                if resolved_type is None:
                    same_lang = store_types_by_lang_name.get((lang, target_fq), ())
                    if len(same_lang) == 1 and all_type_counts.get((lang, target_fq), 0) == 1:
                        cand_fq = same_lang[0]
                        if any(
                            "." in imp_fq and cand_fq.endswith(f".{imp_fq}")
                            for imp_fq in imported_fqs
                        ):
                            resolved_type = cand_fq
            elif row.get("ref_role") == RefRole.CONSTRUCTOR_CALL:
                same_lang = store_types_by_lang_name.get((lang, target_fq), ())
                if len(same_lang) == 1 and all_type_counts.get((lang, target_fq), 0) == 1:
                    cand_fq = same_lang[0]
                    if _parent_dir(symbols_by_fqname[cand_fq]["file_path"]) == _parent_dir(fp):
                        resolved_type = cand_fq
            if resolved_type is not None and symbols_by_fqname[resolved_type]["file_path"] != fp:
                matched_stores = store_types[resolved_type]

        if not matched_stores:
            continue

        caller = _enclosing_symbol(symbols_by_file, fp, line)
        for classified in matched_stores:
            _record_boundary_evidence(boundaries, classified, fp, line)
            if caller is not None and caller["fqname"] != target_fq:
                candidates.append(
                    _boundary_candidate(caller["fqname"], classified, fp, line, target_fq)
                )

    return candidates


_CONCRETE_SQL_DIALECTS = frozenset(
    {"sqlite", "postgres", "mysql", "mariadb", "hsqldb", "h2", "oracle", "sqlserver"}
)
_GENERIC_SQL_CANONICALS = frozenset(
    {
        "gorm",
        "jpa",
        "sqlalchemy",
        "django-orm",
        "knex",
        "typeorm",
        "prisma",
        "mybatis",
        "sql",
        "jdbc",
        "sqlx",
    }
)


def _unit_for_path(
    file_path: str,
    unit_by_file: dict[str, str],
    dir_prefixes: list[tuple[str, str]],
) -> str:
    if file_path in unit_by_file:
        return unit_by_file[file_path]
    for prefix, unit_id in dir_prefixes:
        if file_path.startswith(prefix):
            return unit_id
    return ""


def _propagate_configured_sql_dialect(
    boundaries: dict[str, dict[str, Any]],
    boundary_candidates: list[dict[str, Any]],
    *,
    file_rows: list[dict[str, Any]],
) -> None:
    """Co-attribute all configured concrete SQL dialects of a unit onto generic SQL/ORM sites."""
    # Config/infra files (application.properties, compose files, ...) are owned by the
    # repo-wide ``infra:*`` unit; resolve them by directory to their owning code unit
    # instead so each code unit only receives the dialects configured beside it.
    unit_by_file = {
        row["path"]: str(row["unit_id"])
        for row in file_rows
        if row.get("path") and row.get("unit_id") and not str(row["unit_id"]).startswith("infra:")
    }
    dir_to_units: dict[str, set[str]] = {}
    for fp, unit_id in unit_by_file.items():
        parent = _parent_dir(fp)
        while parent:
            dir_to_units.setdefault(parent + "/", set()).add(unit_id)
            parent = _parent_dir(parent)
    dir_prefixes = sorted(
        ((prefix, next(iter(units))) for prefix, units in dir_to_units.items() if len(units) == 1),
        key=lambda item: len(item[0]),
        reverse=True,
    )

    unit_dialects: dict[str, list[str]] = {}
    repo_dialects: list[str] = []
    concrete_sites: set[tuple[str, str]] = set()
    for dialect in sorted(_CONCRETE_SQL_DIALECTS):
        bid = _boundary_id("datastore", dialect)
        rec = boundaries.get(bid)
        if not rec or not rec.get("evidence"):
            continue
        rule_ids = rec.get("rule_ids") or ()
        if rule_ids and all(str(rid).startswith("builtin:sql_dialect.") for rid in rule_ids):
            continue
        if dialect not in repo_dialects:
            repo_dialects.append(dialect)
        for ev in rec["evidence"]:
            fp, sep, line_str = str(ev).rpartition(":")
            if not sep:
                fp, line_str = str(ev), ""
            concrete_sites.add((fp, line_str))
            unit_id = _unit_for_path(fp, unit_by_file, dir_prefixes)
            if unit_id:
                dlist = unit_dialects.setdefault(unit_id, [])
                if dialect not in dlist:
                    dlist.append(dialect)

    if not repo_dialects:
        return

    for cand in boundary_candidates:
        if cand.get("canonical") in _CONCRETE_SQL_DIALECTS:
            concrete_sites.add((str(cand.get("file") or ""), str(int(cand.get("line") or 0))))

    for rec in list(boundaries.values()):
        if (
            rec.get("boundary") != "datastore"
            or rec.get("canonical") not in _GENERIC_SQL_CANONICALS
        ):
            continue
        for ev in list(rec.get("evidence") or ()):
            fp, sep, line_str = str(ev).rpartition(":")
            if not sep:
                fp, line_str = str(ev), ""
            if (fp, line_str) in concrete_sites:
                continue
            unit_id = _unit_for_path(fp, unit_by_file, dir_prefixes)
            dialects = unit_dialects.get(unit_id) or repo_dialects
            for dialect in dialects:
                boundaries[_boundary_id("datastore", dialect)]["evidence"].add(str(ev))

    seen_candidates = {
        (c.get("source_fqname"), c.get("target"), c.get("file"), int(c.get("line") or 0))
        for c in boundary_candidates
    }
    for cand in list(boundary_candidates):
        if cand.get("canonical") not in _GENERIC_SQL_CANONICALS:
            continue
        fp = str(cand.get("file") or "")
        line = int(cand.get("line") or 0)
        if (fp, str(line)) in concrete_sites:
            continue
        unit_id = _unit_for_path(fp, unit_by_file, dir_prefixes)
        dialects = unit_dialects.get(unit_id) or repo_dialects
        for dialect in dialects:
            target_id = _boundary_id("datastore", dialect)
            key = (cand.get("source_fqname"), target_id, fp, line)
            if key not in seen_candidates:
                seen_candidates.add(key)
                boundary_candidates.append(
                    {**cand, "target": target_id, "canonical": dialect, "boundary_kind": "sql"}
                )
            boundaries[target_id]["evidence"].add(f"{fp}:{line}")
