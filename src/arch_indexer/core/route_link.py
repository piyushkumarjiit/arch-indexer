# SPDX-License-Identifier: FSL-1.1-ALv2
# Portions adapted from floorplan (https://github.com/haydenschmitty/floorplan)
# commit 94f81b4, skills/floorplan/scripts/lib/routes.mjs:372-471.
# Copyright (c) 2026 Hayden Smith. MIT License.
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Frontend-to-backend route matching adapted from floorplan's ``routes.mjs``."""

from __future__ import annotations

import json
import posixpath
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

_SCHEME_HOST_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*")
_PARAM_SEGMENT_RE = re.compile(r"^(?:\$\{[^}]+\}|\{[^}]+\}|<[^>]+>|:[A-Za-z_][A-Za-z0-9_]*|%[sd])$")
_INLINE_PARAM_RE = re.compile(r"\$\{[^}]+\}|\{[^}]+\}|<[^>]+>")
_QUERY_TEMPLATE_RE = re.compile(r"""(?<![\w'"`])['"`][?&]""")


def _is_query_suffix(raw: str, start: int, end: int, expr: str) -> bool:
    """True when ``expr`` is a query-string suffix of a literal route segment."""
    if start == 0 or raw[start - 1] == "/":
        return False
    if end < len(raw) and raw[end] == "/":
        return False
    return _QUERY_TEMPLATE_RE.search(expr) is not None


def _strip_query(raw: str) -> str:
    """Remove a query string or ``${...}`` query suffix from a route."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i : i + 2] == "${":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                ch = raw[j]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                j += 1
            expr = raw[i:j]
            if depth == 0 and _is_query_suffix(raw, i, j, expr):
                break
            out.append(expr)
            i = j
            continue
        if raw[i] in "?#":
            break
        out.append(raw[i])
        i += 1
    return "".join(out)


def _strip_scheme_and_query(text: str) -> str:
    raw = text.strip().strip("\"'`")
    raw = _SCHEME_HOST_RE.sub("", raw)
    return _strip_query(raw)


def normalise_route(text: str) -> list[str]:
    """Turn ``${x}``, ``:x``, ``{x}``, ``<x>`` into ``*``, stripping query and scheme+host."""
    cleaned = _strip_scheme_and_query(text)
    if not cleaned:
        return []
    segments: list[str] = []
    for part in cleaned.split("/"):
        seg = part.strip()
        if not seg:
            continue
        if _PARAM_SEGMENT_RE.match(seg) or "${" in seg or _INLINE_PARAM_RE.search(seg):
            segments.append("*")
        else:
            segments.append(seg)
    return segments


def score(call_segs: list[str], route_segs: list[str]) -> dict[str, Any] | None:
    """Score how well ``call_segs`` matches ``route_segs``; None when incompatible."""
    n = min(len(call_segs), len(route_segs))
    if n == 0:
        return None
    literal = 0
    wild = 0
    loose = 0
    for i in range(1, n + 1):
        a = call_segs[-i]
        b = route_segs[-i]
        if a == b and a != "*":
            literal += 1
        elif b == "*":
            wild += 1
        elif a == "*":
            loose += 1
        else:
            return None
    wild += loose
    extra = max(len(call_segs), len(route_segs)) - n
    if literal == 0:
        return None
    if literal == 1 and wild == 0 and sum(1 for s in call_segs if s != "*") >= 2:
        return None
    weak = (literal == 1 and wild == 0 and extra > 2) or (literal == 1 and wild > 0 and extra > 0)
    prefix = "/".join(route_segs[: len(route_segs) - n]) if len(route_segs) > len(call_segs) else ""
    total_score = (
        literal * 3
        + wild
        - loose * 0.8
        - extra * 0.5
        + (1 if extra == 0 else 0)
        - (100 if weak else 0)
    )
    return {"s": total_score, "literal": literal, "prefix": prefix, "weak": weak}


def _client_scope(file_path: str, manifest_dirs: set[str] | None) -> str:
    norm = posixpath.normpath(file_path.replace("\\", "/"))
    cur = posixpath.dirname(norm)
    if manifest_dirs:
        while cur and cur != ".":
            if cur in manifest_dirs:
                return cur
            parent = posixpath.dirname(cur)
            if parent == cur:
                break
            cur = parent
    return ""


def _top_prefix(learned: dict[str, Counter[str]], key: str) -> str | None:
    counts = learned.get(key)
    if not counts:
        return None
    # Highest count first, deterministic lexicographical tie-break.
    return min(counts.items(), key=lambda item: (-item[1], item[0]))[0]


def _route_literal_equal(call_path: str, route_path: str) -> bool:
    c_clean = _strip_scheme_and_query(call_path).rstrip("/") or "/"
    r_clean = _strip_scheme_and_query(route_path).rstrip("/") or "/"
    return c_clean == r_clean


def _parse_gateway_rules(
    gateway_routes: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    context_paths: list[dict[str, Any]] = []
    gw_rules: list[dict[str, Any]] = []
    for row in gateway_routes:
        if "summary_json" in row and "type" not in row:
            try:
                item = json.loads(row["summary_json"])
            except (TypeError, ValueError):
                continue
        else:
            item = dict(row)
        rtype = item.get("type")
        if rtype == "context_path" and item.get("service_root") is not None and item.get("prefix"):
            context_paths.append(item)
        elif rtype == "gateway_route":
            gw_rules.append(item)
    context_paths.sort(
        key=lambda c: len(
            "" if str(c["service_root"]).strip("/") == "." else str(c["service_root"]).strip("/")
        ),
        reverse=True,
    )
    return context_paths, gw_rules


def _apply_gateway_rule(call_path: str, rule: Mapping[str, Any]) -> str | None:
    clean = "/" + _strip_scheme_and_query(call_path).lstrip("/")
    pfx = "/" + str(rule.get("prefix") or "/").strip("/")
    if pfx != "/" and not (clean == pfx or clean.startswith(pfx + "/")):
        return None
    rx = rule.get("rewrite_regex")
    rep = rule.get("replacement")
    if rx and rep is not None:
        py_rx = re.sub(r"\(\?<([A-Za-z_][A-Za-z0-9_]*)>", r"(?P<\1>", str(rx))
        py_rep = re.sub(r"\$\\?\{([A-Za-z_][A-Za-z0-9_]*)\}", r"\\g<\1>", str(rep))
        py_rep = re.sub(r"\$(\d+)", r"\\\1", py_rep)
        try:
            rewritten, count = re.subn(py_rx, py_rep, clean, count=1)
        except re.error:
            return None
        return rewritten if count > 0 else None
    strip_n = int(rule.get("strip_prefix") or 0)
    rep_segs = [s for s in str(rep or "").split("/") if s]
    if strip_n > 0 or rep_segs:
        segs = [s for s in clean.split("/") if s]
        if len(segs) < strip_n:
            return None
        combined = rep_segs + segs[strip_n:]
        if not combined:
            return None
        return "/" + "/".join(combined)
    return clean


def _matches_target_service(file_path: str, target_service: str) -> bool:
    norm = file_path.replace("\\", "/").lower()
    parts = [p for p in norm.split("/") if p]
    target = target_service.lower().strip()
    candidates = {target, target.replace("-", "_"), target.removesuffix("-service")}
    return any(p in candidates for p in parts[:-1])


def link_calls(
    api_calls: list[dict[str, Any]],
    http_entries: list[dict[str, Any]],
    *,
    manifest_dirs: set[str] | None = None,
    gateway_routes: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Match frontend ``api_calls`` against backend ``http_entries``.

    Ports floorplan ``matchCalls`` (``routes.mjs:400-471``) including learned caller
    base prefixes and optional ``gateway_routes`` / ``context_path`` rewriting.
    """
    context_paths, gw_rules = _parse_gateway_rules(gateway_routes)
    routes: list[dict[str, Any]] = []
    for entry in http_entries:
        if entry.get("kind") not in (None, "http"):
            continue
        raw_path = entry.get("path") or entry.get("path_or_topic") or ""
        if not raw_path:
            continue
        method = (entry.get("method") or "ANY").upper()
        case_insensitive = bool(entry.get("case_insensitive") or entry.get("caseInsensitive"))
        file_str = entry.get("file") or entry.get("file_path") or ""
        file_norm = file_str.replace("\\", "/").lstrip("./")
        eff_path = raw_path
        for cp in context_paths:
            raw_root = str(cp["service_root"]).replace("\\", "/").strip("/")
            root = "" if raw_root == "." else raw_root
            cp_pfx = "/" + str(cp["prefix"]).strip("/")
            matches_root = root == "" or file_norm == root or file_norm.startswith(root + "/")
            if cp_pfx != "/" and matches_root:
                if not (raw_path == cp_pfx or raw_path.startswith(cp_pfx + "/")):
                    eff_path = cp_pfx + "/" + raw_path.lstrip("/")
                break
        norm_path = eff_path.lower() if case_insensitive else eff_path
        routes.append(
            {
                "id": entry.get("id") or f"ep:{method}:{raw_path}",
                "file": file_str,
                "method": method,
                "path": raw_path,
                "line": entry.get("line", 0),
                "case_insensitive": case_insensitive,
                "segs": normalise_route(norm_path),
            }
        )

    learned: dict[str, Counter[str]] = {}
    pending: list[dict[str, Any]] = []

    def learn(key: str, prefix: str) -> None:
        learned.setdefault(key, Counter())[prefix] += 1

    for call_idx, call in enumerate(api_calls):
        call_path = call.get("path") or ""
        call_file = call.get("file") or call.get("file_path") or ""
        call_method = (call.get("method") or "").upper() or None
        cs = normalise_route(call_path)
        cs_lower = normalise_route(call_path.lower())

        best = float("-inf")
        hits: list[dict[str, Any]] = []
        all_matches: list[dict[str, Any]] = []
        for route in routes:
            if call_file and route["file"] == call_file:
                continue
            if (call_method == "CALL") != (route["method"] == "CALL"):
                continue
            if call_method and route["method"] != "ANY" and route["method"] != call_method:
                continue
            sc = score(cs_lower if route["case_insensitive"] else cs, route["segs"])
            if sc is None:
                continue
            item = {"route": route, **sc}
            all_matches.append(item)
            if sc["s"] > best:
                best = sc["s"]
                hits = [item]
            elif sc["s"] == best:
                hits.append(item)

        if not hits:
            continue

        alts = (
            []
            if hits[0]["weak"]
            else [h for h in all_matches if h["literal"] == hits[0]["literal"]]
        )
        pending.append({"call_idx": call_idx, "call": call, "cs": cs, "hits": hits, "alts": alts})

        hit_files = {h["route"]["file"] for h in hits}
        alt_prefixes = {h["prefix"] for h in alts}
        if (
            not hits[0]["weak"]
            and len(hit_files) == 1
            and len(alt_prefixes) == 1
            and len(hits) == 1
        ):
            call_dir = posixpath.dirname(posixpath.normpath(call_file.replace("\\", "/")))
            scope = _client_scope(call_file, manifest_dirs)
            for k in (call_file, call_dir, scope):
                if k:
                    learn(k, hits[0]["prefix"])

    edges_by_call: dict[int, list[dict[str, Any]]] = {}
    exact_calls: set[int] = set()

    for item in pending:
        call_idx = item["call_idx"]
        call = item["call"]
        hits = item["hits"]
        alts = item["alts"]
        call_file = call.get("file") or call.get("file_path") or ""
        call_line = int(call.get("line") or 0)
        call_dir = posixpath.dirname(posixpath.normpath(call_file.replace("\\", "/")))
        scope = _client_scope(call_file, manifest_dirs)
        call_method = (call.get("method") or "").upper() or None
        source_id = (
            call.get("source_id") or call.get("caller_fqname") or f"fe:{call_file}:{call_line}"
        )

        keep = list(hits)
        pref = _top_prefix(learned, call_file)
        if pref is None and call_dir:
            pref = _top_prefix(learned, call_dir)
        own = _top_prefix(learned, call_file)
        base = pref if pref is not None else (_top_prefix(learned, scope) if scope else None)

        if base is not None and not hits[0]["weak"]:

            def under_base(
                items: list[dict[str, Any]], *, _base: str = base, _own: str | None = own
            ) -> list[dict[str, Any]]:
                return [
                    h for h in items if h["prefix"] == _base and (not h["weak"] or _own == _base)
                ]

            via_base = under_base(keep)
            if not via_base:
                more = under_base(alts)
                if more:
                    max_s = max(h["s"] for h in more)
                    via_base = [h for h in more if h["s"] == max_s]
            if via_base:
                keep = via_base

        if hits[0]["weak"]:
            keep = [] if own is None else [h for h in hits if h["prefix"] == own]
            if not keep:
                continue

        if not call_method:
            methods = {h["route"]["method"] for h in keep}
            if "GET" in methods and len(methods) > 1:
                keep = [h for h in keep if h["route"]["method"] in ("GET", "ANY")]

        if len({h["route"]["file"] for h in keep}) > 1 and pref is not None:
            narrowed = [h for h in keep if h["prefix"] == pref]
            if narrowed:
                keep = narrowed

        if not keep:
            continue
        is_ambiguous = len(keep) > 1
        if is_ambiguous:
            distinct_routes = {(h["route"]["method"], tuple(h["route"]["segs"])) for h in keep}
            if len(distinct_routes) != 1:
                continue

        call_path = call.get("path") or ""
        cs = item["cs"]
        call_edges = edges_by_call.setdefault(call_idx, [])
        for hit in keep:
            chosen = hit["route"]
            target_id = chosen["id"]
            exact_lit = _route_literal_equal(call_path, chosen["path"]) and (
                chosen["method"] == "ANY" or call_method == chosen["method"]
            )
            if not is_ambiguous and (
                exact_lit or (len(cs) == len(chosen["segs"]) and hit["prefix"] == "")
            ):
                exact_calls.add(call_idx)
            metadata: dict[str, Any] = {
                "file_path": call_file,
                "line": call_line,
                "method": chosen["method"],
                "call_path": call_path,
                "route_path": chosen["path"],
            }
            if is_ambiguous:
                metadata["tie"] = "duplicate_route"
            call_edges.append(
                {
                    "source": source_id,
                    "target": target_id,
                    "kind": "http_request",
                    "confidence": (
                        "ambiguous" if is_ambiguous else ("exact" if exact_lit else "heuristic")
                    ),
                    "metadata": metadata,
                    "evidence": [{"path": call_file, "line": call_line}],
                }
            )

    if gw_rules:
        for call_idx, call in enumerate(api_calls):
            if call_idx in exact_calls:
                continue
            call_path = call.get("path") or ""
            call_file = call.get("file") or call.get("file_path") or ""
            call_line = int(call.get("line") or 0)
            call_method = (call.get("method") or "").upper() or None
            source_id = (
                call.get("source_id") or call.get("caller_fqname") or f"fe:{call_file}:{call_line}"
            )
            best_key: tuple[int, float] = (-1, float("-inf"))
            best_hits: list[dict[str, Any]] = []
            for rule in gw_rules:
                rewritten = _apply_gateway_rule(call_path, rule)
                if rewritten is None:
                    continue
                rw_segs = normalise_route(rewritten)
                rw_lower = normalise_route(rewritten.lower())
                rule_hits: list[dict[str, Any]] = []
                rule_best = float("-inf")
                for route in routes:
                    if call_file and route["file"] == call_file:
                        continue
                    if (call_method == "CALL") != (route["method"] == "CALL"):
                        continue
                    if call_method and route["method"] != "ANY" and route["method"] != call_method:
                        continue
                    sc = score(rw_lower if route["case_insensitive"] else rw_segs, route["segs"])
                    if sc is None or sc["weak"]:
                        continue
                    item = {"route": route, **sc}
                    if sc["s"] > rule_best:
                        rule_best = sc["s"]
                        rule_hits = [item]
                    elif sc["s"] == rule_best:
                        rule_hits.append(item)
                if not rule_hits:
                    continue
                target_svc = rule.get("target_service")
                svc_matched = False
                if target_svc:
                    targeted = [
                        h
                        for h in rule_hits
                        if _matches_target_service(h["route"]["file"], target_svc)
                    ]
                    if targeted:
                        rule_hits = targeted
                        svc_matched = True
                exact_rw = any(
                    len(rw_segs) == len(h["route"]["segs"]) for h in rule_hits
                )
                key = (1 if svc_matched else 0) * 2 + (1 if exact_rw else 0)
                if (key, rule_best) > best_key:
                    best_key = (key, rule_best)
                    best_hits = rule_hits
            if not best_hits:
                continue
            if not call_method:
                methods = {h["route"]["method"] for h in best_hits}
                if "GET" in methods and len(methods) > 1:
                    best_hits = [h for h in best_hits if h["route"]["method"] in ("GET", "ANY")]
            if len(best_hits) > 1:
                distinct = {(h["route"]["method"], tuple(h["route"]["segs"])) for h in best_hits}
                if len(distinct) != 1:
                    continue
            gw_edges: list[dict[str, Any]] = []
            for hit in best_hits:
                chosen = hit["route"]
                gw_edges.append(
                    {
                        "source": source_id,
                        "target": chosen["id"],
                        "kind": "http_request",
                        "confidence": "gateway",
                        "metadata": {
                            "file_path": call_file,
                            "line": call_line,
                            "method": chosen["method"],
                            "call_path": call_path,
                            "route_path": chosen["path"],
                        },
                        "evidence": [{"path": call_file, "line": call_line}],
                    }
                )
            edges_by_call[call_idx] = gw_edges

    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for call_idx in sorted(edges_by_call):
        for edge in edges_by_call[call_idx]:
            dedup_key = (edge["source"], edge["target"], edge["metadata"]["line"])
            if dedup_key not in seen:
                seen.add(dedup_key)
                edges.append(edge)

    edges.sort(
        key=lambda e: (
            e["source"],
            e["target"],
            e["metadata"]["file_path"],
            e["metadata"]["line"],
        )
    )
    return edges
