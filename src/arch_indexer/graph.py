# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic graph export for the architecture index (SPEC 6.1, v1.4)."""

from __future__ import annotations

import json
import re
import tomllib
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from arch_indexer.bundle import export_bundle
from arch_indexer.config import DEFAULT_DOCS_DIR
from arch_indexer.core.graph_io import git_head, load_graph  # noqa: F401
from arch_indexer.core.js_url import (
    _is_valid_http_url_or_route,
    _url_param_indices,
)
from arch_indexer.core.source_scope import is_js_ts_path, is_test_path, is_tool_config_file
from arch_indexer.dependencies import build_dependencies, discover_manifests
from arch_indexer.enclosing import build_caller_index, resolve_enclosing_symbol
from arch_indexer.graph_rules import (
    BUILTIN_BOUNDARY_RULES,
    BoundaryRuleIndex,
    classify_image,
    classify_terraform,
    edge_kind_for_token,
)
from arch_indexer.module_identity import (
    REVERSE_DOMAIN_TLDS,
    SOURCE_ROOTS,
    ModuleOptions,
    assign_module_names,
    load_module_options,
)
from arch_indexer.parts import derive_parts
from arch_indexer.plugins.base import ecosystem_for_language
from arch_indexer.resources import collect_resources
from arch_indexer.route_link import link_calls
from arch_indexer.rule_engine import (
    BoundaryRule,
    evaluate_entrypoint_rules,
    is_request_call,
    load_builtin_boundary_rules,
    load_builtin_entrypoint_rules,
    load_rule_overrides,
    merge_boundary_rules,
    merge_entrypoint_rules,
)
from arch_indexer.source_scope import filter_rows
from arch_indexer.store import IndexStore
from arch_indexer.toolchain import get_repo_files
from arch_indexer.viewer import has_viewer_v2_dist, render_viewer, render_viewer_v2

SCHEMA_VERSION = "1.4"
DEFAULT_DISPATCH_FANOUT_CAP = 5
DISPATCH_FANOUT_CAP = DEFAULT_DISPATCH_FANOUT_CAP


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


# Symbol kinds that may become service nodes; fields, parameters and locals may not.
CALLABLE_KINDS = frozenset({"function", "method", "class", "interface"})

# Calls that start an application: the enclosing entry then boots every trigger entry
# (scheduled, event, queue, runner) that lives under the booting file's package.
BOOT_CALLEES = (
    "org.springframework.boot.SpringApplication.run",
    "uvicorn.run",
    "NestFactory.create",
)
# Method names a framework invokes on a registered Python/TS callback object.
CALLBACK_METHOD_PATTERNS = re.compile(r"^(on_.*|handle.*|run|__call__|call|apply|execute)$")
_CALLBACK_LANGUAGES = frozenset({"python", "typescript"})
_BOOTED_KINDS = frozenset({"scheduled", "event", "queue"})
# Entry kinds whose file owns top-level code, so its ``<module>`` symbol may be a caller.
_MODULE_OWNER_KINDS = frozenset({"main", "cli"})

_SOURCE_ROOTS = SOURCE_ROOTS
_REVERSE_DOMAIN_TLDS = REVERSE_DOMAIN_TLDS

_URL_LITERAL_RE = re.compile(
    r"""https?://([A-Za-z0-9][A-Za-z0-9._-]*(?::\d{1,5})?)(?:/[^\s'"`]*)?"""
)
_SPRING_VALUE_RE = re.compile(r"""@Value\(\s*["']\$\{([^:}]+)(?::[^}]*)?\}["']\s*\)""")
_ENV_REF_RE = re.compile(
    r"""(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.(?:getenv|Getenv|LookupEnv)\s*\(\s*|process\.env\.)['"]?([A-Za-z_][A-Za-z0-9_]*)"""
)
_CFG_PROPS_PREFIX_RE = re.compile(
    r"""@ConfigurationProperties\([^)]*prefix\s*=\s*["']([^"']+)["']"""
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})
_SKIP_URL_CALL_NAMES = frozenset(
    {"header", "setHeader", "addHeader", "startsWith", "endsWith", "contains"}
)
_LOGGER_CALL_RE = re.compile(r"(?:^|\.)(?:log|logger|LOG)\.")


def _is_absolute_http_url(value: str) -> bool:
    """Return True when ``value`` is a literal ``http(s)://host`` URL."""
    m = _URL_LITERAL_RE.match(value.strip())
    if not m:
        return False
    return bool(urlparse(m.group(0)).hostname)


def _is_non_host_url_call(name_text: str, receiver_text: str = "") -> bool:
    """Return True for header setters, string predicates, and logger calls."""
    if receiver_text in ("log", "logger", "LOG") or _LOGGER_CALL_RE.search(name_text):
        return True
    leaf = name_text.rsplit(".", 1)[-1]
    return leaf in _SKIP_URL_CALL_NAMES or leaf.startswith("equals")


def _should_skip_url_line(line: str, url_start: int) -> bool:
    """Return True when a URL at ``url_start`` is in a comment or non-host call."""
    stripped = line.lstrip()
    if stripped.startswith(("//", "#", "/*", "*")):
        return True
    prefix = line[:url_start]
    if re.search(r"(?:^|\s)(?://|#)", prefix):
        return True
    last_open = prefix.rfind("/*")
    if last_open != -1 and last_open > prefix.rfind("*/"):
        return True

    call_stack: list[str] = []
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(prefix):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "(":
            before = prefix[:idx].rstrip()
            m = re.search(r"([A-Za-z_.$][\w.$]*)$", before)
            call_stack.append(m.group(1) if m else "")
        elif ch == ")" and call_stack:
            call_stack.pop()

    return any(c and _is_non_host_url_call(c) for c in call_stack)


def _row_dicts(store: IndexStore, query: str) -> list[dict[str, Any]]:
    try:
        return [dict(row) for row in store.conn.execute(query).fetchall()]
    except Exception:
        return []


def _parse_json_list(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


_json_list = _parse_json_list


def _module_language(languages: Counter[str]) -> str:
    code = [
        (-count, language)
        for language, count in languages.items()
        if language != "infra" and count > 0
    ]
    return min(code)[1] if code else "infra"


def module_key(module: str, language: str) -> str:
    """Collapse a file's dotted module path to a stable architecture module key."""
    parts = [part for part in module.split(".") if part]
    if not parts:
        return "root"
    if language == "java" and len(parts) >= 2 and parts[0] in _REVERSE_DOMAIN_TLDS:
        parts = parts[2:] or parts[-1:]
    while len(parts) > 1 and parts[0] in _SOURCE_ROOTS:
        parts = parts[1:]
    return parts[0] if parts else "root"


def _common_dir(paths: list[str]) -> str:
    dirs = [path.rsplit("/", 1)[0] if "/" in path else "" for path in paths]
    if any(not d for d in dirs):
        return "."
    parts = [d.split("/") for d in dirs]
    prefix: list[str] = []
    for segment in zip(*parts, strict=False):
        if len(set(segment)) == 1:
            prefix.append(segment[0])
        else:
            break
    return "/".join(prefix) or "."


def majority_tier(tiers: list[str]) -> str:
    counts = Counter(tiers)
    if counts.get("scip", 0) >= counts.get("tree-sitter", 0) and counts.get("scip", 0) > 0:
        return "scip"
    return "tree-sitter"


def _build_modules(
    file_rows: list[dict[str, Any]],
    options: ModuleOptions | None = None,
    symbols_by_file: dict[str, int] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str], dict[str, str]]:
    """Group files into modules; return (modules, module_id_by_file, tier_by_file)."""
    assigned = assign_module_names(file_rows, options, symbols_by_file=symbols_by_file)
    groups: dict[str, dict[str, Any]] = {}
    module_by_file: dict[str, str] = {}
    tier_by_file: dict[str, str] = {}
    for row in file_rows:
        path = row["path"]
        module_name = assigned.get(path, "root")
        module_id = f"mod:{module_name}"
        module_by_file[path] = module_id
        tier_by_file[path] = row["tier"]
        bucket = groups.setdefault(
            module_id,
            {
                "name": module_name,
                "files": [],
                "tiers": [],
                "languages": Counter(),
            },
        )
        bucket["files"].append(path)
        bucket["tiers"].append(row["tier"])
        bucket["languages"][row["language"]] += 1

    modules: list[dict[str, Any]] = []
    for module_id in sorted(groups):
        bucket = groups[module_id]
        tier_counts = Counter(bucket["tiers"])
        modules.append(
            {
                "id": module_id,
                "name": bucket["name"],
                "language": _module_language(bucket["languages"]),
                "path": _common_dir(bucket["files"]),
                "file_count": len(bucket["files"]),
                "tier": majority_tier(bucket["tiers"]),
                "tier_mix": {tier: tier_counts.get(tier, 0) for tier in ("scip", "tree-sitter")},
            }
        )
    return modules, module_by_file, tier_by_file


def _module_dependencies(
    ref_rows: list[dict[str, Any]],
    unresolved_rows: list[dict[str, Any]],
    file_rows: list[dict[str, Any]],
    module_by_file: dict[str, str],
    symbols_by_fqname: dict[str, dict[str, Any]],
) -> dict[str, set[str]]:
    """Module ids referenced by each module's in-repo imports, types, reads and calls.

    ``edges`` only connect callable symbols, so an import-only constants or types
    module has no inbound edge; these module-level dependencies keep such modules
    visible to reachability checks (spec §6.1).
    """
    files_by_module_name: dict[str, list[str]] = {}
    for row in file_rows:
        name = str(row.get("module") or "")
        if name:
            files_by_module_name.setdefault(name, []).append(row["path"])

    def target_files(fqname: str) -> list[str]:
        symbol = symbols_by_fqname.get(fqname)
        if symbol is not None:
            return [str(symbol["file_path"])]
        parts = fqname.split(".")
        for end in range(len(parts), 0, -1):
            files = files_by_module_name.get(".".join(parts[:end]))
            if files:
                return list(files)
        return []

    references = [(row.get("file_path"), row.get("symbol_fqname")) for row in ref_rows] + [
        (row.get("file_path"), row.get("raw_symbol")) for row in unresolved_rows
    ]

    dependencies: dict[str, set[str]] = {}
    for source_path, fqname in references:
        source_module = module_by_file.get(str(source_path or ""))
        if not source_module or not fqname:
            continue
        for target_file in target_files(str(fqname)):
            target_module = module_by_file.get(target_file)
            if target_module and target_module != source_module:
                dependencies.setdefault(source_module, set()).add(target_module)
    return dependencies


_symbol_index = build_caller_index
_enclosing_symbol = resolve_enclosing_symbol


def _entrypoint_nodes(
    entrypoint_rows: list[dict[str, Any]],
    module_by_file: dict[str, str],
    tier_by_file: dict[str, str],
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Build stable entrypoint nodes and a handler-symbol to node-ids map."""
    nodes: list[dict[str, Any]] = []
    handler_to_nodes: dict[str, list[str]] = {}
    used: set[str] = set()

    for row in entrypoint_rows:
        kind = row["kind"]
        method = (row["method"] or "").upper()
        route = row["route_or_trigger"]
        if kind == "http":
            method_tag = method or "ANY"
            node_kind, base, label = (
                "entrypoint",
                f"ep:{method_tag}:{route}",
                f"{method_tag} {route}",
            )
        elif kind == "api_call":
            node_kind, base, label = "frontend_caller", f"fe:{method}:{route}", f"{method} {route}"
        else:
            node_kind = "entrypoint"
            base, label = f"ep:{kind}:{row['name']}", f"{kind.upper()} {row['name']}"

        node_id = base
        if node_id in used:
            node_id = f"{base}@{row['file_path']}:{row['line']}"
        suffix = 2
        while node_id in used:
            node_id = f"{base}@{row['file_path']}:{row['line']}#{suffix}"
            suffix += 1
        used.add(node_id)

        metadata: dict[str, Any] = {"kind": kind}
        if method:
            metadata["method"] = method
        elif kind == "http":
            metadata["method"] = "ANY"
        if route:
            metadata["route"] = route
        auth = _parse_json_list(row["auth_symbols_json"])
        if auth:
            metadata["auth"] = auth

        nodes.append(
            {
                "id": node_id,
                "kind": node_kind,
                "label": label,
                "module_id": module_by_file.get(row["file_path"], "mod:root"),
                "file": row["file_path"],
                "line": row["line"],
                "symbol": row["name"],
                "tier": tier_by_file.get(row["file_path"], "tree-sitter"),
                "confidence": row.get("confidence") or "exact",
                "metadata": metadata,
            }
        )
        fqname = row["symbol_fqname"]
        if fqname:
            handler_to_nodes.setdefault(fqname, []).append(node_id)
    return nodes, handler_to_nodes


def _bound_entry(
    row: dict[str, Any],
    callers_by_file: dict[str, list[dict[str, Any]]],
    module_fq_by_file: dict[str, str],
    block_fq_by_file_line: dict[tuple[str, int], str],
) -> dict[str, Any]:
    """Bind a ``main``/``cli``/block entry to the innermost symbol around it."""
    if row["kind"] not in _MODULE_OWNER_KINDS:
        return row
    block_fqname = block_fq_by_file_line.get((row["file_path"], row["line"]))
    if block_fqname:
        return {**row, "symbol_fqname": block_fqname}
    if row["symbol_fqname"]:
        return row
    symbol = _enclosing_symbol(callers_by_file, row["file_path"], row["line"], row.get("col"))
    fqname = symbol["fqname"] if symbol else module_fq_by_file.get(row["file_path"])
    return {**row, "symbol_fqname": fqname} if fqname else row


def _boundary_id(boundary: str, canonical: str) -> str:
    """Deterministic graph id for a data store or external sink."""
    return ("ds:" if boundary == "datastore" else "ext:") + canonical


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
    classify = _graph_token_classifier(rules, classifier)
    active_rules = BUILTIN_BOUNDARY_RULES if rules is None else tuple(rules)
    request_rules = {rule.id: rule for rule in active_rules if rule.request_calls}
    type_import_sites = {
        (row["file_path"], int(row["line"]))
        for row in ref_rows
        if row.get("ref_kind") in ("type", "import")
    }

    def consider(
        token: str,
        file_path: str,
        line: int,
        *,
        ref_kind: str | None,
        allow_edge: bool,
    ) -> None:
        classified = classify(token, ecos.get(file_path))
        if classified is None:
            return
        boundary, kind, canonical, label, rule_id = classified
        target_id = _boundary_id(boundary, canonical)
        if target_id == "ext:http" and (file_path, int(line)) in suppressed_http:
            return
        record = boundaries.setdefault(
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
        record["evidence"].add(f"{file_path}:{line}")
        record["rule_ids"].add(rule_id)

        if not allow_edge:
            return
        if ref_kind in ("type", "import"):
            return
        if ref_kind != "call" and file_path.endswith(_CALL_ONLY_BOUNDARY_SUFFIXES):
            return
        request_rule = request_rules.get(rule_id)
        if request_rule is not None and not is_request_call(request_rule, token):
            return
        if ref_kind is None and (file_path, int(line)) in type_import_sites:
            return
        if kind in ("http_api", "llm_api") and _is_exception_type_token(token):
            return

        symbol = _enclosing_symbol(symbols_by_file, file_path, line)
        if symbol is not None:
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
                }
            )

    external_roots = {_external_root(row["raw_symbol"]) for row in unresolved_rows}
    for row in ref_rows:
        fqname = row["symbol_fqname"]
        if fqname in symbols_by_fqname:
            continue
        if _external_root(fqname) in external_roots:
            consider(
                fqname,
                row["file_path"],
                int(row["line"]),
                ref_kind=row.get("ref_kind"),
                allow_edge=True,
            )
    for row in unresolved_rows:
        consider(
            row["raw_symbol"],
            row["file_path"],
            int(row["line"]),
            ref_kind=row.get("ref_kind"),
            allow_edge=True,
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

    Applies to any boundary rule defining ``request_calls`` (the built-in JVM HTTP client
    rules).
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
    request_rules = {rule.id: rule for rule in active_rules if rule.request_calls}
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
_CALL_ONLY_BOUNDARY_SUFFIXES = (".java",)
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


def _declaration_header(src_text: str, sym_name: str) -> str:
    """Return the text after ``class``/``interface <sym_name>`` up to the body brace."""
    decl_re = re.compile(rf"\b(?:class|interface)\s+{re.escape(sym_name)}\b([^{{]*)")
    return "\n".join(m.group(1) for m in decl_re.finditer(src_text))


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


def _declares_typed_ident(line: str, col: int, type_name: str, ident: str) -> bool:
    """Return True when ``type_name ident`` starts at ``col`` on the given line."""
    rest = line[col:]
    if not rest.startswith(type_name):
        return False
    i = len(type_name)
    if i < len(rest) and rest[i] == "<":
        depth = 0
        while i < len(rest):
            if rest[i] == "<":
                depth += 1
            elif rest[i] == ">":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
    while i < len(rest) and rest[i].isspace():
        i += 1
    if not rest.startswith(ident, i):
        return False
    j = i + len(ident)
    if j < len(rest) and _IDENT_CHARS_RE.match(rest, j):
        return False
    while j < len(rest) and rest[j].isspace():
        j += 1
    return j >= len(rest) or rest[j] in ";=,)"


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
) -> list[dict[str, Any]]:
    """Propagate datastore classifications across in-repo repository interfaces."""
    classify = _graph_token_classifier(rules, classifier)
    # Map pgvector columns from SQL migrations to detect pgvector JPA entities.
    vector_tables: set[str] = set()
    seen_sql_files: set[str] = set()
    lines_cache: dict[str, list[str]] = {}

    def read_text(rel_path: str) -> str | None:
        try:
            return (repo / rel_path).read_text(encoding="utf-8", errors="replace")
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
        for sym in entity_syms:
            repo_headers[sym["fqname"]] = _declaration_header(text, sym["name"])
            if has_vector_column or (table_name is not None and table_name in vector_tables):
                vector_entities.add(sym["name"])
                vector_entities.add(sym["fqname"])

    # Repositories: in-repo types extending/implementing an external datastore base.
    repo_stores: dict[str, list[tuple[str, str, str, str, str]]] = {}
    for rel in symbol_relations:
        if rel.get("kind") not in ("implements", "extends"):
            continue
        from_fq = rel.get("source_fqname") or ""
        to_fq = rel.get("target_fqname") or ""
        if from_fq not in symbols_by_fqname:
            continue
        if to_fq in symbols_by_fqname:
            continue
        from_sym = symbols_by_fqname[from_fq]
        classified = classify(to_fq, eco_by_file.get(from_sym["file_path"]))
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

    if not repo_stores:
        return []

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
        if not field_sym["file_path"].endswith(_JAVA_SOURCE_SUFFIXES):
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

    candidates: list[dict[str, Any]] = []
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
    return candidates


def dispatch_unit_by_file(file_rows: Iterable[dict[str, Any]]) -> dict[str, str]:
    """Build unit per file (``unit_id``, else the stored ``module``) for the fan-out policy."""
    return {
        row["path"]: str(row.get("unit_id") or row.get("module") or "")
        for row in file_rows
        if row.get("path")
    }


def dispatch_over_cap(
    owner_unit: str | None,
    target_units: Iterable[str | None],
    target_count: int,
    fanout_cap: int,
) -> bool:
    """Interface-role fan-out policy: True when a dispatch expansion must be dropped.

    An in-repo interface with an implementer in another build unit is an extension point
    (``ActionExecutor`` in ``acp-jobs`` implemented across solution modules): every
    expansion is a real cross-unit dependency, so it is never capped. A family whose
    implementers all share the interface's unit is local polymorphism and keeps
    ``[graph] dispatch_fanout_cap``.
    """
    if target_count <= fanout_cap:
        return False
    return all(unit == owner_unit for unit in target_units)


def _dispatch_edges(
    call_edges: list[dict[str, Any]],
    symbol_rows: list[dict[str, Any]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    symbol_relations: list[dict[str, Any]],
    *,
    fanout_cap: int = DEFAULT_DISPATCH_FANOUT_CAP,
    unit_by_file: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """Expand polymorphic ``calls`` to in-repo interface/abstract methods and ``implements``.

    Over-cap expansions are dropped and counted unless the interface is a cross-unit
    extension point (``dispatch_over_cap``).
    """
    units = unit_by_file or {}

    def unit_of(fqname: str) -> str | None:
        sym = symbols_by_fqname.get(fqname)
        return units.get(sym["file_path"]) if sym is not None else None

    impls_by_base: dict[str, set[str]] = {}
    overrides_by_method: dict[str, set[str]] = {}
    implements_edges: list[dict[str, Any]] = []

    for rel in symbol_relations:
        rkind = rel.get("kind")
        from_fq = rel.get("source_fqname") or ""
        to_fq = rel.get("target_fqname") or ""
        if rkind in ("implements", "extends"):
            if from_fq in symbols_by_fqname and to_fq in symbols_by_fqname:
                impls_by_base.setdefault(to_fq, set()).add(from_fq)
            if (
                rkind == "implements"
                and from_fq in symbols_by_fqname
                and to_fq in symbols_by_fqname
            ):
                implements_edges.append(
                    {
                        "source_fqname": from_fq,
                        "target_fqname": to_fq,
                        "file": rel.get("file_path") or symbols_by_fqname[from_fq]["file_path"],
                        "line": rel.get("line") or symbols_by_fqname[from_fq]["start_line"],
                    }
                )
        elif rkind == "overrides" and from_fq in symbols_by_fqname and to_fq in symbols_by_fqname:
            overrides_by_method.setdefault(to_fq, set()).add(from_fq)

    # Collect transitive implementers bounded cycle-safely.
    def all_implementers(base_fq: str) -> list[str]:
        seen: set[str] = set()
        queue = sorted(impls_by_base.get(base_fq, ()))
        while queue:
            cur = queue.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            for nxt in sorted(impls_by_base.get(cur, ())):
                if nxt not in seen:
                    queue.append(nxt)
        return sorted(seen)

    methods_by_class: dict[str, dict[str, str]] = {}
    for sym in symbol_rows:
        if sym["kind"] in ("method", "function") and "." in sym["fqname"]:
            cls_fq = sym["fqname"].rsplit(".", 1)[0]
            methods_by_class.setdefault(cls_fq, {})[sym["name"]] = sym["fqname"]

    poly_edges: list[dict[str, Any]] = []
    truncated: dict[str, int] = {}

    for call in call_edges:
        callee_fq = call["target_fqname"]
        callee_sym = symbols_by_fqname.get(callee_fq)
        if callee_sym is None or "." not in callee_fq:
            continue
        owner_fq = callee_fq.rsplit(".", 1)[0]
        owner_sym = symbols_by_fqname.get(owner_fq)
        if owner_sym is None:
            continue
        has_subtypes = owner_fq in impls_by_base
        if owner_sym["kind"] != "interface" and not (
            has_subtypes
            and (
                callee_fq in overrides_by_method
                or "abstract" in (owner_sym.get("decorators_json") or "").lower()
                or owner_sym["kind"] == "class"
            )
        ):
            continue
        # Only dispatch when interface OR subclasses explicitly implement/override
        if owner_sym["kind"] != "interface" and not (
            callee_fq in overrides_by_method or has_subtypes
        ):
            continue
        # Dispatch only to subclasses explicitly implementing or overriding the target.
        targets = sorted(overrides_by_method.get(callee_fq, ()))
        if not targets and has_subtypes:
            mname = callee_sym["name"]
            targets = sorted(
                {
                    methods_by_class[impl_fq][mname]
                    for impl_fq in all_implementers(owner_fq)
                    if mname in methods_by_class.get(impl_fq, {})
                }
            )
        if not targets:
            continue
        if dispatch_over_cap(
            unit_of(owner_fq), (unit_of(t) for t in targets), len(targets), fanout_cap
        ):
            truncated[callee_fq] = len(targets)
            continue
        confidence = "exact" if len(targets) == 1 else "heuristic"
        for tgt in targets:
            if tgt != call["source_fqname"]:
                poly_edges.append(
                    {
                        "source_fqname": call["source_fqname"],
                        "target_fqname": tgt,
                        "file": call["file"],
                        "line": call["line"],
                        "confidence": confidence,
                        "metadata": {"dispatch": "polymorphic"},
                    }
                )

    return poly_edges, implements_edges, truncated


def _unquote_arg(text: str) -> str | None:
    s = text.strip()
    if len(s) >= 2 and s[0] in ("'", '"', "`") and s[-1] == s[0]:
        return s[1:-1]
    return None


_HTTP_ROOT_EXACT = frozenset(
    {
        "fetch",
        "window.fetch",
        "globalthis.fetch",
        "axios",
        "ky",
        "got",
        "superagent",
        "ofetch",
    }
)


def _http_wrappers(
    all_facts: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    entrypoint_rows: list[dict[str, Any]],
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None,
    *,
    classifier: BoundaryRuleIndex | None = None,
    reference_rows: list[dict[str, Any]] | None = None,
    include_tests: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Detect in-repo JS/TS HTTP client wrappers and emit synthetic ``fe:`` caller entries/edges."""
    classify = _graph_token_classifier(rules, classifier)

    def in_wrapper_scope(fpath: str) -> bool:
        return (
            is_js_ts_path(fpath)
            and not is_tool_config_file(fpath)
            and (include_tests or not is_test_path(fpath))
        )

    js_symbols_by_fqname = {
        fq: sym for fq, sym in symbols_by_fqname.items() if in_wrapper_scope(sym["file_path"])
    }
    same_file_by_name: dict[tuple[str, str], list[str]] = {}
    for fq, sym in js_symbols_by_fqname.items():
        sname = str(sym.get("name") or fq.rsplit(".", 1)[-1])
        same_file_by_name.setdefault((sym["file_path"], sname), []).append(fq)

    call_refs_by_point: dict[tuple[str, int, int], list[str]] = {}
    for ref in reference_rows or ():
        if ref.get("ref_kind") != "call":
            continue
        rpath = ref.get("file_path")
        rline = ref.get("line")
        rcol = ref.get("col")
        rfq = ref.get("symbol_fqname")
        if not rpath or rline is None or rcol is None or not rfq:
            continue
        rpath_s = str(rpath)
        if not in_wrapper_scope(rpath_s):
            continue
        call_refs_by_point.setdefault((rpath_s, int(rline), int(rcol)), []).append(str(rfq))

    # Map literal constants and prefix helper functions (e.g. `lsqmApi = (p='') => '/api/...${p}'`).
    literal_consts: dict[tuple[str, str], str] = {}
    prefix_fns: dict[tuple[str, str], str] = {}
    prefix_fn_by_name: dict[str, list[str]] = {}
    for fact in all_facts:
        if fact.get("kind") != "literal_const" or not in_wrapper_scope(fact["file_path"]):
            continue
        payload = _json_obj(fact.get("args_json"))
        if not isinstance(payload, dict) or not fact.get("name_text"):
            continue
        val = payload.get("value")
        if not isinstance(val, str):
            continue
        name = str(fact["name_text"])
        if payload.get("prefix_fn"):
            prefix_fns[(fact["file_path"], name)] = val
            prefix_fn_by_name.setdefault(name, []).append(val)
        else:
            literal_consts[(fact["file_path"], name)] = val

    # Seed HTTP-client calls: fetch / axios / ky / got / superagent / ofetch / npm http_api rules.
    def is_http_root_call(fact: dict[str, Any]) -> bool:
        name = str(fact.get("name_text") or "")
        lowered = name.lower()
        if lowered in _HTTP_ROOT_EXACT or lowered.startswith("axios."):
            return True
        for candidate in (fact.get("name_fqname"), name):
            if candidate:
                cls = classify(str(candidate), ecosystem="npm")
                if cls is not None and cls[1] == "http_api":
                    return True
        return False

    call_facts = [
        f for f in all_facts if f.get("kind") == "call" and in_wrapper_scope(f["file_path"])
    ]
    # Identify wrapper functions: wrapper_fq -> set of URL parameter indices.
    wrapper_params: dict[str, set[int]] = {}
    calls_by_enclosing: dict[str, list[dict[str, Any]]] = {}
    calls_with_enclosing: list[tuple[dict[str, Any], dict[str, Any] | None]] = []

    for fact in call_facts:
        enc = _enclosing_symbol(
            symbols_by_file, fact["file_path"], int(fact["line"]), fact.get("col")
        )
        calls_with_enclosing.append((fact, enc))
        if enc is None or enc["fqname"] not in js_symbols_by_fqname:
            continue
        calls_by_enclosing.setdefault(enc["fqname"], []).append(fact)

    # Level 0 wrappers directly calling fetch/axios/httpClient with a URL param.
    for enc_fq, facts_list in calls_by_enclosing.items():
        for fact in facts_list:
            if not is_http_root_call(fact):
                continue
            extra = _json_obj(fact.get("extra_json"))
            params = extra.get("enclosing_params") if isinstance(extra, dict) else None
            if not isinstance(params, list) or not params:
                continue
            p_idxs = _url_param_indices(_json_list(fact.get("args_json")), params, {0})
            if p_idxs:
                wrapper_params.setdefault(enc_fq, set()).update(p_idxs)

    def resolve_call_target_fqs(fact: dict[str, Any], enc_fq: str | None = None) -> list[str]:
        out: list[str] = []

        def add_target(fq: str | None) -> None:
            if fq and fq in js_symbols_by_fqname and fq not in out:
                out.append(fq)

        add_target(fact.get("name_fqname"))

        fpath = fact["file_path"]
        extra = _json_obj(fact.get("extra_json"))
        callee_line = extra.get("callee_line") if isinstance(extra, dict) else None
        callee_col = extra.get("callee_col") if isinstance(extra, dict) else None
        if callee_line is not None and callee_col is not None:
            for cand in call_refs_by_point.get((fpath, int(callee_line), int(callee_col)), ()):
                add_target(cand)
        else:
            col = fact.get("col")
            if col is not None:
                for cand in call_refs_by_point.get((fpath, int(fact["line"]), int(col)), ()):
                    add_target(cand)

        nt = str(fact.get("name_text") or "").strip()
        short = nt.rsplit(".", 1)[-1]
        if "." not in nt:
            for cand in same_file_by_name.get((fpath, nt), ()):
                if js_symbols_by_fqname[cand].get("kind") != "method":
                    add_target(cand)
        elif nt.startswith("this.") and nt.count(".") == 1:
            if enc_fq and "." in enc_fq:
                add_target(f"{enc_fq.rsplit('.', 1)[0]}.{short}")
        else:
            for cand in same_file_by_name.get((fpath, short), ()):
                if cand.endswith(f".{nt}"):
                    add_target(cand)
        return out

    # Propagate 1..3 hops for layered wrappers (e.g. apiRequest -> trackedFetch -> fetch).
    for _hop in range(3):
        changed = False
        for enc_fq, facts_list in calls_by_enclosing.items():
            for fact in facts_list:
                targets = resolve_call_target_fqs(fact, enc_fq)
                if not any(t in wrapper_params for t in targets):
                    continue
                target_idxs: set[int] = set()
                for t in targets:
                    target_idxs.update(wrapper_params.get(t, ()))
                extra = _json_obj(fact.get("extra_json"))
                enc_params = extra.get("enclosing_params") if isinstance(extra, dict) else None
                if not isinstance(enc_params, list):
                    continue
                args = _json_list(fact.get("args_json"))
                for p_idx in _url_param_indices(args, enc_params, target_idxs):
                    if p_idx not in wrapper_params.get(enc_fq, ()):
                        wrapper_params.setdefault(enc_fq, set()).add(p_idx)
                        changed = True
        if not changed:
            break

    if not wrapper_params:
        return [], []

    def resolve_url_arg(arg: dict[str, Any], file_path: str) -> str | None:
        raw_txt = str(arg.get("text") or "").strip()
        kind = arg.get("kind")
        if kind == "literal":
            return _unquote_arg(raw_txt)
        if kind == "other":
            # Template string (`...${x}...`)
            if raw_txt.startswith("`") and raw_txt.endswith("`"):
                return raw_txt[1:-1]
            # Prefix helper call: lsqmApi('/bulk-imports') or lsqmApi(`/items/${id}`)
            m = re.match(r"^([A-Za-z_]\w*)\((.+)\)$", raw_txt)
            if m:
                fn_name, inner = m.group(1), m.group(2).strip()
                prefix = prefix_fns.get((file_path, fn_name))
                if prefix is None and len(prefix_fn_by_name.get(fn_name, ())) == 1:
                    prefix = prefix_fn_by_name[fn_name][0]
                if prefix is not None:
                    inner_val = _unquote_arg(inner)
                    if inner_val is not None:
                        return prefix + inner_val
        if kind == "ref":
            ident = raw_txt.rsplit(".", 1)[-1]
            if (file_path, ident) in literal_consts:
                return literal_consts[(file_path, ident)]
        return None

    existing_api_sites = {
        (ep["file_path"], int(ep["line"])) for ep in entrypoint_rows if ep.get("kind") == "api_call"
    }
    wrapper_calls: list[dict[str, Any]] = []
    wrapper_caller_edges: list[dict[str, Any]] = []
    seen_sites: set[tuple[str, int, str]] = set()

    for fact, enc in calls_with_enclosing:
        fpath = fact["file_path"]
        line = int(fact["line"])
        targets = resolve_call_target_fqs(fact, enc["fqname"] if enc else None)
        matched_idxs: set[int] = set()
        for t in targets:
            matched_idxs.update(wrapper_params.get(t, ()))
        if not matched_idxs:
            continue
        if (fpath, line) in existing_api_sites:
            continue
        args = _json_list(fact.get("args_json"))
        url_val: str | None = None
        for arg in args:
            if arg.get("pos") in matched_idxs:
                url_val = resolve_url_arg(arg, fpath)
                if url_val:
                    break
        if not url_val or not _is_valid_http_url_or_route(url_val):
            continue
        extra = _json_obj(fact.get("extra_json"))
        http_method = extra.get("http_method") if isinstance(extra, dict) else None
        key = (fpath, line, url_val)
        if key in seen_sites:
            continue
        seen_sites.add(key)

        fe_id = f"fe:{http_method or 'CALL'}:{url_val}@{fpath}:{line}"
        wrapper_calls.append(
            {
                "id": fe_id,
                "file": fpath,
                "line": line,
                "method": http_method,
                "path": url_val,
                "caller_fqname": enc["fqname"] if enc else None,
            }
        )
        if enc is not None and enc["fqname"] in js_symbols_by_fqname:
            wrapper_caller_edges.append(
                {
                    "caller_fqname": enc["fqname"],
                    "fe_id": fe_id,
                    "file": fpath,
                    "line": line,
                }
            )

    return wrapper_calls, wrapper_caller_edges


def _json_obj(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _camel_to_kebab(name: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", name).lower()


def _image_basename(image: Any) -> str:
    if not isinstance(image, str):
        return ""
    stripped = image.strip()
    if not stripped:
        return ""
    base = stripped.split("@", 1)[0].rsplit("/", 1)[-1].split(":", 1)[0]
    if "${" in base or "}" in base:
        return ""
    return base


def _stable_project_names(repo: Path, infra_rows: list[dict[str, Any]]) -> set[str]:
    names: set[str] = set()

    def add(raw: Any) -> None:
        text = str(raw or "").strip().lower()
        if text:
            names.add(text)

    for row in infra_rows:
        summary = _json_obj(row.get("summary_json"))
        if isinstance(summary, dict):
            add(summary.get("project"))
    try:
        package = _json_obj((repo / "package.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        package = None
    if isinstance(package, dict):
        package_name = str(package.get("name") or "").strip()
        if package_name.startswith("@") and "/" in package_name:
            package_name = package_name.split("/", 1)[1]
        add(package_name)
    try:
        pyproject = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        pyproject = None
    project = pyproject.get("project") if isinstance(pyproject, dict) else None
    if isinstance(project, dict):
        add(project.get("name"))
    return names


def _sidecar_label(name: str, image: str | None) -> str:
    base = _image_basename(image)
    if base and base != name:
        return f"{name} ({base})"
    return name


def _collect_infra_boundaries(
    infra_rows: list[dict[str, Any]],
    file_rows: list[dict[str, Any]],
    fact_rows: list[dict[str, Any]],
    boundary_candidates: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    *,
    repo: Path,
    part_names: set[str],
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
) -> tuple[
    dict[str, dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Collect infra stores, sidecars (``svc:*``), outbound host splits, and sidecar edges.

    Returns ``(infra_boundaries, sidecars_list, extra_sidecar_edges, remaining_candidates)``.
    """
    boundaries: dict[str, dict[str, Any]] = {}
    raw_services: list[dict[str, Any]] = []
    config_bindings_by_key: dict[str, list[dict[str, Any]]] = {}
    env_url_refs_from_services: list[tuple[str, str, str, str]] = []  # (key, host, val, ev)

    def add_boundary(
        boundary: str,
        kind: str,
        canonical: str,
        label: str,
        evidence: str,
        rule_id: str | None = None,
    ) -> str:
        bid = _boundary_id(boundary, canonical)
        rec = boundaries.setdefault(
            bid,
            {
                "boundary": boundary,
                "kind": kind,
                "canonical": canonical,
                "label": label,
                "evidence": set(),
                "rule_ids": set(),
            },
        )
        rec["evidence"].add(evidence)
        if rule_id:
            rec["rule_ids"].add(rule_id)
        return bid

    for row in infra_rows:
        summary = _json_obj(row.get("summary_json"))
        if not isinstance(summary, dict):
            continue
        evidence = f"{row['file_path']}:{row['line']}"
        stype = summary.get("type")

        if stype == "extension":
            ext_name = str(summary.get("name") or "").lower()
            if ext_name in ("vector", "pgvector"):
                add_boundary(
                    "datastore",
                    "vector_store",
                    "pgvector",
                    "pgvector",
                    evidence,
                    "builtin:pgvector",
                )
            continue

        image = summary.get("image")
        classified_img = (
            classify_image(image, rules=rules) if isinstance(image, str) and image else None
        )
        if classified_img is not None:
            add_boundary("datastore", *classified_img, evidence)

        resource_type = summary.get("resource_type")
        if isinstance(resource_type, str):
            classified_tf = classify_terraform(resource_type, rules=rules)
            if classified_tf is not None:
                add_boundary("datastore", *classified_tf, evidence)

        if stype == "table" and isinstance(summary.get("table"), str) and summary["table"]:
            add_boundary("datastore", "sql", "sql-schema", "SQL schema (migrations)", evidence)

        if stype == "service" and summary.get("service"):
            svc_name = str(summary["service"])
            env_dict = summary.get("environment") or {}
            if isinstance(env_dict, dict):
                for ek, ev_val in env_dict.items():
                    if not isinstance(ev_val, str) or not ev_val:
                        continue
                    # Extract ${VAR:-http://host:port} or plain http://host:port
                    unwrapped = re.sub(r"\$\{[^:}]+:-([^}]+)\}", r"\1", ev_val).strip()
                    m = _URL_LITERAL_RE.search(unwrapped)
                    if m:
                        parsed = urlparse(m.group(0))
                        if parsed.hostname:
                            env_url_refs_from_services.append(
                                (str(ek), parsed.hostname.lower(), m.group(0), evidence)
                            )
            if classified_img is None:
                raw_services.append(
                    {
                        "name": svc_name,
                        "container_name": summary.get("container_name"),
                        "image": image or "",
                        "build": summary.get("build"),
                        "file": row["file_path"],
                        "line": int(row["line"]),
                        "kind": row["kind"],
                    }
                )

        if stype == "config_binding":
            key = str(summary.get("key") or "")
            host = summary.get("url_host")
            val = summary.get("value")
            profile = summary.get("profile")
            if key and host:
                binding = {
                    "key": key,
                    "host": str(host).lower(),
                    "value": val,
                    "profile": profile,
                    "evidence": {"path": row["file_path"], "line": int(row["line"])},
                }
                config_bindings_by_key.setdefault(key.lower(), []).append(binding)

    # Also treat compose environment URLs pointing to a service as config bindings for that key.
    for key, host, val, ev_str in env_url_refs_from_services:
        epath, eline_s = ev_str.rsplit(":", 1)
        config_bindings_by_key.setdefault(key.lower(), []).append(
            {
                "key": key,
                "host": host,
                "value": val,
                "profile": None,
                "evidence": {"path": epath, "line": int(eline_s)},
            }
        )

    referenced_hosts = {b["host"] for b_list in config_bindings_by_key.values() for b in b_list}

    def _is_repo_local_build(build_val: Any, compose_file: str) -> bool:
        if build_val is None:
            return False
        if isinstance(build_val, str):
            ctx = build_val.strip()
        elif isinstance(build_val, dict):
            raw_ctx = build_val.get("context")
            ctx = raw_ctx.strip() if isinstance(raw_ctx, str) else "."
        else:
            ctx = "."
        ctx = ctx or "."
        if "://" in ctx or ctx.startswith("git@"):
            return False
        base_dir = (repo / compose_file).parent
        try:
            resolved_repo = repo.resolve()
            resolved_ctx = (base_dir / ctx).resolve()
            return resolved_ctx == resolved_repo or resolved_ctx.is_relative_to(resolved_repo)
        except OSError:
            return False

    project_names = _stable_project_names(repo, infra_rows)
    owned_names = {name.strip().lower() for name in part_names} | project_names

    def _is_owned_name(name: str) -> bool:
        if not name:
            return False
        if name in owned_names:
            return True
        return any(name.startswith(f"{project}-") for project in project_names)

    sidecar_map: dict[str, dict[str, Any]] = {}
    for svc in raw_services:
        sname = svc["name"]
        build_val = svc.get("build")
        if _is_repo_local_build(build_val, svc["file"]):
            continue
        if any(
            _is_owned_name(candidate)
            for candidate in (
                sname.strip().lower(),
                str(svc.get("container_name") or "").strip().lower(),
                _image_basename(svc.get("image")).lower(),
            )
        ):
            continue
        if build_val is not None and sname.lower() not in referenced_hosts:
            continue
        sid = f"svc:{sname}"
        if sid not in sidecar_map:
            sidecar_map[sid] = {
                "id": sid,
                "name": sname,
                "image": svc["image"],
                "source": {"path": svc["file"], "line": svc["line"]},
                "bound_by": [],
            }

    sidecars_by_host = {sc["name"].lower(): sc for sc in sidecar_map.values()}

    def lookup_binding(key: str) -> dict[str, Any] | None:
        hits = config_bindings_by_key.get(key.lower())
        if not hits:
            return None
        # Default profile wins; fallback to first deterministic entry.
        default_hits = [h for h in hits if h.get("profile") is None]
        chosen = sorted(
            default_hits or hits,
            key=lambda h: (h["evidence"]["path"], h["evidence"]["line"], h["host"]),
        )[0]
        return chosen

    # Discover host bindings per file/symbol from code (@Value, env vars, URL literals).
    file_host_bindings: dict[
        str, list[tuple[str, str, int, str]]
    ] = {}  # file -> [(host, key_or_lit, line, evidence_path)]
    symbol_host_bindings: dict[str, list[tuple[str, dict[str, Any]]]] = {}

    for fact in fact_rows:
        fkind = fact.get("kind")
        if fkind == "literal_const":
            pl = _json_obj(fact.get("args_json"))
            if isinstance(pl, dict) and isinstance(pl.get("value"), str):
                m = _URL_LITERAL_RE.search(pl["value"])
                if m:
                    parsed = urlparse(m.group(0))
                    if parsed.hostname:
                        file_host_bindings.setdefault(fact["file_path"], []).append(
                            (
                                parsed.hostname.lower(),
                                m.group(0),
                                int(fact["line"]),
                                fact["file_path"],
                            )
                        )
        elif fkind == "call":
            if _is_non_host_url_call(
                str(fact.get("name_text") or ""),
                str(fact.get("receiver_text") or ""),
            ):
                continue
            for arg in _json_list(fact.get("args_json")):
                if arg.get("kind") == "literal":
                    m = _URL_LITERAL_RE.search(str(arg.get("text") or ""))
                    if m:
                        parsed = urlparse(m.group(0))
                        if parsed.hostname:
                            enc = _enclosing_symbol(
                                symbols_by_file,
                                fact["file_path"],
                                int(fact["line"]),
                                fact.get("col"),
                            )
                            ev = {"path": fact["file_path"], "line": int(fact["line"])}
                            if enc:
                                symbol_host_bindings.setdefault(enc["fqname"], []).append(
                                    (parsed.hostname.lower(), ev)
                                )

    for frow in file_rows:
        if frow.get("language") == "infra":
            continue
        rel = frow["path"]
        full = repo / rel
        if not full.is_file():
            continue
        try:
            lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        cfg_prefixes: list[str] = []
        for idx, line in enumerate(lines, start=1):
            pm = _CFG_PROPS_PREFIX_RE.search(line)
            if pm:
                cfg_prefixes.append(pm.group(1))
            for vm in _SPRING_VALUE_RE.finditer(line):
                bound = lookup_binding(vm.group(1))
                if bound:
                    file_host_bindings.setdefault(rel, []).append(
                        (bound["host"], vm.group(1), idx, bound["evidence"]["path"])
                    )
                    enc = _enclosing_symbol(symbols_by_file, rel, idx)
                    if enc:
                        symbol_host_bindings.setdefault(enc["fqname"], []).append(
                            (bound["host"], bound["evidence"])
                        )
            for em in _ENV_REF_RE.finditer(line):
                bound = lookup_binding(em.group(1))
                if bound:
                    file_host_bindings.setdefault(rel, []).append(
                        (bound["host"], em.group(1), idx, bound["evidence"]["path"])
                    )
                    enc = _enclosing_symbol(symbols_by_file, rel, idx)
                    if enc:
                        symbol_host_bindings.setdefault(enc["fqname"], []).append(
                            (bound["host"], bound["evidence"])
                        )
            if "http://" in line or "https://" in line:
                for um in _URL_LITERAL_RE.finditer(line):
                    if _should_skip_url_line(line, um.start()):
                        continue
                    parsed = urlparse(um.group(0))
                    if parsed.hostname:
                        enc = _enclosing_symbol(symbols_by_file, rel, idx)
                        if enc:
                            symbol_host_bindings.setdefault(enc["fqname"], []).append(
                                (parsed.hostname.lower(), {"path": rel, "line": idx})
                            )

        # Resolve `@ConfigurationProperties(prefix = "...")` + camel/kebab field names.
        for prefix in cfg_prefixes:
            prefix_l = prefix.lower() + "."
            for ckey, blist in config_bindings_by_key.items():
                if not ckey.startswith(prefix_l):
                    continue
                suffix = ckey[len(prefix_l) :]
                camel = re.sub(r"-([a-z0-9])", lambda m: m.group(1).upper(), suffix)
                if any(
                    re.search(rf"\b(?:{re.escape(camel)}|{re.escape(suffix)})\b", ln)
                    for ln in lines
                ):
                    chosen = sorted(
                        [b for b in blist if b.get("profile") is None] or blist,
                        key=lambda h: (h["evidence"]["path"], h["evidence"]["line"]),
                    )[0]
                    file_host_bindings.setdefault(rel, []).append(
                        (chosen["host"], ckey, 1, chosen["evidence"]["path"])
                    )

    # Split outbound ext:http candidates using symbol/file host bindings.
    remaining_candidates: list[dict[str, Any]] = []
    sidecar_edges: list[dict[str, Any]] = []

    def best_host_for(source_fq: str, file_path: str) -> tuple[str, dict[str, Any]] | None:
        sym_hits = symbol_host_bindings.get(source_fq)
        if sym_hits:
            return sym_hits[0]
        f_hits = file_host_bindings.get(file_path)
        if f_hits:
            # Prefer a sidecar host over non-sidecar if both exist in the file.
            for host, _k, line_no, ev_path in f_hits:
                if host in sidecars_by_host:
                    return host, {"path": ev_path, "line": line_no}
            for host, _k, line_no, ev_path in f_hits:
                if host not in _LOCAL_HOSTS:
                    return host, {"path": ev_path, "line": line_no}
        return None

    for cand in boundary_candidates:
        if cand["target"] != "ext:http":
            remaining_candidates.append(cand)
            continue
        hit = best_host_for(cand["source_fqname"], cand["file"])
        if hit is None:
            remaining_candidates.append(cand)
            continue
        host, ev = hit
        if host in sidecars_by_host:
            sc = sidecars_by_host[host]
            sc["bound_by"].append({"path": cand["file"], "line": cand["line"]})
            if ev != sc["source"]:
                sc["bound_by"].append(ev)
            sidecar_edges.append(
                {
                    "source_fqname": cand["source_fqname"],
                    "target": sc["id"],
                    "kind": "http_request",
                    "file": cand["file"],
                    "line": cand["line"],
                }
            )
        elif host not in _LOCAL_HOSTS:
            bid = add_boundary(
                "sink",
                "http_api",
                f"host:{host}",
                host,
                f"{cand['file']}:{cand['line']}",
                "builtin:http",
            )
            boundaries[bid]["evidence"].add(f"{ev['path']}:{ev['line']}")
            remaining_candidates.append(
                {
                    **cand,
                    "target": bid,
                    "canonical": f"host:{host}",
                }
            )
        else:
            remaining_candidates.append(cand)

    # Also emit sidecar edges for symbols/files whose host bindings match a sidecar
    # directly even when no external `java.net.http` ref row was emitted in `references`.
    already_linked_files = {(e["file"], e["target"]) for e in sidecar_edges}

    def sidecar_source_symbol(
        rel: str, line_no: int, symbol: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        if symbol is not None and symbol["kind"] in ("method", "function"):
            return symbol
        enc = _enclosing_symbol(symbols_by_file, rel, line_no)
        file_callables = [
            s
            for s in symbols_by_file.get(rel, ())
            if s["kind"] in ("method", "function") and s.get("rank", 0) == 0
        ]
        if enc and enc["kind"] in ("method", "function"):
            return enc
        return file_callables[0] if file_callables else enc

    for source_fq, hits in sorted(symbol_host_bindings.items()):
        if source_fq not in symbols_by_fqname:
            continue
        source_sym = symbols_by_fqname[source_fq]
        code_file = source_sym["file_path"]
        for host, ev in hits:
            if host not in sidecars_by_host or ev["path"] != code_file:
                continue
            sc = sidecars_by_host[host]
            line_no = int(ev["line"])
            target_sym = sidecar_source_symbol(code_file, line_no, source_sym)
            if target_sym is None or target_sym["fqname"] not in symbols_by_fqname:
                continue
            if (code_file, sc["id"]) in already_linked_files:
                continue
            sc["bound_by"].append({"path": code_file, "line": line_no})
            sidecar_edges.append(
                {
                    "source_fqname": target_sym["fqname"],
                    "target": sc["id"],
                    "kind": "http_request",
                    "file": code_file,
                    "line": line_no,
                }
            )
            already_linked_files.add((code_file, sc["id"]))
    for rel, hits in sorted(file_host_bindings.items()):
        for host, _key, line_no, _ev_path in hits:
            if host not in sidecars_by_host:
                continue
            sc = sidecars_by_host[host]
            if (rel, sc["id"]) in already_linked_files:
                continue
            target_sym = sidecar_source_symbol(rel, line_no)
            if target_sym is None or target_sym["fqname"] not in symbols_by_fqname:
                continue
            sc["bound_by"].append({"path": rel, "line": line_no})
            sidecar_edges.append(
                {
                    "source_fqname": target_sym["fqname"],
                    "target": sc["id"],
                    "kind": "http_request",
                    "file": rel,
                    "line": line_no,
                }
            )
            already_linked_files.add((rel, sc["id"]))

    sidecars_list: list[dict[str, Any]] = []
    for sid in sorted(sidecar_map):
        sc = sidecar_map[sid]
        dedup_bound: dict[tuple[str, int], dict[str, Any]] = {}
        for ev in sc["bound_by"]:
            dedup_bound.setdefault((ev["path"], int(ev["line"])), ev)
        if not dedup_bound:
            continue
        sidecars_list.append(
            {
                "id": sc["id"],
                "name": sc["name"],
                "image": sc["image"],
                "source": sc["source"],
                "bound_by": sorted(dedup_bound.values(), key=lambda e: (e["path"], e["line"])),
            }
        )

    return boundaries, sidecars_list, sidecar_edges, remaining_candidates


def _register_edges(
    register_facts: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    language_by_file: dict[str, str],
    module_owner_files: set[str],
    overriding_classes: set[str] | None = None,
) -> list[dict[str, Any]]:
    """``registers`` edges: the enclosing symbol passes a callable as an argument."""
    methods_by_class: dict[str, list[dict[str, Any]]] = {}
    for symbol in symbols_by_fqname.values():
        if symbol["kind"] == "method" and "." in symbol["fqname"]:
            methods_by_class.setdefault(symbol["fqname"].rsplit(".", 1)[0], []).append(symbol)

    has_overrides = overriding_classes or set()
    edges: list[dict[str, Any]] = []
    for fact in register_facts:
        caller = _enclosing_symbol(symbols_by_file, fact["file_path"], fact["line"], fact["col"])
        if caller is None or _skips_module_caller(caller, fact["file_path"], module_owner_files):
            continue
        for arg in _json_list(fact["args_json"]):
            target = symbols_by_fqname.get(arg.get("ref_fqname") or "")
            if arg.get("kind") != "ref" or target is None:
                continue
            if arg.get("ctor") and target["kind"] != "class":
                continue
            if target["kind"] in ("function", "method") and not arg.get("alias"):
                targets, confidence = [target], "exact"
            elif target["kind"] == "class" and (
                language_by_file.get(fact["file_path"]) in _CALLBACK_LANGUAGES
            ):
                if target["fqname"] in has_overrides:
                    continue
                targets = sorted(
                    (
                        method
                        for method in methods_by_class.get(target["fqname"], ())
                        if CALLBACK_METHOD_PATTERNS.match(method["name"])
                    ),
                    key=lambda method: method["fqname"],
                )
                confidence = "heuristic"
            else:
                continue
            for callee in targets:
                if callee["fqname"] != caller["fqname"]:
                    edges.append(
                        {
                            "source_fqname": caller["fqname"],
                            "target_fqname": callee["fqname"],
                            "file": fact["file_path"],
                            "line": fact["line"],
                            "confidence": confidence,
                        }
                    )
    return edges


def _skips_module_caller(
    caller: dict[str, Any], file_path: str, module_owner_files: set[str]
) -> bool:
    """A ``<module>`` symbol is a caller only in files that own an entry point."""
    return caller.get("kind") == "module" and file_path not in module_owner_files


def _scan_base_packages(args_json: str | None) -> list[str]:
    """Packages named by ``@SpringBootApplication(scanBasePackages = ...)``."""
    packages: list[str] = []
    for arg in _json_list(args_json):
        text = arg.get("text") or ""
        if "scanBasePackages" in text or "scanBasePackageClasses" in text:
            packages.extend(re.findall(r'"([\w.]+)"', text))
    return packages


def _matches_boot_callee(fact: dict[str, Any]) -> bool:
    """Whether a call fact is one of ``BOOT_CALLEES``, written qualified or imported."""
    name_text = fact.get("name_text") or ""
    name_fqname = fact.get("name_fqname") or ""
    return any(
        callee in (name_fqname, name_text)
        or ("." in name_text and callee.endswith(f".{name_text}"))
        for callee in BOOT_CALLEES
    )


def _boots_edges(
    boot_facts: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    entry_rows: list[dict[str, Any]],
    entry_nodes: list[dict[str, Any]],
    handler_to_nodes: dict[str, list[str]],
    file_info: dict[str, dict[str, Any]],
    scan_packages: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    """``boots`` edges from the entry that starts the application to its trigger entries."""
    triggers: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for row, node in zip(entry_rows, entry_nodes, strict=True):
        is_runner = row["kind"] == "process" and "main(" not in (row["route_or_trigger"] or "")
        if row["kind"] in _BOOTED_KINDS or is_runner:
            triggers.append((row, node))

    edges: list[dict[str, Any]] = []
    for fact in boot_facts:
        caller = _enclosing_symbol(symbols_by_file, fact["file_path"], fact["line"], fact["col"])
        sources = handler_to_nodes.get(caller["fqname"], []) if caller else []
        if not sources:
            continue
        boot_info = file_info.get(fact["file_path"], {})
        boot_dir = fact["file_path"].rsplit("/", 1)[0] + "/" if "/" in fact["file_path"] else ""

        def under(row: dict[str, Any], boot_dir: str = boot_dir) -> bool:
            return row["file_path"].startswith(boot_dir)

        scanned = (scan_packages or {}).get(fact["file_path"], [])

        def scanned_by_annotation(row: dict[str, Any], scanned: list[str] = scanned) -> bool:
            package = file_info.get(row["file_path"], {}).get("module") or ""
            return any(package == p or package.startswith(f"{p}.") for p in scanned)

        matches = [
            (row, node)
            for row, node in triggers
            if (under(row) or scanned_by_annotation(row))
            and file_info.get(row["file_path"], {}).get("unit_id") == boot_info.get("unit_id")
        ]
        package = boot_info.get("module") or ""
        if not matches and boot_info.get("language") == "java" and package:
            matches = [
                (row, node)
                for row, node in triggers
                if (
                    (module := file_info.get(row["file_path"], {}).get("module") or "") == package
                    or module.startswith(f"{package}.")
                )
            ]
        for source in sources:
            for _row, node in matches:
                if node["id"] != source:
                    edges.append(
                        {
                            "source": source,
                            "target": node["id"],
                            "file": fact["file_path"],
                            "line": fact["line"],
                        }
                    )
    return edges


def build_graph(
    store: IndexStore,
    repo_path: str | Path,
    *,
    include_tests: bool = False,
    module_depth: int | None = None,
    evaluate_rules: bool = True,
) -> dict[str, Any]:
    """Build the deterministic SPEC 6.1 v1.3 graph payload from an open index."""
    repo = Path(repo_path)
    repo_config = load_rule_overrides(repo)
    active_boundary_rules = merge_boundary_rules(
        load_builtin_boundary_rules(), repo_config.boundary_rules
    )
    boundary_classifier = BoundaryRuleIndex(active_boundary_rules)
    active_entry_rules = (
        merge_entrypoint_rules(load_builtin_entrypoint_rules(), repo_config.entrypoint_rules)
        if evaluate_rules
        else ()
    )
    dispatch_fanout_cap = repo_config.graph_options.dispatch_fanout_cap

    all_file_rows = _row_dicts(
        store,
        "SELECT path, language, module, tier, line_count, unit_id, ecosystem "
        "FROM files ORDER BY path",
    )
    if not all_file_rows:
        all_file_rows = _row_dicts(
            store,
            "SELECT path, language, module, tier, line_count, unit_id FROM files ORDER BY path",
        )
    file_rows = filter_rows(all_file_rows, include_tests, key="path")
    eco_by_file = {
        row["path"]: row.get("ecosystem") or ecosystem_for_language(row.get("language"))
        for row in all_file_rows
    }
    tier_counts = Counter(row["tier"] for row in file_rows)
    symbol_counts = {
        row["file_path"]: row["n"]
        for row in _row_dicts(
            store, "SELECT file_path, COUNT(*) AS n FROM symbols GROUP BY file_path"
        )
    }
    modules, module_by_file, tier_by_file = _build_modules(
        file_rows, load_module_options(repo, module_depth), symbol_counts
    )

    symbol_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT fqname, name, kind, file_path, start_line, end_line, start_col, end_col, "
            "decorators_json FROM symbols ORDER BY file_path, start_line, fqname",
        ),
        include_tests,
    )
    synthetic_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT fqname, kind, file_path, start_line, start_col, end_line, end_col "
            "FROM synthetic_symbols ORDER BY file_path, start_line, fqname",
        ),
        include_tests,
    )
    symbol_relations = filter_rows(
        _row_dicts(
            store,
            "SELECT source_fqname, target_fqname, kind, file_path, line, tier "
            "FROM symbol_relations ORDER BY source_fqname, kind, target_fqname",
        ),
        include_tests,
    )

    all_fact_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT kind, file_path, line, col, end_line, enclosing_fqname, "
            "name_text, name_fqname, receiver_text, args_json, extra_json "
            "FROM facts ORDER BY file_path, line, col, kind, name_text",
        ),
        include_tests,
    )

    reference_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT symbol_fqname, file_path, line, col, ref_kind "
            'FROM "references" ORDER BY file_path, line, col',
        ),
        include_tests,
    )

    symbols_by_fqname = {row["fqname"]: row for row in symbol_rows}
    synthetic_by_fqname = {row["fqname"]: row for row in synthetic_rows}
    symbols_by_file = _symbol_index(symbol_rows)
    callers_by_file = _symbol_index(symbol_rows, synthetic_rows)

    entrypoint_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT kind, name, method, route_or_trigger, file_path, line, col, "
            "symbol_fqname, auth_symbols_json, confidence, rule_id FROM entrypoints "
            "ORDER BY file_path, line, kind, name, method, route_or_trigger",
        ),
        include_tests,
    )

    # Evaluate TOML entrypoint rules cleanly even when callers populate store directly in tests.
    rule_entries = (
        evaluate_entrypoint_rules(
            active_entry_rules,
            files=[{**f, "file_path": f["path"]} for f in file_rows],
            symbols=symbol_rows,
            symbol_relations=symbol_relations,
            facts=all_fact_rows,
            existing_entrypoints=entrypoint_rows,
            references=reference_rows,
            include_tests=include_tests,
        )
        if evaluate_rules
        else []
    )
    if rule_entries:
        for ep in rule_entries:
            entrypoint_rows.append(ep)
            if (
                ep.get("block_end_line")
                and ep.get("symbol_fqname")
                and ep["symbol_fqname"] not in synthetic_by_fqname
            ):
                b_sym = {
                    "fqname": ep["symbol_fqname"],
                    "kind": "block",
                    "file_path": ep["file_path"],
                    "start_line": ep["line"],
                    "start_col": ep.get("col") or 0,
                    "end_line": ep["block_end_line"],
                    "end_col": None,
                }
                synthetic_rows.append(b_sym)
                synthetic_by_fqname[b_sym["fqname"]] = b_sym
        callers_by_file = _symbol_index(symbol_rows, synthetic_rows)

    module_fq_by_file = {
        row["file_path"]: row["fqname"] for row in synthetic_rows if row["kind"] == "module"
    }
    block_fq_by_file_line = {
        (row["file_path"], row["start_line"]): row["fqname"]
        for row in synthetic_rows
        if row["kind"] == "block"
    }
    entrypoint_rows = [
        _bound_entry(row, callers_by_file, module_fq_by_file, block_fq_by_file_line)
        for row in entrypoint_rows
    ]
    entrypoint_nodes, handler_to_nodes = _entrypoint_nodes(
        entrypoint_rows, module_by_file, tier_by_file
    )
    module_owner_files = {
        row["file_path"] for row in entrypoint_rows if row["kind"] in _MODULE_OWNER_KINDS
    }
    language_by_file = {row["path"]: row["language"] for row in all_file_rows}
    file_info = {row["path"]: row for row in all_file_rows}

    ref_rows = filter_rows(
        _row_dicts(
            store,
            'SELECT symbol_fqname, file_path, line, col, ref_kind FROM "references" '
            "ORDER BY file_path, line, col, symbol_fqname, ref_kind",
        ),
        include_tests,
    )
    unresolved_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT file_path, line, raw_symbol, language, ref_kind FROM unresolved_refs "
            "ORDER BY file_path, line, raw_symbol",
        ),
        include_tests,
    )
    module_dependencies = _module_dependencies(
        ref_rows, unresolved_rows, file_rows, module_by_file, symbols_by_fqname
    )
    for module in modules:
        module["depends_on"] = sorted(module_dependencies.get(module["id"], ()))
    infra_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT kind, file_path, line, summary_json FROM infra_artifacts "
            "ORDER BY file_path, line, kind",
        ),
        include_tests,
    )

    suppressed_http_sites = {
        (ep["file_path"], int(ep["line"]))
        for ep in entrypoint_rows
        if ep.get("kind") == "api_call"
        and not _is_absolute_http_url(str(ep.get("route_or_trigger") or ""))
    }
    boundaries, boundary_candidates = _collect_boundaries(
        ref_rows,
        unresolved_rows,
        symbols_by_file,
        symbols_by_fqname,
        rules=active_boundary_rules,
        classifier=boundary_classifier,
        eco_by_file=eco_by_file,
        suppressed_http_sites=suppressed_http_sites,
    )

    repo_candidates = _repository_stores(
        symbol_rows,
        symbols_by_fqname,
        symbols_by_file,
        symbol_relations,
        ref_rows,
        infra_rows,
        repo=repo,
        rules=active_boundary_rules,
        classifier=boundary_classifier,
        eco_by_file=eco_by_file,
        boundaries=boundaries,
    )
    boundary_candidates.extend(repo_candidates)
    boundary_candidates.extend(
        _java_send_wrapper_candidates(
            all_fact_rows,
            ref_rows,
            symbols_by_file,
            symbols_by_fqname,
            rules=active_boundary_rules,
            classifier=boundary_classifier,
            eco_by_file=eco_by_file,
            boundaries=boundaries,
        )
    )

    root_part_name = repo.name.strip().lower()
    sidecar_part_names = {
        str(part.get("name") or "").strip().lower()
        for part in derive_parts(
            file_rows=file_rows,
            modules=modules,
            entrypoints=entrypoint_rows,
            infra_rows=infra_rows,
            repo=repo,
            overrides=repo_config,
            module_by_file=module_by_file,
        )
    } - {"", root_part_name}
    infra_boundaries, sidecars, sidecar_edges, boundary_candidates = _collect_infra_boundaries(
        infra_rows,
        file_rows,
        all_fact_rows,
        boundary_candidates,
        symbols_by_file,
        symbols_by_fqname,
        repo=repo,
        part_names=sidecar_part_names,
        rules=active_boundary_rules,
    )
    for boundary_id, record in infra_boundaries.items():
        merged = boundaries.setdefault(boundary_id, record)
        merged["evidence"].update(record["evidence"])
        merged.setdefault("rule_ids", set()).update(record.get("rule_ids", ()))

    # Prune ext:http if every ext:http candidate was retargeted to a sidecar or ext:host:<host>
    # and no other ext:http evidence remained from unbound files.
    remaining_targets = {c["target"] for c in boundary_candidates}
    if (
        "ext:http" in boundaries
        and "ext:http" not in remaining_targets
        and (sidecar_edges or any(c["target"].startswith("ext:host:") for c in boundary_candidates))
    ):
        boundaries.pop("ext:http", None)

    resources, resource_evidence_only = collect_resources(
        facts=all_fact_rows,
        files=file_rows,
        symbols=symbol_rows,
        entrypoints=entrypoint_rows,
        infra_artifacts=infra_rows,
        boundary_candidates=boundary_candidates,
        enclosing_lookup=lambda fp, ln, c=None: _enclosing_symbol(callers_by_file, fp, ln, c),
        repo_path=repo,
    )
    for bid, evs in resource_evidence_only.items():
        if bid in boundaries:
            for ev in evs:
                boundaries[bid]["evidence"].add(f"{ev['path']}:{ev['line']}")

    call_edges: list[dict[str, Any]] = []
    for row in ref_rows:
        if row["ref_kind"] != "call":
            continue
        callee = symbols_by_fqname.get(row["symbol_fqname"])
        if callee is None or callee["kind"] not in CALLABLE_KINDS:
            continue
        caller = _enclosing_symbol(callers_by_file, row["file_path"], row["line"], row["col"])
        if caller is None or caller["fqname"] == callee["fqname"]:
            continue
        if _skips_module_caller(caller, row["file_path"], module_owner_files):
            continue
        call_edges.append(
            {
                "source_fqname": caller["fqname"],
                "target_fqname": callee["fqname"],
                "file": row["file_path"],
                "line": row["line"],
            }
        )

    poly_edges, implements_edges, dispatch_truncated = _dispatch_edges(
        call_edges,
        symbol_rows,
        symbols_by_fqname,
        symbol_relations,
        fanout_cap=dispatch_fanout_cap,
        unit_by_file=dispatch_unit_by_file(all_file_rows),
    )

    overriding_classes = {
        rel["source_fqname"].rsplit(".", 1)[0]
        for rel in symbol_relations
        if rel.get("kind") == "overrides" and "." in rel.get("source_fqname", "")
    }
    register_edges = _register_edges(
        [fact for fact in all_fact_rows if fact["kind"] == "register"],
        callers_by_file,
        symbols_by_fqname,
        language_by_file,
        module_owner_files,
        overriding_classes=overriding_classes,
    )
    scan_packages: dict[str, list[str]] = {}
    for fact in all_fact_rows:
        if fact["kind"] == "decorator":
            scan_packages.setdefault(fact["file_path"], []).extend(
                _scan_base_packages(fact["args_json"])
            )
    boots = _boots_edges(
        [fact for fact in all_fact_rows if fact["kind"] == "call" and _matches_boot_callee(fact)],
        callers_by_file,
        entrypoint_rows,
        entrypoint_nodes,
        handler_to_nodes,
        file_info,
        scan_packages,
    )

    # HTTP wrappers & FE -> BE route linking.
    wrapper_calls, wrapper_caller_edges = _http_wrappers(
        all_fact_rows,
        symbols_by_file,
        symbols_by_fqname,
        entrypoint_rows,
        active_boundary_rules,
        classifier=boundary_classifier,
        reference_rows=reference_rows,
        include_tests=include_tests,
    )
    for wc in wrapper_calls:
        entrypoint_nodes.append(
            {
                "id": wc["id"],
                "kind": "frontend_caller",
                "label": f"{wc['method'] or 'CALL'} {wc['path']}",
                "module_id": module_by_file.get(wc["file"], "mod:root"),
                "file": wc["file"],
                "line": wc["line"],
                "symbol": wc["path"],
                "tier": tier_by_file.get(wc["file"], "tree-sitter"),
                "confidence": "heuristic",
                "metadata": {
                    "kind": "api_call",
                    **({"method": wc["method"]} if wc.get("method") else {}),
                    "route": wc["path"],
                },
            }
        )

    plugin_api_calls = [
        {
            "id": node["id"],
            "source_id": node["id"],
            "file": node["file"],
            "line": node["line"],
            "method": node["metadata"].get("method"),
            "path": node["metadata"].get("route") or node["symbol"],
        }
        for node in entrypoint_nodes
        if node["kind"] == "frontend_caller"
    ]
    http_entries_for_link = [
        {
            "id": node["id"],
            "kind": "http",
            "file": node["file"],
            "line": node["line"],
            "method": node["metadata"].get("method") or "ANY",
            "path": node["metadata"].get("route") or "",
        }
        for node in entrypoint_nodes
        if node["kind"] == "entrypoint" and node["metadata"].get("kind") == "http"
    ]
    manifest_dirs = {
        str(Path(rel).parent).replace("\\", "/") if "/" in rel else ""
        for rel, _full in discover_manifests(repo, [r["path"] for r in all_file_rows])
    } - {""}
    route_edges = link_calls(
        plugin_api_calls,
        http_entries_for_link,
        manifest_dirs=manifest_dirs or None,
    )

    participants = (
        {edge["source_fqname"] for edge in call_edges}
        | {edge["target_fqname"] for edge in call_edges}
        | {edge["source_fqname"] for edge in poly_edges}
        | {edge["target_fqname"] for edge in poly_edges}
        | {edge["source_fqname"] for edge in implements_edges}
        | {edge["target_fqname"] for edge in implements_edges}
        | {edge["source_fqname"] for edge in register_edges}
        | {edge["target_fqname"] for edge in register_edges}
        | {edge["caller_fqname"] for edge in wrapper_caller_edges}
        | {edge["source_fqname"] for edge in sidecar_edges}
        | {candidate["source_fqname"] for candidate in boundary_candidates}
        | set(dispatch_truncated)
    )
    service_fqnames = participants - set(handler_to_nodes)

    _ts_file_exts = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")

    def _strip_file_ext(path: str) -> str:
        for ext in _ts_file_exts:
            if path.endswith(ext):
                return path[: -len(ext)]
        return path

    def _strip_ext_segment(head: str, file_path: str) -> str:
        ext = next(ext for ext in _ts_file_exts if file_path.endswith(ext))
        candidates = [file_path]
        if "/" in file_path:
            candidates.append(file_path.split("/", 1)[1])
        for candidate in candidates:
            mod = _strip_file_ext(candidate).replace("/", ".")
            mod_ext = f"{mod}{ext}"
            if head == mod_ext:
                return mod
            if head.startswith(f"{mod_ext}."):
                return mod + head[len(mod_ext) :]
        return head

    def _normalize_sym_id(fqname: str, file_path: str | None = None) -> str:
        if not file_path or not file_path.endswith(_ts_file_exts):
            return f"sym:{fqname}"
        head = fqname
        tail = ""
        for sep in ("@", "#"):
            if sep in head:
                head, rest = head.split(sep, 1)
                tail = sep + rest + tail
        head = _strip_ext_segment(head, file_path)
        if "/" in file_path:
            top, rest_path = file_path.split("/", 1)
            rest_mod = _strip_file_ext(rest_path).replace("/", ".")
            if (
                top
                and not head.startswith(f"{top}.")
                and (head == rest_mod or head.startswith(f"{rest_mod}."))
            ):
                head = f"{top}.{head}"
        return f"sym:{head}{tail}"

    service_node_id_by_fqname: dict[str, str] = {}
    for fqname in sorted(service_fqnames):
        sym_rec = symbols_by_fqname.get(fqname) or synthetic_by_fqname.get(fqname)
        fpath = sym_rec.get("file_path") if sym_rec else None
        service_node_id_by_fqname[fqname] = _normalize_sym_id(fqname, fpath)

    def node_ids_for(fqname: str) -> list[str]:
        if fqname in handler_to_nodes:
            return handler_to_nodes[fqname]
        return [service_node_id_by_fqname[fqname]] if fqname in service_fqnames else []

    service_nodes: list[dict[str, Any]] = []
    for fqname in sorted(service_fqnames):
        symbol = symbols_by_fqname.get(fqname)
        synthetic = symbol is None
        if symbol is None:
            symbol = synthetic_by_fqname[fqname]
            label = "<module>" if symbol["kind"] == "module" else _block_label(symbol)
        else:
            label = symbol["name"]
        meta: dict[str, Any] = {"symbol_kind": symbol["kind"]}
        if fqname in dispatch_truncated:
            meta["dispatch_truncated"] = dispatch_truncated[fqname]
        service_nodes.append(
            {
                "id": service_node_id_by_fqname[fqname],
                "kind": "module_symbol" if synthetic else "service",
                "label": label,
                "module_id": module_by_file.get(symbol["file_path"], "mod:root"),
                "file": symbol["file_path"],
                "line": symbol["start_line"],
                "symbol": fqname,
                "tier": tier_by_file.get(symbol["file_path"], "tree-sitter"),
                "confidence": "exact",
                "metadata": meta,
            }
        )

    sidecar_nodes = [
        {
            "id": sc["id"],
            "kind": "sidecar",
            "label": _sidecar_label(sc["name"], sc["image"]),
            "module_id": "mod:infra",
            "file": sc["source"]["path"],
            "line": sc["source"]["line"],
            "symbol": sc["name"],
            "tier": tier_by_file.get(sc["source"]["path"], "tree-sitter"),
            "confidence": "heuristic",
            "metadata": {"image": sc["image"]},
        }
        for sc in sidecars
    ]

    nodes = entrypoint_nodes + service_nodes + sidecar_nodes

    edge_map: dict[tuple[Any, ...], dict[str, Any]] = {}

    def add_edge(edge: dict[str, Any]) -> None:
        edge.setdefault("confidence", "exact" if edge.get("tier") == "scip" else "heuristic")
        key = (edge["source"], edge["target"], edge["kind"], edge.get("file"), edge.get("line"))
        edge_map.setdefault(key, edge)

    for call in call_edges:
        sources = node_ids_for(call["source_fqname"])
        targets = node_ids_for(call["target_fqname"])
        tier = tier_by_file.get(call["file"], "tree-sitter")
        for source in sources:
            for target in targets:
                if source == target:
                    continue
                add_edge(
                    {
                        "source": source,
                        "target": target,
                        "kind": "calls",
                        "file": call["file"],
                        "line": call["line"],
                        "tier": tier,
                    }
                )

    for pcall in poly_edges:
        tier = tier_by_file.get(pcall["file"], "tree-sitter")
        for source in node_ids_for(pcall["source_fqname"]):
            for target in node_ids_for(pcall["target_fqname"]):
                if source == target:
                    continue
                add_edge(
                    {
                        "source": source,
                        "target": target,
                        "kind": "calls",
                        "file": pcall["file"],
                        "line": pcall["line"],
                        "tier": tier,
                        "confidence": pcall["confidence"],
                        "metadata": pcall["metadata"],
                    }
                )

    for imp in implements_edges:
        tier = tier_by_file.get(imp["file"], "tree-sitter")
        for source in node_ids_for(imp["source_fqname"]):
            for target in node_ids_for(imp["target_fqname"]):
                if source != target:
                    add_edge(
                        {
                            "source": source,
                            "target": target,
                            "kind": "implements",
                            "file": imp["file"],
                            "line": imp["line"],
                            "tier": tier,
                            "confidence": "exact",
                        }
                    )

    for register in register_edges:
        tier = tier_by_file.get(register["file"], "tree-sitter")
        for source in node_ids_for(register["source_fqname"]):
            for target in node_ids_for(register["target_fqname"]):
                if source != target:
                    add_edge(
                        {
                            "source": source,
                            "target": target,
                            "kind": "registers",
                            "file": register["file"],
                            "line": register["line"],
                            "tier": tier,
                            "confidence": register["confidence"],
                        }
                    )

    for boot in boots:
        add_edge(
            {
                **boot,
                "kind": "boots",
                "tier": tier_by_file.get(boot["file"], "tree-sitter"),
                "confidence": "heuristic",
            }
        )

    for wc_edge in wrapper_caller_edges:
        tier = tier_by_file.get(wc_edge["file"], "tree-sitter")
        for source in node_ids_for(wc_edge["caller_fqname"]):
            add_edge(
                {
                    "source": source,
                    "target": wc_edge["fe_id"],
                    "kind": "calls",
                    "file": wc_edge["file"],
                    "line": wc_edge["line"],
                    "tier": tier,
                    "confidence": "heuristic",
                }
            )

    for redge in route_edges:
        rfile = redge["metadata"]["file_path"]
        add_edge(
            {
                "source": redge["source"],
                "target": redge["target"],
                "kind": "http_request",
                "file": rfile,
                "line": redge["metadata"]["line"],
                "tier": tier_by_file.get(rfile, "tree-sitter"),
                "confidence": redge["confidence"],
            }
        )

    for sedge in sidecar_edges:
        tier = tier_by_file.get(sedge["file"], "tree-sitter")
        for source in node_ids_for(sedge["source_fqname"]):
            add_edge(
                {
                    "source": source,
                    "target": sedge["target"],
                    "kind": "http_request",
                    "file": sedge["file"],
                    "line": sedge["line"],
                    "tier": tier,
                    "confidence": "heuristic",
                }
            )

    for candidate in boundary_candidates:
        edge_kind = edge_kind_for_token(
            candidate["token"], boundary_kind=candidate["boundary_kind"]
        )
        tier = tier_by_file.get(candidate["file"], "tree-sitter")
        for source in node_ids_for(candidate["source_fqname"]):
            add_edge(
                {
                    "source": source,
                    "target": candidate["target"],
                    "kind": edge_kind,
                    "file": candidate["file"],
                    "line": candidate["line"],
                    "tier": tier,
                }
            )

    edges = sorted(
        _dedup_boundary_edges(edge_map.values()),
        key=lambda edge: (
            edge["source"],
            edge["target"],
            edge["kind"],
            edge.get("file") or "",
            edge.get("line") or 0,
        ),
    )
    kind_rank = {
        "entrypoint": 0,
        "frontend_caller": 1,
        "service": 2,
        "module_symbol": 3,
        "sidecar": 4,
    }
    nodes.sort(key=lambda node: (kind_rank.get(node["kind"], 9), node["id"]))

    incident_targets = {edge["target"] for edge in edges}

    def boundary_records(which: str, *, has_edges: bool | None = None) -> list[dict[str, Any]]:
        records = []
        for boundary_id in sorted(boundaries):
            record = boundaries[boundary_id]
            if record["boundary"] != which:
                continue
            if has_edges is not None and (boundary_id in incident_targets) != has_edges:
                continue
            entry: dict[str, Any] = {
                "id": boundary_id,
                "kind": record["kind"],
                "label": record["label"],
                "evidence": sorted(record["evidence"]),
            }
            if record.get("rule_ids"):
                entry["rule_id"] = min(record["rule_ids"])
            records.append(entry)
        return records

    return {
        "schema_version": SCHEMA_VERSION,
        "repo_name": repo.name,
        "generated_at_commit": git_head(repo),
        "include_tests": include_tests,
        "tier_summary": {
            "scip_files": tier_counts.get("scip", 0),
            "treesitter_files": tier_counts.get("tree-sitter", 0),
            "total_files": len(file_rows),
            "excluded_test_files": max(len(all_file_rows) - len(file_rows), 0),
        },
        "modules": modules,
        "files": _file_records(file_rows, module_by_file, symbol_rows),
        "nodes": nodes,
        "edges": edges,
        "data_stores": boundary_records("datastore"),
        "external_sinks": boundary_records("sink", has_edges=True),
        "unlinked_external_sinks": boundary_records("sink", has_edges=False),
        "resources": resources,
        "sidecars": sidecars,
        "unresolved_refs_count": len(unresolved_rows),
    }


def _block_label(symbol: dict[str, Any]) -> str:
    fqname = symbol["fqname"]
    return (
        f"block@L{symbol['start_line']}"
        if "#L" in fqname
        else fqname.split("@", 1)[0].rsplit(".", 1)[-1]
    )


def _file_records(
    file_rows: list[dict[str, Any]],
    module_by_file: dict[str, str],
    symbol_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """``files[]``: every in-scope file with its module, size and symbols (spec §6.1)."""
    symbols_in_file: dict[str, list[dict[str, Any]]] = {}
    for symbol in sorted(symbol_rows, key=lambda r: (r["start_line"], r["name"], r["kind"])):
        symbols_in_file.setdefault(symbol["file_path"], []).append(
            {"name": symbol["name"], "kind": symbol["kind"], "line": symbol["start_line"]}
        )
    return [
        {
            "path": row["path"],
            "module_id": module_by_file.get(row["path"], "mod:root"),
            "language": row["language"],
            "tier": row["tier"],
            "loc": row["line_count"],
            "is_infra": row["language"] == "infra",
            "symbols": symbols_in_file.get(row["path"], []),
        }
        for row in sorted(file_rows, key=lambda r: r["path"])
    ]


def graph_to_json(graph: dict[str, Any]) -> str:
    """Serialize a graph deterministically (sorted keys, trailing newline)."""
    return json.dumps(graph, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def docs_path(repo_path: str | Path, docs_dir: str = DEFAULT_DOCS_DIR) -> Path:
    """Resolve the target docs directory, accepting an absolute override."""
    path = Path(docs_dir)
    return path if path.is_absolute() else Path(repo_path) / path


def export_graph_artifacts(
    repo_path: str | Path,
    graph: dict[str, Any],
    docs_dir: str = DEFAULT_DOCS_DIR,
    *,
    store: IndexStore | None = None,
    include_tests: bool = False,
    viewer: str = "v2",
    delta: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Write ``docs/graph.json``, ``docs/flow-viewer.html``, ``docs/arch/`` bundle & deps."""
    repo = Path(repo_path)
    target = docs_path(repo_path, docs_dir)
    target.mkdir(parents=True, exist_ok=True)
    graph_file = target / "graph.json"
    viewer_file = target / "flow-viewer.html"
    graph_file.write_text(graph_to_json(graph), encoding="utf-8")

    bundle_result = export_bundle(
        repo,
        target,
        graph,
        store=store,
        delta=delta,
        include_tests=include_tests,
    )
    if viewer != "v1" and has_viewer_v2_dist():
        viewer_file.write_text(render_viewer_v2(bundle_result["overview"]), encoding="utf-8")
    else:
        viewer_file.write_text(render_viewer(graph), encoding="utf-8")

    arch_dir = target / "arch"
    arch_dir.mkdir(parents=True, exist_ok=True)
    deps_file = arch_dir / "dependencies.json"

    repo_cfg = load_rule_overrides(repo)
    active_rules = merge_boundary_rules(load_builtin_boundary_rules(), repo_cfg.boundary_rules)
    try:
        repo_files = get_repo_files(repo, include_tests=include_tests) if repo.is_dir() else []
    except Exception:
        repo_files = []
    manifests = discover_manifests(repo, repo_files)

    if store is not None:
        all_files = _row_dicts(store, "SELECT path, language, module, ecosystem FROM files")
        file_eco = {
            r["path"]: r.get("ecosystem") or ecosystem_for_language(r.get("language"))
            for r in all_files
        }
        internal_mods = {r["module"] for r in all_files if r.get("module")}
        import_facts = filter_rows(
            _row_dicts(
                store,
                "SELECT kind, file_path, line, name_text, name_fqname FROM facts "
                "WHERE kind = 'import' ORDER BY file_path, line",
            ),
            include_tests,
        )
        unresolved = filter_rows(
            _row_dicts(
                store,
                "SELECT file_path, line, raw_symbol, language FROM unresolved_refs "
                "ORDER BY file_path, line, raw_symbol",
            ),
            include_tests,
        )
    else:
        file_eco = {}
        internal_mods = set()
        import_facts = []
        unresolved = []

    deps_payload = build_dependencies(
        import_facts,
        unresolved,
        manifests,
        boundary_rules=active_rules,
        file_ecosystem=file_eco,
        internal_modules=internal_mods,
    )
    deps_file.write_text(
        json.dumps(deps_payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return {
        "graph": graph_file,
        "viewer": viewer_file,
        "dependencies": deps_file,
        "overview": bundle_result["overview_path"],
        "arch_dir": arch_dir,
    }
