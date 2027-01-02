# SPDX-License-Identifier: FSL-1.1-ALv2
"""Deterministic graph export for the architecture index (SPEC 6.1, v1.4)."""

from __future__ import annotations

import ast
import contextlib
import json
import re
import tomllib
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from arch_indexer.bundle import export_bundle
from arch_indexer.config import DEFAULT_DOCS_DIR
from arch_indexer.core.auth_status import (
    AUTH_STATUS_PROTECTED,
    load_allow_anonymous_routes,
    resolve_route_auth_status,
)
from arch_indexer.core.boundaries import (  # noqa: F401
    _CALL_ONLY_BOUNDARY_SUFFIXES,
    _boundary_id,
    _collect_boundaries,
    _dedup_boundary_edges,
    _external_root,
    _extract_vector_tables_from_sql,
    _graph_token_classifier,
    _is_shadowed_fetch_call,
    _java_send_wrapper_candidates,
    _propagate_configured_sql_dialect,
    _repository_stores,
    boundary_properties,
    collect_call_arg_site_overrides,
)
from arch_indexer.core.config_wiring import (
    is_base_address_ident,
    is_header_setting_call,
    is_non_host_url_literal,
    is_user_agent_url_literal,
    resolve_config_wired_sinks,
)
from arch_indexer.core.dispatch_events import resolve_event_job_and_sidecar_dispatches
from arch_indexer.core.graph_io import git_head, load_graph  # noqa: F401
from arch_indexer.core.http_wrappers import (  # noqa: F401
    _analyze_http_wrappers,
    _extract_local_var_rhs,
    _http_wrappers,
    _unquote_arg,
)
from arch_indexer.core.parts import _UI_DEPS
from arch_indexer.core.proof import edge_proof
from arch_indexer.core.receiver_types import resolve_receiver_boundary_candidates
from arch_indexer.core.rule_engine import ScopeOptions
from arch_indexer.core.symbol_roles import (
    NOISE_SIGNAL_ROLES,
    SymbolRole,
    classify_symbol_roles,
)
from arch_indexer.dependencies import build_dependencies, discover_manifests, manifest_raw_entries
from arch_indexer.enclosing import build_caller_index, resolve_enclosing_symbol
from arch_indexer.graph_rules import (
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
    load_builtin_boundary_rules,
    load_builtin_entrypoint_rules,
    load_rule_overrides,
    merge_boundary_rules,
    merge_entrypoint_rules,
)
from arch_indexer.source_scope import filter_rows, find_csharp_test_project_dirs, in_scope
from arch_indexer.store import IndexStore
from arch_indexer.synthetic import module_boot_edges
from arch_indexer.toolchain import get_repo_files
from arch_indexer.viewer import has_viewer_v2_dist, render_viewer, render_viewer_v2

SCHEMA_VERSION = "1.4"
DEFAULT_DISPATCH_FANOUT_CAP = 5
DEFAULT_REGISTRY_DISPATCH_CEILING = 50
DISPATCH_FANOUT_CAP = DEFAULT_DISPATCH_FANOUT_CAP
_REGISTER_DECORATOR_RE = re.compile(r"register", re.IGNORECASE)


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
_DS_URL_RE = re.compile(
    r"(?:jdbc:(sqlite|hsqldb|h2|postgresql|postgres|mysql|mariadb|oracle|sqlserver):"
    r"|(sqlite|postgresql|postgres|mysql|mariadb|rediss?|mongodb)(?:\+[a-z0-9_]+)?://)",
    re.I,
)
_DJANGO_DB_BACKEND_RE = re.compile(
    r"django\.db\.backends\.(sqlite3|postgresql(?:_psycopg2)?|mysql)\b",
    re.I,
)
_DS_URL_SPECS: dict[str, tuple[str, str, str]] = {
    "sqlite": ("sql", "sqlite", "SQLite"),
    "sqlite3": ("sql", "sqlite", "SQLite"),
    "hsqldb": ("sql", "hsqldb", "HSQLDB"),
    "h2": ("sql", "h2", "H2"),
    "postgresql": ("sql", "postgres", "PostgreSQL"),
    "postgresql_psycopg2": ("sql", "postgres", "PostgreSQL"),
    "postgres": ("sql", "postgres", "PostgreSQL"),
    "mysql": ("sql", "mysql", "MySQL"),
    "mariadb": ("sql", "mariadb", "MariaDB"),
    "oracle": ("sql", "oracle", "Oracle"),
    "sqlserver": ("sql", "sqlserver", "SQL Server"),
    "redis": ("cache", "redis", "Redis"),
    "rediss": ("cache", "redis", "Redis"),
    "mongodb": ("nosql", "mongodb", "MongoDB"),
}
_MANIFEST_SQL_DRIVER_EXACT: dict[tuple[str, str], tuple[str, str]] = {
    ("maven", "mysql:mysql-connector-java"): ("mysql", "MySQL"),
    ("maven", "org.mariadb.jdbc:mariadb-java-client"): ("mariadb", "MariaDB"),
    ("maven", "org.hsqldb:hsqldb"): ("hsqldb", "HSQLDB"),
    ("maven", "com.h2database:h2"): ("h2", "H2"),
    ("maven", "org.xerial:sqlite-jdbc"): ("sqlite", "SQLite"),
    ("maven", "org.postgresql:postgresql"): ("postgres", "PostgreSQL"),
    ("npm", "mysql2"): ("mysql", "MySQL"),
    ("npm", "mysql"): ("mysql", "MySQL"),
    ("npm", "pg"): ("postgres", "PostgreSQL"),
    ("npm", "better-sqlite3"): ("sqlite", "SQLite"),
    ("npm", "sqlite3"): ("sqlite", "SQLite"),
    ("pypi", "psycopg2"): ("postgres", "PostgreSQL"),
    ("pypi", "psycopg2_binary"): ("postgres", "PostgreSQL"),
    ("pypi", "psycopg"): ("postgres", "PostgreSQL"),
    ("pypi", "asyncpg"): ("postgres", "PostgreSQL"),
    ("pypi", "pymysql"): ("mysql", "MySQL"),
    ("pypi", "mysqlclient"): ("mysql", "MySQL"),
    ("go", "gorm.io/driver/sqlite"): ("sqlite", "SQLite"),
    ("go", "github.com/mattn/go-sqlite3"): ("sqlite", "SQLite"),
    ("go", "modernc.org/sqlite"): ("sqlite", "SQLite"),
    ("go", "github.com/glebarez/sqlite"): ("sqlite", "SQLite"),
    ("go", "gorm.io/driver/mysql"): ("mysql", "MySQL"),
    ("go", "github.com/go-sql-driver/mysql"): ("mysql", "MySQL"),
    ("go", "gorm.io/driver/postgres"): ("postgres", "PostgreSQL"),
}


def _match_manifest_sql_driver(ecosystem: str, raw_coord: str) -> tuple[str, str] | None:
    """Return ``(canonical_dialect, label)`` for concrete SQL driver coordinates only."""
    eco = ecosystem.lower()
    coord = raw_coord.lower()
    if hit := _MANIFEST_SQL_DRIVER_EXACT.get((eco, coord)):
        return hit
    if eco == "maven" and coord.startswith("com.mysql:mysql-connector-"):
        return ("mysql", "MySQL")
    return None


_SPRING_VALUE_RE = re.compile(r"""@Value\(\s*["']\$\{([^:}]+)(?::[^}]*)?\}["']\s*\)""")
_ENV_REF_RE = re.compile(
    r"""(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.(?:getenv|Getenv|LookupEnv)\s*\(\s*|process\.env\.)['"]?([A-Za-z_][A-Za-z0-9_]*)"""
)
_CFG_PROPS_PREFIX_RE = re.compile(
    r"""@ConfigurationProperties\([^)]*prefix\s*=\s*["']([^"']+)["']"""
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})
_SKIP_URL_CALL_NAMES = frozenset(
    {
        "header",
        "setHeader",
        "addHeader",
        "startsWith",
        "endsWith",
        "startswith",
        "endswith",
        "removeprefix",
        "removesuffix",
        "contains",
    }
)
_URL_CMP_BEFORE_RE = re.compile(r"(?:==|!=|\b(?:not\s+)?in)\s*(?:[fFrRuUbB]{1,2})?$")
_URL_IN_PREFIX_RE = re.compile(r"\b(?:not\s+)?in\s*$")
_URL_CMP_AFTER_RE = re.compile(r"^(?:==|!=|(?:not\s+)?in\b)")
_URL_FOR_IN_RE = re.compile(r"\bfor\s+(?:(?!\bin\b)[\w\s,()\[\]])+?\s+in\s*(?:[fFrRuUbB]{1,2})?$")
_LOGGER_CALL_RE = re.compile(r"(?:^|\.)(?:log|logger|LOG)\.")


def _is_absolute_http_url(value: str) -> bool:
    """Return True when ``value`` is a literal ``http(s)://host`` URL."""
    m = _URL_LITERAL_RE.match(value.strip())
    if not m:
        return False
    return bool(urlparse(m.group(0)).hostname)


def _is_non_local_http_url(value: str) -> bool:
    """Return True when ``value`` is an absolute ``http(s)://`` URL with a non-local host."""
    m = _URL_LITERAL_RE.match(value.strip())
    if not m:
        return False
    host = m.group(1).split(":", 1)[0].lower()
    return bool(host) and host not in _LOCAL_HOSTS


_FRONTEND_EXTS = (".tsx", ".jsx", ".vue", ".svelte")
_FRONTEND_DIR_SEGS = frozenset({"frontend", "web", "client", "ui", "components", "pages"})
_BACKEND_DIR_SEGS = frozenset(
    {
        "server",
        "backend",
        "worker",
        "workers",
        "jobs",
        "cron",
        "lambda",
        "functions",
        "notification-providers",
    }
)
_FRONTEND_IMPORT_ROOTS = frozenset(
    {"react", "vue", "svelte", "next", "nuxt", "astro", "solid-js", "preact", "@angular"}
)
_BACKEND_IMPORT_ROOTS = frozenset(
    {
        "express",
        "fastify",
        "koa",
        "hono",
        "@nestjs",
        "http",
        "https",
        "node:http",
        "node:https",
        "nodemailer",
    }
)


def _classify_frontend_backend_files(
    file_rows: list[dict[str, Any]],
    entrypoint_rows: list[dict[str, Any]],
    fact_rows: list[dict[str, Any]],
    repo: Path,
) -> tuple[set[str], set[str]]:
    """Return ``(non_frontend_files, frontend_files)`` relative path sets."""
    http_ep_files = {
        str(ep["file_path"])
        for ep in entrypoint_rows
        if ep.get("kind") == "http" and ep.get("file_path")
    }
    fe_import_files: set[str] = set()
    be_import_files: set[str] = set()
    for fact in fact_rows:
        if fact.get("kind") != "import":
            continue
        fp = str(fact.get("file_path") or "")
        name = str(fact.get("name_text") or "").strip().lower()
        head = name.split("/", 1)[0]
        if head in _FRONTEND_IMPORT_ROOTS or name in _FRONTEND_IMPORT_ROOTS:
            fe_import_files.add(fp)
        elif head in _BACKEND_IMPORT_ROOTS or name in _BACKEND_IMPORT_ROOTS:
            be_import_files.add(fp)

    pkg_cache: dict[Path, tuple[bool, bool]] = {}

    def _pkg_flags(rel: str) -> tuple[bool, bool]:
        cur = (repo / rel).parent
        while True:
            if cur in pkg_cache:
                return pkg_cache[cur]
            pkg_file = cur / "package.json"
            if pkg_file.is_file():
                try:
                    pkg = json.loads(pkg_file.read_text(encoding="utf-8", errors="replace"))
                except (OSError, ValueError):
                    pkg = {}
                deps: set[str] = set()
                if isinstance(pkg, dict):
                    for sec in ("dependencies", "devDependencies", "peerDependencies"):
                        if isinstance(pkg.get(sec), dict):
                            deps.update(str(k).lower() for k in pkg[sec])
                be_fw = {"express", "fastify", "koa", "hono", "@nestjs/core"}
                has_ui = bool(deps & _UI_DEPS)
                flags = (bool(deps & be_fw) and not has_ui, has_ui)
                pkg_cache[cur] = flags
                return flags
            if cur == repo or cur.parent == cur:
                pkg_cache[cur] = (False, False)
                return (False, False)
            cur = cur.parent

    non_frontend: set[str] = set()
    frontend: set[str] = set()
    for row in file_rows:
        fp = str(row.get("path") or "")
        if not fp:
            continue
        lower = fp.lower()
        segs = set(lower.split("/")[:-1])
        has_fe_dir = bool(segs & _FRONTEND_DIR_SEGS)
        has_be_dir = bool(segs & _BACKEND_DIR_SEGS)
        is_be_pkg, has_ui_pkg = _pkg_flags(fp)
        if (
            lower.endswith(_FRONTEND_EXTS)
            or fp in fe_import_files
            or (has_fe_dir and not has_be_dir)
        ):
            frontend.add(fp)
        elif fp in http_ep_files or fp in be_import_files or has_be_dir or is_be_pkg:
            non_frontend.add(fp)
        elif has_ui_pkg:
            frontend.add(fp)
    return non_frontend, frontend


def _non_frontend_files(
    file_rows: list[dict[str, Any]],
    entrypoint_rows: list[dict[str, Any]],
    fact_rows: list[dict[str, Any]],
    repo: Path,
) -> set[str]:
    """Return relative file paths that belong to non-frontend (server/backend) units."""
    return _classify_frontend_backend_files(file_rows, entrypoint_rows, fact_rows, repo)[0]


def _relative_fetch_sites(
    fact_rows: list[dict[str, Any]],
    symbols_by_file: dict[str, list[dict[str, Any]]],
    symbols_by_fqname: dict[str, dict[str, Any]],
    literal_consts_by_file: dict[str, dict[str, str]],
    repo: Path,
) -> set[tuple[str, int]]:
    """Return ``(file_path, line)`` sites where ``fetch(...)`` takes a relative URL."""
    fetch_callees = frozenset({"fetch", "window.fetch", "globalThis.fetch", "self.fetch"})
    file_lines_cache: dict[str, list[str]] = {}
    sites: set[tuple[str, int]] = set()

    def _is_rel(val: str | None) -> bool:
        return bool(val and val.startswith("/") and not val.startswith("//"))

    for fact in fact_rows:
        if fact.get("kind") != "call":
            continue
        name_text = str(fact.get("name_text") or "").strip()
        if name_text not in fetch_callees:
            continue
        if name_text == "fetch" and _is_shadowed_fetch_call(fact, symbols_by_fqname):
            continue
        extra = _json_obj(fact.get("extra_json"))
        params = extra.get("enclosing_params") if isinstance(extra, dict) else None
        args = _json_list(fact.get("args_json"))
        arg0 = next((a for a in args if isinstance(a, dict) and a.get("pos") == 0), None)
        if not arg0:
            continue
        fp = str(fact.get("file_path") or "")
        line_no = int(fact.get("line") or 0)
        arg0_text = str(arg0.get("text") or "").strip()
        if _is_rel(_unquote_arg(arg0_text)):
            sites.add((fp, line_no))
            continue
        if arg0.get("kind") != "ref" or not arg0_text:
            continue
        if isinstance(params, list) and arg0_text in params:
            continue
        enc = _enclosing_symbol(symbols_by_file, fp, line_no)
        start_line = enc.get("start_line") if enc else None
        if start_line is not None:
            if fp not in file_lines_cache:
                try:
                    file_lines_cache[fp] = (
                        (repo / fp).read_text(encoding="utf-8", errors="replace").splitlines()
                    )
                except OSError:
                    file_lines_cache[fp] = []
            rhs = _extract_local_var_rhs(file_lines_cache[fp], int(start_line), line_no, arg0_text)
            if rhs is not None:
                if _is_rel(_unquote_arg(rhs)):
                    sites.add((fp, line_no))
                continue
        const_val = literal_consts_by_file.get(fp, {}).get(arg0_text)
        if _is_rel(const_val):
            sites.add((fp, line_no))
    return sites


def _is_frontend_api_call(
    ep: dict[str, Any], non_frontend_files: set[str] | frozenset[str]
) -> bool:
    """Return True when an ``api_call`` entrypoint represents a frontend relative-URL call."""
    if ep.get("kind") != "api_call":
        return False
    if str(ep.get("file_path") or "") in non_frontend_files:
        return False
    return not _is_non_local_http_url(str(ep.get("route_or_trigger") or ""))


def _is_non_host_url_call(name_text: str, receiver_text: str = "", first_arg: str = "") -> bool:
    """Return True for header setters, string predicates, and logger calls."""
    if receiver_text in ("log", "logger", "LOG") or _LOGGER_CALL_RE.search(name_text):
        return True
    if is_header_setting_call(name_text, receiver_text, first_arg):
        return True
    leaf = name_text.rsplit(".", 1)[-1]
    return leaf in _SKIP_URL_CALL_NAMES or leaf.startswith("equals")


def _python_docstring_lines(source: str) -> set[int]:
    """Return 1-based line numbers belonging to standalone Python string statements."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            end = node.end_lineno or node.lineno
            lines.update(range(node.lineno, end + 1))
    return lines


def _opens_block_comment(line: str) -> bool:
    """Return True if ``line`` has an unquoted ``/*`` before any ``//`` left unclosed."""
    quote: str | None = None
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            quote = ch
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "/":
                return False
            if nxt == "*":
                end_pos = line.find("*/", i + 2)
                if end_pos == -1:
                    return True
                i = end_pos + 2
                continue
        i += 1
    return False


def _extract_quoted_literal_at(line: str, pos: int) -> str:
    """Return the enclosing quoted string literal content around ``pos``, or ``""``."""
    quote: str | None = None
    str_start: int | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                if str_start is not None and str_start < pos <= idx:
                    return line[str_start + 1 : idx]
                quote = None
                str_start = None
            continue
        if ch in ('"', "'", "`"):
            quote = ch
            str_start = idx
    if quote is not None and str_start is not None and str_start < pos:
        return line[str_start + 1 :]
    return ""


def _should_skip_url_line(line: str, url_start: int) -> bool:
    """Return True when a URL at ``url_start`` is in a comment or non-host call."""
    stripped = line.lstrip()
    if stripped.startswith(("//", "#", "/*", "*", ">>>")):
        return True
    prefix = line[:url_start]
    if re.search(r"(?:^|\s)(?://|#)", prefix):
        return True
    last_open = prefix.rfind("/*")
    if last_open != -1 and last_open > prefix.rfind("*/"):
        return True

    call_stack: list[str] = []
    bracket_stack: list[int] = []
    quote: str | None = None
    str_start: int | None = None
    escaped = False
    for idx, ch in enumerate(prefix):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
                str_start = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            str_start = idx
        elif ch == "(":
            before = prefix[:idx].rstrip()
            m = re.search(r"([A-Za-z_.$][\w.$]*)$", before)
            call_stack.append(m.group(1) if m else "")
            bracket_stack.append(idx)
        elif ch in ("[", "{"):
            bracket_stack.append(idx)
        elif ch == ")" and call_stack:
            call_stack.pop()
            if bracket_stack:
                bracket_stack.pop()
        elif ch in ("]", "}") and bracket_stack:
            bracket_stack.pop()

    if any(c and _is_non_host_url_call(c) for c in call_stack):
        return True
    if call_stack:
        inner_call = call_stack[-1]
        if inner_call and bracket_stack:
            call_args_prefix = prefix[bracket_stack[-1] + 1 :]
            first_arg_m = re.match(r"""\s*(["'`][^"'`]+["'`])\s*,""", call_args_prefix)
            if first_arg_m and is_header_setting_call(inner_call, inner_call, first_arg_m.group(1)):
                return True
    if quote is None or str_start is None:
        return False

    before_str = prefix[:str_start].rstrip()
    if _URL_CMP_BEFORE_RE.search(before_str) and not _URL_FOR_IN_RE.search(before_str):
        return True
    if any(
        _URL_IN_PREFIX_RE.search(prefix[:open_idx]) and not _URL_FOR_IN_RE.search(prefix[:open_idx])
        for open_idx in bracket_stack
    ):
        return True

    escaped = False
    for idx in range(url_start, len(line)):
        ch = line[idx]
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == quote:
            after_str = line[idx + 1 :].lstrip()
            return bool(_URL_CMP_AFTER_RE.match(after_str))
    return False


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
    allow_anonymous_routes: set[tuple[str, str, str]] | None = None,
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
        if kind == "http":
            login_status = resolve_route_auth_status(
                row, allow_anonymous_routes=allow_anonymous_routes
            )
            metadata["login_status"] = login_status
            if auth and login_status == AUTH_STATUS_PROTECTED:
                metadata["auth"] = auth
        elif auth and resolve_route_auth_status(row) == AUTH_STATUS_PROTECTED:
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


def dispatch_unit_by_file(file_rows: Iterable[dict[str, Any]]) -> dict[str, str]:
    """Build unit per file (``unit_id``, else the stored ``module``) for the fan-out policy."""
    return {
        row["path"]: str(row.get("unit_id") or row.get("module") or "")
        for row in file_rows
        if row.get("path")
    }


def is_registry_registered(sym: dict[str, Any] | None) -> bool:
    """Return True if ``sym`` carries a decorator matching ``*register*``."""
    if not sym:
        return False
    decs = _json_obj(sym.get("decorators_json"))
    if not isinstance(decs, list):
        return False
    return any(_REGISTER_DECORATOR_RE.search(str(d).split("(", 1)[0]) for d in decs)


def filter_registry_dispatch_targets(
    targets: list[str],
    symbols_by_fqname: dict[str, dict[str, Any]],
) -> tuple[list[str], bool]:
    """Restrict dispatch targets to ``*register*``-decorated classes when any exist."""
    registered = [
        t
        for t in targets
        if "." in t and is_registry_registered(symbols_by_fqname.get(t.rsplit(".", 1)[0]))
    ]
    if registered:
        return registered, True
    return targets, False


def dispatch_over_cap(
    owner_unit: str | None,
    target_units: Iterable[str | None],
    target_count: int,
    fanout_cap: int,
    *,
    is_registry: bool = False,
    registry_ceiling: int = DEFAULT_REGISTRY_DISPATCH_CEILING,
) -> bool:
    """Interface-role fan-out policy: True when a dispatch expansion must be dropped.

    An in-repo interface with an implementer in another build unit is an extension point
    (``ActionExecutor`` in ``acp-jobs`` implemented across solution modules): every
    expansion is a real cross-unit dependency, so it is never capped. Decorator-registered
    plugin families are exempt from the local ``fanout_cap`` up to ``registry_ceiling``.
    A family whose implementers all share the interface's unit (and is not registered)
    keeps ``[graph] dispatch_fanout_cap``.
    """
    if target_count <= fanout_cap:
        return False
    if is_registry:
        return target_count > registry_ceiling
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
        targets, is_registry = filter_registry_dispatch_targets(targets, symbols_by_fqname)
        if dispatch_over_cap(
            unit_of(owner_fq),
            (unit_of(t) for t in targets),
            len(targets),
            fanout_cap,
            is_registry=is_registry,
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


_ENV_STMT_KEYWORDS = frozenset(
    {
        "return",
        "yield",
        "raise",
        "throw",
        "if",
        "elif",
        "while",
        "for",
        "assert",
        "del",
        "import",
        "from",
        "def",
        "class",
        "function",
    }
)
_ENV_DECL_KEYWORDS = frozenset(
    {
        "export",
        "const",
        "let",
        "var",
        "public",
        "private",
        "protected",
        "static",
        "final",
        "readonly",
        "type",
    }
)
_SPRING_DECL_MODIFIERS = frozenset(
    {
        "public",
        "private",
        "protected",
        "static",
        "final",
        "volatile",
        "transient",
        "synchronized",
        "native",
        "abstract",
        "class",
        "interface",
        "record",
        "enum",
        "void",
        "return",
        "new",
        "this",
        "super",
        "val",
        "var",
        "lateinit",
        "override",
        "open",
    }
)


def _is_cs_class_member_or_ctor(
    enc: dict[str, Any],
    ident: str,
    lines: list[str],
    file_syms: list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> bool:
    """Return True when ``enc`` is a C# constructor or ``ident`` is a class field/primary param."""
    fq = str(enc.get("fqname") or "")
    owner, dot, mname = fq.rpartition(".")
    if not dot or not mname:
        return False
    owner_short = owner.rsplit(".", 1)[-1]
    if mname == owner_short:
        return True
    class_sym = next(
        (
            s
            for s in file_syms
            if s.get("fqname") == owner and s.get("kind") in ("class", "struct", "record")
        ),
        None,
    )
    if class_sym is None:
        return False
    c_start = max(1, int(class_sym.get("start_line") or 1))
    c_end = min(len(lines), int(class_sym.get("end_line") or len(lines)))
    method_ranges = [
        (int(s.get("start_line") or 0), int(s.get("end_line") or 0))
        for s in file_syms
        if s.get("kind") in ("function", "method")
        and str(s.get("fqname") or "").startswith(f"{owner}.")
    ]
    ident_pat = re.compile(rf"\b{re.escape(ident)}\b")
    field_pat = re.compile(rf"\b{re.escape(ident)}\s*(?:[=;,]|=>|\{{)")
    for ln_no in range(c_start, c_end + 1):
        if any(ms <= ln_no <= me for ms, me in method_ranges):
            continue
        text = lines[ln_no - 1]
        if ln_no == c_start and "(" in text and ident_pat.search(text.split("{", 1)[0]):
            return True
        if field_pat.search(text):
            return True
    return False


def _extract_env_lhs_ident(line: str, env_start: int, file_path: str) -> str | None:
    """Extract the assigned identifier on the LHS of a module/class-level env read."""
    m = re.search(r"(?<![=!<>]):?=(?![=>])", line[:env_start])
    if not m:
        return None
    lhs = line[: m.start()].strip()
    if m.group(0) == "=" and ":" in lhs:
        lhs = lhs.split(":", 1)[0].strip()
    if not lhs or any(ch in lhs for ch in "()[]{},;\"'`"):
        return None
    if lhs.split()[0] in _ENV_STMT_KEYWORDS:
        return None
    if "." in lhs:
        dm = re.fullmatch(r"(?:self|this)\.([A-Za-z_][A-Za-z0-9_]*)", lhs)
        return dm.group(1) if dm else None
    if file_path.endswith(".go"):
        lhs = re.sub(r"^(?:var|const)\s+", "", lhs)
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", lhs)
    tok = tokens[0] if (file_path.endswith(".go") and tokens) else (tokens[-1] if tokens else None)
    return tok if tok and tok not in _ENV_DECL_KEYWORDS else None


def _extract_spring_value_ident(lines: list[str], line_idx: int, match_end: int) -> str | None:
    """Extract the field or parameter name bound by a ``@Value`` annotation."""
    cands = [lines[line_idx - 1][match_end:]] + lines[line_idx : line_idx + 2]
    for raw in cands:
        stripped = re.sub(r"//.*$", "", raw)
        cleaned = re.sub(r"^(?:\s*@[A-Za-z_][\w.]*(?:\([^()]*\))?)+", "", stripped).strip()
        if not cleaned:
            continue
        if cleaned.startswith("@"):
            return None
        m_end = re.search(r"[=;,){]", cleaned)
        if m_end and m_end.group(0) == "(":
            return None
        decl = (cleaned[: m_end.start()] if m_end else cleaned).split(":", 1)[0]
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", decl)
        return tokens[-1] if len(tokens) >= 2 and tokens[-1] not in _SPRING_DECL_MODIFIERS else None
    return None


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
    include_tests: bool = False,
    scope_options: ScopeOptions | None = None,
    ref_rows: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    csharp_test_dirs: frozenset[str] | None = None,
) -> tuple[
    dict[str, dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, dict[str, Any]],
]:
    """Collect infra stores, sidecars (``svc:*``), outbound host splits, and sidecar edges.

    Returns ``(infra_boundaries, sidecars_list, extra_sidecar_edges, remaining, sidecars_by_host)``.
    """
    boundaries: dict[str, dict[str, Any]] = {}
    raw_services: list[dict[str, Any]] = []
    ds_by_service_name: dict[str, str] = {}
    config_bindings_by_key: dict[str, list[dict[str, Any]]] = {}
    pending_env_bindings: list[dict[str, Any]] = []
    env_url_refs_from_services: list[tuple[str, str, str, str, str]] = []
    env_ds_refs_from_services: list[tuple[str, str, int]] = []
    compose_services_by_file: dict[str, set[str]] = {}
    config_binding_rows: list[tuple[str, int, str | None, str | None]] = []

    def add_boundary(
        boundary: str,
        kind: str,
        canonical: str,
        label: str,
        evidence: str,
        rule_id: str | None = None,
    ) -> str:
        bid = _boundary_id(boundary, canonical)
        stores_data, leaves_system = boundary_properties(boundary, canonical, kind=kind)
        rec = boundaries.setdefault(
            bid,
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
        img_boundary_id: str | None = None
        if classified_img is not None:
            img_boundary_id = add_boundary("datastore", *classified_img, evidence)

        resource_type = summary.get("resource_type")
        if isinstance(resource_type, str):
            classified_tf = classify_terraform(resource_type, rules=rules)
            if classified_tf is not None:
                add_boundary("datastore", *classified_tf, evidence)

        if stype == "table" and isinstance(summary.get("table"), str) and summary["table"]:
            add_boundary("datastore", "sql", "sql-schema", "SQL schema (migrations)", evidence)

        if stype == "service" and summary.get("service"):
            svc_name = str(summary["service"])
            compose_services_by_file.setdefault(row["file_path"], set()).add(
                svc_name.strip().lower()
            )
            if img_boundary_id is not None:
                ds_by_service_name.setdefault(svc_name.lower(), img_boundary_id)
            env_dict = summary.get("environment") or {}
            if isinstance(env_dict, dict):
                for ek, ev_val in env_dict.items():
                    if not isinstance(ev_val, str) or not ev_val:
                        continue
                    # Extract ${VAR:-http://host:port} / ${VAR:http://host:port} or plain URL
                    unwrapped = re.sub(r"\$\{[^:}]+:-?([^}]*)\}", r"\1", ev_val).strip()
                    m = _URL_LITERAL_RE.search(unwrapped)
                    if m:
                        parsed = urlparse(m.group(0))
                        if parsed.hostname:
                            env_url_refs_from_services.append(
                                (str(ek), parsed.hostname.lower(), m.group(0), evidence, svc_name)
                            )
                    m_ds = _DS_URL_RE.search(unwrapped)
                    if m_ds:
                        scheme = (m_ds.group(1) or m_ds.group(2)).lower()
                        if spec := _DS_URL_SPECS.get(scheme):
                            ds_bid = add_boundary("datastore", *spec, evidence)
                            env_ds_refs_from_services.append(
                                (ds_bid, row["file_path"], int(row["line"]))
                            )
            if classified_img is None:
                raw_services.append(
                    {
                        "name": svc_name,
                        "container_name": summary.get("container_name"),
                        "image": image or "",
                        "build": summary.get("build"),
                        "depends_on": summary.get("depends_on") or [],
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
            env_var = summary.get("env_var")
            if key:
                config_binding_rows.append(
                    (
                        row["file_path"],
                        int(row["line"]),
                        str(host).lower() if host else None,
                        env_var.lower() if isinstance(env_var, str) and env_var else None,
                    )
                )
            if isinstance(val, str) and val:
                m_ds = _DS_URL_RE.search(val)
                if m_ds:
                    scheme = (m_ds.group(1) or m_ds.group(2)).lower()
                    if spec := _DS_URL_SPECS.get(scheme):
                        add_boundary("datastore", *spec, evidence)
                else:
                    m_dj = _DJANGO_DB_BACKEND_RE.search(val)
                    if m_dj and (spec := _DS_URL_SPECS.get(m_dj.group(1).lower())):
                        add_boundary("datastore", *spec, evidence)
            if key and host:
                binding = {
                    "key": key,
                    "host": str(host).lower(),
                    "value": val,
                    "profile": profile,
                    "evidence": {"path": row["file_path"], "line": int(row["line"])},
                }
                config_bindings_by_key.setdefault(key.lower(), []).append(binding)
            if key and isinstance(env_var, str) and env_var:
                pending_env_bindings.append(
                    {
                        "key": key,
                        "env_var": env_var,
                        "profile": profile,
                    }
                )

    # Emit concrete SQL driver datastore boundaries from package manifests.
    candidate_paths: set[str] = {r["path"] for r in file_rows if r.get("path")}
    if repo.is_dir():
        with contextlib.suppress(Exception):
            candidate_paths.update(get_repo_files(repo, include_tests=include_tests))
    scoped_paths = sorted(
        p
        for p in candidate_paths
        if in_scope(
            p,
            include_tests,
            scope_options=scope_options,
            csharp_test_dirs=csharp_test_dirs,
        )
    )
    for eco, raw_coord, rel_path, line in manifest_raw_entries(
        discover_manifests(repo, scoped_paths), include_dev=False
    ):
        if driver_spec := _match_manifest_sql_driver(eco, raw_coord):
            dialect, label = driver_spec
            add_boundary("datastore", "sql", dialect, label, f"{rel_path}:{line}")

    # Also treat compose environment URLs pointing to a service as config bindings for that key.
    for key, host, val, ev_str, _svc_name in env_url_refs_from_services:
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

    for pb in pending_env_bindings:
        key_l = pb["key"].lower()
        env_l = pb["env_var"].lower()
        if key_l == env_l:
            continue
        for eh in tuple(config_bindings_by_key.get(env_l, ())):
            config_bindings_by_key.setdefault(key_l, []).append(
                {
                    "key": pb["key"],
                    "host": eh["host"],
                    "value": eh["value"],
                    "profile": pb["profile"],
                    "evidence": eh["evidence"],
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

    def _is_owned_name(name: str, *, allow_prefix: bool = True) -> bool:
        if not name:
            return False
        if name in owned_names:
            return True
        if allow_prefix:
            return any(name.startswith(f"{project}-") for project in project_names)
        return False

    sidecar_map: dict[str, dict[str, Any]] = {}
    for svc in raw_services:
        sname = svc["name"]
        build_val = svc.get("build")
        if _is_repo_local_build(build_val, svc["file"]):
            continue
        if any(
            _is_owned_name(candidate, allow_prefix=allow_prefix)
            for candidate, allow_prefix in (
                (sname.strip().lower(), True),
                (str(svc.get("container_name") or "").strip().lower(), False),
                (_image_basename(svc.get("image")).lower(), True),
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
        # Default profile and non-local hosts win; fallback to first deterministic entry.
        default_hits = [h for h in hits if h.get("profile") is None]
        non_local = [h for h in (default_hits or hits) if h["host"] not in _LOCAL_HOSTS]
        chosen = sorted(
            non_local or default_hits or hits,
            key=lambda h: (h["evidence"]["path"], h["evidence"]["line"], h["host"]),
        )[0]
        return chosen

    # Discover host bindings per file/symbol from code (@Value, env vars, URL literals).
    file_host_bindings: dict[
        str, list[tuple[str, str, int, str]]
    ] = {}  # file -> [(host, key_or_lit, line, evidence_path)]
    file_host_idents: dict[tuple[str, int, str], set[str]] = {}
    file_lines_by_path: dict[str, list[str]] = {}
    symbol_host_bindings: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    feign_unknown_host_syms: set[str] = set()
    feign_syms_by_file: dict[str, list[dict[str, Any]]] | None = None

    for fact in fact_rows:
        fkind = fact.get("kind")
        if fkind == "decorator":
            fname_fq = str(fact.get("name_fqname") or "")
            fname_txt = str(fact.get("name_text") or "")
            if fname_fq == "org.springframework.cloud.openfeign.FeignClient" or fname_txt in (
                "FeignClient",
                "org.springframework.cloud.openfeign.FeignClient",
            ):
                fp = fact["file_path"]
                d_line = int(fact["line"])
                d_args = _json_list(fact.get("args_json"))
                url_val: str | None = None
                for arg in d_args:
                    atext = str(arg.get("text") or "").strip()
                    m_url = re.match(r'^url\s*=\s*"([^"]*)"$', atext)
                    if m_url:
                        url_val = m_url.group(1)
                        break
                host_l: str | None = None
                if url_val and "${" not in url_val and "#{" not in url_val:
                    m_lit = _URL_LITERAL_RE.search(url_val)
                    if m_lit:
                        parsed_url = urlparse(m_lit.group(0))
                        if parsed_url.hostname:
                            host_l = parsed_url.hostname.lower()
                # symbols_by_file is the caller index and omits interface symbols, so
                # gather this file's declared symbols from symbols_by_fqname instead.
                if feign_syms_by_file is None:
                    feign_syms_by_file = defaultdict(list)
                    for sym in symbols_by_fqname.values():
                        feign_syms_by_file[str(sym.get("file_path"))].append(sym)
                file_syms = feign_syms_by_file.get(fp, [])
                iface_syms = [
                    s
                    for s in file_syms
                    if s.get("kind") in ("interface", "class")
                    and int(s.get("start_line") or 0) <= d_line <= int(s.get("end_line") or 0)
                ]
                iface_sym = (
                    min(
                        iface_syms,
                        key=lambda s: int(s.get("end_line") or 0) - int(s.get("start_line") or 0),
                    )
                    if iface_syms
                    else None
                )
                if iface_sym and iface_sym.get("fqname"):
                    iface_fq = str(iface_sym["fqname"])
                    target_fqs = [iface_fq] + [
                        str(s["fqname"])
                        for s in file_syms
                        if s.get("fqname") and str(s["fqname"]).startswith(f"{iface_fq}.")
                    ]
                    if host_l:
                        ev = {"path": fp, "line": d_line}
                        for tfq in target_fqs:
                            symbol_host_bindings.setdefault(tfq, []).append((host_l, ev))
                    else:
                        feign_unknown_host_syms.update(target_fqs)
        elif fkind == "literal_const":
            pl = _json_obj(fact.get("args_json"))
            if isinstance(pl, dict) and isinstance(pl.get("value"), str):
                m = _URL_LITERAL_RE.search(pl["value"])
                if m:
                    ident = str(fact.get("name_text") or "").strip()
                    if is_non_host_url_literal(m.group(0), full_literal=pl["value"], ident=ident):
                        continue
                    parsed = urlparse(m.group(0))
                    if parsed.hostname:
                        host = parsed.hostname.lower()
                        line_no = int(fact["line"])
                        fp = fact["file_path"]
                        file_host_bindings.setdefault(fp, []).append(
                            (host, m.group(0), line_no, fp)
                        )
                        if ident:
                            file_host_idents.setdefault((fp, line_no, host), set()).add(ident)
        elif fkind == "call":
            call_args = _json_list(fact.get("args_json"))
            first_arg_text = str(call_args[0].get("text") or "") if call_args else ""
            if _is_non_host_url_call(
                str(fact.get("name_text") or ""),
                str(fact.get("receiver_text") or ""),
                first_arg_text,
            ):
                continue
            for arg in call_args:
                if arg.get("kind") == "literal":
                    arg_text = str(arg.get("text") or "")
                    m = _URL_LITERAL_RE.search(arg_text)
                    if m:
                        if is_user_agent_url_literal(arg_text):
                            continue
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
            text = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        file_lines_by_path[rel] = lines

        cfg_prefixes: list[str] = []
        has_config_bindings = bool(config_bindings_by_key)
        has_cfg_props = has_config_bindings and "ConfigurationProperties" in text
        has_spring_val = has_config_bindings and "@Value" in text
        has_http = "http://" in text or "https://" in text
        if not (has_config_bindings or has_http):
            continue
        is_py = rel.endswith(".py")
        py_docstring_lines: set[int] | None = None if is_py else set()

        def _is_py_docstring(line_no: int, _text: str = text) -> bool:
            nonlocal py_docstring_lines
            if py_docstring_lines is None:
                py_docstring_lines = _python_docstring_lines(_text)
            return line_no in py_docstring_lines

        in_block_comment = False
        is_c_comment_lang = not is_py
        for idx, line in enumerate(lines, start=1):
            if is_c_comment_lang:
                if in_block_comment:
                    end_pos = line.find("*/")
                    if end_pos == -1:
                        continue
                    in_block_comment = False
                    line = line[end_pos + 2 :]
                if _opens_block_comment(line):
                    in_block_comment = True
            pm = _CFG_PROPS_PREFIX_RE.search(line) if has_cfg_props else None
            if pm and not _is_py_docstring(idx):
                cfg_prefixes.append(pm.group(1))
            if has_spring_val and "${" in line:
                for vm in _SPRING_VALUE_RE.finditer(line):
                    if _is_py_docstring(idx):
                        break
                    bound = lookup_binding(vm.group(1))
                    if bound:
                        file_host_bindings.setdefault(rel, []).append(
                            (bound["host"], vm.group(1), idx, bound["evidence"]["path"])
                        )
                        ident = _extract_spring_value_ident(lines, idx, vm.end())
                        if ident:
                            file_host_idents.setdefault((rel, idx, bound["host"]), set()).add(ident)
                        enc = _enclosing_symbol(symbols_by_file, rel, idx)
                        if enc:
                            symbol_host_bindings.setdefault(enc["fqname"], []).append(
                                (bound["host"], bound["evidence"])
                            )
            if has_config_bindings:
                for em in _ENV_REF_RE.finditer(line):
                    if _is_py_docstring(idx):
                        break
                    bound = lookup_binding(em.group(1))
                    if bound:
                        file_host_bindings.setdefault(rel, []).append(
                            (bound["host"], em.group(1), idx, bound["evidence"]["path"])
                        )
                        enc = _enclosing_symbol(symbols_by_file, rel, idx)
                        if enc is None or enc["kind"] == "class":
                            ident = _extract_env_lhs_ident(line, em.start(), rel)
                            if ident:
                                file_host_idents.setdefault((rel, idx, bound["host"]), set()).add(
                                    ident
                                )
                        if enc:
                            symbol_host_bindings.setdefault(enc["fqname"], []).append(
                                (bound["host"], bound["evidence"])
                            )
            if has_http and ("http://" in line or "https://" in line) and not _is_py_docstring(idx):
                for um in _URL_LITERAL_RE.finditer(line):
                    if _should_skip_url_line(line, um.start()):
                        continue
                    full_lit = _extract_quoted_literal_at(line, um.start())
                    ident = _extract_env_lhs_ident(line, um.start(), rel)
                    if ident is not None and is_non_host_url_literal(
                        um.group(0), full_literal=full_lit, ident=ident
                    ):
                        continue
                    if is_user_agent_url_literal(full_lit or line):
                        continue
                    parsed = urlparse(um.group(0))
                    if parsed.hostname:
                        host_l = parsed.hostname.lower()
                        enc = _enclosing_symbol(symbols_by_file, rel, idx)
                        if (
                            enc
                            and enc.get("kind") != "class"
                            and (ident is None or is_base_address_ident(ident))
                        ):
                            symbol_host_bindings.setdefault(enc["fqname"], []).append(
                                (host_l, {"path": rel, "line": idx})
                            )
                            # When BaseAddress is set on a client field in a C# constructor,
                            # also bind the client identifier at file scope so sibling methods
                            # using the same client field inherit its BaseAddress host.
                            if rel.endswith(".cs"):
                                m_ba = re.search(
                                    r"\b([A-Za-z_]\w*)\s*\.\s*BaseAddress\s*=",
                                    line[: um.start()],
                                )
                                if m_ba:
                                    client_ident = m_ba.group(1)
                                    has_this = bool(
                                        re.search(
                                            rf"\bthis\s*\.\s*{re.escape(client_ident)}\s*\.\s*BaseAddress\s*=",
                                            line[: um.start()],
                                        )
                                    )
                                    if has_this or _is_cs_class_member_or_ctor(
                                        enc,
                                        client_ident,
                                        lines,
                                        symbols_by_file.get(rel, ()),
                                    ):
                                        file_host_bindings.setdefault(rel, []).append(
                                            (host_l, um.group(0), idx, rel)
                                        )
                                        file_host_idents.setdefault((rel, idx, host_l), set()).add(
                                            client_ident
                                        )
                        else:
                            is_cs_local_method_init = False
                            if rel.endswith(".cs"):
                                m_init = re.search(
                                    r"\b([A-Za-z_]\w*)\s*=\s*new(?:\s+HttpClient)?\s*\{[^}]*\bBaseAddress\s*=",
                                    line[: um.start()],
                                )
                                if m_init:
                                    cand = m_init.group(1)
                                    if (
                                        enc is None
                                        or enc.get("kind") == "class"
                                        or _is_cs_class_member_or_ctor(
                                            enc, cand, lines, symbols_by_file.get(rel, ())
                                        )
                                    ):
                                        ident = cand
                                    else:
                                        is_cs_local_method_init = True
                            if is_cs_local_method_init and enc is not None:
                                symbol_host_bindings.setdefault(enc["fqname"], []).append(
                                    (host_l, {"path": rel, "line": idx})
                                )
                            else:
                                file_host_bindings.setdefault(rel, []).append(
                                    (host_l, um.group(0), idx, rel)
                                )
                                if not ident:
                                    depth = 0
                                    for back in range(idx - 2, max(-1, idx - 12), -1):
                                        prev = lines[back]
                                        depth += (
                                            prev.count("}")
                                            + prev.count("]")
                                            - prev.count("{")
                                            - prev.count("[")
                                        )
                                        if depth < 0:
                                            m_lhs = re.match(
                                                r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*[\{\[]",
                                                prev,
                                            )
                                            if m_lhs:
                                                ident = m_lhs.group(1)
                                                break
                                if ident:
                                    file_host_idents.setdefault((rel, idx, host_l), set()).add(
                                        ident
                                    )

        # Resolve `@ConfigurationProperties(prefix = "...")` + camel/kebab field names.
        for prefix in cfg_prefixes:
            prefix_l = prefix.lower() + "."
            for ckey in config_bindings_by_key:
                if not ckey.startswith(prefix_l):
                    continue
                suffix = ckey[len(prefix_l) :]
                camel = re.sub(r"-([a-z0-9])", lambda m: m.group(1).upper(), suffix)
                if any(
                    re.search(rf"\b(?:{re.escape(camel)}|{re.escape(suffix)})\b", ln)
                    for ln in lines
                ):
                    chosen = lookup_binding(ckey)
                    if chosen:
                        file_host_bindings.setdefault(rel, []).append(
                            (chosen["host"], ckey, 1, chosen["evidence"]["path"])
                        )

    # Split outbound ext:http candidates using symbol/file host bindings.
    remaining_candidates: list[dict[str, Any]] = []
    sidecar_edges: list[dict[str, Any]] = []

    top_classes_cache: dict[str, list[dict[str, Any]]] = {}
    single_client_cache: dict[str, bool] = {}
    body_cache: dict[str, tuple[str, set[str]]] = {}

    def _top_classes(fp: str) -> list[dict[str, Any]]:
        if fp not in top_classes_cache:
            cls = [
                s
                for s in symbols_by_file.get(fp, ())
                if s["kind"] == "class" and s.get("start_line") and s.get("end_line")
            ]
            top_classes_cache[fp] = [
                c
                for c in cls
                if not any(
                    o is not c
                    and o["start_line"] <= c["start_line"] <= c["end_line"] <= o["end_line"]
                    and (o["start_line"], o["end_line"]) != (c["start_line"], c["end_line"])
                    for o in cls
                )
            ]
        return top_classes_cache[fp]

    def _is_single_client_file(fp: str) -> bool:
        if fp not in single_client_cache:
            callables = [
                s for s in symbols_by_file.get(fp, ()) if s["kind"] in ("function", "method")
            ]
            top = _top_classes(fp)
            c0 = top[0] if len(top) == 1 else None
            single_client_cache[fp] = len(callables) <= 1 or (
                c0 is not None
                and all(
                    s.get("start_line")
                    and s.get("end_line")
                    and c0["start_line"] <= s["start_line"] <= s["end_line"] <= c0["end_line"]
                    for s in callables
                )
            )
        return single_client_cache[fp]

    def _binding_matches_text(
        fp: str, hit: tuple[str, str, int, str], text: str, tokens: set[str]
    ) -> bool:
        host, key_or_lit, line_no, _ = hit
        if ("://" in key_or_lit or "." in key_or_lit) and key_or_lit in text:
            return True
        idents = set(file_host_idents.get((fp, line_no, host), ()))
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key_or_lit):
            idents.add(key_or_lit)
        return bool(idents & tokens)

    def _is_cs_client_address(fp: str, ident: str) -> bool:
        """Return True when C# code gives ``ident`` to a client, not only to some requests."""
        if ident == "BaseAddress":
            return True
        name = re.escape(ident)
        given = re.compile(
            rf"\bBaseAddress\s*=[^;]*\b{name}\b|\bnew\s+[\w.]*Client\w*\s*\([^;]*\b{name}\b"
        )
        return any(given.search(text) for text in file_lines_by_path.get(fp, ()))

    def _hit_eligible(source_fq: str, fp: str, hit: tuple[str, str, int, str]) -> bool:
        host, key_or_lit, line_no, _ = hit
        if _is_single_client_file(fp):
            if "://" not in key_or_lit:
                return True
            idents = file_host_idents.get((fp, line_no, host), ())
            if any(
                is_base_address_ident(i)
                and (not fp.endswith(".cs") or _is_cs_client_address(fp, i))
                for i in idents
            ):
                return True
        sym = symbols_by_fqname.get(source_fq)
        s_start, s_end = (sym.get("start_line"), sym.get("end_line")) if sym else (None, None)
        if s_start and s_end and s_start <= line_no <= s_end and "://" not in key_or_lit:
            return True
        for c in _top_classes(fp):
            if c["start_line"] <= line_no <= c["end_line"]:
                if not (s_start and s_end and c["start_line"] <= s_start <= s_end <= c["end_line"]):
                    return False
                break
        if source_fq not in body_cache:
            lines = file_lines_by_path.get(fp, ())
            body = (
                "\n".join(lines[max(0, int(s_start) - 1) : int(s_end)])
                if s_start and s_end and lines
                else ""
            )
            body_cache[source_fq] = (body, set(re.findall(r"\w+", body)))
        body, tokens = body_cache[source_fq]
        return _binding_matches_text(fp, hit, body, tokens)

    def best_host_for(
        source_fq: str, file_path: str, line: int | None = None
    ) -> tuple[str, dict[str, Any]] | None:
        if source_fq in feign_unknown_host_syms:
            return None
        sym_hits = symbol_host_bindings.get(source_fq)
        if sym_hits and line is not None:
            for host, ev in sym_hits:
                if ev.get("path") == file_path and ev.get("line") == line:
                    return host, ev
        f_hits = file_host_bindings.get(file_path)
        eligible = [h for h in f_hits if _hit_eligible(source_fq, file_path, h)] if f_hits else []
        if eligible and line is not None:
            for host, _k, line_no, ev_path in eligible:
                if line_no == line and host not in _LOCAL_HOSTS:
                    return host, {"path": ev_path, "line": line_no}
            lines = file_lines_by_path.get(file_path, ())
            if 1 <= line <= len(lines):
                call_line = lines[line - 1]
                call_tokens = set(re.findall(r"\w+", call_line))
                for h in eligible:
                    if h[0] not in _LOCAL_HOSTS and _binding_matches_text(
                        file_path, h, call_line, call_tokens
                    ):
                        return h[0], {"path": h[3], "line": h[2]}
        if sym_hits and line is not None:
            best_near: tuple[int, str, dict[str, Any]] | None = None
            for host, ev in sym_hits:
                ev_line = ev.get("line")
                if (
                    ev.get("path") == file_path
                    and ev_line is not None
                    and 0 <= line - int(ev_line) <= 3
                ):
                    dist = line - int(ev_line)
                    if best_near is None or dist < best_near[0]:
                        best_near = (dist, host, ev)
            if best_near is not None:
                return best_near[1], best_near[2]
        if sym_hits:
            return sym_hits[0]
        for host, _k, line_no, ev_path in eligible:
            if host in sidecars_by_host:
                return host, {"path": ev_path, "line": line_no}
        for host, _k, line_no, ev_path in eligible:
            if host not in _LOCAL_HOSTS:
                return host, {"path": ev_path, "line": line_no}
        return None

    def _has_resolvable_host(source_fq: str, file_path: str, line: int | None = None) -> bool:
        hit = best_host_for(source_fq, file_path, line)
        if hit is None:
            return False
        host, _ev = hit
        return host in sidecars_by_host or host not in _LOCAL_HOSTS

    # Propagate ext:http through up to 4 hops of backend helper wrappers when the caller's
    # file/symbol has a concrete non-local host binding.
    wrapper_syms: set[str] = {
        str(c["source_fqname"])
        for c in boundary_candidates
        if c.get("target") == "ext:http"
        and c.get("source_fqname")
        and not _has_resolvable_host(
            str(c["source_fqname"]), str(c.get("file") or ""), c.get("line")
        )
    }
    if wrapper_syms:
        existing_http_sites = {
            (str(c["source_fqname"]), str(c.get("file") or ""), int(c.get("line") or 0))
            for c in boundary_candidates
            if c.get("target") == "ext:http"
        }
        calls_by_callee: dict[str, list[tuple[str, str, int]]] = {}
        for row in ref_rows:
            if row.get("ref_kind") != "call":
                continue
            callee_fq = str(row.get("symbol_fqname") or "")
            if not callee_fq:
                continue
            caller_sym = _enclosing_symbol(
                symbols_by_file, row["file_path"], int(row["line"]), row.get("col")
            )
            if caller_sym and caller_sym["fqname"] != callee_fq:
                calls_by_callee.setdefault(callee_fq, []).append(
                    (caller_sym["fqname"], row["file_path"], int(row["line"]))
                )
        frontier = set(wrapper_syms)
        seen_wrappers = set(wrapper_syms)
        for _hop in range(4):
            next_frontier: set[str] = set()
            for callee_fq in frontier:
                for caller_fq, cfile, cline in calls_by_callee.get(callee_fq, ()):
                    has_host = _has_resolvable_host(caller_fq, cfile, cline)
                    site = (caller_fq, cfile, cline)
                    if has_host and site not in existing_http_sites:
                        existing_http_sites.add(site)
                        boundary_candidates.append(
                            {
                                "source_fqname": caller_fq,
                                "target": "ext:http",
                                "kind": "http_request",
                                "boundary": "sink",
                                "boundary_kind": "http_api",
                                "canonical": "http",
                                "label": "HTTP API",
                                "rule_id": "builtin:http",
                                "token": callee_fq,
                                "file": cfile,
                                "line": cline,
                            }
                        )
                    elif not has_host and caller_fq not in seen_wrappers:
                        seen_wrappers.add(caller_fq)
                        next_frontier.add(caller_fq)
            if not next_frontier:
                break
            frontier = next_frontier

    def go_local_url_host(cand: dict[str, Any]) -> str | None:
        """Host of ``u := "https://host/..." + id`` when the function sets ``u`` only once."""
        var, sym = cand.get("go_newrequest_url_var"), symbols_by_fqname.get(cand["source_fqname"])
        if not var or not sym or not sym.get("start_line") or not sym.get("end_line"):
            return None
        try:
            text = (repo / cand["file"]).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        body = text.splitlines()[int(sym["start_line"]) - 1 : int(sym["end_line"])]
        name = re.escape(var)
        sets = [ln for ln in body if re.search(rf"\b{name}\b[\w\s,]*(:=|\+?=(?!=))|&{name}\b", ln)]
        if len(sets) != 1:
            return None
        found = re.fullmatch(rf'\s*{name}\s*:=\s*"https?://([\w.-]+)(?::\d+)?[/?][^"]*".*', sets[0])
        host = found[1].lower() if found else None
        return None if host in _LOCAL_HOSTS else host

    for cand in boundary_candidates:
        if cand["target"] != "ext:http":
            remaining_candidates.append(cand)
            continue
        if cand.get("go_newrequest_host_checked"):
            checked_host = cand.get("go_newrequest_host") or go_local_url_host(cand)
            if not checked_host:
                remaining_candidates.append(cand)
                continue
            hit = (checked_host, {"path": cand["file"], "line": cand["line"]})
        else:
            hit = best_host_for(cand["source_fqname"], cand["file"], cand.get("line"))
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

    # Emit Compose depends_on and environment: URL topology edges (confidence="config").
    def _resolve_compose_target(name: str) -> str | None:
        key = name.strip().lower()
        if not key:
            return None
        if key in sidecars_by_host:
            return sidecars_by_host[key]["id"]
        if key in ds_by_service_name:
            return ds_by_service_name[key]
        ds_id = f"ds:{key}"
        return ds_id if ds_id in boundaries else None

    def _record_compose_topology_edge(target_id: str, fpath: str, line_no: int, kind: str) -> None:
        if target_id.startswith("svc:"):
            host_key = target_id[4:].lower()
            if host_key in sidecars_by_host:
                sidecars_by_host[host_key]["bound_by"].append({"path": fpath, "line": line_no})
        elif target_id in boundaries:
            boundaries[target_id]["evidence"].add(f"{fpath}:{line_no}")
        sidecar_edges.append(
            {
                "source": f"file:{fpath}",
                "target": target_id,
                "kind": kind,
                "file": fpath,
                "line": line_no,
                "confidence": "config",
            }
        )

    for svc in raw_services:
        svc_name_l = svc["name"].strip().lower()
        deps = [str(dep).strip().lower() for dep in (svc.get("depends_on") or ())]
        if svc_name_l in sidecars_by_host:
            same_file_svcs = compose_services_by_file.get(svc["file"], set())
            if any(dep != svc_name_l and dep in same_file_svcs for dep in deps):
                _record_compose_topology_edge(
                    sidecars_by_host[svc_name_l]["id"], svc["file"], svc["line"], "depends_on"
                )
        for dep in deps:
            if dep == svc_name_l:
                continue
            target_id = _resolve_compose_target(dep)
            if target_id:
                _record_compose_topology_edge(target_id, svc["file"], svc["line"], "depends_on")

    for _key, host, _val, ev_str, src_svc in env_url_refs_from_services:
        if host.strip().lower() == src_svc.strip().lower():
            continue
        target_id = _resolve_compose_target(host)
        if target_id:
            epath, eline_s = ev_str.rsplit(":", 1)
            _record_compose_topology_edge(target_id, epath, int(eline_s), "http_request")

    seen_ds_env: set[tuple[str, str, int]] = set()
    for ds_bid, fpath, line_no in env_ds_refs_from_services:
        if (ds_bid, fpath, line_no) in seen_ds_env:
            continue
        seen_ds_env.add((ds_bid, fpath, line_no))
        _record_compose_topology_edge(ds_bid, fpath, line_no, "depends_on")

    seen_cfg_svc: set[tuple[str, str]] = set()
    for cfg_file, cfg_line, row_host, row_env_var in config_binding_rows:
        if cfg_file in compose_services_by_file:
            continue
        candidate_hosts: list[str] = []
        if row_host:
            candidate_hosts.append(row_host)
        if row_env_var:
            candidate_hosts.extend(
                str(b.get("host") or "").lower()
                for b in config_bindings_by_key.get(row_env_var, ())
            )
        for host in candidate_hosts:
            sc = sidecars_by_host.get(host)
            if sc is not None and (cfg_file, sc["id"]) not in seen_cfg_svc:
                seen_cfg_svc.add((cfg_file, sc["id"]))
                if not sc["bound_by"]:
                    sc["bound_by"].append({"path": cfg_file, "line": cfg_line})
                sidecar_edges.append(
                    {
                        "source": f"file:{cfg_file}",
                        "target": sc["id"],
                        "kind": "depends_on",
                        "file": cfg_file,
                        "line": cfg_line,
                        "confidence": "config",
                    }
                )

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

    return boundaries, sidecars_list, sidecar_edges, remaining_candidates, sidecars_by_host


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
        is_java_boot = boot_info.get("language") == "java"

        def scanned_by_annotation(
            row: dict[str, Any],
            scanned: list[str] = scanned,
            is_java_boot: bool = is_java_boot,
        ) -> bool:
            row_info = file_info.get(row["file_path"], {})
            if is_java_boot and row_info.get("language") != "java":
                return False
            package = row_info.get("module") or ""
            return any(package == p or package.startswith(f"{p}.") for p in scanned)

        package = boot_info.get("module") or ""
        is_java_default_scan = is_java_boot and bool(package) and not scanned

        def in_java_boot_package(
            row: dict[str, Any],
            package: str = package,
            is_java_default_scan: bool = is_java_default_scan,
        ) -> bool:
            if not is_java_default_scan:
                return False
            row_info = file_info.get(row["file_path"], {})
            if row_info.get("language") != "java":
                return False
            module = row_info.get("module") or ""
            return module == package or module.startswith(f"{package}.")

        matches = [
            (row, node)
            for row, node in triggers
            if (
                (
                    under(row)
                    and file_info.get(row["file_path"], {}).get("unit_id")
                    == boot_info.get("unit_id")
                )
                or scanned_by_annotation(row)
                or in_java_boot_package(row)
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


def _load_symbol_roles(
    store: IndexStore,
    symbol_rows: list[dict[str, Any]],
    symbol_relations: list[dict[str, Any]],
    entrypoint_rows: list[dict[str, Any]],
) -> dict[str, str]:
    """Read persisted symbol_roles when non-empty, else compute via classify_symbol_roles."""
    has_table = (
        store.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='symbol_roles'"
        ).fetchone()
        is not None
    )
    if has_table:
        rows = store.conn.execute("SELECT fqname, role FROM symbol_roles").fetchall()
        if rows:
            return {str(row[0]): str(row[1]) for row in rows}
    computed = classify_symbol_roles(symbol_rows, symbol_relations, entrypoints=entrypoint_rows)
    return {fqname: role.value for fqname, (role, _) in computed.items()}


_CTOR_SHORT_NAMES = frozenset({"<init>", "__init__", "__new__", "constructor"})
_MUTATING_CONFIG_METHOD_RE = re.compile(
    r"^(?:set|add|put|remove|delete|update|clear|reset|reload|refresh|register|"
    r"unregister|configure|apply|enable|disable|bind|save|write|init|initialize|"
    r"mutate|modify|append|insert|pop|push|merge|assign|override)(?:[A-Z_]|$)"
)


def _is_non_mutating_config_accessor(target_fqname: str, target_sym: dict[str, Any] | None) -> bool:
    """Return True when a config-role call targets a non-mutating accessor/field."""
    kind = str((target_sym or {}).get("kind") or "").lower()
    if kind in {"field", "property"}:
        return True
    if kind in {"constructor", "class", "interface", "struct", "record", "enum", "type"}:
        return False
    short = (
        str((target_sym or {}).get("name") or "").strip()
        or (target_fqname.rsplit("#", 1)[-1].rsplit(".", 1)[-1])
    )
    if not short or short in _CTOR_SHORT_NAMES:
        return False
    parent = (
        target_fqname.rsplit("#", 1)[0]
        if "#" in target_fqname
        else target_fqname.rsplit(".", 1)[0]
        if "." in target_fqname
        else ""
    )
    container = parent.rsplit(".", 1)[-1]
    if container and short == container:
        return False
    return not _MUTATING_CONFIG_METHOD_RE.match(short[:1].lower() + short[1:])


_JAVA_CLIENT_FACTORIES = frozenset(
    ["build", "builder", "createDefault", "defaultClient", "fromEnv", "newBuilder", "standard"]
)
_JAVA_FACTORY_OWNERS = ("Client", "Clients", "Services", "Factory")


def _is_java_client_factory(fact: dict[str, Any]) -> bool:
    """Whether a Java call only makes a client (``S3Client.builder()``) and sends nothing.

    ``create`` and ``with...`` are requests in many SDKs, on objects (``messages.create``) and
    on types (Stripe's ``Charge.create``). They count as setup only when called on a type:
    ``with...`` on any, ``create`` on one named as a client or factory (``S3Client.create``).
    """
    fqname, text = str(fact["name_fqname"]), str(fact.get("name_text") or "")
    owner, _, name = fqname.rpartition(".")
    if name in _JAVA_CLIENT_FACTORIES:
        return True
    if "." not in text or "(" in text or not f".{fqname}".endswith(f".{text}"):
        return False
    return name.startswith("with") or (name == "create" and owner.endswith(_JAVA_FACTORY_OWNERS))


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
    scope_options = repo_config.scope_options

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
    csharp_test_dirs = frozenset() if include_tests else find_csharp_test_project_dirs(repo)
    file_rows = filter_rows(
        all_file_rows,
        include_tests,
        key="path",
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
    )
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
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
    )
    synthetic_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT fqname, kind, file_path, start_line, start_col, end_line, end_col "
            "FROM synthetic_symbols ORDER BY file_path, start_line, fqname",
        ),
        include_tests,
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
    )
    symbol_relations = filter_rows(
        _row_dicts(
            store,
            "SELECT source_fqname, target_fqname, kind, file_path, line, tier "
            "FROM symbol_relations ORDER BY source_fqname, kind, target_fqname",
        ),
        include_tests,
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
    )

    all_fact_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT kind, file_path, line, col, end_line, enclosing_fqname, "
            "name_text, name_fqname, receiver_text, args_json, extra_json "
            "FROM facts ORDER BY file_path, line, col, kind, name_text",
        ),
        include_tests,
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
    )

    reference_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT symbol_fqname, file_path, line, col, ref_kind "
            'FROM "references" ORDER BY file_path, line, col',
        ),
        include_tests,
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
    )

    symbols_by_fqname = {row["fqname"]: row for row in symbol_rows}
    synthetic_by_fqname = {row["fqname"]: row for row in synthetic_rows}
    symbols_by_file = _symbol_index(symbol_rows)
    callers_by_file = _symbol_index(symbol_rows, synthetic_rows)

    from arch_indexer.core.entrypoints import list_entrypoints

    entrypoint_rows = filter_rows(
        list_entrypoints(
            store.conn,
            order_by="file_path, line, kind, name, method, route_or_trigger",
        ),
        include_tests,
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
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
            scope_options=scope_options,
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
    non_frontend_files, frontend_files = _classify_frontend_backend_files(
        all_file_rows, entrypoint_rows, all_fact_rows, repo
    )
    boundary_symbols_by_file = _symbol_index(
        symbol_rows, [r for r in synthetic_rows if r.get("kind") == "block"]
    )
    entrypoint_rows = [
        ep
        for ep in entrypoint_rows
        if ep.get("kind") != "api_call" or _is_frontend_api_call(ep, non_frontend_files)
    ]
    allow_anon_routes = load_allow_anonymous_routes(store.conn)
    entrypoint_nodes, handler_to_nodes = _entrypoint_nodes(
        entrypoint_rows,
        module_by_file,
        tier_by_file,
        allow_anonymous_routes=allow_anon_routes,
    )
    module_owner_files = {
        row["file_path"] for row in entrypoint_rows if row["kind"] in _MODULE_OWNER_KINDS
    }
    language_by_file = {row["path"]: row["language"] for row in all_file_rows}
    file_info = {row["path"]: row for row in all_file_rows}

    ref_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT symbol_fqname, file_path, line, col, ref_kind, ref_role "
            'FROM "references" ORDER BY file_path, line, col, symbol_fqname, ref_kind',
        ),
        include_tests,
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
    )
    unresolved_rows = filter_rows(
        _row_dicts(
            store,
            "SELECT file_path, line, raw_symbol, language, ref_kind, ref_role, boundary_symbol "
            "FROM unresolved_refs ORDER BY file_path, line, raw_symbol",
        ),
        include_tests,
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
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
        scope_options=scope_options,
        csharp_test_dirs=csharp_test_dirs,
    )

    wrapper_analysis = _analyze_http_wrappers(
        all_fact_rows,
        symbols_by_file,
        symbols_by_fqname,
        active_boundary_rules,
        classifier=boundary_classifier,
        reference_rows=reference_rows,
        include_tests=include_tests,
        repo=repo,
    )
    wrapper_internal_sites = {
        site for site in wrapper_analysis["wrapper_internal_sites"] if site[0] in frontend_files
    }
    relative_fetch_sites = _relative_fetch_sites(
        all_fact_rows,
        boundary_symbols_by_file,
        symbols_by_fqname,
        wrapper_analysis["literal_consts_by_file"],
        repo,
    )
    suppressed_http_sites = (
        {
            (ep["file_path"], int(ep["line"]))
            for ep in entrypoint_rows
            if _is_frontend_api_call(ep, non_frontend_files)
            and not _is_absolute_http_url(str(ep.get("route_or_trigger") or ""))
        }
        | wrapper_internal_sites
        | relative_fetch_sites
    )
    call_arg_overrides = collect_call_arg_site_overrides(
        all_fact_rows,
        rules=active_boundary_rules,
        classifier=boundary_classifier,
        eco_by_file=eco_by_file,
    )
    known_calls = {(r["file_path"], int(r["line"]), str(r["symbol_fqname"])) for r in ref_rows}
    fact_calls = [
        {
            "symbol_fqname": f["name_fqname"],
            "file_path": f["file_path"],
            "line": int(f["line"]),
            "col": f.get("col"),
            "ref_kind": "call",
            "ref_role": (
                "constructor_call"
                if (
                    isinstance(extra := _json_obj(f.get("extra_json")), dict)
                    and extra.get("new") is True
                )
                or _is_java_client_factory(f)
                else "method_call"
            ),
        }
        for f in all_fact_rows
        if f.get("kind") == "call"
        and str(f.get("file_path")).endswith(".java")
        and f.get("name_fqname")
        and f["name_fqname"] not in symbols_by_fqname
        and (f["file_path"], int(f["line"]), f["name_fqname"]) not in known_calls
    ]
    boundaries, boundary_candidates = _collect_boundaries(
        [*ref_rows, *fact_calls],
        unresolved_rows,
        boundary_symbols_by_file,
        symbols_by_fqname,
        rules=active_boundary_rules,
        classifier=boundary_classifier,
        eco_by_file=eco_by_file,
        suppressed_http_sites=suppressed_http_sites,
        call_arg_overrides=call_arg_overrides,
        fact_rows=all_fact_rows,
    )

    boundary_scan_skipped: list[dict[str, Any]] = []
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
        skipped_files=boundary_scan_skipped,
        unresolved_rows=unresolved_rows,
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
    boundary_candidates.extend(
        resolve_receiver_boundary_candidates(
            all_fact_rows,
            boundary_symbols_by_file,
            repo=repo,
            rules=active_boundary_rules,
            classifier=boundary_classifier,
            eco_by_file=eco_by_file,
            suppressed_http_sites=suppressed_http_sites,
            boundaries=boundaries,
            call_arg_overrides=call_arg_overrides,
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
    infra_boundaries, sidecars, sidecar_edges, boundary_candidates, sidecars_by_host = (
        _collect_infra_boundaries(
            infra_rows,
            file_rows,
            all_fact_rows,
            boundary_candidates,
            boundary_symbols_by_file,
            symbols_by_fqname,
            repo=repo,
            part_names=sidecar_part_names,
            rules=active_boundary_rules,
            include_tests=include_tests,
            scope_options=scope_options,
            ref_rows=reference_rows,
            csharp_test_dirs=csharp_test_dirs,
        )
    )
    config_symbols_by_file = {fp: list(syms) for fp, syms in boundary_symbols_by_file.items()}
    for sym in symbol_rows:
        if sym.get("kind") == "record":
            config_symbols_by_file.setdefault(sym["file_path"], []).append(sym)
    boundary_candidates, cfg_sidecar_edges, cfg_boundaries = resolve_config_wired_sinks(
        boundary_candidates,
        config_symbols_by_file,
        infra_rows,
        repo=repo,
        sidecars_by_host=sidecars_by_host,
        references=ref_rows,
        facts=all_fact_rows,
        overrides=repo_config,
    )
    sidecar_edges.extend(cfg_sidecar_edges)
    if cfg_sidecar_edges:
        sidecars_by_id = {sc["id"]: sc for sc in sidecars}
        for sc in sidecars_by_host.values():
            dedup_bound: dict[tuple[str, int], dict[str, Any]] = {}
            for ev in sc.get("bound_by", ()):
                dedup_bound.setdefault((ev["path"], int(ev["line"])), ev)
            if not dedup_bound:
                continue
            bound_sorted = sorted(dedup_bound.values(), key=lambda e: (e["path"], e["line"]))
            if sc["id"] in sidecars_by_id:
                sidecars_by_id[sc["id"]]["bound_by"] = bound_sorted
            else:
                entry = {
                    "id": sc["id"],
                    "name": sc["name"],
                    "image": sc["image"],
                    "source": sc["source"],
                    "bound_by": bound_sorted,
                }
                sidecars_by_id[sc["id"]] = entry
                sidecars.append(entry)
        sidecars.sort(key=lambda s: s["id"])
    for source_map in (infra_boundaries, cfg_boundaries):
        for boundary_id, record in source_map.items():
            merged = boundaries.setdefault(boundary_id, record)
            merged["evidence"].update(record["evidence"])
            merged.setdefault("rule_ids", set()).update(record.get("rule_ids", ()))
    _propagate_configured_sql_dialect(boundaries, boundary_candidates, file_rows=file_rows)

    # Prune ext:http if every ext:http candidate was retargeted to a sidecar, ext:host:*,
    # or ext:cfg:* and no other ext:http evidence remained from unbound files.
    remaining_targets = {c["target"] for c in boundary_candidates}
    for bid in list(infra_boundaries):
        if bid.startswith("ext:host:") and bid not in remaining_targets:
            boundaries.pop(bid, None)
    if (
        "ext:http" in boundaries
        and "ext:http" not in remaining_targets
        and (
            any(e.get("source_fqname") for e in sidecar_edges)
            or any(
                c["target"].startswith(("ext:host:", "ext:cfg:")) or c["target"] in cfg_boundaries
                for c in boundary_candidates
            )
        )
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
        if callee is None or (
            callee["kind"] not in CALLABLE_KINDS
            and not (row["file_path"].endswith(".java") and callee["kind"] == "variable")
        ):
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
    pre_dispatch_targets = {
        str(c["target"])
        for c in boundary_candidates
        if str(c.get("target") or "").startswith(("ext:host:", "ext:cfg:"))
    }
    dispatch_event_edges, polyglot_sidecar_edges, boundary_candidates = (
        resolve_event_job_and_sidecar_dispatches(
            all_fact_rows=all_fact_rows,
            entrypoint_rows=entrypoint_rows,
            entrypoint_nodes=entrypoint_nodes,
            symbols_by_file=symbols_by_file,
            symbols_by_fqname=symbols_by_fqname,
            infra_rows=infra_rows,
            boundary_candidates=boundary_candidates,
            repo=repo,
        )
    )
    sidecar_edges.extend(polyglot_sidecar_edges)
    remaining_dispatch_targets = {str(c.get("target") or "") for c in boundary_candidates}
    for bid in pre_dispatch_targets - remaining_dispatch_targets:
        boundaries.pop(bid, None)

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
        repo=repo,
        analysis=wrapper_analysis,
    )
    kept_wrapper_ids: set[str] = set()
    for wc in wrapper_calls:
        if wc["file"] in non_frontend_files or _is_non_local_http_url(str(wc.get("path") or "")):
            continue
        kept_wrapper_ids.add(wc["id"])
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
    wrapper_caller_edges = [
        edge for edge in wrapper_caller_edges if edge["fe_id"] in kept_wrapper_ids
    ]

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
        gateway_routes=[r for r in infra_rows if r.get("kind") == "gateway_route"],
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
        | {edge["source_fqname"] for edge in dispatch_event_edges}
        | {edge["target_fqname"] for edge in dispatch_event_edges}
        | {edge["caller_fqname"] for edge in wrapper_caller_edges}
        | {edge["source_fqname"] for edge in sidecar_edges if edge.get("source_fqname")}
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

    def add_edge(edge: dict[str, Any], *, callee_known: bool = False) -> None:
        lang = language_by_file.get(edge.get("file") or "", "")
        is_compiler = edge_proof(
            edge.get("kind") or "",
            edge.get("tier") or "",
            callee_known,
            lang,
        ).startswith("compiler:")
        if is_compiler:
            edge.setdefault("confidence", "exact")
        elif edge.get("confidence") == "exact" or "confidence" not in edge:
            edge["confidence"] = "heuristic"
        key = (edge["source"], edge["target"], edge["kind"], edge.get("file"), edge.get("line"))
        edge_map.setdefault(key, edge)

    role_by_fqname = _load_symbol_roles(store, symbol_rows, symbol_relations, entrypoint_rows)
    noise_roles = {r.value for r in NOISE_SIGNAL_ROLES} | {SymbolRole.ENTITY.value}

    def _call_role_meta(target_fqname: str) -> dict[str, str]:
        role = role_by_fqname.get(target_fqname, SymbolRole.OTHER.value)
        is_noise = role in noise_roles or (
            role == SymbolRole.CONFIG.value
            and _is_non_mutating_config_accessor(
                target_fqname, symbols_by_fqname.get(target_fqname)
            )
        )
        return {
            "target_role": role,
            "signal": "noise" if is_noise else "arch",
        }

    for call in call_edges:
        sources = node_ids_for(call["source_fqname"])
        targets = node_ids_for(call["target_fqname"])
        tier = tier_by_file.get(call["file"], "tree-sitter")
        role_meta = _call_role_meta(call["target_fqname"])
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
                        "metadata": dict(role_meta),
                    },
                    callee_known=True,
                )

    for pcall in poly_edges:
        tier = tier_by_file.get(pcall["file"], "tree-sitter")
        role_meta = _call_role_meta(pcall["target_fqname"])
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
                        "metadata": {**pcall["metadata"], **role_meta},
                    },
                    callee_known=True,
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

    for mb in module_boot_edges(
        entrypoint_rows,
        synthetic_rows,
        {edge["source_fqname"] for edge in call_edges},
    ):
        tier = tier_by_file.get(mb["file_path"], "tree-sitter")
        for source in node_ids_for(mb["caller_fqname"]):
            for target in node_ids_for(mb["callee_fqname"]):
                if source != target:
                    add_edge(
                        {
                            "source": source,
                            "target": target,
                            "kind": "boots",
                            "file": mb["file_path"],
                            "line": mb["line"],
                            "tier": tier,
                            "confidence": "heuristic",
                        }
                    )

    for dedge in dispatch_event_edges:
        tier = tier_by_file.get(dedge["file"], "tree-sitter")
        role_meta = _call_role_meta(dedge["target_fqname"]) if dedge["kind"] == "calls" else None
        for source in node_ids_for(dedge["source_fqname"]):
            for target in node_ids_for(dedge["target_fqname"]):
                if source != target:
                    edge_payload: dict[str, Any] = {
                        "source": source,
                        "target": target,
                        "kind": dedge["kind"],
                        "file": dedge["file"],
                        "line": dedge["line"],
                        "tier": tier,
                        "confidence": dedge["confidence"],
                    }
                    if role_meta is not None:
                        edge_payload["metadata"] = dict(role_meta)
                    add_edge(edge_payload)

    for wc_edge in wrapper_caller_edges:
        tier = tier_by_file.get(wc_edge["file"], "tree-sitter")
        role_meta = _call_role_meta(wc_edge["fe_id"])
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
                    "metadata": dict(role_meta),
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
        sources = [sedge["source"]] if sedge.get("source") else node_ids_for(sedge["source_fqname"])
        for source in sources:
            add_edge(
                {
                    "source": source,
                    "target": sedge["target"],
                    "kind": sedge.get("kind", "http_request"),
                    "file": sedge["file"],
                    "line": sedge["line"],
                    "tier": tier,
                    "confidence": sedge.get("confidence", "heuristic"),
                }
            )

    for candidate in boundary_candidates:
        edge_kind = edge_kind_for_token(
            candidate["token"], boundary_kind=candidate["boundary_kind"]
        )
        tier = tier_by_file.get(candidate["file"], "tree-sitter")
        for source in node_ids_for(candidate["source_fqname"]):
            edge_payload: dict[str, Any] = {
                "source": source,
                "target": candidate["target"],
                "kind": edge_kind,
                "file": candidate["file"],
                "line": candidate["line"],
                "tier": tier,
            }
            if candidate.get("confidence"):
                edge_payload["confidence"] = candidate["confidence"]
            add_edge(edge_payload)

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
            canonical = str(record.get("canonical") or boundary_id.split(":", 1)[-1])
            stores_data, leaves_system = boundary_properties(
                which, canonical, kind=str(record.get("kind") or "")
            )
            entry: dict[str, Any] = {
                "id": boundary_id,
                "kind": record["kind"],
                "label": record["label"],
                "evidence": sorted(record["evidence"]),
                "stores_data": record.get("stores_data", stores_data),
                "leaves_system": record.get("leaves_system", leaves_system),
            }
            if record.get("rule_ids"):
                entry["rule_id"] = min(record["rule_ids"])
            records.append(entry)
        return records

    from arch_indexer.core.framework_detect import detect_framework_coverage

    coverage_diagnostics = detect_framework_coverage(
        repo, file_rows, entrypoint_rows, symbol_rows=symbol_rows
    )
    for skipped in boundary_scan_skipped:
        file_path = str(skipped.get("file") or "")
        unit_id = (
            (file_info.get(file_path, {}).get("unit_id") if file_path else None)
            or module_by_file.get(file_path)
            or "repo"
        )
        coverage_diagnostics.append(
            {
                "unit_id": unit_id,
                "reason": "file_scan_skipped",
                "file": file_path,
                "size_bytes": int(skipped.get("size_bytes") or 0),
                "limit_bytes": int(skipped.get("limit_bytes") or 0),
                "phase": str(skipped.get("phase") or "repository_stores"),
            }
        )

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
        "coverage_diagnostics": coverage_diagnostics,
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
    scope_options: ScopeOptions | None = None,
) -> dict[str, Path]:
    """Write ``docs/graph.json``, ``docs/flow-viewer.html``, ``docs/arch/`` bundle & deps."""
    repo = Path(repo_path)
    target = docs_path(repo_path, docs_dir)
    target.mkdir(parents=True, exist_ok=True)
    graph_file = target / "graph.json"
    viewer_file = target / "flow-viewer.html"
    graph_file.write_text(graph_to_json(graph), encoding="utf-8")

    repo_cfg = load_rule_overrides(repo)
    effective_scope = scope_options if scope_options is not None else repo_cfg.scope_options

    bundle_result = export_bundle(
        repo,
        target,
        graph,
        store=store,
        delta=delta,
        include_tests=include_tests,
        scope_options=effective_scope,
    )
    if viewer != "v1" and has_viewer_v2_dist():
        viewer_file.write_text(render_viewer_v2(bundle_result["overview"]), encoding="utf-8")
    else:
        viewer_file.write_text(render_viewer(graph), encoding="utf-8")

    arch_dir = target / "arch"
    arch_dir.mkdir(parents=True, exist_ok=True)
    deps_file = arch_dir / "dependencies.json"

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
        csharp_test_dirs = frozenset() if include_tests else find_csharp_test_project_dirs(repo)
        import_facts = filter_rows(
            _row_dicts(
                store,
                "SELECT kind, file_path, line, name_text, name_fqname FROM facts "
                "WHERE kind = 'import' ORDER BY file_path, line",
            ),
            include_tests,
            scope_options=effective_scope,
            csharp_test_dirs=csharp_test_dirs,
        )
        unresolved = filter_rows(
            _row_dicts(
                store,
                "SELECT file_path, line, raw_symbol, language FROM unresolved_refs "
                "ORDER BY file_path, line, raw_symbol",
            ),
            include_tests,
            scope_options=effective_scope,
            csharp_test_dirs=csharp_test_dirs,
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
