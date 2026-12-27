from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import os
import posixpath
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from arch_indexer.core.config import DEFAULT_CHUNK_FILES
from arch_indexer.core.source_scope import is_test_path
from arch_indexer.core.toolchain import (
    get_repo_files,
    is_config_binding_file,
    is_gateway_config_file,
    is_infra_file,
    is_k8s_manifest_content,
    is_python_config_file,
    is_sql_migration_file,
)
from arch_indexer.plugins.base import (
    FallbackSignal,
    IndexingTier,
    IndexResult,
    IndexUnit,
    LanguagePlugin,
)

_SQL_TOKEN_RE = re.compile(
    r"'(?:''|[^'])*'"
    r"|--[^\n]*"
    r"|/\*[\s\S]*?\*/"
    r"|;",
)


def _count_sql_statements(content: str) -> int:
    """Count non-empty SQL statements, ignoring comments and semicolons in strings."""
    count = 0
    has_code = False
    pos = 0
    for match in _SQL_TOKEN_RE.finditer(content):
        if content[pos : match.start()].strip():
            has_code = True
        token = match.group(0)
        if token == ";":
            if has_code:
                count += 1
                has_code = False
        elif token.startswith("'"):
            has_code = True
        pos = match.end()
    if content[pos:].strip():
        has_code = True
    if has_code:
        count += 1
    return count


class _ComposeLoader(yaml.SafeLoader):
    """Safe loader that keeps integer scalars as text.

    YAML 1.1 resolves unquoted values such as ``2222:22`` as base-60 integers, which
    corrupts port and volume mappings; their source text is what gets stored.
    """

    def resolve(self, kind: Any, value: str, implicit: tuple[bool, bool]) -> str:
        tag = super().resolve(kind, value, implicit)
        return "tag:yaml.org,2002:str" if tag == "tag:yaml.org,2002:int" else tag


_SECRET_KEY_RE = re.compile(r"(?i)(password|secret|token|key)$")
_ENV_DEFAULT_RE = re.compile(r"\$\{[^:}]+:-?([^}]*)\}")
_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-?[^}]*)?\}")
_URL_CONFIG_KEY_RE = re.compile(
    r"(?:(?:^|[._-])(?i:urls?|uris?|hosts?|addr(?:ess)?|endpoints?)"
    r"|(?:Url|Uri|Host|Addr(?:ess)?|Endpoint))(?=$|[._-]|[A-Z])"
)
_HOST_PORT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*):(\d{1,5})(?:/.*)?$")
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_DS_LITERAL_URL_RE = re.compile(
    r"^(?:jdbc:(?:sqlite|hsqldb|h2|postgresql|postgres|mysql|mariadb|oracle|sqlserver):"
    r"|(?:sqlite|postgresql|postgres|mysql|mariadb|rediss?|mongodb)(?:\+[a-z0-9_]+)?://)",
    re.I,
)
_DJANGO_DB_BACKEND_RE = re.compile(
    r"^django\.db\.backends\.(?:sqlite3|postgresql(?:_psycopg2)?|mysql)$",
    re.I,
)


def _is_secret_key(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(key.strip()))


def _unwrap_env_default(value: str) -> str:
    """Resolve ``${VAR:-default}`` and ``${VAR:default}`` placeholders to their default."""
    return _ENV_DEFAULT_RE.sub(lambda m: m.group(1), value).strip()


def _extract_env_var(raw_value: str) -> str | None:
    """Return the referenced ``ENV_VAR`` name from ``${ENV_VAR:...}`` if present."""
    m = _ENV_VAR_RE.search(raw_value)
    return m.group(1) if m else None


def _extract_url_host(raw_value: str) -> tuple[str | None, str | None]:
    """Return ``(normalized_value, url_host)`` for a URL, hostless DS URL, or ``host:port``."""
    cleaned = raw_value.strip().strip("\"'")
    if not cleaned:
        return None, None
    resolved = _unwrap_env_default(cleaned)
    is_ds_url = bool(_DS_LITERAL_URL_RE.match(resolved))
    is_jdbc = resolved.lower().startswith("jdbc:")
    for_parse = resolved[5:] if is_jdbc else resolved
    if _URL_SCHEME_RE.match(for_parse):
        parsed = urlparse(for_parse)
        if parsed.hostname:
            return (resolved if is_jdbc else for_parse), parsed.hostname.lower()
        if is_ds_url:
            return resolved, None
        return None, None
    if is_ds_url:
        return resolved, None
    hp = _HOST_PORT_RE.match(for_parse)
    if hp:
        return for_parse, hp.group(1).lower()
    return None, None


def _extract_python_config_bindings(rel_path: str, content: str) -> list[dict[str, Any]]:
    """Scan Python ``*settings*.py`` / ``*config*.py`` AST for DS URL & Django ENGINE literals."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, RecursionError):
        return []

    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str | None]] = set()

    def _emit(
        key: str, line_no: int, val: str | None, host: str | None, env_var: str | None
    ) -> None:
        dedup = (key, line_no, val)
        if dedup in seen:
            return
        seen.add(dedup)
        out.append(
            {
                "kind": "config",
                "file_path": rel_path,
                "line": line_no,
                "summary_json": json.dumps(
                    {
                        "type": "config_binding",
                        "key": key,
                        "value": val,
                        "url_host": host,
                        "env_var": env_var,
                        "profile": None,
                    }
                ),
            }
        )

    def _env_var_from_call(node: ast.Call) -> str | None:
        func = node.func
        is_env_get = (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "environ"
        ) or (
            isinstance(func, ast.Attribute)
            and func.attr == "getenv"
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
        )
        if (
            is_env_get
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            return node.args[0].value
        return None

    def _target_key(target: ast.AST) -> str | None:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
        if (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)
        ):
            return target.slice.value
        return None

    def _walk(
        node: ast.AST,
        *,
        assign_key: str | None = None,
        dict_key: str | None = None,
        env_var: str | None = None,
    ) -> None:
        if isinstance(node, ast.Assign):
            target_names = [k for t in node.targets if (k := _target_key(t))]
            secret_target = next((k for k in target_names if _is_secret_key(k)), None)
            target_name = secret_target or (target_names[0] if target_names else None)
            _walk(
                node.value, assign_key=target_name or assign_key, dict_key=dict_key, env_var=env_var
            )
            return
        if isinstance(node, ast.AnnAssign):
            target_name = _target_key(node.target) or assign_key
            if node.value is not None:
                _walk(node.value, assign_key=target_name, dict_key=dict_key, env_var=env_var)
            return
        if isinstance(node, ast.Dict):
            for k_node, v_node in zip(node.keys, node.values, strict=False):
                k_str = (
                    k_node.value
                    if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str)
                    else dict_key
                )
                if v_node is not None:
                    _walk(v_node, assign_key=assign_key, dict_key=k_str, env_var=env_var)
            return
        if isinstance(node, ast.Call):
            call_env = _env_var_from_call(node) or env_var
            for arg in node.args:
                _walk(arg, assign_key=assign_key, dict_key=dict_key, env_var=call_env)
            for kw in node.keywords:
                kw_dict_key = kw.arg if (kw.arg and _is_secret_key(kw.arg)) else dict_key
                _walk(kw.value, assign_key=assign_key, dict_key=kw_dict_key, env_var=call_env)
            return
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            raw_val = node.value.strip()
            if not raw_val:
                return
            is_ds = bool(_DS_LITERAL_URL_RE.match(raw_val) or _DJANGO_DB_BACKEND_RE.match(raw_val))
            if not is_ds:
                return
            key = dict_key or assign_key or env_var or "python_config"
            if (
                _is_secret_key(key)
                or (assign_key and _is_secret_key(assign_key))
                or (env_var and _is_secret_key(env_var))
            ):
                _emit(assign_key or key, node.lineno, None, None, env_var)
                return
            if _DJANGO_DB_BACKEND_RE.match(raw_val):
                _emit(key, node.lineno, raw_val, None, env_var)
            else:
                norm_val, host = _extract_url_host(raw_val)
                if norm_val:
                    _emit(key, node.lineno, norm_val, host, env_var)
            return
        for child in ast.iter_child_nodes(node):
            _walk(child, assign_key=assign_key, dict_key=dict_key, env_var=env_var)

    _walk(tree)
    return out


def _sanitize_compose_env(raw_env: Any) -> dict[str, str | None]:
    """Normalize Compose list/dict environment while masking secret-like keys."""
    out: dict[str, str | None] = {}
    if isinstance(raw_env, dict):
        for k, v in sorted(raw_env.items()):
            key = str(k)
            if _is_secret_key(key):
                out[key] = None
            else:
                out[key] = None if v is None else str(v)
    elif isinstance(raw_env, list):
        for item in raw_env:
            if not isinstance(item, str):
                continue
            if "=" in item:
                k, v = item.split("=", 1)
                key = k.strip()
                out[key] = None if _is_secret_key(key) else v.strip()
            else:
                out[item.strip()] = None
    return out


def _normalize_depends_on(raw_deps: Any) -> list[str]:
    if isinstance(raw_deps, dict):
        return sorted(str(k) for k in raw_deps)
    if isinstance(raw_deps, list):
        return sorted(str(x) for x in raw_deps)
    return []


def _normalize_build(raw_build: Any) -> str | dict[str, Any] | None:
    if raw_build is None:
        return None
    if isinstance(raw_build, (str, dict)):
        return raw_build
    return str(raw_build)


def _flatten_yaml_with_lines(content: str) -> list[tuple[dict[str, tuple[str, int]], str | None]]:
    """Parse multi-doc YAML into flat dotted ``{key: (value, line)}`` + optional Spring profile."""
    docs: list[tuple[dict[str, tuple[str, int]], str | None]] = []
    try:
        roots = list(yaml.compose_all(content, Loader=_ComposeLoader))
    except yaml.YAMLError:
        return docs

    def walk(node: yaml.Node, prefix: str, out: dict[str, tuple[str, int]]) -> None:
        if isinstance(node, yaml.MappingNode):
            for k_node, v_node in node.value:
                if not isinstance(k_node, yaml.ScalarNode):
                    continue
                k_txt = str(k_node.value)
                full_key = f"{prefix}.{k_txt}" if prefix else k_txt
                if isinstance(v_node, yaml.ScalarNode):
                    if v_node.tag != "tag:yaml.org,2002:null":
                        out[full_key] = (str(v_node.value), v_node.start_mark.line + 1)
                elif isinstance(v_node, (yaml.MappingNode, yaml.SequenceNode)):
                    walk(v_node, full_key, out)
        elif isinstance(node, yaml.SequenceNode):
            for idx, item in enumerate(node.value):
                walk(item, f"{prefix}[{idx}]", out)

    for root in roots:
        if root is None:
            continue
        flat: dict[str, tuple[str, int]] = {}
        walk(root, "", flat)
        profile = None
        for pkey in (
            "spring.config.activate.on-profile",
            "spring.profiles.active",
            "spring.profiles",
        ):
            if pkey in flat:
                profile = flat[pkey][0]
                break
        docs.append((flat, profile))
    return docs


_CONTEXT_PATH_KEYS = (
    ("server", "servlet", "context-path"),
    ("server", "context-path"),
    ("spring", "webflux", "base-path"),
)
_SPRING_ENV_FALLBACK_RE = re.compile(r"\$\{[^:}]+:-?([^}]+)\}")
_NGINX_LOC_RE = re.compile(r"(?m)\blocation\s+(?:(=|\^~|~\*?)\s+)?([^\s{]+)\s*\{")
_NGINX_PROXY_PASS_RE = re.compile(r"\bproxy_pass\s+(https?://[^\s;]+)\s*;")
_NGINX_REWRITE_RE = re.compile(
    r"\brewrite\s+(\S+)\s+(\S+)(?:\s+(?:last|break|redirect|permanent))?\s*;"
)
_REGEX_META_RE = re.compile(r"[(\[.*+?$|\\]")


def _unwrap_spring_env(value: str) -> str:
    return _SPRING_ENV_FALLBACK_RE.sub(lambda m: m.group(1), value).strip().strip("\"'")


def _norm_prefix(raw: str) -> str:
    cleaned = raw.strip().strip("\"'")
    for suffix in ("/**", "/*"):
        if cleaned.endswith(suffix):
            cleaned = cleaned[: -len(suffix)]
    cleaned = cleaned.strip()
    if not cleaned or cleaned == "/":
        return "/"
    return ("/" + cleaned.lstrip("/")).rstrip("/") or "/"


def _prefix_from_regex(pattern: str) -> str:
    stripped = pattern.strip().lstrip("^")
    head = _REGEX_META_RE.split(stripped, maxsplit=1)[0]
    if (
        head != stripped
        and not head.endswith("/")
        and not stripped[len(head) :].startswith(("$", "(/"))
    ):
        head = head.rsplit("/", 1)[0]
    return _norm_prefix(head or "/")


def _derive_service_root(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    if "/src/main/resources/" in norm:
        return norm.split("/src/main/resources/", 1)[0].strip("/")
    if norm.startswith("src/main/resources/"):
        return ""
    return posixpath.dirname(norm).strip("/")


def _extract_braced_block(text: str, start: int) -> tuple[str, int]:
    depth = 1
    pos = start
    quote: str | None = None
    n = len(text)
    while pos < n and depth > 0:
        ch = text[pos]
        if quote is not None:
            if ch == "\\":
                pos += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        pos += 1
    if depth == 0:
        return text[start : pos - 1], pos
    return text[start:], n


def _target_service_from_uri(raw_uri: str) -> str | None:
    resolved = _unwrap_spring_env(raw_uri)
    if not resolved:
        return None
    if resolved.startswith("lb://"):
        return resolved[5:].split("/", 1)[0].split(":", 1)[0].strip().lower() or None
    if _URL_SCHEME_RE.match(resolved):
        parsed = urlparse(resolved)
        return parsed.hostname.lower() if parsed.hostname else None
    return None


def _gateway_artifact(
    rel_path: str,
    line: int,
    *,
    type_: str,
    source_kind: str,
    prefix: str,
    strip_prefix: int = 0,
    rewrite_regex: str | None = None,
    replacement: str | None = None,
    target_service: str | None = None,
    service_root: str | None = None,
) -> dict[str, Any]:
    return {
        "kind": "gateway_route",
        "file_path": rel_path,
        "line": line,
        "summary_json": json.dumps(
            {
                "type": type_,
                "source_kind": source_kind,
                "prefix": prefix,
                "strip_prefix": strip_prefix,
                "rewrite_regex": rewrite_regex,
                "replacement": replacement,
                "target_service": target_service,
                "service_root": service_root,
            }
        ),
    }


def _yaml_get(doc: dict[str, Any], path: tuple[str, ...]) -> Any:
    cur: Any = doc
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def _raw_gateway_path(raw: str) -> str:
    """Normalize a Spring Cloud Gateway Path predicate while preserving ``/**`` globs."""
    cleaned = _unwrap_spring_env(raw).strip().strip("\"'")
    if not cleaned or cleaned == "/":
        return "/"
    return "/" + cleaned.lstrip("/")


def _find_gateway_route_line(lines: list[str], route_id: str, raw_path: str) -> int:
    """Best-effort 1-based line lookup for a Spring Cloud Gateway route in YAML."""
    if route_id:
        id_pat = re.compile(rf"\bid\s*:\s*['\"]?{re.escape(route_id)}['\"]?(?:\s|$)")
        for idx, line in enumerate(lines, start=1):
            if id_pat.search(line):
                return idx
    if raw_path:
        for idx, line in enumerate(lines, start=1):
            if raw_path in line:
                return idx
    return 1


def _extract_spring_gateway_and_context_paths(
    rel_path: str,
    basename: str,
    content: str,
    lines: list[str],
    *,
    entrypoints_out: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    lower = basename.lower()
    if not lower.startswith("application"):
        return artifacts
    service_root = _derive_service_root(rel_path)

    if lower.endswith((".yml", ".yaml")):
        try:
            docs = list(yaml.load_all(content, Loader=_ComposeLoader))
        except yaml.YAMLError:
            return artifacts
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            for key_path in _CONTEXT_PATH_KEYS:
                val = _yaml_get(doc, key_path)
                if isinstance(val, str):
                    resolved = _unwrap_spring_env(val)
                    if resolved and not resolved.startswith("${"):
                        artifacts.append(
                            _gateway_artifact(
                                rel_path,
                                1,
                                type_="context_path",
                                source_kind="spring_context_path",
                                prefix=_norm_prefix(resolved),
                                service_root=service_root,
                            )
                        )
                    break

            gw = _yaml_get(doc, ("spring", "cloud", "gateway"))
            if not isinstance(gw, dict):
                continue
            route_lists = [gw.get("routes"), _yaml_get(gw, ("mvc", "routes"))]
            for routes in route_lists:
                if not isinstance(routes, list):
                    continue
                for route in routes:
                    if not isinstance(route, dict):
                        continue
                    route_id = str(route.get("id") or "").strip()
                    target_service = (
                        _target_service_from_uri(str(route["uri"])) if route.get("uri") else None
                    )
                    paths: list[str] = []
                    raw_paths: list[str] = []
                    for pred in route.get("predicates") or []:
                        if isinstance(pred, str) and "=" in pred:
                            pname, parg = pred.split("=", 1)
                            if pname.strip().lower() == "path":
                                for p in parg.split(","):
                                    if p.strip():
                                        paths.append(_norm_prefix(p))
                                        raw_paths.append(_raw_gateway_path(p))
                        elif isinstance(pred, dict) and str(pred.get("name", "")).lower() == "path":
                            args = pred.get("args")
                            if isinstance(args, dict):
                                for k, v in args.items():
                                    if str(k).strip().lower() in (
                                        "matchtrailingslash",
                                        "matchoptionaltrailingseparator",
                                    ):
                                        continue
                                    raw_items: list[str] = []
                                    if isinstance(v, str):
                                        raw_items = [v]
                                    elif isinstance(v, list):
                                        raw_items = [item for item in v if isinstance(item, str)]
                                    for item in raw_items:
                                        for p in item.split(","):
                                            if p.strip():
                                                paths.append(_norm_prefix(p))
                                                raw_paths.append(_raw_gateway_path(p))
                    strip_prefix = 0
                    rewrite_regex: str | None = None
                    replacement: str | None = None
                    for flt in route.get("filters") or []:
                        if isinstance(flt, str) and "=" in flt:
                            fname, farg = flt.split("=", 1)
                            fl = fname.strip().lower()
                            if fl == "stripprefix" and farg.strip().isdigit():
                                strip_prefix = int(farg.strip())
                            elif fl == "rewritepath" and "," in farg:
                                rx, rep = farg.split(",", 1)
                                rewrite_regex, replacement = rx.strip(), rep.strip()
                        elif isinstance(flt, dict):
                            fl = str(flt.get("name", "")).lower()
                            args = flt.get("args") or {}
                            if fl == "stripprefix" and isinstance(args, dict):
                                for v in args.values():
                                    if str(v).strip().isdigit():
                                        strip_prefix = int(str(v).strip())
                            elif fl == "rewritepath" and isinstance(args, dict):
                                rx = str(args.get("regexp", "")).strip()
                                rep = str(args.get("replacement", "")).strip()
                                if rx and rep:
                                    rewrite_regex, replacement = rx, rep
                    if not paths and rewrite_regex:
                        paths = [_prefix_from_regex(rewrite_regex)]
                        raw_paths = list(paths)
                    for pfx in paths:
                        artifacts.append(
                            _gateway_artifact(
                                rel_path,
                                1,
                                type_="gateway_route",
                                source_kind="spring_gateway",
                                prefix=pfx,
                                strip_prefix=strip_prefix,
                                rewrite_regex=rewrite_regex,
                                replacement=replacement,
                                target_service=target_service,
                            )
                        )
                    if entrypoints_out is not None:
                        sym_suffix = route_id or target_service or ""
                        for raw_p in dict.fromkeys(raw_paths):
                            line_no = _find_gateway_route_line(lines, route_id, raw_p)
                            gw_fqname = f"spring.cloud.gateway.route:{sym_suffix or raw_p}"
                            entrypoints_out.append(
                                {
                                    "kind": "http",
                                    "name": route_id or raw_p,
                                    "method": "ANY",
                                    "route_or_trigger": raw_p,
                                    "file_path": rel_path,
                                    "line": line_no,
                                    "col": 0,
                                    "symbol_fqname": gw_fqname,
                                    "auth_symbols_json": "[]",
                                }
                            )
    elif lower.endswith(".properties"):
        flat_keys = {".".join(k) for k in _CONTEXT_PATH_KEYS}
        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "!")):
                continue
            sep = "=" if "=" in stripped else (":" if ":" in stripped else None)
            if not sep:
                continue
            key, val = stripped.split(sep, 1)
            if key.strip() in flat_keys:
                resolved = _unwrap_spring_env(val)
                if resolved and not resolved.startswith("${"):
                    artifacts.append(
                        _gateway_artifact(
                            rel_path,
                            idx,
                            type_="context_path",
                            source_kind="spring_context_path",
                            prefix=_norm_prefix(resolved),
                            service_root=service_root,
                        )
                    )
    return artifacts


def _extract_gateway_config_artifacts(
    rel_path: str,
    basename: str,
    content: str,
) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    lower = basename.lower()

    if lower.endswith((".conf", ".conf.template")):
        cleaned = re.sub(r"#[^\n]*", "", content)
        for m in _NGINX_LOC_RE.finditer(cleaned):
            loc_raw = m.group(2).strip()
            line_no = cleaned[: m.start()].count("\n") + 1
            block, _ = _extract_braced_block(cleaned, m.end())
            pm = _NGINX_PROXY_PASS_RE.search(block)
            if not pm:
                continue
            parsed = urlparse(pm.group(1))
            target_service = parsed.hostname.lower() if parsed.hostname else None
            if m.group(1) in ("~", "~*"):
                prefix = _prefix_from_regex(loc_raw)
            else:
                prefix = _norm_prefix(loc_raw.lstrip("^~="))
            rw = _NGINX_REWRITE_RE.search(block)
            rewrite_regex = rw.group(1) if rw else None
            replacement = rw.group(2) if rw else None
            strip_prefix = 0
            if not rewrite_regex and parsed.path:
                segs = [s for s in prefix.split("/") if s]
                strip_prefix = len(segs)
                if parsed.path.strip("/"):
                    replacement = _norm_prefix(parsed.path)
            artifacts.append(
                _gateway_artifact(
                    rel_path,
                    line_no,
                    type_="gateway_route",
                    source_kind="nginx",
                    prefix=prefix,
                    strip_prefix=strip_prefix,
                    rewrite_regex=rewrite_regex,
                    replacement=replacement,
                    target_service=target_service,
                )
            )
    elif lower.startswith("vite.config."):
        pm = re.search(r"\bproxy\s*:\s*\{", content)
        if pm:
            block, _ = _extract_braced_block(content, pm.end())
            entry_re = re.compile(r"""['"]([^'"]+)['"]\s*:\s*(?:\{|['"](https?://[^'"]+)['"])""")
            pos = 0
            while True:
                em = entry_re.search(block, pos)
                if not em:
                    break
                raw_key = em.group(1)
                prefix = (
                    _prefix_from_regex(raw_key)
                    if raw_key.startswith("^")
                    else _norm_prefix(raw_key)
                )
                line_no = content[: pm.end() + em.start()].count("\n") + 1
                direct = em.group(2)
                if direct is not None:
                    body = None
                    pos = em.end()
                else:
                    body, pos = _extract_braced_block(block, em.end())
                target_url = direct
                strip_prefix = 0
                if body is not None:
                    tm = re.search(r"""\btarget\s*:\s*['"](https?://[^'"]+)['"]""", body)
                    target_url = tm.group(1) if tm else None
                    if re.search(r"\brewrite\s*:", body):
                        strip_prefix = len([s for s in prefix.split("/") if s])
                target_service = _target_service_from_uri(target_url) if target_url else None
                artifacts.append(
                    _gateway_artifact(
                        rel_path,
                        line_no,
                        type_="gateway_route",
                        source_kind="vite",
                        prefix=prefix,
                        strip_prefix=strip_prefix,
                        target_service=target_service,
                    )
                )
    elif lower.startswith("next.config."):
        for rm in re.finditer(
            r"""\{[^{}]*\bsource\s*:\s*['"]([^'"]+)['"][^{}]*\bdestination\s*:\s*['"]([^'"]+)['"][^{}]*\}""",
            content,
        ):
            src, dst = rm.group(1), rm.group(2)
            line_no = content[: rm.start()].count("\n") + 1
            prefix = _norm_prefix(re.sub(r"/:[^/]+$", "", src))
            target_service = _target_service_from_uri(dst)
            segs = [s for s in prefix.split("/") if s]
            dst_path = urlparse(_unwrap_spring_env(dst)).path.rstrip("/")
            strip_prefix = 0
            replacement: str | None = None
            if re.search(r"/:[^/]+$", dst_path):
                strip_prefix = len(segs)
                dst_prefix = re.sub(r"/:[^/]+$", "", dst_path)
                if dst_prefix.strip("/"):
                    replacement = _norm_prefix(dst_prefix)
            artifacts.append(
                _gateway_artifact(
                    rel_path,
                    line_no,
                    type_="gateway_route",
                    source_kind="nextjs",
                    prefix=prefix,
                    strip_prefix=strip_prefix,
                    replacement=replacement,
                    target_service=target_service,
                )
            )
    return artifacts


class InfraScanner(LanguagePlugin):
    """Scanner for repository infrastructure artifacts per spec section 4.5."""

    @property
    def name(self) -> str:
        return "infra"

    @property
    def has_tier1_indexer(self) -> bool:
        return False

    def detect(
        self,
        repo: Path,
        chunk_files: int = DEFAULT_CHUNK_FILES,
        *,
        include_tests: bool = False,
    ) -> list[IndexUnit]:
        """Discover infrastructure files in target repository."""
        repo_path = repo.resolve()
        files = get_repo_files(repo_path, include_tests=include_tests)
        infra_files: list[Path] = []

        for rel in files:
            full_path = repo_path / rel
            if is_infra_file(rel, full_path=full_path):
                infra_files.append(full_path)

        if not infra_files:
            return []

        return [
            IndexUnit(
                unit_id="infra:root",
                name="infra",
                language="infra",
                root_dir=repo_path,
                files=sorted(infra_files),
            )
        ]

    def index_unit_tier1(
        self,
        unit: IndexUnit,
        limits: dict[str, Any],
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> IndexResult | FallbackSignal:
        """Pure-Python scanner; SCIP is unavailable for infra."""
        return FallbackSignal(
            reason="tool_unavailable",
            message="Tier 1 SCIP indexing unavailable for infrastructure artifacts",
        )

    def index_unit_tier2(
        self,
        unit: IndexUnit,
        symbol_context: dict[str, Any] | None = None,
        definitions: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
        *,
        include_tests: bool = False,
    ) -> IndexResult:
        """Extract infra artifacts from detected files."""
        del symbol_context, definitions
        repo_root = unit.root_dir
        file_records: list[dict[str, Any]] = []
        entrypoints: list[dict[str, Any]] = []
        infra_artifacts: list[dict[str, Any]] = []

        for full_path in unit.files:
            try:
                rel_path = full_path.relative_to(repo_root).as_posix()
            except ValueError:
                rel_path = str(full_path)

            try:
                raw_bytes = full_path.read_bytes()
            except OSError:
                continue

            content = raw_bytes.decode("utf-8", errors="replace")
            lines = content.splitlines()
            line_count = len(lines)
            sha256 = hashlib.sha256(raw_bytes).hexdigest()

            if not is_python_config_file(rel_path):
                file_records.append(
                    {
                        "path": rel_path,
                        "language": "infra",
                        "sha256": sha256,
                        "line_count": line_count,
                        "module": "infra",
                        "tier": IndexingTier.TIER2.value,
                        "fallback_reason": "tool_unavailable",
                        "ecosystem": None,
                    }
                )

            basename = os.path.basename(rel_path)

            # 1. Dockerfile
            if fnmatch.fnmatch(basename, "Dockerfile*") or fnmatch.fnmatch(
                basename, "*.dockerfile"
            ):
                for idx, line in enumerate(lines, start=1):
                    parts = line.strip().split(None, 1)
                    if not parts:
                        continue
                    instruction = parts[0].upper()
                    rest = parts[1].strip() if len(parts) > 1 else ""
                    if instruction == "FROM":
                        from_parts = rest.split()
                        while from_parts and from_parts[0].startswith("--"):
                            from_parts.pop(0)
                        image = from_parts[0] if from_parts else ""
                        stage = None
                        if len(from_parts) >= 3 and from_parts[1].upper() == "AS":
                            stage = from_parts[2]
                        infra_artifacts.append(
                            {
                                "kind": "docker",
                                "file_path": rel_path,
                                "line": idx,
                                "summary_json": json.dumps(
                                    {
                                        "type": "base_image",
                                        "directive": "FROM",
                                        "image": image,
                                        "stage": stage,
                                    }
                                ),
                            }
                        )
                    elif instruction == "EXPOSE":
                        ports = rest.split()
                        infra_artifacts.append(
                            {
                                "kind": "docker",
                                "file_path": rel_path,
                                "line": idx,
                                "summary_json": json.dumps(
                                    {"type": "expose", "directive": "EXPOSE", "ports": ports}
                                ),
                            }
                        )
                    elif instruction == "ENTRYPOINT":
                        infra_artifacts.append(
                            {
                                "kind": "docker",
                                "file_path": rel_path,
                                "line": idx,
                                "summary_json": json.dumps(
                                    {
                                        "type": "entrypoint",
                                        "directive": "ENTRYPOINT",
                                        "command": rest,
                                    }
                                ),
                            }
                        )
                    elif instruction == "CMD":
                        infra_artifacts.append(
                            {
                                "kind": "docker",
                                "file_path": rel_path,
                                "line": idx,
                                "summary_json": json.dumps(
                                    {"type": "cmd", "directive": "CMD", "command": rest}
                                ),
                            }
                        )

            # 2. Docker Compose
            elif "compose" in basename.lower() and (
                basename.endswith(".yml") or basename.endswith(".yaml")
            ):
                try:
                    data = yaml.load(content, Loader=_ComposeLoader)
                    if (
                        isinstance(data, dict)
                        and "services" in data
                        and isinstance(data["services"], dict)
                    ):
                        # Locate line of each service in file
                        service_lines: dict[str, int] = {}
                        root_node = yaml.compose(content)
                        if isinstance(root_node, yaml.MappingNode):
                            for key_node, value_node in root_node.value:
                                if (
                                    isinstance(key_node, yaml.ScalarNode)
                                    and key_node.value == "services"
                                    and isinstance(value_node, yaml.MappingNode)
                                ):
                                    for svc_key, _ in value_node.value:
                                        if isinstance(svc_key, yaml.ScalarNode):
                                            service_lines[str(svc_key.value)] = (
                                                svc_key.start_mark.line + 1
                                            )

                        for svc_name, svc_cfg in data["services"].items():
                            svc_line = service_lines.get(str(svc_name), 1)
                            cfg = svc_cfg if isinstance(svc_cfg, dict) else {}
                            infra_artifacts.append(
                                {
                                    "kind": "compose",
                                    "file_path": rel_path,
                                    "line": svc_line,
                                    "summary_json": json.dumps(
                                        {
                                            "type": "service",
                                            "service": svc_name,
                                            "project": data.get("name"),
                                            "container_name": cfg.get("container_name"),
                                            "image": cfg.get("image"),
                                            "ports": cfg.get("ports", []),
                                            "volumes": cfg.get("volumes", []),
                                            "build": _normalize_build(cfg.get("build")),
                                            "environment": _sanitize_compose_env(
                                                cfg.get("environment")
                                            ),
                                            "depends_on": _normalize_depends_on(
                                                cfg.get("depends_on")
                                            ),
                                        }
                                    ),
                                }
                            )
                except yaml.YAMLError:
                    pass

            # 2b. Kubernetes manifests
            elif rel_path.lower().endswith((".yml", ".yaml")) and is_k8s_manifest_content(content):
                try:
                    for doc in yaml.safe_load_all(content):
                        if not isinstance(doc, dict):
                            continue
                        doc_kind = str(doc.get("kind") or "")
                        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
                        svc_name = str(meta.get("name") or "")
                        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
                        if doc_kind in ("Deployment", "StatefulSet", "DaemonSet"):
                            tpl = (
                                spec.get("template")
                                if isinstance(spec.get("template"), dict)
                                else {}
                            )
                            pod_spec = tpl.get("spec") if isinstance(tpl.get("spec"), dict) else {}
                            containers = pod_spec.get("containers")
                            if isinstance(containers, list):
                                for c in containers:
                                    if not isinstance(c, dict):
                                        continue
                                    cname = str(svc_name or c.get("name") or "")
                                    if not cname:
                                        continue
                                    env_map: dict[str, str | None] = {}
                                    if isinstance(c.get("env"), list):
                                        for e in c["env"]:
                                            if isinstance(e, dict) and e.get("name"):
                                                ek = str(e["name"])
                                                ev = e.get("value")
                                                env_map[ek] = (
                                                    None
                                                    if _is_secret_key(ek)
                                                    else (None if ev is None else str(ev))
                                                )
                                    infra_artifacts.append(
                                        {
                                            "kind": "k8s",
                                            "file_path": rel_path,
                                            "line": 1,
                                            "summary_json": json.dumps(
                                                {
                                                    "type": "service",
                                                    "service": cname,
                                                    "image": c.get("image"),
                                                    "environment": env_map,
                                                    "k8s_kind": doc_kind,
                                                }
                                            ),
                                        }
                                    )
                        elif doc_kind == "Service" and svc_name:
                            infra_artifacts.append(
                                {
                                    "kind": "k8s",
                                    "file_path": rel_path,
                                    "line": 1,
                                    "summary_json": json.dumps(
                                        {
                                            "type": "service_port",
                                            "service": svc_name,
                                            "ports": spec.get("ports", []),
                                        }
                                    ),
                                }
                            )
                except yaml.YAMLError:
                    pass

            # 2c. Config scan (application*.{yml,yaml,properties}, .env.example, *.env.sample)
            elif is_config_binding_file(rel_path):
                gw_entrypoints = (
                    entrypoints if (include_tests or not is_test_path(rel_path)) else None
                )
                infra_artifacts.extend(
                    _extract_spring_gateway_and_context_paths(
                        rel_path, basename, content, lines, entrypoints_out=gw_entrypoints
                    )
                )

                def _append_binding(
                    key: str, raw_val: str, line_no: int, prof: str | None, fpath: str = rel_path
                ) -> None:
                    env_var = _extract_env_var(raw_val)
                    if _is_secret_key(key) or (env_var and _is_secret_key(env_var)):
                        infra_artifacts.append(
                            {
                                "kind": "config",
                                "file_path": fpath,
                                "line": line_no,
                                "summary_json": json.dumps(
                                    {
                                        "type": "config_binding",
                                        "key": key,
                                        "value": None,
                                        "url_host": None,
                                        "profile": prof,
                                    }
                                ),
                            }
                        )
                        return
                    norm_val, host = _extract_url_host(raw_val)
                    if (
                        host
                        or _URL_CONFIG_KEY_RE.search(key)
                        or (norm_val and _DS_LITERAL_URL_RE.match(norm_val))
                    ):
                        infra_artifacts.append(
                            {
                                "kind": "config",
                                "file_path": fpath,
                                "line": line_no,
                                "summary_json": json.dumps(
                                    {
                                        "type": "config_binding",
                                        "key": key,
                                        "value": norm_val,
                                        "url_host": host,
                                        "env_var": env_var,
                                        "profile": prof,
                                    }
                                ),
                            }
                        )

                if basename.lower().endswith((".yml", ".yaml")):
                    prof_match = re.match(r"^application-([^.]+)\.ya?ml$", basename, re.IGNORECASE)
                    file_profile = prof_match.group(1) if prof_match else None
                    for flat, doc_profile in _flatten_yaml_with_lines(content):
                        eff_profile = doc_profile or file_profile
                        for key, (val, line_no) in sorted(flat.items()):
                            _append_binding(key, val, line_no, eff_profile)
                else:
                    prof_match = re.match(
                        r"^application-([^.]+)\.properties$", basename, re.IGNORECASE
                    )
                    eff_profile = prof_match.group(1) if prof_match else None
                    is_properties = basename.lower().endswith(".properties")
                    for idx, raw_line in enumerate(lines, start=1):
                        stripped = raw_line.strip()
                        if not stripped or stripped.startswith(("#", "!")):
                            continue
                        if "=" in stripped:
                            key, val = stripped.split("=", 1)
                        elif is_properties and ":" in stripped:
                            key, val = stripped.split(":", 1)
                        else:
                            continue
                        key = key.strip()
                        if key.startswith("export "):
                            key = key[7:].strip()
                        if not key:
                            continue
                        _append_binding(key, val, idx, eff_profile)

            # 2d. Python settings*.py / config*.py datastore literals
            elif is_python_config_file(rel_path):
                infra_artifacts.extend(_extract_python_config_bindings(rel_path, content))

            # 3. Terraform
            elif rel_path.endswith((".tf", ".hcl")):
                for idx, line in enumerate(lines, start=1):
                    m = re.match(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"', line)
                    if m:
                        infra_artifacts.append(
                            {
                                "kind": "terraform",
                                "file_path": rel_path,
                                "line": idx,
                                "summary_json": json.dumps(
                                    {
                                        "type": "resource",
                                        "resource_type": m.group(1),
                                        "resource_name": m.group(2),
                                    }
                                ),
                            }
                        )

            # 4. SQL schema migration (Flyway/Rails/Liquibase-style)
            elif is_sql_migration_file(rel_path):
                if rel_path.lower().endswith(".sql"):
                    tables: list[tuple[int, str]] = []
                    extensions: list[tuple[int, str]] = []
                    for idx, line in enumerate(lines, start=1):
                        match = re.match(
                            r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:UNLOGGED\s+)?TABLE\s+"
                            r"(?:IF\s+NOT\s+EXISTS\s+)?([\w.\"`\[\]]+)",
                            line,
                            re.IGNORECASE,
                        )
                        if match:
                            tables.append((idx, match.group(1).strip('"`[]\\')))
                        ext_match = re.match(
                            r"^\s*CREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w.\"`\[\]-]+)",
                            line,
                            re.IGNORECASE,
                        )
                        if ext_match:
                            extensions.append((idx, ext_match.group(1).strip('"`[]\\;').lower()))
                    infra_artifacts.append(
                        {
                            "kind": "sql_migration",
                            "file_path": rel_path,
                            "line": 1,
                            "summary_json": json.dumps(
                                {
                                    "type": "schema_migration",
                                    "tables": [name for _, name in tables],
                                    "extensions": [name for _, name in extensions],
                                    "statement_count": _count_sql_statements(content),
                                }
                            ),
                        }
                    )
                    for idx, table in tables:
                        infra_artifacts.append(
                            {
                                "kind": "sql_migration",
                                "file_path": rel_path,
                                "line": idx,
                                "summary_json": json.dumps({"type": "table", "table": table}),
                            }
                        )
                    for idx, ext_name in extensions:
                        infra_artifacts.append(
                            {
                                "kind": "sql_migration",
                                "file_path": rel_path,
                                "line": idx,
                                "summary_json": json.dumps({"type": "extension", "name": ext_name}),
                            }
                        )
                else:
                    infra_artifacts.append(
                        {
                            "kind": "sql_migration",
                            "file_path": rel_path,
                            "line": 1,
                            "summary_json": json.dumps(
                                {
                                    "type": "migration_descriptor",
                                    "format": Path(rel_path).suffix.lower().lstrip("."),
                                }
                            ),
                        }
                    )

            # 5. Shell script
            elif rel_path.endswith(".sh") or (lines and lines[0].startswith("#!")):
                shebang = lines[0].strip() if (lines and lines[0].startswith("#!")) else "#!/bin/sh"
                infra_artifacts.append(
                    {
                        "kind": "shell",
                        "file_path": rel_path,
                        "line": 1,
                        "summary_json": json.dumps({"type": "shell_script", "shebang": shebang}),
                    }
                )

            # 6. CI Workflow
            elif fnmatch.fnmatch(rel_path, ".github/workflows/*.yml") or fnmatch.fnmatch(
                rel_path, ".github/workflows/*.yaml"
            ):
                try:
                    wf = yaml.safe_load(content)
                    wf_name = (
                        wf.get("name", Path(rel_path).stem)
                        if isinstance(wf, dict)
                        else Path(rel_path).stem
                    )
                except yaml.YAMLError:
                    wf_name = Path(rel_path).stem
                infra_artifacts.append(
                    {
                        "kind": "ci_workflow",
                        "file_path": rel_path,
                        "line": 1,
                        "summary_json": json.dumps({"type": "workflow", "name": wf_name}),
                    }
                )

            # 7. Gateway / reverse-proxy configs (nginx, Vite, Next.js)
            elif is_gateway_config_file(rel_path, full_path=full_path):
                infra_artifacts.extend(
                    _extract_gateway_config_artifacts(rel_path, basename, content)
                )

        return IndexResult(
            unit_id=unit.unit_id,
            tier=IndexingTier.TIER2,
            success=True,
            symbols_count=0,
            files_indexed=unit.files,
            unresolved_refs=[],
            fallback_reason="tool_unavailable",
            files=file_records,
            symbols=[],
            references=[],
            entrypoints=entrypoints,
            infra_artifacts=infra_artifacts,
        )
