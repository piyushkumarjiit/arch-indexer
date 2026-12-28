"""Config-to-sink wiring for @Value, 1-hop @ConfigurationProperties, and env vars."""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from arch_indexer.core.rule_engine import (
    RepoRuleConfig,
    SinkOverride,
    parse_sink_overrides,
)

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})
_URL_LITERAL_RE = re.compile(
    r"""https?://([A-Za-z0-9][A-Za-z0-9._-]*(?::\d{1,5})?)(?:/[^\s'"`]*)?"""
)
_SPRING_VALUE_RE = re.compile(r"""@Value\(\s*["']\$\{([^:}]+)(?::[^}]*)?\}["']\s*\)""")
_ENV_REF_RE = re.compile(
    r"""(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.(?:getenv|Getenv|LookupEnv)\s*\(\s*|process\.env\.)['"]?([A-Za-z_][A-Za-z0-9_]*)"""
)
_CFG_PROPS_PREFIX_RE = re.compile(
    r"""@ConfigurationProperties\(\s*(?:[^)]*?\b(?:prefix|value)\s*=\s*)?["']([^"']+)["']"""
)
_URL_KEY_HINT_RE = re.compile(
    r"(?:^|[._-])(urls?|uris?|hosts?|addr(?:ess)?|endpoints?)(?:$|[._-])", re.I
)
_URL_ENV_HINT_RE = re.compile(r"(?:_URL|_URI|_HOST|_ADDR|_ADDRESS|_ENDPOINT)$", re.I)
_SECRET_KEY_RE = re.compile(r"(?i)(password|secret|token|key)$")
_SPRING_MODIFIERS = frozenset(
    {"private", "protected", "public", "static", "final", "volatile", "transient", "val", "var"}
)
_ENV_STMT_KW = frozenset({"return", "if", "elif", "while", "for", "assert", "raise", "yield"})
_ENV_DECL_KW = frozenset(
    {"const", "let", "var", "export", "final", "private", "public", "protected", "static"}
)
_PY_SETTINGS_ATTR_RE = re.compile(
    r"^[ \t]+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^\s=\n][^=\n]*(?:=.*)?|=(?!=))"
)
_PY_PROP_DEF_RE = re.compile(r"^([ \t]*)def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*self\b")
_PY_SINGLETON_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_PY_FROM_IMPORT_RE = re.compile(r"^\s*from\s+\S+\s+import\s+(.+)")
_PY_AS_PAIR_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_GENERIC_PY_ATTR_NAMES = frozenset(
    {"url", "base_url", "host", "uri", "endpoint", "addr", "address"}
)
_NON_HOST_URL_HOSTS = frozenset(
    {
        "schemas.openid.net",
        "schemas.xmlsoap.org",
        "schemas.microsoft.com",
        "www.w3.org",
        "w3.org",
        "xmlns.com",
        "purl.org",
        "ns.adobe.com",
        "xmlns.jcp.org",
        "java.sun.com",
        "maven.apache.org",
    }
)
_LICENSE_HOSTS = frozenset(
    {
        "opensource.org",
        "spdx.org",
        "creativecommons.org",
        "choosealicense.com",
        "unlicense.org",
    }
)
_LICENSE_ORG_HOSTS = frozenset(
    {"www.gnu.org", "gnu.org", "www.apache.org", "apache.org", "www.mozilla.org", "mozilla.org"}
)
_DOC_HOSTS = frozenset(
    {
        "docs.rs",
        "pkg.go.dev",
        "readthedocs.io",
        "readthedocs.org",
        "developer.mozilla.org",
        "learn.microsoft.com",
        "docs.microsoft.com",
        "docs.oracle.com",
        "docs.python.org",
        "en.wikipedia.org",
        "wikipedia.org",
    }
)
_NON_HOST_IDENT_RE = re.compile(
    r"(?:^|_)(?:user_?agent|ua|referer|referrer|xmlns|xml_?ns|namespace|schema|claims?|"
    r"licen[cs]e|spdx|docs?_?url|documentation(?:_?url)?|help_?url|wiki_?url|homepage(?:_?url)?|"
    r"readme(?:_?url)?|manual_?url|guide_?url|issue_?url|bug_?url)(?:$|_)|"
    r"(?:UserAgent|Namespace|Schema|Claims?|Licen[cs]e|Docs?Url|DocumentationUrl|HelpUrl|"
    r"HomepageUrl)$",
    re.IGNORECASE,
)
_BASE_ADDRESS_IDENT_RE = re.compile(
    r"(?:^|_)(?:base_?(?:url|uri|addr(?:ess)?|path)|(?:api|server|service|client|endpoint)_?"
    r"(?:url|uri|host|addr(?:ess)?)|url|uri|endpoint|host|addr(?:ess)?)(?:$|_)|"
    r"(?:BaseUrl|BaseUri|BaseAddress|ApiUrl|ServerUrl|ServiceUrl|Endpoint)$",
    re.IGNORECASE,
)
_HEADER_CALL_NAMES = frozenset(
    {
        "header",
        "setheader",
        "addheader",
        "withheader",
        "defaultheader",
        "setdefaultheader",
        "setrequestproperty",
        "addrequestproperty",
        "addrequestheader",
        "withuseragent",
        "useragent",
    }
)
_USER_AGENT_PREFIXES = ("mozilla/", "dalvik/", "curl/")
_HEADER_KEY_NAMES = frozenset(
    {
        "user-agent",
        "referer",
        "referrer",
        "origin",
        "accept",
        "content-type",
        "authorization",
    }
)


def is_user_agent_url_literal(full_literal: str) -> bool:
    """Return True when ``full_literal`` is a User-Agent string containing a URL."""
    lit_l = full_literal.strip().strip("\"'`").lower().lstrip()
    return "(+http://" in lit_l or "(+https://" in lit_l or lit_l.startswith(_USER_AGENT_PREFIXES)


def is_non_host_url_literal(url: str, *, full_literal: str = "", ident: str = "") -> bool:
    """Return True when a URL string literal is a header, namespace, licence, or doc link."""
    if is_user_agent_url_literal(full_literal):
        return True
    if ident and _NON_HOST_IDENT_RE.search(ident):
        return True
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path_l = (parsed.path or "").lower()
    if host in _NON_HOST_URL_HOSTS:
        return True
    if "/ws/2005/05/identity/" in path_l or "/xmlschema" in path_l or "/xmlns/" in path_l:
        return True
    if host in _LICENSE_HOSTS or (host in _LICENSE_ORG_HOSTS and "/license" in path_l):
        return True
    return host in _DOC_HOSTS


def is_base_address_ident(ident: str) -> bool:
    """Return True when ``ident`` names a base-address or endpoint setting."""
    if not ident or _NON_HOST_IDENT_RE.search(ident):
        return False
    return bool(_BASE_ADDRESS_IDENT_RE.search(ident))


def is_header_setting_call(name_text: str, receiver_text: str = "", first_arg: str = "") -> bool:
    """Return True when a call sets an HTTP header rather than an outbound URL."""
    leaf = name_text.rsplit(".", 1)[-1].lower()
    if leaf in _HEADER_CALL_NAMES:
        return True
    if leaf in {"put", "set", "add"}:
        effective_receiver = receiver_text or (
            name_text.rsplit(".", 1)[0] if "." in name_text else ""
        )
        if "header" in effective_receiver.lower():
            return True
        arg_key = first_arg.strip().strip("\"'`").lower()
        if arg_key in _HEADER_KEY_NAMES or arg_key.startswith("x-"):
            return True
    return False


@dataclass(frozen=True)
class ConfigSinkBinding:
    """Resolved config property or env var binding for an HTTP sink."""

    config_key: str
    resolved_host: str | None
    sidecar_service: str | None
    evidence_file: str
    evidence_line: int


def _json_obj(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _extract_spring_ident(lines: Sequence[str], line_idx: int, match_end: int) -> str | None:
    for raw in [lines[line_idx - 1][match_end:]] + list(lines[line_idx : line_idx + 2]):
        stripped = re.sub(r"//.*$", "", raw)
        cleaned = re.sub(r"^(?:\s*@[A-Za-z_][\w.]*(?:\([^()]*\))?)+", "", stripped).strip()
        if not cleaned or cleaned.startswith("@"):
            continue
        m_end = re.search(r"[=;,){]", cleaned)
        if m_end and m_end.group(0) == "(":
            continue
        decl = (cleaned[: m_end.start()] if m_end else cleaned).split(":", 1)[0]
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", decl)
        return tokens[-1] if len(tokens) >= 2 and tokens[-1] not in _SPRING_MODIFIERS else None
    return None


def _extract_env_lhs_ident(line: str, env_start: int, file_path: str) -> str | None:
    m = re.search(r"(?<![=!<>]):?=(?![=>])", line[:env_start])
    if not m:
        return None
    lhs = line[: m.start()].strip()
    if m.group(0) == "=" and ":" in lhs:
        lhs = lhs.split(":", 1)[0].strip()
    if not lhs or any(ch in lhs for ch in "()[]{},;\"'`") or lhs.split()[0] in _ENV_STMT_KW:
        return None
    if "." in lhs:
        dm = re.fullmatch(r"(?:self|this)\.([A-Za-z_][A-Za-z0-9_]*)", lhs)
        return dm.group(1) if dm else None
    if file_path.endswith(".go"):
        lhs = re.sub(r"^(?:var|const)\s+", "", lhs)
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", lhs)
    tok = tokens[0] if (file_path.endswith(".go") and tokens) else (tokens[-1] if tokens else None)
    return tok if tok and tok not in _ENV_DECL_KW else None


def _extract_sink_overrides(overrides: Any) -> tuple[SinkOverride, ...]:
    if overrides is None:
        return ()
    if isinstance(overrides, RepoRuleConfig) or (
        hasattr(overrides, "sidecars") and hasattr(overrides, "external_sinks")
    ):
        return (*overrides.sidecars, *overrides.external_sinks)
    if isinstance(overrides, Mapping):
        sc = parse_sink_overrides(overrides.get("sidecars"), section="sidecars")
        es = parse_sink_overrides(overrides.get("external_sinks"), section="external_sinks")
        return (*sc, *es)
    raise ValueError("overrides must be a RepoRuleConfig or mapping")


def _pattern_matches(pattern: str, value: str, *, prefix_dot: bool = False) -> bool:
    p = pattern.lower()
    v = value.lower()
    if "*" in p or "?" in p or "[" in p:
        return fnmatch.fnmatchcase(v, p)
    if prefix_dot:
        return v == p or v.startswith(p + ".")
    return v == p


def _matches_any_pattern(
    patterns: Sequence[str], value: str | None, *, prefix_dot: bool = False
) -> bool:
    if not value:
        return False
    return any(_pattern_matches(pat, value, prefix_dot=prefix_dot) for pat in patterns)


def _match_sink_override(
    sink_overrides: Sequence[SinkOverride],
    sfq: str,
    cfile: str,
    matched: Sequence[ConfigSinkBinding],
    env_vars_by_key: Mapping[str, set[str]],
) -> tuple[SinkOverride | None, ConfigSinkBinding | None]:
    for ov in sink_overrides:
        if ov.symbols and _matches_any_pattern(ov.symbols, sfq, prefix_dot=True):
            return ov, None
        if ov.files and _matches_any_pattern(ov.files, cfile):
            return ov, None
        for b in matched:
            if ov.config_keys and _matches_any_pattern(ov.config_keys, b.config_key):
                return ov, b
            if ov.env_vars and (
                _matches_any_pattern(ov.env_vars, b.config_key)
                or any(
                    _matches_any_pattern(ov.env_vars, ev)
                    for ev in env_vars_by_key.get(b.config_key.lower(), ())
                )
            ):
                return ov, b
            if ov.hosts and _matches_any_pattern(ov.hosts, b.resolved_host):
                return ov, b
    return None, None


def _build_config_table(
    infra_rows: Sequence[Mapping[str, Any]],
    sidecars_by_host: Mapping[str, dict[str, Any]],
    override_keys: Sequence[str] = (),
) -> tuple[dict[str, list[dict[str, Any]]], Any, dict[str, set[str]]]:
    env_hosts: dict[str, list[tuple[str, str, int]]] = {}
    raw_by_key: dict[str, list[dict[str, Any]]] = {}
    env_vars_by_key: dict[str, set[str]] = {}

    for row in infra_rows:
        summary = _json_obj(row.get("summary_json"))
        if not isinstance(summary, dict):
            continue
        stype, fpath, line_no = (
            summary.get("type"),
            str(row.get("file_path") or ""),
            int(row.get("line") or 0),
        )
        if stype == "service" and isinstance(summary.get("environment"), dict):
            for ek, ev_val in summary["environment"].items():
                if not isinstance(ev_val, str) or not ev_val:
                    continue
                unwrapped = re.sub(r"\$\{[^:}]+:-?([^}]*)\}", r"\1", ev_val).strip()
                m = _URL_LITERAL_RE.search(unwrapped)
                if m and (parsed := urlparse(m.group(0))).hostname:
                    env_hosts.setdefault(str(ek).lower(), []).append(
                        (parsed.hostname.lower(), fpath, line_no)
                    )
                elif _URL_ENV_HINT_RE.search(str(ek)) and unwrapped.lower() in sidecars_by_host:
                    env_hosts.setdefault(str(ek).lower(), []).append(
                        (unwrapped.lower(), fpath, line_no)
                    )
        elif stype == "config_binding":
            key = str(summary.get("key") or "").strip()
            if not key:
                continue
            host, env_var = summary.get("url_host"), summary.get("env_var")
            host_s = str(host).lower() if isinstance(host, str) and host else None
            env_s = str(env_var) if isinstance(env_var, str) and env_var else None
            if env_s:
                env_vars_by_key.setdefault(key.lower(), set()).add(env_s)
            is_overridden = _matches_any_pattern(override_keys, key) or _matches_any_pattern(
                override_keys, env_s
            )
            if (
                not host_s
                and not env_s
                and not is_overridden
                and (
                    _SECRET_KEY_RE.search(key)
                    or not (_URL_KEY_HINT_RE.search(key) or _URL_ENV_HINT_RE.search(key))
                )
            ):
                continue
            raw_by_key.setdefault(key.lower(), []).append(
                {
                    "config_key": key,
                    "host": host_s,
                    "env_var": env_s,
                    "profile": summary.get("profile"),
                    "evidence_file": fpath,
                    "evidence_line": line_no,
                    "is_overridden": is_overridden,
                }
            )

    bindings_by_key: dict[str, list[dict[str, Any]]] = {}
    for k_l, entries in raw_by_key.items():
        resolved: list[dict[str, Any]] = []
        for e in entries:
            is_secret = bool(_SECRET_KEY_RE.search(e["config_key"]))
            if e["host"] or not is_secret or e.get("is_overridden"):
                resolved.append(
                    {
                        "config_key": e["config_key"],
                        "host": e["host"],
                        "profile": e["profile"],
                        "evidence_file": e["evidence_file"],
                        "evidence_line": e["evidence_line"],
                    }
                )
            if e["env_var"]:
                env_l = e["env_var"].lower()
                for eh_host, eh_file, eh_line in env_hosts.get(env_l, ()):
                    resolved.append(
                        {
                            "config_key": e["config_key"],
                            "host": eh_host,
                            "profile": e["profile"],
                            "evidence_file": eh_file,
                            "evidence_line": eh_line,
                        }
                    )
                for eh in raw_by_key.get(env_l, ()):
                    if eh["host"]:
                        resolved.append(
                            {
                                "config_key": e["config_key"],
                                "host": eh["host"],
                                "profile": e["profile"],
                                "evidence_file": eh["evidence_file"],
                                "evidence_line": eh["evidence_line"],
                            }
                        )
        if resolved:
            bindings_by_key[k_l] = resolved

    for env_l, entries in env_hosts.items():
        bucket = bindings_by_key.setdefault(env_l, [])
        for host, ev_file, ev_line in entries:
            bucket.append(
                {
                    "config_key": env_l.upper(),
                    "host": host,
                    "profile": None,
                    "evidence_file": ev_file,
                    "evidence_line": ev_line,
                }
            )

    def best_binding(key: str) -> ConfigSinkBinding | None:
        hits = bindings_by_key.get(key.lower())
        if not hits:
            return None
        chosen = min(
            hits,
            key=lambda h: (
                0 if (h["host"] and h["host"] in sidecars_by_host) else 1,
                0 if (h["profile"] is None and h["host"] and h["host"] not in _LOCAL_HOSTS) else 1,
                0 if (h["host"] and h["host"] not in _LOCAL_HOSTS) else 1,
                0 if h["host"] else 1,
                h["evidence_file"],
                h["evidence_line"],
                h["host"] or "",
            ),
        )
        host = chosen["host"]
        sc = sidecars_by_host.get(host) if host else None
        return ConfigSinkBinding(
            chosen["config_key"],
            host,
            sc["name"] if sc else None,
            chosen["evidence_file"],
            chosen["evidence_line"],
        )

    return bindings_by_key, best_binding, env_vars_by_key


def _top_classes(symbols: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    cls = [
        s
        for s in symbols
        if s.get("kind") in ("class", "record") and s.get("start_line") and s.get("end_line")
    ]
    return [
        c
        for c in cls
        if not any(
            o is not c
            and o["start_line"] <= c["start_line"] <= c["end_line"] <= o["end_line"]
            and (o["start_line"], o["end_line"]) != (c["start_line"], c["end_line"])
            for o in cls
        )
    ]


def _enclosing_class(
    symbols: Sequence[Mapping[str, Any]], sym: Mapping[str, Any] | None, line_no: int
) -> Mapping[str, Any] | None:
    s_start = sym.get("start_line") if sym else line_no
    s_end = sym.get("end_line") if sym else line_no
    for c in _top_classes(symbols):
        if (s_start and s_end and c["start_line"] <= s_start <= s_end <= c["end_line"]) or (
            c["start_line"] <= line_no <= c["end_line"]
        ):
            return c
    return None


def _is_single_client_file(symbols: Sequence[Mapping[str, Any]]) -> bool:
    callables = [s for s in symbols if s.get("kind") in ("function", "method")]
    top = _top_classes(symbols)
    c0 = top[0] if len(top) == 1 else None
    return len(callables) <= 1 or (
        c0 is not None
        and all(
            s.get("start_line")
            and s.get("end_line")
            and c0["start_line"] <= s["start_line"] <= s["end_line"] <= c0["end_line"]
            for s in callables
        )
    )


def _prop_ident_tokens(segment: str) -> set[str]:
    if not segment:
        return set()
    camel = re.sub(r"[-_]([a-z0-9])", lambda m: m.group(1).upper(), segment)
    tokens = {segment, camel}
    if camel:
        tokens.add(f"get{camel[0].upper()}{camel[1:]}")
    return tokens


def _discover_config_beans(
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    file_lines_by_path: Mapping[str, list[str]],
    bindings_by_key: Mapping[str, list[dict[str, Any]]],
    best_binding: Any,
) -> tuple[dict[str, list[ConfigSinkBinding]], dict[str, list[str]], dict[str, str]]:
    bean_bindings: dict[str, list[ConfigSinkBinding]] = {}
    bean_name_to_fqnames: dict[str, list[str]] = {}
    bean_prefixes: dict[str, str] = {}

    for fpath, syms in symbols_by_file.items():
        lines = file_lines_by_path.get(fpath)
        classes = [s for s in syms if s.get("kind") in ("class", "record")]
        if not lines or not classes:
            continue
        for idx, line in enumerate(lines, start=1):
            pm = _CFG_PROPS_PREFIX_RE.search(line)
            if not pm:
                continue
            cls_sym = next(
                (
                    c
                    for c in classes
                    if c.get("start_line")
                    and c.get("end_line")
                    and c["start_line"] <= idx <= c["end_line"]
                ),
                None,
            )
            if cls_sym is None:
                following = [
                    c for c in classes if c.get("start_line") and int(c["start_line"]) >= idx
                ]
                cls_sym = (
                    min(following, key=lambda c: int(c["start_line"]))
                    if following
                    else (classes[0] if len(classes) == 1 else None)
                )
            if cls_sym is None:
                continue
            cls_text = "\n".join(
                lines[
                    max(0, int(cls_sym.get("start_line") or 1) - 1) : int(
                        cls_sym.get("end_line") or len(lines)
                    )
                ]
            )
            prefix_l = pm.group(1).lower().rstrip(".") + "."
            matched: list[ConfigSinkBinding] = []
            for ckey in sorted(bindings_by_key):
                if not ckey.startswith(prefix_l):
                    continue
                if (b := best_binding(ckey)) is None:
                    continue
                head = b.config_key[len(prefix_l) :].split(".")[0]
                if any(
                    re.search(rf"\b{re.escape(t)}\b", cls_text) for t in _prop_ident_tokens(head)
                ):
                    matched.append(b)
            if matched:
                fq = str(cls_sym["fqname"])
                bean_bindings[fq] = matched
                bean_prefixes[fq] = prefix_l
                bean_name_to_fqnames.setdefault(
                    str(cls_sym.get("name") or fq.rsplit(".", 1)[-1]), []
                ).append(fq)

    return bean_bindings, bean_name_to_fqnames, bean_prefixes


def _is_bean_factory_method(sym: Mapping[str, Any], lines: Sequence[str]) -> bool:
    decs = _json_obj(sym.get("decorators_json"))
    if isinstance(decs, list) and any(re.search(r"(?:^|[.@])Bean\b", str(d)) for d in decs):
        return True
    s_line = int(sym.get("start_line") or 0)
    if s_line <= 0:
        return False
    window = lines[max(0, s_line - 4) : s_line]
    return any(re.search(r"@Bean\b", ln) for ln in window)


def _resolve_java_target_fq(
    cls_ref: str,
    pkg: str,
    imported_fq_by_name: Mapping[str, str],
    star_pkgs: Sequence[str],
    class_fqs: set[str],
    class_by_name: Mapping[str, list[str]],
) -> str | None:
    if "." in cls_ref and cls_ref in class_fqs:
        return cls_ref
    simple = cls_ref.rsplit(".", 1)[-1]
    if simple in imported_fq_by_name and imported_fq_by_name[simple] in class_fqs:
        return imported_fq_by_name[simple]
    if pkg and f"{pkg}.{simple}" in class_fqs:
        return f"{pkg}.{simple}"
    for spkg in star_pkgs:
        if f"{spkg}.{simple}" in class_fqs:
            return f"{spkg}.{simple}"
    candidates = class_by_name.get(simple, ())
    return candidates[0] if len(candidates) == 1 else None


def _discover_bean_factory_bindings(
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    file_lines_by_path: Mapping[str, Sequence[str]],
    bean_bindings: Mapping[str, list[ConfigSinkBinding]],
    best_binding: Any,
    override_keys: Sequence[str],
) -> dict[str, list[ConfigSinkBinding]]:
    """Propagate @Value / @ConfigurationProperties from @Bean factories to returned classes."""
    class_fqs: set[str] = set()
    class_by_name: dict[str, list[str]] = {}
    for syms in symbols_by_file.values():
        for s in syms:
            if s.get("kind") in ("class", "record") and s.get("fqname"):
                fq = str(s["fqname"])
                class_fqs.add(fq)
                class_by_name.setdefault(str(s.get("name") or fq.rsplit(".", 1)[-1]), []).append(fq)

    bean_by_name: dict[str, list[str]] = {}
    for fq in bean_bindings:
        bean_by_name.setdefault(fq.rsplit(".", 1)[-1], []).append(fq)

    factory_bindings: dict[str, list[ConfigSinkBinding]] = {}
    for fpath, syms in symbols_by_file.items():
        if not fpath.endswith((".java", ".kt")):
            continue
        lines = file_lines_by_path.get(fpath)
        if not lines:
            continue

        pkg = ""
        imported_fq: dict[str, str] = {}
        star_pkgs: list[str] = []
        for ln in lines:
            if not pkg and (pm := re.match(r"^\s*package\s+([A-Za-z_][\w.]*)\s*;?", ln)):
                pkg = pm.group(1)
            elif im := re.match(
                r"^\s*import\s+(?:static\s+)?([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\.\*)?)\s*(?:;|\s*$)",
                ln,
            ):
                imp = im.group(1)
                if imp.endswith(".*"):
                    star_pkgs.append(imp[:-2])
                else:
                    imported_fq[imp.rsplit(".", 1)[-1]] = imp

        full_text = "\n".join(lines)
        for sym in syms:
            if sym.get("kind") not in ("method", "function"):
                continue
            s_line, e_line = int(sym.get("start_line") or 0), int(sym.get("end_line") or 0)
            if not (s_line and e_line) or not _is_bean_factory_method(sym, lines):
                continue

            span_lines = lines[max(0, s_line - 1) : e_line]
            span_text = "\n".join(span_lines)
            matched: list[ConfigSinkBinding] = []

            for offset, ln in enumerate(span_lines):
                abs_line = max(1, s_line) + offset
                for vm in _SPRING_VALUE_RE.finditer(ln):
                    prop_key = vm.group(1).strip()
                    b = best_binding(prop_key)
                    if b is None and (
                        (_URL_KEY_HINT_RE.search(prop_key) and not _SECRET_KEY_RE.search(prop_key))
                        or _matches_any_pattern(override_keys, prop_key)
                    ):
                        b = ConfigSinkBinding(prop_key, None, None, fpath, abs_line)
                    if b is not None:
                        matched.append(b)

            for bname, fqnames in bean_by_name.items():
                if not re.search(rf"\b{re.escape(bname)}\b", span_text):
                    continue
                for fq in fqnames:
                    if (
                        len(fqnames) == 1
                        or imported_fq.get(bname) == fq
                        or (pkg and f"{pkg}.{bname}" == fq)
                        or any(f"{spkg}.{bname}" == fq for spkg in star_pkgs)
                        or fq in full_text
                    ):
                        matched.extend(bean_bindings[fq])

            if not matched:
                continue
            for nm in re.finditer(
                r"\breturn\s+new\s+([A-Za-z_][A-Za-z0-9_.]*)\s*(?:<[^>]*>)?\s*\(", span_text
            ):
                target_fq = _resolve_java_target_fq(
                    nm.group(1), pkg, imported_fq, star_pkgs, class_fqs, class_by_name
                )
                if target_fq:
                    factory_bindings.setdefault(target_fq, []).extend(matched)

    return factory_bindings


@dataclass(frozen=True)
class _PythonSettingsIndex:
    singleton_bindings: dict[str, dict[str, ConfigSinkBinding]]
    file_singleton_aliases: dict[str, dict[str, dict[str, ConfigSinkBinding]]]
    direct_ref_re: re.Pattern[str] | None
    attr_aliases: dict[str, ConfigSinkBinding]
    class_attr_aliases: dict[str, dict[str, ConfigSinkBinding]]
    file_var_aliases: dict[str, dict[str, ConfigSinkBinding]]


def _iter_class_attr_lines(cls_lines: Sequence[str]) -> list[str]:
    if not cls_lines:
        return []
    class_indent = len(cls_lines[0]) - len(cls_lines[0].lstrip(" \t"))
    indents = [
        len(ln) - len(ln.lstrip(" \t"))
        for ln in cls_lines[1:]
        if ln.strip()
        and not ln.lstrip().startswith("#")
        and (len(ln) - len(ln.lstrip(" \t"))) > class_indent
    ]
    if not indents:
        return []
    body_indent = min(indents)
    return [
        ln
        for ln in cls_lines[1:]
        if ln.strip()
        and not ln.lstrip().startswith("#")
        and (len(ln) - len(ln.lstrip(" \t"))) == body_indent
    ]


def _is_python_settings_class(
    cls_name: str, header: str, cls_lines: Sequence[str], cls_text: str
) -> bool:
    if re.search(r"\bBaseSettings\b", header):
        return True
    if not cls_name.endswith("Settings"):
        return False
    if "Field(" in cls_text:
        return True
    return any(
        (m := _PY_SETTINGS_ATTR_RE.match(ln)) is not None and _URL_ENV_HINT_RE.search(m.group(1))
        for ln in _iter_class_attr_lines(cls_lines)
    )


def _discover_python_settings_bindings(
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    file_lines_by_path: Mapping[str, list[str]],
    best_binding: Any,
) -> _PythonSettingsIndex:
    """Discover Python BaseSettings URL/host attributes, @property getters, and aliases."""
    class_bindings_by_loc: dict[tuple[str, str], dict[str, ConfigSinkBinding]] = {}
    class_bindings_by_name: dict[str, list[dict[str, ConfigSinkBinding]]] = {}

    for fpath, syms in symbols_by_file.items():
        if not fpath.endswith(".py"):
            continue
        lines = file_lines_by_path.get(fpath)
        if not lines:
            continue
        for cls_sym in syms:
            if cls_sym.get("kind") != "class":
                continue
            s_line = int(cls_sym.get("start_line") or 0)
            e_line = int(cls_sym.get("end_line") or 0)
            if not (s_line and e_line):
                continue
            cls_name = str(cls_sym.get("name") or "")
            header = "\n".join(lines[max(0, s_line - 1) : min(e_line, s_line + 3)])
            cls_lines = lines[max(0, s_line - 1) : e_line]
            cls_text = "\n".join(cls_lines)
            if not _is_python_settings_class(cls_name, header, cls_lines, cls_text):
                continue
            cls_bindings: dict[str, ConfigSinkBinding] = {}
            for ln in _iter_class_attr_lines(cls_lines):
                if (am := _PY_SETTINGS_ATTR_RE.match(ln)) and _URL_ENV_HINT_RE.search(am.group(1)):
                    attr = am.group(1)
                    if (b := best_binding(attr)) is not None:
                        cls_bindings[attr] = b
            for i, ln in enumerate(cls_lines):
                if ln.strip() != "@property":
                    continue
                j = i + 1
                while j < len(cls_lines) and (
                    not cls_lines[j].strip() or cls_lines[j].lstrip().startswith("#")
                ):
                    j += 1
                if j >= len(cls_lines) or not (pm := _PY_PROP_DEF_RE.match(cls_lines[j])):
                    continue
                def_indent = len(pm.group(1))
                prop_name, prop_line = pm.group(2), s_line + j
                body_lines: list[str] = []
                for k in range(j + 1, len(cls_lines)):
                    raw_ln = cls_lines[k]
                    if raw_ln.strip() and (len(raw_ln) - len(raw_ln.lstrip(" \t"))) <= def_indent:
                        break
                    body_lines.append(raw_ln)
                body = "\n".join(body_lines)
                for ref_attr in re.findall(r"\bself\.([A-Za-z_][A-Za-z0-9_]*)\b", body):
                    if (b := cls_bindings.get(ref_attr)) is not None:
                        cls_bindings[prop_name] = ConfigSinkBinding(
                            prop_name, b.resolved_host, b.sidecar_service, fpath, prop_line
                        )
                        break
            class_bindings_by_loc[(fpath, cls_name)] = cls_bindings
            class_bindings_by_name.setdefault(cls_name, []).append(cls_bindings)

    if not any(class_bindings_by_loc.values()):
        return _PythonSettingsIndex({}, {}, None, {}, {}, {})

    def _binding_sig(
        cb: dict[str, ConfigSinkBinding],
    ) -> frozenset[tuple[str, str | None, str | None, str]]:
        return frozenset(
            (p, b.resolved_host, b.sidecar_service, b.config_key) for p, b in cb.items()
        )

    all_singleton_names: set[str] = set()
    singleton_candidates: dict[str, list[dict[str, ConfigSinkBinding]]] = {}
    file_singleton_aliases: dict[str, dict[str, dict[str, ConfigSinkBinding]]] = {}
    non_settings_assignments: list[tuple[str, str]] = []

    for fpath, lines in file_lines_by_path.items():
        if not fpath.endswith(".py"):
            continue
        for ln in lines:
            if not (sm := _PY_SINGLETON_RE.match(ln)):
                continue
            sing_name, cls_name = sm.group(1), sm.group(2)
            all_singleton_names.add(sing_name)
            cb = class_bindings_by_loc.get((fpath, cls_name))
            if cb is None:
                cands = class_bindings_by_name.get(cls_name, [])
                if len({_binding_sig(c) for c in cands}) == 1:
                    cb = cands[0]
            if cb is not None or cls_name in class_bindings_by_name:
                eff_cb = cb if cb is not None else {}
                singleton_candidates.setdefault(sing_name, []).append(eff_cb)
                file_singleton_aliases.setdefault(fpath, {})[sing_name] = eff_cb
            else:
                non_settings_assignments.append((fpath, sing_name))

    singleton_bindings: dict[str, dict[str, ConfigSinkBinding]] = {
        sing_name: cbs[0]
        for sing_name, cbs in singleton_candidates.items()
        if len({_binding_sig(cb) for cb in cbs}) == 1 and cbs[0]
    }

    if (
        not singleton_bindings
        and not any(sb for fa in file_singleton_aliases.values() for sb in fa.values())
        and "settings" not in all_singleton_names
    ):
        prop_candidates: dict[str, list[ConfigSinkBinding]] = {}
        for cb in class_bindings_by_loc.values():
            for prop_name, b in cb.items():
                prop_candidates.setdefault(prop_name, []).append(b)
        unambiguous = {
            prop_name: bindings[0]
            for prop_name, bindings in prop_candidates.items()
            if len({(b.resolved_host, b.sidecar_service, b.config_key) for b in bindings}) == 1
        }
        if unambiguous:
            singleton_bindings["settings"] = unambiguous

    for fpath, sing_name in non_settings_assignments:
        if sing_name in singleton_bindings:
            file_singleton_aliases.setdefault(fpath, {}).setdefault(sing_name, {})

    for fpath, lines in file_lines_by_path.items():
        if not fpath.endswith(".py"):
            continue
        for ln in lines:
            if im := _PY_FROM_IMPORT_RE.match(ln):
                for am in _PY_AS_PAIR_RE.finditer(im.group(1)):
                    orig, alias = am.group(1), am.group(2)
                    if (sb := singleton_bindings.get(orig)) is not None:
                        file_singleton_aliases.setdefault(fpath, {})[alias] = sb
                    elif alias in singleton_bindings:
                        file_singleton_aliases.setdefault(fpath, {})[alias] = {}

    all_sing_names = set(singleton_bindings) | {
        alias for fa in file_singleton_aliases.values() for alias, sb in fa.items() if sb
    }
    all_props = {p for sb in singleton_bindings.values() for p in sb} | {
        p for fa in file_singleton_aliases.values() for sb in fa.values() for p in sb
    }
    if not all_sing_names or not all_props:
        return _PythonSettingsIndex({}, {}, None, {}, {}, {})

    sing_pat = "|".join(re.escape(s) for s in sorted(all_sing_names))
    prop_pat = "|".join(re.escape(p) for p in sorted(all_props))
    direct_ref_re = re.compile(rf"\b({sing_pat})\.({prop_pat})\b")
    attr_candidates: dict[str, list[ConfigSinkBinding]] = {}
    class_attr_aliases: dict[str, dict[str, ConfigSinkBinding]] = {}
    file_var_aliases: dict[str, dict[str, ConfigSinkBinding]] = {}

    for fpath, lines in file_lines_by_path.items():
        if not fpath.endswith(".py"):
            continue
        syms = symbols_by_file.get(fpath, ())
        local_aliases = file_singleton_aliases.get(fpath, {})
        for idx, ln in enumerate(lines, start=1):
            if not (dm := direct_ref_re.search(ln)):
                continue
            sing_name, prop_name = dm.group(1), dm.group(2)
            sb = (
                local_aliases.get(sing_name)
                if sing_name in local_aliases
                else singleton_bindings.get(sing_name)
            )
            prop_b = sb.get(prop_name) if sb is not None else None
            if prop_b is None:
                continue
            if am := re.match(r"^\s*self\.([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=", ln):
                attr = am.group(1)
                attr_candidates.setdefault(attr, []).append(prop_b)
                if (cls_sym := _enclosing_class(syms, None, idx)) is not None and (
                    cls_fq := str(cls_sym.get("fqname") or "")
                ):
                    class_attr_aliases.setdefault(cls_fq, {}).setdefault(attr, prop_b)
            elif vm := re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=", ln):
                file_var_aliases.setdefault(fpath, {}).setdefault(vm.group(1), prop_b)

    attr_aliases: dict[str, ConfigSinkBinding] = {}
    for attr, bindings in attr_candidates.items():
        if attr.lower() in _GENERIC_PY_ATTR_NAMES:
            continue
        distinct = {(b.resolved_host, b.sidecar_service, b.config_key) for b in bindings}
        if len(distinct) == 1:
            attr_aliases[attr] = bindings[0]

    return _PythonSettingsIndex(
        singleton_bindings,
        file_singleton_aliases,
        direct_ref_re,
        attr_aliases,
        class_attr_aliases,
        file_var_aliases,
    )


def _match_python_settings_in_text(
    text: str,
    cfile: str,
    py_settings: _PythonSettingsIndex,
    enclosing_cls_fq: str | None = None,
) -> list[ConfigSinkBinding]:
    if not text or (not py_settings.singleton_bindings and not py_settings.file_singleton_aliases):
        return []
    hits: list[ConfigSinkBinding] = []
    if py_settings.direct_ref_re is not None:
        local_aliases = py_settings.file_singleton_aliases.get(cfile, {})
        for sing_name, prop_name in py_settings.direct_ref_re.findall(text):
            sb = (
                local_aliases.get(sing_name)
                if sing_name in local_aliases
                else py_settings.singleton_bindings.get(sing_name)
            )
            if sb is not None and (b := sb.get(prop_name)) is not None:
                hits.append(b)
    if enclosing_cls_fq:
        for alias, b in py_settings.class_attr_aliases.get(enclosing_cls_fq, {}).items():
            if re.search(rf"\bself\.{re.escape(alias)}\b", text):
                hits.append(b)
    for alias, b in py_settings.attr_aliases.items():
        if re.search(rf"(?<!\bself)\.\b{re.escape(alias)}\b", text):
            hits.append(b)
    for var_name, b in py_settings.file_var_aliases.get(cfile, {}).items():
        if re.search(rf"\b{re.escape(var_name)}\b", text):
            hits.append(b)
    return hits


def _match_python_settings_bindings(
    cfile: str,
    sym: Mapping[str, Any] | None,
    enclosing_cls: Mapping[str, Any] | None,
    method_body: str,
    lines: Sequence[str],
    syms: Sequence[Mapping[str, Any]],
    facts_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    py_settings: _PythonSettingsIndex,
) -> list[ConfigSinkBinding]:
    if not cfile.endswith(".py") or (
        not py_settings.singleton_bindings and not py_settings.file_singleton_aliases
    ):
        return []
    enclosing_cls_fq = str(enclosing_cls.get("fqname") or "") if enclosing_cls else None
    direct = _match_python_settings_in_text(method_body, cfile, py_settings, enclosing_cls_fq)
    if direct:
        return direct
    if sym is None or not sym.get("name"):
        return []
    callee_name = str(sym["name"])
    callables = [
        s
        for s in syms
        if s.get("kind") in ("function", "method") and s.get("start_line") and s.get("end_line")
    ]
    is_method = sym.get("kind") == "method" and bool(enclosing_cls_fq)
    expected_calls = {f"self.{callee_name}", f"cls.{callee_name}"} if is_method else {callee_name}
    for fact in facts_by_file.get(cfile, ()):
        if fact.get("kind") != "call" or fact.get("name_text") not in expected_calls:
            continue
        fline = int(fact.get("line") or 0)
        caller_sym = next(
            (c for c in callables if int(c["start_line"]) <= fline <= int(c["end_line"])),
            None,
        )
        if caller_sym is None or caller_sym is sym:
            continue
        caller_cls = _enclosing_class(syms, caller_sym, fline)
        caller_cls_fq = str(caller_cls.get("fqname") or "") if caller_cls else None
        if is_method and caller_cls_fq != enclosing_cls_fq:
            continue
        caller_body = "\n".join(
            lines[max(0, int(caller_sym["start_line"]) - 1) : int(caller_sym["end_line"])]
        )
        caller_hits = _match_python_settings_in_text(caller_body, cfile, py_settings, caller_cls_fq)
        if caller_hits:
            return caller_hits
    return []


def _referenced_beans(
    cand_file: str,
    enclosing_cls: Mapping[str, Any] | None,
    file_lines: Sequence[str],
    bean_bindings: Mapping[str, list[ConfigSinkBinding]],
    bean_name_to_fqnames: Mapping[str, list[str]],
    refs_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    facts_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def _add(fq: str) -> None:
        if fq in bean_bindings and fq not in seen:
            seen.add(fq)
            found.append(fq)

    c_start = int(enclosing_cls["start_line"]) if enclosing_cls else 1
    c_end = int(enclosing_cls["end_line"]) if enclosing_cls else max(len(file_lines), 1)
    for row in refs_by_file.get(cand_file, ()):
        rline = int(row.get("line") or 0)
        if enclosing_cls and rline and not (c_start <= rline <= c_end):
            continue
        sfq = str(row.get("symbol_fqname") or "")
        _add(sfq if sfq in bean_bindings else sfq.rsplit(".", 1)[0])
    for fact in facts_by_file.get(cand_file, ()):
        _add(str(fact.get("name_text") or ""))
    if file_lines:
        scope_text = "\n".join(file_lines[max(0, c_start - 1) : c_end])
        full_text = "\n".join(file_lines)
        for bname, fqnames in bean_name_to_fqnames.items():
            if not re.search(rf"\b{re.escape(bname)}\b", scope_text):
                continue
            for fq in fqnames:
                if len(fqnames) == 1 or fq in full_text:
                    _add(fq)
    return found


def resolve_config_wired_sinks(
    boundary_candidates: list[dict[str, Any]],
    symbols_by_file: Mapping[str, Sequence[Mapping[str, Any]]],
    infra_rows: Sequence[Mapping[str, Any]],
    *,
    repo: Path | None,
    sidecars_by_host: Mapping[str, dict[str, Any]],
    references: Sequence[Mapping[str, Any]] = (),
    facts: Sequence[Mapping[str, Any]] = (),
    overrides: RepoRuleConfig | Mapping[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Retarget ``ext:http`` candidates via overrides, @Value, @ConfigurationProperties, & env."""
    sink_overrides = _extract_sink_overrides(overrides)
    override_keys = tuple(k for ov in sink_overrides for k in (*ov.config_keys, *ov.env_vars))
    bindings_by_key, best_binding, env_vars_by_key = _build_config_table(
        infra_rows,
        sidecars_by_host,
        override_keys=override_keys,
    )

    file_lines_by_path: dict[str, list[str]] = {}
    if repo is not None:
        for rel in set(symbols_by_file) | {str(c.get("file") or "") for c in boundary_candidates}:
            if rel and (full := repo / rel).is_file():
                try:
                    file_lines_by_path[rel] = full.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines()
                except OSError:
                    continue

    bean_bindings, bean_name_to_fqnames, bean_prefixes = _discover_config_beans(
        symbols_by_file, file_lines_by_path, bindings_by_key, best_binding
    )
    factory_bindings = _discover_bean_factory_bindings(
        symbols_by_file, file_lines_by_path, bean_bindings, best_binding, override_keys
    )
    py_settings = _discover_python_settings_bindings(
        symbols_by_file, file_lines_by_path, best_binding
    )
    refs_by_file: dict[str, list[Mapping[str, Any]]] = {}
    for row in references:
        if fp := str(row.get("file_path") or ""):
            refs_by_file.setdefault(fp, []).append(row)
    facts_by_file: dict[str, list[Mapping[str, Any]]] = {}
    for fact in facts:
        if fp := str(fact.get("file_path") or ""):
            facts_by_file.setdefault(fp, []).append(fact)
    sym_by_fq = {
        str(s["fqname"]): s for syms in symbols_by_file.values() for s in syms if s.get("fqname")
    }

    remaining: list[dict[str, Any]] = []
    sidecar_edges: list[dict[str, Any]] = []
    new_boundaries: dict[str, dict[str, Any]] = {}

    for cand in boundary_candidates:
        target = str(cand.get("target") or "")
        is_ext_host = target.startswith("ext:host:")
        if (target != "ext:http" and not is_ext_host) or (is_ext_host and not sink_overrides):
            remaining.append(cand)
            continue
        cand_host = target[len("ext:host:") :].lower() if is_ext_host else None
        cfile, cline, sfq = (
            str(cand.get("file") or ""),
            int(cand.get("line") or 0),
            str(cand.get("source_fqname") or ""),
        )
        lines, syms, sym = (
            file_lines_by_path.get(cfile, []),
            symbols_by_file.get(cfile, ()),
            sym_by_fq.get(sfq),
        )
        top_classes = _top_classes(syms)
        enclosing_cls = _enclosing_class(syms, sym, cline)
        single_client = _is_single_client_file(syms)
        s_start = int(sym["start_line"]) if sym and sym.get("start_line") else 0
        s_end = int(sym["end_line"]) if sym and sym.get("end_line") else 0
        method_body = (
            "\n".join(lines[max(0, s_start - 1) : s_end]) if s_start and s_end and lines else ""
        )
        method_tokens = set(re.findall(r"\w+", method_body))

        direct_matched: list[ConfigSinkBinding] = []
        fallback_matched: list[ConfigSinkBinding] = []
        for idx, line in enumerate(lines, start=1):
            if any(
                c is not enclosing_cls and c["start_line"] <= idx <= c["end_line"]
                for c in top_classes
            ):
                continue
            for vm in _SPRING_VALUE_RE.finditer(line):
                prop_key = vm.group(1).strip()
                ident = _extract_spring_ident(lines, idx, vm.end())
                is_direct = bool(
                    (s_start and s_end and s_start <= idx <= s_end)
                    or (ident and ident in method_tokens)
                    or (prop_key in method_body)
                )
                if not is_direct and not single_client:
                    continue
                b = best_binding(prop_key)
                if b is None and (
                    (_URL_KEY_HINT_RE.search(prop_key) and not _SECRET_KEY_RE.search(prop_key))
                    or _matches_any_pattern(override_keys, prop_key)
                ):
                    b = ConfigSinkBinding(prop_key, None, None, cfile, idx)
                if b is not None:
                    (direct_matched if is_direct else fallback_matched).append(b)
            for em in _ENV_REF_RE.finditer(line):
                env_var = em.group(1).strip()
                ident = _extract_env_lhs_ident(line, em.start(), cfile)
                is_direct = bool(
                    (s_start and s_end and s_start <= idx <= s_end)
                    or (ident and ident in method_tokens)
                    or (env_var in method_tokens)
                )
                if not is_direct and not single_client:
                    continue
                b = best_binding(env_var)
                if b is None and (
                    (_URL_ENV_HINT_RE.search(env_var) and not _SECRET_KEY_RE.search(env_var))
                    or _matches_any_pattern(override_keys, env_var)
                ):
                    b = ConfigSinkBinding(env_var, None, None, cfile, idx)
                if b is not None:
                    (direct_matched if is_direct else fallback_matched).append(b)

        matched = list(direct_matched if direct_matched else fallback_matched)
        if cfile.endswith(".py"):
            py_body = method_body or (lines[cline - 1] if 0 < cline <= len(lines) else "")
            matched.extend(
                _match_python_settings_bindings(
                    cfile, sym, enclosing_cls, py_body, lines, syms, facts_by_file, py_settings
                )
            )

        bean_hits = [
            (bean_prefixes.get(bean_fq, ""), b)
            for bean_fq in _referenced_beans(
                cfile,
                enclosing_cls,
                lines,
                bean_bindings,
                bean_name_to_fqnames,
                refs_by_file,
                facts_by_file,
            )
            for b in bean_bindings[bean_fq]
        ]
        if len(bean_hits) > 1 and method_tokens:
            head_specific = [
                (p, b)
                for p, b in bean_hits
                if p
                and b.config_key.lower().startswith(p)
                and (_prop_ident_tokens(b.config_key[len(p) :].split(".")[0]) & method_tokens)
            ]
            if head_specific:
                bean_hits = head_specific
            if len(bean_hits) > 1:
                leaf_specific = [
                    (p, b)
                    for p, b in bean_hits
                    if _prop_ident_tokens(b.config_key.rsplit(".", 1)[-1]) & method_tokens
                ]
                if leaf_specific:
                    bean_hits = leaf_specific
        matched.extend(b for _, b in bean_hits)
        target_cls_fq = str(enclosing_cls["fqname"]) if enclosing_cls else sfq.rsplit(".", 1)[0]
        if target_cls_fq in factory_bindings:
            matched.extend(factory_bindings[target_cls_fq])

        override_matched = (
            [*matched, ConfigSinkBinding("", cand_host, None, cfile, cline)]
            if cand_host
            else matched
        )
        ov, ov_binding = _match_sink_override(
            sink_overrides, sfq, cfile, override_matched, env_vars_by_key
        )
        if ov is not None:
            if ov.target.startswith("svc:"):
                svc_name = ov.service or ov.target[4:]
                sc = sidecars_by_host.get(svc_name.lower())
                if sc is None and isinstance(sidecars_by_host, dict):
                    sc = {
                        "id": ov.target,
                        "name": svc_name,
                        "image": "",
                        "source": {"path": ".arch-indexer.toml", "line": 1},
                        "bound_by": [],
                    }
                    sidecars_by_host[svc_name.lower()] = sc
                if sc is not None:
                    sc["bound_by"].append({"path": cfile, "line": cline})
                    if ov_binding is not None and ov_binding.evidence_file != sc["source"]["path"]:
                        sc["bound_by"].append(
                            {"path": ov_binding.evidence_file, "line": ov_binding.evidence_line}
                        )
                sidecar_edges.append(
                    {
                        "source_fqname": sfq,
                        "target": sc["id"] if sc is not None else ov.target,
                        "kind": "http_request",
                        "file": cfile,
                        "line": cline,
                        "confidence": "config",
                    }
                )
            else:
                canonical = ov.target[4:]
                default_label = ov.target[8:] if ov.target.startswith("ext:cfg:") else canonical
                rec = new_boundaries.setdefault(
                    ov.target,
                    {
                        "boundary": "sink",
                        "kind": "http_api",
                        "canonical": canonical,
                        "label": ov.label or default_label,
                        "evidence": set(),
                        "rule_ids": {"repo:override"},
                    },
                )
                rec["evidence"].add(f"{cfile}:{cline}")
                if ov_binding is not None:
                    rec["evidence"].add(f"{ov_binding.evidence_file}:{ov_binding.evidence_line}")
                remaining.append(
                    {
                        **cand,
                        "target": ov.target,
                        "canonical": canonical,
                        "confidence": "config",
                    }
                )
            continue

        if is_ext_host or not matched:
            remaining.append(cand)
            continue

        chosen = min(
            matched,
            key=lambda b: (
                0 if b.sidecar_service else 1,
                0 if (b.resolved_host and b.resolved_host not in _LOCAL_HOSTS) else 1,
                b.config_key,
                b.evidence_file,
                b.evidence_line,
            ),
        )
        if chosen.sidecar_service and chosen.resolved_host in sidecars_by_host:
            sc = sidecars_by_host[chosen.resolved_host]
            sc["bound_by"].append({"path": cfile, "line": cline})
            if chosen.evidence_file != sc["source"]["path"]:
                sc["bound_by"].append({"path": chosen.evidence_file, "line": chosen.evidence_line})
            sidecar_edges.append(
                {
                    "source_fqname": sfq,
                    "target": sc["id"],
                    "kind": "http_request",
                    "file": cfile,
                    "line": cline,
                    "confidence": "config",
                }
            )
        else:
            bid = f"ext:cfg:{chosen.config_key}"
            rec = new_boundaries.setdefault(
                bid,
                {
                    "boundary": "sink",
                    "kind": "http_api",
                    "canonical": f"cfg:{chosen.config_key}",
                    "label": chosen.config_key,
                    "evidence": set(),
                    "rule_ids": {"builtin:http"},
                },
            )
            rec["evidence"].update(
                {f"{cfile}:{cline}", f"{chosen.evidence_file}:{chosen.evidence_line}"}
            )
            remaining.append(
                {
                    **cand,
                    "target": bid,
                    "canonical": f"cfg:{chosen.config_key}",
                    "confidence": "config",
                }
            )

    return remaining, sidecar_edges, new_boundaries
