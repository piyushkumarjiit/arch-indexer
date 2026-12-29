# SPDX-License-Identifier: FSL-1.1-ALv2
"""Data-driven TOML rule loader, validator, and fact/relation rule evaluator."""

from __future__ import annotations

import fnmatch
import importlib.resources
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from arch_indexer.core.config import resolve_repo_config_path
from arch_indexer.core.packages import canonical_root, root_head
from arch_indexer.core.source_scope import in_scope_for_entrypoints

REPO_CONFIG_NAME = ".arch-indexer.toml"
PROPOSALS_CONFIG_NAME = ".arch-indexer.proposals.toml"  # Never auto-loaded (spec §6.1).

_VALID_BOUNDARY_KINDS = frozenset({"data_store", "external"})
_VALID_RULE_KINDS = frozenset({"data_store", "external", "entrypoint", "callback_methods"})
_VALID_CONFIDENCE = frozenset({"exact", "heuristic"})
_VALID_ANCHORS = frozenset({"root", "segment"})
ALLOWED_EDITOR_URL_SCHEMES = frozenset(
    {
        "vscode",
        "vscode-insiders",
        "cursor",
        "idea",
        "jetbrains",
        "zed",
        "subl",
        "http",
        "https",
        "file",
    }
)
_WRITE_VERBS = frozenset(
    {
        "insert",
        "update",
        "delete",
        "save",
        "write",
        "put",
        "set",
        "upsert",
        "create",
        "drop",
        "store",
        "add",
        "commit",
        "persist",
        "remove",
        "merge",
        "modify",
        "replace",
        "publish",
        "produce",
        "send",
        "append",
        "rename",
        "expire",
        "execcontext",
        "executemany",
        "executescript",
        "del",
        "setex",
        "psetex",
        "setnx",
        "mset",
        "msetnx",
        "hset",
        "hmset",
        "hdel",
        "getset",
        "getdel",
        "lpush",
        "rpush",
        "lpop",
        "rpop",
        "lrem",
        "sadd",
        "srem",
        "zadd",
        "zrem",
        "incr",
        "incrby",
        "hincrby",
        "decr",
        "decrby",
        "zincrby",
        "incrbyfloat",
        "hincrbyfloat",
        "hsetnx",
        "lset",
        "ltrim",
        "lpushx",
        "rpushx",
        "linsert",
        "rpoplpush",
        "lmove",
        "blpop",
        "brpop",
        "spop",
        "smove",
        "setrange",
        "sinterstore",
        "sunionstore",
        "sdiffstore",
        "zunionstore",
        "zinterstore",
        "pexpire",
        "expireat",
        "pexpireat",
        "flushdb",
        "flushall",
        "pfadd",
        "zpopmin",
        "zpopmax",
        "zremrangebyscore",
        "zremrangebyrank",
        "xadd",
        "xdel",
        "xtrim",
        "unlink",
        "renamenx",
    }
)
_COMPOUND_WRITE_PREFIXES = frozenset({"batch", "bulk", "transact", "soft", "multi"})
_EXEC_READ_SUFFIXES = frozenset({"query", "reader", "scalar"})
_EXECUTE_WRITE_SUFFIXES = frozenset({"update", "batch", "nonquery", "many", "script"})
_IDENT_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|\d+")

SERVER_LISTENER_CALLEES = frozenset(
    {
        "createserver",
        "http.createserver",
        "https.createserver",
        "http2.createserver",
        "serve",
        "listen",
        "httpserver",
        "make_server",
        "httpservlet.service",
        "addroute",
    }
)
_PATH_LHS_RE = re.compile(r"(?i)(^|\.)(path|pathname|url|uri|route)$")
_REQUEST_LHS_PREFIXES = ("req.", "request.", "ctx.req.", "event.node.req.")
_METHOD_LHS_RE = re.compile(r"(?i)(^|\.)method$")
_HTTP_CONTEXT_METHOD_LHS_RE = re.compile(r"(?i)(?:^|\.)(?:getRequestMethod\(\)|method)$")
_STANDARD_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_FRONTEND_EXTS = (".tsx", ".jsx")
_JS_EXTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx")
_FRONTEND_IMPORTS = frozenset({"react", "vue", "svelte"})


@dataclass(frozen=True)
class BoundaryRule:
    """One boundary classification rule loaded from built-in or repo TOML."""

    id: str
    kind: str  # "data_store" | "external"
    boundary_kind: str
    canonical: str
    label: str
    match_type: str  # "package" | "token" | "sink_token" | "image" | "terraform" | "call_arg"
    pattern: str
    anchor: str = "root"
    ecosystems: tuple[str, ...] = ()
    confidence: str = "exact"
    source: str = "builtin"
    examples: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # Lowercased package prefixes that never match this rule (``match.exclude``).
    exclude: tuple[str, ...] = ()
    # ``Owner.method`` globs naming the calls that actually issue a request or open a
    # connection (``request_calls``); they gate direct boundary edges and, for Java,
    # recognize in-repo send wrappers.
    request_calls: tuple[str, ...] = ()
    # Fields used by ``match_type == "call_arg"`` rules.
    call_patterns: tuple[str, ...] = ()
    arg0: str = ""
    kwarg_names: tuple[str, ...] = ("service_name",)


@dataclass(frozen=True)
class EntrypointRule:
    """One entrypoint detection rule over facts or symbol relations."""

    id: str
    entry_kind: str
    match: dict[str, Any]
    label: str = ""
    confidence: str = "exact"
    ecosystems: tuple[str, ...] = ()
    source: str = "builtin"
    examples: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphOptions:
    """Configurable graph construction parameters from `.arch-indexer.toml`."""

    dispatch_fanout_cap: int = 5


@dataclass(frozen=True)
class ViewerOptions:
    """Configurable viewer options from `.arch-indexer.toml` ``[viewer]``."""

    editor_url: str | None = None


@dataclass(frozen=True)
class DescribeOptions:
    """Configurable description lint options from `.arch-indexer.toml` ``[describe]``."""

    allow_jargon: tuple[str, ...] = ()


@dataclass(frozen=True)
class StyleLengthOptions:
    """Word-count targets and outlier ceilings from ``[style.length]``."""

    descriptive_target: int = 25
    descriptive_outlier: int = 50
    procedural_target: int = 20
    procedural_outlier: int = 35


@dataclass(frozen=True)
class StyleVocabOverride:
    """Repo-specific banned-term override from ``[[style.vocabulary]]``."""

    preferred: str
    banned: tuple[str, ...]
    scope: str = "all"


@dataclass(frozen=True)
class StyleOptions:
    """Configurable clear-writing style options from ``[style]``."""

    gate: str = "advisory"
    min_units: int = 20
    allow_terms: tuple[str, ...] = ()
    allow_acronyms: tuple[str, ...] = ()
    length: StyleLengthOptions = field(default_factory=StyleLengthOptions)
    max_pct: dict[str, int | float | str] = field(default_factory=dict)
    glossary: dict[str, str] = field(default_factory=dict)
    vocabulary: tuple[StyleVocabOverride, ...] = ()
    term_sheet_max_symbols: int = 40


@dataclass(frozen=True)
class ArchForbidRule:
    """One forbidden dependency rule parsed from ``[arch.rules] forbid``."""

    raw: str
    source: str
    target: str


@dataclass(frozen=True)
class ArchOptions:
    """Configurable architecture lint rules from ``.arch-indexer.toml`` ``[arch]``."""

    forbid: tuple[ArchForbidRule, ...] = ()
    ignore_dead_modules: tuple[str, ...] = ()
    ignore_orphan_entrypoints: tuple[str, ...] = ()


@dataclass(frozen=True)
class SinkOverride:
    """User-declared external sink or sidecar override from ``.arch-indexer.toml``."""

    name: str
    target: str
    kind: str
    service: str | None = None
    label: str | None = None
    config_keys: tuple[str, ...] = ()
    env_vars: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    symbols: tuple[str, ...] = ()
    files: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScopeOptions:
    """Repository-level ``[scope]`` exclusions and inclusions from ``.arch-indexer.toml``."""

    exclude_globs: tuple[str, ...] = ()
    include_globs: tuple[str, ...] = ()
    exclude_scripts: bool = False


@dataclass(frozen=True)
class PrCheckOptions:
    """Configurable PR check options from ``.arch-indexer.toml`` ``[pr_check]``."""

    ignore_categories: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()
    ignore_finding_ids: tuple[str, ...] = ()
    sensitive_paths: tuple[str, ...] = ()
    sensitive_parts: tuple[str, ...] = ()


@dataclass(frozen=True)
class RepoRuleConfig:
    """Overrides loaded from a repository `.arch-indexer.toml`."""

    boundary_rules: tuple[BoundaryRule, ...] = ()
    entrypoint_rules: tuple[EntrypointRule, ...] = ()
    graph_options: GraphOptions = field(default_factory=GraphOptions)
    part_overrides: tuple[tuple[str, tuple[str, ...]], ...] = ()
    viewer_options: ViewerOptions = field(default_factory=ViewerOptions)
    describe_options: DescribeOptions = field(default_factory=DescribeOptions)
    style_options: StyleOptions = field(default_factory=StyleOptions)
    arch_options: ArchOptions = field(default_factory=ArchOptions)
    scope_options: ScopeOptions = field(default_factory=ScopeOptions)
    pr_check_options: PrCheckOptions = field(default_factory=PrCheckOptions)
    external_sinks: tuple[SinkOverride, ...] = ()
    sidecars: tuple[SinkOverride, ...] = ()


def parse_forbid_rule(raw: str, *, origin: str = REPO_CONFIG_NAME) -> ArchForbidRule:
    """Parse one ``'<source> -> <target>'`` forbidden-dependency rule."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{origin}: forbid rule must be a non-empty string")
    parts = raw.split("->")
    if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
        raise ValueError(f"{origin}: forbid rule {raw!r} must have format '<source> -> <target>'")
    source = parts[0].strip()
    target = parts[1].strip()
    return ArchForbidRule(raw=f"{source} -> {target}", source=source, target=target)


def _parse_string_list(raw: Any, label: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(v, str) and v.strip() for v in raw):
        raise ValueError(f"{REPO_CONFIG_NAME}: {label} must be a list of non-empty strings")
    return tuple(v.strip() for v in raw)


_SINK_MATCHER_KEYS = frozenset(
    {
        "config_key",
        "config_keys",
        "env_var",
        "env_vars",
        "host",
        "hosts",
        "symbol",
        "symbols",
        "file",
        "files",
    }
)
_EXTERNAL_SINK_KEYS = frozenset({"target", "label"}) | _SINK_MATCHER_KEYS
_SIDECAR_KEYS = frozenset({"service", "target", "label"}) | _SINK_MATCHER_KEYS


def _merge_matcher_values(
    entry: Mapping[str, Any], singular: str, plural: str, ctx: str
) -> tuple[str, ...]:
    values: list[str] = []
    if singular in entry:
        raw = entry[singular]
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"{REPO_CONFIG_NAME}: {ctx}.{singular} must be a non-empty string")
        values.append(raw.strip())
    if plural in entry:
        raw_list = entry[plural]
        if not isinstance(raw_list, list) or not raw_list:
            raise ValueError(
                f"{REPO_CONFIG_NAME}: {ctx}.{plural} must be a non-empty list of strings"
            )
        for item in raw_list:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: {ctx}.{plural} must contain non-empty strings"
                )
            values.append(item.strip())
    return tuple(dict.fromkeys(values))


def _validate_sink_target(raw: Any, ctx: str, *, allow_ext: bool) -> tuple[str, str | None]:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{REPO_CONFIG_NAME}: {ctx}.target must be a non-empty string")
    val = raw.strip()
    if val.startswith("svc:"):
        svc = val[4:].strip()
        if not svc:
            raise ValueError(f"{REPO_CONFIG_NAME}: {ctx}.target 'svc:' must include a service name")
        return f"svc:{svc}", svc
    if allow_ext and val.startswith("ext:"):
        suffix = val[4:].strip()
        if not suffix:
            raise ValueError(f"{REPO_CONFIG_NAME}: {ctx}.target 'ext:' must include a sink name")
        return f"ext:{suffix}", None
    expected = "'svc:<name>' or 'ext:<name>'" if allow_ext else "'svc:<name>'"
    raise ValueError(f"{REPO_CONFIG_NAME}: {ctx}.target {val!r} must start with {expected}")


def parse_sink_overrides(raw_table: Any, *, section: str) -> tuple[SinkOverride, ...]:
    """Parse and strictly validate ``[external_sinks]`` or ``[sidecars]`` overrides."""
    if raw_table is None:
        return ()
    if not isinstance(raw_table, Mapping):
        raise ValueError(f"{REPO_CONFIG_NAME}: [{section}] must be a table")
    is_sidecar = section == "sidecars"
    allowed_keys = _SIDECAR_KEYS if is_sidecar else _EXTERNAL_SINK_KEYS
    kind = "sidecar" if is_sidecar else "external_sink"
    overrides: list[SinkOverride] = []

    for name, entry in sorted(raw_table.items()):
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{REPO_CONFIG_NAME}: [{section}] keys must be non-empty strings")
        key_name = name.strip()
        ctx = f"[{section}.{key_name!r}]"

        if isinstance(entry, str):
            val = entry.strip()
            if not val:
                raise ValueError(f"{REPO_CONFIG_NAME}: {ctx} must not be empty")
            if is_sidecar:
                if val.startswith("svc:"):
                    target, service = _validate_sink_target(val, ctx, allow_ext=False)
                elif ":" in val:
                    raise ValueError(
                        f"{REPO_CONFIG_NAME}: {ctx} sidecar target {val!r} "
                        "must be a service name or 'svc:<name>'"
                    )
                else:
                    service = val
                    target = f"svc:{val}"
            else:
                target, service = _validate_sink_target(val, ctx, allow_ext=True)
            overrides.append(
                SinkOverride(
                    name=key_name,
                    target=target,
                    kind=kind,
                    service=service,
                    config_keys=(key_name,),
                    env_vars=(key_name,),
                    hosts=(key_name,),
                )
            )
            continue

        if not isinstance(entry, Mapping):
            raise ValueError(f"{REPO_CONFIG_NAME}: {ctx} must be a string or table")

        unknown = set(entry) - allowed_keys
        if unknown:
            raise ValueError(
                f"{REPO_CONFIG_NAME}: {ctx} unknown key(s): {', '.join(sorted(unknown))}"
            )

        if is_sidecar:
            raw_svc = entry.get("service")
            raw_tgt = entry.get("target")
            svc_from_field: str | None = None
            if raw_svc is not None:
                if not isinstance(raw_svc, str) or not raw_svc.strip() or ":" in raw_svc:
                    raise ValueError(
                        f"{REPO_CONFIG_NAME}: {ctx}.service must be a non-empty service name"
                    )
                svc_from_field = raw_svc.strip()
            svc_from_tgt: str | None = None
            if raw_tgt is not None:
                _, svc_from_tgt = _validate_sink_target(raw_tgt, ctx, allow_ext=False)
            if svc_from_field and svc_from_tgt and svc_from_field != svc_from_tgt:
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: {ctx}.service ({svc_from_field!r}) "
                    f"conflicts with target ({raw_tgt!r})"
                )
            service = svc_from_field or svc_from_tgt or key_name
            target = f"svc:{service}"
        else:
            if "target" not in entry:
                raise ValueError(f"{REPO_CONFIG_NAME}: {ctx} missing required 'target'")
            target, service = _validate_sink_target(entry["target"], ctx, allow_ext=True)

        label: str | None = None
        if "label" in entry:
            raw_label = entry["label"]
            if not isinstance(raw_label, str) or not raw_label.strip():
                raise ValueError(f"{REPO_CONFIG_NAME}: {ctx}.label must be a non-empty string")
            label = raw_label.strip()

        config_keys = _merge_matcher_values(entry, "config_key", "config_keys", ctx)
        env_vars = _merge_matcher_values(entry, "env_var", "env_vars", ctx)
        hosts = _merge_matcher_values(entry, "host", "hosts", ctx)
        symbols = _merge_matcher_values(entry, "symbol", "symbols", ctx)
        files = _merge_matcher_values(entry, "file", "files", ctx)

        if not any((config_keys, env_vars, hosts, symbols, files)):
            raise ValueError(
                f"{REPO_CONFIG_NAME}: {ctx} must specify at least one matcher "
                "(config_key, env_var, host, symbol, or file)"
            )

        overrides.append(
            SinkOverride(
                name=key_name,
                target=target,
                kind=kind,
                service=service,
                label=label,
                config_keys=config_keys,
                env_vars=env_vars,
                hosts=hosts,
                symbols=symbols,
                files=files,
            )
        )

    return tuple(overrides)


def _slugify(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "_", text.strip().lower()).strip("._-")
    return cleaned or "custom"


def _validate_editor_url(raw_url: str) -> str:
    """Validate that ``viewer.editor_url`` uses an allowlisted URL scheme."""
    url = raw_url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(
            f"{REPO_CONFIG_NAME}: viewer.editor_url must not contain control characters"
        )
    match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", url)
    scheme = match.group(1).lower() if match else ""
    if scheme not in ALLOWED_EDITOR_URL_SCHEMES:
        allowed = ", ".join(f"{s}:" for s in sorted(ALLOWED_EDITOR_URL_SCHEMES))
        found = f"{scheme}:" if scheme else "<missing>"
        raise ValueError(
            f"{REPO_CONFIG_NAME}: viewer.editor_url has unsupported URL scheme "
            f"{found!r}; allowed schemes: {allowed}"
        )
    return url


def _parse_examples(raw: Any, rule_id: str) -> dict[str, tuple[str, ...]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"Rule {rule_id!r}: 'examples' must be a table")
    out: dict[str, tuple[str, ...]] = {}
    for key in ("positive", "negative"):
        vals = raw.get(key)
        if vals is None:
            continue
        if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
            raise ValueError(f"Rule {rule_id!r}: examples.{key} must be a list of strings")
        out[key] = tuple(vals)
    return out


def _parse_ecosystems(raw: Any, rule_id: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(v, str) and v for v in raw):
        raise ValueError(f"Rule {rule_id!r}: 'ecosystems' must be a list of non-empty strings")
    return tuple(v.lower() for v in raw)


def _parse_boundary_rule(raw: dict[str, Any], *, source: str) -> BoundaryRule:
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError("Boundary rule missing non-empty string 'id'")
    kind = raw.get("kind")
    if kind not in _VALID_BOUNDARY_KINDS:
        raise ValueError(f"Rule {rule_id!r}: invalid boundary kind {kind!r}")
    boundary_kind = raw.get("boundary_kind")
    if not isinstance(boundary_kind, str) or not boundary_kind.strip():
        raise ValueError(f"Rule {rule_id!r}: missing non-empty string 'boundary_kind'")
    label = raw.get("label")
    if not isinstance(label, str) or not label.strip():
        raise ValueError(f"Rule {rule_id!r}: missing non-empty string 'label'")
    confidence = raw.get("confidence", "exact")
    if confidence not in _VALID_CONFIDENCE:
        raise ValueError(f"Rule {rule_id!r}: invalid confidence {confidence!r}")
    match = raw.get("match")
    if not isinstance(match, dict) or not match:
        raise ValueError(f"Rule {rule_id!r}: 'match' must be a non-empty table")

    anchor = match.get("anchor")
    call_patterns: tuple[str, ...] = ()
    arg0_val = ""
    kwarg_names: tuple[str, ...] = ("service_name",)
    if "package" in match:
        match_type = "package"
        pattern = match["package"]
        anchor_val = anchor if anchor is not None else "root"
    elif "token" in match:
        match_type = "token"
        pattern = match["token"]
        anchor_val = anchor if anchor is not None else "segment"
    elif "sink_token" in match:
        match_type = "sink_token"
        pattern = match["sink_token"]
        anchor_val = anchor if anchor is not None else "segment"
    elif "image" in match:
        match_type = "image"
        pattern = match["image"]
        anchor_val = anchor if anchor is not None else "segment"
    elif "terraform" in match:
        match_type = "terraform"
        pattern = match["terraform"]
        anchor_val = anchor if anchor is not None else "root"
    elif "call_arg" in match:
        ca = match["call_arg"]
        if not isinstance(ca, dict):
            raise ValueError(f"Rule {rule_id!r}: match.call_arg must be a table")
        raw_calls = ca.get("call")
        if (
            not isinstance(raw_calls, list)
            or not raw_calls
            or not all(isinstance(c, str) and c.strip() for c in raw_calls)
        ):
            raise ValueError(
                f"Rule {rule_id!r}: match.call_arg.call must be a non-empty list of strings"
            )
        raw_arg0 = ca.get("arg0")
        if not isinstance(raw_arg0, str) or not raw_arg0.strip():
            raise ValueError(f"Rule {rule_id!r}: match.call_arg.arg0 must be a non-empty string")
        raw_kwarg = ca.get("kwarg")
        if raw_kwarg is None:
            kwarg_names = ("service_name",)
        elif isinstance(raw_kwarg, str) and raw_kwarg.strip():
            kwarg_names = (raw_kwarg.strip(),)
        elif (
            isinstance(raw_kwarg, list)
            and raw_kwarg
            and all(isinstance(k, str) and k.strip() for k in raw_kwarg)
        ):
            kwarg_names = tuple(k.strip() for k in raw_kwarg)
        else:
            raise ValueError(
                f"Rule {rule_id!r}: match.call_arg.kwarg must be a non-empty string or list"
            )
        match_type = "call_arg"
        call_patterns = tuple(c.strip() for c in raw_calls)
        arg0_val = raw_arg0.strip()
        pattern = f"{call_patterns[0]}({arg0_val})"
        anchor_val = anchor if anchor is not None else "segment"
    else:
        raise ValueError(
            f"Rule {rule_id!r}: boundary match must specify one of "
            "'package', 'token', 'sink_token', 'image', 'terraform', or 'call_arg'"
        )

    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError(f"Rule {rule_id!r}: match.{match_type} must be a non-empty string")
    if anchor_val not in _VALID_ANCHORS:
        raise ValueError(f"Rule {rule_id!r}: invalid anchor {anchor_val!r}")

    exclude = match.get("exclude", [])
    if not isinstance(exclude, list) or not all(isinstance(e, str) and e.strip() for e in exclude):
        raise ValueError(f"Rule {rule_id!r}: match.exclude must be a list of non-empty strings")

    canonical = raw.get("canonical")
    if canonical is None:
        canonical = _slugify(pattern)
    if not isinstance(canonical, str) or not canonical.strip():
        raise ValueError(f"Rule {rule_id!r}: 'canonical' must be a non-empty string")

    request_calls = raw.get("request_calls", [])
    if not isinstance(request_calls, list) or not all(
        isinstance(c, str) and c.strip() for c in request_calls
    ):
        raise ValueError(f"Rule {rule_id!r}: 'request_calls' must be a list of non-empty strings")

    return BoundaryRule(
        id=rule_id.strip(),
        kind=kind,
        boundary_kind=boundary_kind.strip(),
        canonical=canonical.strip(),
        label=label.strip(),
        match_type=match_type,
        pattern=pattern.strip(),
        anchor=anchor_val,
        ecosystems=_parse_ecosystems(raw.get("ecosystems"), rule_id),
        confidence=confidence,
        source=source,
        examples=_parse_examples(raw.get("examples"), rule_id),
        exclude=tuple(e.strip().lower() for e in exclude),
        request_calls=tuple(c.strip() for c in request_calls),
        call_patterns=call_patterns,
        arg0=arg0_val,
        kwarg_names=kwarg_names,
    )


def _parse_entrypoint_rule(raw: dict[str, Any], *, source: str) -> EntrypointRule:
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError("Entrypoint rule missing non-empty string 'id'")
    entry_kind = raw.get("entry_kind")
    if not isinstance(entry_kind, str) or not entry_kind.strip():
        raise ValueError(f"Rule {rule_id!r}: entrypoint rule missing non-empty 'entry_kind'")
    confidence = raw.get("confidence", "exact")
    if confidence not in _VALID_CONFIDENCE:
        raise ValueError(f"Rule {rule_id!r}: invalid confidence {confidence!r}")
    match = raw.get("match")
    if not isinstance(match, dict) or not match:
        raise ValueError(f"Rule {rule_id!r}: 'match' must be a non-empty table")

    valid_keys = {"inherits", "method", "fact", "rule", "decorator", "name", "callee", "target"}
    unknown = set(match) - valid_keys
    if unknown:
        raise ValueError(f"Rule {rule_id!r}: unsupported match keys {sorted(unknown)}")
    has_matcher = any(k in match for k in ("inherits", "fact", "decorator", "callee"))
    if not has_matcher:
        raise ValueError(
            f"Rule {rule_id!r}: entrypoint match must define "
            "'inherits', 'fact', 'decorator', or 'callee'"
        )
    for key, val in match.items():
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Rule {rule_id!r}: match.{key} must be a non-empty string")

    label = raw.get("label", "")
    if not isinstance(label, str):
        raise ValueError(f"Rule {rule_id!r}: 'label' must be a string")

    return EntrypointRule(
        id=rule_id.strip(),
        entry_kind=entry_kind.strip(),
        match={k: v.strip() for k, v in match.items()},
        label=label.strip(),
        confidence=confidence,
        ecosystems=_parse_ecosystems(raw.get("ecosystems"), rule_id),
        source=source,
        examples=_parse_examples(raw.get("examples"), rule_id),
    )


def _read_builtin_toml(filename: str) -> dict[str, Any]:
    resource = importlib.resources.files("arch_indexer.rules").joinpath(filename)
    return tomllib.loads(resource.read_text(encoding="utf-8"))


def load_builtin_boundary_rules() -> tuple[BoundaryRule, ...]:
    """Load all built-in boundary rules from ``rules/boundaries.toml``."""
    data = _read_builtin_toml("boundaries.toml")
    raw_rules = data.get("rule", [])
    if not isinstance(raw_rules, list):
        raise ValueError("boundaries.toml: 'rule' must be a list of tables")
    return tuple(_parse_boundary_rule(r, source="builtin") for r in raw_rules)


def load_builtin_entrypoint_rules() -> tuple[EntrypointRule, ...]:
    """Load all built-in fact/relation entrypoint rules from ``rules/entrypoints.toml``."""
    data = _read_builtin_toml("entrypoints.toml")
    raw_rules = data.get("rule", [])
    if not isinstance(raw_rules, list):
        raise ValueError("entrypoints.toml: 'rule' must be a list of tables")
    return tuple(_parse_entrypoint_rule(r, source="builtin") for r in raw_rules)


_VALID_STYLE_GATES = frozenset({"off", "advisory", "error"})
_VALID_STYLE_SCOPES = frozenset({"all", "docs", "procedural", "descriptions"})
_VALID_STYLE_RULE_IDS = frozenset(
    {f"STYLE-{i:02d}" for i in range(1, 17) if i != 13}
    | {"STYLE-01-outlier", "STYLE-02-outlier", "FACT-01"}
)
_STYLE_KEYS = frozenset(
    {
        "gate",
        "min_units",
        "allow_terms",
        "allow_acronyms",
        "length",
        "max_pct",
        "glossary",
        "vocabulary",
        "term_sheet_max_symbols",
    }
)
_STYLE_LENGTH_KEYS = frozenset(
    {"descriptive_target", "descriptive_outlier", "procedural_target", "procedural_outlier"}
)
_STYLE_VOCAB_KEYS = frozenset({"preferred", "banned", "scope"})


def _check_table_keys(tbl: Any, allowed: frozenset[str], ctx: str) -> dict[str, Any]:
    if not isinstance(tbl, dict):
        raise ValueError(f"{REPO_CONFIG_NAME}: {ctx} must be a table")
    unknown = set(tbl) - allowed
    if unknown:
        raise ValueError(f"{REPO_CONFIG_NAME}: {ctx} unknown key(s): {', '.join(sorted(unknown))}")
    return tbl


def _parse_pos_int(val: Any, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise ValueError(f"{REPO_CONFIG_NAME}: {label} must be an integer >= 1")
    return val


def _parse_style_options(raw_style: Any, allow_jargon: list[str]) -> StyleOptions:
    """Parse ``[style]`` configuration and merge ``[describe] allow_jargon``."""
    merged_terms: list[str] = list(dict.fromkeys(allow_jargon))
    if raw_style is None:
        return StyleOptions(allow_terms=tuple(merged_terms))
    st = _check_table_keys(raw_style, _STYLE_KEYS, "[style]")
    gate = st.get("gate", "advisory")
    if not isinstance(gate, str) or gate not in _VALID_STYLE_GATES:
        raise ValueError(f"{REPO_CONFIG_NAME}: style.gate must be one of off, advisory, error")
    min_units = _parse_pos_int(st.get("min_units", 20), "style.min_units")
    for t in _parse_string_list(st.get("allow_terms"), "style.allow_terms"):
        if (low := t.lower()) not in merged_terms:
            merged_terms.append(low)
    allow_acronyms = _parse_string_list(st.get("allow_acronyms"), "style.allow_acronyms")

    length = StyleLengthOptions()
    if "length" in st:
        rl = _check_table_keys(st["length"], _STYLE_LENGTH_KEYS, "[style.length]")
        dt = _parse_pos_int(rl.get("descriptive_target", 25), "style.length.descriptive_target")
        do = _parse_pos_int(rl.get("descriptive_outlier", 50), "style.length.descriptive_outlier")
        pt = _parse_pos_int(rl.get("procedural_target", 20), "style.length.procedural_target")
        po = _parse_pos_int(rl.get("procedural_outlier", 35), "style.length.procedural_outlier")
        if do < dt or po < pt:
            raise ValueError(f"{REPO_CONFIG_NAME}: style.length outlier must be >= target")
        length = StyleLengthOptions(dt, do, pt, po)

    max_pct: dict[str, int | float | str] = {}
    if "max_pct" in st:
        if not isinstance(rmp := st["max_pct"], dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [style.max_pct] must be a table")
        for rid, val in rmp.items():
            if rid not in _VALID_STYLE_RULE_IDS:
                raise ValueError(f"{REPO_CONFIG_NAME}: [style.max_pct] unknown rule {rid!r}")
            if val == "report":
                max_pct[rid] = "report"
            elif (
                isinstance(val, bool) or not isinstance(val, (int, float)) or not (0 <= val <= 100)
            ):
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: style.max_pct.{rid} must be 0..100 or 'report'"
                )
            else:
                max_pct[rid] = val

    glossary: dict[str, str] = {}
    if "glossary" in st:
        if not isinstance(rgl := st["glossary"], dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [style.glossary] must be a table")
        for k, v in rgl.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: [style.glossary] entries must be non-empty strings"
                )
            glossary[k.strip()] = v.strip()

    vocab: list[StyleVocabOverride] = []
    if "vocabulary" in st:
        if not isinstance(rvoc := st["vocabulary"], list):
            raise ValueError(f"{REPO_CONFIG_NAME}: [[style.vocabulary]] must be an array of tables")
        for idx, item in enumerate(rvoc):
            ent = _check_table_keys(item, _STYLE_VOCAB_KEYS, f"style.vocabulary[{idx}]")
            pref = ent.get("preferred")
            if not isinstance(pref, str) or not pref.strip():
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: style.vocabulary[{idx}].preferred must be non-empty"
                )
            banned = _parse_string_list(ent.get("banned"), f"style.vocabulary[{idx}].banned")
            if not banned:
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: style.vocabulary[{idx}].banned must be non-empty"
                )
            scope = ent.get("scope", "all")
            if not isinstance(scope, str) or scope not in _VALID_STYLE_SCOPES:
                raise ValueError(f"{REPO_CONFIG_NAME}: style.vocabulary[{idx}].scope invalid")
            vocab.append(StyleVocabOverride(preferred=pref.strip(), banned=banned, scope=scope))

    term_sheet_max_symbols = _parse_pos_int(
        st.get("term_sheet_max_symbols", 40), "style.term_sheet_max_symbols"
    )

    return StyleOptions(
        gate=gate,
        min_units=min_units,
        allow_terms=tuple(merged_terms),
        allow_acronyms=allow_acronyms,
        length=length,
        max_pct=max_pct,
        glossary=glossary,
        vocabulary=tuple(vocab),
        term_sheet_max_symbols=term_sheet_max_symbols,
    )


def load_rule_overrides(repo_path: Path | str) -> RepoRuleConfig:
    """Load overrides (``[[rule]]``, ``[boundaries]``, ``[external_sinks]``,
    ``[sidecars]``, ``[graph]``) from ``.arch-indexer.toml``.

    Never reads ``.arch-indexer.proposals.toml`` (spec §6.1: proposals require explicit
    human promotion into ``.arch-indexer.toml``).
    """
    cfg_path = resolve_repo_config_path(repo_path)
    if not cfg_path.is_file():
        return RepoRuleConfig()
    try:
        data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"Malformed {REPO_CONFIG_NAME}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Malformed {REPO_CONFIG_NAME}: root must be a table")

    boundary_rules: list[BoundaryRule] = []
    entrypoint_rules: list[EntrypointRule] = []

    raw_rules = data.get("rule")
    if raw_rules is not None:
        if not isinstance(raw_rules, list):
            raise ValueError(f"{REPO_CONFIG_NAME}: [[rule]] must be an array of tables")
        for item in raw_rules:
            if not isinstance(item, dict):
                raise ValueError(f"{REPO_CONFIG_NAME}: each [[rule]] entry must be a table")
            kind = item.get("kind")
            if kind not in _VALID_RULE_KINDS:
                raise ValueError(f"{REPO_CONFIG_NAME}: unknown rule kind {kind!r}")
            if kind in _VALID_BOUNDARY_KINDS:
                boundary_rules.append(_parse_boundary_rule(item, source="repo"))
            elif kind == "entrypoint":
                entrypoint_rules.append(_parse_entrypoint_rule(item, source="repo"))

    raw_boundaries = data.get("boundaries")
    if raw_boundaries is not None:
        if not isinstance(raw_boundaries, dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [boundaries] must be a table")
        for pkg, entry in sorted(raw_boundaries.items()):
            if not isinstance(pkg, str) or not pkg.strip() or not isinstance(entry, dict):
                raise ValueError(f"{REPO_CONFIG_NAME}: [boundaries.{pkg!r}] must map to a table")
            btype = entry.get("boundary")
            if btype in ("datastore", "data_store"):
                norm_kind = "data_store"
            elif btype in ("sink", "external"):
                norm_kind = "external"
            else:
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: [boundaries.{pkg!r}] invalid boundary {btype!r}"
                )
            bkind = entry.get("kind")
            label = entry.get("label")
            if not isinstance(bkind, str) or not bkind.strip():
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: [boundaries.{pkg!r}] missing non-empty 'kind'"
                )
            if not isinstance(label, str) or not label.strip():
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: [boundaries.{pkg!r}] missing non-empty 'label'"
                )
            confidence = entry.get("confidence", "exact")
            if confidence not in _VALID_CONFIDENCE:
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: [boundaries.{pkg!r}] invalid confidence {confidence!r}"
                )
            anchor = entry.get("anchor", "root")
            if anchor not in _VALID_ANCHORS:
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: [boundaries.{pkg!r}] invalid anchor {anchor!r}"
                )
            canonical = entry.get("canonical") or _slugify(pkg)
            if not isinstance(canonical, str) or not canonical.strip():
                raise ValueError(f"{REPO_CONFIG_NAME}: [boundaries.{pkg!r}] invalid 'canonical'")
            ecosystems = _parse_ecosystems(entry.get("ecosystems"), f"repo:{pkg}")
            boundary_rules.append(
                BoundaryRule(
                    id=f"repo:{pkg.strip()}",
                    kind=norm_kind,
                    boundary_kind=bkind.strip(),
                    canonical=canonical.strip(),
                    label=label.strip(),
                    match_type="package",
                    pattern=pkg.strip(),
                    anchor=anchor,
                    ecosystems=ecosystems,
                    confidence=confidence,
                    source="repo",
                )
            )

    dispatch_fanout_cap = 5
    raw_graph = data.get("graph")
    if raw_graph is not None:
        if not isinstance(raw_graph, dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [graph] must be a table")
        if "dispatch_fanout_cap" in raw_graph:
            cap = raw_graph["dispatch_fanout_cap"]
            if isinstance(cap, bool) or not isinstance(cap, int) or cap < 1:
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: graph.dispatch_fanout_cap must be an integer >= 1"
                )
            dispatch_fanout_cap = cap

    raw_parts = data.get("parts")
    part_overrides: list[tuple[str, tuple[str, ...]]] = []
    if raw_parts is not None:
        if not isinstance(raw_parts, dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [parts] must be a table")
        for pname, pcfg in sorted(raw_parts.items()):
            if not isinstance(pname, str) or not pname.strip() or not isinstance(pcfg, dict):
                raise ValueError(f"{REPO_CONFIG_NAME}: [parts.{pname!r}] must map to a table")
            raw_paths = pcfg.get("paths")
            if (
                not isinstance(raw_paths, list)
                or not raw_paths
                or not all(isinstance(p, str) and p.strip() for p in raw_paths)
            ):
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: [parts.{pname!r}].paths"
                    " must be a non-empty list of strings"
                )
            part_overrides.append((pname.strip(), tuple(p.strip() for p in raw_paths)))

    editor_url: str | None = None
    raw_viewer = data.get("viewer")
    if raw_viewer is not None:
        if not isinstance(raw_viewer, dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [viewer] must be a table")
        if "editor_url" in raw_viewer:
            eurl = raw_viewer["editor_url"]
            if not isinstance(eurl, str) or not eurl.strip():
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: viewer.editor_url must be a non-empty string"
                )
            editor_url = _validate_editor_url(eurl)

    allow_jargon: list[str] = []
    raw_describe = data.get("describe")
    if raw_describe is not None:
        if not isinstance(raw_describe, dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [describe] must be a table")
        if "allow_jargon" in raw_describe:
            raw_allow = raw_describe["allow_jargon"]
            if not isinstance(raw_allow, list) or not all(isinstance(v, str) for v in raw_allow):
                raise ValueError(
                    f"{REPO_CONFIG_NAME}: describe.allow_jargon must be a list of strings"
                )
            allow_jargon = [v.strip().lower() for v in raw_allow if v.strip()]

    forbid_rules: list[ArchForbidRule] = []
    ignore_dead_modules: tuple[str, ...] = ()
    ignore_orphan_entrypoints: tuple[str, ...] = ()
    raw_arch = data.get("arch")
    if raw_arch is not None:
        if not isinstance(raw_arch, dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [arch] must be a table")
        ignore_dead_modules = _parse_string_list(
            raw_arch.get("ignore_dead_modules"), "arch.ignore_dead_modules"
        )
        ignore_orphan_entrypoints = _parse_string_list(
            raw_arch.get("ignore_orphan_entrypoints"), "arch.ignore_orphan_entrypoints"
        )
        raw_arch_rules = raw_arch.get("rules")
        if raw_arch_rules is not None:
            if not isinstance(raw_arch_rules, dict):
                raise ValueError(f"{REPO_CONFIG_NAME}: [arch.rules] must be a table")
            raw_forbid = raw_arch_rules.get("forbid")
            if raw_forbid is not None:
                if not isinstance(raw_forbid, list) or not all(
                    isinstance(v, str) for v in raw_forbid
                ):
                    raise ValueError(
                        f"{REPO_CONFIG_NAME}: arch.rules.forbid must be a list of strings"
                    )
                forbid_rules = [parse_forbid_rule(item) for item in raw_forbid]

    exclude_globs: tuple[str, ...] = ()
    include_globs: tuple[str, ...] = ()
    exclude_scripts = False
    raw_scope = data.get("scope")
    if raw_scope is not None:
        if not isinstance(raw_scope, dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [scope] must be a table")
        exclude_globs = _parse_string_list(raw_scope.get("exclude_globs"), "scope.exclude_globs")
        include_globs = _parse_string_list(raw_scope.get("include_globs"), "scope.include_globs")
        if "exclude_scripts" in raw_scope:
            raw_exclude_scripts = raw_scope["exclude_scripts"]
            if not isinstance(raw_exclude_scripts, bool):
                raise ValueError(f"{REPO_CONFIG_NAME}: scope.exclude_scripts must be a boolean")
            exclude_scripts = raw_exclude_scripts

    ignore_categories: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = ()
    ignore_finding_ids: tuple[str, ...] = ()
    sensitive_paths: tuple[str, ...] = ()
    sensitive_parts: tuple[str, ...] = ()
    raw_pr_check = data.get("pr_check")
    if raw_pr_check is not None:
        if not isinstance(raw_pr_check, dict):
            raise ValueError(f"{REPO_CONFIG_NAME}: [pr_check] must be a table")
        ignore_categories = _parse_string_list(
            raw_pr_check.get("ignore_categories"), "pr_check.ignore_categories"
        )
        ignore_paths = _parse_string_list(raw_pr_check.get("ignore_paths"), "pr_check.ignore_paths")
        ignore_finding_ids = _parse_string_list(
            raw_pr_check.get("ignore_finding_ids"), "pr_check.ignore_finding_ids"
        )
        sensitive_paths = _parse_string_list(
            raw_pr_check.get("sensitive_paths"), "pr_check.sensitive_paths"
        )
        sensitive_parts = _parse_string_list(
            raw_pr_check.get("sensitive_parts"), "pr_check.sensitive_parts"
        )

    sidecars = parse_sink_overrides(data.get("sidecars"), section="sidecars")
    external_sinks = parse_sink_overrides(data.get("external_sinks"), section="external_sinks")

    style_options = _parse_style_options(data.get("style"), allow_jargon)

    return RepoRuleConfig(
        boundary_rules=tuple(boundary_rules),
        entrypoint_rules=tuple(entrypoint_rules),
        graph_options=GraphOptions(dispatch_fanout_cap=dispatch_fanout_cap),
        part_overrides=tuple(part_overrides),
        viewer_options=ViewerOptions(editor_url=editor_url),
        describe_options=DescribeOptions(allow_jargon=tuple(allow_jargon)),
        style_options=style_options,
        arch_options=ArchOptions(
            forbid=tuple(forbid_rules),
            ignore_dead_modules=ignore_dead_modules,
            ignore_orphan_entrypoints=ignore_orphan_entrypoints,
        ),
        scope_options=ScopeOptions(
            exclude_globs=exclude_globs,
            include_globs=include_globs,
            exclude_scripts=exclude_scripts,
        ),
        pr_check_options=PrCheckOptions(
            ignore_categories=ignore_categories,
            ignore_paths=ignore_paths,
            ignore_finding_ids=ignore_finding_ids,
            sensitive_paths=sensitive_paths,
            sensitive_parts=sensitive_parts,
        ),
        external_sinks=external_sinks,
        sidecars=sidecars,
    )


def stored_rule_id(rule: BoundaryRule | EntrypointRule) -> str:
    """Return the persisted ``rule_id``, prefixing repo-authored rules with ``repo:``."""
    if rule.source == "repo" and not rule.id.startswith("repo:"):
        return f"repo:{rule.id}"
    return rule.id


def merge_boundary_rules(
    builtins: tuple[BoundaryRule, ...] | list[BoundaryRule],
    overrides: tuple[BoundaryRule, ...] | list[BoundaryRule],
) -> list[BoundaryRule]:
    """Merge built-in and repo boundary rules; overrides replace built-ins with matching ``id``."""
    by_id: dict[str, BoundaryRule] = {rule.id: rule for rule in builtins}
    order: list[str] = [rule.id for rule in builtins]
    for rule in overrides:
        if rule.id not in by_id:
            order.append(rule.id)
        by_id[rule.id] = rule
    return [by_id[rid] for rid in order]


def merge_entrypoint_rules(
    builtins: tuple[EntrypointRule, ...] | list[EntrypointRule],
    overrides: tuple[EntrypointRule, ...] | list[EntrypointRule],
) -> list[EntrypointRule]:
    """Merge built-in and repo entrypoint rules; overrides replace matching ``id``."""
    by_id: dict[str, EntrypointRule] = {rule.id: rule for rule in builtins}
    order: list[str] = [rule.id for rule in builtins]
    for rule in overrides:
        if rule.id not in by_id:
            order.append(rule.id)
        by_id[rule.id] = rule
    return [by_id[rid] for rid in order]


def segment_matches(token: str, needle: str) -> bool:
    """Segment-bounded substring match (delimiters: ``. / _ - :``)."""
    lowered = token.lower()
    if needle not in lowered:
        return False
    idx = lowered.find(needle)
    while idx != -1:
        before_ok = idx == 0 or lowered[idx - 1] in "./_-:"
        after_pos = idx + len(needle)
        after_ok = after_pos == len(lowered) or lowered[after_pos] in "./_-:"
        if before_ok and after_ok:
            return True
        idx = lowered.find(needle, idx + 1)
    return False


def package_key_matches(token: str, key: str) -> bool:
    """True when ``token`` matches canonical package/root prefix ``key`` at segment boundary."""
    canon = canonical_root(token).lower().replace("-", "_")
    key_l = key.lower().replace("-", "_")
    if canon == key_l:
        return True
    if (
        canon.startswith(key_l + ".")
        or canon.startswith(key_l + "/")
        or canon.startswith(key_l + ":")
    ):
        return True
    return root_head(canon) == key_l


def is_request_call(rule: BoundaryRule, token: str) -> bool:
    """True when ``token``'s trailing ``Owner.method`` matches one of ``rule.request_calls``."""
    parts = token.split(".")
    for pattern in rule.request_calls:
        width = pattern.count(".") + 1
        if len(parts) >= width and fnmatch.fnmatchcase(".".join(parts[-width:]), pattern):
            return True
    return False


def rule_excludes(rule: BoundaryRule, lowered: str) -> bool:
    """True when lowercased ``lowered`` falls under one of the rule's ``match.exclude`` prefixes."""
    return any(
        lowered == ex or lowered.startswith((f"{ex}.", f"{ex}/", f"{ex}:", f"{ex}#"))
        for ex in rule.exclude
    )


def match_call_arg_rule(
    rule: BoundaryRule,
    callee: str,
    arg0_value: str,
    *,
    ecosystem: str | None = None,
) -> bool:
    """Return True if ``(callee, arg0_value)`` matches a ``call_arg`` boundary rule."""
    if rule.match_type != "call_arg" or not callee or not arg0_value:
        return False
    if ecosystem and rule.ecosystems and ecosystem.lower() not in rule.ecosystems:
        return False
    # Chained factories (``boto3.Session().client``) carry empty call parens in
    # the callee path; drop them so they match ``boto3.Session.client``.
    callee_l = callee.strip().lower().replace("()", "")
    if rule_excludes(rule, callee_l):
        return False
    if arg0_value.strip().lower() != rule.arg0.lower():
        return False
    return any(
        callee_l == (pat_l := pat.lower()) or callee_l.endswith(f".{pat_l}")
        for pat in rule.call_patterns
    )


def match_boundary_rule(rule: BoundaryRule, token: str, *, ecosystem: str | None = None) -> bool:
    """Return True if ``token`` matches ``rule`` (respecting ecosystem scoping if set)."""
    if not token:
        return False
    if ecosystem and rule.ecosystems and ecosystem.lower() not in rule.ecosystems:
        return False
    if rule_excludes(rule, token.lower()):
        return False
    if rule.match_type == "package":
        if rule.anchor == "root":
            return package_key_matches(token, rule.pattern)
        return segment_matches(token, rule.pattern.lower())
    if rule.match_type in ("token", "sink_token", "image"):
        if rule.anchor == "root":
            return package_key_matches(token, rule.pattern)
        return segment_matches(token, rule.pattern.lower())
    if rule.match_type == "terraform":
        return token.strip() == rule.pattern
    return False


def classify_with_rules(
    token: str,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...],
    *,
    ecosystem: str | None = None,
) -> BoundaryRule | None:
    """Classify a token against ``rules`` using longest package-rule precedence then tokens."""
    if not token:
        return None
    pkg_candidates = [
        r
        for r in rules
        if r.match_type == "package" and match_boundary_rule(r, token, ecosystem=ecosystem)
    ]
    if pkg_candidates:
        # Longest pattern first, preferring repo overrides over builtin on tie.
        pkg_candidates.sort(
            key=lambda r: (len(r.pattern), 1 if r.source == "repo" else 0),
            reverse=True,
        )
        return pkg_candidates[0]

    for rule in rules:
        if rule.match_type == "token" and match_boundary_rule(rule, token, ecosystem=ecosystem):
            return rule
    for rule in rules:
        if rule.match_type == "sink_token" and match_boundary_rule(
            rule, token, ecosystem=ecosystem
        ):
            return rule
    return None


def is_write_verb_name(token: str) -> bool:
    """True when ``token``'s tail names a write operation."""
    cleaned = token.rstrip("().")
    raw_tail = cleaned.rsplit(".", 1)[-1].rsplit("#", 1)[-1].rsplit("/", 1)[-1]
    if raw_tail.lower() in _WRITE_VERBS:
        return True
    tokens = [part.lower() for part in _IDENT_TOKEN_RE.findall(raw_tail)]
    if not tokens:
        return False
    if tokens[0] == "exec":
        return not (len(tokens) >= 2 and tokens[1] in _EXEC_READ_SUFFIXES)
    if tokens[0] == "execute":
        if len(tokens) >= 2 and tokens[1] in _EXECUTE_WRITE_SUFFIXES:
            return True
        return tokens[1:3] in (["large", "update"], ["non", "query"])
    if tokens[0] in _WRITE_VERBS:
        return True
    if tokens[0] in _COMPOUND_WRITE_PREFIXES:
        return len(tokens) >= 2 and tokens[1] in _WRITE_VERBS
    if tokens[0] == "find":
        if tokens[1:3] == ["one", "and"]:
            return len(tokens) >= 4 and tokens[3] in _WRITE_VERBS
        if tokens[1:2] == ["and"]:
            return len(tokens) >= 3 and tokens[2] in _WRITE_VERBS
    if tokens[0] == "get":
        return len(tokens) >= 3 and tokens[1] in ("and", "or") and tokens[2] in _WRITE_VERBS
    return False


def edge_kind_for_boundary_rule(token: str, rule: BoundaryRule) -> str:
    """Return ``reads``, ``writes``, or ``publishes`` from a boundary rule and callee token."""
    if rule.boundary_kind == "queue":
        return "publishes"
    if rule.kind == "external":
        return "writes"
    if rule.boundary_kind == "vector_store":
        return "reads"
    if is_write_verb_name(token):
        return "writes"
    return "reads"


def _short_name(name: str) -> str:
    return name.rsplit(".", 1)[-1].split("#")[0]


def _regex_start_anchored(regex_text: str) -> bool:
    """True when a JS regex literal (``/^.../flags``) or pattern string starts with ``^``."""
    s = regex_text.strip()
    if s.startswith("/") and s.rfind("/") > 0:
        s = s[1 : s.rfind("/")]
    return s.startswith("^")


def _normalize_regex_route(regex_text: str) -> str:
    """Normalise a JS/Python route regex like ``^/api/accounts/([\\w-]+)(/refresh)?$``."""
    s = regex_text.strip()
    if s.startswith("/") and len(s) > 1:
        # Strip JS /.../flags wrapper
        last_slash = s.rfind("/")
        if last_slash > 0:
            s = s[1:last_slash]
    s = s.replace("\\/", "/")
    if s.startswith("^"):
        s = s[1:]
    if s.endswith("$"):
        s = s[:-1]
    # Drop trailing optional path suffix groups such as (/refresh)?
    s = re.sub(r"\(\/[^()]+\)\?$", "", s)
    # Replace remaining capture/non-capture groups with :id placeholder.
    s = re.sub(r"\([^)]+\)\??", ":id", s)
    s = re.sub(r"//+", "/", s)
    if not s.startswith("/"):
        s = "/" + s
    return s


def _parse_json_any(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str) and raw:
        import json

        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None
    return None


def _parse_compare_payload(fact: dict[str, Any]) -> dict[str, Any]:
    loaded = _parse_json_any(fact.get("args_json"))
    return loaded if isinstance(loaded, dict) else {}


def _parse_args_list(fact: dict[str, Any]) -> list[dict[str, Any]]:
    loaded = _parse_json_any(fact.get("args_json"))
    if isinstance(loaded, list):
        return [item for item in loaded if isinstance(item, dict)]
    if isinstance(loaded, dict) and isinstance(loaded.get("args"), list):
        return [item for item in loaded["args"] if isinstance(item, dict)]
    return []


def _parse_extra_dict(fact: dict[str, Any]) -> dict[str, Any]:
    loaded = _parse_json_any(fact.get("extra_json"))
    return loaded if isinstance(loaded, dict) else {}


def _enclosing_real_symbol(
    real_symbols_by_file: dict[str, list[dict[str, Any]]],
    file_path: str,
    line: int,
    col: int | None = None,
) -> dict[str, Any] | None:
    best: dict[str, Any] | None = None
    best_span: tuple[int, int] | None = None
    for sym in real_symbols_by_file.get(file_path, []):
        sline = sym.get("start_line")
        eline = sym.get("end_line") or sline
        if sline is None or not (sline <= line <= eline):
            continue
        scol = sym.get("start_col")
        ecol = sym.get("end_col")
        if (
            col is not None
            and scol is not None
            and ecol is not None
            and sline == eline
            and not (scol <= col <= ecol)
        ):
            continue
        span = (
            eline - sline,
            (ecol - scol) if (scol is not None and ecol is not None and sline == eline) else 10**6,
        )
        if best is None or span < best_span:  # type: ignore[operator]
            best = sym
            best_span = span
    return best


def _eval_inherits_rule(
    rule: EntrypointRule,
    symbols: list[dict[str, Any]],
    symbol_relations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    target_base = rule.match["inherits"]
    method_filter = rule.match.get("method")
    target_lower = target_base.lower()

    implementing_classes: set[str] = set()
    for rel in symbol_relations:
        if rel.get("kind") not in ("implements", "extends"):
            continue
        to_fq = str(rel.get("target_fqname") or "")
        to_short = _short_name(to_fq).lower()
        if to_fq.lower() == target_lower or to_short == target_lower:
            from_fq = str(rel.get("source_fqname") or "")
            if from_fq:
                implementing_classes.add(from_fq)

    if not implementing_classes:
        return []

    by_fq = {s["fqname"]: s for s in symbols if s.get("fqname")}
    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    # Methods belonging to any implementing class via parent_fqname or fqname prefix.
    for sym in sorted(
        symbols, key=lambda s: (s.get("file_path", ""), s.get("start_line", 0), s.get("fqname", ""))
    ):
        kind = sym.get("kind")
        if kind not in ("method", "function"):
            continue
        fq = sym.get("fqname") or ""
        parent_fq = sym.get("parent_fqname") or ""
        owner_fq: str | None = None
        if parent_fq in implementing_classes:
            owner_fq = parent_fq
        else:
            for cls_fq in implementing_classes:
                if fq.startswith(cls_fq + "."):
                    owner_fq = cls_fq
                    break
        if owner_fq is None:
            continue
        name = sym.get("name") or _short_name(fq)
        if method_filter and name != method_filter:
            continue
        owner_sym = by_fq.get(owner_fq)
        unit_id = sym.get("unit_id") or (owner_sym.get("unit_id") if owner_sym else None)
        ep_id = f"ep:{rule.entry_kind}:{fq}"
        if ep_id in seen_ids:
            continue
        seen_ids.add(ep_id)
        entries.append(
            {
                "id": ep_id,
                "kind": rule.entry_kind,
                "name": fq,
                "method": None,
                "path_or_topic": rule.label or target_base,
                "route_or_trigger": rule.label or target_base,
                "symbol_fqname": fq,
                "file_path": sym["file_path"],
                "line": sym["start_line"],
                "col": sym.get("start_col"),
                "auth_symbols_json": "[]",
                "confidence": rule.confidence,
                "rule_id": stored_rule_id(rule),
                "unit_id": unit_id,
            }
        )
    return entries


def _resolve_call_fact_fqs(
    fact: dict[str, Any],
    symbols_by_fq: dict[str, dict[str, Any]],
    short_to_fqs: dict[str, list[str]],
    imported_fqs: dict[str, set[str]],
) -> list[str]:
    """Resolve a call/register fact to known callee fqnames without receiver collisions."""
    name_fq = str(fact.get("name_fqname") or "").strip()
    if name_fq:
        return [name_fq] if name_fq in symbols_by_fq else []
    if str(fact.get("receiver_text") or "").strip():
        return []
    callee = str(fact.get("name_text") or "").strip()
    if not callee or "." in callee:
        return []
    fpath = fact["file_path"]
    file_imported = imported_fqs.get(fpath, ())
    return [
        cand
        for cand in short_to_fqs.get(_short_name(callee), ())
        if symbols_by_fq[cand].get("file_path") == fpath or cand in file_imported
    ]


def _eval_route_literal_rule(
    rule: EntrypointRule,
    files: list[dict[str, Any]],
    symbols: list[dict[str, Any]],
    facts: list[dict[str, Any]],
    *,
    http_wrapper_fqnames: set[str] | None = None,
    references: list[dict[str, Any]] | None = None,
    include_tests: bool = False,
    scope_options: ScopeOptions | None = None,
) -> list[dict[str, Any]]:
    """Server-scoped route-literal entrypoint discovery from ``compare`` facts."""
    # Identify excluded files (tests, frontend extensions, or files importing react/vue/svelte).
    excluded_files: set[str] = {
        f["file_path"]
        for f in files
        if not in_scope_for_entrypoints(f["file_path"], include_tests, scope_options=scope_options)
        or f["file_path"].lower().endswith(_FRONTEND_EXTS)
    }
    for fact in facts:
        if fact.get("kind") != "import":
            continue
        payload = _parse_compare_payload(fact)
        croot = str(payload.get("canonical_root") or fact.get("name_text") or "").lower()
        if root_head(croot) in _FRONTEND_IMPORTS:
            excluded_files.add(fact["file_path"])

    # Index non-synthetic callable symbols by file for enclosing function lookup.
    real_by_file: dict[str, list[dict[str, Any]]] = {}
    symbols_by_fq: dict[str, dict[str, Any]] = {}
    for s in symbols:
        if s.get("fqname"):
            symbols_by_fq[s["fqname"]] = s
        if s.get("kind") in ("function", "method"):
            real_by_file.setdefault(s["file_path"], []).append(s)

    # Seed server listener files and the handler symbols passed to them.
    server_fqs: set[str] = set()
    server_listener_files: set[str] = set()
    server_files_with_toplevel_listener: set[str] = set()
    short_to_fqs: dict[str, list[str]] = {}
    for fq, sym in symbols_by_fq.items():
        if sym.get("kind") in ("function", "method"):
            short_to_fqs.setdefault(sym.get("name") or _short_name(fq), []).append(fq)

    for fact in facts:
        fpath = fact["file_path"]
        if fpath in excluded_files:
            continue
        kind = fact.get("kind")
        if kind not in ("call", "register"):
            continue
        callee = str(fact.get("name_text") or "").strip()
        receiver = str(fact.get("receiver_text") or "").strip()
        full_callee = f"{receiver}.{callee}".lower() if receiver else callee.lower()
        callee_low = callee.lower()
        enclosing = _enclosing_real_symbol(real_by_file, fpath, fact["line"], fact.get("col"))

        is_listener = (
            callee_low in SERVER_LISTENER_CALLEES
            or full_callee in SERVER_LISTENER_CALLEES
            or any(full_callee.endswith("." + lc) for lc in SERVER_LISTENER_CALLEES)
        )
        if not is_listener:
            continue
        server_listener_files.add(fpath)
        if enclosing is not None:
            server_fqs.add(enclosing["fqname"])
        else:
            server_files_with_toplevel_listener.add(fpath)
        # Direct ref or inline callback passed to listener.
        for arg in _parse_args_list(fact):
            if arg.get("kind") == "inline_callable" and arg.get("line"):
                target_sym = _enclosing_real_symbol(
                    real_by_file, fpath, int(arg["line"]), arg.get("col")
                )
                if target_sym is not None:
                    server_fqs.add(target_sym["fqname"])
            elif arg.get("kind") == "ref":
                ref_fq = arg.get("ref_fqname") or ""
                if ref_fq in symbols_by_fq:
                    server_fqs.add(ref_fq)
                else:
                    txt = str(arg.get("text") or "").strip()
                    for cand in short_to_fqs.get(_short_name(txt), ()):
                        server_fqs.add(cand)

    # Server files reachable (directly or transitively) through the import graph from a
    # listener-bearing file. No package/module-root restriction: root-level entry files,
    # layered app -> router -> dispatch chains and monorepo ``../shared`` imports all count.
    import_targets: dict[str, set[str]] = {}
    imported_fqs: dict[str, set[str]] = {}
    for ref in references or ():
        if ref.get("ref_kind") != "import":
            continue
        target_fq = str(ref.get("symbol_fqname") or "")
        target_sym = symbols_by_fq.get(target_fq)
        if target_sym is None:
            continue
        src = str(ref.get("file_path") or "")
        dst = str(target_sym.get("file_path") or "")
        if src:
            imported_fqs.setdefault(src, set()).add(target_fq)
        if src and dst and src != dst:
            import_targets.setdefault(src, set()).add(dst)

    server_import_files: set[str] = set()
    queue = sorted(server_listener_files)
    server_import_files.update(queue)
    while queue:
        cur = queue.pop(0)
        for nxt in sorted(import_targets.get(cur, ())):
            if nxt in server_import_files or nxt in excluded_files:
                continue
            server_import_files.add(nxt)
            queue.append(nxt)

    # Also treat top-level module-scope calls inside files owning a top-level listener as seeds.
    if server_files_with_toplevel_listener:
        for fact in facts:
            if fact["file_path"] not in server_files_with_toplevel_listener:
                continue
            if fact.get("kind") not in ("call", "register"):
                continue
            if (
                _enclosing_real_symbol(
                    real_by_file, fact["file_path"], fact["line"], fact.get("col")
                )
                is not None
            ):
                continue
            for cand in _resolve_call_fact_fqs(fact, symbols_by_fq, short_to_fqs, imported_fqs):
                server_fqs.add(cand)
            for arg in _parse_args_list(fact):
                if arg.get("kind") == "ref":
                    r_fq = arg.get("ref_fqname") or ""
                    if r_fq in symbols_by_fq:
                        server_fqs.add(r_fq)
                    elif arg.get("text") in short_to_fqs:
                        server_fqs.add(short_to_fqs[arg["text"]][0])

    # Build call-graph reachability from server_fqs so layered helper functions
    # invoked by server handlers remain eligible even without a request-object LHS prefix.
    call_adj: dict[str, set[str]] = {}
    for ref in references or ():
        if ref.get("ref_kind") != "call":
            continue
        callee_fq = str(ref.get("symbol_fqname") or "")
        if callee_fq not in symbols_by_fq:
            continue
        caller_sym = _enclosing_real_symbol(
            real_by_file,
            str(ref.get("file_path") or ""),
            int(ref.get("line") or 0),
            ref.get("col"),
        )
        if caller_sym is not None:
            call_adj.setdefault(caller_sym["fqname"], set()).add(callee_fq)
    for fact in facts:
        if fact.get("kind") not in ("call", "register") or fact["file_path"] in excluded_files:
            continue
        caller_sym = _enclosing_real_symbol(
            real_by_file, fact["file_path"], fact["line"], fact.get("col")
        )
        if caller_sym is None:
            continue
        caller_fq = caller_sym["fqname"]
        for cand in _resolve_call_fact_fqs(fact, symbols_by_fq, short_to_fqs, imported_fqs):
            call_adj.setdefault(caller_fq, set()).add(cand)
        for arg in _parse_args_list(fact):
            if arg.get("kind") == "ref":
                r_fq = arg.get("ref_fqname") or ""
                if r_fq in symbols_by_fq:
                    call_adj.setdefault(caller_fq, set()).add(r_fq)

    reachable_server_fqs: set[str] = set(server_fqs)
    rq = sorted(reachable_server_fqs)
    while rq:
        cur_fq = rq.pop(0)
        for nxt_fq in call_adj.get(cur_fq, ()):
            if nxt_fq not in reachable_server_fqs:
                reachable_server_fqs.add(nxt_fq)
                rq.append(nxt_fq)

    # Index compare facts by file -> cond_id and guard spans.
    file_unit = {f["file_path"]: f.get("unit_id") for f in files}
    compares_by_file: dict[str, list[dict[str, Any]]] = {}
    for fact in facts:
        if fact.get("kind") != "compare" or fact["file_path"] in excluded_files:
            continue
        payload = _parse_compare_payload(fact)
        compares_by_file.setdefault(fact["file_path"], []).append({**fact, "_payload": payload})

    wrapper_fqs = http_wrapper_fqnames or set()
    entries: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int, str, str]] = set()

    for fpath in sorted(compares_by_file):
        file_comps = compares_by_file[fpath]
        by_cond_id: dict[str, list[dict[str, Any]]] = {}
        method_compares: list[dict[str, Any]] = []
        path_compares: list[dict[str, Any]] = []
        is_js = fpath.lower().endswith(_JS_EXTS)

        for comp in file_comps:
            pl = comp["_payload"]
            cid = str(pl.get("cond_id") or "")
            if cid:
                by_cond_id.setdefault(cid, []).append(comp)
            lhs = str(pl.get("lhs") or "").strip()
            op_kind = str(pl.get("op_kind") or "")
            literal = pl.get("literal")
            if op_kind not in ("eq", "prefix", "regex") or not isinstance(literal, str):
                continue
            if _METHOD_LHS_RE.search(lhs) and op_kind == "eq":
                method_compares.append(comp)
                continue
            if not _PATH_LHS_RE.search(lhs):
                continue
            # JS exec/test/match/search have substring-search semantics, so an
            # unanchored regex extracts a fragment from a URL (e.g. a curl/URL parser's
            # /organizations\/([^/]+)/) rather than matching a whole request path.
            if op_kind == "regex" and is_js and not _regex_start_anchored(literal):
                continue
            norm_lit = _normalize_regex_route(literal) if op_kind == "regex" else literal.strip()
            if not norm_lit.startswith("/"):
                continue
            # Ignore generic slash-ended prefix guards like startsWith('/api/').
            if op_kind == "prefix" and len(norm_lit) > 1 and norm_lit.endswith("/"):
                continue
            comp["_route_path"] = norm_lit
            path_compares.append(comp)

        for comp in path_compares:
            pl = comp["_payload"]
            g_start = pl.get("guard_start_line")
            g_end = pl.get("guard_end_line")
            if g_start is None or g_end is None:
                continue  # Must guard an `if` span per spec.
            enclosing = _enclosing_real_symbol(real_by_file, fpath, comp["line"], comp.get("col"))
            if enclosing is not None:
                enc_fq = enclosing["fqname"]
                if enc_fq in wrapper_fqs:
                    continue
                if enc_fq not in server_fqs and fpath not in server_listener_files:
                    if fpath not in server_import_files:
                        continue
                    lhs_low = str(pl.get("lhs") or "").strip().lower()
                    if not (
                        lhs_low.startswith(_REQUEST_LHS_PREFIXES) or enc_fq in reachable_server_fqs
                    ):
                        continue
            elif fpath not in server_files_with_toplevel_listener:
                if fpath not in server_import_files:
                    continue
                lhs_low = str(pl.get("lhs") or "").strip().lower()
                if not lhs_low.startswith(_REQUEST_LHS_PREFIXES):
                    continue

            cid = str(pl.get("cond_id") or "")
            parent_ids = set(pl.get("parent_cond_ids") or ())
            route_path: str = comp["_route_path"]

            # Sibling or enclosing method comparisons.
            methods_found: list[tuple[str, int, int, int | None]] = []
            for mc in method_compares:
                mpl = mc["_payload"]
                mc_cid = str(mpl.get("cond_id") or "")
                mc_lit = str(mpl.get("literal") or "").upper()
                if not mc_lit:
                    continue
                if mc_cid and (mc_cid == cid or mc_cid in parent_ids):
                    methods_found.append((mc_lit, int(g_start), int(g_end), pl.get("guard_col")))

            # For regex route guards (`if (m) { if (... method === 'POST') ... }`),
            # also check inner method-only comparisons nested inside this guard's span.
            if not methods_found and pl.get("op_kind") == "regex":
                for mc in method_compares:
                    mpl = mc["_payload"]
                    mg_start = mpl.get("guard_start_line")
                    mg_end = mpl.get("guard_end_line")
                    mc_lit = str(mpl.get("literal") or "").upper()
                    if not mc_lit or mg_start is None or mg_end is None:
                        continue
                    mc_parents = set(mpl.get("parent_cond_ids") or ())
                    if int(g_start) <= int(mg_start) <= int(g_end) and (
                        not cid or cid in mc_parents or int(mg_start) > int(g_start)
                    ):
                        # Check that no tighter path comparison exists inside this sub-branch
                        methods_found.append(
                            (mc_lit, int(mg_start), int(mg_end), mpl.get("guard_col"))
                        )

            if not methods_found:
                methods_found = [("ANY", int(g_start), int(g_end), pl.get("guard_col"))]

            for method_name, span_start, span_end, span_col in methods_found:
                ep_id = f"ep:{method_name}:{route_path}"
                dedup_key = (ep_id, fpath, span_start, method_name, route_path)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                unit_id = (enclosing.get("unit_id") if enclosing else None) or file_unit.get(fpath)
                block_fqname = f"<block>:{fpath}:{span_start}:{span_end}:{method_name}:{route_path}"
                entries.append(
                    {
                        "id": ep_id,
                        "kind": rule.entry_kind,
                        "name": f"{method_name} {route_path}",
                        "method": None if method_name == "ANY" else method_name,
                        "path_or_topic": route_path,
                        "route_or_trigger": route_path,
                        "symbol_fqname": block_fqname,
                        "file_path": fpath,
                        "line": span_start,
                        "col": span_col,
                        "block_end_line": span_end,
                        "auth_symbols_json": "[]",
                        "confidence": rule.confidence,
                        "rule_id": stored_rule_id(rule),
                        "unit_id": unit_id,
                    }
                )
    return entries


def _eval_custom_fact_entrypoint_rule(
    rule: EntrypointRule,
    files: list[dict[str, Any]],
    symbols: list[dict[str, Any]],
    facts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Evaluate user-supplied ``decorator``/``callee`` rules from ``.arch-indexer.toml``."""
    match = rule.match
    file_unit = {f["file_path"]: f.get("unit_id") for f in files}
    real_by_file: dict[str, list[dict[str, Any]]] = {}
    for sym in symbols:
        if sym.get("kind") in ("function", "method"):
            real_by_file.setdefault(sym["file_path"], []).append(sym)

    target_decorator = match.get("decorator") or (
        match.get("name") if match.get("fact") == "decorator" else None
    )
    target_callee = match.get("callee")

    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for fact in facts:
        fpath = fact["file_path"]
        fkind = fact.get("kind")
        if target_decorator and fkind == "decorator":
            fname = str(fact.get("name_text") or "")
            if fname != target_decorator and not fname.endswith("." + target_decorator):
                continue
            extra = _parse_extra_dict(fact)
            target_line = int(extra.get("target_line") or fact["line"])
            enc = _enclosing_real_symbol(real_by_file, fpath, target_line)
            if enc is None:
                continue
            route_or_label = None
            for arg in _parse_args_list(fact):
                if arg.get("kind") == "literal" and isinstance(arg.get("text"), str):
                    route_or_label = arg["text"].strip("\"'")
                    break
            topic = route_or_label or rule.label or enc["fqname"]
            ep_id = f"ep:{rule.entry_kind}:{enc['fqname']}"
            if ep_id in seen_ids:
                continue
            seen_ids.add(ep_id)
            entries.append(
                {
                    "id": ep_id,
                    "kind": rule.entry_kind,
                    "name": enc["fqname"],
                    "method": None,
                    "path_or_topic": topic,
                    "route_or_trigger": topic,
                    "symbol_fqname": enc["fqname"],
                    "file_path": fpath,
                    "line": enc["start_line"],
                    "col": enc.get("start_col"),
                    "auth_symbols_json": "[]",
                    "confidence": rule.confidence,
                    "rule_id": stored_rule_id(rule),
                    "unit_id": enc.get("unit_id") or file_unit.get(fpath),
                }
            )
        elif target_callee and fkind in ("call", "register"):
            fname = str(fact.get("name_text") or "")
            receiver = str(fact.get("receiver_text") or "")
            full = f"{receiver}.{fname}" if receiver else fname
            if (
                fname != target_callee
                and full != target_callee
                and not full.endswith("." + target_callee)
            ):
                continue
            target_sym = None
            topic = None
            for arg in _parse_args_list(fact):
                if arg.get("kind") == "literal" and isinstance(arg.get("text"), str) and not topic:
                    topic = arg["text"].strip("\"'")
                elif (
                    arg.get("kind") == "inline_callable" and arg.get("line") and target_sym is None
                ):
                    target_sym = _enclosing_real_symbol(
                        real_by_file, fpath, int(arg["line"]), arg.get("col")
                    )
                elif arg.get("kind") == "ref" and target_sym is None:
                    ref_fq = arg.get("ref_fqname") or ""
                    for s in symbols:
                        if s.get("fqname") == ref_fq or s.get("name") == arg.get("text"):
                            target_sym = s
                            break
            if target_sym is None:
                target_sym = _enclosing_real_symbol(
                    real_by_file, fpath, fact["line"], fact.get("col")
                )
            if target_sym is None:
                continue
            ep_id = f"ep:{rule.entry_kind}:{target_sym['fqname']}"
            if ep_id in seen_ids:
                continue
            seen_ids.add(ep_id)
            entries.append(
                {
                    "id": ep_id,
                    "kind": rule.entry_kind,
                    "name": target_sym["fqname"],
                    "method": None,
                    "path_or_topic": topic or rule.label or target_sym["fqname"],
                    "route_or_trigger": topic or rule.label or target_sym["fqname"],
                    "symbol_fqname": target_sym["fqname"],
                    "file_path": fpath,
                    "line": target_sym["start_line"],
                    "col": target_sym.get("start_col"),
                    "auth_symbols_json": "[]",
                    "confidence": rule.confidence,
                    "rule_id": stored_rule_id(rule),
                    "unit_id": target_sym.get("unit_id") or file_unit.get(fpath),
                }
            )
    return entries


def _resolve_http_context_handler(
    arg1: dict[str, Any],
    fpath: str,
    symbols: list[dict[str, Any]],
    real_by_file: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    if arg1.get("kind") != "ref":
        return None
    ref_fq = arg1.get("ref_fqname") or ""
    if ref_fq:
        for s in symbols:
            if s.get("fqname") == ref_fq:
                return s
    short = str(arg1.get("text") or "").rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    if short:
        for s in real_by_file.get(fpath, []):
            if s.get("name") == short or str(s.get("fqname") or "").endswith("." + short):
                return s
    return None


def _infer_http_verbs(compares: list[dict[str, Any]], span_start: int, span_end: int) -> list[str]:
    verbs: list[str] = []
    for comp in compares:
        line = comp.get("line")
        if line is None or not (span_start <= int(line) <= span_end):
            continue
        pl = comp["_payload"]
        lhs = str(pl.get("lhs") or "").strip()
        lit = pl.get("literal")
        verb = lit.strip().upper() if isinstance(lit, str) else ""
        if (
            pl.get("op_kind") == "eq"
            and _HTTP_CONTEXT_METHOD_LHS_RE.search(lhs)
            and verb in _STANDARD_HTTP_VERBS
            and verb not in verbs
        ):
            verbs.append(verb)
    return verbs or ["ANY"]


def _eval_http_context_rule(
    rule: EntrypointRule,
    files: list[dict[str, Any]],
    symbols: list[dict[str, Any]],
    facts: list[dict[str, Any]],
    *,
    include_tests: bool = False,
    scope_options: ScopeOptions | None = None,
) -> list[dict[str, Any]]:
    """Evaluate JDK ``HttpServer.createContext(route, handler)`` entrypoint rules."""
    excluded = {
        f["file_path"]
        for f in files
        if not in_scope_for_entrypoints(f["file_path"], include_tests, scope_options=scope_options)
    }
    file_unit = {f["file_path"]: f.get("unit_id") for f in files}
    real_by_file: dict[str, list[dict[str, Any]]] = {}
    for sym in symbols:
        if sym.get("kind") in ("function", "method"):
            real_by_file.setdefault(sym["file_path"], []).append(sym)
    compares_by_file: dict[str, list[dict[str, Any]]] = {}
    for fact in facts:
        if fact.get("kind") == "compare" and fact["file_path"] not in excluded:
            compares_by_file.setdefault(fact["file_path"], []).append(
                {**fact, "_payload": _parse_compare_payload(fact)}
            )

    target_callee = rule.match.get("callee") or "createContext"
    entries: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int, str, str]] = set()
    for fact in facts:
        fpath = fact["file_path"]
        if fpath in excluded or fact.get("kind") not in ("call", "register"):
            continue
        fname, rec = (
            str(fact.get("name_text") or "").strip(),
            str(fact.get("receiver_text") or "").strip(),
        )
        full = f"{rec}.{fname}" if rec else fname
        if (
            fname != target_callee
            and full != target_callee
            and not full.endswith("." + target_callee)
        ):
            continue
        args = _parse_args_list(fact)
        if (
            len(args) < 2
            or args[0].get("kind") != "literal"
            or not isinstance(args[0].get("text"), str)
        ):
            continue
        route = args[0]["text"].strip("\"'").strip()
        if not route.startswith("/") or args[1].get("kind") not in ("ref", "inline_callable"):
            continue

        resolved_sym = _resolve_http_context_handler(args[1], fpath, symbols, real_by_file)
        if args[1].get("kind") == "inline_callable":
            span_start = int(args[1].get("line") or fact["line"])
            span_end = int(args[1].get("end_line") or fact.get("end_line") or span_start)
            verbs = _infer_http_verbs(compares_by_file.get(fpath, []), span_start, span_end)
            target_sym = _enclosing_real_symbol(
                real_by_file,
                fpath,
                span_start,
                args[1].get("col") if args[1].get("line") else fact.get("col"),
            )
        elif resolved_sym is not None:
            span_start = int(resolved_sym["start_line"])
            span_end = int(resolved_sym.get("end_line") or span_start)
            verbs = _infer_http_verbs(
                compares_by_file.get(resolved_sym["file_path"], []), span_start, span_end
            )
            target_sym = resolved_sym
        else:
            verbs = ["ANY"]
            target_sym = _enclosing_real_symbol(real_by_file, fpath, fact["line"], fact.get("col"))

        unit_id = (target_sym.get("unit_id") if target_sym else None) or file_unit.get(fpath)
        for verb in verbs:
            ep_id = f"ep:{verb}:{route}"
            dedup_key = (ep_id, fpath, int(fact["line"]), verb, route)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            entries.append(
                {
                    "id": ep_id,
                    "kind": rule.entry_kind,
                    "name": f"{verb} {route}",
                    "method": None if verb == "ANY" else verb,
                    "path_or_topic": route,
                    "route_or_trigger": route,
                    "symbol_fqname": target_sym["fqname"] if target_sym else None,
                    "file_path": fpath,
                    "line": fact["line"],
                    "col": fact.get("col"),
                    "auth_symbols_json": "[]",
                    "confidence": rule.confidence,
                    "rule_id": stored_rule_id(rule),
                    "unit_id": unit_id,
                }
            )
    return entries


def evaluate_entrypoint_rules(
    rules: list[EntrypointRule] | tuple[EntrypointRule, ...],
    *,
    files: list[dict[str, Any]],
    symbols: list[dict[str, Any]],
    symbol_relations: list[dict[str, Any]],
    facts: list[dict[str, Any]],
    existing_entrypoints: list[dict[str, Any]] | None = None,
    http_wrapper_fqnames: set[str] | None = None,
    references: list[dict[str, Any]] | None = None,
    include_tests: bool = False,
    scope_options: ScopeOptions | None = None,
) -> list[dict[str, Any]]:
    """Run TOML entrypoint rules and return newly discovered entrypoint rows."""
    existing_ids = {ep.get("id") for ep in (existing_entrypoints or ()) if ep.get("id")}
    existing_slots = {
        (
            ep.get("file_path"),
            ep.get("line"),
            ep.get("kind"),
            ep.get("method"),
            ep.get("path_or_topic") or ep.get("route_or_trigger"),
        )
        for ep in (existing_entrypoints or ())
    }
    discovered: list[dict[str, Any]] = []
    for rule in rules:
        m = rule.match
        if "inherits" in m:
            rows = _eval_inherits_rule(rule, symbols, symbol_relations)
        elif m.get("fact") == "compare" and m.get("rule") == "route-literal-compare":
            rows = _eval_route_literal_rule(
                rule,
                files,
                symbols,
                facts,
                http_wrapper_fqnames=http_wrapper_fqnames,
                references=references,
                include_tests=include_tests,
                scope_options=scope_options,
            )
        elif m.get("rule") == "http-context-register":
            rows = _eval_http_context_rule(
                rule,
                files,
                symbols,
                facts,
                include_tests=include_tests,
                scope_options=scope_options,
            )
        else:
            rows = _eval_custom_fact_entrypoint_rule(rule, files, symbols, facts)
        for row in rows:
            slot = (
                row.get("file_path"),
                row.get("line"),
                row.get("kind"),
                row.get("method"),
                row.get("path_or_topic"),
            )
            if row["id"] in existing_ids or slot in existing_slots:
                continue
            existing_ids.add(row["id"])
            existing_slots.add(slot)
            discovered.append(row)
    return discovered
