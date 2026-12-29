# SPDX-License-Identifier: FSL-1.1-ALv2
"""Rules mapping call tokens, container images, and Terraform resources to boundaries."""

from __future__ import annotations

import re
from operator import attrgetter
from typing import Any

from arch_indexer.core.packages import canonical_root, is_host_root, root_head
from arch_indexer.core.rule_engine import (
    BoundaryRule,
    is_write_verb_name,
    load_builtin_boundary_rules,
    match_call_arg_rule,
    rule_excludes,
    stored_rule_id,
)

BUILTIN_BOUNDARY_RULES: tuple[BoundaryRule, ...] = load_builtin_boundary_rules()

PACKAGE_STORE_RULES: dict[str, tuple[str, str, str]] = {}
DATA_STORE_RULES: dict[str, tuple[str, str, str]] = {}
PACKAGE_SINK_RULES: dict[str, tuple[str, str, str]] = {}
EXTERNAL_SINK_RULES: dict[str, tuple[str, str, str]] = {}
TERRAFORM_RULES: dict[str, tuple[str, str, str]] = {}

for _rule in BUILTIN_BOUNDARY_RULES:
    _val = (_rule.boundary_kind, _rule.canonical, _rule.label)
    if _rule.kind == "data_store" and _rule.match_type == "package":
        PACKAGE_STORE_RULES[_rule.pattern] = _val
    elif _rule.kind == "data_store" and _rule.match_type == "token":
        DATA_STORE_RULES[_rule.pattern] = _val
    elif _rule.kind == "external" and _rule.match_type == "package":
        PACKAGE_SINK_RULES[_rule.pattern] = _val
    elif _rule.kind == "external" and _rule.match_type == "sink_token":
        EXTERNAL_SINK_RULES[_rule.pattern] = _val
    elif _rule.match_type == "terraform":
        TERRAFORM_RULES[_rule.pattern] = _val

_VECTOR_WRITE_VERBS = (
    "save_local",
    "add_documents",
    "add_texts",
    "from_documents",
    "from_texts",
    "upsert",
    "persist",
)

_DELIMITERS = (".", "/", ":", "#")
_SPLIT_DOT_RE = re.compile(r"[./@-]")
_SPLIT_WORD_RE = re.compile(r"[._/@:-]")


def _matches_segments(
    fragment: str,
    lowered: str,
    segments: list[str],
    *,
    allow_prefix: bool,
) -> bool:
    if "." in fragment:
        return fragment in lowered
    for segment in segments:
        if segment == fragment:
            return True
        if allow_prefix and len(fragment) >= 4 and segment.startswith(fragment):
            return True
    return False


def _matches(
    fragment: str,
    lowered: str,
    *,
    allow_prefix: bool,
    split_words: bool = False,
) -> bool:
    """Match a rule fragment against dotted identifiers without short-fragment noise."""
    if "." in fragment:
        return fragment in lowered
    splitter = _SPLIT_WORD_RE if split_words else _SPLIT_DOT_RE
    return _matches_segments(fragment, lowered, splitter.split(lowered), allow_prefix=allow_prefix)


def _package_key_matches(
    key: str,
    root: str,
    lowered: str,
    delim_prefixes: tuple[str, ...] | None = None,
) -> bool:
    """Anchored, boundary-delimited match of a package key; never a bare ``startswith``."""
    if is_host_root(root) and "/" not in key:
        return False
    if root == key or root.startswith((f"{key}.", f"{key}/")):
        return True
    prefixes = (
        delim_prefixes if delim_prefixes is not None else tuple(f"{key}{d}" for d in _DELIMITERS)
    )
    return lowered == key or lowered.startswith(prefixes)


def _rule_matches_ecosystem(rule: BoundaryRule, ecosystem: str | None, lowered: str = "") -> bool:
    """Ecosystem scoping plus ``match.exclude`` package prefixes (``lowered`` is the token)."""
    if lowered and rule.exclude and rule_excludes(rule, lowered):
        return False
    if not ecosystem or not rule.ecosystems:
        return True
    return ecosystem.lower() in rule.ecosystems


def _to_rule_tuple(r: BoundaryRule) -> tuple[str, str, str, str, str]:
    boundary = "datastore" if r.kind == "data_store" else "sink"
    return (boundary, r.boundary_kind, r.canonical, r.label, stored_rule_id(r))


def _pkg_rule_entry(r: BoundaryRule) -> tuple[BoundaryRule, str, tuple[str, ...], str]:
    # Tokens are compared lowercased, so class-anchored keys (``java.sql.DriverManager``)
    # need lowercased delimiter prefixes too.
    pattern = r.pattern.lower()
    return (r, pattern, tuple(f"{pattern}{d}" for d in _DELIMITERS), pattern.replace("-", "_"))


def _sort_pkg_rules(
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...],
) -> tuple[tuple[BoundaryRule, str, tuple[str, ...], str], ...]:
    ordered = sorted(
        rules,
        key=lambda r: (-len(r.pattern), -(1 if r.source == "repo" else 0)),
    )
    return tuple(_pkg_rule_entry(r) for r in ordered)


def _repo_first_key(rule: BoundaryRule) -> tuple[int, str]:
    return (0 if rule.source == "repo" else 1, rule.id)


class BoundaryRuleIndex:
    """Pre-indexed, memoized boundary classifier shared across one graph/dependency pass."""

    def __init__(
        self,
        rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
        *,
        max_memo_size: int | None = None,
    ) -> None:
        active_rules = BUILTIN_BOUNDARY_RULES if rules is None else tuple(rules)
        self._has_custom_rules = rules is not None
        self._max_memo_size = max_memo_size
        self._memo: dict[tuple[str, str | None], tuple[str, str, str, str, str] | None] = {}

        repo_rules = [r for r in active_rules if r.source == "repo"] if rules is not None else []
        self._repo_ds_pkg = _sort_pkg_rules(
            [r for r in repo_rules if r.kind == "data_store" and r.match_type == "package"]
        )
        self._repo_ext_pkg = _sort_pkg_rules(
            [r for r in repo_rules if r.kind == "external" and r.match_type == "package"]
        )

        self._ds_pkg = _sort_pkg_rules(
            [r for r in active_rules if r.kind == "data_store" and r.match_type == "package"]
        )
        self._ds_token = tuple(
            (r, r.pattern.lower())
            for r in sorted(
                (r for r in active_rules if r.kind == "data_store" and r.match_type == "token"),
                key=attrgetter("pattern"),
            )
        )
        self._ext_pkg = _sort_pkg_rules(
            [r for r in active_rules if r.kind == "external" and r.match_type == "package"]
        )

        sink_rules = sorted(
            (r for r in active_rules if r.kind == "external" and r.match_type == "sink_token"),
            key=attrgetter("pattern"),
        )
        self._ext_sink_nodot = tuple(
            (r, r.pattern.lower()) for r in sink_rules if "." not in r.pattern
        )
        self._ext_sink_dot = tuple(
            (
                r,
                r.pattern.lower(),
                tuple(f"{r.pattern.lower()}{d}" for d in _DELIMITERS),
            )
            for r in sink_rules
            if "." in r.pattern
        )
        self._repo_other_token = (
            tuple(
                (r, r.pattern.lower())
                for r in active_rules
                if r.source == "repo" and r.match_type == "token"
            )
            if rules is not None
            else ()
        )
        self._call_arg: tuple[BoundaryRule, ...] = tuple(
            sorted(
                (r for r in active_rules if r.match_type == "call_arg"),
                key=_repo_first_key,
            )
        )
        self._eco_buckets: dict[str, tuple[Any, ...]] = {}

    @staticmethod
    def _match_pkg_rules(
        entries: tuple[tuple[BoundaryRule, str, tuple[str, ...], str], ...],
        *,
        root: str,
        root_norm: str,
        root_head_norm: str,
        lowered: str,
        dot_segments: list[str] | None,
        ecosystem: str | None,
    ) -> tuple[BoundaryRule | None, list[str] | None]:
        root_is_host = is_host_root(root)
        for rule, pat_lower, delim_prefixes, pat_norm in entries:
            if not _rule_matches_ecosystem(rule, ecosystem, lowered):
                continue
            if rule.anchor == "root":
                matched = _package_key_matches(pat_lower, root, lowered, delim_prefixes) or (
                    not root_is_host
                    and (
                        root_norm == pat_norm
                        or root_head_norm == pat_norm
                        or root_norm.startswith((f"{pat_norm}.", f"{pat_norm}/", f"{pat_norm}:"))
                    )
                )
            else:
                if "." in pat_lower:
                    matched = pat_lower in lowered
                else:
                    if dot_segments is None:
                        dot_segments = _SPLIT_DOT_RE.split(lowered)
                    matched = _matches_segments(pat_lower, lowered, dot_segments, allow_prefix=True)
            if matched:
                return rule, dot_segments
        return None, dot_segments

    def _rules_for_eco(self, eco_lower: str) -> tuple[Any, ...]:
        bucket = self._eco_buckets.get(eco_lower)
        if bucket is not None:
            return bucket

        def _keep(r: BoundaryRule) -> bool:
            return not eco_lower or not r.ecosystems or eco_lower in r.ecosystems

        nodot_by_head: dict[str, list[BoundaryRule]] = {}
        for r, pat_lower in self._ext_sink_nodot:
            if _keep(r):
                nodot_by_head.setdefault(pat_lower, []).append(r)

        bucket = (
            tuple(e for e in self._repo_ds_pkg if _keep(e[0])),
            tuple(e for e in self._repo_ext_pkg if _keep(e[0])),
            tuple(e for e in self._ds_pkg if _keep(e[0])),
            tuple(e for e in self._ds_token if _keep(e[0])),
            tuple(e for e in self._ext_pkg if _keep(e[0])),
            {k: tuple(v) for k, v in nodot_by_head.items()},
            tuple(e for e in self._ext_sink_dot if _keep(e[0])),
            tuple(e for e in self._repo_other_token if _keep(e[0])),
        )
        self._eco_buckets[eco_lower] = bucket
        return bucket

    def _classify_uncached(
        self, token: str, ecosystem: str | None
    ) -> tuple[str, str, str, str, str] | None:
        eco_lower = (ecosystem or "").lower()
        if eco_lower == "cargo":
            token = token.replace("::", ".")
        elif eco_lower == "nuget" and "<" in token:
            token = token.split("<", 1)[0]
        lowered = token.lower()
        lang = "go" if eco_lower == "go" else None
        root = canonical_root(token, language=lang)
        root_norm = root.replace("-", "_")
        root_head_norm = root_head(root_norm)
        dot_segments: list[str] | None = None
        word_segments: list[str] | None = None
        (
            repo_ds_pkg,
            repo_ext_pkg,
            ds_pkg,
            ds_token,
            ext_pkg,
            ext_sink_nodot_by_head,
            ext_sink_dot,
            repo_other_token,
        ) = self._rules_for_eco(eco_lower)

        if self._has_custom_rules:
            if repo_ds_pkg:
                hit, dot_segments = self._match_pkg_rules(
                    repo_ds_pkg,
                    root=root,
                    root_norm=root_norm,
                    root_head_norm=root_head_norm,
                    lowered=lowered,
                    dot_segments=dot_segments,
                    ecosystem=ecosystem,
                )
                if hit is not None:
                    return _to_rule_tuple(hit)
            if repo_ext_pkg:
                hit, dot_segments = self._match_pkg_rules(
                    repo_ext_pkg,
                    root=root,
                    root_norm=root_norm,
                    root_head_norm=root_head_norm,
                    lowered=lowered,
                    dot_segments=dot_segments,
                    ecosystem=ecosystem,
                )
                if hit is not None:
                    return _to_rule_tuple(hit)

        hit, dot_segments = self._match_pkg_rules(
            ds_pkg,
            root=root,
            root_norm=root_norm,
            root_head_norm=root_head_norm,
            lowered=lowered,
            dot_segments=dot_segments,
            ecosystem=ecosystem,
        )
        if hit is not None:
            return _to_rule_tuple(hit)

        for r, pat_lower in ds_token:
            if not _rule_matches_ecosystem(r, ecosystem, lowered):
                continue
            if "." in pat_lower:
                if pat_lower in lowered:
                    return _to_rule_tuple(r)
            else:
                if word_segments is None:
                    word_segments = _SPLIT_WORD_RE.split(lowered)
                if _matches_segments(pat_lower, lowered, word_segments, allow_prefix=True):
                    return _to_rule_tuple(r)

        hit, dot_segments = self._match_pkg_rules(
            ext_pkg,
            root=root,
            root_norm=root_norm,
            root_head_norm=root_head_norm,
            lowered=lowered,
            dot_segments=dot_segments,
            ecosystem=ecosystem,
        )
        if hit is not None:
            return _to_rule_tuple(hit)

        head = root_head(root)
        for r in ext_sink_nodot_by_head.get(head, ()):
            if _rule_matches_ecosystem(r, ecosystem, lowered):
                return _to_rule_tuple(r)
        for r, pat_lower, delim_prefixes in ext_sink_dot:
            if not _rule_matches_ecosystem(r, ecosystem, lowered):
                continue
            if lowered == pat_lower or lowered.startswith(delim_prefixes):
                return _to_rule_tuple(r)

        if repo_other_token:
            for r, pat_lower in repo_other_token:
                if not _rule_matches_ecosystem(r, ecosystem, lowered):
                    continue
                if "." in pat_lower:
                    if pat_lower in lowered:
                        return _to_rule_tuple(r)
                else:
                    if word_segments is None:
                        word_segments = _SPLIT_WORD_RE.split(lowered)
                    if _matches_segments(pat_lower, lowered, word_segments, allow_prefix=True):
                        return _to_rule_tuple(r)
        return None

    def classify_token_rule(
        self, token: str, *, ecosystem: str | None = None
    ) -> tuple[str, str, str, str, str] | None:
        """Classify a symbol token with per-index memoization."""
        key = (token, ecosystem)
        if key in self._memo:
            return self._memo[key]
        result = self._classify_uncached(token, ecosystem)
        if self._max_memo_size is not None and len(self._memo) >= self._max_memo_size:
            self._memo.clear()
        self._memo[key] = result
        return result

    def classify_call_arg_rule(
        self, callee: str, arg0_value: str, *, ecosystem: str | None = None
    ) -> tuple[str, str, str, str, str] | None:
        """Classify a ``(callee, arg0_value)`` call site against ``call_arg`` rules."""
        for rule in self._call_arg:
            if match_call_arg_rule(rule, callee, arg0_value, ecosystem=ecosystem):
                return _to_rule_tuple(rule)
        return None


_BUILTIN_INDEX = BoundaryRuleIndex(max_memo_size=65536)


_CALL_ARG_EXAMPLE_RE = re.compile(r"^([A-Za-z0-9_./@-]+)\(([^)]*)\)$")


def parse_call_arg_example(expr: str) -> tuple[str, str] | None:
    """Parse an inline ``call_arg`` example string like ``boto3.client(dynamodb)``."""
    m = _CALL_ARG_EXAMPLE_RE.match(expr.strip())
    if not m:
        return None
    callee = m.group(1).strip()
    arg0 = m.group(2).strip().strip("\"'")
    if not callee or not arg0:
        return None
    return callee, arg0


def classify_call_arg_rule(
    callee: str,
    arg0_value: str,
    *,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    ecosystem: str | None = None,
    classifier: BoundaryRuleIndex | None = None,
) -> tuple[str, str, str, str, str] | None:
    """Classify a ``(callee, arg0_value)`` call site and return the rule tuple."""
    if classifier is not None:
        return classifier.classify_call_arg_rule(callee, arg0_value, ecosystem=ecosystem)
    if rules is None:
        return _BUILTIN_INDEX.classify_call_arg_rule(callee, arg0_value, ecosystem=ecosystem)
    return BoundaryRuleIndex(rules).classify_call_arg_rule(callee, arg0_value, ecosystem=ecosystem)


def classify_token_rule(
    token: str,
    *,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    ecosystem: str | None = None,
    classifier: BoundaryRuleIndex | None = None,
) -> tuple[str, str, str, str, str] | None:
    """Classify a symbol token and return ``(boundary, kind, canonical, label, rule_id)``."""
    if classifier is not None:
        return classifier.classify_token_rule(token, ecosystem=ecosystem)
    if rules is None:
        return _BUILTIN_INDEX.classify_token_rule(token, ecosystem=ecosystem)
    return BoundaryRuleIndex(rules).classify_token_rule(token, ecosystem=ecosystem)


def classify_token(
    token: str,
    *,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
    ecosystem: str | None = None,
) -> tuple[str, str, str, str] | None:
    """Classify a symbol token.

    Returns ``(boundary, kind, canonical, label)`` where boundary is
    ``datastore`` or ``sink``; ``None`` when no rule matches.
    """
    rule = classify_token_rule(token, rules=rules, ecosystem=ecosystem)
    return None if rule is None else rule[:4]


def classify_image(
    image: str,
    *,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
) -> tuple[str, str, str] | None:
    """Classify a container image name as a data store (image name is lowest priority)."""
    lowered = re.sub(r":[^/]*$", "", image.lower().split("@", 1)[0])
    active_rules = BUILTIN_BOUNDARY_RULES if rules is None else rules
    for r in active_rules:
        if r.match_type == "image" and _matches(
            r.pattern.lower(), lowered, allow_prefix=True, split_words=True
        ):
            return (r.boundary_kind, r.canonical, r.label)
    token_rules = sorted(
        (r for r in active_rules if r.kind == "data_store" and r.match_type == "token"),
        key=lambda r: r.pattern,
    )
    for r in token_rules:
        if _matches(r.pattern.lower(), lowered, allow_prefix=True, split_words=True):
            return (r.boundary_kind, r.canonical, r.label)
    for r in active_rules:
        if (
            r.kind == "data_store"
            and r.match_type == "package"
            and "." not in r.pattern
            and ":" not in r.pattern
            and "-" not in r.pattern
            and _matches(r.pattern.lower(), lowered, allow_prefix=False, split_words=True)
        ):
            return (r.boundary_kind, r.canonical, r.label)
    return None


def classify_terraform(
    resource_type: str,
    *,
    rules: list[BoundaryRule] | tuple[BoundaryRule, ...] | None = None,
) -> tuple[str, str, str] | None:
    """Classify a Terraform resource type as a data store."""
    if rules is None:
        return TERRAFORM_RULES.get(resource_type)
    for r in rules:
        if r.match_type == "terraform" and r.pattern == resource_type:
            return (r.boundary_kind, r.canonical, r.label)
    return None


def edge_kind_for_token(token: str, *, boundary_kind: str) -> str:
    """Pick reads/writes/publishes/http_request for a token and boundary."""
    if boundary_kind in ("http_api", "webhook", "smtp", "llm_api"):
        return "http_request"
    if boundary_kind == "vector_store":
        # Match against the member/method tail only, never the package prefix.
        tail = token.rsplit(".", 1)[-1].rsplit("#", 1)[-1].lower()
        if any(verb in tail for verb in _VECTOR_WRITE_VERBS) or is_write_verb_name(token):
            return "writes"
        return "reads"
    if boundary_kind == "queue":
        return "publishes"
    if is_write_verb_name(token):
        return "writes"
    cleaned = token.rstrip("().")
    parts = cleaned.rsplit(".", 1)
    if len(parts) == 2 and parts[1].lower() == "builder" and is_write_verb_name(parts[0]):
        return "writes"
    return "reads"
