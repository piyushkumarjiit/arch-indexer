# SPDX-License-Identifier: FSL-1.1-ALv2
"""Clear-writing style checks, percentage-threshold gating, and compliance reporting."""

from __future__ import annotations

import json
import re
import sqlite3
import sys
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, TextIO

from arch_indexer.checks.citations import CANONICAL_DOCS
from arch_indexer.core.config import DEFAULT_DOCS_DIR, RepoCachePaths, validate_cache_dir
from arch_indexer.core.markdown_utils import (
    _INLINE_CODE_RE,
    FENCE_OPEN_RE,
    _split_markdown_sentences,
    count_prose_words,
    iter_prose_units,
    mask_fenced_code_blocks,
    strip_inline_code_and_links,
)
from arch_indexer.core.rule_engine import StyleLengthOptions, StyleOptions, load_rule_overrides
from arch_indexer.core.term_sheet import extract_infra_env_vars
from arch_indexer.core.vocabulary import load_builtin_vocabulary
from arch_indexer.humanize import _FRAMEWORK_JARGON, _GENERIC_JARGON

DEFAULT_STYLE_THRESHOLDS: dict[str, int | float | str] = {
    "STYLE-01": 35,
    "STYLE-01-outlier": 3,
    "STYLE-02": 20,
    "STYLE-02-outlier": 0,  # fmt: skip
    "STYLE-03": 10,
    "STYLE-04": 10,
    "STYLE-05": 15,
    "STYLE-06": 0,  # fmt: skip
    "STYLE-07": 10,
    "STYLE-08": 5,
    "STYLE-09": 10,
    "STYLE-10": 5,  # fmt: skip
    "STYLE-11": 0,
    "STYLE-12": "report",
    "STYLE-14": 0,
    "STYLE-15": 0,
    "STYLE-16": 0,
    "FACT-01": 0,  # fmt: skip
}

_MODE_SENT_RULES = {
    "descriptive": ("STYLE-01", "STYLE-01-outlier"),
    "procedural": ("STYLE-02", "STYLE-02-outlier"),
}
_LEXICAL_SENT_RULES = (
    "STYLE-05",
    "STYLE-07",
    "STYLE-08",
    "STYLE-09",
    "STYLE-10",
    "STYLE-11",
    "STYLE-12",
    "STYLE-14",
    "STYLE-15",
    "STYLE-16",
)
_DESC_SENT_RULES = ("STYLE-01", "STYLE-01-outlier", *_LEXICAL_SENT_RULES)
_PROC_SENT_RULES = ("STYLE-02", "STYLE-02-outlier", *_LEXICAL_SENT_RULES)
_PROC_STEP_RULES = ("STYLE-04", "STYLE-06")
_RULE_KEY_LOOKUP = {k.lower(): k for k in DEFAULT_STYLE_THRESHOLDS}
_CODE_IDENT_RES = (
    re.compile(r"[a-z]+[A-Z][A-Za-z0-9]*"),
    re.compile(r"[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+"),
    re.compile(r"[A-Z]{2,}[a-z][A-Za-z0-9]*"),
    re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+_*"),
    re.compile(r"_+[a-z][a-z0-9]*(?:_[a-z0-9]+)*_*"),
    re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+_*"),
    re.compile(r"_+[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_*"),
)

_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")
_LINE_SUFFIX_RE = re.compile(r":\d+$")


def _is_code_identifier(tok: str) -> bool:
    if not tok or any(c.isspace() for c in tok) or tok.startswith("-"):
        return False
    scheme, sep, _ = tok.partition("://")
    if sep and _URL_SCHEME_RE.fullmatch(scheme):
        return False
    if len(tok) < 4 and tok.islower():
        return False
    core = tok[:-2] if tok.endswith("()") else tok
    if any(rx.fullmatch(core) for rx in _CODE_IDENT_RES):
        return True
    return (
        any(ch in core for ch in (".", "/", ":"))
        and any(ch.isalpha() for ch in core)
        and not core.endswith(".")
    )


def _query_rows(conn: sqlite3.Connection, sql: str) -> list[tuple[Any, ...]]:
    try:
        return conn.execute(sql).fetchall()
    except sqlite3.Error:
        return []


def _build_fact_allow_set(conn: sqlite3.Connection, so: StyleOptions) -> tuple[set[str], set[str]]:
    """Build exact and lowercased allow-sets for ``FACT-01`` from ``index.db`` and config."""
    exact: set[str] = set(so.glossary.keys())
    lower: set[str] = {k.lower() for k in so.glossary} | {t.lower() for t in so.allow_terms}

    for name, fqname in _query_rows(conn, "SELECT name, fqname FROM symbols"):
        for val in (name, fqname):
            if val:
                exact.add(val)
                for sep in (".", "::", ":"):
                    parts = val.split(sep)
                    exact.update(sep.join(parts[i:]) for i in range(1, len(parts)))
    for (fpath,) in _query_rows(conn, "SELECT path FROM files"):
        if fpath:
            parts = fpath.split("/")
            exact.update("/".join(parts[i:]) for i in range(len(parts)))
            exact.add(Path(fpath).stem)
    for ename, route in _query_rows(conn, "SELECT name, route_or_trigger FROM entrypoints"):
        if ename:
            exact.add(ename)
        if route:
            exact.add(route)
    for (rval,) in _query_rows(conn, "SELECT value FROM resources"):
        if rval:
            exact.add(rval)
    exact.update(extract_infra_env_vars(conn))
    return exact, lower


_SUPPRESS_DIRECTIVE_RE = re.compile(
    r"<!--\s*style-ignore-(?P<kind>next-line|start)\s*:\s*(?P<body>.*?)\s*-->"
)
_SUPPRESS_END_RE = re.compile(r"<!--\s*style-ignore-end\s*-->")
_CHAINER_RE = re.compile(r"(?:,\s*then|;\s*then|\band\s+then)\b", re.IGNORECASE)
_INDIRECT_STEP_RE = re.compile(
    r"^(?:you\s+(?:should|can|must|need\s+to)|the\s+user\s+(?:should|can|must)"
    r"|it\s+is\s+recommended|make\s+sure\s+to|please)\b",
    re.IGNORECASE,
)
_IRREGULAR_PARTICIPLES = (
    "built|written|read|sent|given|taken|made|done|known|seen|shown|found|told|kept|held|"
    "left|set|put|cut|run|begun|broken|chosen|driven|eaten|fallen|felt|forgotten|forgiven|"
    "frozen|gotten|grown|hidden|hit|hurt|laid|led|lent|let|lost|meant|met|paid|proven|"
    "ridden|risen|rung|said|sold|shaken|shot|shut|sung|sunk|sat|slept|spoken|spent|split|"
    "spread|stood|stolen|struck|sworn|swept|swum|swung|taught|torn|thought|thrown|"
    "understood|woken|worn|won|wound|drawn|brought|bought|caught|fought|sought|dealt|dug|"
    "fed|fled|flung|hung|knelt|lit|quit|rid|shed|shrunk|slid|slit|spun|stung|stunk|stuck|"
    "striven|trod|trodden|woven|wept|wrung|bound|bled|bred|cast|cost|crept|overcome|"
    "overrun|overseen|overtaken|overthrown|rewritten|rebuilt|undergone|withdrawn|withheld"
)
_PASSIVE_RE = re.compile(
    rf"\b(?:is|are|was|were|be|been|being)\s+(?:\w+ly\s+)?(?P<part>{_IRREGULAR_PARTICIPLES}|[a-z]+ed)\s+by\b",
    re.IGNORECASE,
)
_STATIVE_BY = frozenset(
    {
        "followed",
        "preceded",
        "accompanied",
        "surrounded",
        "bordered",
        "ordered",
        "sorted",
        "grouped",
        "keyed",
        "indexed",
        "partitioned",
        "identified",
    }
)
_QUOTED_RE = re.compile(r'"[^"]*"|(?<!\w)\'[^\']*\'(?!\w)')
_FUTURE_RE = re.compile(r"\b(?:will|would)\s+[a-z]+\b", re.IGNORECASE)
_FILLER_RE = re.compile(
    r"\b(?:e\.g\.|i\.e\.|etc\.)|\b(?:due to the fact that|at this point in time|"
    r"in order to|and so on|a number of|simply|just|easily|obviously|clearly|"
    r"basically|actually|various)\b",
    re.IGNORECASE,
)
_FILLER_HINTS = {
    "e.g.": "for example",
    "i.e.": "that is",
    "in order to": "to",
    "due to the fact that": "because",
    "at this point in time": "now",
}
_HTML_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);")
_CONTRACTION_HINTS: dict[str, str] = {
    "aren't": "are not",
    "can't": "cannot",
    "could've": "could have",
    "couldn't": "could not",
    "daren't": "dare not",
    "didn't": "did not",
    "doesn't": "does not",
    "don't": "do not",
    "hadn't": "had not",
    "hasn't": "has not",
    "haven't": "have not",
    "he'd": "he would / he had",
    "he'll": "he will",
    "he's": "he is / he has",
    "here's": "here is / here has",
    "how's": "how is / how has",
    "i'd": "I would / I had",
    "i'll": "I will",
    "i'm": "I am",
    "i've": "I have",
    "isn't": "is not",
    "it'd": "it would / it had",
    "it'll": "it will",
    "it's": "it is / it has",
    "let's": "let us",
    "might've": "might have",
    "mightn't": "might not",
    "must've": "must have",
    "mustn't": "must not",
    "needn't": "need not",
    "shan't": "shall not",
    "she'd": "she would / she had",
    "she'll": "she will",
    "she's": "she is / she has",
    "should've": "should have",
    "shouldn't": "should not",
    "that'd": "that would / that had",
    "that'll": "that will",
    "that's": "that is / that has",
    "there's": "there is / there has",
    "they'd": "they would / they had",
    "they'll": "they will",
    "they're": "they are",
    "they've": "they have",
    "wasn't": "was not",
    "we'd": "we would / we had",
    "we'll": "we will",
    "we're": "we are",
    "we've": "we have",
    "weren't": "were not",
    "what's": "what is / what has",
    "when's": "when is / when has",
    "where's": "where is / where has",
    "who'd": "who would / who had",
    "who'll": "who will",
    "who're": "who are",
    "who's": "who is / who has",
    "why's": "why is / why has",
    "won't": "will not",
    "would've": "would have",
    "wouldn't": "would not",
    "you'd": "you would / you had",
    "you'll": "you will",
    "you're": "you are",
    "you've": "you have",
}
_CONTRACTION_RE = re.compile(
    r"\b(?:"
    + "|".join(re.escape(k) for k in sorted(_CONTRACTION_HINTS, key=len, reverse=True))
    + r")\b",
    re.IGNORECASE,
)
_PER_UNIT_RE = re.compile(
    r"^\s+(?:second|seconds|sec|secs|millisecond|milliseconds|ms|microsecond|microseconds|"
    r"us|nanosecond|nanoseconds|ns|minute|minutes|min|mins|hour|hours|hr|hrs|"
    r"day|days|week|weeks|month|months|year|years|byte|bytes|kb|mb|gb|tb|"
    r"bit|bits|bps|kbps|mbps|gbps|hz|khz|mhz|ghz|cent|cents)\b",
    re.IGNORECASE,
)
_AS_PER_RE = re.compile(r"\bas\s+$", re.IGNORECASE)
_MODAL_RE = re.compile(
    r"\b(?:as a result of|as well as|since|may|should)\b",
    re.IGNORECASE,
)
_MODAL_HINTS = {
    "since": "because / after",
    "as well as": "and",
    "as a result of": "because of",
    "may": "can / might",
    "should": "must / imperative",
}
_NOMINAL_RE = re.compile(
    r"\b(?:is responsible for|is used to|perform validation of|make a request to|"
    r"provide support for|have the ability to|conduct an analysis of|take action to)\b",
    re.IGNORECASE,
)
_NOMINAL_HINTS = {
    "perform validation of": "validate",
    "make a request to": "call / request",
    "provide support for": "support",
    "have the ability to": "can",
    "conduct an analysis of": "analyze",
}
_ACRONYM_RE = re.compile(r"\b([A-Z][A-Z0-9]{2,7})\b")
_ACRONYM_DEF_1 = re.compile(r"\b([A-Z][A-Z0-9]{2,7})\s*\([^)]{3,}\)")
_ACRONYM_DEF_2 = re.compile(r"\b[A-Za-z][A-Za-z0-9 \t-]{2,}\(([A-Z][A-Z0-9]{2,7})\)")


@dataclass(frozen=True)
class StyleFinding:
    """One deterministic style diagnostic."""

    rule_id: str
    document: str
    line: int
    mode: str
    message: str
    token: str = ""
    suggestion: str = ""
    snippet: str = ""

    def format_line(self) -> str:
        return f"{self.rule_id}: {self.document}:{self.line}: {self.message}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RuleRate:
    """Per-document, per-mode threshold evaluation for one rule."""

    document: str
    mode: str
    rule_id: str
    unit: str
    hits: int
    units: int
    rate_pct: float
    max_pct: int | float | str
    status: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StyleCheckReport:
    """Full result of a ``check-style`` run."""

    valid: bool
    advisory: bool
    min_units: int
    documents_checked: int
    sentences_checked: int
    suppressed_inline: int
    rules_failed: int
    rates: list[RuleRate]
    notes: list[str]
    findings: list[StyleFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "advisory": self.advisory,
            "min_units": self.min_units,
            "summary": {
                "documents_checked": self.documents_checked,
                "sentences_checked": self.sentences_checked,
                "findings": len(self.findings),
                "suppressed_inline": self.suppressed_inline,
                "rules_failed": self.rules_failed,
            },
            "rates": [r.to_dict() for r in self.rates],
            "notes": list(self.notes),
            "findings": [f.to_dict() for f in self.findings],
        }


def parse_max_pct_overrides(raw_overrides: Sequence[str] | None) -> dict[str, int | float | str]:
    """Parse repeatable ``--max-pct RULE=VAL`` CLI flags."""
    parsed: dict[str, int | float | str] = {}
    for item in raw_overrides or ():
        if "=" not in item:
            raise ValueError(f"Invalid --max-pct '{item}': expected RULE=VAL")
        raw_rule, raw_val = item.split("=", 1)
        rule_id = _RULE_KEY_LOOKUP.get(raw_rule.strip().lower())
        if rule_id is None:
            raise ValueError(f"Unknown style rule in --max-pct: '{raw_rule.strip()}'")
        val_str = raw_val.strip()
        if val_str.lower() == "report":
            parsed[rule_id] = "report"
            continue
        try:
            num = float(val_str)
        except ValueError as exc:
            raise ValueError(f"Invalid --max-pct value '{val_str}' for {rule_id}") from exc
        if not (0 <= num <= 100):
            raise ValueError(f"Invalid --max-pct value '{val_str}' for {rule_id}: must be 0..100")
        parsed[rule_id] = int(num) if num.is_integer() else num
    return parsed


def _validate_max_pct_mapping(overrides: Mapping[Any, Any]) -> dict[str, int | float | str]:
    validated: dict[str, int | float | str] = {}
    for raw_rule, val in overrides.items():
        if not isinstance(raw_rule, str):
            raise ValueError(f"Unknown style rule in --max-pct: {raw_rule!r}")
        rule_id = _RULE_KEY_LOOKUP.get(raw_rule.strip().lower())
        if rule_id is None:
            raise ValueError(f"Unknown style rule in --max-pct: '{raw_rule.strip()}'")
        if val == "report":
            validated[rule_id] = "report"
        elif isinstance(val, bool) or not isinstance(val, (int, float)) or not (0 <= val <= 100):
            raise ValueError(
                f"Invalid --max-pct value '{val}' for {rule_id}: must be 0..100 or 'report'"
            )
        else:
            validated[rule_id] = val
    return validated


def _eval_status(hits: int, units: int, max_pct: int | float | str, min_units: int) -> str:
    if max_pct == "report":
        return "report"
    assert isinstance(max_pct, (int, float))
    if max_pct == 0:
        return "fail" if hits > 0 else "pass"
    if units < min_units:
        return "skipped_min_units"
    return "fail" if (Decimal(hits) * 100) > (Decimal(str(max_pct)) * units) else "pass"


def _parse_suppression_rules(body: str, thresholds: Mapping[str, int | float | str]) -> set[str]:
    rule_part, _, reason = body.partition("--")
    has_reason = bool(reason.strip())
    rules: set[str] = set()
    for raw in rule_part.split(","):
        tok = raw.strip()
        if not tok:
            continue
        if tok == "*":
            for rid, mp in thresholds.items():
                if mp != 0 or has_reason:
                    rules.add(rid)
        elif (rid := _RULE_KEY_LOOKUP.get(tok.lower())) is not None:
            rules.add(rid)
    return rules


def _parse_inline_suppressions(
    raw_text: str, thresholds: Mapping[str, int | float | str]
) -> dict[int, set[str]]:
    suppressed: dict[int, set[str]] = defaultdict(set)
    active_ranges: list[set[str]] = []
    in_fence_char = ""
    in_fence_len = 0
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if in_fence_char:
            stripped = line.strip()
            if len(stripped) >= in_fence_len and set(stripped) == {in_fence_char}:
                in_fence_char = ""
                in_fence_len = 0
            continue
        if m_fence := FENCE_OPEN_RE.match(line):
            fence = m_fence.group("fence")
            if not (fence[0] == "`" and "`" in m_fence.group("info")):
                in_fence_char, in_fence_len = fence[0], len(fence)
                continue
        for rset in active_ranges:
            suppressed[idx].update(rset)
        if _SUPPRESS_END_RE.search(line) and active_ranges:
            active_ranges.pop()
        for m in _SUPPRESS_DIRECTIVE_RE.finditer(line):
            rules = _parse_suppression_rules(m.group("body"), thresholds)
            if m.group("kind") == "next-line":
                suppressed[idx + 1].update(rules)
            elif rules:
                active_ranges.append(rules)
    return suppressed


def _collect_repo_acronyms(
    repo_path: Path, cache_dir: str | Path | None, so: StyleOptions
) -> frozenset[str]:
    exempt: set[str] = set(load_builtin_vocabulary().starter_allow_acronyms)
    exempt.update(a.upper() for a in so.allow_acronyms)
    exempt.update(k.upper() for k in so.glossary)
    repo_upper = repo_path.name.upper()
    exempt.add(repo_upper)
    exempt.add(re.sub(r"[^A-Z0-9]", "", repo_upper))
    for part in re.split(r"[^A-Z0-9]+", repo_upper):
        if len(part) >= 3:
            exempt.add(part)

    readme = repo_path / "README.md"
    if readme.is_file():
        for line in readme.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("# "):
                exempt.update(_ACRONYM_RE.findall(line[2:]))
                break

    def _add_acronym_parts(val: str) -> None:
        for part in re.split(r"[^A-Za-z0-9]+", val):
            if _ACRONYM_RE.fullmatch(part):
                exempt.add(part)

    db_path = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir).index_db
    if db_path.is_file():
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            try:
                try:
                    for (val,) in conn.execute("SELECT DISTINCT name FROM symbols"):
                        if isinstance(val, str):
                            _add_acronym_parts(val)
                except sqlite3.Error:
                    pass
                try:
                    for (raw_summary,) in conn.execute("SELECT summary_json FROM infra_artifacts"):
                        if not isinstance(raw_summary, str):
                            continue
                        try:
                            summary = json.loads(raw_summary)
                        except ValueError:
                            continue
                        if not isinstance(summary, dict):
                            continue
                        for env_field in ("environment", "env"):
                            env_map = summary.get(env_field)
                            if isinstance(env_map, dict):
                                for env_key in env_map:
                                    if isinstance(env_key, str):
                                        _add_acronym_parts(env_key)
                except sqlite3.Error:
                    pass
            finally:
                conn.close()
        except sqlite3.Error:
            pass
    return frozenset(exempt)


def _compile_terms_pattern(terms: Sequence[str]) -> re.Pattern[str] | None:
    if not terms:
        return None
    escaped = "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True))
    return re.compile(rf"\b(?:{escaped})\b", re.IGNORECASE)


def _build_vocab_matchers(so: StyleOptions) -> list[tuple[str, str, str, re.Pattern[str]]]:
    allowed = {t.lower() for t in so.allow_terms}
    vocab = load_builtin_vocabulary()
    matchers: list[tuple[str, str, str, re.Pattern[str]]] = []
    seen_style11: set[str] = set()
    for ov in so.vocabulary:
        banned = [b for b in ov.banned if b.lower() not in allowed]
        seen_style11.update(b.lower() for b in banned)
        if pat := _compile_terms_pattern(banned):
            matchers.append(("STYLE-11", ov.scope, ov.preferred, pat))
    for entry in vocab.terms:
        rid = "STYLE-14" if entry.category == "spelling" else "STYLE-11"
        banned = [
            b
            for b in entry.banned
            if b.lower() not in allowed and (rid != "STYLE-11" or b.lower() not in seen_style11)
        ]
        if rid == "STYLE-11":
            seen_style11.update(b.lower() for b in banned)
        if pat := _compile_terms_pattern(banned):
            matchers.append((rid, entry.scope, entry.preferred, pat))
    generic = [
        t for t in _GENERIC_JARGON if t.lower() not in allowed and t.lower() not in seen_style11
    ]
    if pat := _compile_terms_pattern(generic):
        matchers.append(("STYLE-11", "all", "", pat))
    if pat := _compile_terms_pattern([t for t in _FRAMEWORK_JARGON if t.lower() not in allowed]):
        matchers.append(("STYLE-11", "descriptions", "", pat))
    return matchers


def _is_exempt_vocab_match(tok: str, text: str, match: re.Match[str]) -> bool:
    if tok.lower() != "per":
        return False
    after = text[match.end() :]
    if after.startswith("-") or _PER_UNIT_RE.match(after):
        return True
    return bool(_AS_PER_RE.search(text[: match.start()]))


def _scope_active(scope: str, mode: str, kind: str) -> bool:
    if scope == "all":
        return True
    if scope == "docs":
        return kind != "description"
    if scope == "procedural":
        return mode == "procedural"
    if scope == "descriptions":
        return kind == "description"
    return False


def _eval_doc_units(
    doc_rel: str,
    units: Iterable[tuple[int, str, str, str, str]],
    lo: StyleLengthOptions,
    thresholds: Mapping[str, int | float | str],
    min_units: int,
    *,
    fact_allow: tuple[set[str], set[str]] | None = None,
    suppressed: Mapping[int, set[str]] | None = None,
    vocab_matchers: Sequence[tuple[str, str, str, re.Pattern[str]]] = (),
    exempt_acronyms: frozenset[str] = frozenset(),
    doc_defined_acronyms: frozenset[str] = frozenset(),
) -> tuple[list[StyleFinding], list[RuleRate], int, int]:
    findings: list[StyleFinding] = []
    counts: dict[tuple[str, str], int] = defaultdict(int)
    hits_map: dict[tuple[str, str], set[int]] = defaultdict(set)
    sent_idx = para_idx = step_idx = suppressed_count = 0
    sup_map = suppressed or {}
    all_exempt_acr = exempt_acronyms | doc_defined_acronyms

    def _record(
        rule_id: str,
        line: int,
        mode: str,
        unit_idx: int,
        msg: str,
        *,
        token: str = "",
        suggestion: str = "",
        snippet: str = "",
    ) -> None:
        nonlocal suppressed_count
        if rule_id in sup_map.get(line, ()):
            suppressed_count += 1
            return
        hits_map[(mode, rule_id)].add(unit_idx)
        findings.append(StyleFinding(rule_id, doc_rel, line, mode, msg, token, suggestion, snippet))

    for line, section_id, mode, kind, text in units:
        sents = _split_markdown_sentences(text)
        if kind == "paragraph":
            para_idx += 1
            counts[(mode, "paragraph")] += 1
            lim = 6 if mode == "descriptive" else 4
            if len(sents) > lim:
                msg = f"Paragraph has {len(sents)} sentences (max: {lim}); consider splitting."
                _record("STYLE-03", line, mode, para_idx, msg, snippet=text[:120])

        if mode == "procedural" and kind == "step":
            step_idx += 1
            counts[(mode, "step")] += 1
            cleaned_step = strip_inline_code_and_links(text)
            if m_imp := _INDIRECT_STEP_RE.match(cleaned_step.lstrip("*_ \"'")):
                _record(
                    "STYLE-06",
                    line,
                    mode,
                    step_idx,
                    f"Use direct imperative in numbered step (found '{m_imp.group(0)}').",
                    token=m_imp.group(0),
                    snippet=text[:120],
                )
            m_chain = _CHAINER_RE.search(cleaned_step)
            has_chainer = bool(
                m_chain and not re.search(r"\b(?:if|when)\b", cleaned_step[: m_chain.start()], re.I)
            )
            if has_chainer or len(sents) > 2:
                _record(
                    "STYLE-04",
                    line,
                    mode,
                    step_idx,
                    "Limit numbered step to one action (split chained actions or >2 sentences).",
                    snippet=text[:120],
                )

        rid, out_id = _MODE_SENT_RULES[mode]
        tgt, out_lim, lbl = (
            (lo.descriptive_target, lo.descriptive_outlier, "Descriptive")
            if mode == "descriptive"
            else (lo.procedural_target, lo.procedural_outlier, "Procedural")
        )
        for _, _, sent in sents:
            sent_idx += 1
            counts[(mode, "sentence")] += 1
            w, snip = count_prose_words(sent), sent[:120]

            def _hit(
                r_id: str,
                msg: str,
                tok: str = "",
                sug: str = "",
                _ln: int = line,
                _md: str = mode,
                _si: int = sent_idx,
                _sn: str = snip,
            ) -> None:
                _record(r_id, _ln, _md, _si, msg, token=tok, suggestion=sug, snippet=_sn)

            if w > tgt:
                _hit(rid, f"{lbl} sentence has {w} words (target: {tgt}); consider splitting.")
            if w > out_lim:
                _hit(out_id, f"{lbl} sentence has {w} words (outlier ceiling: {out_lim}).")

            if fact_allow is not None and kind != "description":
                exact_allow, lower_allow = fact_allow
                for m in _INLINE_CODE_RE.finditer(sent):
                    raw = m.group(0)
                    ticks = m.group(1)
                    tok = raw[len(ticks) : -len(ticks)]
                    if not _is_code_identifier(tok):
                        continue
                    lookup = _LINE_SUFFIX_RE.sub("", tok[:-2] if tok.endswith("()") else tok)
                    if lookup not in exact_allow and lookup.lower() not in lower_allow:
                        _hit(
                            "FACT-01",
                            f"Backticked identifier '{tok}' not found in index.db.",
                            tok,
                        )

            cleaned = strip_inline_code_and_links(sent)
            for m_pas in _PASSIVE_RE.finditer(cleaned):
                if m_pas.group("part").lower() not in _STATIVE_BY:
                    _hit(
                        "STYLE-05",
                        f"Use active voice instead of '{m_pas.group(0)}'.",
                        m_pas.group(0),
                    )
                    break

            has_human_marker = "[HUMAN INTENT NEEDED]" in sent
            no_quotes = _QUOTED_RE.sub(" ", cleaned)
            if (
                not has_human_marker
                and not (section_id == "design-sec8" and re.search(r"\bif\b", no_quotes, re.I))
                and (m_fut := _FUTURE_RE.search(no_quotes))
            ):
                _hit(
                    "STYLE-07", f"Use present tense instead of '{m_fut.group(0)}'.", m_fut.group(0)
                )

            if m_fil := _FILLER_RE.search(cleaned):
                tok = m_fil.group(0)
                _hit(
                    "STYLE-08",
                    f"Avoid filler or vague qualifier '{tok}'.",
                    tok,
                    _FILLER_HINTS.get(tok.lower(), "remove filler"),
                )

            if not has_human_marker:
                for m_mod in _MODAL_RE.finditer(cleaned):
                    tok = m_mod.group(0)
                    if section_id == "design-sec8" and tok.lower() == "may":
                        continue
                    _hit(
                        "STYLE-09",
                        f"Use unambiguous modal/connector instead of '{tok}'.",
                        tok,
                        _MODAL_HINTS.get(tok.lower(), ""),
                    )
                    break

            if m_nom := _NOMINAL_RE.search(cleaned):
                tok = m_nom.group(0)
                _hit(
                    "STYLE-10",
                    f"Use a direct verb instead of '{tok}'.",
                    tok,
                    _NOMINAL_HINTS.get(tok.lower(), ""),
                )

            for v_rid, v_scope, v_pref, v_pat in vocab_matchers:
                if not _scope_active(v_scope, mode, kind):
                    continue
                for m_voc in v_pat.finditer(cleaned):
                    tok = m_voc.group(0)
                    if _is_exempt_vocab_match(tok, cleaned, m_voc):
                        continue
                    sug = v_pref or "use plain wording"
                    msg = f"Avoid '{tok}'; use '{sug}'." if v_pref else f"Avoid jargon '{tok}'."
                    _hit(v_rid, msg, tok, sug)
                    break

            if ";" in _HTML_ENTITY_RE.sub(" ", no_quotes):
                _hit(
                    "STYLE-15",
                    "Avoid semicolons in prose. Split into two sentences.",
                    ";",
                    "split into two sentences",
                )

            if m_con := _CONTRACTION_RE.search(no_quotes.replace("\u2019", "'")):
                tok = m_con.group(0)
                exp = _CONTRACTION_HINTS[tok.lower()]
                _hit(
                    "STYLE-16",
                    f"Avoid contraction '{tok}' (use '{exp}').",
                    tok,
                    exp,
                )

            for m_acr in _ACRONYM_RE.finditer(cleaned):
                acr = m_acr.group(1)
                if not re.fullmatch(r"V\d+", acr) and acr not in all_exempt_acr:
                    _hit(
                        "STYLE-12",
                        f"Undefined acronym '{acr}'.",
                        acr,
                        f"Define '{acr}' on first use or add to allow_acronyms.",
                    )
                    break

    rates: list[RuleRate] = []
    desc_sent_rules: tuple[str, ...] = (
        (*_DESC_SENT_RULES, "FACT-01") if fact_allow is not None else _DESC_SENT_RULES
    )
    proc_sent_rules: tuple[str, ...] = (
        (*_PROC_SENT_RULES, "FACT-01") if fact_allow is not None else _PROC_SENT_RULES
    )
    unit_groups = (
        ("descriptive", "sentence", desc_sent_rules),
        ("descriptive", "paragraph", ("STYLE-03",)),
        ("procedural", "sentence", proc_sent_rules),
        ("procedural", "paragraph", ("STYLE-03",)),
        ("procedural", "step", _PROC_STEP_RULES),
    )
    for mode, uk, rids in unit_groups:
        if (total := counts.get((mode, uk), 0)) <= 0:
            continue
        for r_id in rids:
            h, mp = len(hits_map.get((mode, r_id), set())), thresholds[r_id]
            st = _eval_status(h, total, mp, min_units)
            rates.append(
                RuleRate(doc_rel, mode, r_id, uk, h, total, round(h / total * 100, 2), mp, st)
            )
    return findings, rates, sent_idx, suppressed_count


def _iter_desc_units(desc_path: Path) -> Iterable[tuple[int, str, str, str, str]]:
    data = json.loads(desc_path.read_text(encoding="utf-8"))
    entries = data.get("entries", data) if isinstance(data, dict) else {}
    if not isinstance(entries, dict):
        return
    for entry in entries.values():
        if not isinstance(entry, dict):
            continue
        for k in ("summary", "details", "title"):
            if isinstance(v := entry.get(k), str) and v.strip():
                yield (1, "", "descriptive", "description", v)
        for s in entry.get("steps") or ():
            if isinstance(s, dict) and isinstance(n := s.get("narration"), str) and n.strip():
                yield (1, "", "descriptive", "description", n)


def check_style(
    repo: str | Path,
    docs_dir: str = DEFAULT_DOCS_DIR,
    files: Sequence[str | Path] | None = None,
    include_descriptions: bool = False,
    max_pct_overrides: Sequence[str] | Mapping[str, int | float | str] | None = None,
    min_units: int | None = None,
    advisory: bool = False,
    cache_dir: str | Path | None = None,
    report_missing_docs: bool = True,
) -> StyleCheckReport:
    """Run deterministic clear-writing style checks across docs in ``repo``."""
    validate_cache_dir(cache_dir)
    repo_path = Path(repo).resolve()
    so = load_rule_overrides(repo_path).style_options
    eff_min = so.min_units if min_units is None else min_units
    if isinstance(eff_min, bool) or eff_min < 1:
        raise ValueError("--min-units must be an integer >= 1")
    cli_mp = (
        _validate_max_pct_mapping(max_pct_overrides)
        if isinstance(max_pct_overrides, Mapping)
        else parse_max_pct_overrides(max_pct_overrides)
    )
    thresholds = {**DEFAULT_STYLE_THRESHOLDS, **so.max_pct, **cli_mp}
    docs_root = Path(docs_dir)
    t_docs = docs_root if docs_root.is_absolute() else repo_path / docs_root

    notes: list[str] = []
    fact_allow: tuple[set[str], set[str]] | None = None
    index_db_note: str | None = None
    index_db_path = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir).index_db
    if not index_db_path.is_file():
        index_db_note = "Note: index.db not found; skipping FACT-01."
    else:
        try:
            conn = sqlite3.connect(f"file:{index_db_path}?mode=ro", uri=True)
            try:
                conn.execute("SELECT 1 FROM sqlite_master LIMIT 1")
                fact_allow = _build_fact_allow_set(conn, so)
            finally:
                conn.close()
        except sqlite3.Error:
            fact_allow = None
            index_db_note = "Note: index.db unreadable; skipping FACT-01."
    findings: list[StyleFinding] = []
    rates: list[RuleRate] = []
    docs_checked = sents_checked = suppressed_inline = 0
    vocab_matchers = _build_vocab_matchers(so)
    exempt_acronyms = _collect_repo_acronyms(repo_path, cache_dir, so)
    targets: list[tuple[Path, str]] = []
    if files:
        for f in files:
            fp = Path(f)
            targets.append((fp if fp.is_absolute() else repo_path / fp, str(f)))
    else:
        for doc_name in CANONICAL_DOCS:
            dp, dr = t_docs / doc_name, f"{docs_dir}/{doc_name}"
            if dp.is_file():
                targets.append((dp, dr))
            elif report_missing_docs:
                notes.append(f"Note: {dr} not found, skipping.")

    if fact_allow is None and targets and index_db_note:
        notes.append(index_db_note)

    for dp, dr in targets:
        docs_checked += 1
        raw_text = dp.read_text(encoding="utf-8")
        suppressed = _parse_inline_suppressions(raw_text, thresholds)
        masked_text = mask_fenced_code_blocks(raw_text)
        doc_defined = frozenset(
            _ACRONYM_DEF_1.findall(masked_text) + _ACRONYM_DEF_2.findall(masked_text)
        )
        units = (
            (u.line, u.section_id, u.mode, u.kind, u.text)
            for u in iter_prose_units(raw_text, doc_name=dr)
        )
        df, drates, ds, dsup = _eval_doc_units(
            dr,
            units,
            so.length,
            thresholds,
            eff_min,
            fact_allow=fact_allow,
            suppressed=suppressed,
            vocab_matchers=vocab_matchers,
            exempt_acronyms=exempt_acronyms,
            doc_defined_acronyms=doc_defined,
        )
        findings.extend(df)
        rates.extend(drates)
        sents_checked += ds
        suppressed_inline += dsup

    if include_descriptions:
        dp, dr = t_docs / "arch" / "descriptions.json", f"{docs_dir}/arch/descriptions.json"
        if not dp.is_file():
            notes.append(f"Note: {dr} not found, skipping.")
        else:
            docs_checked += 1
            df, drates, ds, dsup = _eval_doc_units(
                dr,
                _iter_desc_units(dp),
                so.length,
                thresholds,
                eff_min,
                vocab_matchers=vocab_matchers,
                exempt_acronyms=exempt_acronyms,
            )
            findings.extend(df)
            rates.extend(drates)
            sents_checked += ds
            suppressed_inline += dsup

    findings.sort(key=lambda f: (f.document, f.line, f.rule_id, f.message))
    failed = sum(1 for r in rates if r.status == "fail")
    return StyleCheckReport(
        failed == 0,
        advisory,
        eff_min,
        docs_checked,
        sents_checked,
        suppressed_inline,
        failed,
        rates,
        notes,
        findings,
    )


def format_text_report(report: StyleCheckReport) -> str:
    """Render findings, per-document compliance tables, and summary."""
    lines: list[str] = [*report.notes, *(f.format_line() for f in report.findings)]
    by_doc: dict[str, list[RuleRate]] = defaultdict(list)
    for r in report.rates:
        by_doc[r.document].append(r)
    labels = {
        "pass": "PASS",
        "fail": "FAIL",
        "report": "REPORT",
        "skipped_min_units": f"PASS (n<{report.min_units})",
    }
    for doc, doc_rates in by_doc.items():
        lines.append(f"Compliance: {doc}")
        lines.append(
            f"{'RULE':<17} {'MODE':<5} {'HITS':>4} {'UNITS':>5} {'RATE':>6} {'MAX_PCT':>7}  STATUS"
        )
        for r in doc_rates:
            ms, mx = (
                ("desc" if r.mode == "descriptive" else "proc"),
                ("report" if r.max_pct == "report" else f"{r.max_pct}%"),
            )
            st = labels.get(r.status, r.status.upper())
            lines.append(
                f"{r.rule_id:<17} {ms:<5} {r.hits:>4} {r.units:>5} "
                f"{r.rate_pct:>5.1f}% {mx:>7}  {st}"
            )
    state = "PASSED" if report.valid else ("ADVISORY" if report.advisory else "FAILED")
    lines.append(
        f"check-style: {state} ({report.rules_failed} rule(s) exceeded max_pct; "
        f"{len(report.findings)} finding(s), {report.suppressed_inline} inline-suppressed)"
    )
    return "\n".join(lines) + "\n"


def run_check_style(
    repo: str | Path,
    docs_dir: str = DEFAULT_DOCS_DIR,
    output_format: str = "text",
    files: Sequence[str | Path] | None = None,
    include_descriptions: bool = False,
    max_pct: Sequence[str] | None = None,
    min_units: int | None = None,
    advisory: bool = False,
    cache_dir: str | Path | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
    report_missing_docs: bool = True,
) -> int:
    """CLI execution handler for ``check-style``."""
    stdout, stderr, repo_path = (out or sys.stdout), (err or sys.stderr), Path(repo)
    if not repo_path.is_dir():
        stderr.write(f"Error: Target repository directory '{repo}' does not exist\n")
        return 1
    for f in files or ():
        fp = Path(f)
        if not (fp if fp.is_absolute() else repo_path / fp).is_file():
            stderr.write(f"Error: File '{f}' does not exist\n")
            return 1
    try:
        report = check_style(
            repo_path,
            docs_dir,
            files,
            include_descriptions,
            max_pct,
            min_units,
            advisory,
            cache_dir,
            report_missing_docs=report_missing_docs,
        )
    except ValueError as exc:
        stderr.write(f"Error: {exc}\n")
        return 1
    stdout.write(
        (json.dumps(report.to_dict(), indent=2) + "\n")
        if output_format == "json"
        else format_text_report(report)
    )
    return 0 if (advisory or report.valid) else 3
