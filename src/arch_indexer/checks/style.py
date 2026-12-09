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
    _split_markdown_sentences,
    count_prose_words,
    iter_prose_units,
)
from arch_indexer.core.rule_engine import StyleLengthOptions, StyleOptions, load_rule_overrides
from arch_indexer.core.term_sheet import extract_infra_env_vars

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
    "FACT-01": 0,  # fmt: skip
}

_MODE_SENT_RULES = {
    "descriptive": ("STYLE-01", "STYLE-01-outlier"),
    "procedural": ("STYLE-02", "STYLE-02-outlier"),
}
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
                    if sep in val:
                        exact.add(val.rsplit(sep, 1)[-1])
    for (fpath,) in _query_rows(conn, "SELECT path FROM files"):
        if fpath:
            p = Path(fpath)
            exact.update((fpath, p.name, p.stem))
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


def _eval_doc_units(
    doc_rel: str,
    units: Iterable[tuple[int, str, str, str]],
    lo: StyleLengthOptions,
    thresholds: Mapping[str, int | float | str],
    min_units: int,
    fact_allow: tuple[set[str], set[str]] | None = None,
) -> tuple[list[StyleFinding], list[RuleRate], int]:
    findings: list[StyleFinding] = []
    counts: dict[tuple[str, str], int] = defaultdict(int)
    hits_map: dict[tuple[str, str], set[int]] = defaultdict(set)
    sent_idx = para_idx = 0
    for line, mode, kind, text in units:
        sents = _split_markdown_sentences(text)
        if kind == "paragraph":
            para_idx += 1
            counts[(mode, "paragraph")] += 1
            lim = 6 if mode == "descriptive" else 4
            if len(sents) > lim:
                hits_map[(mode, "STYLE-03")].add(para_idx)
                msg = f"Paragraph has {len(sents)} sentences (max: {lim}); consider splitting."
                findings.append(
                    StyleFinding("STYLE-03", doc_rel, line, mode, msg, snippet=text[:120])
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
            if w > tgt:
                hits_map[(mode, rid)].add(sent_idx)
                msg = f"{lbl} sentence has {w} words (target: {tgt}); consider splitting."
                findings.append(StyleFinding(rid, doc_rel, line, mode, msg, snippet=snip))
            if w > out_lim:
                hits_map[(mode, out_id)].add(sent_idx)
                msg = f"{lbl} sentence has {w} words (outlier ceiling: {out_lim})."
                findings.append(StyleFinding(out_id, doc_rel, line, mode, msg, snippet=snip))
            if fact_allow is not None and kind != "description":
                exact_allow, lower_allow = fact_allow
                for m in _INLINE_CODE_RE.finditer(sent):
                    raw = m.group(0)
                    ticks = m.group(1)
                    tok = raw[len(ticks) : -len(ticks)]
                    if not _is_code_identifier(tok):
                        continue
                    lookup = tok[:-2] if tok.endswith("()") else tok
                    if lookup not in exact_allow and lookup.lower() not in lower_allow:
                        hits_map[(mode, "FACT-01")].add(sent_idx)
                        msg = f"Backticked identifier '{tok}' not found in index.db."
                        findings.append(
                            StyleFinding(
                                "FACT-01", doc_rel, line, mode, msg, token=tok, snippet=snip
                            )
                        )
    rates: list[RuleRate] = []
    for mode in ("descriptive", "procedural"):
        sent_rules: tuple[str, ...] = (
            (*_MODE_SENT_RULES[mode], "FACT-01")
            if fact_allow is not None
            else _MODE_SENT_RULES[mode]
        )
        for uk, rids in (("sentence", sent_rules), ("paragraph", ("STYLE-03",))):
            if (total := counts.get((mode, uk), 0)) <= 0:
                continue
            for r_id in rids:
                h, mp = len(hits_map.get((mode, r_id), set())), thresholds[r_id]
                st = _eval_status(h, total, mp, min_units)
                rates.append(
                    RuleRate(doc_rel, mode, r_id, uk, h, total, round(h / total * 100, 2), mp, st)
                )
    return findings, rates, sent_idx


def _iter_desc_units(desc_path: Path) -> Iterable[tuple[int, str, str, str]]:
    data = json.loads(desc_path.read_text(encoding="utf-8"))
    entries = data.get("entries", data) if isinstance(data, dict) else {}
    if not isinstance(entries, dict):
        return
    for entry in entries.values():
        if not isinstance(entry, dict):
            continue
        for k in ("summary", "details", "title"):
            if isinstance(v := entry.get(k), str) and v.strip():
                yield (1, "descriptive", "description", v)
        for s in entry.get("steps") or ():
            if isinstance(s, dict) and isinstance(n := s.get("narration"), str) and n.strip():
                yield (1, "descriptive", "description", n)


def check_style(
    repo: str | Path,
    docs_dir: str = DEFAULT_DOCS_DIR,
    files: Sequence[str | Path] | None = None,
    include_descriptions: bool = False,
    max_pct_overrides: Sequence[str] | Mapping[str, int | float | str] | None = None,
    min_units: int | None = None,
    advisory: bool = False,
    cache_dir: str | Path | None = None,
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
    docs_checked = sents_checked = 0
    targets: list[tuple[Path, str]] = []
    if files:
        for f in files:
            fp = Path(f)
            targets.append((fp if fp.is_absolute() else repo_path / fp, str(f)))
    else:
        for doc_name in CANONICAL_DOCS:
            dp, dr = t_docs / doc_name, f"{docs_dir}/{doc_name}"
            targets.append((dp, dr)) if dp.is_file() else notes.append(
                f"Note: {dr} not found, skipping."
            )

    if fact_allow is None and targets and index_db_note:
        notes.append(index_db_note)

    for dp, dr in targets:
        docs_checked += 1
        units = (
            (u.line, u.mode, u.kind, u.text)
            for u in iter_prose_units(dp.read_text(encoding="utf-8"), doc_name=dr)
        )
        df, drates, ds = _eval_doc_units(
            dr, units, so.length, thresholds, eff_min, fact_allow=fact_allow
        )
        findings.extend(df)
        rates.extend(drates)
        sents_checked += ds

    if include_descriptions:
        dp, dr = t_docs / "arch" / "descriptions.json", f"{docs_dir}/arch/descriptions.json"
        if not dp.is_file():
            notes.append(f"Note: {dr} not found, skipping.")
        else:
            docs_checked += 1
            df, drates, ds = _eval_doc_units(
                dr, _iter_desc_units(dp), so.length, thresholds, eff_min
            )
            findings.extend(df)
            rates.extend(drates)
            sents_checked += ds

    findings.sort(key=lambda f: (f.document, f.line, f.rule_id, f.message))
    failed = sum(1 for r in rates if r.status == "fail")
    return StyleCheckReport(
        failed == 0,
        advisory,
        eff_min,
        docs_checked,
        sents_checked,
        0,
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
