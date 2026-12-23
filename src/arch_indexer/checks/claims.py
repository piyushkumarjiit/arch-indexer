# SPDX-License-Identifier: FSL-1.1-ALv2
"""Cross-model claim planning and verification gate (spec §8.5)."""

from __future__ import annotations

import json
import re
import sqlite3
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from arch_indexer.checks.citations import (
    CANONICAL_DOCS,
    FOOTNOTE_DEF_RE,
    FOOTNOTE_REF_RE,
    SECTION_START_RE,
    _split_lines,
    parse_citation_definitions,
)
from arch_indexer.core.config import DEFAULT_DOCS_DIR, RepoCachePaths
from arch_indexer.core.graph_io import git_head
from arch_indexer.core.markdown_utils import (
    _ABBREV_RE,  # noqa: F401
    _mask_inline_spans,  # noqa: F401
    _split_markdown_sentences,
)
from arch_indexer.core.masking import mask_secrets_span, write_descriptions_js

MAX_CLAIM_SPAN_LINES = 80
MAX_CLAIM_TEXT_CHARS = 2000
DEFAULT_JUDGES = 1
DEFAULT_MAX_PARTIAL = 0.05

VALID_VERDICTS = frozenset({"supported", "partial", "contradicted", "bad-citation", "unprovable"})

_DOC_FILE_SUFFIXES = frozenset({".md", ".markdown", ".mdx", ".rst", ".adoc"})

_SECTION_END_RE = re.compile(
    r"<!--\s*SECTION:(?P<id>[a-zA-Z0-9_\-]+):END\s*-->",
    re.IGNORECASE,
)
_FENCE_RE = re.compile(r"^\s*(```+|~~~+)")
_LIST_ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$")


class JudgeWriterConflictError(ValueError):
    """Raised when judge and writer share the same model family (spec §8.5)."""


_MODEL_FAMILY_PREFIXES: tuple[tuple[str, str], ...] = (
    ("claude", "anthropic"),
    ("gpt", "openai"),
    ("chatgpt", "openai"),
    ("gemini", "google"),
    ("deepseek", "deepseek"),
    ("llama", "meta"),
    ("mistral", "mistral"),
    ("mixtral", "mistral"),
    ("codestral", "mistral"),
    ("qwen", "alibaba"),
    ("grok", "xai"),
    ("command", "cohere"),
    ("glm", "zhipu"),
    ("chatglm", "zhipu"),
    ("kimi", "moonshot"),
    ("moonshot", "moonshot"),
    ("phi", "microsoft"),
)

_MODEL_FAMILY_MODEL_TOKENS: dict[str, str] = {
    "o1": "openai",
    "o3": "openai",
    "o4": "openai",
}

_MODEL_FAMILY_VENDORS: dict[str, str] = {
    "anthropic": "anthropic",
    "openai": "openai",
    "google": "google",
    "meta": "meta",
    "xai": "xai",
    "cohere": "cohere",
    "zhipu": "zhipu",
    "moonshot": "moonshot",
    "microsoft": "microsoft",
    "alibaba": "alibaba",
}


def _model_token_matches(token: str, prefix: str) -> bool:
    if not token.startswith(prefix):
        return False
    if len(token) == len(prefix):
        return True
    return token[len(prefix)] == "-" or token[len(prefix)].isdigit()


def _match_model_family_tokens(tokens: Sequence[str]) -> str | None:
    """Return the canonical family for the rightmost model token in ``tokens``, else ``None``."""
    for token in reversed(tokens):
        model = _MODEL_FAMILY_MODEL_TOKENS.get(token)
        if model:
            return model
        for prefix, family in _MODEL_FAMILY_PREFIXES:
            if _model_token_matches(token, prefix):
                return family
    return None


def _recognized_model_family_info(name: str) -> tuple[str, str] | None:
    """Return ``(family, confidence)`` for a recognizable model identifier, else ``None``.

    ``confidence`` is ``"model"`` when a model-level token/prefix matches, or
    ``"vendor"`` when only a provider/vendor token matches.
    """
    norm = name.strip().lower()
    if not norm:
        return None
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", norm) if tok]
    if "distill" in tokens:
        distill_idx = tokens.index("distill")
        # Distilled models (e.g. DeepSeek-R1-Distill-Llama-70B) inherit the leading
        # source-model family before ``distill`` rather than the student architecture.
        source_family = _match_model_family_tokens(tokens[:distill_idx])
        if source_family is not None:
            return source_family, "model"
    model_family = _match_model_family_tokens(tokens)
    if model_family is not None:
        return model_family, "model"
    for token in reversed(tokens):
        vendor = _MODEL_FAMILY_VENDORS.get(token)
        if vendor:
            return vendor, "vendor"
    return None


def _recognized_model_family(name: str) -> str | None:
    """Return the canonical family for a recognizable model identifier, else ``None``."""
    info = _recognized_model_family_info(name)
    return info[0] if info is not None else None


def _model_family(name: str) -> str:
    """Map a model identifier to its normalized model family name."""
    norm = name.strip().lower()
    if not norm:
        return ""
    return _recognized_model_family(name) or norm


def _resolve_family(
    name: str, override: str | None, *, role: str, vendor_override: bool = True
) -> str:
    """Resolve a model family, overriding unrecognized names and, when allowed, vendor-only ones."""
    recognized = _recognized_model_family_info(name)
    override_family = _model_family(override) if override and override.strip() else ""
    if recognized is not None:
        family, confidence = recognized
        if confidence == "vendor" and override_family and vendor_override:
            return override_family
        return family
    if override_family:
        return override_family
    raise ValueError(
        f"Unrecognized {role}_model {name!r}: pass --{role}-family to declare its model family"
    )


def _is_doc_path(file_rel: str | None) -> bool:
    """Return True when ``file_rel`` points to a documentation file rather than source/config."""
    if not file_rel:
        return False
    return Path(file_rel).suffix.lower() in _DOC_FILE_SUFFIXES


def _truncate_claim_text(text: str, limit: int = MAX_CLAIM_TEXT_CHARS) -> tuple[str, bool]:
    """Bound claim text at ``limit`` chars and report whether truncation occurred."""
    if len(text) <= limit:
        return text, False
    return text[:limit], True


@dataclass(frozen=True)
class ClaimPacket:
    """One claim to be verified by an independent judge model."""

    key: str
    source_type: str  # "doc_footnote" | "uncited" | "description" | "flow_narration"
    doc: str
    claim: str
    cited: str | None
    symbol: str | None
    span_file: str | None
    span_start_line: int | None
    span_end_line: int | None
    span_text: str
    citation_is_doc: bool = False
    truncated: bool = False
    context_hints: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "key": self.key,
            "source_type": self.source_type,
            "doc": self.doc,
            "claim": self.claim,
            "cited": self.cited,
            "symbol": self.symbol,
            "span_file": self.span_file,
            "span_start_line": self.span_start_line,
            "span_end_line": self.span_end_line,
            "span_text": self.span_text,
            "citation_is_doc": self.citation_is_doc,
            "truncated": self.truncated,
        }
        if self.context_hints:
            payload["context_hints"] = self.context_hints
        return payload


@dataclass
class GateResult:
    """Deterministic outcome of ``gate_claims``."""

    passed: bool
    total_claims: int
    contradicted_keys: list[str] = field(default_factory=list)
    partial_keys: list[str] = field(default_factory=list)
    bad_citation_keys: list[str] = field(default_factory=list)
    disputed_keys: list[str] = field(default_factory=list)
    partial_or_contradicted_keys: list[str] = field(default_factory=list)
    flagged_keys: list[str] = field(default_factory=list)
    partial_plus_bad_rate: float = 0.0
    max_partial: float = DEFAULT_MAX_PARTIAL
    judges: int = DEFAULT_JUDGES
    quorum: int = 1
    writer_model: str = ""
    judge_models: list[str] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "total_claims": self.total_claims,
            "contradicted_keys": self.contradicted_keys,
            "partial_keys": self.partial_keys,
            "bad_citation_keys": self.bad_citation_keys,
            "disputed_keys": self.disputed_keys,
            "partial_or_contradicted_keys": self.partial_or_contradicted_keys,
            "flagged_keys": self.flagged_keys,
            "partial_plus_bad_rate": round(self.partial_plus_bad_rate, 6),
            "max_partial": self.max_partial,
            "judges": self.judges,
            "quorum": self.quorum,
            "writer_model": self.writer_model,
            "judge_models": self.judge_models,
            "failures": self.failures,
            "reason": self.reason,
        }


def _extract_capped_span(
    repo: Path,
    conn: sqlite3.Connection | None,
    file_rel: str,
    line: int,
    max_lines: int = MAX_CLAIM_SPAN_LINES,
) -> tuple[int | None, int | None, str]:
    target = (repo / file_rel).resolve()
    if not target.is_relative_to(repo) or not target.is_file():
        return None, None, ""
    lines = _split_lines(target.read_text(encoding="utf-8", errors="replace"))
    if not lines or line < 1 or line > len(lines):
        return None, None, ""

    start_line: int | None = None
    end_line: int | None = None
    if conn is not None:
        try:
            rows = conn.execute(
                "SELECT start_line, end_line FROM symbols WHERE file_path = ?",
                (file_rel,),
            ).fetchall()
            containing = [
                (int(r[0]), int(r[1]))
                for r in rows
                if r[0] is not None and r[1] is not None and int(r[0]) <= line <= int(r[1])
            ]
            if containing:
                start_line, end_line = min(containing, key=lambda s: (s[1] - s[0], s[0]))
        except sqlite3.Error:
            pass

    if start_line is None or end_line is None:
        start_line = max(1, line - 5)
        end_line = min(len(lines), line + 15)

    if end_line - start_line + 1 > max_lines:
        # Center around cited line while preserving symbol start when close
        if line - start_line < max_lines:
            end_line = start_line + max_lines - 1
        else:
            half = max_lines // 2
            start_line = max(1, line - half)
            end_line = min(len(lines), start_line + max_lines - 1)

    start_line = max(1, start_line)
    end_line = min(len(lines), end_line)
    return start_line, end_line, mask_secrets_span(lines, start_line, end_line, file_path=file_rel)


def _extract_context_hints(
    conn: sqlite3.Connection | None,
    file_rel: str | None,
    line: int | None,
    symbol: str | None = None,
) -> dict[str, Any]:
    """Return symbol fqname and ``arch-indexer query`` hints for repo-reading judges."""
    fqname: str | None = None
    if conn is not None and file_rel and line is not None:
        try:
            rows = conn.execute(
                "SELECT fqname, start_line, end_line FROM symbols WHERE file_path = ?",
                (file_rel,),
            ).fetchall()
            containing = [
                (str(r[0]), int(r[1]), int(r[2]))
                for r in rows
                if r[0] and r[1] is not None and r[2] is not None and int(r[1]) <= line <= int(r[2])
            ]
            if containing:
                fqname = min(containing, key=lambda s: (s[2] - s[1], s[1]))[0]
        except sqlite3.Error:
            fqname = None

    target_sym = fqname or (symbol.strip() if symbol and symbol.strip() else None)
    hints: dict[str, Any] = {}
    if fqname:
        hints["symbol_fqname"] = fqname
    if target_sym and " " not in target_sym:
        hints["query_hints"] = [
            f"arch-indexer query <repo> def {target_sym}",
            f"arch-indexer query <repo> refs {target_sym}",
            f"arch-indexer query <repo> reach {target_sym}",
        ]
    elif file_rel:
        hints["query_hints"] = [f"arch-indexer query <repo> file-symbols {file_rel}"]
    return hints


def _is_technical_uncited_claim(text: str) -> bool:
    """Return True if an uncited sentence/row/item makes a substantive technical claim."""
    s = text.strip()
    if len(s) < 25 or len(s.split()) < 4:
        return False
    if s.endswith(":"):
        return False
    return not (s.startswith("![") or "[HUMAN INTENT NEEDED]" in s)


def _extract_doc_claims(
    content: str,
    *,
    require_section_markers: bool = True,
    known_footnotes: Collection[str] | None = None,
) -> tuple[dict[str, list[str]], list[tuple[int, int, str]]]:
    """Extract footnoted sentences and uncited non-exempt technical claims from Markdown.

    Returns ``(contexts_by_fn, uncited_claims)`` where ``uncited_claims`` is a
    list of ``(start_line, line_ordinal, claim_text)``.
    """
    lines = _split_lines(content)
    # Blocks: (kind, in_non_exempt_section, [(line_no, text), ...])
    blocks: list[tuple[str, bool, list[tuple[int, str]]]] = []
    cur_kind: str | None = None
    cur_exempt_ok = False
    cur_lines: list[tuple[int, str]] = []

    def _flush() -> None:
        nonlocal cur_kind, cur_exempt_ok, cur_lines
        if cur_kind and cur_lines:
            blocks.append((cur_kind, cur_exempt_ok, cur_lines))
        cur_kind = None
        cur_exempt_ok = False
        cur_lines = []

    in_fence: str | None = None
    in_comment = False
    in_section = False
    section_exempt = False
    in_references = False

    for line_no, raw_line in enumerate(lines, start=1):
        fence_match = _FENCE_RE.match(raw_line)
        if in_fence is not None:
            if (
                fence_match
                and fence_match.group(1)[0] == in_fence[0]
                and len(fence_match.group(1)) >= len(in_fence)
            ):
                in_fence = None
            continue
        if fence_match:
            _flush()
            in_fence = fence_match.group(1)
            continue

        # Handle HTML comments and SECTION markers
        if in_comment:
            if "-->" in raw_line:
                in_comment = False
            continue

        stripped = raw_line.strip()
        if "<!--" in raw_line:
            sec_start = SECTION_START_RE.search(raw_line)
            if sec_start:
                _flush()
                in_section = True
                section_exempt = "exempt" in (sec_start.group("flag") or "").lower()
            elif _SECTION_END_RE.search(raw_line):
                _flush()
                in_section = False
                section_exempt = False

            # Strip single-line comments; if unclosed, enter multi-line comment mode
            without_comments = re.sub(r"<!--.*?-->", "", raw_line)
            if "<!--" in without_comments:
                _flush()
                in_comment = True
                continue
            raw_line = without_comments
            stripped = raw_line.strip()
            if not stripped:
                continue

        if not stripped:
            _flush()
            continue

        if stripped.startswith("#"):
            _flush()
            if re.match(r"^#{1,6}\s+References\b", stripped, re.IGNORECASE):
                in_references = True
            elif re.match(r"^#{1,2}\s+", stripped):
                in_references = False
            continue

        if re.match(r"^(?:[-*_]\s*){3,}$", stripped):
            _flush()
            continue

        if FOOTNOTE_DEF_RE.match(raw_line):
            _flush()
            continue

        if in_references:
            _flush()
            continue

        non_exempt = (
            (in_section and not section_exempt) if require_section_markers else not section_exempt
        )

        # Table separator row invalidates the preceding header row as a claim
        if _TABLE_SEP_RE.match(stripped):
            _flush()
            if blocks and blocks[-1][0] == "table_row":
                blocks.pop()
            continue

        if stripped.startswith("|") and "|" in stripped[1:]:
            _flush()
            blocks.append(("table_row", non_exempt, [(line_no, stripped)]))
            continue

        if _LIST_ITEM_RE.match(raw_line):
            _flush()
            cur_kind = "list_item"
            cur_exempt_ok = non_exempt
            cur_lines = [(line_no, stripped)]
            continue

        if cur_kind == "list_item" and (raw_line.startswith((" ", "\t")) or cur_lines):
            cur_lines.append((line_no, stripped))
            continue

        if cur_kind != "paragraph":
            _flush()
            cur_kind = "paragraph"
            cur_exempt_ok = non_exempt
        cur_lines.append((line_no, stripped))

    _flush()

    contexts_by_fn: dict[str, list[str]] = {}
    uncited_claims: list[tuple[int, int, str]] = []
    uncited_ordinals: dict[int, int] = {}

    for kind, non_exempt, line_items in blocks:
        # Join lines with single spaces while tracking each line's offset span
        parts: list[str] = []
        offsets: list[tuple[int, int, int]] = []
        pos = 0
        for lno, ltxt in line_items:
            if parts:
                parts.append(" ")
                pos += 1
            start_pos = pos
            parts.append(ltxt)
            pos += len(ltxt)
            offsets.append((start_pos, pos, lno))
        joined = "".join(parts)

        def _line_for_offset(
            off: int,
            line_offsets: list[tuple[int, int, int]] = offsets,
            default_line: int = line_items[0][0],
        ) -> int:
            for s_off, e_off, lno in line_offsets:
                if s_off <= off <= e_off:
                    return lno
            return default_line

        units = (
            [(0, len(joined), joined)] if kind == "table_row" else _split_markdown_sentences(joined)
        )
        for s_off, _e_off, unit_text in units:
            no_inline_code = re.sub(r"(`+).*?\1", "", unit_text)
            refs = [m.group("id").strip() for m in FOOTNOTE_REF_RE.finditer(no_inline_code)]
            if known_footnotes is not None:
                refs = [fn_id for fn_id in refs if fn_id in known_footnotes]
            if refs:
                seen_in_unit: set[str] = set()
                for fn_id in refs:
                    if fn_id in seen_in_unit:
                        continue
                    seen_in_unit.add(fn_id)
                    contexts_by_fn.setdefault(fn_id, []).append(unit_text)
            elif non_exempt and _is_technical_uncited_claim(unit_text):
                uncited_line = _line_for_offset(s_off)
                ordinal = uncited_ordinals.get(uncited_line, 0) + 1
                uncited_ordinals[uncited_line] = ordinal
                uncited_claims.append((uncited_line, ordinal, unit_text))

    return contexts_by_fn, uncited_claims


def _fn_sort_key(item: tuple[str, tuple[str, int, str]]) -> tuple[int, str]:
    fn_id = item[0]
    return (0, f"{int(fn_id):09d}") if fn_id.isdigit() else (1, fn_id)


def extract_markdown_claims(content: str, *, doc_name: str = "DOC.md") -> list[dict[str, Any]]:
    """Extract normalized technical claims from any Markdown doc (writer-agnostic)."""
    definitions = parse_citation_definitions(content)
    contexts_by_fn, uncited = _extract_doc_claims(
        content, require_section_markers=False, known_footnotes=definitions
    )
    claims: list[dict[str, Any]] = []
    for fn_id, (file_rel, line_no, symbol) in sorted(definitions.items(), key=_fn_sort_key):
        text, trunc = _truncate_claim_text(" ".join(contexts_by_fn.get(fn_id, ())))
        claims.append(
            {
                "source_type": "doc_footnote",
                "doc": doc_name,
                "claim": text,
                "cited": f"{file_rel}:{line_no}",
                "symbol": symbol,
                "truncated": trunc,
            }
        )
    for _line, _ord, uncited_text in uncited:
        text, trunc = _truncate_claim_text(uncited_text)
        claims.append(
            {
                "source_type": "uncited",
                "doc": doc_name,
                "claim": text,
                "cited": None,
                "symbol": None,
                "truncated": trunc,
            }
        )
    return claims


def _resolve_doc_tags(
    doc_paths: Sequence[Path], docs_root: Path, repo_path: Path
) -> list[tuple[Path, str]]:
    docs_resolved = docs_root.resolve()
    repo_resolved = repo_path.resolve()

    def _base_tag(p: Path) -> str:
        if p.name == "DESIGN.md":
            return "DESIGN"
        if p.name == "USER_GUIDE.md":
            return "GUIDE"
        return p.stem.upper()

    def _rel_path(p: Path, roots: tuple[Path, ...]) -> Path:
        rp = p.resolve()
        for root in roots:
            try:
                return rp.relative_to(root)
            except ValueError:
                continue
        return rp

    tags = [_base_tag(p) for p in doc_paths]
    for fmt in (
        lambda p: _rel_path(p, (docs_resolved, repo_resolved)).with_suffix("").as_posix().upper(),
        lambda p: _rel_path(p, (repo_resolved,)).with_suffix("").as_posix().upper(),
        lambda p: _rel_path(p, (repo_resolved,)).as_posix().upper(),
        lambda p: _rel_path(p, (repo_resolved,)).as_posix(),
        lambda p: p.resolve().as_posix(),
    ):
        if len(set(tags)) == len(tags):
            break
        counts: dict[str, int] = {}
        for t in tags:
            counts[t] = counts.get(t, 0) + 1
        tags = [fmt(p) if counts[t] > 1 else t for p, t in zip(doc_paths, tags, strict=True)]
    return list(zip(doc_paths, tags, strict=True))


def plan_claims(
    repo: str | Path,
    docs_dir: str = DEFAULT_DOCS_DIR,
    descriptions: Mapping[str, Any] | None = None,
    *,
    cache_dir: str | Path | None = None,
    writer_agnostic: bool = False,
    doc_files: Sequence[str | Path] | None = None,
) -> list[ClaimPacket]:
    """Build verification claim packets from docs, uncited prose, and descriptions."""
    repo_path = Path(repo).resolve()
    docs_root = Path(docs_dir) if Path(docs_dir).is_absolute() else repo_path / docs_dir

    db_path = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir).index_db
    conn: sqlite3.Connection | None = None
    if db_path.is_file():
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        except sqlite3.Error:
            conn = None

    claims: list[ClaimPacket] = []
    try:
        target_docs: Sequence[str | Path] = doc_files if doc_files is not None else CANONICAL_DOCS
        resolved_docs: list[Path] = []
        seen_doc_paths: set[Path] = set()
        for doc_name in target_docs:
            p = Path(doc_name)
            doc_path = p if p.is_absolute() else docs_root / p
            if not doc_path.is_file():
                continue
            rp = doc_path.resolve()
            if rp in seen_doc_paths:
                continue
            seen_doc_paths.add(rp)
            resolved_docs.append(doc_path)

        for doc_path, doc_tag in _resolve_doc_tags(resolved_docs, docs_root, repo_path):
            content = doc_path.read_text(encoding="utf-8", errors="replace")
            definitions = parse_citation_definitions(content)
            contexts_by_fn, uncited_claims = _extract_doc_claims(
                content,
                require_section_markers=not writer_agnostic,
                known_footnotes=definitions,
            )

            for fn_id, (file_rel, line_no, symbol) in sorted(definitions.items(), key=_fn_sort_key):
                s_line, e_line, s_text = _extract_capped_span(repo_path, conn, file_rel, line_no)
                raw_claim = " ".join(contexts_by_fn.get(fn_id, ()))
                claim_text, is_truncated = _truncate_claim_text(raw_claim)
                claims.append(
                    ClaimPacket(
                        key=f"{doc_tag}#{fn_id}",
                        source_type="doc_footnote",
                        doc=doc_tag,
                        claim=claim_text,
                        cited=f"{file_rel}:{line_no}",
                        symbol=symbol,
                        span_file=file_rel,
                        span_start_line=s_line,
                        span_end_line=e_line,
                        span_text=s_text,
                        citation_is_doc=_is_doc_path(file_rel),
                        truncated=is_truncated,
                        context_hints=_extract_context_hints(conn, file_rel, line_no, symbol),
                    )
                )

            for uncited_line, uncited_ordinal, uncited_text in uncited_claims:
                claim_text, is_truncated = _truncate_claim_text(uncited_text)
                claims.append(
                    ClaimPacket(
                        key=f"{doc_tag}#UNCITED:{uncited_line}:{uncited_ordinal}",
                        source_type="uncited",
                        doc=doc_tag,
                        claim=claim_text,
                        cited=None,
                        symbol=None,
                        span_file=None,
                        span_start_line=None,
                        span_end_line=None,
                        span_text="",
                        citation_is_doc=False,
                        truncated=is_truncated,
                    )
                )

        desc_payload = descriptions
        if desc_payload is None:
            desc_file = docs_root / "arch" / "descriptions.json"
            if desc_file.is_file():
                try:
                    desc_payload = json.loads(desc_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    desc_payload = None

        if isinstance(desc_payload, Mapping) and isinstance(desc_payload.get("entries"), Mapping):
            for node_id in sorted(desc_payload["entries"]):
                entry = desc_payload["entries"][node_id]
                if not isinstance(entry, Mapping):
                    continue
                cites = [str(c) for c in (entry.get("citations") or ())]
                first_cite = cites[0] if cites else None
                s_line, e_line, s_text = (None, None, "")
                span_file: str | None = None
                if first_cite and ":" in first_cite:
                    fpart, lpart = first_cite.rsplit(":", 1)
                    if lpart.isdigit():
                        span_file = fpart
                        s_line, e_line, s_text = _extract_capped_span(
                            repo_path, conn, fpart, int(lpart)
                        )
                summary = str(entry.get("summary") or "")
                details = str(entry.get("details") or "")
                combined_claim, desc_truncated = _truncate_claim_text(
                    f"{summary} {details}".strip()
                )
                desc_line = (
                    int(first_cite.rsplit(":", 1)[1])
                    if first_cite and ":" in first_cite and first_cite.rsplit(":", 1)[1].isdigit()
                    else None
                )
                claims.append(
                    ClaimPacket(
                        key=f"DESC#{node_id}",
                        source_type="description",
                        doc="DESCRIPTIONS",
                        claim=combined_claim,
                        cited=first_cite,
                        symbol=None,
                        span_file=span_file,
                        span_start_line=s_line,
                        span_end_line=e_line,
                        span_text=s_text,
                        citation_is_doc=_is_doc_path(span_file),
                        truncated=desc_truncated,
                        context_hints=_extract_context_hints(conn, span_file, desc_line),
                    )
                )
                if str(node_id).startswith("flow:") and isinstance(entry.get("steps"), list):
                    for idx, st in enumerate(entry["steps"]):
                        if not isinstance(st, Mapping):
                            continue
                        st_cite = str(st.get("citation") or "")
                        st_file: str | None = None
                        st_line_no: int | None = None
                        st_s, st_e, st_txt = (None, None, "")
                        if ":" in st_cite:
                            fp, lp = st_cite.rsplit(":", 1)
                            if lp.isdigit():
                                st_file = fp
                                st_line_no = int(lp)
                                st_s, st_e, st_txt = _extract_capped_span(
                                    repo_path, conn, fp, st_line_no
                                )
                        st_claim, st_truncated = _truncate_claim_text(
                            str(st.get("narration") or "")
                        )
                        st_sym = str(st.get("node_id") or "") or None
                        claims.append(
                            ClaimPacket(
                                key=f"DESC#{node_id}#step{idx}",
                                source_type="flow_narration",
                                doc="DESCRIPTIONS",
                                claim=st_claim,
                                cited=st_cite or None,
                                symbol=st_sym,
                                span_file=st_file,
                                span_start_line=st_s,
                                span_end_line=st_e,
                                span_text=st_txt,
                                citation_is_doc=_is_doc_path(st_file),
                                truncated=st_truncated,
                                context_hints=_extract_context_hints(
                                    conn, st_file, st_line_no, st_sym
                                ),
                            )
                        )
    finally:
        if conn is not None:
            conn.close()

    return claims


def _load_verdict_rows(
    verdicts_jsonl: Path | str | Sequence[Path | str],
    *,
    default_judge_model: str | None = None,
    require_judge_model: bool = True,
) -> list[dict[str, Any]]:
    paths: list[Path]
    if isinstance(verdicts_jsonl, (str, Path)):
        paths = [Path(verdicts_jsonl)]
    else:
        paths = [Path(p) for p in verdicts_jsonl]

    rows: list[dict[str, Any]] = []
    fallback_judge = default_judge_model.strip() if default_judge_model else ""
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"Verdicts file does not exist: {path}")
        for line_no, raw_line in enumerate(
            path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
        ):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except ValueError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{line_no}: verdict line must be a JSON object")
            key = str(obj.get("key") or "").strip()
            verdict = str(obj.get("verdict") or "").strip()
            if not key:
                raise ValueError(f"{path}:{line_no}: verdict missing 'key'")
            if verdict not in VALID_VERDICTS:
                raise ValueError(f"{path}:{line_no}: invalid verdict {verdict!r}")
            j_model = obj.get("judge_model")
            judge = (
                str(j_model).strip()
                if isinstance(j_model, str) and j_model.strip()
                else fallback_judge
            )
            if require_judge_model and not judge:
                raise ValueError(
                    f"{path}:{line_no}: verdict missing 'judge_model' "
                    "(pass --judge-model or set judge_model on every row)"
                )
            rows.append({**obj, "key": key, "verdict": verdict, "judge_model": judge})
    return rows


def _read_plan_keys(plan_path: Path) -> list[str]:
    if not plan_path.is_file():
        raise FileNotFoundError(
            f"Claims plan does not exist: {plan_path} (run 'arch-indexer verify-claims plan' first)"
        )
    try:
        payload = json.loads(plan_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"{plan_path}: invalid JSON: {exc}") from exc
    claims = payload.get("claims") if isinstance(payload, dict) else None
    if not isinstance(claims, list):
        raise ValueError(f"{plan_path}: claims plan is missing a 'claims' list")
    keys: list[str] = []
    for idx, item in enumerate(claims):
        key = item.get("key") if isinstance(item, dict) else None
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"{plan_path}: claims[{idx}] is missing a 'key'")
        keys.append(key.strip())
    return keys


def gate_claims(
    verdicts_jsonl: Path | str | Sequence[Path | str],
    *,
    writer_model: str,
    judges: int = DEFAULT_JUDGES,
    max_partial: float = DEFAULT_MAX_PARTIAL,
    judge_model: str | None = None,
    writer_family: str | None = None,
    judge_family: str | None = None,
    planned_keys: Sequence[str] | None = None,
) -> GateResult:
    """Evaluate judge verdicts against the §8.5 thresholds.

    Refuses same-family judge and writer models with ``JudgeWriterConflictError``.
    Raises ``ValueError`` when fewer distinct judges voted than ``judges``, and,
    when ``planned_keys`` is given, when a planned claim has no verdict or lacks
    a vote from every requested judge. With ``planned_keys``, totals and rates
    cover only the planned claims; verdicts for other keys are ignored.
    """
    writer_norm = writer_model.strip().lower()
    if not writer_norm:
        raise ValueError("writer_model must be a non-empty string")
    w_family = _resolve_family(writer_model, writer_family, role="writer")
    if judges < 1:
        raise ValueError("judges must be >= 1")
    if max_partial < 0.0 or max_partial > 1.0:
        raise ValueError("max_partial must be between 0.0 and 1.0")
    if judge_model:
        j_family = _resolve_family(judge_model, judge_family, role="judge")
        if j_family == w_family:
            raise JudgeWriterConflictError(
                f"Refusing gate: judge_model ({judge_model!r}, family {j_family!r}) "
                f"must differ in family from writer_model ({writer_model!r}, family {w_family!r})"
            )

    rows = _load_verdict_rows(verdicts_jsonl, default_judge_model=judge_model)

    override_judge = judge_model.strip() if judge_model else ""
    if judge_family and not override_judge:
        row_judges = {str(row.get("judge_model") or "") for row in rows}
        if len(row_judges) == 1:
            override_judge = next(iter(row_judges))
        elif any((_recognized_model_family_info(j) or ("", ""))[1] == "vendor" for j in row_judges):
            raise ValueError(
                "--judge-family is ambiguous across several judge models with a vendor-only "
                "name: pass --judge-model to name the judge it applies to"
            )

    seen_judges: list[str] = []
    seen_judge_set: set[str] = set()
    seen_votes: set[tuple[str, str]] = set()
    by_key: dict[str, list[dict[str, Any]]] = {}

    for row in rows:
        j_str = str(row.get("judge_model") or "")
        row_family = _resolve_family(
            j_str, judge_family, role="judge", vendor_override=j_str == override_judge
        )
        if row_family == w_family:
            raise JudgeWriterConflictError(
                f"Refusing gate: row {row['key']!r} judge_model ({j_str!r}, family {row_family!r}) "
                f"matches writer_model family ({writer_model!r}, family {w_family!r})"
            )
        vote = (row["key"], j_str)
        if vote in seen_votes:
            raise ValueError(f"duplicate verdict for claim {row['key']!r} from judge {j_str!r}")
        seen_votes.add(vote)
        if j_str not in seen_judge_set:
            seen_judge_set.add(j_str)
            seen_judges.append(j_str)
        by_key.setdefault(row["key"], []).append(row)

    if by_key and len(seen_judges) < judges:
        raise ValueError(
            f"expected at least {judges} distinct judge model(s), "
            f"found {len(seen_judges)}: {', '.join(seen_judges)}"
        )

    if planned_keys is not None:
        planned = set(planned_keys)
        missing = sorted(planned - set(by_key))
        if missing:
            shown = ", ".join(missing[:5])
            raise ValueError(f"{len(missing)} planned claim(s) have no verdict: {shown}")
        by_key = {key: by_key[key] for key in planned}
        for key in sorted(planned):
            key_judges = {str(v.get("judge_model") or "") for v in by_key[key]}
            if len(key_judges) < judges:
                raise ValueError(
                    f"claim {key!r} has verdicts from {len(key_judges)} judge model(s); "
                    f"--judges {judges} requires {judges}"
                )

    quorum = (judges // 2) + 1
    contradicted_keys: list[str] = []
    partial_keys: list[str] = []
    bad_citation_keys: list[str] = []
    disputed_keys: list[str] = []
    partial_or_contradicted_keys: list[str] = []
    failures: list[dict[str, Any]] = []

    for key in sorted(by_key):
        votes = by_key[key]
        c_votes = sum(1 for v in votes if v["verdict"] == "contradicted")
        p_votes = sum(1 for v in votes if v["verdict"] == "partial")
        b_votes = sum(1 for v in votes if v["verdict"] == "bad-citation")
        pc_votes = c_votes + p_votes
        flag_votes = pc_votes + b_votes

        if pc_votes >= quorum:
            partial_or_contradicted_keys.append(key)

        consensus: str | None = None
        if c_votes >= quorum:
            contradicted_keys.append(key)
            consensus = "contradicted"
        elif pc_votes >= quorum:
            partial_keys.append(key)
            consensus = "partial"
        elif b_votes >= quorum:
            bad_citation_keys.append(key)
            consensus = "bad-citation"
        elif flag_votes >= quorum:
            disputed_keys.append(key)
            consensus = "disputed"

        if consensus is not None:
            failures.append(
                {
                    "key": key,
                    "consensus": consensus,
                    "verdicts": [v["verdict"] for v in votes],
                    "evidence": next((v.get("evidence") for v in votes if v.get("evidence")), ""),
                    "note": next((v.get("note") for v in votes if v.get("note")), ""),
                }
            )

    total_claims = len(by_key)
    partial_plus_bad_rate = (
        (len(partial_keys) + len(bad_citation_keys) + len(disputed_keys)) / total_claims
        if total_claims > 0
        else 0.0
    )
    flagged_keys = sorted(
        set(contradicted_keys) | set(partial_keys) | set(bad_citation_keys) | set(disputed_keys)
    )

    reasons: list[str] = []
    if total_claims == 0:
        reasons.append("no verdict rows found")
    if contradicted_keys:
        reasons.append(f"{len(contradicted_keys)} contradicted claim(s)")
    if partial_plus_bad_rate > max_partial:
        reasons.append(
            f"partial+bad-citation rate {partial_plus_bad_rate:.1%} exceeds {max_partial:.1%}"
        )

    return GateResult(
        passed=not reasons,
        total_claims=total_claims,
        contradicted_keys=contradicted_keys,
        partial_keys=partial_keys,
        bad_citation_keys=bad_citation_keys,
        disputed_keys=disputed_keys,
        partial_or_contradicted_keys=partial_or_contradicted_keys,
        flagged_keys=flagged_keys,
        partial_plus_bad_rate=partial_plus_bad_rate,
        max_partial=max_partial,
        judges=judges,
        quorum=quorum,
        writer_model=writer_model,
        judge_models=seen_judges,
        failures=failures,
        reason="; ".join(reasons),
    )


def run_verify_claims_plan(
    repo: str | Path,
    *,
    docs_dir: str = DEFAULT_DOCS_DIR,
    descriptions_path: str | Path | None = None,
    cache_dir: str | Path | None = None,
    out_path: str | Path | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """CLI handler for ``arch-indexer verify-claims plan``."""
    stdout = out if out is not None else sys.stdout
    stderr = err if err is not None else sys.stderr

    repo_path = Path(repo).resolve()
    if not repo_path.is_dir():
        stderr.write(f"Error: Target repository does not exist: {repo_path}\n")
        return 1

    desc_payload: dict[str, Any] | None = None
    if descriptions_path is not None:
        dp = Path(descriptions_path)
        if not dp.is_absolute():
            dp = repo_path / dp
        if not dp.is_file():
            stderr.write(f"Error: Descriptions file '{dp}' does not exist\n")
            return 1
        try:
            desc_payload = json.loads(dp.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            stderr.write(f"Error reading '{dp}': {exc}\n")
            return 1

    claims = plan_claims(
        repo_path,
        docs_dir=docs_dir,
        descriptions=desc_payload,
        cache_dir=cache_dir,
    )
    cache_paths = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir)
    target_out = (
        Path(out_path) if out_path is not None else cache_paths.repo_cache_dir / "claims-plan.json"
    )
    target_out.parent.mkdir(parents=True, exist_ok=True)
    target_out.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": repo_path.name,
                "total_claims": len(claims),
                "claims": [c.to_payload() for c in claims],
            },
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    stdout.write(f"Planned {len(claims)} claim(s) -> {target_out}\n")
    return 0


def _apply_verified_by(
    descriptions: dict[str, Any],
    planned_keys: Sequence[str],
    result: GateResult,
    judge_label: str,
    at_commit: str,
) -> None:
    entries = descriptions.get("entries")
    if not isinstance(entries, Mapping):
        raise ValueError("descriptions.json is missing an 'entries' object")
    planned = set(planned_keys)
    partial = set(result.partial_keys)
    disputed = set(result.disputed_keys)
    failed = set(result.contradicted_keys) | set(result.bad_citation_keys)
    for entry_id, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        keys = {f"DESC#{entry_id}"}
        steps = entry.get("steps")
        if isinstance(steps, list):
            for idx, step in enumerate(steps):
                if isinstance(step, Mapping):
                    keys.add(f"DESC#{entry_id}#step{idx}")
        judged = keys & planned
        if not judged:
            continue
        verified_by: dict[str, str] | None = None
        if not (judged & failed):
            if judged & disputed:
                verdict = "disputed"
            elif judged & partial:
                verdict = "partial"
            else:
                verdict = "supported"
            verified_by = {
                "judge_model": judge_label,
                "verdict": verdict,
                "at_commit": at_commit,
            }
        entry["verified_by"] = verified_by


def _record_claim_verification(
    repo_path: Path,
    docs_dir: str,
    descriptions_path: str | Path | None,
    planned_keys: Sequence[str],
    result: GateResult,
) -> None:
    docs_root = Path(docs_dir) if Path(docs_dir).is_absolute() else repo_path / docs_dir
    desc_path = (
        Path(descriptions_path)
        if descriptions_path is not None
        else docs_root / "arch" / "descriptions.json"
    )
    if not desc_path.is_absolute():
        desc_path = repo_path / desc_path
    if not desc_path.is_file():
        return

    data = json.loads(desc_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{desc_path}: root must be a JSON object")
    _apply_verified_by(
        data,
        planned_keys,
        result,
        ", ".join(sorted(result.judge_models)),
        git_head(repo_path) or "",
    )
    desc_path.write_text(
        json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    write_descriptions_js(data, desc_path.parent / "descriptions.js")


def run_verify_claims_gate(
    repo: str | Path,
    *,
    verdicts: Sequence[str | Path],
    writer_model: str,
    judge_model: str | None = None,
    writer_family: str | None = None,
    judge_family: str | None = None,
    judges: int = DEFAULT_JUDGES,
    max_partial: float = DEFAULT_MAX_PARTIAL,
    plan_path: str | Path | None = None,
    descriptions_path: str | Path | None = None,
    docs_dir: str = DEFAULT_DOCS_DIR,
    cache_dir: str | Path | None = None,
    output_format: str = "text",
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """CLI handler for ``arch-indexer verify-claims gate`` (0 pass, 3 gate fail, 1 error)."""
    stdout = out if out is not None else sys.stdout
    stderr = err if err is not None else sys.stderr

    repo_path = Path(repo).resolve()
    if not repo_path.is_dir():
        stderr.write(f"Error: Target repository does not exist: {repo_path}\n")
        return 1

    resolved_verdicts: list[Path] = []
    for raw_v in verdicts:
        vp = Path(raw_v)
        if not vp.is_absolute():
            vp = repo_path / vp
        resolved_verdicts.append(vp)

    cache_paths = RepoCachePaths.from_repo(repo_path, cache_dir_override=cache_dir)
    if plan_path is not None:
        plan_file = Path(plan_path)
        if not plan_file.is_absolute():
            plan_file = repo_path / plan_file
    else:
        plan_file = cache_paths.repo_cache_dir / "claims-plan.json"

    try:
        planned_keys = _read_plan_keys(plan_file)
        result = gate_claims(
            resolved_verdicts[0] if len(resolved_verdicts) == 1 else resolved_verdicts,
            writer_model=writer_model,
            judges=judges,
            max_partial=max_partial,
            judge_model=judge_model,
            writer_family=writer_family,
            judge_family=judge_family,
            planned_keys=planned_keys,
        )
        _record_claim_verification(
            repo_path,
            docs_dir,
            descriptions_path,
            planned_keys,
            result,
        )
    except JudgeWriterConflictError as exc:
        stderr.write(f"Error: {exc}\n")
        return 1
    except (OSError, ValueError) as exc:
        stderr.write(f"Error evaluating claims gate: {exc}\n")
        return 1

    if output_format == "json":
        stdout.write(
            json.dumps(result.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        )
    else:
        status = "PASS" if result.passed else "FAIL"
        stdout.write(
            f"verify-claims gate: {status} ({result.total_claims} claims, "
            f"contradicted={len(result.contradicted_keys)}, "
            f"partial={len(result.partial_keys)}, "
            f"bad-citation={len(result.bad_citation_keys)}, "
            f"disputed={len(result.disputed_keys)}, "
            f"rate={result.partial_plus_bad_rate:.1%}, quorum={result.quorum}/{result.judges})\n"
        )
        if result.reason:
            stdout.write(f"Reason: {result.reason}\n")
        for failure in result.failures[:20]:
            detail = failure["note"] or failure["evidence"]
            stdout.write(f"  {failure['consensus']}: {failure['key']} — {detail}\n")

    return 0 if result.passed else 3


_DEFECTIVE_VERDICTS = frozenset({"contradicted", "partial", "bad-citation"})
DEFAULT_CALIBRATION_MIN_PR = 0.90


def calibrate_judge(
    ground_truth: Sequence[Mapping[str, Any]],
    verdicts: Path | str | Sequence[Mapping[str, Any]],
    *,
    doc_count: int | None = None,
    min_precision: float = DEFAULT_CALIBRATION_MIN_PR,
    min_recall: float = DEFAULT_CALIBRATION_MIN_PR,
) -> dict[str, Any]:
    """Score judge verdicts on a seeded true/false/partial/bad-citation calibration suite."""
    if (
        isinstance(min_precision, bool)
        or not isinstance(min_precision, (int, float))
        or not (0.0 <= min_precision <= 1.0)
    ):
        raise ValueError("min_precision must be between 0.0 and 1.0")
    if (
        isinstance(min_recall, bool)
        or not isinstance(min_recall, (int, float))
        or not (0.0 <= min_recall <= 1.0)
    ):
        raise ValueError("min_recall must be between 0.0 and 1.0")
    if doc_count is not None and (
        isinstance(doc_count, bool) or not isinstance(doc_count, int) or doc_count <= 0
    ):
        raise ValueError("doc_count must be a positive integer")
    if isinstance(ground_truth, (str, bytes, bytearray)) or not isinstance(ground_truth, Sequence):
        raise ValueError("ground_truth must be a sequence of objects")

    if isinstance(verdicts, (Path, str)):
        rows: Sequence[Any] = _load_verdict_rows(verdicts, require_judge_model=False)
    elif isinstance(verdicts, (bytes, bytearray)) or not isinstance(verdicts, Sequence):
        raise ValueError("verdicts must be a file path or sequence of objects")
    else:
        rows = verdicts

    verdict_by_key: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError(f"invalid calibration verdict row: {row!r}")
        key = str(row.get("key") or "").strip()
        verdict = str(row.get("verdict") or "").strip().lower()
        if not key or verdict not in VALID_VERDICTS:
            raise ValueError(f"invalid calibration verdict row: {row!r}")
        if key in verdict_by_key:
            raise ValueError(f"duplicate calibration verdict for claim {key!r}")
        verdict_by_key[key] = verdict

    gt_entries: list[tuple[str, str, str | None]] = []
    seen_gt_keys: set[str] = set()
    for item in ground_truth:
        if not isinstance(item, Mapping):
            raise ValueError(f"invalid calibration ground-truth item: {item!r}")
        key = str(item.get("key") or "").strip()
        expected = str(item.get("expected_verdict") or item.get("verdict") or "").strip().lower()
        if not key or expected not in VALID_VERDICTS:
            raise ValueError(f"invalid calibration ground-truth item: {item!r}")
        if key in seen_gt_keys:
            raise ValueError(f"duplicate calibration ground-truth key: {key!r}")
        seen_gt_keys.add(key)
        gt_entries.append((key, expected, str(item["doc"]) if item.get("doc") else None))

    missing = sorted(seen_gt_keys - set(verdict_by_key))
    if missing:
        shown = ", ".join(missing[:5])
        raise ValueError(
            f"{len(missing)} calibration ground-truth claim(s) have no verdict: {shown}"
        )

    tp = fp = fn = tn = exact = 0
    by_expected: dict[str, dict[str, int]] = {}
    mismatches: list[dict[str, str]] = []
    docs_seen: set[str] = set()
    for key, expected, doc in gt_entries:
        if doc:
            docs_seen.add(doc)
        actual = verdict_by_key[key]
        exp_def, act_def = expected in _DEFECTIVE_VERDICTS, actual in _DEFECTIVE_VERDICTS
        tp += int(exp_def and act_def)
        fp += int(not exp_def and act_def)
        fn += int(exp_def and not act_def)
        tn += int(not exp_def and not act_def)
        if actual == expected:
            exact += 1
        else:
            mismatches.append({"key": key, "expected": expected, "actual": actual})
        bucket = by_expected.setdefault(expected, {"total": 0, "exact": 0, "detected": 0})
        bucket["total"] += 1
        bucket["exact"] += int(actual == expected)
        bucket["detected"] += int(exp_def and act_def)

    total = len(gt_entries)
    resolved_docs = doc_count if doc_count is not None else (len(docs_seen) or (1 if total else 0))
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    density = total / resolved_docs if resolved_docs > 0 else 0.0
    return {
        "passed": total > 0 and precision >= min_precision and recall >= min_recall,
        "total_claims": total,
        "doc_count": resolved_docs,
        "claims_per_doc": round(density, 4),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "exact_accuracy": round(exact / total if total > 0 else 0.0, 6),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "by_expected": by_expected,
        "mismatches": mismatches,
        "min_precision": min_precision,
        "min_recall": min_recall,
    }


def run_verify_claims_calibrate(
    ground_truth_path: str | Path,
    verdicts_path: str | Path,
    *,
    doc_count: int | None = None,
    min_precision: float = DEFAULT_CALIBRATION_MIN_PR,
    min_recall: float = DEFAULT_CALIBRATION_MIN_PR,
    output_format: str = "text",
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """CLI handler for ``arch-indexer verify-claims calibrate`` (0 pass, 3 fail, 1 error)."""
    stdout = out if out is not None else sys.stdout
    stderr = err if err is not None else sys.stderr
    try:
        gt_raw = json.loads(Path(ground_truth_path).read_text(encoding="utf-8"))
        if isinstance(gt_raw, Mapping):
            gt_items = gt_raw["claims"]
            raw_doc_count = gt_raw.get("doc_count")
        elif isinstance(gt_raw, list):
            gt_items = gt_raw
            raw_doc_count = None
        else:
            raise ValueError("ground-truth JSON must be an object with 'claims' or a list")
        if not isinstance(gt_items, list):
            raise ValueError("ground-truth 'claims' must be a list")
        resolved_docs = doc_count
        if resolved_docs is None and raw_doc_count is not None:
            if isinstance(raw_doc_count, bool) or not isinstance(raw_doc_count, int):
                raise ValueError("ground-truth 'doc_count' must be a positive integer")
            resolved_docs = raw_doc_count
        result = calibrate_judge(
            gt_items,
            verdicts_path,
            doc_count=resolved_docs,
            min_precision=min_precision,
            min_recall=min_recall,
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        stderr.write(f"Error running calibration: {exc}\n")
        return 1

    if output_format == "json":
        stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    else:
        status = "PASS" if result["passed"] else "FAIL"
        stdout.write(
            f"verify-claims calibrate: {status} ({result['total_claims']} claims, "
            f"{result['claims_per_doc']:.2f} claims/doc, "
            f"P={result['precision']:.1%}, R={result['recall']:.1%}, "
            f"exact={result['exact_accuracy']:.1%})\n"
        )
    return 0 if result["passed"] else 3
