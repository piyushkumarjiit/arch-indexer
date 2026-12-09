"""Markdown line-splitting, masking, sentence-splitting, and prose-unit helpers."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

FENCE_OPEN_RE = re.compile(r"^\s*(?P<fence>`{3,}|~{3,})(?P<info>.*)$")

_ABBREV_RE = re.compile(
    r"(?:\b(?i:e\.g|i\.e|etc|vs|cf|approx|fig|sec|no|dr|mr|ms)\.|(?:\b[A-Z]\.))$"
)
_SECTION_START_RE = re.compile(
    r"<!--\s*SECTION:(?P<id>[a-zA-Z0-9_\-]+):START(?::(?P<flag>[^>\s]+))?\s*-->",
    re.IGNORECASE,
)
_SECTION_END_RE = re.compile(
    r"<!--\s*SECTION:(?P<id>[a-zA-Z0-9_\-]+):END\s*-->",
    re.IGNORECASE,
)
_FOOTNOTE_DEF_RE = re.compile(r"^\s*\[\^(?P<id>[^\]]+)\]:")
_FOOTNOTE_REF_RE = re.compile(r"\[\^[^\]]+\]")
_HEADING_RE = re.compile(r"^(?P<hashes>#{1,6})\s+(?P<title>.*)$")
_HOWTO_HEADING_RE = re.compile(r"^#{2,6}\s+How to\b", re.IGNORECASE)
_REFERENCES_HEADING_RE = re.compile(r"^#{1,6}\s+References\b", re.IGNORECASE)
_THEMATIC_BREAK_RE = re.compile(r"^(?:[-*_]\s*){3,}$")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$")
_ORDERED_STEP_RE = re.compile(r"^\s*\d+[.)]\s+")
_BULLET_ITEM_RE = re.compile(r"^\s*[-*+]\s+")
_INLINE_CODE_RE = re.compile(r"(`+)(?:(?!\1).)*?\1")
_MD_LINK_RE = re.compile(r"!?\[(?P<label>[^\]]*)\]\([^)]*\)")
_BARE_URL_RE = re.compile(r"(?:https?|wss?)://\S+")
_PATH_TOKEN_RE = re.compile(
    r"(?<![\w/])(?:\./[\w./-]+|/?[\w.-]+(?:/[\w.-]+)+\.[A-Za-z0-9]{1,8})(?!\w)"
)
_PLACEHOLDER_RE = re.compile(r"\[HUMAN INTENT NEEDED\]")
_FRONTMATTER_TARGET_RE = re.compile(r"^\s*target_doc\s*:\s*(?P<val>.+?)\s*$")

PROCEDURAL_IMPERATIVE_VERBS: frozenset[str] = frozenset(
    {
        "add",
        "build",
        "call",
        "check",
        "click",
        "configure",
        "confirm",
        "copy",
        "create",
        "delete",
        "deploy",
        "disable",
        "edit",
        "enable",
        "enter",
        "export",
        "import",
        "inspect",
        "install",
        "navigate",
        "open",
        "pass",
        "paste",
        "query",
        "remove",
        "restart",
        "review",
        "run",
        "save",
        "select",
        "send",
        "set",
        "start",
        "stop",
        "update",
        "verify",
    }
)


@dataclass(frozen=True)
class ProseUnit:
    """A single Markdown prose block with 1-based line number, section, mode, and kind."""

    line: int
    section_id: str
    mode: Literal["descriptive", "procedural"]
    kind: Literal["paragraph", "bullet", "step"]
    text: str


def _split_lines(text: str) -> list[str]:
    """Split text strictly on newline boundaries (\n and \r\n), preserving form feeds."""
    text = text.replace("\r\n", "\n")
    if not text:
        return []
    if text.endswith("\n"):
        text = text[:-1]
    return text.split("\n")


def _mask_lines(lines: Sequence[str], *, mask_comments: bool = True) -> list[str]:
    """Blank out fenced code blocks (and optionally HTML comments) while preserving line count."""
    masked: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    in_comment = False
    for line in lines:
        if in_fence:
            stripped = line.strip()
            if len(stripped) >= fence_len and set(stripped) == {fence_char}:
                in_fence = False
                fence_char = ""
                fence_len = 0
            masked.append("")
            continue
        if not in_comment:
            fence_match = FENCE_OPEN_RE.match(line)
            if fence_match:
                fence = fence_match.group("fence")
                info = fence_match.group("info")
                if not (fence[0] == "`" and "`" in info):
                    in_fence = True
                    fence_char = fence[0]
                    fence_len = len(fence)
                    masked.append("")
                    continue
        chars = list(line)
        index = 0
        while index < len(line):
            if in_comment:
                end = line.find("-->", index)
                if end == -1:
                    if mask_comments:
                        for pos in range(index, len(line)):
                            chars[pos] = " "
                    index = len(line)
                else:
                    if mask_comments:
                        for pos in range(index, end + 3):
                            chars[pos] = " "
                    index = end + 3
                    in_comment = False
                continue
            start = line.find("<!--", index)
            if start == -1:
                break
            end = line.find("-->", start + 4)
            if end == -1:
                if mask_comments:
                    for pos in range(start, len(line)):
                        chars[pos] = " "
                in_comment = True
                index = len(line)
            else:
                if mask_comments:
                    for pos in range(start, end + 3):
                        chars[pos] = " "
                index = end + 3
        masked.append("".join(chars))
    return masked


def mask_fenced_code_blocks(text: str) -> str:
    """Blank out fenced code blocks while preserving exact character offsets."""
    raw_lines = text.splitlines(keepends=True)
    line_parts: list[tuple[str, str]] = []
    for raw_line in raw_lines:
        content = raw_line.rstrip("\r\n")
        ending = raw_line[len(content) :]
        line_parts.append((content, ending))
    masked_bodies = _mask_lines([content for content, _ in line_parts], mask_comments=False)
    return "".join(
        (" " * len(content) if masked == "" and content else masked) + ending
        for (content, ending), masked in zip(line_parts, masked_bodies, strict=True)
    )


def _mask_inline_spans(text: str) -> str:
    """Replace inline code and markdown link targets with spaces of identical length."""
    chars = list(text)

    def _blank(match: re.Match[str]) -> str:
        for i in range(match.start(), match.end()):
            chars[i] = " "
        return ""

    _INLINE_CODE_RE.sub(_blank, text)
    re.sub(r"\]\([^)]*\)", _blank, text)
    return "".join(chars)


def _split_markdown_sentences(text: str) -> list[tuple[int, int, str]]:
    """Split a joined Markdown paragraph/item into complete sentences.

    Preserves inline code, markdown link URLs, decimal numbers, common
    abbreviations, and footnote markers ``[^n]`` before or after terminal
    punctuation. Returns ``[(start_offset, end_offset, sentence_text), ...]``.
    """
    stripped = text.strip()
    if not stripped:
        return []
    masked = _mask_inline_spans(text)
    n = len(text)
    sentences: list[tuple[int, int, str]] = []
    sent_start = 0
    i = 0

    while i < n:
        ch = masked[i]
        if ch in ".!?":
            if ch == "." and i + 1 < n and masked[i + 1].isdigit():
                i += 1
                continue
            if ch == "." and _ABBREV_RE.search(masked[max(0, i - 10) : i + 1]):
                i += 1
                continue

            end = i + 1
            while end < n and masked[end] in ")]}\"'":
                end += 1
            while end < n and masked[end : end + 2] == "[^":
                close = masked.find("]", end + 2)
                if close == -1:
                    break
                end = close + 1

            if end == n:
                seg = text[sent_start:end].strip()
                if seg:
                    sentences.append((sent_start, end, seg))
                sent_start = end
                break

            if text[end].isspace():
                j = end
                while j < n and text[j].isspace():
                    j += 1
                if j == n or text[j].isupper() or text[j].isdigit() or text[j] in "`\"'([":
                    seg = text[sent_start:end].strip()
                    if seg:
                        sentences.append((sent_start, end, seg))
                    sent_start = j
                    i = j
                    continue
        i += 1

    if sent_start < n:
        seg = text[sent_start:].strip()
        if seg:
            sentences.append((sent_start, n, seg))
    return sentences


def _strip_frontmatter(lines: Sequence[str]) -> tuple[int, str]:
    """Return (start_index, target_doc) after skipping optional leading YAML front-matter."""
    if not lines or lines[0].strip() != "---":
        return 0, ""
    target_doc = ""
    for idx in range(1, len(lines)):
        line = lines[idx]
        if line.strip() == "---":
            return idx + 1, target_doc
        m = _FRONTMATTER_TARGET_RE.match(line)
        if m:
            target_doc = m.group("val").strip().strip("\"'")
    return 0, ""


def _first_prose_word(text: str) -> str:
    """Return the lowercased first non-bold, non-code word in text, or ''."""
    cleaned = _INLINE_CODE_RE.sub(" ", text)
    cleaned = cleaned.replace("**", "").replace("__", "").lstrip(" *-_`\"'([")
    match = re.match(r"([A-Za-z]+)", cleaned)
    return match.group(1).lower() if match else ""


def _classify_mode(
    *,
    is_user_guide: bool,
    in_howto: bool,
    kind: Literal["paragraph", "bullet", "step"],
    text: str,
) -> Literal["descriptive", "procedural"]:
    """Classify a prose unit as procedural or descriptive per spec §2.2."""
    if kind == "step" and is_user_guide:
        return "procedural"
    if in_howto and _first_prose_word(text) in PROCEDURAL_IMPERATIVE_VERBS:
        return "procedural"
    return "descriptive"


def iter_prose_units(text: str, doc_name: str = "") -> Iterator[ProseUnit]:
    """Yield ProseUnit blocks from Markdown with exact 1-based start line numbers."""
    lines = _split_lines(text)
    start_idx, fm_target_doc = _strip_frontmatter(lines)
    effective_doc = fm_target_doc or doc_name
    is_user_guide = Path(effective_doc).name == "USER_GUIDE.md"

    units: list[ProseUnit] = []
    cur_kind: Literal["paragraph", "bullet", "step"] | None = None
    cur_line = 0
    cur_section = ""
    cur_howto = False
    cur_parts: list[str] = []

    def _flush() -> None:
        nonlocal cur_kind, cur_line, cur_parts
        if cur_kind is not None and cur_parts:
            joined = " ".join(cur_parts)
            mode = _classify_mode(
                is_user_guide=is_user_guide,
                in_howto=cur_howto,
                kind=cur_kind,
                text=joined,
            )
            units.append(
                ProseUnit(
                    line=cur_line,
                    section_id=cur_section,
                    mode=mode,
                    kind=cur_kind,
                    text=joined,
                )
            )
        cur_kind = None
        cur_line = 0
        cur_parts = []

    in_fence_char = ""
    in_fence_len = 0
    in_comment = False
    section_id = ""
    howto_level: int | None = None
    in_references = False

    for idx in range(start_idx, len(lines)):
        line_no = idx + 1
        raw_line = lines[idx]

        if in_fence_char:
            stripped_fence = raw_line.strip()
            if len(stripped_fence) >= in_fence_len and set(stripped_fence) == {in_fence_char}:
                in_fence_char = ""
                in_fence_len = 0
            continue

        fence_match = FENCE_OPEN_RE.match(raw_line)
        if fence_match and not in_comment:
            fence = fence_match.group("fence")
            info = fence_match.group("info")
            if not (fence[0] == "`" and "`" in info):
                _flush()
                in_fence_char = fence[0]
                in_fence_len = len(fence)
                continue

        if in_comment:
            if "-->" in raw_line:
                in_comment = False
            continue

        if "<!--" in raw_line:
            sec_start = _SECTION_START_RE.search(raw_line)
            if sec_start:
                _flush()
                section_id = sec_start.group("id")
                howto_level = None
                in_references = section_id.lower() in {"design-references", "guide-references"}
            elif _SECTION_END_RE.search(raw_line):
                _flush()
                section_id = ""
                howto_level = None
                in_references = False

            without_comments = re.sub(r"<!--.*?-->", "", raw_line)
            if "<!--" in without_comments:
                _flush()
                in_comment = True
                continue
            raw_line = without_comments

        stripped = raw_line.strip()
        if not stripped:
            _flush()
            continue

        heading_match = _HEADING_RE.match(stripped)
        if heading_match:
            _flush()
            lvl = len(heading_match.group("hashes"))
            if howto_level is not None and lvl <= howto_level:
                howto_level = None
            if _HOWTO_HEADING_RE.match(stripped):
                howto_level = lvl
            if _REFERENCES_HEADING_RE.match(stripped):
                in_references = True
            elif lvl <= 2:
                in_references = False
            continue

        if (
            in_references
            or _THEMATIC_BREAK_RE.match(stripped)
            or _FOOTNOTE_DEF_RE.match(raw_line)
            or stripped.startswith(">")
            or stripped.startswith("|")
            or _TABLE_SEP_RE.match(stripped)
        ):
            _flush()
            continue

        step_match = _ORDERED_STEP_RE.match(raw_line)
        if step_match:
            _flush()
            cur_kind = "step"
            cur_line = line_no
            cur_section = section_id
            cur_howto = howto_level is not None
            cur_parts = [raw_line[step_match.end() :].strip()]
            continue

        bullet_match = _BULLET_ITEM_RE.match(raw_line)
        if bullet_match:
            _flush()
            cur_kind = "bullet"
            cur_line = line_no
            cur_section = section_id
            cur_howto = howto_level is not None
            cur_parts = [raw_line[bullet_match.end() :].strip()]
            continue

        if cur_kind in ("bullet", "step"):
            cur_parts.append(stripped)
            continue

        if cur_kind != "paragraph":
            _flush()
            cur_kind = "paragraph"
            cur_line = line_no
            cur_section = section_id
            cur_howto = howto_level is not None
        cur_parts.append(stripped)

    _flush()
    return iter(units)


def strip_inline_code_and_links(sentence: str) -> str:
    """Remove inline code spans, link targets, footnotes, URLs, paths, and placeholders."""
    text = _PLACEHOLDER_RE.sub(" ", sentence)
    text = _FOOTNOTE_REF_RE.sub("", text)
    text = _MD_LINK_RE.sub(lambda m: m.group("label"), text)
    text = _INLINE_CODE_RE.sub(" ", text)
    text = _BARE_URL_RE.sub(" ", text)
    text = _PATH_TOKEN_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()


def count_prose_words(sentence: str) -> int:
    """Count prose words in a sentence per spec §2.1 (inline code/URL/path = 1 word)."""
    text = _PLACEHOLDER_RE.sub(" ", sentence)
    text = _FOOTNOTE_REF_RE.sub("", text)
    text = _MD_LINK_RE.sub(lambda m: m.group("label"), text)
    text = _INLINE_CODE_RE.sub(" CODE ", text)
    text = _BARE_URL_RE.sub(" URL ", text)
    text = _PATH_TOKEN_RE.sub(" PATH ", text)
    tokens = [tok.strip(".,;:!?\"'()[]{}") for tok in text.split()]
    return sum(1 for tok in tokens if tok)
