"""Markdown line-splitting and fenced-code/comment masking helpers."""

from __future__ import annotations

import re
from collections.abc import Sequence

FENCE_OPEN_RE = re.compile(r"^\s*(?P<fence>`{3,}|~{3,})(?P<info>.*)$")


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
