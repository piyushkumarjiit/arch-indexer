# SPDX-License-Identifier: FSL-1.1-ALv2
"""JS/TS URL argument and config-object scanning helpers for HTTP wrapper detection."""

from __future__ import annotations

import re
from typing import Any


def _strip_template_interpolations(raw: str) -> str:
    """Replace balanced ``${...}`` template interpolations with ``*``."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "$" and i + 1 < n and raw[i + 1] == "{":
            depth = 1
            j = i + 2
            quote: str | None = None
            while j < n and depth > 0:
                ch = raw[j]
                if quote is not None:
                    if ch == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if ch == quote:
                        quote = None
                elif ch in ("'", '"', "`"):
                    quote = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                j += 1
            out.append("*")
            i = j
            continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def _is_valid_http_url_or_route(url_val: str) -> bool:
    """Return True if ``url_val`` is an HTTP URL or route path literal/template."""
    if not url_val:
        return False
    normalized = _strip_template_interpolations(url_val)
    if not (
        normalized.startswith("/")
        or normalized.startswith("http://")
        or normalized.startswith("https://")
        or normalized.startswith("*/")
    ):
        return False
    return not any(ch.isspace() or ch in '<>"' for ch in normalized)


def _extract_object_property_value(obj_text: str, prop: str) -> str | None:
    """Extract the top-level ``prop`` value (or shorthand) from a JS/TS ``{ ... }`` literal."""
    s = obj_text.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    entries: list[str] = []
    n = len(s)
    i = 1
    entry_start = 1
    brace_depth = 1
    paren_depth = 0
    bracket_depth = 0
    # Stack items: ("str", quote_char) | ("tpl", "`") | ("interp", brace_depth_on_entry)
    stack: list[tuple[str, Any]] = []
    while i < n:
        ch = s[i]
        top = stack[-1] if stack else None
        if top is not None and top[0] == "str":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == top[1]:
                stack.pop()
            i += 1
            continue
        if top is not None and top[0] == "tpl":
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                stack.pop()
                i += 1
                continue
            if ch == "$" and i + 1 < n and s[i + 1] == "{":
                brace_depth += 1
                stack.append(("interp", brace_depth))
                i += 2
                continue
            i += 1
            continue

        if ch in ("'", '"'):
            stack.append(("str", ch))
        elif ch == "`":
            stack.append(("tpl", "`"))
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            if brace_depth == 1 and paren_depth == 0 and bracket_depth == 0:
                entries.append(s[entry_start:i])
                break
            brace_depth -= 1
            if top is not None and top[0] == "interp" and brace_depth < top[1]:
                stack.pop()
        elif ch == "," and brace_depth == 1 and paren_depth == 0 and bracket_depth == 0:
            entries.append(s[entry_start:i])
            entry_start = i + 1
        i += 1

    prop_re = re.compile(
        rf"""^(?:{re.escape(prop)}|['"]{re.escape(prop)}['"])\s*:\s*(.+)$""",
        re.DOTALL,
    )
    for entry in entries:
        item = entry.strip()
        if not item or item.startswith("..."):
            continue
        if item == prop:
            return prop
        m = prop_re.match(item)
        if m:
            return m.group(1).strip()
    return None


def _url_param_indices(args: list[Any], params: list[Any], url_positions: set[int]) -> set[int]:
    """Indices of ``params`` forwarded as the URL argument at ``url_positions``."""
    indices: set[int] = set()
    for arg in args:
        if arg.get("pos") not in url_positions:
            continue
        target = str(arg.get("text") or "").strip()
        if target.startswith("{") and target.endswith("}"):
            target = _extract_object_property_value(target, "url")
            if target is None:
                continue
        for idx, pname in enumerate(params):
            pstr = str(pname)
            if target == pstr or re.search(rf"\b{re.escape(pstr)}\b", target):
                indices.add(idx)
    return indices
