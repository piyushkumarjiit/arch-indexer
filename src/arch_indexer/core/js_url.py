# SPDX-License-Identifier: FSL-1.1-ALv2
"""JS/TS URL argument and config-object scanning helpers for HTTP wrapper detection."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from arch_indexer.core.route_link import _QUERY_TEMPLATE_RE


def _skip_braced_interp(raw: str, open_brace: int) -> int:
    """Return index right after matching ``}`` for ``raw[open_brace] == '{'``, or ``len(raw)``."""
    depth = 1
    j = open_brace + 1
    n = len(raw)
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
    return j


def _strip_template_interpolations(raw: str) -> str:
    """Replace balanced ``${...}`` and ``{...}`` placeholders with ``*``."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "$" and i + 1 < n and raw[i + 1] == "{":
            i = _skip_braced_interp(raw, i + 1)
            out.append("*")
            continue
        if raw[i] == "{":
            i = _skip_braced_interp(raw, i)
            out.append("*")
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


_IDENT_PATH_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")
_CALL_EXPR_RE = re.compile(r"^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\((.+)\)$", re.DOTALL)


def _matching_close_quote(s: str, start: int) -> int:
    """Return index of closing ``s[start]`` quote (``'`` or ``"``), or -1."""
    quote = s[start]
    i = start + 1
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return -1


def _matching_close_triple_quote(s: str, start: int) -> int:
    """Return start index of closing triple quote matching ``s[start:start+3]``, or -1."""
    delim = s[start : start + 3]
    i = start + 3
    n = len(s)
    while i <= n - 3:
        if s[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if s[i : i + 3] == delim:
            return i
        i += 1
    return -1


def _matching_close_template(s: str, start: int) -> int:
    """Return index of closing backtick matching ``s[start] == '`'``, or -1."""
    i = start + 1
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "$" and i + 1 < n and s[i + 1] == "{":
            i = _skip_braced_interp(s, i + 1)
            continue
        if ch == "`":
            return i
        i += 1
    return -1


def _matching_close_fstring(s: str, start: int) -> int:
    """Return index of closing quote matching f-string quote at ``s[start]``, or -1."""
    quote = s[start]
    i = start + 1
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if s[i : i + 2] in ("{{", "}}"):
            i += 2
            continue
        if ch == "{":
            i = _skip_braced_interp(s, i)
            continue
        if ch == quote:
            return i
        i += 1
    return -1


def _unquote_simple_literal(raw: str) -> str | None:
    """Return unquoted text for a single/double/triple-quoted literal (not f-string)."""
    s = raw.strip()
    if len(s) >= 6 and s[:3] in ('"""', "'''") and _matching_close_triple_quote(s, 0) == len(s) - 3:
        return s[3:-3]
    if len(s) >= 2 and s[0] in ("'", '"') and _matching_close_quote(s, 0) == len(s) - 1:
        return s[1:-1]
    if (
        len(s) >= 3
        and s[0] in ("r", "R", "u", "U")
        and s[1] in ("'", '"')
        and _matching_close_quote(s, 1) == len(s) - 1
    ):
        return s[2:-1]
    return None


def _split_top_level_plus(expr: str) -> list[str]:
    """Split ``expr`` on top-level ``+`` operators outside quotes/brackets."""
    parts: list[str] = []
    n = len(expr)
    i = 0
    start = 0
    paren = bracket = brace = 0
    while i < n:
        ch = expr[i]
        if ch in ("'", '"'):
            close = _matching_close_quote(expr, i)
            i = (close + 1) if close != -1 else n
            continue
        if ch == "`":
            close = _matching_close_template(expr, i)
            i = (close + 1) if close != -1 else n
            continue
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "+" and paren == 0 and bracket == 0 and brace == 0:
            parts.append(expr[start:i].strip())
            start = i + 1
        i += 1
    parts.append(expr[start:].strip())
    return parts


def _join_helper_parts(prefix: str, inner: str, suffix: str = "") -> str:
    """Join prefix, argument, and optional suffix without introducing ``//``."""
    out = (
        prefix.rstrip("/") + "/" + inner.lstrip("/")
        if prefix.endswith("/") and inner.startswith("/")
        else prefix + inner
    )
    if suffix:
        out = (
            out.rstrip("/") + "/" + suffix.lstrip("/")
            if out.endswith("/") and suffix.startswith("/")
            else out + suffix
        )
    return out


def _matching_close_paren(expr: str, open_idx: int) -> int:
    """Return index of ``)`` matching ``expr[open_idx] == '('``, or -1."""
    depth = 0
    quote: str | None = None
    i = open_idx
    n = len(expr)
    while i < n:
        ch = expr[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _resolve_template_body(
    body: str,
    consts: dict[str, str],
    helpers: dict[str, tuple[str, str]],
    visited: set[str],
    *,
    fstring: bool = False,
) -> tuple[str, bool, bool] | None:
    """Resolve ``${...}`` (or Python f-string ``{...}``) interpolations in ``body``."""
    out: list[str] = []
    concrete = False
    has_unresolved = False
    i = 0
    n = len(body)
    marker = "{" if fstring else "${"
    mlen = len(marker)
    while i < n:
        if fstring and body[i : i + 2] in ("{{", "}}"):
            out.append(body[i])
            concrete = True
            i += 2
            continue
        if body[i : i + mlen] == marker:
            j = _skip_braced_interp(body, i + mlen - 1)
            if j <= n and body[j - 1] == "}":
                inner = body[i + mlen : j - 1].strip()
                if fstring:
                    inner = inner.split("!", 1)[0].split(":", 1)[0].strip()
                resolved = _resolve_expr_inner(inner, consts, helpers, visited)
                if resolved is not None:
                    out.append(resolved[0])
                    concrete = concrete or resolved[1]
                    has_unresolved = has_unresolved or resolved[2]
                elif (
                    not fstring
                    and i > 0
                    and body[i - 1] != "/"
                    and not (out and out[-1].endswith("/"))
                    and (j == n or body[j] != "/")
                    and _QUERY_TEMPLATE_RE.search(inner) is not None
                ):
                    out.append(body[i:j])
                    has_unresolved = True
                elif re.fullmatch(r"[A-Za-z_]\w*", inner):
                    out.append(f"{{{inner}}}")
                    has_unresolved = True
                else:
                    out.append("{param}")
                    has_unresolved = True
                i = j
                continue
        if body[i] == "/" or body[i : i + 4] == "http":
            concrete = True
        out.append(body[i])
        i += 1
    return ("".join(out), True, has_unresolved) if concrete else None


def _strip_ts_type_assertion(expr: str) -> str:
    """Strip trailing top-level TS ``as <Type>``, ``satisfies <Type>``, or ``!`` assertions."""
    s = expr.strip()
    while s:
        if len(s) >= 2 and s[0] == "(" and _matching_close_paren(s, 0) == len(s) - 1:
            s = s[1:-1].strip()
            continue
        if s.endswith("!") and not s.endswith(("!=", "!==")):
            s = s[:-1].rstrip()
            continue
        cut_at = -1
        n = len(s)
        i = 0
        paren = bracket = brace = 0
        while i < n:
            ch = s[i]
            if ch in ("'", '"'):
                close = _matching_close_quote(s, i)
                i = (close + 1) if close != -1 else n
                continue
            if ch == "`":
                close = _matching_close_template(s, i)
                i = (close + 1) if close != -1 else n
                continue
            if ch == "(":
                paren += 1
            elif ch == ")":
                paren = max(0, paren - 1)
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                bracket = max(0, bracket - 1)
            elif ch == "{":
                brace += 1
            elif ch == "}":
                brace = max(0, brace - 1)
            elif paren == 0 and bracket == 0 and brace == 0 and i > 0:
                prev = s[i - 1]
                is_delim_prev = prev in ("'", '"', "`", ")", "]", "}")
                if prev.isspace() or is_delim_prev:
                    for kw in ("as", "satisfies"):
                        klen = len(kw)
                        if not (s.startswith(kw, i) and i + klen < n):
                            continue
                        nxt = s[i + klen]
                        if nxt.isspace() or nxt in ("(", "{", "["):
                            cut_at = i
                            break
                    if cut_at != -1:
                        break
            i += 1
        if cut_at != -1:
            s = s[:cut_at].rstrip()
            continue
        break
    return s


def _resolve_expr_inner(
    expr: str,
    consts: dict[str, str],
    helpers: dict[str, tuple[str, str]],
    visited: set[str],
) -> tuple[str, bool, bool] | None:
    s = _strip_ts_type_assertion(expr)
    if not s:
        return None

    plus_parts = _split_top_level_plus(s)
    if len(plus_parts) > 1:
        out_parts: list[str] = []
        concrete = False
        has_unresolved = False
        for part in plus_parts:
            res = _resolve_expr_inner(part, consts, helpers, visited)
            if res is not None:
                out_parts.append(res[0])
                concrete = concrete or res[1]
                has_unresolved = has_unresolved or res[2]
            elif re.fullmatch(r"[A-Za-z_]\w*", part):
                out_parts.append(f"{{{part}}}")
                has_unresolved = True
            else:
                return None
        return ("".join(out_parts), True, has_unresolved) if concrete else None

    lit = _unquote_simple_literal(s)
    if lit is not None:
        return lit, True, False

    if len(s) >= 2 and s[0] == "`" and _matching_close_template(s, 0) == len(s) - 1:
        return _resolve_template_body(s[1:-1], consts, helpers, visited, fstring=False)

    if (
        len(s) >= 3
        and s[0] in ("f", "F")
        and s[1] in ("'", '"')
        and _matching_close_fstring(s, 1) == len(s) - 1
    ):
        return _resolve_template_body(s[2:-1], consts, helpers, visited, fstring=True)

    call_m = _CALL_EXPR_RE.match(s)
    if call_m:
        fn_name = call_m.group(1)
        if _matching_close_paren(s, len(fn_name)) == len(s) - 1:
            helper_key = (
                fn_name
                if fn_name in helpers
                else (fn_name.rsplit(".", 1)[-1] if "." in fn_name else "")
            )
            arg_raw = call_m.group(2).strip()
            if helper_key and helper_key in helpers:
                prefix, suffix = helpers[helper_key]
                arg_res = _resolve_expr_inner(arg_raw, consts, helpers, visited)
                if arg_res is not None:
                    inner_val = arg_res[0]
                    has_unresolved = arg_res[2]
                elif re.fullmatch(r"[A-Za-z_]\w*", arg_raw):
                    inner_val = f"{{{arg_raw}}}"
                    has_unresolved = True
                else:
                    return None
                return _join_helper_parts(prefix, inner_val, suffix), True, has_unresolved
            if "__call_unwrap__" not in visited:
                arg_res = _resolve_expr_inner(
                    arg_raw, consts, helpers, visited | {"__call_unwrap__"}
                )
                if arg_res is not None and _is_valid_http_url_or_route(arg_res[0]):
                    return arg_res

    if _IDENT_PATH_RE.fullmatch(s):
        key = s if s in consts else (s.rsplit(".", 1)[-1] if "." in s else "")
        if key and key in consts and key not in visited:
            val = consts[key]
            next_visited = visited | {key}
            if not _IDENT_PATH_RE.fullmatch(val):
                nested = _resolve_expr_inner(val, consts, helpers, next_visited)
                if nested is not None:
                    return nested
            return val, True, False

    return None


def resolve_url_expr(
    raw_expr: str,
    local_consts: Mapping[str, str],
    imported_consts: Mapping[str, str] | Sequence[tuple[str, str]] = (),
    helper_env: Mapping[str, str | tuple[str, str]] | None = None,
    *,
    allow_unresolved: bool = True,
) -> str | None:
    """Resolve a URL/route expression using local/imported constants and prefix helpers."""
    consts: dict[str, str] = dict(imported_consts)
    consts.update(local_consts)
    helpers: dict[str, tuple[str, str]] = {}
    for name, spec in (helper_env or {}).items():
        helpers[name] = spec if isinstance(spec, tuple) else (spec, "")
    res = _resolve_expr_inner(raw_expr, consts, helpers, set())
    if res is None or (not allow_unresolved and res[2]):
        return None
    return res[0]
