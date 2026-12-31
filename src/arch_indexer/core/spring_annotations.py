"""Soundness evaluator for Spring Security method-level authorization annotations."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
)

if TYPE_CHECKING:
    from tree_sitter import Node

_ANONYMOUS_NAMES: frozenset[str] = frozenset(
    {
        "ANONYMOUS",
        "ROLE_ANONYMOUS",
        "IS_AUTHENTICATED_ANONYMOUSLY",
    }
)

_AUTH_ANNOTATION_RE = re.compile(
    r"@(?:[\w.]+\.)?(PreAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b"
)

_METHOD_SECURITY_NAMES: frozenset[str] = frozenset(
    {"EnableMethodSecurity", "EnableGlobalMethodSecurity"}
)

_SPEL_TOKEN_RE = re.compile(
    r"""
    \s+
    | (&&|\|\||[(),])
    | ('(?:\\.|[^'\\])*')
    | ("(?:\\.|[^"\\])*")
    | ([A-Za-z_][A-Za-z0-9_]*)
    | (.)
    """,
    re.VERBOSE | re.DOTALL,
)


@dataclass(frozen=True)
class MethodSecurityConfig:
    """Unit-level Spring method security enablement and anonymous-auth presence."""

    pre_post_enabled: bool = False
    secured_enabled: bool = False
    jsr250_enabled: bool = False
    has_anonymous_call: bool = False


def _node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _annotation_simple_name(ann_node: Node, source_bytes: bytes) -> str:
    name_node = ann_node.child_by_field_name("name")
    if name_node is None:
        return ""
    raw = _node_text(name_node, source_bytes).strip()
    return raw.rsplit(".", 1)[-1]


def _parse_bool_literal(node: Node, source_bytes: bytes) -> bool | None:
    if node.type == "true":
        return True
    if node.type == "false":
        return False
    text = _node_text(node, source_bytes).strip()
    if text == "true":
        return True
    if text == "false":
        return False
    return None


def _parse_method_security_annotation(
    ann_node: Node, source_bytes: bytes, simple_name: str
) -> tuple[bool, bool, bool]:
    """Return ``(pre_post, secured, jsr250)`` enabled by one annotation node."""
    pre_post = simple_name == "EnableMethodSecurity"
    secured = False
    jsr250 = False

    args_node = ann_node.child_by_field_name("arguments")
    if args_node is None:
        return pre_post, secured, jsr250

    for child in args_node.children:
        if child.type != "element_value_pair":
            continue
        key_node = child.child_by_field_name("key")
        val_node = child.child_by_field_name("value")
        if key_node is None or val_node is None:
            continue
        attr_name = _node_text(key_node, source_bytes).strip()
        val = _parse_bool_literal(val_node, source_bytes)
        if attr_name == "prePostEnabled":
            pre_post = val is True
        elif attr_name == "securedEnabled":
            secured = val is True
        elif attr_name == "jsr250Enabled":
            jsr250 = val is True

    return pre_post, secured, jsr250


def collect_unit_method_security(
    non_test_files: list[tuple[str, bytes, Node, str]],
) -> MethodSecurityConfig:
    """Scan non-test unit ASTs for method-security enablement and ``anonymous(`` calls."""
    pre_post = False
    secured = False
    jsr250 = False
    has_anonymous = False

    for _rel_path, source_bytes, root, _pkg in non_test_files:
        stack: list[Node] = [root]
        while stack:
            node = stack.pop()
            ntype = node.type
            if ntype in ("annotation", "marker_annotation"):
                simple = _annotation_simple_name(node, source_bytes)
                if simple in _METHOD_SECURITY_NAMES:
                    p, s, j = _parse_method_security_annotation(node, source_bytes, simple)
                    pre_post = pre_post or p
                    secured = secured or s
                    jsr250 = jsr250 or j
            elif ntype == "method_invocation":
                name_node = node.child_by_field_name("name")
                if name_node is not None and _node_text(name_node, source_bytes) == "anonymous":
                    has_anonymous = True
            stack.extend(reversed(node.children))

    return MethodSecurityConfig(
        pre_post_enabled=pre_post,
        secured_enabled=secured,
        jsr250_enabled=jsr250,
        has_anonymous_call=has_anonymous,
    )


def _decode_java_string(raw: str) -> str | None:
    """Decode a single Java double-quoted string literal, or ``None`` on text block/invalid."""
    s = raw.strip()
    if len(s) < 2 or s.startswith('"""') or not (s.startswith('"') and s.endswith('"')):
        return None
    inner = s[1:-1]
    out: list[str] = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\":
            if i + 1 >= len(inner):
                return None
            nxt = inner[i + 1]
            if nxt in ('"', "'", "\\"):
                out.append(nxt)
            elif nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "r":
                out.append("\r")
            else:
                out.append(nxt)
            i += 2
        elif ch == '"':
            return None
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _extract_single_string_arg(annotation_text: str) -> str | None:
    """Extract a single string literal from ``@Ann("...")`` or ``@Ann(value = "...")``."""
    lparen = annotation_text.find("(")
    rparen = annotation_text.rfind(")")
    if lparen == -1 or rparen <= lparen:
        return None
    inner = annotation_text[lparen + 1 : rparen].strip()
    if inner.startswith("value"):
        rest = inner[5:].lstrip()
        if not rest.startswith("="):
            return None
        inner = rest[1:].strip()
    return _decode_java_string(inner)


def _extract_string_list_arg(annotation_text: str) -> list[str] | None:
    """Extract 1+ string literals from ``@Ann("...")`` or ``@Ann({"a", "b"})``."""
    lparen = annotation_text.find("(")
    rparen = annotation_text.rfind(")")
    if lparen == -1 or rparen <= lparen:
        return None
    inner = annotation_text[lparen + 1 : rparen].strip()
    if inner.startswith("value"):
        rest = inner[5:].lstrip()
        if not rest.startswith("="):
            return None
        inner = rest[1:].strip()

    if inner.startswith("{") and inner.endswith("}"):
        body = inner[1:-1].strip()
        if not body:
            return None
        items = _split_top_level_commas(body)
        if items is None:
            return None
    else:
        items = [inner]

    result: list[str] = []
    for item in items:
        decoded = _decode_java_string(item)
        if decoded is None:
            return None
        result.append(decoded)
    return result or None


def _split_top_level_commas(body: str) -> list[str] | None:
    """Split comma-separated string literals without breaking commas inside quotes."""
    parts: list[str] = []
    cur: list[str] = []
    in_quote = False
    escaped = False
    for ch in body:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if in_quote:
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == '"':
            in_quote = True
            cur.append(ch)
        elif ch == ",":
            part = "".join(cur).strip()
            if not part:
                return None
            parts.append(part)
            cur = []
        else:
            cur.append(ch)
    if in_quote or escaped:
        return None
    tail = "".join(cur).strip()
    if not tail:
        return None
    parts.append(tail)
    return parts


def _is_non_anonymous_name(name: str) -> bool:
    stripped = name.strip()
    return bool(stripped) and stripped.upper() not in _ANONYMOUS_NAMES


def _tokenize_spel(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    for match in _SPEL_TOKEN_RE.finditer(expr):
        punct, sq, dq, ident, other = match.groups()
        if punct:
            if punct == "&&":
                tokens.append(("AND", punct))
            elif punct == "||":
                tokens.append(("OR", punct))
            else:
                tokens.append((punct, punct))
        elif sq:
            tokens.append(("STR", sq[1:-1].replace("\\'", "'").replace("\\\\", "\\")))
        elif dq:
            tokens.append(("STR", dq[1:-1].replace('\\"', '"').replace("\\\\", "\\")))
        elif ident:
            low = ident.lower()
            if low == "and":
                tokens.append(("AND", ident))
            elif low == "or":
                tokens.append(("OR", ident))
            else:
                tokens.append(("IDENT", ident))
        elif other:
            tokens.append(("UNKNOWN", other))
    return tokens


class _SpelParser:
    """Closed-list recursive-descent parser for ``@PreAuthorize`` expressions."""

    def __init__(self, tokens: list[tuple[str, str]], *, allow_role_checks: bool) -> None:
        self.tokens = tokens
        self.pos = 0
        self.allow_role_checks = allow_role_checks

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def advance(self) -> tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        if not self.tokens or any(tok[0] != "STR" and tok[1] == "?" for tok in self.tokens):
            return False
        res = self._parse_or()
        return res and self.pos == len(self.tokens)

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while (tok := self.peek()) is not None and tok[0] == "OR":
            self.advance()
            right = self._parse_and()
            left = left and right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_atom()
        while (tok := self.peek()) is not None and tok[0] == "AND":
            self.advance()
            right = self._parse_atom()
            left = left or right
        return left

    def _skip_unknown_atom(self) -> bool:
        depth = 0
        consumed = False
        while (tok := self.peek()) is not None:
            kind = tok[0]
            if depth == 0 and kind in ("AND", "OR", ")"):
                break
            self.advance()
            consumed = True
            if kind == "(":
                depth += 1
            elif kind == ")" and depth > 0:
                depth -= 1
        return False if consumed else False

    def _parse_atom(self) -> bool:
        tok = self.peek()
        if tok is None:
            return False
        if tok[0] == "(":
            self.advance()
            inner = self._parse_or()
            if (close := self.peek()) is not None and close[0] == ")":
                self.advance()
                nxt = self.peek()
                if nxt is not None and nxt[0] not in ("AND", "OR", ")"):
                    self._skip_unknown_atom()
                    return False
                return inner
            return False
        if tok[0] != "IDENT":
            return self._skip_unknown_atom()

        fn_name = self.advance()[1]
        if (lp := self.peek()) is None or lp[0] != "(":
            self._skip_unknown_atom()
            return False
        self.advance()

        args: list[str] = []
        valid_args = True
        if (rp := self.peek()) is not None and rp[0] == ")":
            self.advance()
        else:
            while True:
                arg_tok = self.peek()
                if arg_tok is None or arg_tok[0] != "STR":
                    valid_args = False
                    depth = 1
                    while (t := self.peek()) is not None and depth > 0:
                        self.advance()
                        if t[0] == "(":
                            depth += 1
                        elif t[0] == ")":
                            depth -= 1
                    break
                args.append(self.advance()[1])
                sep = self.peek()
                if sep is not None and sep[0] == ",":
                    self.advance()
                    continue
                if sep is not None and sep[0] == ")":
                    self.advance()
                    break
                valid_args = False
                depth = 1
                while (t := self.peek()) is not None and depth > 0:
                    self.advance()
                    if t[0] == "(":
                        depth += 1
                    elif t[0] == ")":
                        depth -= 1
                break

        nxt = self.peek()
        if nxt is not None and nxt[0] not in ("AND", "OR", ")"):
            self._skip_unknown_atom()
            return False

        if not valid_args:
            return False

        if fn_name in ("isAuthenticated", "isFullyAuthenticated", "denyAll"):
            return len(args) == 0
        if fn_name in ("hasRole", "hasAuthority"):
            return self.allow_role_checks and len(args) == 1 and _is_non_anonymous_name(args[0])
        if fn_name in ("hasAnyRole", "hasAnyAuthority"):
            return (
                self.allow_role_checks
                and len(args) >= 1
                and all(_is_non_anonymous_name(a) for a in args)
            )
        return False


def is_proven_pre_authorize(annotation_text: str, *, allow_role_checks: bool) -> bool:
    """Return whether a ``@PreAuthorize`` annotation provably refuses anonymous callers."""
    expr = _extract_single_string_arg(annotation_text)
    if expr is None:
        return False
    tokens = _tokenize_spel(expr)
    return _SpelParser(tokens, allow_role_checks=allow_role_checks).parse()


def _is_proven_guard(annotation_text: str, config: MethodSecurityConfig) -> bool:
    match = _AUTH_ANNOTATION_RE.match(annotation_text.strip())
    if not match:
        return False
    name = match.group(1)
    allow_roles = not config.has_anonymous_call

    if name == "PreAuthorize":
        return config.pre_post_enabled and is_proven_pre_authorize(
            annotation_text, allow_role_checks=allow_roles
        )
    if name == "Secured":
        if not (config.secured_enabled and allow_roles):
            return False
        names = _extract_string_list_arg(annotation_text)
        return bool(names) and all(_is_non_anonymous_name(n) for n in names)
    if name == "RolesAllowed":
        if not (config.jsr250_enabled and allow_roles):
            return False
        names = _extract_string_list_arg(annotation_text)
        return bool(names) and all(_is_non_anonymous_name(n) for n in names)
    if name == "DenyAll":
        if not config.jsr250_enabled:
            return False
        lparen = annotation_text.find("(")
        if lparen == -1:
            return True
        rparen = annotation_text.rfind(")")
        return rparen > lparen and not annotation_text[lparen + 1 : rparen].strip()
    return False


def evaluate_method_auth(
    guard_entries: list[tuple[str, str]],
    config: MethodSecurityConfig,
) -> tuple[str, str | None, str | None]:
    """Evaluate effective guard annotations into ``(auth_status, reason, auth_evidence)``."""
    if not guard_entries:
        return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_FRAMEWORK_NOT_READ, None

    proven_locs: list[str] = []
    for ann_text, ann_loc in guard_entries:
        if _is_proven_guard(ann_text, config) and ann_loc and ann_loc not in proven_locs:
            proven_locs.append(ann_loc)

    if proven_locs:
        return AUTH_STATUS_PROTECTED, None, json.dumps(proven_locs)

    return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD, None
