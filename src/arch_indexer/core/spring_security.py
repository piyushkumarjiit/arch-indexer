"""Soundness-first reader for Spring Security filter chains and WebSecurityCustomizer."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
)
from arch_indexer.core.spring_annotations import _decode_java_string

if TYPE_CHECKING:
    from tree_sitter import Node

_ANONYMOUS_NAMES = frozenset({"ANONYMOUS", "ROLE_ANONYMOUS", "IS_AUTHENTICATED_ANONYMOUSLY"})
_HTTP_METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")
_PERMIT_URL_METHODS = frozenset({"loginPage", "loginProcessingUrl", "failureUrl", "logoutUrl"})
_ROLE_VERDICTS = frozenset({"hasRole", "hasAnyRole", "hasAuthority", "hasAnyAuthority"})
_DIRECT_REFUSE = frozenset({"authenticated", "fullyAuthenticated", "denyAll"})
_ALLOW_VERDICTS = frozenset({"permitAll", "anonymous"})
_FILTER_ADDS = frozenset({"addFilter", "addFilterBefore", "addFilterAfter", "addFilterAt"})
_COND_SENSITIVE = _FILTER_ADDS | {
    "authorizeHttpRequests",
    "authorizeRequests",
    "securityMatcher",
    "securityMatchers",
    "antMatcher",
    "requestMatcher",
    "requestMatchers",
    "mvcMatcher",
    "regexMatcher",
    "anonymous",
    "exceptionHandling",
}
_REFUSAL_STATUSES = frozenset(
    {
        "401",
        "403",
        "SC_UNAUTHORIZED",
        "SC_FORBIDDEN",
        "HttpServletResponse.SC_UNAUTHORIZED",
        "HttpServletResponse.SC_FORBIDDEN",
        "HttpStatus.UNAUTHORIZED",
        "HttpStatus.FORBIDDEN",
        "UNAUTHORIZED",
        "FORBIDDEN",
    }
)
_HEADER_COOKIE_READS = frozenset({"getHeader", "getHeaders", "getHeaderNames", "getCookies"})
_BOOT_VER_RE = re.compile(
    r"spring-boot(?:-[a-z-]+)?[^0-9\n]{0,40}(?:<version>|version\s*[=(]?\s*['\"])(\d+)\.(\d+)"
)


@dataclass(frozen=True)
class _ConstCtx:
    source: bytes
    rel_path: str
    scope: str
    strings: dict[str, str]
    arrays: dict[str, tuple[str, ...]]
    imports: dict[str, str]


@dataclass(frozen=True)
class SecurityRule:
    """One ordered authorization rule inside a Spring Security chain."""

    kind: str
    patterns: tuple[str, ...] = ()
    methods: tuple[str, ...] | None = None
    verdict: str = "not_determined"
    exact_ant: bool = False
    evidence: str | None = None


@dataclass
class SecurityChain:
    """Parsed SecurityFilterChain or WebSecurityConfigurerAdapter configuration."""

    order: int | None
    scope_patterns: tuple[str, ...] = ("/**",)
    scope_unreadable: bool = False
    unreadable: bool = False
    has_anonymous: bool = False
    open_paths: list[str] = field(default_factory=list)
    rules: list[SecurityRule] = field(default_factory=list)
    evidence: str = ""


@dataclass
class UnitSecurityModel:
    """Unit-level Spring Security filter chains and WebSecurityCustomizer rules."""

    is_boot3_plus: bool = False
    ignoring_paths: list[tuple[tuple[str, ...], tuple[str, ...] | None]] = field(
        default_factory=list
    )
    ignoring_unreadable: bool = False
    chains: list[SecurityChain] = field(default_factory=list)
    ambiguous_order: bool = False


_COMMENT_TYPES = frozenset(("line_comment", "block_comment"))


def _named_children(node: Node) -> list[Node]:
    return [c for c in node.named_children if c.type not in _COMMENT_TYPES]


def _text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def ant_match(pattern: str, path: str) -> bool:
    """Match a URL path against a Spring Ant-style pattern."""
    pat = ("/" + pattern.strip().lstrip("/")) if pattern.strip() else "/"
    target = ("/" + path.strip().lstrip("/")) if path.strip() else "/"
    if pat == "/**":
        return True
    if pat != "/" and not pat.endswith("/**") and pat.endswith("/") != target.endswith("/"):
        return False
    pat_parts = [p for p in pat.split("/") if p]
    path_parts = [p for p in target.split("/") if p]

    def _match(pi: int, ti: int) -> bool:
        while pi < len(pat_parts):
            seg = pat_parts[pi]
            if seg == "**":
                return pi == len(pat_parts) - 1 or any(
                    _match(pi + 1, skip) for skip in range(ti, len(path_parts) + 1)
                )
            if ti >= len(path_parts) or not re.fullmatch(_seg_regex(seg), path_parts[ti]):
                return False
            pi += 1
            ti += 1
        return ti == len(path_parts)

    return _match(0, 0)


def _seg_regex(seg: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(seg):
        ch = seg[i]
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "{" and (end := seg.find("}", i + 1)) != -1:
            out.append("[^/]+")
            i = end
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


def _detect_boot3_plus(
    unit_root: Path | None, non_test_files: list[tuple[str, bytes, Node, str]]
) -> bool:
    if unit_root is not None:
        for mf in ("pom.xml", "build.gradle", "build.gradle.kts"):
            p = unit_root / mf
            if p.is_file():
                try:
                    txt = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if any(int(m.group(1)) >= 3 for m in _BOOT_VER_RE.finditer(txt)):
                    return True
    return any(
        ch.type == "import_declaration" and "jakarta.servlet." in _text(ch, src)
        for _r, src, root, _p in non_test_files
        for ch in root.children
    )


def _collect_unit_metadata(
    non_test_files: list[tuple[str, bytes, Node, str]], string_consts: dict[str, str]
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, bytes, Node, str]]]:
    arrays: dict[str, tuple[str, ...]] = {}
    classes: dict[str, tuple[str, bytes, Node, str]] = {}
    for rel, src, root, pkg in non_test_files:
        stack: list[tuple[Node, str]] = [(root, pkg)]
        while stack:
            node, scope = stack.pop()
            if node.type in ("class_declaration", "interface_declaration", "enum_declaration"):
                nn, body = node.child_by_field_name("name"), node.child_by_field_name("body")
                if nn is not None and body is not None:
                    cname = _text(nn, src).strip()
                    if node.type == "class_declaration":
                        classes.setdefault(cname, (rel, src, node, pkg))
                        if pkg:
                            classes[f"{pkg}.{cname}"] = (rel, src, node, pkg)
                    stack.append((body, f"{scope}.{cname}" if scope else cname))
                continue
            if node.type in ("field_declaration", "constant_declaration"):
                txt = _text(node, src)
                tn = node.child_by_field_name("type")
                is_const = node.type == "constant_declaration" or (
                    "static" in txt and "final" in txt
                )
                if (
                    is_const
                    and tn is not None
                    and _text(tn, src).replace(" ", "") in ("String[]", "java.lang.String[]")
                ):
                    ctx = _ConstCtx(src, rel, scope, string_consts, arrays, {})
                    for decl in node.named_children:
                        if decl.type != "variable_declarator":
                            continue
                        vn = decl.child_by_field_name("name")
                        val_n = decl.child_by_field_name("value")
                        if vn is None or val_n is None or val_n.type != "array_initializer":
                            continue
                        vals = [_resolve_str(e, ctx) for e in _named_children(val_n)]
                        if all(v is not None for v in vals):
                            arrays[f"{scope}.{_text(vn, src).strip()}"] = tuple(
                                v for v in vals if v is not None
                            )
                continue
            for ch in node.children:
                if (
                    ch.type.endswith(("_body", "_declaration", "_declarations"))
                    or ch.type == "program"
                ):
                    stack.append((ch, scope))
    return arrays, classes


def _collect_file_imports(root: Node, src: bytes) -> dict[str, str]:
    imports: dict[str, str] = {}
    for ch in root.children:
        if ch.type != "import_declaration":
            continue
        t = _text(ch, src).strip().rstrip(";").strip()
        for prefix in ("import ", "static "):
            if t.startswith(prefix):
                t = t[len(prefix) :].strip()
        if not t.endswith(".*") and "." in t:
            imports[t.rsplit(".", 1)[-1]] = t
    return imports


def _lookup_const(raw: str, ctx: _ConstCtx, table: dict[str, object]) -> object | None:
    if raw in table:
        return table[raw]
    if "." not in raw:
        for k in (f"{ctx.scope}.{raw}", ctx.imports.get(raw, "")):
            if k and k in table:
                return table[k]
        return None
    cls_part, fld = raw.rsplit(".", 1)
    fq_cls = ctx.imports.get(cls_part, cls_part)
    pkg = ctx.scope.rsplit(".", 1)[0] if "." in ctx.scope else ""
    for k in (f"{fq_cls}.{fld}", f"{pkg}.{cls_part}.{fld}" if pkg else ""):
        if k and k in table:
            return table[k]
    return None


def _resolve_str(node: Node, ctx: _ConstCtx) -> str | None:
    if node.type == "string_literal":
        return _decode_java_string(_text(node, ctx.source))
    if node.type in ("identifier", "field_access"):
        val = _lookup_const(_text(node, ctx.source).strip(), ctx, ctx.strings)  # type: ignore[arg-type]
        return val if isinstance(val, str) else None
    if node.type == "binary_expression":
        left, right, op = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
            node.child_by_field_name("operator"),
        )
        if left and right and op and _text(op, ctx.source) == "+":
            lv, rv = _resolve_str(left, ctx), _resolve_str(right, ctx)
            return (lv + rv) if (lv is not None and rv is not None) else None
    return None


def _resolve_str_list(args: list[Node], ctx: _ConstCtx) -> list[str] | None:
    out: list[str] = []
    for arg in args:
        s = _resolve_str(arg, ctx)
        if s is not None:
            out.append(s)
            continue
        arr_val: tuple[str, ...] | None = None
        if arg.type in ("identifier", "field_access"):
            found = _lookup_const(_text(arg, ctx.source).strip(), ctx, ctx.arrays)  # type: ignore[arg-type]
            if isinstance(found, tuple):
                arr_val = found
        elif arg.type == "array_creation_expression":
            init = next((c for c in arg.named_children if c.type == "array_initializer"), None)
            if init is not None:
                elems = [_resolve_str(e, ctx) for e in _named_children(init)]
                if all(e is not None for e in elems):
                    arr_val = tuple(e for e in elems if e is not None)
        if arr_val is None:
            return None
        out.extend(arr_val)
    return out


def _iter_annotations(owner: Node, src: bytes) -> list[tuple[str, Node | None]]:
    out: list[tuple[str, Node | None]] = []
    for ch in owner.children:
        if ch.type == "modifiers":
            for m in ch.children:
                if m.type in ("annotation", "marker_annotation"):
                    out.append(
                        (
                            _simple_type(m.child_by_field_name("name"), src),
                            m.child_by_field_name("arguments"),
                        )
                    )
    return out


def _extract_order_cond(owner: Node, src: bytes) -> tuple[int | None, bool, bool]:
    order_val, bad_order, cond = None, False, False
    for simple, args in _iter_annotations(owner, src):
        if simple == "Profile" or simple.startswith("Conditional"):
            cond = True
        elif simple == "Order":
            order_args = _named_children(args) if args is not None else []
            if not order_args:
                bad_order = True
            else:
                vn = order_args[0]
                if vn.type == "element_value_pair":
                    vn = vn.child_by_field_name("value") or vn
                try:
                    order_val = int(_text(vn, src).strip())
                except ValueError:
                    bad_order = True
    return order_val, bad_order, cond


def _has_bean(method_node: Node, src: bytes) -> bool:
    return any(simple == "Bean" for simple, _ in _iter_annotations(method_node, src))


def _class_kind(cls_node: Node, src: bytes) -> tuple[bool, bool]:
    is_cfg = any(
        s in ("Configuration", "SpringBootApplication", "EnableWebSecurity")
        for s, _ in _iter_annotations(cls_node, src)
    )
    is_adapter = any(
        ch.type == "superclass" and "WebSecurityConfigurerAdapter" in _text(ch, src)
        for ch in cls_node.children
    )
    return is_cfg, is_adapter


def _unwrap_chain(node: Node) -> list[Node]:
    calls: list[Node] = []
    cur: Node | None = node
    while cur is not None and cur.type == "method_invocation":
        calls.append(cur)
        cur = cur.child_by_field_name("object")
    calls.reverse()
    return calls


def _call_parts(call: Node, src: bytes) -> tuple[str, list[Node]]:
    nn, an = call.child_by_field_name("name"), call.child_by_field_name("arguments")
    return (_text(nn, src).strip() if nn else ""), (_named_children(an) if an else [])


def _parse_http_method(node: Node, src: bytes) -> str | None:
    raw = _text(node, src).strip()
    if raw.startswith("HttpMethod."):
        m = raw.split(".", 1)[1].strip().upper()
        return m if m in _HTTP_METHODS else None
    if node.type == "string_literal":
        s = _decode_java_string(raw)
        return s.upper() if s and s.upper() in _HTTP_METHODS else None
    return None


_UNREADABLE_MATCHER: tuple[str, tuple[str, ...], tuple[str, ...] | None, bool] = (
    "unreadable_matcher",
    (),
    None,
    False,
)


def _make_rule(
    m: tuple[str, tuple[str, ...], tuple[str, ...] | None, bool], verdict: str, ev: str
) -> SecurityRule:
    return SecurityRule(m[0], m[1], m[2], verdict, m[3], ev)


def _parse_matcher(
    name: str, args: list[Node], ctx: _ConstCtx
) -> tuple[str, tuple[str, ...], tuple[str, ...] | None, bool] | None:
    if name == "anyRequest":
        return _UNREADABLE_MATCHER if args else ("any_request", ("/**",), None, False)
    if name not in ("requestMatchers", "antMatchers", "mvcMatchers"):
        return None
    if not args:
        return _UNREADABLE_MATCHER
    if len(args) == 1 and args[0].type in ("object_creation_expression", "method_invocation"):
        if "AntPathRequestMatcher" not in _text(args[0], ctx.source):
            return _UNREADABLE_MATCHER
        sub_n = args[0].child_by_field_name("arguments")
        sub = _named_children(sub_n) if sub_n else []
        p = _resolve_str(sub[0], ctx) if len(sub) in (1, 2) else None
        if p is None:
            return _UNREADABLE_MATCHER
        hm = _parse_http_method(sub[1], ctx.source) if len(sub) == 2 else None
        if len(sub) == 2 and hm is None:
            return _UNREADABLE_MATCHER
        return ("literal", (p,), (hm,) if hm else None, True)

    hm = _parse_http_method(args[0], ctx.source)
    methods = (hm,) if hm is not None else None
    pat_args = args[1:] if hm is not None else args
    if hm is not None and not pat_args:
        return ("literal", ("/**",), methods, False)
    resolved = _resolve_str_list(pat_args, ctx)
    if not resolved:
        return _UNREADABLE_MATCHER
    exact = name in ("antMatchers", "requestMatchers")
    return ("literal", tuple(resolved), methods, exact)


def _parse_verdict(name: str, args: list[Node], ctx: _ConstCtx) -> str | None:
    if name in _DIRECT_REFUSE:
        return "not_determined" if args else "refuse"
    if name in _ALLOW_VERDICTS:
        return "not_determined" if args else "allow"
    if name in _ROLE_VERDICTS:
        resolved = _resolve_str_list(args, ctx)
        if not resolved:
            return "not_determined"
        return (
            "allow"
            if any(r.strip().upper() in _ANONYMOUS_NAMES for r in resolved)
            else "role_refuse"
        )
    if name in ("access", "not", "hasIpAddress", "rememberMe"):
        return "not_determined"
    return None


def _collect_rules(calls: list[Node], ctx: _ConstCtx, rules_out: list[SecurityRule]) -> bool:
    pending: tuple[tuple[str, tuple[str, ...], tuple[str, ...] | None, bool], int, bool] | None = (
        None
    )
    for call in calls:
        name, args = _call_parts(call, ctx.source)
        if name in ("authorizeHttpRequests", "authorizeRequests", "and"):
            continue
        line = call.start_point[0] + 1
        if name == "not" and pending is not None:
            pending = (pending[0], pending[1], True)
            continue
        matcher = _parse_matcher(name, args, ctx)
        if matcher is not None:
            if pending is not None:
                rules_out.append(
                    _make_rule(pending[0], "not_determined", f"{ctx.rel_path}:{pending[1]}")
                )
            pending = (matcher, line, False)
            continue
        verdict = _parse_verdict(name, args, ctx)
        if verdict is not None:
            if pending is None:
                rules_out.append(SecurityRule("unreadable_matcher", verdict="not_determined"))
                return False
            final_verdict = "not_determined" if pending[2] else verdict
            rules_out.append(_make_rule(pending[0], final_verdict, f"{ctx.rel_path}:{line}"))
            pending = None
            continue
        if pending is None:
            rules_out.append(SecurityRule("unreadable_matcher", verdict="not_determined"))
            return False
        rules_out.append(_make_rule(pending[0], "not_determined", f"{ctx.rel_path}:{line}"))
        pending = None
    if pending is not None:
        rules_out.append(_make_rule(pending[0], "not_determined", f"{ctx.rel_path}:{pending[1]}"))
    return True


def _parse_authorize_block(arg: Node | None, ctx: _ConstCtx, rules_out: list[SecurityRule]) -> bool:
    if arg is None or arg.type != "lambda_expression":
        return False
    body = arg.child_by_field_name("body")
    if body is None:
        return False
    if body.type == "method_invocation":
        return _collect_rules(_unwrap_chain(body), ctx, rules_out)
    if body.type == "block":
        for stmt in _named_children(body):
            stmt_children = _named_children(stmt)
            if stmt.type != "expression_statement" or not stmt_children:
                return False
            expr = stmt_children[0]
            if expr.type != "method_invocation" or not _collect_rules(
                _unwrap_chain(expr), ctx, rules_out
            ):
                return False
        return True
    return False


def _walk_calls(root: Node, src: bytes) -> list[tuple[str, list[Node]]]:
    calls: list[tuple[str, list[Node]]] = []
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "method_invocation":
            calls.append(_call_parts(n, src))
        stack.extend(reversed(n.children))
    return calls


def _extract_permit_urls_from_calls(
    calls: list[tuple[str, list[Node]]], ctx: _ConstCtx
) -> tuple[list[str], bool]:
    has_permit, urls, bad = False, [], False
    for name, args in calls:
        if name == "permitAll" and not args:
            has_permit = True
        elif name in _PERMIT_URL_METHODS:
            s = _resolve_str(args[0], ctx) if len(args) == 1 else None
            if s is None:
                bad = True
            else:
                urls.append(s)
    return (urls, bad) if has_permit else ([], False)


def _extract_permit_urls(block: Node, ctx: _ConstCtx) -> tuple[list[str], bool]:
    return _extract_permit_urls_from_calls(_walk_calls(block, ctx.source), ctx)


def _has_unsafe_entry_point(
    calls: list[tuple[str, list[Node]]],
    src: bytes,
    var_types: dict[str, str],
    unit_classes: dict[str, tuple[str, bytes, Node, str]],
) -> bool:
    return any(
        cn in ("authenticationEntryPoint", "defaultAuthenticationEntryPointFor")
        and cargs
        and not _is_safe_entry_point(cargs[0], src, var_types, unit_classes)
        for cn, cargs in calls
    )


def _expr_reads_header_or_cookie(node: Node, src: bytes, helpers: set[str]) -> bool:
    return any(
        name in _HEADER_COOKIE_READS or name in helpers for name, _ in _walk_calls(node, src)
    )


def _unwrap_parens(node: Node) -> Node:
    while node.type == "parenthesized_expression":
        ch = _named_children(node)
        if len(ch) != 1:
            break
        node = ch[0]
    return node


def _refs_header(node: Node, src: bytes, tainted: set[str], helpers: set[str]) -> bool:
    txt = _text(node, src)
    return (
        any(re.search(rf"\b{re.escape(v)}\b", txt) for v in tainted)
        or any(f"{h}(" in txt for h in helpers)
        or any(f"{r}(" in txt for r in _HEADER_COOKIE_READS)
    )


def _is_non_null_header_cond(cond: Node, src: bytes, tainted: set[str], helpers: set[str]) -> bool:
    node = _unwrap_parens(cond)
    if node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if op is None or left is None or right is None:
            return False
        op_txt = _text(op, src).strip()
        if op_txt == "&&":
            return _is_non_null_header_cond(
                left, src, tainted, helpers
            ) or _is_non_null_header_cond(right, src, tainted, helpers)
        if op_txt == "!=":
            if _text(right, src).strip() == "null":
                return _refs_header(left, src, tainted, helpers)
            if _text(left, src).strip() == "null":
                return _refs_header(right, src, tainted, helpers)
        return False
    if node.type == "unary_expression":
        op = node.child_by_field_name("operator")
        operand = node.child_by_field_name("operand")
        if op is None or operand is None or _text(op, src).strip() != "!":
            return False
        inner = _unwrap_parens(operand)
        if inner.type != "method_invocation":
            return False
        mname, margs = _call_parts(inner, src)
        obj = inner.child_by_field_name("object")
        return (
            mname in ("isEmpty", "isBlank")
            and not margs
            and obj is not None
            and _refs_header(obj, src, tainted, helpers)
        )
    if node.type == "method_invocation":
        mname, margs = _call_parts(node, src)
        obj = node.child_by_field_name("object")
        obj_txt = _text(obj, src).strip() if obj is not None else ""
        if (
            mname in ("hasText", "hasLength")
            and obj_txt.endswith("StringUtils")
            and len(margs) == 1
        ):
            return _refs_header(margs[0], src, tainted, helpers)
        if mname == "nonNull" and obj_txt.endswith("Objects") and len(margs) == 1:
            return _refs_header(margs[0], src, tainted, helpers)
        if mname == "isPresent" and not margs and obj is not None:
            return _refs_header(obj, src, tainted, helpers)
    return False


def _is_safe_filter_class(
    filter_name: str, unit_classes: dict[str, tuple[str, bytes, Node, str]]
) -> bool:
    entry = unit_classes.get(filter_name)
    if entry is None:
        return False
    _rel, src, cls_node, _pkg = entry
    body = cls_node.child_by_field_name("body")
    if body is None:
        return False
    methods = {
        _text(mn, src).strip(): ch
        for ch in body.named_children
        if ch.type == "method_declaration" and (mn := ch.child_by_field_name("name")) is not None
    }
    helpers = {m for m, mn in methods.items() if _expr_reads_header_or_cookie(mn, src, set())}
    target = methods.get("doFilterInternal") or methods.get("doFilter")
    m_body = target.child_by_field_name("body") if target else None
    if m_body is None:
        return False

    tainted: set[str] = set()
    saw_set_auth = False

    def _walk(node: Node, guarded: bool) -> bool:
        nonlocal saw_set_auth
        if node.type == "local_variable_declaration":
            for decl in node.named_children:
                if decl.type == "variable_declarator":
                    vn, val = decl.child_by_field_name("name"), decl.child_by_field_name("value")
                    if vn and val and _expr_reads_header_or_cookie(val, src, helpers):
                        tainted.add(_text(vn, src).strip())
            return True
        if node.type == "if_statement":
            cond, conseq, alt = (
                node.child_by_field_name("condition"),
                node.child_by_field_name("consequence"),
                node.child_by_field_name("alternative"),
            )
            cond_ok = guarded or (
                cond is not None and _is_non_null_header_cond(cond, src, tainted, helpers)
            )
            return (conseq is None or _walk(conseq, cond_ok)) and (
                alt is None or _walk(alt, guarded)
            )
        if node.type == "method_invocation":
            name, args = _call_parts(node, src)
            if name in ("setAuthentication", "setContext"):
                saw_set_auth = True
                if not guarded:
                    return False
            if name == "ifPresent" and args and not guarded:
                obj = node.child_by_field_name("object")
                if obj is not None and _expr_reads_header_or_cookie(obj, src, helpers):
                    return _walk(args[0], True)
        return all(_walk(ch, guarded) for ch in node.children)

    if not _walk(m_body, False):
        return False
    for ch in body.named_children:
        if ch is not target and any(
            cn in ("setAuthentication", "setContext") for cn, _ in _walk_calls(ch, src)
        ):
            return False
    if not saw_set_auth:
        cls_txt = _text(cls_node, src)
        return "SecurityContextHolder" not in cls_txt and "SecurityContext" not in cls_txt
    return True


def _is_safe_ep_body(node: Node, src: bytes) -> bool:
    has_refusal, has_other = False, False
    for name, args in _walk_calls(node, src):
        if name in ("sendError", "setStatus") and args:
            if _text(args[0], src).strip() in _REFUSAL_STATUSES:
                has_refusal = True
            else:
                has_other = True
        elif name == "sendRedirect":
            has_refusal = True
    return has_refusal and not has_other


def _simple_type(node: Node | None, src: bytes) -> str:
    return _text(node, src).strip().rsplit(".", 1)[-1] if node is not None else ""


def _is_safe_entry_point(
    arg: Node,
    src: bytes,
    var_types: dict[str, str],
    unit_classes: dict[str, tuple[str, bytes, Node, str]],
) -> bool:
    if arg.type == "lambda_expression":
        body = arg.child_by_field_name("body")
        return body is not None and _is_safe_ep_body(body, src)
    cname = ""
    if arg.type == "object_creation_expression":
        txt = _text(arg, src)
        if "HttpStatusEntryPoint" in txt and (
            "HttpStatus.UNAUTHORIZED" in txt or "HttpStatus.FORBIDDEN" in txt
        ):
            return True
        if "AuthenticationEntryPoint" in txt:
            return _is_safe_ep_body(arg, src)
        cname = _simple_type(arg.child_by_field_name("type"), src)
    elif arg.type == "identifier":
        cname = var_types.get(_text(arg, src).strip(), "")
    entry = unit_classes.get(cname)
    return entry is not None and _is_safe_ep_body(entry[2], entry[1])


def _collect_var_types(cls_node: Node, method_node: Node, src: bytes) -> dict[str, str]:
    types: dict[str, str] = {}
    if (body := cls_node.child_by_field_name("body")) is not None:
        for ch in body.named_children:
            if ch.type == "field_declaration":
                tname = _simple_type(ch.child_by_field_name("type"), src)
                for d in ch.named_children:
                    if d.type == "variable_declarator" and (vn := d.child_by_field_name("name")):
                        types[_text(vn, src).strip()] = tname
            elif (
                ch.type == "method_declaration"
                and (mn := ch.child_by_field_name("name")) is not None
            ):
                types.setdefault(
                    _text(mn, src).strip(), _simple_type(ch.child_by_field_name("type"), src)
                )
    if (params := method_node.child_by_field_name("parameters")) is not None:
        for p in params.named_children:
            if (vn := p.child_by_field_name("name")) is not None:
                types[_text(vn, src).strip()] = _simple_type(p.child_by_field_name("type"), src)
    return types


def _resolve_filter_name(arg: Node, src: bytes, var_types: dict[str, str]) -> str | None:
    if arg.type == "object_creation_expression":
        return _simple_type(arg.child_by_field_name("type"), src) or None
    if arg.type == "identifier":
        return var_types.get(_text(arg, src).strip())
    return var_types.get(_call_parts(arg, src)[0]) if arg.type == "method_invocation" else None


def _parse_chain_method(
    method_node: Node,
    cls_node: Node,
    ctx: _ConstCtx,
    unit_classes: dict[str, tuple[str, bytes, Node, str]],
) -> SecurityChain:
    c_ord, c_bad, c_cond = _extract_order_cond(cls_node, ctx.source)
    m_ord, m_bad, m_cond = _extract_order_cond(method_node, ctx.source)
    chain = SecurityChain(
        order=m_ord if m_ord is not None else c_ord,
        unreadable=c_bad or m_bad or c_cond or m_cond,
        evidence=f"{ctx.rel_path}:{method_node.start_point[0] + 1}",
    )
    body = method_node.child_by_field_name("body")
    if body is None:
        chain.unreadable = True
        return chain
    var_types = _collect_var_types(cls_node, method_node, ctx.source)

    def _process_call(call: Node, in_if: bool) -> None:
        name, args = _call_parts(call, ctx.source)
        if in_if and name in _COND_SENSITIVE:
            chain.unreadable = True
            return
        if name in ("securityMatcher", "antMatcher"):
            res = _resolve_str_list(args, ctx) if args else None
            if not res:
                chain.scope_unreadable = True
            else:
                chain.scope_patterns = tuple(res)
        elif name in (
            "securityMatchers",
            "requestMatcher",
            "requestMatchers",
            "mvcMatcher",
            "regexMatcher",
        ):
            chain.scope_unreadable = True
        elif name in ("authorizeHttpRequests", "authorizeRequests"):
            if not args or not _parse_authorize_block(args[0], ctx, chain.rules):
                chain.unreadable = True
        elif name == "anonymous":
            if (args and "disable" not in _text(args[0], ctx.source)) or (
                not args and ".anonymous().disable()" not in _text(call.parent or call, ctx.source)
            ):
                chain.has_anonymous = True
        elif name in _FILTER_ADDS:
            fn = _resolve_filter_name(args[0], ctx.source, var_types) if args else None
            if not fn or not _is_safe_filter_class(fn, unit_classes):
                chain.unreadable = True
        elif name == "exceptionHandling" and args:
            if _has_unsafe_entry_point(
                _walk_calls(args[0], ctx.source), ctx.source, var_types, unit_classes
            ):
                chain.unreadable = True
        elif name in ("formLogin", "oauth2Login", "logout") and args:
            urls, bad = _extract_permit_urls(args[0], ctx)
            if bad:
                chain.unreadable = True
            else:
                chain.open_paths.extend(urls)

    def _flush_sub(sub_name: str, sub_calls: list[Node]) -> None:
        if sub_name == "authorizeRequests":
            if sub_calls and not _collect_rules(sub_calls, ctx, chain.rules):
                chain.unreadable = True
        elif sub_name in ("formLogin", "oauth2Login", "logout"):
            urls, bad = _extract_permit_urls_from_calls(
                [_call_parts(sc, ctx.source) for sc in sub_calls], ctx
            )
            if bad:
                chain.unreadable = True
            else:
                chain.open_paths.extend(urls)
        elif sub_name == "exceptionHandling" and _has_unsafe_entry_point(
            [_call_parts(sc, ctx.source) for sc in sub_calls],
            ctx.source,
            var_types,
            unit_classes,
        ):
            chain.unreadable = True

    def _walk_expr(expr: Node, in_if: bool) -> None:
        calls = _unwrap_chain(expr)
        fluent_builders = (
            "authorizeRequests",
            "formLogin",
            "oauth2Login",
            "logout",
            "exceptionHandling",
        )
        if any(
            (p := _call_parts(c, ctx.source))[0] in fluent_builders and not p[1] for c in calls
        ):
            if in_if:
                chain.unreadable = True
                return
            active_sub: str | None = None
            sub_calls: list[Node] = []
            for c in calls:
                cn, cargs = _call_parts(c, ctx.source)
                if cn in fluent_builders and not cargs:
                    if active_sub is not None:
                        _flush_sub(active_sub, sub_calls)
                    active_sub = cn
                    sub_calls = []
                elif active_sub is not None and cn == "and" and not cargs:
                    _flush_sub(active_sub, sub_calls)
                    active_sub = None
                    sub_calls = []
                elif active_sub is not None:
                    sub_calls.append(c)
                else:
                    _process_call(c, in_if)
            if active_sub is not None:
                _flush_sub(active_sub, sub_calls)
            return
        for c in calls:
            _process_call(c, in_if)

    def _walk_stmt(node: Node, in_if: bool) -> None:
        nt = node.type
        if nt == "if_statement":
            for fld in ("consequence", "alternative"):
                if (ch := node.child_by_field_name(fld)) is not None:
                    _walk_stmt(ch, True)
        elif nt in ("block", "finally_clause", "synchronized_statement", "labeled_statement"):
            for ch in _named_children(node):
                _walk_stmt(ch, in_if)
        elif nt in ("try_statement", "try_with_resources_statement"):
            if (b := node.child_by_field_name("body")) is not None:
                _walk_stmt(b, in_if)
            for ch in _named_children(node):
                if ch.type == "catch_clause":
                    _walk_stmt(ch, True)
                elif ch.type == "finally_clause":
                    _walk_stmt(ch, in_if)
        elif nt in (
            "catch_clause",
            "for_statement",
            "enhanced_for_statement",
            "while_statement",
            "do_statement",
            "switch_expression",
            "switch_statement",
            "switch_block",
            "switch_block_statement_group",
            "switch_rule",
        ):
            for ch in _named_children(node):
                _walk_stmt(ch, True)
        elif nt == "local_variable_declaration":
            for decl in _named_children(node):
                if decl.type == "variable_declarator":
                    val = decl.child_by_field_name("value")
                    if val is not None and val.type == "method_invocation":
                        _walk_expr(val, in_if)
        elif nt in ("return_statement", "expression_statement"):
            stmt_children = _named_children(node)
            if not stmt_children:
                return
            expr = stmt_children[0]
            if expr.type == "assignment_expression":
                rhs = expr.child_by_field_name("right")
                if rhs is not None and rhs.type == "method_invocation":
                    _walk_expr(rhs, in_if)
            elif expr.type == "method_invocation":
                _walk_expr(expr, in_if)

    for stmt in body.named_children:
        _walk_stmt(stmt, False)
    return chain


def _extract_ignoring(
    method_node: Node, cls_node: Node, ctx: _ConstCtx, model: UnitSecurityModel
) -> None:
    if any(
        _extract_order_cond(n, ctx.source)[1:] != (False, False) for n in (cls_node, method_node)
    ):
        model.ignoring_unreadable = True
        return
    for name, args in _walk_calls(method_node, ctx.source):
        if name in ("requestMatchers", "antMatchers", "mvcMatchers", "anyRequest"):
            m = _parse_matcher(name, args, ctx)
            if m is None or m[0] not in ("literal", "any_request"):
                model.ignoring_unreadable = True
            else:
                model.ignoring_paths.append((m[1], m[2]))
        elif name in ("regexMatchers", "regexMatcher", "requestMatcher"):
            model.ignoring_unreadable = True


def collect_unit_spring_security(
    non_test_files: list[tuple[str, bytes, Node, str]],
    string_consts: dict[str, str],
    unit_root: Path | None = None,
) -> UnitSecurityModel:
    """Collect Spring Security filter chains and WebSecurityCustomizer rules for a Java unit."""
    model = UnitSecurityModel(is_boot3_plus=_detect_boot3_plus(unit_root, non_test_files))
    array_consts, unit_classes = _collect_unit_metadata(non_test_files, string_consts)

    for rel_path, src, root, pkg in non_test_files:
        imports = _collect_file_imports(root, src)
        stack: list[tuple[Node, str]] = [(root, pkg)]
        while stack:
            node, scope = stack.pop()
            if node.type == "class_declaration":
                nn, body = node.child_by_field_name("name"), node.child_by_field_name("body")
                if nn is None or body is None:
                    continue
                cls_scope = f"{scope}.{_text(nn, src).strip()}" if scope else _text(nn, src).strip()
                is_cfg, is_adapter = _class_kind(node, src)
                if is_cfg or is_adapter:
                    ctx = _ConstCtx(src, rel_path, cls_scope, string_consts, array_consts, imports)
                    for m in body.named_children:
                        if m.type != "method_declaration":
                            continue
                        mn = m.child_by_field_name("name")
                        m_name = _text(mn, src).strip() if mn else ""
                        tn = m.child_by_field_name("type")
                        ret = _text(tn, src).strip().rsplit(".", 1)[-1] if tn else ""
                        ptxt = _text(m.child_by_field_name("parameters") or m, src)
                        is_bean = _has_bean(m, src)
                        if (is_bean and ret == "SecurityFilterChain") or (
                            is_adapter and m_name == "configure" and "HttpSecurity" in ptxt
                        ):
                            model.chains.append(_parse_chain_method(m, node, ctx, unit_classes))
                        elif (is_bean and ret == "WebSecurityCustomizer") or (
                            is_adapter and m_name == "configure" and "WebSecurity" in ptxt
                        ):
                            _extract_ignoring(m, node, ctx, model)
                stack.extend(
                    (ch, cls_scope)
                    for ch in reversed(body.named_children)
                    if ch.type == "class_declaration"
                )
                continue
            stack.extend(
                (ch, scope) for ch in node.children if ch.type in ("program", "class_declaration")
            )

    if len(model.chains) > 1:
        orders = [c.order for c in model.chains]
        model.ambiguous_order = any(o is None for o in orders) or len(set(orders)) != len(orders)
        model.chains.sort(key=lambda c: (c.order is None, c.order or 0))
    return model


def _eval_single(chain: SecurityChain, method: str, path: str) -> tuple[str, bool, str | None]:
    if chain.unreadable:
        return ("not_determined", False, None)
    if any(ant_match(op, path) for op in chain.open_paths):
        return ("allow", False, None)
    for rule in chain.rules:
        if rule.kind == "unreadable_matcher":
            return ("not_determined", False, None)
        if rule.kind == "literal":
            if rule.methods is not None and method not in rule.methods:
                continue
            if not any(ant_match(pat, path) for pat in rule.patterns):
                continue
        verdict = (
            ("not_determined" if chain.has_anonymous else "refuse")
            if rule.verdict == "role_refuse"
            else rule.verdict
        )
        return (verdict, rule.exact_ant, rule.evidence)
    return ("not_determined", False, None)


def _effective_methods(method: str) -> tuple[str, tuple[str, ...]]:
    mu = (method or "").strip().upper()
    methods = (
        _HTTP_METHODS
        if mu in ("", "ALL", "ANY", "*")
        else (("GET", "HEAD") if mu == "GET" else (mu,))
    )
    return mu, methods


def _eval_chain_route(
    chain: SecurityChain, method: str, path: str, *, boot3: bool
) -> tuple[str, str | None]:
    mu, methods = _effective_methods(method)
    verdicts, evs = [], []
    for m in methods:
        v, exact_ant, ev = _eval_single(chain, m, path)
        if (
            v == "refuse"
            and not boot3
            and exact_ant
            and not path.endswith("/")
            and _eval_single(chain, m, path + "/")[0] != "refuse"
        ):
            v = "not_determined"
        verdicts.append(v)
        if ev:
            evs.append(ev)
    if all(v == "refuse" for v in verdicts):
        return (AUTH_STATUS_PROTECTED, evs[0] if evs else chain.evidence)
    if all(v == "allow" for v in verdicts) or (mu == "GET" and verdicts[0] == "allow"):
        return (AUTH_STATUS_PUBLIC, None)
    return (AUTH_STATUS_NOT_DETERMINED, None)


def evaluate_route_with_chains(
    model: UnitSecurityModel, method: str, path: str
) -> tuple[str, str | None, str | None]:
    """Evaluate a Spring MVC route against the unit's chains and ignoring rules."""
    if not model.chains and not model.ignoring_paths and not model.ignoring_unreadable:
        return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_FRAMEWORK_NOT_READ, None
    if model.ignoring_unreadable:
        return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD, None
    if model.ignoring_paths:
        mu, eff_methods = _effective_methods(method)
        ignored = [
            any(
                (rule_methods is None or em in rule_methods)
                and any(ant_match(p, path) for p in patterns)
                for patterns, rule_methods in model.ignoring_paths
            )
            for em in eff_methods
        ]
        if all(ignored) or (mu == "GET" and ignored[0]):
            return AUTH_STATUS_PUBLIC, None, None
        if any(ignored):
            return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD, None
    if model.ambiguous_order:
        if any(
            ch.scope_unreadable or any(ant_match(p, path) for p in ch.scope_patterns)
            for ch in model.chains
        ):
            return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD, None
        return AUTH_STATUS_PUBLIC, None, None
    for chain in model.chains:
        if not (chain.scope_unreadable or any(ant_match(p, path) for p in chain.scope_patterns)):
            continue
        if chain.scope_unreadable or chain.unreadable:
            return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD, None
        status, ev = _eval_chain_route(chain, method, path, boot3=model.is_boot3_plus)
        if status == AUTH_STATUS_PROTECTED:
            if (
                not model.is_boot3_plus
                and not path.endswith("/")
                and not any(ant_match(p, path + "/") for p in chain.scope_patterns)
            ):
                return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD, None
            return AUTH_STATUS_PROTECTED, None, json.dumps([ev]) if ev else None
        if status == AUTH_STATUS_PUBLIC:
            return AUTH_STATUS_PUBLIC, None, None
        return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD, None
    if not model.chains:
        return AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_FRAMEWORK_NOT_READ, None
    return AUTH_STATUS_PUBLIC, None, None
