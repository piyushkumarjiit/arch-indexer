"""Shared login guard resolver for HTTP route authentication classification."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol

import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser

from arch_indexer.core import auth_status as _as

MAX_CALL_DEPTH = 4
CLASS_A_LIBRARIES: frozenset[str] = frozenset(
    {"passport.authenticate", "express-jwt", "express-basic-auth", "flask_httpauth", "better-auth"}
)
_AUTH_ERR_RE = re.compile(r"(unauthori|unauthenticat|forbidden|auth.*error)", re.I)
_LOGIN_REDIR_RE = re.compile(r"(login|signin|sign-in|auth|sso|oauth)", re.I)
_CSRF_RE = re.compile(r"(csrf|xsrf)", re.I)
_ID_HDR_RE = re.compile(
    r"^(authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-token)$", re.I
)
_CMP_OPS: dict[str, Callable[[int, int], bool]] = {
    "==": lambda a, b: a == b,
    "===": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "!==": lambda a, b: a != b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
}
_LANGS: dict[str, Language] = {}
_UNSET = object()
_CONT, _REF_AUTH, _STOP, _UNRES = "continue", "refused_auth", "stopped_non_auth", "unresolved"


def _ts_parser(fp: str) -> Parser:
    key = "tsx" if fp.endswith((".tsx", ".jsx")) else "ts"
    if key not in _LANGS:
        fn = tstypescript.language_tsx if key == "tsx" else tstypescript.language_typescript
        _LANGS[key] = Language(fn())
    return Parser(_LANGS[key])


@dataclass(frozen=True)
class FrameworkSemantics:
    """Framework-specific control-flow semantics for guard execution."""

    fallthrough_reaches_handler: bool = False
    language: str = "typescript"
    response_objects: frozenset[str] = frozenset({"res", "reply", "response"})
    next_names: frozenset[str] = frozenset({"next"})


EXPRESS_SEMANTICS = FrameworkSemantics(fallthrough_reaches_handler=False)
FASTIFY_HOOK_SEMANTICS = FrameworkSemantics(fallthrough_reaches_handler=True)


@dataclass(frozen=True)
class GuardRef:
    """Reference to a guard/middleware or in-handler check passed to the resolver."""

    name: str
    file_path: str
    node: Any = None
    call_text: str | None = None
    in_handler: bool = False
    symbol: str | None = None


@dataclass(frozen=True)
class ResolvedTarget:
    """Target returned by the caller's name-resolution callback."""

    kind: str
    library_name: str | None = None
    file_path: str | None = None
    source: str | bytes | None = None
    node: Any = None
    symbol: str | None = None
    options: dict[str, Any] | None = None


NameResolver = Callable[[str, str], ResolvedTarget | None]


@dataclass(frozen=True)
class GuardResult:
    """Classification result for a single guard."""

    status: str
    reason: str | None = None
    symbol: str | None = None
    ignored: bool = False
    files_read: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuthResolutionResult:
    """Combined classification result for an ordered list of guards."""

    status: str
    reason: str | None = None
    auth_symbols: list[str] = field(default_factory=list)
    files_read: list[str] = field(default_factory=list)


class LanguageReader(Protocol):
    """Protocol for language-specific guard body readers (TS/JS in 5a, Python in 6a)."""

    def analyze_function(
        self, target: ResolvedTarget, guard: GuardRef, ctx: _ResolveContext, depth: int
    ) -> tuple[list[str], bool]: ...


@dataclass
class _PathState:
    id_vars: frozenset[str] = frozenset()
    truthy: frozenset[str] = frozenset()
    falsy: frozenset[str] = frozenset()
    props: dict[str, Any] = field(default_factory=dict)
    var_out: dict[str, list[str]] = field(default_factory=dict)
    sent: str | None = None


_PR = tuple[str | None, _PathState, str | None]


def _unwrap_await(n: Node) -> Node:
    return n.named_children[0] if n.type == "await_expression" and n.named_children else n


@dataclass
class _ResolveContext:
    resolve_name: NameResolver
    framework: FrameworkSemantics
    reader: LanguageReader
    files_read: list[str] = field(default_factory=list)
    call_stack: list[tuple[str, str]] = field(default_factory=list)

    def record_file(self, fp: str | None) -> None:
        if fp and fp not in self.files_read:
            self.files_read.append(fp)


def _f(n: Node, k: str) -> Node | None:
    return n.child_by_field_name(k)


def _clone(st: _PathState) -> _PathState:
    return replace(st, props=dict(st.props), var_out=dict(st.var_out))


def _first(n: Node) -> Node | None:
    return n.named_children[0] if n.named_children else None


def _ntxt(n: Node | None, src: bytes) -> str:
    return "" if n is None else src[n.start_byte : n.end_byte].decode("utf-8", "replace")


def _status_code(text: str) -> int | None:
    m = re.search(r"\b(400|401|403|404|405|429|5\d\d)\b", text)
    return int(m.group(1)) if m else None


def _walk(n: Node):
    yield n
    for c in n.children:
        yield from _walk(c)


def _parse_int(s: str) -> int | None:
    return int(s) if re.fullmatch(r"-?\d+", s) else None


def _parse_lit(n: Node, src: bytes) -> Any:
    t, txt = n.type, _ntxt(n, src).strip()
    if t in {"true", "false", "null", "undefined"}:
        return True if t == "true" else (False if t == "false" else None)
    if t in {"number", "string"}:
        return (int(txt) if txt.isdigit() else txt) if t == "number" else txt.strip("\"'")
    if t != "object":
        return _UNSET
    out: dict[str, Any] = {}
    for c in n.named_children:
        if c.type == "pair" and (k := _f(c, "key")) and (v := _f(c, "value")):
            out[_ntxt(k, src).strip().strip("\"'")] = _parse_lit(v, src)
        elif c.type == "shorthand_property_identifier":
            out[_ntxt(c, src)] = _UNSET
    return out


def _parse_call_args_ts(call_text: str) -> list[Any]:
    src = call_text.encode("utf-8")
    call_n = next(
        (n for n in _walk(_ts_parser("a.ts").parse(src).root_node) if n.type == "call_expression"),
        None,
    )
    args_n = _f(call_n, "arguments") if call_n else None
    return [_parse_lit(c, src) for c in args_n.named_children] if args_n else []


def _find_fn_node(root: Node, src: bytes, sym: str | None) -> Node | None:
    for n in _walk(root):
        if n.type in {"function_declaration", "method_definition"} and (nm := _f(n, "name")):
            if not sym or _ntxt(nm, src) == sym:
                return n
        elif n.type == "variable_declarator":
            nm, val = _f(n, "name"), _f(n, "value")
            if (
                nm
                and val
                and val.type in {"arrow_function", "function_expression"}
                and (not sym or _ntxt(nm, src) == sym)
            ):
                return val
    return None


def _param_names(fn: Node, src: bytes) -> list[tuple[str, Node | None]]:
    pn, out = _f(fn, "parameters"), []
    for c in pn.named_children if pn else ():
        if c.type in {"required_parameter", "optional_parameter"}:
            out.append((_ntxt(_f(c, "pattern") or _first(c), src), _f(c, "value")))
        elif c.type == "assignment_pattern":
            out.append((_ntxt(_f(c, "left"), src), _f(c, "right")))
        elif c.type == "identifier":
            out.append((_ntxt(c, src), None))
    return out


class TypeScriptReader:
    """Tree-sitter TypeScript/JavaScript reader for Class B guard functions."""

    def analyze_function(
        self, target: ResolvedTarget, guard: GuardRef, ctx: _ResolveContext, depth: int
    ) -> tuple[list[str], bool]:
        res, reads_id, fall = self._analyze_ts(target, guard, ctx, depth)
        return [r[2] or r[0] or r[1].sent or fall for r in res] or [fall], reads_id

    def _analyze_ts(
        self, target: ResolvedTarget, guard: GuardRef, ctx: _ResolveContext, depth: int
    ) -> tuple[list[_PR], bool, str]:
        fall = _CONT if ctx.framework.fallthrough_reaches_handler else _STOP
        fp = target.file_path or guard.file_path
        ctx.record_file(fp)
        key = (fp, target.symbol or guard.name)
        if depth > MAX_CALL_DEPTH or key in ctx.call_stack:
            return [(_UNRES, _PathState(), None)], False, fall
        raw = target.source or (
            Path(fp).read_text("utf-8", "replace") if fp and Path(fp).is_file() else None
        )
        src = raw.encode("utf-8") if isinstance(raw, str) else (raw or b"")
        fn = target.node or (
            _find_fn_node(_ts_parser(fp).parse(src).root_node, src, target.symbol) if src else None
        )
        if fn is None or (body := _f(fn, "body")) is None:
            return [(_UNRES, _PathState(), None)], False, fall
        ctx.call_stack.append(key)
        try:
            st = _PathState()
            if guard.call_text:
                args = _parse_call_args_ts(guard.call_text)
                for idx, (p, dflt) in enumerate(_param_names(fn, src)):
                    if idx < len(args):
                        val = args[idx]
                    elif dflt is not None:
                        val = _parse_lit(dflt, src)
                    else:
                        st.falsy = st.falsy | {p}
                        continue
                    if isinstance(val, dict):
                        st.props.update(
                            {f"{p}.{k}": v for k, v in val.items() if v is not _UNSET}
                        )
                    elif val is not _UNSET:
                        st.props[p] = val
            if depth == 0 and body.type == "statement_block":
                stmts = [c for c in body.named_children if c.type != "comment"]
                if (
                    len(stmts) == 1
                    and stmts[0].type == "return_statement"
                    and (rv := _first(stmts[0]))
                ):
                    body = (
                        (_f(rv, "body") or rv)
                        if rv.type in {"arrow_function", "function_expression"}
                        else body
                    )
            tr = _TsAnalyzer(src, fp, ctx, depth)
            res = (
                tr.eval_ret(body, st)
                if body.type != "statement_block"
                else tr.eval_block(body, [st])
            )
            return res, tr.reads_identity, fall
        finally:
            ctx.call_stack.pop()


class _TsAnalyzer:
    def __init__(self, src: bytes, fp: str, ctx: _ResolveContext, depth: int) -> None:
        self.src, self.fp, self.ctx, self.depth, self.reads_identity = src, fp, ctx, depth, False
        self._fall = _CONT if ctx.framework.fallthrough_reaches_handler else _STOP

    def _txt(self, n: Node | None) -> str:
        return _ntxt(n, self.src)

    def eval_block(self, block: Node, states: list[_PathState]) -> list[_PR]:
        active, done = list(states), []
        for stmt in block.named_children:
            if not active:
                break
            if stmt.type != "comment":
                nxt: list[_PathState] = []
                for st in active:
                    for r in self.eval_stmt(stmt, st):
                        (done.append(r) if (r[0] or r[2]) else nxt.append(r[1]))
                active = nxt
        return done + [(None, s, None) for s in active]

    def _clear_var(self, name: str, st: _PathState) -> None:
        st.falsy = st.falsy - {name}
        st.truthy = st.truthy - {name}
        st.id_vars = st.id_vars - {name}
        st.var_out.pop(name, None)
        st.props.pop(name, None)

    def _assign(self, name: str, val: Node | None, st: _PathState) -> None:
        self._clear_var(name, st)
        if val is None or val.type in {"false", "null", "undefined"}:
            st.falsy = st.falsy | {name}
            return
        if val.type == "true":
            st.truthy = st.truthy | {name}
            return
        if self._is_id(val, st):
            st.id_vars = st.id_vars | {name}
        if (ref := self._refusal_out(val, st)) is not None:
            st.var_out[name], st.truthy = ref, st.truthy | {name}

    def _assign_pattern(self, pat: Node, val: Node | None, st: _PathState) -> None:
        rhs_txt = self._txt(val).strip() if val is not None else ""
        rhs_is_id = val is not None and self._is_id(val, st)
        for c in pat.named_children:
            prop, target = None, None
            if c.type == "shorthand_property_identifier_pattern":
                prop = target = self._txt(c).strip()
            elif c.type == "object_assignment_pattern" and (left := _f(c, "left")):
                prop = target = self._txt(left).strip()
            elif c.type == "pair_pattern" and (k := _f(c, "key")) and (v := _f(c, "value")):
                prop = self._txt(k).strip().strip("\"'")
                v_node = _f(v, "left") if v.type == "assignment_pattern" else v
                target = self._txt(v_node).strip() if v_node is not None else None
            if not target:
                continue
            self._clear_var(target, st)
            if rhs_is_id or (rhs_txt and prop and self._is_id_txt(f"{rhs_txt}.{prop}", st)):
                st.id_vars = st.id_vars | {target}

    def eval_stmt(self, stmt: Node, st: _PathState) -> list[_PR]:
        t = stmt.type
        if t == "statement_block":
            return self.eval_block(stmt, [st])
        if t == "if_statement":
            return self._eval_if(stmt, st)
        if t == "try_statement":
            return self._eval_try(stmt, st)
        if t == "return_statement":
            e = _first(stmt)
            return self.eval_ret(e, st) if e else [(st.sent or self._fall, st, None)]
        if t == "throw_statement":
            txt = self._txt(_first(stmt))
            auth = bool(txt and (_status_code(txt) in {401, 403} or _AUTH_ERR_RE.search(txt)))
            return [(None, st, _REF_AUTH if auth else _STOP)]
        if t in {"lexical_declaration", "variable_declaration"}:
            ns = _clone(st)
            for d in stmt.named_children:
                if d.type == "variable_declarator" and (nm := _f(d, "name")):
                    if nm.type == "object_pattern":
                        self._assign_pattern(nm, _f(d, "value"), ns)
                    else:
                        self._assign(self._txt(nm), _f(d, "value"), ns)
            return [(None, ns, None)]
        if t == "expression_statement" and (e := _first(stmt)):
            return self._eval_expr(e, st)
        return [(None, st, None)]

    def _eval_if(self, stmt: Node, st: _PathState) -> list[_PR]:
        cond = _f(stmt, "condition")
        cond = _first(cond) if cond and cond.type == "parenthesized_expression" else cond
        br = self._eval_cond(cond, st) if cond else "both"
        if br == "unresolved":
            return [(_UNRES, st, None)]
        conseq, alt = _f(stmt, "consequence"), _f(stmt, "alternative")
        ab = _first(alt) if alt and alt.type == "else_clause" else alt
        return [
            r
            for take, b in ((br in (True, "both"), conseq), (br in (False, "both"), ab))
            if take
            for r in (self.eval_stmt(b, _clone(st)) if b else [(None, _clone(st), None)])
        ]

    def _eval_try(self, stmt: Node, st: _PathState) -> list[_PR]:
        body, hnd, fin = _f(stmt, "body"), _f(stmt, "handler"), _f(stmt, "finalizer")
        res = self.eval_block(body, [st]) if body else [(None, st, None)]
        out = [r for r in res if r[2] is None or not hnd]
        caught = [r[1] for r in res if r[2] is not None and hnd]
        if caught and hnd:
            cb = _f(hnd, "body")
            out.extend(self.eval_block(cb, caught) if cb else [(None, s, None) for s in caught])
        if fin and (fb := _f(fin, "body") or fin):
            return [
                s for r in out for s in (self.eval_block(fb, [r[1]]) if not (r[0] or r[2]) else [r])
            ]
        return out

    def _eval_expr(self, expr: Node, st: _PathState) -> list[_PR]:
        ns, expr = _clone(st), _unwrap_await(expr)
        while expr.type == "parenthesized_expression" and (inner := _first(expr)):
            expr = _unwrap_await(inner)
        if expr.type == "assignment_expression" and (lhs := _f(expr, "left")):
            if lhs.type == "object_pattern":
                self._assign_pattern(lhs, _f(expr, "right"), ns)
            else:
                self._assign(self._txt(lhs), _f(expr, "right"), ns)
            return [(None, ns, None)]
        if expr.type == "call_expression":
            fn = self._txt(_f(expr, "function")).strip()
            if fn in self.ctx.framework.next_names:
                return [self._next_call(expr, ns)]
            if (so := self._resp_send(expr, ns.sent)) is not None:
                ns.sent = so
                return [(None, ns, None)]
            if (hs := self._helper_detail(expr)) is not None:
                outs, detail, reads_id = hs
                self.reads_identity = self.reads_identity or reads_id
                if _UNRES in outs:
                    return [(_UNRES, ns, None)]
                if detail is not None:
                    out_prs: list[_PR] = []
                    for r in detail:
                        if r[2] is not None:
                            out_prs.append((None, _clone(ns), r[2]))
                        else:
                            st_c = _clone(ns)
                            if r[1].sent is not None:
                                st_c.sent = r[1].sent
                            out_prs.append((None, st_c, None))
                    return out_prs or [(None, ns, None)]
                out_prs = []
                for o in dict.fromkeys(outs):
                    st_c = _clone(ns)
                    if o in {_REF_AUTH, _STOP, _CONT}:
                        st_c.sent = o
                    out_prs.append((None, st_c, None))
                return out_prs or [(None, ns, None)]
        return [(None, ns, None)]

    def eval_ret(self, expr: Node, st: _PathState) -> list[_PR]:
        expr = _unwrap_await(expr)
        if expr.type == "object":
            for c in expr.named_children:
                k, v = _f(c, "key"), _f(c, "value")
                if v is not None:
                    self._is_id(v, st)
                for nm in (self._txt(v or c), self._txt(k or c)):
                    if nm in st.var_out:
                        return [(o, st, None) for o in st.var_out[nm]]
            return [(_CONT, st, None)]
        self._is_id(expr, st)
        if (so := self._resp_send(expr, st.sent)) is not None:
            ns = _clone(st)
            ns.sent = so
            return [(so, ns, None)]
        if (
            expr.type == "call_expression"
            and self._txt(_f(expr, "function")).strip() not in st.var_out
            and (hs := self._helper_detail(expr)) is not None
        ):
            outs, detail, reads_id = hs
            self.reads_identity = self.reads_identity or reads_id
            if _UNRES in outs:
                return [(_UNRES, st, None)]
            if detail is not None:
                out_prs: list[_PR] = []
                for r in detail:
                    ns = _clone(st)
                    if r[1].sent is not None:
                        ns.sent = r[1].sent
                    out_prs.append(
                        (None, ns, r[2])
                        if r[2] is not None
                        else (r[0] or r[1].sent or self._fall, ns, None)
                    )
                return out_prs or [(st.sent or self._fall, st, None)]
            out_prs = []
            for o in dict.fromkeys(outs):
                ns = _clone(st)
                if o in {_REF_AUTH, _STOP, _CONT}:
                    ns.sent = o
                out_prs.append((o, ns, None))
            return out_prs or [(st.sent or self._fall, st, None)]
        if (refs := self._refusal_out(expr, st)) is not None:
            return [(o, st, None) for o in refs]
        fn = self._txt(_f(expr, "function")).strip() if expr.type == "call_expression" else ""
        if fn in self.ctx.framework.next_names:
            return [self._next_call(expr, st)]
        return [(st.sent or self._fall, st, None)]

    def _next_call(self, expr: Node, st: _PathState) -> _PR:
        ns = _clone(st)
        if (args := _f(expr, "arguments")) and (arg0 := _first(args)):
            at = self._txt(arg0)
            is_auth = bool(_AUTH_ERR_RE.search(at) or _status_code(at) in {401, 403})
            ns.sent = _REF_AUTH if is_auth else _STOP
            return (ns.sent, ns, None)
        ns.sent = _CONT
        return (_CONT, ns, None)

    def _refusal_out(self, expr: Node, st: _PathState) -> list[str] | None:
        expr = _unwrap_await(expr)
        if expr.type == "identifier" and (nm := self._txt(expr).strip()) in st.var_out:
            return st.var_out[nm]
        if (
            expr.type == "call_expression"
            and (fn := self._txt(_f(expr, "function")).strip()) in st.var_out
        ):
            return st.var_out[fn]
        if expr.type == "arrow_function" and (body := _f(expr, "body")):
            return self._refusal_out(body, st)
        if expr.type == "statement_block":
            if self.ctx.framework.fallthrough_reaches_handler:
                res = self.eval_block(expr, [_clone(st)])
            else:
                ref_ctx = replace(
                    self.ctx,
                    framework=replace(self.ctx.framework, fallthrough_reaches_handler=True),
                )
                sub = _TsAnalyzer(self.src, self.fp, ref_ctx, self.depth)
                res = sub.eval_block(expr, [_clone(st)])
                self.reads_identity = self.reads_identity or sub.reads_identity
            outs = [r[2] or r[0] or r[1].sent or _CONT for r in res]
            return outs if outs and any(o != _CONT for o in outs) else None
        if (so := self._resp_send(expr, st.sent)) is not None:
            return [so]
        txt = self._txt(expr)
        if re.search(r"\b(NextResponse|Response)\b", txt):
            c = _status_code(txt)
            return [_REF_AUTH if c in {401, 403} else _STOP] if c else None
        if expr.type == "call_expression":
            ref_ctx = (
                self.ctx
                if self.ctx.framework.fallthrough_reaches_handler
                else replace(
                    self.ctx,
                    framework=replace(self.ctx.framework, fallthrough_reaches_handler=True),
                )
            )
            if (hs := self._helper(expr, ctx=ref_ctx)) is not None:
                self.reads_identity = self.reads_identity or hs[1]
                return hs[0] if hs[0] and any(o != _CONT for o in hs[0]) else None
        return None

    def _resp_send(self, expr: Node, prev_sent: str | None = None) -> str | None:
        if expr.type != "call_expression":
            return None
        txt, fn = self._txt(expr), self._txt(_f(expr, "function"))
        if fn.split(".", 1)[0].strip() not in self.ctx.framework.response_objects:
            return None
        if re.search(r"\.(unauthorized|forbidden)\s*$", fn):
            return _REF_AUTH
        if ".redirect" in fn:
            return _REF_AUTH if _LOGIN_REDIR_RE.search(txt) else _STOP
        if any(m in fn for m in (".status", ".sendStatus", ".code", ".json", ".send", ".end")):
            c = _status_code(txt)
            if c is not None:
                return _REF_AUTH if c in {401, 403} else _STOP
            return prev_sent if prev_sent is not None else _STOP
        return None

    def _helper_detail(
        self, expr: Node, ctx: _ResolveContext | None = None
    ) -> tuple[list[str], list[_PR] | None, bool] | None:
        use_ctx = ctx or self.ctx
        fn = self._txt(_f(expr, "function")).strip()
        fw = use_ctx.framework
        if fn.split(".")[-1] in fw.next_names or fn.split(".", 1)[0] in fw.response_objects:
            return None
        t = use_ctx.resolve_name(fn, self.fp)
        if t is None or t.kind != "function":
            return None
        g = GuardRef(fn, self.fp, call_text=self._txt(expr))
        if isinstance(use_ctx.reader, TypeScriptReader):
            res, reads_id, fall = use_ctx.reader._analyze_ts(t, g, use_ctx, self.depth + 1)
            outs = [r[2] or r[0] or r[1].sent or fall for r in res] or [fall]
            return outs, res, reads_id
        outs, reads_id = use_ctx.reader.analyze_function(t, g, use_ctx, self.depth + 1)
        return outs, None, reads_id

    def _helper(
        self, expr: Node, ctx: _ResolveContext | None = None
    ) -> tuple[list[str], bool] | None:
        if (hd := self._helper_detail(expr, ctx=ctx)) is None:
            return None
        return hd[0], hd[2]

    def _is_id_txt(self, txt: str, st: _PathState) -> bool:
        rp = r"(?:req|request|ctx|context)"
        if _CSRF_RE.search(txt) or re.search(rf"\b{rp}\.body\b", txt):
            return False
        hdr_m = re.search(
            rf"\b{rp}\.headers(?:\?\.|\.)get\(['\"]([^'\"]+)['\"]\)|"
            rf"\b{rp}\.headers(?:\?\.|\.)([A-Za-z0-9_-]+)(?!\s*\()|"
            rf"\b{rp}\.headers\[['\"]([^'\"]+)['\"]\]|"
            rf"\b{rp}\.(?:header|get)\(['\"]([^'\"]+)['\"]\)",
            txt,
        )
        direct = bool(
            re.search(rf"\b{rp}\.(?:user|auth|currentUser|account|principal)\b", txt)
            or re.search(
                rf"\b{rp}\.session(?:\?\.|\.)(?:user|userId|auth)\b|\b(?:res|req)\.locals\.user\b",
                txt,
            )
            or (hdr_m and _ID_HDR_RE.match(next((g for g in hdr_m.groups() if g), "")))
        )
        if direct or any(re.search(rf"\b{re.escape(i)}\b", txt) for i in st.id_vars):
            self.reads_identity = True
            return True
        return False

    def _is_id(self, expr: Node, st: _PathState) -> bool:
        if self._is_id_txt(self._txt(expr), st):
            return True
        expr = _unwrap_await(expr)
        if expr.type == "call_expression":
            args = _f(expr, "arguments")
            if (args and any(self._is_id(a, st) for a in args.named_children)) or (
                (hs := self._helper(expr)) and hs[1]
            ):
                self.reads_identity = True
                return True
        return False

    def _eval_cond(self, cond: Node, st: _PathState) -> bool | str:
        t = cond.type
        if t == "parenthesized_expression" and (inner := _first(cond)):
            return self._eval_cond(inner, st)
        if t == "binary_expression":
            op, lhs, rhs = self._txt(_f(cond, "operator")), _f(cond, "left"), _f(cond, "right")
            if op in {"&&", "||"} and lhs and rhs:
                lv, short = self._eval_cond(lhs, st), op == "||"
                if lv is short:
                    return short
                rv = self._eval_cond(rhs, st)
                if rv is short:
                    return short
                other = not short
                if lv is other and rv is other:
                    return other
                return "unresolved" if "unresolved" in {lv, rv} else "both"
            if lhs and rhs and (self._is_id(lhs, st) or self._is_id(rhs, st)):
                lt, rt = self._txt(lhs).strip(), self._txt(rhs).strip()
                if op in {"==", "==="} and ({"null", "undefined", "''", '""'} & {lt, rt}):
                    return True
                if op in {"!=", "!=="} and ({"null", "undefined", "''", '""'} & {lt, rt}):
                    return False
                if (".length" in lt or ".length" in rt) and op in _CMP_OPS:
                    if ".length" in lt and (n := _parse_int(rt)) is not None:
                        return _CMP_OPS[op](0, n)
                    if ".length" in rt and (n := _parse_int(lt)) is not None:
                        return _CMP_OPS[op](n, 0)
                return "unresolved"
        elif (
            t == "unary_expression"
            and (arg := _f(cond, "argument"))
            and self._txt(_f(cond, "operator")) == "!"
        ):
            iv = self._eval_cond(arg, st)
            return (not iv) if isinstance(iv, bool) else iv
        txt = self._txt(cond).strip()
        norm = txt.replace("?.", ".")
        if norm in st.props:
            return bool(st.props[norm])
        if (
            ("." in norm and norm.split(".", 1)[0] in st.falsy)
            or txt in st.falsy
            or self._is_id(cond, st)
        ):
            return False
        return True if txt in st.truthy else "both"


def resolve_guard(
    guard: GuardRef,
    resolve_name: NameResolver,
    framework: FrameworkSemantics = EXPRESS_SEMANTICS,
    reader: LanguageReader | None = None,
) -> GuardResult:
    """Classify a single guard (Class A, B, B-in-handler, or C)."""
    lr = reader or TypeScriptReader()
    ctx = _ResolveContext(resolve_name, framework, lr)
    target, sym = resolve_name(guard.name, guard.file_path), guard.symbol or guard.name
    if target is None or target.kind not in {"library", "function"}:
        return GuardResult(_as.AUTH_STATUS_NOT_DETERMINED, _as.AUTH_REASON_UNRESOLVED_GUARD, sym)
    if target.kind == "library":
        if (target.library_name or "") not in CLASS_A_LIBRARIES:
            return GuardResult(
                _as.AUTH_STATUS_NOT_DETERMINED, _as.AUTH_REASON_UNRESOLVED_GUARD, sym
            )
        opts = dict(target.options or {})
        for arg in _parse_call_args_ts(guard.call_text) if guard.call_text else ():
            if isinstance(arg, dict):
                opts.update(arg)
        opt = any(
            opts.get(k) is v
            for k, v in (("credentialsRequired", False), ("required", False), ("optional", True))
        )
        return GuardResult(
            _as.AUTH_STATUS_OPTIONAL if opt else _as.AUTH_STATUS_PROTECTED, symbol=sym
        )
    outs, reads_id = lr.analyze_function(target, guard, ctx, depth=0)
    sym, files = guard.symbol or target.symbol or guard.name, tuple(ctx.files_read)
    if _UNRES in outs:
        return GuardResult(
            _as.AUTH_STATUS_NOT_DETERMINED,
            _as.AUTH_REASON_UNRESOLVED_GUARD,
            sym,
            files_read=files,
        )
    if not reads_id:
        return GuardResult(_as.AUTH_STATUS_PUBLIC, symbol=sym, ignored=True, files_read=files)
    st_res, reason = _as.AUTH_STATUS_NOT_DETERMINED, _as.AUTH_REASON_UNRESOLVED_GUARD
    has_c, has_r = _CONT in outs, _REF_AUTH in outs
    if not has_c and has_r:
        st_res, reason = _as.AUTH_STATUS_PROTECTED, None
    elif all(o == _CONT for o in outs):
        st_res, reason = _as.AUTH_STATUS_OPTIONAL, None
    elif has_c and has_r:
        reason = _as.AUTH_REASON_SETTING_DEPENDENT
    return GuardResult(st_res, reason, sym, files_read=files)


def resolve_guards(
    guards: list[GuardRef],
    resolve_name: NameResolver,
    framework: FrameworkSemantics = EXPRESS_SEMANTICS,
    reader: LanguageReader | None = None,
) -> AuthResolutionResult:
    """Resolve an ordered list of guards into a combined route login status."""
    all_files, active = [], []
    for g in guards:
        res = resolve_guard(g, resolve_name=resolve_name, framework=framework, reader=reader)
        all_files.extend(fp for fp in res.files_read if fp not in all_files)
        if not res.ignored:
            active.append(res)
    if not active:
        return AuthResolutionResult(_as.AUTH_STATUS_PUBLIC, None, [], all_files)
    status, reason = _as.combine_auth_status_pairs((r.status, r.reason) for r in active)
    syms = [r.symbol for r in active if r.status == _as.AUTH_STATUS_PROTECTED and r.symbol]
    return AuthResolutionResult(
        status, reason, syms if status == _as.AUTH_STATUS_PROTECTED else [], all_files
    )
