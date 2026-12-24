"""Shared login guard resolver for HTTP route authentication classification."""

from __future__ import annotations

import operator as _op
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
_STATUS_CALL_RE = re.compile(r"\.(?:status|sendStatus|code)\(\s*(\d{3})\s*\)")
_STATUS_OTHER_RE = re.compile(r"\bstatus\s*:\s*(\d{3})\b|\b(400|401|403|404|405|429|5\d\d)\b")
_FALSY_LITS = frozenset({"false", "null", "undefined", "0", "''", '""', "``"})
_EMPTY_LITS = frozenset({"null", "undefined", "''", '""', "``"})
_FN_TYPES = frozenset({"arrow_function", "function_expression"})
_LANGS: dict[str, Language] = {}
_UNSET, _SPREAD = object(), "__spread__"
_CONT, _REF_AUTH, _STOP, _UNRES = "continue", "refused_auth", "stopped_non_auth", "unresolved"


def _cmp_int(op: str, a: int, b: int) -> bool | None:
    ops = {
        "==": _op.eq,
        "===": _op.eq,
        "!=": _op.ne,
        "!==": _op.ne,
        "<": _op.lt,
        "<=": _op.le,
        ">": _op.gt,
        ">=": _op.ge,
    }
    return ops[op](a, b) if op in ops else None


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
    known_objs: frozenset[str] = frozenset()
    auth_errs: frozenset[str] = frozenset()
    props: dict[str, Any] = field(default_factory=dict)
    var_out: dict[str, list[str]] = field(default_factory=dict)
    sent: str | None = None

    def clone(self) -> _PathState:
        return replace(self, props=dict(self.props), var_out=dict(self.var_out))

    def clear(self, nm: str) -> None:
        self.id_vars, self.truthy = self.id_vars - {nm}, self.truthy - {nm}
        self.falsy, self.known_objs = self.falsy - {nm}, self.known_objs - {nm}
        self.auth_errs = self.auth_errs - {nm}
        self.var_out.pop(nm, None)
        self.props.pop(nm, None)


@dataclass(frozen=True)
class _Path:
    """Single path-outcome type: active, returned, or thrown."""

    state: _PathState
    ret: str | None = None
    thrown: str | None = None
    val_kind: str = ""  # "", "refusal", "falsy", "truthy", "id"

    def final(self, fall: str) -> str:
        """Decide REFUSE / STOP / CONTINUE / UNRESOLVED for this path."""
        return self.thrown or self.ret or self.state.sent or fall


@dataclass
class _ResolveContext:
    resolve_name: NameResolver
    framework: FrameworkSemantics
    reader: LanguageReader
    files_read: list[str] = field(default_factory=list)
    call_stack: list[tuple[str, str]] = field(default_factory=list)


def _f(n: Node, k: str) -> Node | None:
    return n.child_by_field_name(k)


def _first(n: Node) -> Node | None:
    return n.named_children[0] if n.named_children else None


def _ntxt(n: Node | None, src: bytes) -> str:
    return "" if n is None else src[n.start_byte : n.end_byte].decode("utf-8", "replace")


def _unwrap(n: Node) -> Node:
    while n.type in {"await_expression", "parenthesized_expression"} and (c := _first(n)):
        n = c
    return n


def _walk(n: Node):
    yield n
    for c in n.children:
        yield from _walk(c)


def _is_ctrl(v: Any) -> bool:
    return v == _UNRES or (isinstance(v, str) and v.startswith("throw:"))


def _status_code(text: str, *, strict_call: bool = False) -> int | None:
    if m := _STATUS_CALL_RE.search(text):
        return int(m.group(1))
    if not strict_call and (m := _STATUS_OTHER_RE.search(text)):
        return int(m.group(1) or m.group(2))
    return None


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
        elif c.type == "spread_element":
            out[_SPREAD] = True
    return out


def _parse_call_args_ts(call_text: str) -> list[Any]:
    src = call_text.encode("utf-8")
    root = _ts_parser("a.ts").parse(src).root_node
    call_n = next((n for n in _walk(root) if n.type == "call_expression"), None)
    args_n = _f(call_n, "arguments") if call_n else None
    return [_parse_lit(c, src) for c in args_n.named_children] if args_n else []


def _find_fn_node(root: Node, src: bytes, sym: str | None) -> Node | None:
    obj_nm, mem_nm = sym.rsplit(".", 1) if (sym and "." in sym) else (None, None)
    for n in _walk(root):
        if obj_nm and mem_nm:
            ct = None
            if n.type == "variable_declarator" and _ntxt(_f(n, "name"), src) == obj_nm:
                v = _f(n, "value")
                ct = v if (v and v.type == "object") else None
            elif n.type == "class_declaration" and _ntxt(_f(n, "name"), src) == obj_nm:
                ct = _f(n, "body")
            elif n.type == "assignment_expression" and _ntxt(_f(n, "left"), src).strip() == sym:
                if (rhs := _f(n, "right")) and rhs.type in _FN_TYPES:
                    return rhs
            for c in ct.named_children if ct else ():
                if c.type == "pair" and _ntxt(_f(c, "key"), src).strip().strip("\"'") == mem_nm:
                    if (pv := _f(c, "value")) and pv.type in _FN_TYPES:
                        return pv
                elif c.type == "method_definition" and _ntxt(_f(c, "name"), src) == mem_nm:
                    return c
        elif n.type in {"function_declaration", "method_definition"} and (nm := _f(n, "name")):
            if not sym or _ntxt(nm, src) == sym:
                return n
        elif n.type == "variable_declarator" and (nm := _f(n, "name")) and (v := _f(n, "value")):
            if v.type in _FN_TYPES and (not sym or _ntxt(nm, src) == sym):
                return v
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
        paths, reads_id, fall = self._analyze_ts(target, guard, ctx, depth)
        return [p.final(fall) for p in paths] or [fall], reads_id

    def _analyze_ts(
        self, target: ResolvedTarget, guard: GuardRef, ctx: _ResolveContext, depth: int
    ) -> tuple[list[_Path], bool, str]:
        fall = _CONT if ctx.framework.fallthrough_reaches_handler else _STOP
        fp = target.file_path or guard.file_path
        if fp and fp not in ctx.files_read:
            ctx.files_read.append(fp)
        key = (fp, target.symbol or guard.name)
        if depth > MAX_CALL_DEPTH or key in ctx.call_stack:
            return [_Path(_PathState(), ret=_UNRES)], False, fall
        raw = target.source or (
            Path(fp).read_text("utf-8", "replace") if fp and Path(fp).is_file() else None
        )
        src = raw.encode("utf-8") if isinstance(raw, str) else (raw or b"")
        fn = target.node or (
            _find_fn_node(_ts_parser(fp).parse(src).root_node, src, target.symbol) if src else None
        )
        if fn is None or (body := _f(fn, "body")) is None:
            return [_Path(_PathState(), ret=_UNRES)], False, fall
        ctx.call_stack.append(key)
        try:
            st = _PathState()
            if guard.call_text:
                args = _parse_call_args_ts(guard.call_text)
                for idx, (p, dflt) in enumerate(_param_names(fn, src)):
                    if idx >= len(args) and dflt is None:
                        st.falsy |= {p}
                        continue
                    val = args[idx] if idx < len(args) else _parse_lit(dflt, src)
                    if isinstance(val, dict):
                        if not val.pop(_SPREAD, False):
                            st.known_objs |= {p}
                        st.props.update({f"{p}.{k}": v for k, v in val.items()})
                    elif val is not _UNSET:
                        st.props[p] = val
            if depth == 0:
                body = _unwrap(body)
                if body.type in _FN_TYPES:
                    body = _f(body, "body") or body
                elif body.type == "statement_block":
                    stmts = [c for c in body.named_children if c.type != "comment"]
                    if (
                        len(stmts) == 1
                        and stmts[0].type == "return_statement"
                        and (rv := _first(stmts[0]))
                        and (rv := _unwrap(rv)).type in _FN_TYPES
                    ):
                        body = _f(rv, "body") or rv
            tr = _TsAnalyzer(src, fp, ctx, depth)
            if body.type == "statement_block":
                return tr.eval_block(body, [st]), tr.reads_identity, fall
            return tr.eval_expr(body, st, mode="ret"), tr.reads_identity, fall
        finally:
            ctx.call_stack.pop()


class _TsAnalyzer:
    def __init__(self, src: bytes, fp: str, ctx: _ResolveContext, depth: int) -> None:
        self.src, self.fp, self.ctx, self.depth, self.reads_identity = src, fp, ctx, depth, False
        self._fall = _CONT if ctx.framework.fallthrough_reaches_handler else _STOP

    def _txt(self, n: Node | None) -> str:
        return _ntxt(n, self.src)

    def _is_auth_err(self, txt: str, st: _PathState) -> bool:
        t = txt.strip()
        if t in st.auth_errs or (t in st.var_out and _REF_AUTH in st.var_out[t]):
            return True
        return bool(t and (_status_code(t) in {401, 403} or _AUTH_ERR_RE.search(t)))

    def eval_block(self, block: Node, states: list[_PathState]) -> list[_Path]:
        active, done = list(states), []
        for stmt in block.named_children:
            if not active:
                break
            if stmt.type != "comment":
                nxt: list[_PathState] = []
                for st in active:
                    for p in self.eval_stmt(stmt, st):
                        (done.append(p) if (p.ret or p.thrown) else nxt.append(p.state))
                active = nxt
        return done + [_Path(s) for s in active]

    def eval_stmt(self, stmt: Node, st: _PathState) -> list[_Path]:
        t = stmt.type
        if t == "statement_block":
            return self.eval_block(stmt, [st])
        if t == "if_statement":
            alt = _f(stmt, "alternative")
            ab = _first(alt) if alt and alt.type == "else_clause" else alt
            return self._eval_branch(_f(stmt, "condition"), _f(stmt, "consequence"), ab, st, "stmt")
        if t == "try_statement":
            return self._eval_try(stmt, st)
        if t == "return_statement":
            e = _first(stmt)
            if e:
                return self.eval_expr(e, st, mode="ret")
            return [_Path(st, ret=st.sent or self._fall, val_kind="falsy")]
        if t == "throw_statement":
            return [
                _Path(
                    st,
                    thrown=_REF_AUTH if self._is_auth_err(self._txt(_first(stmt)), st) else _STOP,
                )
            ]
        if t in {"lexical_declaration", "variable_declaration"}:
            active, done = [st.clone()], []
            for d in stmt.named_children:
                if d.type == "variable_declarator" and (nm := _f(d, "name")):
                    nxt: list[_PathState] = []
                    for cur in active:
                        for p in self._eval_assign(nm, _f(d, "value"), cur):
                            (done.append(p) if (p.ret or p.thrown) else nxt.append(p.state))
                    active = nxt
            return done + [_Path(s) for s in active]
        if t == "expression_statement" and (e := _first(stmt)):
            return self.eval_expr(e, st, mode="stmt")
        return [_Path(st)]

    def _eval_branch(
        self, cond: Node | None, conseq: Node | None, alt: Node | None, st: _PathState, mode: str
    ) -> list[_Path]:
        br = self._eval_cond(_unwrap(cond), st) if cond else "both"
        if br == _UNRES:
            return [_Path(st, ret=_UNRES)]
        if isinstance(br, str) and br.startswith("throw:"):
            return [_Path(st.clone(), thrown=br[6:])]
        out: list[_Path] = []
        for take, b in ((br in (True, "both"), conseq), (br in (False, "both"), alt)):
            if take:
                if b is None:
                    out.append(_Path(st.clone()))
                elif mode == "stmt":
                    out.extend(self.eval_stmt(b, st.clone()))
                else:
                    out.extend(self.eval_expr(b, st.clone(), mode=mode))
        return out

    def _eval_try(self, stmt: Node, st: _PathState) -> list[_Path]:
        body, hnd, fin = _f(stmt, "body"), _f(stmt, "handler"), _f(stmt, "finalizer")
        res = self.eval_block(body, [st]) if body else [_Path(st)]
        out = [p for p in res if p.thrown in (None, _UNRES) or not hnd]
        if hnd:
            param = _f(hnd, "parameter")
            p_nm = self._txt(param).strip() if param and param.type == "identifier" else ""
            caught: list[_PathState] = []
            for p in res:
                if p.thrown not in (None, _UNRES):
                    cs = p.state.clone()
                    if p_nm:
                        cs.clear(p_nm)
                        if p.thrown == _REF_AUTH:
                            cs.auth_errs |= {p_nm}
                            cs.truthy |= {p_nm}
                    caught.append(cs)
            if caught:
                cb = _f(hnd, "body")
                out.extend(self.eval_block(cb, caught) if cb else [_Path(s) for s in caught])
        if fin and (fb := _f(fin, "body") or fin):
            return [
                s
                for p in out
                for s in ([p] if (p.ret or p.thrown) else self.eval_block(fb, [p.state]))
            ]
        return out

    def eval_expr(self, expr: Node, st: _PathState, *, mode: str) -> list[_Path]:
        """Unified evaluator for mode in {'stmt', 'ret', 'val'}."""
        expr = _unwrap(expr)
        if mode == "stmt" and expr.type == "assignment_expression" and (lhs := _f(expr, "left")):
            return self._eval_assign(lhs, _f(expr, "right"), st)
        if mode != "stmt" and expr.type == "ternary_expression":
            return self._eval_branch(
                _f(expr, "condition"), _f(expr, "consequence"), _f(expr, "alternative"), st, mode
            )
        if mode == "ret" and expr.type == "object":
            refs: list[str] = []
            for c in expr.named_children:
                k, v = _f(c, "key"), _f(c, "value")
                if v is not None and _is_ctrl(r := self._check_id(v, st)):
                    if isinstance(r, str) and r.startswith("throw:"):
                        return [_Path(st.clone(), thrown=r[6:])]
                    return [_Path(st, ret=_UNRES)]
                hit = st.var_out.get(self._txt(v or c).strip())
                if hit is not None:
                    refs.extend(hit)
                elif v is not None:
                    vp = self.eval_expr(v, st, mode="val")
                    if any(p.val_kind == "refusal" or p.ret == _UNRES or p.thrown for p in vp):
                        refs.extend(p.final(_CONT) for p in vp)
            if _UNRES in refs:
                return [_Path(st, ret=_UNRES)]
            return [
                _Path(st, ret=o, val_kind="refusal" if o != _CONT else "")
                for o in dict.fromkeys(refs)
            ] or [_Path(st, ret=_CONT)]
        if mode == "val" and expr.type in _FN_TYPES and (body := _f(expr, "body")):
            sub_fw = replace(self.ctx.framework, fallthrough_reaches_handler=True)
            sub = _TsAnalyzer(self.src, self.fp, replace(self.ctx, framework=sub_fw), self.depth)
            res = (
                sub.eval_block(body, [st.clone()])
                if body.type == "statement_block"
                else sub.eval_expr(body, st.clone(), mode="val")
            )
            self.reads_identity = self.reads_identity or sub.reads_identity
            outs = [p.final(_CONT) for p in res]
            if _UNRES in outs:
                return [_Path(st, ret=_UNRES)]
            if any(o != _CONT for o in outs):
                return [_Path(st, ret=o, val_kind="refusal") for o in dict.fromkeys(outs)]
            return [_Path(st, ret=_CONT, val_kind="truthy")]
        if expr.type == "call_expression" and (res := self._eval_call(expr, st, mode=mode)):
            return res
        if mode == "stmt":
            if _is_ctrl(r := self._check_id(expr, st)):
                if isinstance(r, str) and r.startswith("throw:"):
                    return [_Path(st.clone(), thrown=r[6:])]
                return [_Path(st, ret=_UNRES)]
            return [_Path(st.clone())]
        txt = self._txt(expr).strip()
        if expr.type == "identifier" and txt in st.var_out:
            return [
                _Path(st, ret=o, val_kind="refusal" if o != _CONT else "") for o in st.var_out[txt]
            ]
        if re.search(r"\b(NextResponse|Response)\b", txt):
            if ".redirect" in txt:
                o = _REF_AUTH if _LOGIN_REDIR_RE.search(txt) else _STOP
                return [_Path(st, ret=o, val_kind="refusal")]
            if (c := _status_code(txt)) is not None:
                return [_Path(st, ret=_REF_AUTH if c in {401, 403} else _STOP, val_kind="refusal")]
        if expr.type == "new_expression" and (
            _AUTH_ERR_RE.search(txt) or _status_code(txt) in {401, 403}
        ):
            return [_Path(st, ret=_CONT if mode == "val" else self._fall, val_kind="err_auth")]
        if (id_res := self._check_id(expr, st)) == _UNRES:
            return [_Path(st, ret=_UNRES)]
        if isinstance(id_res, str) and id_res.startswith("throw:"):
            return [_Path(st.clone(), thrown=id_res[6:])]
        if mode == "val" and (pv := self._prop_val(expr, st)) is not _UNSET:
            vk = "truthy" if pv else "falsy"
        else:
            vk = (
                "falsy"
                if txt in _FALSY_LITS
                else ("truthy" if expr.type == "true" else ("id" if id_res is True else ""))
            )
        return [_Path(st, ret=st.sent or (_CONT if mode == "val" else self._fall), val_kind=vk)]

    def _eval_call(self, expr: Node, st: _PathState, *, mode: str) -> list[_Path] | None:
        fn = self._txt(_f(expr, "function")).strip()
        if fn in self.ctx.framework.next_names:
            ns = st.clone()
            if (args := _f(expr, "arguments")) and (arg0 := _first(args)):
                ns.sent = _REF_AUTH if self._is_auth_err(self._txt(arg0), st) else _STOP
                return (
                    [_Path(ns)] if mode == "stmt" else [_Path(ns, ret=ns.sent, val_kind="refusal")]
                )
            ns.sent = _CONT
            return [_Path(ns, ret=_CONT)]
        if fn == "abort" or fn.endswith(".abort"):
            ao = _REF_AUTH if _status_code(self._txt(expr)) in {401, 403} else _STOP
            return (
                [_Path(st.clone(), ret=ao, val_kind="refusal")]
                if mode == "ret"
                else [_Path(st.clone(), thrown=ao)]
            )
        if (so := self._resp_send(expr, st.sent)) is not None:
            ns = st.clone()
            ns.sent = so
            return [_Path(ns)] if mode == "stmt" else [_Path(ns, ret=so, val_kind="refusal")]
        if mode != "stmt" and fn in st.var_out:
            return [
                _Path(st, ret=o, val_kind="refusal" if o != _CONT else "") for o in st.var_out[fn]
            ]
        if (hr := self._invoke_helper(expr, as_value=(mode == "val"))) is None:
            return None
        paths, rid, fall = hr
        self.reads_identity = self.reads_identity or rid
        if any(p.final(fall) == _UNRES for p in paths):
            return [_Path(st, ret=_UNRES)]
        any_ref = any(p.val_kind == "refusal" for p in paths)
        out: list[_Path] = []
        for hp in paths:
            ns = st.clone()
            if hp.state.sent is not None:
                ns.sent = hp.state.sent
            if hp.thrown:
                out.append(_Path(ns, thrown=hp.thrown))
            elif mode == "stmt":
                out.append(_Path(ns, ret=_CONT) if hp.state.sent == _CONT else _Path(ns))
            else:
                if mode == "val" and rid and not any_ref and hp.val_kind in {"", "falsy"}:
                    vk = "id"
                elif hp.val_kind:
                    vk = hp.val_kind
                elif mode == "val" and hp.ret is None and hp.state.sent is None:
                    vk = "falsy"
                else:
                    vk = "id" if (rid and not any_ref) else ""
                out.append(_Path(ns, ret=hp.final(fall), val_kind=vk))
        return out or [_Path(st.clone())]

    def _eval_assign(self, lhs: Node, val: Node | None, st: _PathState) -> list[_Path]:
        nm = self._txt(lhs).strip()
        if "." in nm and val is not None:
            obj, prop = nm.rsplit(".", 1)
            if obj in self.ctx.framework.response_objects and prop == "statusCode":
                ns = st.clone()
                if re.fullmatch(r"-?\d+", (vt := self._txt(val).strip())):
                    ns.sent = _REF_AUTH if int(vt) in {401, 403} else _STOP
                return [_Path(ns)]
        if val is None:
            ns = st.clone()
            if lhs.type != "object_pattern":
                ns.clear(nm)
                ns.falsy |= {nm}
            return [_Path(ns)]
        vps = self.eval_expr(val, st, mode="val")
        if any(p.ret == _UNRES for p in vps):
            return [_Path(st, ret=_UNRES)]
        is_fn = _unwrap(val).type in _FN_TYPES
        if is_fn and any(p.val_kind == "refusal" for p in vps) and lhs.type != "object_pattern":
            ns = st.clone()
            ns.clear(nm)
            ns.var_out[nm] = [p.ret or _CONT for p in vps]
            ns.truthy |= {nm}
            return [_Path(ns)]
        rhs_txt = self._txt(val).strip()
        out: list[_Path] = []
        for vp in vps:
            if vp.thrown:
                out.append(_Path(vp.state, thrown=vp.thrown))
                continue
            ns = vp.state.clone()
            if lhs.type == "object_pattern":
                self._bind_pattern(lhs, rhs_txt, vp.val_kind == "id", ns, st)
            else:
                ns.clear(nm)
                if (pv := self._prop_val(_unwrap(val), st)) is not _UNSET:
                    ns.props[nm] = pv
                if vp.val_kind == "refusal" and vp.ret in {_REF_AUTH, _STOP}:
                    ns.var_out[nm], ns.truthy = [vp.ret], ns.truthy | {nm}
                elif vp.val_kind == "err_auth":
                    ns.auth_errs |= {nm}
                    ns.truthy |= {nm}
                elif vp.val_kind == "falsy":
                    ns.falsy |= {nm}
                elif vp.val_kind == "truthy":
                    ns.truthy |= {nm}
                elif vp.val_kind == "id":
                    ns.id_vars |= {nm}
            out.append(_Path(ns))
        return out or [_Path(st.clone())]

    def _bind_pattern(
        self, pat: Node, rhs: str, rhs_id: bool, ns: _PathState, old: _PathState
    ) -> None:
        for c in pat.named_children:
            prop, tgt, dflt = None, None, None
            if c.type == "shorthand_property_identifier_pattern":
                prop = tgt = self._txt(c).strip()
            elif c.type == "object_assignment_pattern" and (left := _f(c, "left")):
                prop, tgt, dflt = self._txt(left).strip(), self._txt(left).strip(), _f(c, "right")
            elif c.type == "pair_pattern" and (k := _f(c, "key")) and (v := _f(c, "value")):
                prop = self._txt(k).strip().strip("\"'")
                if v.type == "object_pattern":
                    self._bind_pattern(v, f"{rhs}.{prop}" if rhs else "", rhs_id, ns, old)
                    continue
                is_ap = v.type == "assignment_pattern"
                tgt = self._txt(_f(v, "left") if is_ap else v).strip()
                dflt = _f(v, "right") if is_ap else None
            if tgt:
                ns.clear(tgt)
                if rhs_id or bool(rhs and prop and self._is_id_txt(f"{rhs}.{prop}", old)):
                    if dflt is None or self._txt(dflt).strip() in _FALSY_LITS:
                        ns.id_vars |= {tgt}
                    elif dflt.type in {"true", "string", "number"}:
                        ns.truthy |= {tgt}

    def _resp_send(self, expr: Node, prev: str | None = None) -> str | None:
        txt, fn = self._txt(expr), self._txt(_f(expr, "function"))
        if fn.split(".", 1)[0].strip() not in self.ctx.framework.response_objects:
            return None
        if re.search(r"\.(unauthorized|forbidden)\s*$", fn):
            return _REF_AUTH
        if ".redirect" in fn:
            return _REF_AUTH if _LOGIN_REDIR_RE.search(txt) else _STOP
        if any(m in fn for m in (".status", ".sendStatus", ".code")):
            c = _status_code(txt, strict_call=True)
            return (_REF_AUTH if c in {401, 403} else _STOP) if c is not None else (prev or _STOP)
        return (prev or _STOP) if any(m in fn for m in (".json", ".send", ".end")) else None

    def _invoke_helper(self, expr: Node, *, as_value: bool) -> tuple[list[_Path], bool, str] | None:
        fw, use_ctx = self.ctx.framework, self.ctx
        if as_value and not fw.fallthrough_reaches_handler:
            use_ctx = replace(self.ctx, framework=replace(fw, fallthrough_reaches_handler=True))
        fn = self._txt(_f(expr, "function")).strip()
        if fn.split(".")[-1] in fw.next_names or fn.split(".", 1)[0] in fw.response_objects:
            return None
        t = use_ctx.resolve_name(fn, self.fp)
        if t is None or t.kind != "function":
            return None
        g = GuardRef(fn, self.fp, call_text=self._txt(expr))
        if isinstance(use_ctx.reader, TypeScriptReader):
            return use_ctx.reader._analyze_ts(t, g, use_ctx, self.depth + 1)
        outs, rid = use_ctx.reader.analyze_function(t, g, use_ctx, self.depth + 1)
        fall = _CONT if use_ctx.framework.fallthrough_reaches_handler else _STOP
        paths = [
            _Path(
                _PathState(sent=None if o == _UNRES else o),
                ret=o,
                val_kind="refusal" if o in {_REF_AUTH, _STOP} else "",
            )
            for o in dict.fromkeys(outs)
        ]
        return paths, rid, fall

    def _is_id_txt(self, txt: str, st: _PathState) -> bool:
        rp = r"(?:req|request|ctx|context)"
        if _CSRF_RE.search(txt) or re.search(rf"\b{rp}\.body\b", txt):
            return False
        hdr_m = re.search(
            rf"\b{rp}\.headers(?:\?\.|\.)get\(\s*['\"`]([^'\"`]+)['\"`]\s*\)|"
            rf"\b{rp}\.headers(?:\?\.|\.)([A-Za-z0-9_-]+)(?!\s*\()|"
            rf"\b{rp}\.headers\[\s*['\"`]([^'\"`]+)['\"`]\s*\]|"
            rf"\b{rp}\.(?:header|get)\(\s*['\"`]([^'\"`]+)['\"`]\s*\)",
            txt,
        )
        direct = bool(
            re.search(rf"\b{rp}\.(?:user|auth|currentUser|account|principal)\b", txt)
            or re.search(
                rf"\b{rp}\.(?:session|state)(?:\?\.|\.)(?:user|userId|auth)\b|\b(?:res|req)\.locals\.user\b",
                txt,
            )
            or (hdr_m and _ID_HDR_RE.match(next((g for g in hdr_m.groups() if g), "")))
        )
        if direct or any(re.search(rf"\b{re.escape(i)}\b", txt) for i in st.id_vars):
            self.reads_identity = True
            return True
        return False

    def _check_id(self, expr: Node, st: _PathState) -> bool | str:
        expr = _unwrap(expr)
        if expr.type == "call_expression":
            t = self.ctx.resolve_name(self._txt(_f(expr, "function")).strip(), self.fp)
            if t and t.kind == "library" and (t.library_name or "") in CLASS_A_LIBRARIES:
                self.reads_identity = True
                return True
            args, arg_id = _f(expr, "arguments"), False
            for a in args.named_children if args else ():
                if _is_ctrl(r := self._check_id(a, st)):
                    return r
                arg_id = arg_id or (r is True)
            if (hr := self._invoke_helper(expr, as_value=True)) is not None:
                paths, rid, fall = hr
                if any(p.final(fall) == _UNRES for p in paths):
                    return _UNRES
                if any(p.thrown for p in paths):
                    self.reads_identity = self.reads_identity or rid
                    ts = {p.thrown for p in paths}
                    return (
                        f"throw:{next(iter(ts))}"
                        if all(p.thrown for p in paths) and len(ts) == 1
                        else _UNRES
                    )
                if rid:
                    self.reads_identity = True
                    return True
            if arg_id or self._is_id_txt(self._txt(expr), st):
                self.reads_identity = True
                return True
            return False
        return self._is_id_txt(self._txt(expr), st)

    def _prop_val(self, expr: Node, st: _PathState) -> Any:
        norm = self._txt(expr).strip().replace("?.", ".")
        if norm in st.props:
            return st.props[norm]
        return (
            None
            if ("." in norm and norm.split(".", 1)[0] in (st.falsy | st.known_objs))
            else _UNSET
        )

    def _eval_cond(self, cond: Node, st: _PathState) -> bool | str:
        cond = _unwrap(cond)
        if cond.type == "binary_expression":
            op, lhs, rhs = self._txt(_f(cond, "operator")), _f(cond, "left"), _f(cond, "right")
            if op in {"&&", "||"} and lhs and rhs:
                lv, short = self._eval_cond(lhs, st), op == "||"
                if lv is short or _is_ctrl(lv):
                    return lv
                rv = self._eval_cond(rhs, st)
                if rv is short or _is_ctrl(rv):
                    return rv
                full = not short
                if lv is full and rv is full:
                    return full
                return _UNRES if _UNRES in {lv, rv} else "both"
            if lhs and rhs:
                lid, rid = self._check_id(lhs, st), self._check_id(rhs, st)
                if _is_ctrl(lid) or _is_ctrl(rid):
                    return lid if _is_ctrl(lid) else rid
                lt, rt = self._txt(lhs).strip(), self._txt(rhs).strip()
                if lid is True or rid is True:
                    if op in {"==", "==="} and (_EMPTY_LITS & {lt, rt}):
                        return True
                    if op in {"!=", "!=="} and (_EMPTY_LITS & {lt, rt}):
                        return False
                    if (
                        ".length" in lt
                        and re.fullmatch(r"-?\d+", rt)
                        and (cv := _cmp_int(op, 0, int(rt))) is not None
                    ):
                        return cv
                    if (
                        ".length" in rt
                        and re.fullmatch(r"-?\d+", lt)
                        and (cv := _cmp_int(op, int(lt), 0)) is not None
                    ):
                        return cv
                    return _UNRES
                if op in {"==", "===", "!=", "!=="} and ({"true", "false"} & {lt, rt}):
                    b_lit, other = (
                        (lt == "true", rhs) if lt in {"true", "false"} else (rt == "true", lhs)
                    )
                    if (pv := self._prop_val(other, st)) is not _UNSET:
                        return (pv is b_lit) if op[0] == "=" else (pv is not b_lit)
        elif (
            cond.type == "unary_expression"
            and (arg := _f(cond, "argument"))
            and self._txt(_f(cond, "operator")) == "!"
        ):
            iv = self._eval_cond(arg, st)
            return (not iv) if isinstance(iv, bool) else iv
        txt = self._txt(cond).strip()
        if (pv := self._prop_val(cond, st)) is not _UNSET:
            return bool(pv)
        if txt in st.falsy:
            return False
        if _is_ctrl(id_res := self._check_id(cond, st)):
            return id_res
        return False if id_res is True else (True if txt in st.truthy else "both")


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
            _as.AUTH_STATUS_NOT_DETERMINED, _as.AUTH_REASON_UNRESOLVED_GUARD, sym, files_read=files
        )
    if not reads_id:
        return GuardResult(_as.AUTH_STATUS_PUBLIC, symbol=sym, ignored=True, files_read=files)
    has_c, has_r = _CONT in outs, _REF_AUTH in outs
    if not has_c and has_r:
        return GuardResult(_as.AUTH_STATUS_PROTECTED, None, sym, files_read=files)
    if all(o == _CONT for o in outs):
        return GuardResult(_as.AUTH_STATUS_OPTIONAL, None, sym, files_read=files)
    reason = (
        _as.AUTH_REASON_SETTING_DEPENDENT if (has_c and has_r) else _as.AUTH_REASON_UNRESOLVED_GUARD
    )
    return GuardResult(_as.AUTH_STATUS_NOT_DETERMINED, reason, sym, files_read=files)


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
