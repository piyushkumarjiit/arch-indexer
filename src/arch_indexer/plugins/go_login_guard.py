# SPDX-License-Identifier: FSL-1.1-ALv2
"""Replay gin login middleware for missing and invalid credentials."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

CRED = re.compile(r"auth|token|jwt|session|api[-_]?key", re.I)
NOT_CRED = re.compile(r"csrf|xsrf", re.I)
Z, E, U = "zero", "nonzero", "unknown"
ABORT_METHODS = frozenset({"Abort", "AbortWithStatus", "AbortWithStatusJSON", "AbortWithError"})
_ERR_CTORS = ("errors.New(", "fmt.Errorf(", "errors.Join(")

Env = list[dict[str, Any]]
Res = tuple[str, list[Any], Env]
FileItem = tuple[bytes, str, dict[str, str], dict[str, str], list[tuple[str, str, Node]]]


class Unproven(Exception):
    """Raised when a middleware path uses an unsupported or unsafe construct."""


def txt(n: Node | None, src: bytes) -> str:
    if not n:
        return ""
    return re.sub(r"\s+", "", src[n.start_byte : n.end_byte].decode("utf-8", "replace"))


def kids(n: Node | None) -> list[Node]:
    return [c for c in n.named_children if c.type != "comment"] if n else []


def _steps(body: Node | None) -> list[Node]:
    st = kids(body)
    return kids(st[0]) if len(st) == 1 and st[0].type == "statement_list" else st


def _resolve_type_fq(node: Node | None, src: bytes, mod: str, imports: dict[str, str]) -> str:
    t = txt(node, src).lstrip("*")
    if not t:
        return ""
    if "." in t:
        pkg, _, name = t.partition(".")
        return f"{imports[pkg]}.{name}" if pkg in imports else ""
    return f"{mod}.{t}" if mod else t


def _param_names(decl: Node, src: bytes) -> list[str]:
    out: list[str] = []
    for pd in kids(decl.child_by_field_name("parameters")):
        ids = [txt(i, src) for i in pd.named_children if i.type == "identifier"]
        out.extend(ids or [""])
    return out


class Fn:
    """Indexed Go function or method declaration with its file context."""

    def __init__(
        self, decl: Node, src: bytes, mod: str, imports: dict[str, str], raw: dict[str, str]
    ) -> None:
        self.decl, self.src, self.mod, self.imports, self.raw = decl, src, mod, imports, raw
        self.param_types: dict[str, str] = {}
        for field in ("receiver", "parameters"):
            for pd in kids(decl.child_by_field_name(field)):
                fq = _resolve_type_fq(pd.child_by_field_name("type"), src, mod, imports)
                if fq:
                    for ch in pd.named_children:
                        if ch.type == "identifier":
                            self.param_types[txt(ch, src)] = fq


def _is_explicit_err(node: Node, s: str, err_locals: set[str]) -> bool:
    if s.startswith(_ERR_CTORS):
        return True
    last = s.rpartition(".")[2]
    return (last.startswith("Err") and len(last) > 3) or (
        node.type == "identifier" and s in err_locals
    )


def _ident_names(node: Node | None, src: bytes) -> set[str]:
    out: set[str] = set()
    stack = [node]
    while stack:
        n = stack.pop()
        if n is None:
            continue
        if n.type == "identifier":
            out.add(txt(n, src))
        stack.extend(n.named_children)
    return out


def _has_errors_is_as(node: Node | None, src: bytes) -> bool:
    stack = [node]
    while stack:
        n = stack.pop()
        if n is None:
            continue
        if n.type == "call_expression" and txt(n.child_by_field_name("function"), src) in (
            "errors.Is",
            "errors.As",
        ):
            return True
        stack.extend(n.named_children)
    return False


def _cond_flags(cond_node: Node | None, src: bytes, err_locals: set[str]) -> tuple[bool, bool]:
    cond = txt(cond_node, src)
    has_is_as = _has_errors_is_as(cond_node, src)
    eq_nil = ("==nil" in cond or "nil==" in cond) and "!=nil" not in cond and not has_is_as
    reads_err = bool(_ident_names(cond_node, src) & err_locals)
    bad = (
        "!=nil" in cond
        or cond.startswith("!")
        or '==""' in cond
        or ("len(" in cond and ")==0" in cond)
        or has_is_as
        or (reads_err and not eq_nil)
    )
    return eq_nil, bad


def _cf_assign(n: Node, src: bytes, cred_vars: set[str], err_locals: set[str]) -> None:
    if n.type not in ("short_var_declaration", "assignment_statement"):
        return
    left = kids(n.child_by_field_name("left"))
    right = kids(n.child_by_field_name("right"))
    rhs_has_cred = any(bool(_ident_names(r, src) & cred_vars) for r in right)
    if len(right) == 1 and right[0].type == "call_expression" and left:
        last_nm = txt(left[-1], src)
        if len(left) >= 2 or last_nm in err_locals:
            cred_vars.discard(last_nm)
            targets = left[:-1]
        else:
            targets = left
    else:
        targets = left
    for lx in targets:
        if lx.type == "identifier" and (nm := txt(lx, src)) != "_":
            cred_vars.add(nm) if rhs_has_cred else cred_vars.discard(nm)


class World:
    """Symbolic replay state: 'none' = no credential, 'bad' = sent credential fails check."""

    def __init__(self, name: str, by_fq: dict[str, list[Fn]], max_depth: int = 2) -> None:
        self.name, self.by_fq, self.max_depth, self.asked = name, by_fq, max_depth, False

    def _resolve_fn(self, fn_txt: str, f: Fn, env: Env) -> list[Fn]:
        head, dot, rest = fn_txt.partition(".")
        if any(head in sc for sc in env):
            return []
        fq = (
            f"{f.imports[head]}.{rest}"
            if dot and head in f.imports
            else ""
            if dot
            else f"{f.mod}.{head}"
            if f.mod
            else head
        )
        return self.by_fq.get(fq, [])

    def can_fail(self, f: Fn, cred_params: set[str]) -> bool:
        res = f.decl.child_by_field_name("result")
        last = kids(res)[-1] if res is not None and res.type == "parameter_list" else res
        if last is None or not txt(last, f.src).endswith("error") or not cred_params:
            return False
        body = f.decl.child_by_field_name("body")
        named_ret = (
            res is not None
            and res.type == "parameter_list"
            and any(
                any(c.type == "identifier" for c in pd.named_children)
                and pd.child_by_field_name("type") is not None
                for pd in kids(res)
            )
        )
        err_locals: set[str] = set()
        single_call_vars: set[str] = set()
        returned_last: set[str] = set()
        nil_checked: set[str] = set()
        stack = [body]
        while stack:
            n = stack.pop()
            if n is None:
                continue
            if n.type in (
                "defer_statement",
                "expression_switch_statement",
                "type_switch_statement",
            ):
                return False
            if n.type == "func_literal" and named_ret:
                return False
            if n.type == "return_statement":
                vals = [v for x in n.named_children for v in kids(x)]
                if vals and vals[-1].type == "identifier":
                    returned_last.add(txt(vals[-1], f.src))
            elif n.type == "if_statement":
                cn = n.child_by_field_name("condition")
                cs = txt(cn, f.src)
                if "==nil" in cs or "nil==" in cs or "!=nil" in cs or _has_errors_is_as(cn, f.src):
                    nil_checked |= _ident_names(cn, f.src)
            elif n.type in ("short_var_declaration", "assignment_statement"):
                left = kids(n.child_by_field_name("left"))
                right = kids(n.child_by_field_name("right"))
                if len(right) == 1 and right[0].type == "call_expression" and left:
                    if (nm := txt(left[-1], f.src)) != "_":
                        if len(left) >= 2:
                            if txt(right[0].child_by_field_name("function"), f.src) != "strings.CutPrefix":
                                err_locals.add(nm)
                        else:
                            single_call_vars.add(nm)
                elif any(txt(r, f.src) == "nil" for r in right):
                    for lx in left:
                        nm = txt(lx, f.src)
                        err_locals.discard(nm)
                        single_call_vars.discard(nm)
            stack.extend(n.named_children)
        err_locals |= single_call_vars & (returned_last | nil_checked)
        ok, fails = self._cf_block(body, f, False, False, False, err_locals, set(cred_params))
        return ok and fails

    def _cf_if(
        self,
        s: Node,
        f: Fn,
        failed: bool,
        cond_ok: bool,
        fall_ok: bool,
        err_locals: set[str],
        cred_vars: set[str],
    ) -> tuple[bool, bool, bool, bool]:
        cv = set(cred_vars)
        if (init := s.child_by_field_name("initializer")) is not None:
            _cf_assign(init, f.src, cv, err_locals)
        cond_node = s.child_by_field_name("condition")
        eq_nil, bad = _cond_flags(cond_node, f.src, err_locals)
        has_cred = bool(_ident_names(cond_node, f.src) & cv)
        cons, alt = s.child_by_field_name("consequence"), s.child_by_field_name("alternative")
        ok1, f1 = self._cf_block(cons, f, failed or bad, cond_ok or has_cred, False, err_locals, set(cv))
        if not ok1:
            return False, False, False, False
        f2 = False
        if alt is not None:
            if alt.type == "if_statement":
                ok2, f2, _, _ = self._cf_if(
                    alt, f, failed or eq_nil, cond_ok or has_cred, False, err_locals, set(cv)
                )
            else:
                ok2, f2 = self._cf_block(
                    alt, f, failed or eq_nil, cond_ok or has_cred, False, err_locals, set(cv)
                )
            if not ok2:
                return False, False, False, False
        cst = _steps(cons)
        ends_ret = bool(cst) and cst[-1].type == "return_statement"
        return True, f1 or f2, eq_nil or (bad and not ends_ret), has_cred and ends_ret

    def _cf_block(
        self,
        block: Node | None,
        f: Fn,
        failed: bool,
        cond_ok: bool,
        fall_ok: bool,
        err_locals: set[str],
        cred_vars: set[str],
    ) -> tuple[bool, bool]:
        fails = False
        for s in _steps(block):
            if s.type == "return_statement":
                vals = [v for x in s.named_children for v in kids(x)]
                if not vals:
                    return False, False
                lv = vals[-1]
                ls = txt(lv, f.src)
                if ls == "nil":
                    if failed:
                        return False, False
                elif _is_explicit_err(lv, ls, err_locals):
                    if cond_ok or (fall_ok and not (lv.type == "identifier" and ls in err_locals)):
                        fails = True
            elif s.type == "if_statement":
                ok, f1, fall_bad, fall_cred = self._cf_if(
                    s, f, failed, cond_ok, fall_ok, err_locals, cred_vars
                )
                if not ok:
                    return False, False
                fails = fails or f1
                if fall_bad:
                    failed = True
                if fall_cred:
                    fall_ok = True
            else:
                _cf_assign(s, f.src, cred_vars, err_locals)
        return True, fails

    def verifies(self, call: Node, f: Fn, env: Env, cred_args: list[bool]) -> bool:
        fn = txt(call.child_by_field_name("function"), f.src)
        head, dot, last = fn.rpartition(".")
        if not dot:
            if any(last in sc for sc in env):
                return False
            decls = self.by_fq.get(f"{f.mod}.{last}" if f.mod else last, [])
        elif any(head in sc for sc in env):
            return False
        elif head in f.param_types:
            decls = self.by_fq.get(f"{f.param_types[head]}.{last}", [])
        elif head in f.imports:
            decls = self.by_fq.get(f"{f.imports[head]}.{last}", [])
        else:
            return False
        if len(decls) != 1:
            return False
        ps = _param_names(decls[0].decl, decls[0].src)
        if len(ps) != len(cred_args):
            return False
        cred_params = {p for p, cr in zip(ps, cred_args, strict=True) if cr and p and p != "_"}
        return self.can_fail(decls[0], cred_params)

    def _check_callee(
        self, fn_txt: str, f: Fn, args: list[Node], c: str, seen: set[tuple[str, str]], depth: int
    ) -> None:
        ds = self._resolve_fn(fn_txt, f, [])
        if len(ds) != 1:
            raise Unproven("request handed on: " + fn_txt)
        g = ds[0]
        ps = _param_names(g.decl, g.src)
        if len(ps) != len(args):
            raise Unproven("params")
        c_param = next((p for p, a in zip(ps, args, strict=True) if txt(a, f.src) == c), "")
        if (f"{g.mod}.{fn_txt}", c_param) in seen:
            return
        seen.add((f"{g.mod}.{fn_txt}", c_param))
        stack = [g.decl.child_by_field_name("body")]
        while stack:
            n = stack.pop()
            if n is None:
                continue
            if n.type == "func_literal":
                raise Unproven("closure in callee")
            if (
                n.type == "selector_expression"
                and txt(n.child_by_field_name("field"), g.src) == "Next"
            ):
                raise Unproven("Next in callee")
            if n.type == "call_expression":
                cargs = kids(n.child_by_field_name("arguments"))
                if c_param and any(txt(a, g.src) == c_param for a in cargs):
                    if depth >= 4:
                        raise Unproven("callee depth")
                    cfn = txt(n.child_by_field_name("function"), g.src)
                    self._check_callee(cfn, g, cargs, c_param, seen, depth + 1)
            stack.extend(n.named_children)

    def check(self, node: Node, f: Fn, c: str) -> None:
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == "func_literal":
                raise Unproven("closure")
            if (
                n.type == "selector_expression"
                and txt(n.child_by_field_name("field"), f.src) == "Next"
            ):
                raise Unproven("Next")
            if n.type == "call_expression":
                args = kids(n.child_by_field_name("arguments"))
                if any(txt(a, f.src) == c for a in args):
                    self._check_callee(
                        txt(n.child_by_field_name("function"), f.src), f, args, c, set(), 0
                    )
            if (
                n.type == "identifier"
                and txt(n, f.src) == c
                and (
                    n.parent is None
                    or n.parent.type not in ("selector_expression", "argument_list")
                )
            ):
                raise Unproven("request escapes")
            stack.extend(n.named_children)

    def source(self, name: str) -> tuple[str, bool]:
        ok = bool(CRED.search(name) and not NOT_CRED.search(name))
        return ((Z if self.name == "none" else U), True) if ok else (U, False)

    def ev(self, n: Node, env: Env, f: Fn, c: str, want: int = 1) -> Any:
        v = self._ev(n, env, f, c, want)
        if want == 1:
            return v[0] if isinstance(v, list) else v
        return v if isinstance(v, list) and len(v) == want else [(U, False)] * want

    def _ev(self, n: Node, env: Env, f: Fn, c: str, want: int) -> Any:
        t, s = n.type, txt(n, f.src)
        if t == "parenthesized_expression":
            return self.ev(kids(n)[0], env, f, c)
        if t in ("interpreted_string_literal", "raw_string_literal"):
            return (Z if len(s) == 2 else E, False)
        if t == "int_literal":
            try:
                return (Z if int(s.replace("_", ""), 0) == 0 else E, False)
            except ValueError:
                return (U, False)
        if t in ("nil", "false") or s in ("nil", "false"):
            return (Z, False)
        if t == "true" or s == "true":
            return (E, False)
        if t == "identifier":
            return next((sc[s] for sc in reversed(env) if s in sc), (U, False))
        if t == "unary_expression":
            op = n.child_by_field_name("operand")
            k, cr = self.ev(op, env, f, c) if op is not None else (U, False)
            if s.startswith("!"):
                return ({Z: E, E: Z, U: U}[k], cr)
            if s.startswith("&"):
                while op is not None and op.type == "parenthesized_expression":
                    op = kids(op)[0] if kids(op) else None
                if op is not None:
                    for sc in env:
                        sc.pop(txt(op, f.src), None)
            return (U, cr)
        if t == "binary_expression":
            op_s = txt(n.child_by_field_name("operator"), f.src)
            a = self.ev(n.child_by_field_name("left"), env, f, c)  # type: ignore[arg-type]
            b = self.ev(n.child_by_field_name("right"), env, f, c)  # type: ignore[arg-type]
            cr = a[1] or b[1]
            if op_s in ("==", "!="):
                if {a[0], b[0]} not in ({Z}, {Z, E}):
                    return (U, cr)
                r = E if {a[0], b[0]} == {Z} else Z
                return (r if op_s == "==" else (Z if r == E else E), cr)
            if op_s == "||":
                return (E if E in (a[0], b[0]) else Z if a[0] == b[0] == Z else U, cr)
            if op_s == "&&":
                return (Z if Z in (a[0], b[0]) else E if a[0] == b[0] == E else U, cr)
            return (U, cr)
        if t in ("selector_expression", "index_expression"):
            base = n.child_by_field_name("operand")
            return (U, self.ev(base, env, f, c)[1] if base is not None else False)
        return self.call(n, env, f, c, want) if t == "call_expression" else (U, False)

    def call(self, n: Node, env: Env, f: Fn, c: str, want: int) -> Any:
        fn = txt(n.child_by_field_name("function"), f.src)
        args = kids(n.child_by_field_name("arguments"))
        lit = (
            txt(args[0], f.src).strip('"`')
            if args and args[0].type.endswith("string_literal")
            else ""
        )
        if fn in (f"{c}.GetHeader", f"{c}.Request.Header.Get", f"{c}.Query"):
            return self.source(lit)
        if fn == f"{c}.Cookie":
            v = self.source(lit)
            return [v, (E if v[0] == Z else U, v[1])]
        if fn == f"{c}.IsAborted":
            return (Z, False)
        vals = [self.ev(a, env, f, c) for a in args]
        cr = any(v[1] for v in vals)
        head, _, last = fn.rpartition(".")
        if (
            last == "CutPrefix"
            and f.raw.get(head) == "strings"
            and not any(head in sc for sc in env)
            and len(vals) >= 2
        ):
            return [(Z, cr), (Z, cr)] if vals[0][0] == Z and vals[1][0] == E else [(U, cr), (U, cr)]
        if cr and self.name == "bad" and self.verifies(n, f, env, [v[1] for v in vals]):
            return [(U, True)] * (want - 1) + [(E, True)]
        return (U, cr) if want == 1 else [(U, cr)] * want

    def enter(
        self, call: Node, env: Env, f: Fn, c: str, depth: int
    ) -> tuple[Fn, list[Node]] | None:
        if call.type != "call_expression" or depth >= self.max_depth:
            return None
        args = kids(call.child_by_field_name("arguments"))
        if not any(txt(a, f.src) == c for a in args):
            return None
        ds = self._resolve_fn(txt(call.child_by_field_name("function"), f.src), f, env)
        cred_args = [self.ev(a, env, f, c)[1] for a in args]
        if len(ds) != 1 or (
            any(cred_args) and self.verifies(call, f, env, cred_args)
        ):
            return None
        return ds[0], args

    def rhs(
        self, vals: list[Node], want: int, env: Env, f: Fn, c: str, depth: int
    ) -> list[tuple[list[Any], Env]]:
        for v in vals:
            self.check(v, f, c)
        if len(vals) == 1 and (hit := self.enter(vals[0], env, f, c, depth)):
            g, args = hit
            ps = _param_names(g.decl, g.src)
            if len(ps) != len(args):
                raise Unproven("params")
            scope, c2 = {}, ""
            for p, a in zip(ps, args, strict=True):
                if txt(a, f.src) == c:
                    c2 = p
                scope[p] = self.ev(a, env, f, c)
            out = []
            for st, val, _ in self.block(
                g.decl.child_by_field_name("body"), [scope], g, c2, depth + 1
            ):
                if st == "ret" and len(val) == want:
                    out.append((val, env))
                elif st != "refused":
                    raise Unproven("helper end")
            return out
        if len(vals) == want:
            return [([self.ev(v, env, f, c) for v in vals], env)]
        if len(vals) == 1:
            return [(self.ev(vals[0], env, f, c, want), env)]
        raise Unproven("arity")

    def simple(self, n: Node, env: Env, f: Fn, c: str, depth: int) -> list[Env]:
        t = n.type
        if t in ("short_var_declaration", "assignment_statement"):
            left, right = kids(n.child_by_field_name("left")), kids(n.child_by_field_name("right"))
            for x in left:
                self.check(x, f, c)
            op = n.child_by_field_name("operator")
            if t == "assignment_statement" and op is not None and txt(op, f.src) != "=":
                raise Unproven("compound assign")
            res = []
            for vals, e in self.rhs(right, len(left), env, f, c, depth):
                e = [dict(s) for s in e]
                for x, v in zip(left, vals, strict=True):
                    name = txt(x, f.src)
                    if x.type != "identifier" or name == "_":
                        continue
                    if name == c:
                        raise Unproven("request replaced")
                    if t == "short_var_declaration":
                        e[-1][name] = v
                    else:
                        for sc in reversed(e):
                            if name in sc:
                                sc[name] = v
                                break
                res.append(e)
            return res
        if t == "expression_statement":
            call = kids(n)[0]
            self.check(call, f, c)
            self.ev(call, env, f, c)
            return [env]
        raise Unproven(t)

    def block(self, body: Node | None, env: Env, f: Fn, c: str, depth: int) -> list[Res]:
        live: list[Env] = [env + [{}]]
        out: list[Res] = []
        steps = _steps(body)
        for i, s in enumerate(steps):
            nxt: list[Env] = []
            for e in live:
                if s.type == "return_statement":
                    vals = [v for x in s.named_children for v in kids(x)]
                    if len(vals) == 1 and vals[0].type == "call_expression":
                        raise Unproven("return call")
                    for v in vals:
                        self.check(v, f, c)
                    out.append(("ret", [self.ev(v, e, f, c) for v in vals], e))
                elif s.type == "if_statement":
                    for st, val, e2 in self.branch(s, e, f, c, depth):
                        nxt.append(e2) if st == "fall" else out.append((st, val, e2))
                elif s.type == "expression_statement" and _is_abort_stmt(s, f.src, c):
                    if i + 1 >= len(steps) or steps[i + 1].type != "return_statement":
                        raise Unproven("abort without return")
                    out.append(("refused", [], e))
                else:
                    nxt += self.simple(s, [dict(x) for x in e], f, c, depth)
            live = nxt
            if len(live) + len(out) > 64:
                raise Unproven("too many paths")
            if not live:
                break
        return out + [("fall", [], e[:-1]) for e in live]

    def branch(self, s: Node, env: Env, f: Fn, c: str, depth: int) -> list[Res]:
        init = s.child_by_field_name("initializer")
        envs: list[Env] = [[dict(x) for x in env] + [{}]]
        out: list[Res] = []
        if init is not None:
            envs = self.simple(init, envs[0], f, c, depth)
        cond, alt = s.child_by_field_name("condition"), s.child_by_field_name("alternative")
        if cond is None:
            raise Unproven("missing condition")
        for e in envs:
            self.check(cond, f, c)
            k, cr = self.ev(cond, e, f, c)
            self.asked = self.asked or cr
            if k != Z:
                out += self.block(
                    s.child_by_field_name("consequence"), [dict(x) for x in e], f, c, depth
                )
            if k != E:
                e2 = [dict(x) for x in e]
                if alt is None:
                    out.append(("fall", [], e2))
                elif alt.type == "if_statement":
                    out += self.branch(alt, e2, f, c, depth)
                else:
                    out += self.block(alt, e2, f, c, depth)
        return [(st, v, e[: len(env)]) for st, v, e in out]


def _is_abort_stmt(s: Node, src: bytes, c: str) -> bool:
    ks = kids(s)
    if not ks or ks[0].type != "call_expression":
        return False
    fn = txt(ks[0].child_by_field_name("function"), src)
    return fn.startswith(f"{c}.") and fn[len(c) + 1 :] in ABORT_METHODS


def single_return(fn: Node) -> Node | None:
    steps = _steps(fn.child_by_field_name("body"))
    if [s.type for s in steps] != ["return_statement"]:
        return None
    vals = [v for x in steps[0].named_children for v in kids(x)]
    return vals[0] if len(vals) == 1 else None


def gin_body(f: Fn) -> tuple[Node, str] | None:
    if f.raw.get("gin") != "github.com/gin-gonic/gin":
        return None
    node = f.decl
    if txt(node.child_by_field_name("result"), f.src) == "gin.HandlerFunc":
        node = single_return(node)  # type: ignore[assignment]
        if node is None or node.type != "func_literal":
            return None
    elif node.child_by_field_name("result") is not None:
        return None
    ps = kids(node.child_by_field_name("parameters"))
    if len(ps) != 1 or txt(ps[0].child_by_field_name("type"), f.src) != "*gin.Context":
        return None
    ids = [txt(i, f.src) for i in ps[0].named_children if i.type == "identifier"]
    return (node, ids[0]) if len(ids) == 1 else None


def refuses(f: Fn, by_fq: dict[str, list[Fn]], max_depth: int = 2) -> bool:
    got = gin_body(f)
    if got is None:
        return False
    node, c = got
    for name in ("none", "bad"):
        w = World(name, by_fq, max_depth)
        try:
            for st, _, _ in w.block(node.child_by_field_name("body"), [{}], f, c, 0):
                if st != "refused":
                    return False
        except Unproven:
            return False
        if not w.asked:
            return False
    return True


def find_gin_guards(files: list[FileItem], max_depth: int = 2) -> tuple[set[str], set[str]]:
    """Return (proven_fqs, forwarding_factory_fqs) for gin middlewares."""
    by_fq: dict[str, list[Fn]] = {}
    for src, mod, imports, raw, decls in files:
        for fq, _name, d in decls:
            by_fq.setdefault(fq, []).append(Fn(d, src, mod, imports, raw))
    ok = {
        fq
        for fq, fs in by_fq.items()
        if len(fs) == 1 and gin_body(fs[0]) and refuses(fs[0], by_fq, max_depth)
    }
    fwd: set[str] = set()
    for fq, fs in by_fq.items():
        f = fs[0]
        if (
            len(fs) == 1
            and fq not in ok
            and txt(f.decl.child_by_field_name("result"), f.src) == "gin.HandlerFunc"
        ):
            v = single_return(f.decl)
            if v is not None and v.type == "call_expression":
                head, _, rest = txt(v.child_by_field_name("function"), f.src).partition(".")
                t = (
                    f"{f.imports[head]}.{rest}"
                    if rest and head in f.imports
                    else ""
                    if rest
                    else f"{f.mod}.{head}"
                )
                if t in ok:
                    fwd.add(fq)
    return ok, fwd
