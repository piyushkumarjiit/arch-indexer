# SPDX-License-Identifier: FSL-1.1-ALv2
"""Prove that gin login middleware refuses both a missing and a wrong login.

A wrong login counts as refused only when every path, replayed with golang-jwt ``Parse`` or
``ParseWithClaims`` failing on the login itself, ends in an abort. Any other outside call may
answer anything, so a check of the login's form (empty, length, prefix) proves nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import cached_property

from tree_sitter import Node

CRED = re.compile(r"auth|token|jwt|session|api[-_]?key", re.I)
NOT_CRED = re.compile(r"csrf|xsrf", re.I)
# The closed list of outside verifiers, with the exact argument count: an option may weaken them.
VERIFIER = re.compile(r"github\.com/golang-jwt/jwt(?:/v\d+)?\.(Parse|ParseWithClaims)")
VERIFIER_ARGS = {"Parse": 2, "ParseWithClaims": 3}
# A key anybody can sign with.
OPEN_KEY = re.compile(r'UnsafeAllowNone|""|``|\{\}|\bnil\b')

ABORTS = frozenset({"Abort", "AbortWithStatus", "AbortWithStatusJSON", "AbortWithError"})
# What may be done with the request without running the handler or changing the login.
_CTX_OK = (
    "JSON String HTML Header Status Redirect Set SetCookie Get GetBool GetString GetHeader Query "
    "Cookie ClientIP Param Params FullPath IsAborted Error Value"
)
CTX_OK = ABORTS | frozenset(_CTX_OK.split())
REQUEST_OK = frozenset(
    {"URL", "Method", "Host", "RemoteAddr", "RequestURI", "UserAgent", "Context"}
)

# A value is (what it is, where it comes from).
Z, E, U = "zero", "nonzero", "unknown"
CLEAN, DERIVED, LOGIN = 0, 1, 2  # not from the request, computed from it, the login itself
Val = tuple[str, int]
Env = list[dict[str, Val]]
Res = tuple[str, list[Val], Env]
FileItem = tuple[bytes, str, dict[str, str], dict[str, str], list[tuple[str, str, Node]]]


class Unproven(Exception):
    """Raised when a middleware path uses an unsupported or unsafe construct."""


def txt(n: Node | None, src: bytes) -> str:
    if n is None:
        return ""
    return re.sub(r"\s+", "", src[n.start_byte : n.end_byte].decode("utf-8", "replace"))


def kids(n: Node | None) -> list[Node]:
    return [c for c in n.named_children if c.type != "comment"] if n is not None else []


def walk(n: Node | None) -> Iterator[Node]:
    stack = [n] if n is not None else []
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(cur.named_children)


def _steps(body: Node | None) -> list[Node]:
    st = kids(body)
    return kids(st[0]) if len(st) == 1 and st[0].type == "statement_list" else st


def _returned(s: Node) -> list[Node]:
    return [v for x in kids(s) for v in kids(x)]


def _args(call: Node) -> list[Node]:
    return kids(call.child_by_field_name("arguments"))


def _names(decl: Node | None, src: bytes) -> list[str]:
    """Names of a parameter list, with '' for an unnamed parameter."""
    out: list[str] = []
    for pd in kids(decl):
        out.extend([txt(i, src) for i in pd.named_children if i.type == "identifier"] or [""])
    return out


def _declared(root: Node | None, src: bytes) -> set[str]:
    """Every name declared anywhere below *root*."""
    out: set[str] = set()
    for n in walk(root):
        if n.type in ("short_var_declaration", "range_clause", "receive_statement"):
            out |= {txt(i, src) for i in kids(n.child_by_field_name("left"))}
        elif n.type in ("var_spec", "const_spec", "type_spec", "type_alias"):
            out |= {txt(i, src) for i in n.children_by_field_name("name")}
        elif n.type == "type_switch_statement":
            out |= {txt(i, src) for i in kids(n.child_by_field_name("alias"))}
        elif n.type == "func_literal":
            out |= set(_names(n.child_by_field_name("parameters"), src))
            out |= set(_names(n.child_by_field_name("result"), src))
    return out


class Fn:
    """Indexed Go function or method declaration with its file context."""

    def __init__(
        self,
        fq: str,
        decl: Node,
        src: bytes,
        mod: str,
        imports: dict[str, str],
        raw: dict[str, str],
    ) -> None:
        self.fq, self.decl, self.src, self.mod = fq, decl, src, mod
        self.imports, self.raw = imports, raw
        self.body = decl.child_by_field_name("body")
        self.params = _names(decl.child_by_field_name("parameters"), src)
        self.receiver = "".join(_names(decl.child_by_field_name("receiver"), src))
        result = decl.child_by_field_name("result")
        listed = result is not None and result.type == "parameter_list"
        self.named = _names(result, src) if listed else []
        self.results = len(self.named) if listed else int(result is not None)
        self.types = {
            name: self.type_fq(pd.child_by_field_name("type"))
            for field in ("receiver", "parameters")
            for pd in kids(decl.child_by_field_name(field))
            for name in (txt(i, src) for i in pd.named_children if i.type == "identifier")
        }

    @cached_property
    def locals(self) -> set[str]:
        return _declared(self.body, self.src) | set(self.named)

    def type_fq(self, node: Node | None) -> str:
        head, dot, name = txt(node, self.src).lstrip("*").partition(".")
        if dot:
            return f"{self.imports[head]}.{name}" if head in self.imports else ""
        return ".".join(p for p in (self.mod, head) if p) if head else ""

    def outside(self, fn: Node | None) -> str:
        """``import/path.Name`` of a call into an imported package, else ''."""
        head, _, name = txt(fn, self.src).partition(".")
        if head not in self.raw or head in self.locals or head in self.types:
            return ""
        return f"{self.raw[head]}.{name}"


class Program:
    """Project functions by full name, and the project type of each package variable."""

    def __init__(self, files: list[FileItem]) -> None:
        self.fns: dict[str, list[Fn]] = {}
        self.vars: dict[str, str] = {}
        firsts: list[Fn] = []
        for src, mod, imports, raw, decls in files:
            fns = [Fn(fq, d, src, mod, imports, raw) for fq, _name, d in decls]
            firsts += fns[:1]
            for f in fns:
                self.fns.setdefault(f.fq, []).append(f)
        for f in firsts:
            for top in kids(f.decl.parent):
                if top.type == "var_declaration":
                    for x in kids(top):
                        for spec in kids(x) if x.type == "var_spec_list" else [x]:
                            self._add_var(spec, f)

    def _add_var(self, spec: Node, f: Fn) -> None:
        names, vals = spec.children_by_field_name("name"), kids(spec.child_by_field_name("value"))
        fq = f.type_fq(spec.child_by_field_name("type"))
        if not fq and len(names) == len(vals) == 1 and vals[0].type == "call_expression":
            g = self.callee(vals[0].child_by_field_name("function"), f, own_scope=False)
            if g is not None and g.results == 1:
                fq = g.type_fq(g.decl.child_by_field_name("result"))
        for n in names:
            name = ".".join(p for p in (f.mod, txt(n, f.src)) if p)
            self.vars[name] = fq if self.vars.get(name, fq) == fq else ""

    def callee(self, fn: Node | None, f: Fn, own_scope: bool = True) -> Fn | None:
        """The one project function a call surely runs, or None."""
        head, *rest = txt(fn, f.src).split(".")
        if own_scope and head in f.locals:
            return None
        if own_scope and head in f.types:
            owner = f.types[head] if len(rest) == 1 else ""
        elif not rest:
            owner, rest = f.mod, [head]
        elif head in f.raw or head in f.imports:
            owner = f.imports.get(head, "")
            if owner and len(rest) == 2:
                owner = self.vars.get(f"{owner}.{rest.pop(0)}", "")
        else:
            owner = self.vars.get(".".join(p for p in (f.mod, head) if p), "")
        if len(rest) != 1 or not (owner or owner == f.mod == "" and rest == [head]):
            return None
        found = self.fns.get(".".join(p for p in (owner, rest[0]) if p), [])
        return found[0] if len(found) == 1 else None


def _value(name: str, env: Env) -> Val:
    return next((sc[name] for sc in reversed(env) if name in sc), (U, CLEAN))


class Replay:
    """Run a middleware for a caller whose login is missing, or sent but wrong."""

    def __init__(self, missing: bool, prog: Program, max_depth: int) -> None:
        self.missing, self.prog, self.max_depth = missing, prog, max_depth
        self.verified = False

    # --- what may happen to the request and to local variables ---

    def scan(self, root: Node, f: Fn, names: set[str], seen: set[tuple[str, str]]) -> None:
        """Refuse any use of the request that may run the handler or change the login."""
        for n in walk(root):
            if n.type != "identifier" or txt(n, f.src) not in names:
                continue
            p = n.parent
            up = p.parent if p is not None else None
            if p is None or up is None:
                raise Unproven("request escapes")
            if p.type == "selector_expression":
                self._scan_use(p, up, f)
            elif p.type == "argument_list":
                g = self.prog.callee(up.child_by_field_name("function"), f)
                args = _args(up)
                if g is None or len(args) != len(g.params) or g.body is None:
                    raise Unproven("request handed on: " + txt(up, f.src)[:60])
                key = (g.fq, g.params[args.index(n)])
                if key[1] and key not in seen:
                    seen.add(key)
                    self.scan(g.body, g, {key[1]}, seen)
            elif p.type == "type_assertion_expression" and up.parent is not None:
                left = kids(up.parent.child_by_field_name("left"))
                if up.parent.type != "short_var_declaration" or len(kids(up)) != 1:
                    raise Unproven("request escapes")
                if (alias := txt(left[0], f.src)) not in names:
                    return self.scan(root, f, names | {alias}, seen)
            elif p.type != "expression_list" or p != up.child_by_field_name("left"):
                raise Unproven("request escapes")
        return None

    @staticmethod
    def _scan_use(p: Node, up: Node, f: Fn) -> None:
        field = txt(p.child_by_field_name("field"), f.src)
        if field == "Request":
            sub = txt(up.child_by_field_name("field"), f.src)
            ok = sub in REQUEST_OK or (
                sub == "Header"
                and up.parent is not None
                and txt(up.parent.child_by_field_name("field"), f.src) == "Get"
            )
        else:
            ok = field in CTX_OK
        target = p
        while target.parent is not None and target.parent.type == "selector_expression":
            target = target.parent
        q = target.parent
        url = txt(target, f.src).endswith(".Request.URL")  # a pointer: a copy can change the query
        written = q is not None and (
            q.type in ("inc_statement", "dec_statement", "unary_expression")
            or (url and q.type in ("expression_list", "argument_list"))
            or q.type == "expression_list"
            and q.parent is not None
            and q.parent.child_by_field_name("left") == q
        )
        if not ok or written:
            raise Unproven("request use: " + txt(target, f.src))

    def check(self, node: Node, f: Fn, c: str, env: Env) -> None:
        for n in walk(node):
            if n.type == "func_literal":
                call = n.parent.parent if n.parent is not None else None
                if (
                    call is None
                    or call.type != "call_expression"
                    or not VERIFIER.fullmatch(f.outside(call.child_by_field_name("function")))
                    or not self.safe_key(n, f, env)
                ):
                    raise Unproven("closure")
            elif n.type == "unary_expression" and txt(n, f.src).startswith("&"):
                op = n.child_by_field_name("operand")
                if op is None or op.type != "composite_literal":
                    raise Unproven("address taken")
        if c:
            self.scan(node, f, {c}, set())

    def safe_key(self, lit: Node, f: Fn, env: Env) -> bool:
        """True when a key function gives only keys that the caller cannot choose."""
        own, keys = _declared(lit, f.src), 0
        for n in walk(lit.child_by_field_name("body")):
            if n.type == "func_literal" or (
                n.type.endswith("_statement") and n.type not in ("if_statement", "return_statement")
            ):
                return False
            if n.type != "return_statement":
                continue
            vals = _returned(n)
            if len(vals) != 2:
                return False
            if txt(vals[0], f.src) == "nil":
                continue
            used = {txt(i, f.src) for i in walk(vals[0]) if i.type == "identifier"}
            if (
                used & own
                or OPEN_KEY.search(txt(vals[0], f.src))
                or any(_value(name, env)[1] != CLEAN for name in used)
            ):
                return False
            keys += 1
        return keys > 0

    # --- values ---

    def ev(self, n: Node | None, env: Env, f: Fn, c: str) -> Val:
        if n is None:
            return (U, DERIVED)
        t, s = n.type, txt(n, f.src)
        if t == "call_expression":
            return self.call(n, env, f, c, 1)[0]
        if t == "parenthesized_expression":
            return self.ev(kids(n)[0], env, f, c)
        if t in ("interpreted_string_literal", "raw_string_literal"):
            return (Z if len(s) == 2 else E, CLEAN)
        if t == "int_literal":
            return (Z if s == "0" else E if re.fullmatch(r"[1-9]\d*", s) else U, CLEAN)
        if t in ("nil", "false", "true"):
            return (E if t == "true" else Z, CLEAN)
        if t == "identifier":
            return _value(s, env)
        inner = [self.ev(x, env, f, c) for x in kids(n)]
        origin = min(max((v[1] for v in inner), default=CLEAN), DERIVED)
        if t == "unary_expression" and s.startswith("!"):
            return ({Z: E, E: Z, U: U}[inner[0][0]], origin)
        kind = U
        if t == "binary_expression":
            op = txt(n.child_by_field_name("operator"), f.src)
            a, b = inner[0][0], inner[1][0]
            if op in ("==", "!=") and U not in (a, b) and Z in (a, b):
                kind = E if (a == b) == (op == "==") else Z
            elif op == "||":
                kind = E if E in (a, b) else Z if a == b == Z else U
            elif op == "&&":
                kind = Z if Z in (a, b) else E if a == b == E else U
        return (kind, origin)

    def call(self, n: Node, env: Env, f: Fn, c: str, want: int) -> list[Val]:
        fn, args = n.child_by_field_name("function"), _args(n)
        name = txt(fn, f.src)
        if c and name in (f"{c}.GetHeader", f"{c}.Request.Header.Get", f"{c}.Query", f"{c}.Cookie"):
            key = txt(args[0], f.src) if args and args[0].type.endswith("string_literal") else ""
            if not CRED.search(key) or NOT_CRED.search(key):
                return [(U, DERIVED)] * want
            login = (Z if self.missing else U, LOGIN)
            return [login, (E if self.missing else U, DERIVED)][:want]
        vals = [self.ev(a, env, f, c) for a in args if a.type != "func_literal"]
        outside = f.outside(fn)
        if outside in ("errors.New", "fmt.Errorf"):
            return [(E, CLEAN)]
        if vals and vals[0][1] == LOGIN:
            rest = [v[0] for v in vals[1:]]
            if (
                outside == "strings.TrimSpace"
                or outside in ("strings.TrimPrefix", "strings.CutPrefix")
                and rest == [E]
                or outside == "strings.ReplaceAll"
                and rest == [E, Z]
            ):
                return [vals[0], (vals[0][0], DERIVED)][:want]
            m = VERIFIER.fullmatch(outside)
            if (
                m is not None
                and len(args) == VERIFIER_ARGS[m[1]]
                and args[-1].type == "func_literal"
                and want == 2
            ):
                self.verified = True
                return [(U, DERIVED), (E, DERIVED)]
        if fn is not None and fn.type == "selector_expression":
            vals.append(self.ev(fn.child_by_field_name("operand"), env, f, c))
        origin = min(max((v[1] for v in vals), default=CLEAN), DERIVED)
        return [(U, origin)] * want

    def rhs(
        self, vals: list[Node], want: int, env: Env, f: Fn, c: str, depth: int
    ) -> list[list[Val]]:
        """Every list of values the right side may have; project helpers are entered."""
        for v in vals:
            self.check(v, f, c, env)
        if len(vals) == want and (want != 1 or vals[0].type != "call_expression"):
            return [[self.ev(v, env, f, c) for v in vals]]
        if len(vals) != 1 or vals[0].type != "call_expression":
            raise Unproven("arity")
        fn, args = vals[0].child_by_field_name("function"), _args(vals[0])
        given = [self.ev(a, env, f, c) for a in args if a.type != "func_literal"]
        g = self.prog.callee(fn, f)
        c2 = next((i for i, a in enumerate(args) if c and txt(a, f.src) == c), None)
        if (
            g is None
            or depth >= self.max_depth
            or (c2 is None and LOGIN not in [v[1] for v in given])
        ):
            return [self.call(vals[0], env, f, c, want)]
        if not len(given) == len(args) == len(g.params) or g.results != want:
            raise Unproven("params")
        scope = dict(zip(g.params, given, strict=True))
        if g.receiver:
            scope[g.receiver] = _value(txt(fn, f.src).partition(".")[0], env)
        out = []
        name = g.params[c2] if c2 is not None else ""
        for st, got, _ in self.block(g.body, [scope], g, name, depth + 1):
            if st != "ret" or len(got) != want:
                raise Unproven("helper end")
            out.append(got)
        return out

    # --- statements ---

    def simple(self, n: Node, env: Env, f: Fn, c: str, depth: int) -> list[Env]:
        if n.type == "expression_statement":
            self.check(n, f, c, env)
            return [env]
        if n.type not in ("short_var_declaration", "assignment_statement"):
            raise Unproven(n.type)
        left, right = kids(n.child_by_field_name("left")), kids(n.child_by_field_name("right"))
        names = [txt(x, f.src) for x in left]
        op = n.child_by_field_name("operator")
        if c in names or any(x.type != "identifier" for x in left):
            raise Unproven("assignment target")
        if op is not None and txt(op, f.src) not in ("=", ":="):
            raise Unproven("compound assign")
        res = []
        for vals in self.rhs(right, len(left), env, f, c, depth):
            e = [dict(s) for s in env]
            for name, v in zip(names, vals, strict=True):
                scope = e[-1]
                if n.type == "assignment_statement":
                    owner = next((sc for sc in reversed(e) if name in sc), None)
                    if owner is None and name != "_":
                        raise Unproven("assignment to an outer variable")
                    scope = owner or {}
                scope[name] = v
            res.append(e)
        return res

    def block(self, body: Node | None, env: Env, f: Fn, c: str, depth: int) -> list[Res]:
        live: list[Env] = [[*env, {}]]
        out: list[Res] = []
        steps = _steps(body)
        for i, s in enumerate(steps):
            nxt: list[Env] = []
            for e in live:
                if s.type == "return_statement":
                    vals = _returned(s)
                    if vals:
                        out += [("ret", v, e) for v in self.rhs(vals, f.results, e, f, c, depth)]
                    else:
                        out.append(("ret", [], e))
                elif s.type == "if_statement":
                    for st, val, e2 in self.branch(s, e, f, c, depth):
                        nxt.append(e2) if st == "fall" else out.append((st, val, e2))
                else:
                    nxt += self.simple(s, e, f, c, depth)
                    if s.type == "expression_statement" and c and _is_abort(s, f.src, c):
                        if i + 1 >= len(steps) or steps[i + 1].type != "return_statement":
                            raise Unproven("abort without return")
                        nxt.pop()
                        out.append(("refused", [], e))
            live = nxt
            if len(live) + len(out) > 64:
                raise Unproven("too many paths")
        return out + [("fall", [], e[:-1]) for e in live]

    def branch(self, s: Node, env: Env, f: Fn, c: str, depth: int) -> list[Res]:
        init, cond = s.child_by_field_name("initializer"), s.child_by_field_name("condition")
        alt = s.child_by_field_name("alternative")
        if cond is None:
            raise Unproven("missing condition")
        envs: list[Env] = [[*env, {}]]
        if init is not None:
            envs = self.simple(init, envs[0], f, c, depth)
        out: list[Res] = []
        for e in envs:
            self.check(cond, f, c, e)
            kind = self.ev(cond, e, f, c)[0]
            if kind != Z:
                out += self.block(s.child_by_field_name("consequence"), e, f, c, depth)
            if kind != E:
                if alt is None:
                    out.append(("fall", [], e))
                elif alt.type == "if_statement":
                    out += self.branch(alt, e, f, c, depth)
                else:
                    out += self.block(alt, e, f, c, depth)
        return [(st, v, e[: len(env)]) for st, v, e in out]


def _is_abort(s: Node, src: bytes, c: str) -> bool:
    call = kids(s)[0]
    name = txt(call.child_by_field_name("function"), src)
    return call.type == "call_expression" and name.partition(".")[::2] in {(c, a) for a in ABORTS}


def _single_return(fn: Node) -> Node | None:
    steps = _steps(fn.child_by_field_name("body"))
    vals = _returned(steps[0]) if [s.type for s in steps] == ["return_statement"] else []
    return vals[0] if len(vals) == 1 else None


def gin_body(f: Fn) -> tuple[Node, str] | None:
    """The body and request name of a gin middleware or of a factory that only returns one."""
    if f.raw.get("gin") != "github.com/gin-gonic/gin":
        return None
    node: Node | None = f.decl
    if txt(f.decl.child_by_field_name("result"), f.src) == "gin.HandlerFunc":
        node = _single_return(f.decl)
        if node is None or node.type != "func_literal":
            return None
    elif f.results:
        return None
    ps = kids(node.child_by_field_name("parameters")) if node is not None else []
    if node is None or len(ps) != 1:
        return None
    ids = _names(node.child_by_field_name("parameters"), f.src)
    body = node.child_by_field_name("body")
    if txt(ps[0].child_by_field_name("type"), f.src) != "*gin.Context" or body is None:
        return None
    return (body, ids[0]) if len(ids) == 1 and ids[0] not in ("", "_") else None


def refuses(f: Fn, prog: Program, max_depth: int = 2) -> bool:
    got = gin_body(f)
    if got is None:
        return False
    body, c = got
    env: Env = [{name: (U, CLEAN) for name in f.types} | {c: (U, DERIVED)}]
    for missing in (True, False):
        run = Replay(missing, prog, max_depth)
        try:
            if any(st != "refused" for st, _, _ in run.block(body, env, f, c, 0)):
                return False
        except Unproven:
            return False
    return run.verified


def find_gin_guards(files: list[FileItem], max_depth: int = 2) -> tuple[set[str], set[str]]:
    """Return (proven_fqs, forwarding_factory_fqs) for gin middlewares."""
    prog = Program(files)
    once = [fs[0] for fs in prog.fns.values() if len(fs) == 1]
    ok = {f.fq for f in once if refuses(f, prog, max_depth)}
    fwd: set[str] = set()
    for f in once:
        v = _single_return(f.decl)
        if (
            v is not None
            and v.type == "call_expression"
            and txt(f.decl.child_by_field_name("result"), f.src) == "gin.HandlerFunc"
            and (g := prog.callee(v.child_by_field_name("function"), f)) is not None
            and g.fq in ok
        ):
            fwd.add(f.fq)
    return ok, fwd
