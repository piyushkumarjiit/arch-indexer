# SPDX-License-Identifier: FSL-1.1-ALv2
"""Prove that gin login middleware refuses both a missing and a wrong login.

A wrong login counts as refused only when every path, replayed with golang-jwt ``Parse`` or
``ParseWithClaims`` failing on the login itself, ends in an abort. Any other outside call may
answer anything, so a check of the login's form (empty, length, prefix) proves nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from collections.abc import Set as AbstractSet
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


def walk(n: Node | None, *, skip_types: tuple[str, ...] = ()) -> Iterator[Node]:
    stack = [n] if n is not None else []
    while stack:
        cur = stack.pop()
        if cur.type in skip_types:
            continue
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


_REFUSED_CODES = frozenset(
    {
        "401",
        "403",
        "http.StatusUnauthorized",
        "http.StatusForbidden",
        "fiber.StatusUnauthorized",
        "fiber.StatusForbidden",
    }
)
_REDIRECT_CODES = frozenset(
    {
        "301",
        "302",
        "303",
        "307",
        "308",
        "http.StatusMovedPermanently",
        "http.StatusFound",
        "http.StatusSeeOther",
        "http.StatusTemporaryRedirect",
        "http.StatusPermanentRedirect",
        "fiber.StatusMovedPermanently",
        "fiber.StatusFound",
        "fiber.StatusSeeOther",
        "fiber.StatusTemporaryRedirect",
        "fiber.StatusPermanentRedirect",
    }
)
_AUTH_HINT = re.compile(
    r"auth|token|jwt|session|user|admin|cred|login|"
    r"apikey|api_key|bearer|basic|permission|role|acl|guard",
    re.I,
)
_NON_AUTH_HINT = re.compile(
    r"csrf|xsrf|cors|cross[-_]?origin|rate[-_]?limit|throttle|body[-_]?limit|"
    r"health|ping|metrics|logger|recover|compress|uuid\.Parse",
    re.I,
)


def _param_pairs(decl: Node | None, src: bytes) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for pd in kids(decl):
        t = re.sub(r"/v\d+\.", ".", txt(pd.child_by_field_name("type"), src))
        names = [txt(i, src) for i in pd.named_children if i.type == "identifier"] or [""]
        for nm in names:
            out.append((nm, t))
    return out


def _norm_type(node: Node | None, src: bytes) -> str:
    """Normalize a Go type node, stripping parameter names from ``function_type``."""
    if node is None:
        return ""
    if node.type == "function_type":
        ps = _param_pairs(node.child_by_field_name("parameters"), src)
        res = _norm_type(node.child_by_field_name("result"), src)
        return f"func({','.join(t for _, t in ps)}){res}"
    return re.sub(r"/v\d+\.", ".", txt(node, src))


def _middleware_spec(f: Fn) -> tuple[str, Node, set[str], str] | None:
    """Return ``(fw, body, ctx_names, next_name)`` for a Go middleware or factory."""
    ps = _param_pairs(f.decl.child_by_field_name("parameters"), f.src)
    ret_t = _norm_type(f.decl.child_by_field_name("result"), f.src)

    if f.raw.get("gin") == "github.com/gin-gonic/gin":
        if not ret_t and len(ps) == 1 and ps[0][1] == "*gin.Context" and ps[0][0] not in ("", "_"):
            if f.body is not None:
                return ("gin", f.body, {ps[0][0]}, "")
        elif ret_t == "gin.HandlerFunc":
            lit = _single_return(f.decl)
            if lit is not None and lit.type == "func_literal":
                lp = _param_pairs(lit.child_by_field_name("parameters"), f.src)
                lb = lit.child_by_field_name("body")
                if (
                    len(lp) == 1
                    and lp[0][1] == "*gin.Context"
                    and lb is not None
                    and lp[0][0] not in ("", "_")
                ):
                    return ("gin", lb, {lp[0][0]}, "")

    if any(p.startswith("github.com/labstack/echo") for p in f.raw.values()):
        if (
            ret_t == "error"
            and len(ps) == 1
            and ps[0][1] == "echo.Context"
            and ps[0][0] not in ("", "_")
            and f.body is not None
        ):
            return ("echo", f.body, {ps[0][0]}, "")
        if ret_t in (
            "echo.MiddlewareFunc",
            "echo.HandlerFunc",
            "func(echo.HandlerFunc)echo.HandlerFunc",
        ):
            mid: Node | None = f.decl
            next_nm = ps[0][0] if len(ps) == 1 and ps[0][1] == "echo.HandlerFunc" else ""
            if ret_t in ("echo.MiddlewareFunc", "func(echo.HandlerFunc)echo.HandlerFunc"):
                mid = _single_return(f.decl)
                if mid is not None and mid.type == "func_literal":
                    mp = _param_pairs(mid.child_by_field_name("parameters"), f.src)
                    next_nm = mp[0][0] if len(mp) == 1 and mp[0][1] == "echo.HandlerFunc" else ""
                else:
                    mid = None
            if mid is not None and next_nm not in ("", "_"):
                lit = _single_return(mid)
                if lit is not None and lit.type == "func_literal":
                    lp = _param_pairs(lit.child_by_field_name("parameters"), f.src)
                    lb = lit.child_by_field_name("body")
                    if (
                        len(lp) == 1
                        and lp[0][1] == "echo.Context"
                        and lb is not None
                        and lp[0][0] not in ("", "_")
                    ):
                        return ("echo", lb, {lp[0][0]}, next_nm)

    if any(p.startswith("github.com/gofiber/fiber") for p in f.raw.values()):
        if (
            ret_t == "error"
            and len(ps) == 1
            and ps[0][1] == "*fiber.Ctx"
            and ps[0][0] not in ("", "_")
            and f.body is not None
        ):
            return ("fiber", f.body, {ps[0][0]}, "")
        if ret_t in ("fiber.Handler", "func(*fiber.Ctx)error"):
            lit = _single_return(f.decl)
            if lit is not None and lit.type == "func_literal":
                lp = _param_pairs(lit.child_by_field_name("parameters"), f.src)
                lb = lit.child_by_field_name("body")
                if (
                    len(lp) == 1
                    and lp[0][1] == "*fiber.Ctx"
                    and lb is not None
                    and lp[0][0] not in ("", "_")
                ):
                    return ("fiber", lb, {lp[0][0]}, "")

    if any("pocketbase/core" in p for p in f.raw.values()):
        if (
            ret_t == "error"
            and len(ps) == 1
            and ps[0][1] == "*core.RequestEvent"
            and ps[0][0] not in ("", "_")
            and f.body is not None
        ):
            return ("pocketbase", f.body, {ps[0][0]}, "")
        if ret_t == "func(*core.RequestEvent)error":
            lit = _single_return(f.decl)
            if lit is not None and lit.type == "func_literal":
                lp = _param_pairs(lit.child_by_field_name("parameters"), f.src)
                lb = lit.child_by_field_name("body")
                if (
                    len(lp) == 1
                    and lp[0][1] == "*core.RequestEvent"
                    and lb is not None
                    and lp[0][0] not in ("", "_")
                ):
                    return ("pocketbase", lb, {lp[0][0]}, "")

    if f.raw.get("http") == "net/http" and ret_t in (
        "http.Handler",
        "http.HandlerFunc",
        "func(http.Handler)http.Handler",
        "func(http.HandlerFunc)http.HandlerFunc",
        "mux.MiddlewareFunc",
    ):
        mid = f.decl
        handler_ps = [
            (nm, t)
            for nm, t in ps
            if t in ("http.Handler", "http.HandlerFunc") and nm not in ("", "_")
        ]
        has_req_or_w = any(t in ("http.ResponseWriter", "*http.Request") for _, t in ps)
        next_nm = handler_ps[0][0] if len(handler_ps) == 1 and not has_req_or_w else ""
        if ret_t in (
            "func(http.Handler)http.Handler",
            "func(http.HandlerFunc)http.HandlerFunc",
            "mux.MiddlewareFunc",
        ):
            mid = _single_return(f.decl)
            if mid is not None and mid.type == "func_literal":
                mp = _param_pairs(mid.child_by_field_name("parameters"), f.src)
                next_nm = (
                    mp[0][0]
                    if len(mp) == 1 and mp[0][1] in ("http.Handler", "http.HandlerFunc")
                    else ""
                )
            else:
                mid = None
        if mid is not None and next_nm not in ("", "_"):
            ret = _single_return(mid)
            func_lit: Node | None = None
            if (
                ret is not None
                and ret.type == "call_expression"
                and txt(ret.child_by_field_name("function"), f.src) == "http.HandlerFunc"
            ):
                rargs = _args(ret)
                if len(rargs) == 1 and rargs[0].type == "func_literal":
                    func_lit = rargs[0]
            elif (
                ret is not None
                and ret.type == "func_literal"
                and ret_t in ("http.HandlerFunc", "func(http.HandlerFunc)http.HandlerFunc")
            ):
                func_lit = ret
            if func_lit is not None:
                lp = _param_pairs(func_lit.child_by_field_name("parameters"), f.src)
                lb = func_lit.child_by_field_name("body")
                if (
                    len(lp) == 2
                    and lp[0][1] == "http.ResponseWriter"
                    and lp[1][1] == "*http.Request"
                    and lb is not None
                    and lp[0][0] not in ("", "_")
                    and lp[1][0] not in ("", "_")
                ):
                    return ("net_http", lb, {lp[0][0]}, next_nm)
    return None


def _is_next_call(
    call: Node,
    src: bytes,
    fw: str,
    ctx_names: set[str],
    next_name: str,
    dispatch_calls: AbstractSet[str] = frozenset(),
) -> bool:
    fn = txt(call.child_by_field_name("function"), src)
    if dispatch_calls and fn in dispatch_calls:
        return True
    if fw in ("gin", "fiber", "pocketbase"):
        return fn in {f"{c}.Next" for c in ctx_names}
    if fw == "echo" and next_name:
        return fn == next_name
    if fw == "net_http" and next_name:
        return fn in (f"{next_name}.ServeHTTP", next_name)
    return False


def _is_refusal_expr(
    node: Node,
    src: bytes,
    fw: str,
    ctx_names: set[str],
    http_ok: bool = True,
    gin_abort_follows: bool = False,
    refused_vars: AbstractSet[str] = frozenset(),
) -> bool:
    t = txt(node, src)
    if fw == "fiber" and t in ("fiber.ErrUnauthorized", "fiber.ErrForbidden"):
        return True
    if node.type != "call_expression":
        return False
    fn = txt(node.child_by_field_name("function"), src)
    args = _args(node)
    arg_txts = [txt(a, src) for a in args]
    valid_refused = {c for c in _REFUSED_CODES if http_ok or not c.startswith("http.")} | set(
        refused_vars
    )
    valid_redirect = {c for c in _REDIRECT_CODES if http_ok or not c.startswith("http.")}
    has_refused = any(a in valid_refused for a in arg_txts)
    has_redirect = any(a in valid_redirect for a in arg_txts)

    if fw == "gin":
        if fn in {
            f"{c}.{m}"
            for c in ctx_names
            for m in ("AbortWithStatus", "AbortWithStatusJSON", "AbortWithError")
        }:
            return bool(args and arg_txts[0] in valid_refused)
        if fn in {f"{c}.Redirect" for c in ctx_names}:
            return gin_abort_follows and bool(args and arg_txts[0] in valid_redirect)
        return False
    if fw == "net_http":
        if not http_ok:
            return False
        if fn == "http.Error" and len(args) == 3:
            return arg_txts[0] in ctx_names and arg_txts[2] in valid_refused
        if fn in {f"{w}.WriteHeader" for w in ctx_names} and len(args) == 1:
            return arg_txts[0] in valid_refused
        if fn == "http.Redirect" and len(args) == 4:
            return arg_txts[0] in ctx_names and arg_txts[3] in valid_redirect
        return bool(args and arg_txts[0] in ctx_names and has_refused)
    if fw == "echo":
        if fn == "echo.NewHTTPError" or fn in {
            f"{c}.{m}" for c in ctx_names for m in ("NoContent", "String", "JSON", "HTML")
        }:
            return bool(args and arg_txts[0] in valid_refused)
        if fn in {f"{c}.Redirect" for c in ctx_names}:
            return bool(args and arg_txts[0] in valid_redirect)
        return False
    if fw == "fiber":
        if fn == "fiber.NewError" or fn in {
            f"{c}.{m}" for c in ctx_names for m in ("SendStatus", "Status")
        }:
            return bool(args and arg_txts[0] in valid_refused)
        if fn in {f"{c}.Redirect" for c in ctx_names}:
            return True
        fn_node = node.child_by_field_name("function")
        if fn_node is not None and fn_node.type == "selector_expression":
            op = fn_node.child_by_field_name("operand")
            if op is not None and op.type == "call_expression":
                return _is_refusal_expr(op, src, fw, ctx_names, http_ok=http_ok)
        return False
    if fw == "pocketbase":
        if fn in {
            f"{c}.{m}" for c in ctx_names for m in ("UnauthorizedError", "ForbiddenError")
        } or fn.endswith((".NewUnauthorizedError", ".NewForbiddenError")):
            return True
        if fn in {f"{c}.{m}" for c in ctx_names for m in ("JSON", "String", "NoContent")}:
            return bool(args and arg_txts[0] in valid_refused)
        if fn in {f"{c}.Redirect" for c in ctx_names}:
            return bool(args and arg_txts[0] in valid_redirect)
        return False
    return has_refused or has_redirect


def _has_auth_evidence(node: Node, f: Fn) -> bool:
    for n in walk(node, skip_types=("func_literal",)):
        if n.type == "call_expression":
            fn_t = txt(n.child_by_field_name("function"), f.src)
            if _NON_AUTH_HINT.search(fn_t):
                continue
            if fn_t.endswith((".BasicAuth", ".FromContext")):
                return True
            if fn_t.endswith(
                (".GetHeader", ".Header.Get", ".Query", ".Cookie", ".Cookies", ".Get")
            ):
                args = _args(n)
                key = (
                    txt(args[0], f.src) if args and args[0].type.endswith("string_literal") else ""
                )
                if CRED.search(key) and not NOT_CRED.search(key):
                    return True
            if _AUTH_HINT.search(fn_t):
                return True
        elif n.type == "selector_expression":
            fld = txt(n.child_by_field_name("field"), f.src)
            if fld == "Auth":
                return True
    return False


def _has_suspicious_blank_call(node: Node, src: bytes) -> bool:
    for n in walk(node, skip_types=("func_literal",)):
        if n.type in ("assignment_statement", "short_var_declaration"):
            lhs = n.child_by_field_name("left")
            rhs = n.child_by_field_name("right")
            if (
                lhs is not None
                and any(c.type == "identifier" and c.text == b"_" for c in kids(lhs))
                and any(
                    c.type == "call_expression" for c in walk(rhs, skip_types=("func_literal",))
                )
            ):
                return True
        elif n.type == "var_spec":
            names_n = n.children_by_field_name("name")
            val_n = n.child_by_field_name("value")
            if any(nm.text == b"_" for nm in names_n) and any(
                c.type == "call_expression" for c in walk(val_n, skip_types=("func_literal",))
            ):
                return True
    return False


def _is_bad_refusal_cond(cond: Node | None, src: bytes) -> bool:
    """True when an ``if`` condition is a compound ``&&`` or reversed non-empty check."""
    if cond is None:
        return False
    if cond.type == "binary_expression":
        op = txt(cond.child_by_field_name("operator"), src)
        if op == "&&":
            return True
        if op in ("!=", ">"):
            right = txt(cond.child_by_field_name("right"), src)
            if right in ('""', "``", "0"):
                return True
    return False


def _is_aborting_helper_call(cond: Node | None, f: Fn, ctx_names: set[str], prog: Program) -> bool:
    """True when ``cond`` calls a project helper that gets the gin context and aborts it."""
    if cond is None or cond.type != "call_expression":
        return False
    g = prog.callee(cond.child_by_field_name("function"), f)
    if g is None or g.body is None:
        return False
    params = {
        g.params[i]
        for i, a in enumerate(_args(cond))
        if txt(a, f.src) in ctx_names and i < len(g.params) and g.params[i]
    }
    return any(
        n.type == "call_expression"
        and txt(n.child_by_field_name("function"), g.src).partition(".")[::2]
        in {(p, a) for p in params for a in ABORTS}
        for n in walk(g.body, skip_types=("func_literal",))
    )


def _collect_auth_bool_vars(body: Node, f: Fn) -> set[str]:
    """Return local bool-like variable names exclusively assigned from one auth-hint call."""
    candidates: set[str] = set()
    assign_counts: dict[str, int] = {}
    for n in walk(body, skip_types=("func_literal",)):
        if n.type in ("short_var_declaration", "assignment_statement"):
            lhs = n.child_by_field_name("left")
            rhs = n.child_by_field_name("right")
            if lhs is None or rhs is None:
                continue
            lhs_items = kids(lhs)
            for ident in lhs_items:
                if ident.type == "identifier":
                    nm = txt(ident, f.src)
                    if nm and nm != "_":
                        assign_counts[nm] = assign_counts.get(nm, 0) + 1
            rhs_items = kids(rhs)
            if len(rhs_items) != 1 or rhs_items[0].type != "call_expression":
                continue
            fn_t = txt(rhs_items[0].child_by_field_name("function"), f.src)
            if not (_AUTH_HINT.search(fn_t) and not _NON_AUTH_HINT.search(fn_t)):
                continue
            valid_lhs = (len(lhs_items) == 1 and lhs_items[0].type == "identifier") or (
                len(lhs_items) == 2
                and lhs_items[0].type == "identifier"
                and lhs_items[1].type == "identifier"
                and txt(lhs_items[1], f.src) in ("err", "ok", "_")
            )
            if not valid_lhs:
                continue
            nm = txt(lhs_items[0], f.src)
            if nm and nm != "_" and not re.search(r"disabl|bypass|skip|config|cfg", nm, re.I):
                candidates.add(nm)
        elif n.type == "var_spec" and n.child_by_field_name("value") is not None:
            for ident in kids(n):
                if ident.type == "identifier":
                    nm = txt(ident, f.src)
                    if nm and nm != "_":
                        assign_counts[nm] = assign_counts.get(nm, 0) + 1
    return {nm for nm in candidates if assign_counts.get(nm, 0) == 1}


def _analyze_guard_body(
    body: Node,
    f: Fn,
    fw: str,
    ctx_names: set[str],
    next_name: str,
    prog: Program,
    max_depth: int,
    dispatch_calls: AbstractSet[str] = frozenset(),
) -> bool:
    """Verify that a Go middleware body checks auth and refuses unauthenticated callers."""
    protected = ctx_names | ({next_name} if next_name else set())
    if _declared(body, f.src) & protected:
        return False

    saw_jwt_verifier = False
    refusal_count = 0
    saw_auth = False
    saw_bad_next = False
    saw_good_dispatch = False
    saw_suspicious_after_refusal = False
    top_level_refused = False
    saw_positive_auth_return = False
    fallthrough_unconditional_refused = False
    auth_bool_vars = _collect_auth_bool_vars(body, f)

    def _http_ok(cur_fn: Fn) -> bool:
        pkg_http = ".".join(p for p in (cur_fn.mod, "http") if p)
        return (
            cur_fn.raw.get("http") == "net/http"
            and "http" not in cur_fn.locals
            and "http" not in cur_fn.params
            and pkg_http not in prog.vars
        )

    def scan_node(
        cur_node: Node,
        cur_fn: Fn,
        cur_ctx: set[str],
        cur_next: str,
        depth: int,
        seen: set[str],
        if_depth: int,
        after_refusal: bool,
        refused_vars: AbstractSet[str] = frozenset(),
    ) -> None:
        nonlocal \
            saw_jwt_verifier, \
            refusal_count, \
            saw_auth, \
            saw_bad_next, \
            saw_good_dispatch, \
            saw_suspicious_after_refusal, \
            top_level_refused, \
            saw_positive_auth_return, \
            fallthrough_unconditional_refused
        if cur_node.type == "func_literal":
            return
        if _has_auth_evidence(cur_node, cur_fn):
            saw_auth = True

        in_conditional = if_depth > 0
        steps = _steps(cur_node) if cur_node.type == "block" else [cur_node]
        local_refused = after_refusal
        for idx, st in enumerate(steps):
            if st.type == "func_literal":
                continue
            if st.type == "if_statement":
                cond_node = st.child_by_field_name("condition")
                cq = st.child_by_field_name("consequence")
                alt = st.child_by_field_name("alternative")
                if (
                    fw == "gin"
                    and depth == 0
                    and not local_refused
                    and alt is None
                    and cq is not None
                    and [s.type for s in _steps(cq)] == ["return_statement"]
                    and not _returned(_steps(cq)[0])
                    and _is_aborting_helper_call(cond_node, cur_fn, cur_ctx, prog)
                ):
                    # `if helper(c) { return }`: the helper itself accepted or aborted.
                    continue
                if (
                    depth == 0
                    and not in_conditional
                    and not local_refused
                    and alt is None
                    and cq is not None
                    and cond_node is not None
                    and cond_node.type == "identifier"
                    and txt(cond_node, cur_fn.src) in auth_bool_vars
                ):
                    cq_steps = _steps(cq)
                    if (
                        cq_steps
                        and cq_steps[-1].type == "return_statement"
                        and not _returned(cq_steps[-1])
                    ):
                        # Positive-auth early return (`if isLoggedIn { next(); return }`)
                        # followed by mandatory refusal on the fallthrough path.
                        saw_positive_auth_return = True
                        continue
                if (
                    depth < max_depth
                    and not local_refused
                    and alt is None
                    and cq is not None
                    and [s.type for s in _steps(cq)] == ["return_statement"]
                    and not _returned(_steps(cq)[0])
                    and cond_node is not None
                ):
                    inner_cond = (
                        cond_node.child_by_field_name("operand")
                        if cond_node.type == "unary_expression"
                        and txt(cond_node.child_by_field_name("operator"), cur_fn.src) == "!"
                        else cond_node
                    )
                    if inner_cond is not None and inner_cond.type == "call_expression":
                        g = prog.callee(inner_cond.child_by_field_name("function"), cur_fn)
                        if g is not None and g.body is not None and g.fq not in seen:
                            g_ctx = {
                                g.params[a_idx]
                                for a_idx, a in enumerate(_args(inner_cond))
                                if txt(a, cur_fn.src) in cur_ctx
                                and a_idx < len(g.params)
                                and g.params[a_idx]
                            }
                            if g_ctx & set(g.params):
                                g_ref_vars = {
                                    g.params[a_idx]
                                    for a_idx, a in enumerate(_args(inner_cond))
                                    if txt(a, cur_fn.src) in _REFUSED_CODES
                                    and a_idx < len(g.params)
                                    and g.params[a_idx]
                                }
                                ref_before = refusal_count
                                scan_node(
                                    g.body,
                                    g,
                                    g_ctx,
                                    "",
                                    depth + 1,
                                    seen | {g.fq},
                                    if_depth,
                                    local_refused,
                                    g_ref_vars,
                                )
                                if refusal_count > ref_before:
                                    local_refused = True
                                    if not in_conditional:
                                        top_level_refused = True
                                    continue
                ref_count_before = refusal_count
                if cq is not None:
                    scan_node(
                        cq,
                        cur_fn,
                        cur_ctx,
                        cur_next,
                        depth,
                        seen,
                        if_depth + 1,
                        local_refused,
                        refused_vars,
                    )
                cq_refused = refusal_count > ref_count_before
                if (
                    cq_refused
                    and depth == 0
                    and not local_refused
                    and _is_bad_refusal_cond(cond_node, cur_fn.src)
                ):
                    saw_bad_next = True
                alt_ref_before = refusal_count
                if alt is not None:
                    scan_node(
                        alt,
                        cur_fn,
                        cur_ctx,
                        cur_next,
                        depth,
                        seen,
                        if_depth + 1,
                        local_refused or cq_refused,
                        refused_vars,
                    )
                alt_refused = refusal_count > alt_ref_before
                if alt_refused and not cq_refused and not local_refused:
                    refusal_count = alt_ref_before
                    alt_refused = False
                if cq_refused:
                    if (
                        alt is not None
                        and not alt_refused
                        and (
                            alt.type == "if_statement"
                            or _has_suspicious_blank_call(alt, cur_fn.src)
                        )
                    ):
                        saw_suspicious_after_refusal = True
                    local_refused = True
                    if (
                        not in_conditional
                        and alt is None
                        and cq is not None
                        and _steps(cq)
                        and _steps(cq)[-1].type == "return_statement"
                    ):
                        top_level_refused = True
                elif local_refused and not in_conditional:
                    if cq is not None and _has_suspicious_blank_call(cq, cur_fn.src):
                        saw_suspicious_after_refusal = True
                    if not cq_refused and not alt_refused:
                        is_dispatch_ret = bool(
                            dispatch_calls
                            and cq is not None
                            and _steps(cq)
                            and _steps(cq)[-1].type == "return_statement"
                        )
                        if not (top_level_refused and is_dispatch_ret):
                            saw_suspicious_after_refusal = True
                continue

            if st.type in ("expression_switch_statement", "type_switch_statement"):
                sw_ref_before = refusal_count
                for case in kids(st):
                    if case.type in ("expression_case", "type_case", "default_case"):
                        scan_node(
                            case,
                            cur_fn,
                            cur_ctx,
                            cur_next,
                            depth,
                            seen,
                            if_depth + 1,
                            local_refused,
                            refused_vars,
                        )
                if local_refused and not in_conditional and refusal_count == sw_ref_before:
                    saw_suspicious_after_refusal = True
                continue

            if st.type == "block":
                scan_node(
                    st,
                    cur_fn,
                    cur_ctx,
                    cur_next,
                    depth,
                    seen,
                    if_depth,
                    local_refused,
                    refused_vars,
                )
                continue

            if st.type == "for_statement":
                if dispatch_calls:
                    for sub in walk(st, skip_types=("func_literal",)):
                        if sub.type != "call_expression":
                            continue
                        if _is_next_call(sub, cur_fn.src, fw, cur_ctx, cur_next, dispatch_calls):
                            if (
                                not local_refused
                                or saw_positive_auth_return
                                or (depth == 0 and in_conditional and not top_level_refused)
                            ):
                                saw_bad_next = True
                            elif depth == 0 and local_refused and top_level_refused:
                                saw_good_dispatch = True
                        elif not (local_refused and top_level_refused) and any(
                            txt(a, cur_fn.src) in cur_ctx for a in _args(sub)
                        ):
                            saw_bad_next = True
                continue

            if st.type in ("select_statement", "defer_statement", "go_statement"):
                if dispatch_calls:
                    for sub in walk(st, skip_types=("func_literal",)):
                        if sub.type != "call_expression":
                            continue
                        if _is_next_call(
                            sub, cur_fn.src, fw, cur_ctx, cur_next, dispatch_calls
                        ) or (
                            not (local_refused and top_level_refused)
                            and any(txt(a, cur_fn.src) in cur_ctx for a in _args(sub))
                        ):
                            saw_bad_next = True
                continue

            if (
                local_refused
                and not in_conditional
                and _has_suspicious_blank_call(st, cur_fn.src)
                and not any(
                    n.type == "call_expression"
                    and txt(n.child_by_field_name("function"), cur_fn.src)
                    in {f"{c}.Write" for c in cur_ctx}
                    for n in walk(st, skip_types=("func_literal",))
                )
            ):
                saw_suspicious_after_refusal = True

            if st.type == "return_statement" and fw == "gin" and depth == 0 and not local_refused:
                saw_bad_next = True

            http_ok = _http_ok(cur_fn)
            has_ret_after = any(later.type == "return_statement" for later in steps[idx + 1 :])
            has_gin_abort = fw == "gin" and any(
                txt(s.child_by_field_name("function"), cur_fn.src)
                in {f"{c}.Abort" for c in cur_ctx}
                for sibling in steps
                if sibling.type
                not in (
                    "if_statement",
                    "expression_switch_statement",
                    "type_switch_statement",
                    "for_statement",
                    "select_statement",
                    "defer_statement",
                    "go_statement",
                )
                for s in walk(sibling, skip_types=("func_literal",))
                if s.type == "call_expression"
            )
            for sub in walk(st, skip_types=("func_literal",)):
                if sub.type == "call_expression":
                    outside = cur_fn.outside(sub.child_by_field_name("function"))
                    if VERIFIER.fullmatch(outside):
                        saw_jwt_verifier = True
                    if _is_next_call(sub, cur_fn.src, fw, cur_ctx, cur_next, dispatch_calls):
                        if (
                            not local_refused
                            or saw_positive_auth_return
                            or (depth == 0 and in_conditional and not top_level_refused)
                        ):
                            saw_bad_next = True
                        elif dispatch_calls and depth == 0 and local_refused and top_level_refused:
                            saw_good_dispatch = True
                    elif _is_refusal_expr(
                        sub,
                        cur_fn.src,
                        fw,
                        cur_ctx,
                        http_ok=http_ok,
                        gin_abort_follows=has_gin_abort,
                        refused_vars=refused_vars,
                    ):
                        needs_ret = depth == 0 and in_conditional
                        if (
                            not needs_ret or st.type == "return_statement" or has_ret_after
                        ) and if_depth < 2:
                            refusal_count += 1
                            local_refused = True
                            if not in_conditional:
                                top_level_refused = True
                                if depth == 0 and saw_positive_auth_return:
                                    fallthrough_unconditional_refused = True
                    elif depth < max_depth:
                        g = prog.callee(sub.child_by_field_name("function"), cur_fn)
                        if g is not None and g.body is not None and g.fq not in seen:
                            g_ctx: set[str] = set()
                            args = _args(sub)
                            for a_idx, a in enumerate(args):
                                if (
                                    txt(a, cur_fn.src) in cur_ctx
                                    and a_idx < len(g.params)
                                    and g.params[a_idx]
                                ):
                                    g_ctx.add(g.params[a_idx])
                            if g_ctx & set(g.params):
                                g_ref_vars = {
                                    g.params[a_idx]
                                    for a_idx, a in enumerate(args)
                                    if txt(a, cur_fn.src) in _REFUSED_CODES
                                    and a_idx < len(g.params)
                                    and g.params[a_idx]
                                }
                                ref_before = refusal_count
                                scan_node(
                                    g.body,
                                    g,
                                    g_ctx,
                                    "",
                                    depth + 1,
                                    seen | {g.fq},
                                    if_depth,
                                    local_refused,
                                    g_ref_vars,
                                )
                                if refusal_count > ref_before:
                                    if (
                                        depth == 0
                                        and in_conditional
                                        and st.type != "return_statement"
                                        and not has_ret_after
                                    ):
                                        refusal_count = ref_before
                                    else:
                                        local_refused = True
                                        if not in_conditional:
                                            top_level_refused = True
                                            if depth == 0 and saw_positive_auth_return:
                                                fallthrough_unconditional_refused = True
                elif sub.type == "return_statement":
                    for rv in _returned(sub):
                        if if_depth < 2 and _is_refusal_expr(
                            rv, cur_fn.src, fw, cur_ctx, http_ok=http_ok, refused_vars=refused_vars
                        ):
                            refusal_count += 1
                            local_refused = True
                            if not in_conditional:
                                top_level_refused = True
                                if depth == 0 and saw_positive_auth_return:
                                    fallthrough_unconditional_refused = True

    scan_node(body, f, ctx_names, next_name, 0, {f.fq}, 0, False)
    if fw == "gin" and saw_jwt_verifier:
        return False
    if saw_bad_next or saw_suspicious_after_refusal:
        return False
    if saw_positive_auth_return and not fallthrough_unconditional_refused:
        return False
    if dispatch_calls and not saw_good_dispatch:
        return False
    return refusal_count > 0 and saw_auth


def is_go_dispatcher_guard(
    files: list[FileItem],
    dispatcher_fq: str,
    dispatch_calls: AbstractSet[str],
    max_depth: int = 3,
) -> bool:
    """Return True if ``dispatcher_fq(w, r)`` provably refuses unauthenticated requests."""
    if not dispatch_calls:
        return False
    prog = Program(files)
    fns = prog.fns.get(dispatcher_fq, [])
    if len(fns) != 1:
        return False
    f = fns[0]
    if f.body is None or f.raw.get("http") != "net/http":
        return False
    ps = _param_pairs(f.decl.child_by_field_name("parameters"), f.src)
    if (
        len(ps) != 2
        or ps[0][1] != "http.ResponseWriter"
        or ps[1][1] != "*http.Request"
        or ps[0][0] in ("", "_")
        or ps[1][0] in ("", "_")
    ):
        return False
    return _analyze_guard_body(
        f.body,
        f,
        "net_http",
        {ps[0][0]},
        "",
        prog,
        max_depth,
        dispatch_calls=dispatch_calls,
    )


def find_go_login_guards(files: list[FileItem], max_depth: int = 3) -> set[str]:
    """Return proven login-guard fqnames across gin, echo, chi/net_http/mux, fiber, pocketbase."""
    prog = Program(files)
    once = [fs[0] for fs in prog.fns.values() if len(fs) == 1]
    ok: set[str] = set()
    for f in once:
        spec = _middleware_spec(f)
        if spec is None:
            continue
        fw, body, ctx_names, next_name = spec
        if _analyze_guard_body(body, f, fw, ctx_names, next_name, prog, max_depth):
            ok.add(f.fq)

    # Forwarding factories (e.g. `func Guard() gin.HandlerFunc { return a.RequireClient }`).
    changed = True
    while changed:
        changed = False
        for f in once:
            if f.fq in ok:
                continue
            v = _single_return(f.decl)
            if v is None:
                continue
            target = v.child_by_field_name("function") if v.type == "call_expression" else v
            g = prog.callee(target, f)
            if g is not None and g.fq in ok:
                ok.add(f.fq)
                changed = True
    return ok
