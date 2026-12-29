"""Which FastAPI dependencies refuse a caller who sends no login."""

from __future__ import annotations

import re
from dataclasses import replace
from functools import cached_property
from typing import Any

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from arch_indexer.core.auth_resolver import (
    _LOGIN_ERR,
    _PY_LOGIN_ERRORS,
    CMP,
    EXPRESS_SEMANTICS,
    UNKNOWN,
    GuardRef,
    PythonReader,
    ResolvedTarget,
    Val,
    _Exit,
    _f,
    _find_py_decl,
    _kids,
    _ResolveContext,
    _txt,
    _walk,
)
from arch_indexer.core.drf_views import _NEUTRAL_DECORATORS

SCHEMES = {
    "OAuth2PasswordBearer",
    "OAuth2AuthorizationCodeBearer",
    "HTTPBearer",
    "HTTPBasic",
    "HTTPDigest",
    "APIKeyHeader",
    "APIKeyQuery",
    "APIKeyCookie",
    "OpenIdConnect",
}
MARKERS = {"Depends", "Security"}
_HTTP_ERROR = re.compile(r"(fastapi|starlette)\.(exceptions\.)?HTTPException$")
_STATUS = re.compile(r"(?:fastapi|starlette)\.status\.HTTP_(\d{3})_\w+$")
_REQUESTS = re.compile(r"(fastapi|starlette)\.(requests\.)?(Request|HTTPConnection)$")
_TOKEN = re.compile(r"((access|auth|bearer)_?)?token$|jwt$|api_?key$")
_NO_LOGIN = Val("id", ("lit", None))
_SUPER = re.compile(r"super\((\w+,self)?\)\.(\w+)$")
_FLAG_SET = re.compile(r"\.auto_error\s*=(?!=)|[\"']auto_error[\"']\s*[,:\]]")
_MATTER_EXC_TARGETS = {
    "builtins.Exception",
    "Exception",
    "fastapi.HTTPException",
    "fastapi.exceptions.HTTPException",
    "starlette.exceptions.HTTPException",
}


def _parse(text: bytes) -> Node:
    return Parser(Language(tspython.language())).parse(text).root_node


def _name(n: Node | None) -> str:
    return re.sub(r"\s+", "", _txt(n))


def _named(args: Node | None) -> dict[str, Node | None]:
    """Keyword arguments of a call; ``*`` stands for a splat."""
    out: dict[str, Node | None] = {}
    for a in _kids(args):
        if a.type == "keyword_argument":
            out[_txt(_f(a, "name"))] = _f(a, "value")
        elif a.type in {"list_splat", "dictionary_splat"}:
            out["*"] = a
    return out


def _param_name(p: Node) -> str:
    return _txt(_f(p, "name") or (_kids(p) or [p])[0])


class FastApiLogins:
    """``project`` is the Python plugin's resolver; ``sources`` holds its non-test modules."""

    def __init__(self, project: Any, sources: dict[str, bytes]) -> None:
        self.project, self.sources = project, sources
        self.proven: dict[tuple[str, str], bool] = {}
        self.proven_at: dict[tuple[str, str], str] = {}

    @cached_property
    def flag_set(self) -> bool:
        """Whether some code changes ``auto_error`` after a scheme was made."""
        return any(_FLAG_SET.search(s.decode("utf-8", "replace")) for s in self.sources.values())

    @cached_property
    def overridden(self) -> set[tuple[str, str]]:
        """Targets replaced in ``dependency_overrides``; ``('*', '*')`` when unreadable."""
        out: set[tuple[str, str]] = set()
        for mod, src in self.sources.items():
            if b"dependency_overrides" not in src:
                continue
            for n in _walk(_parse(src)):
                if n.type != "identifier" or _txt(n) != "dependency_overrides":
                    continue
                p = n.parent
                holder = (
                    p if p is not None and p.type == "attribute" and _f(p, "attribute") == n else n
                )
                sub = holder.parent
                assign = sub.parent if sub is not None else None
                if (
                    sub is not None
                    and sub.type == "subscript"
                    and _f(sub, "value") == holder
                    and assign is not None
                    and assign.type == "assignment"
                    and _f(assign, "left") == sub
                ):
                    key_text = _name(_f(sub, "subscript"))
                    if re.fullmatch(r"[\w.]+", key_text) and not self.project.replaced(
                        mod, key_text
                    ):
                        target = self.project.resolve(mod, key_text)
                        if target and target[0] == "internal":
                            out.add((target[1], target[2]))
                            continue
                out.add(("*", "*"))
        return out

    @cached_property
    def mutated_deps(self) -> set[tuple[str, str]]:
        """Routers/apps whose ``.dependencies`` is mutated; ``('*', '*')`` if unknown."""
        out: set[tuple[str, str]] = set()
        for mod, src in self.sources.items():
            if b".dependencies" not in src:
                continue
            for n in _walk(_parse(src)):
                if n.type != "attribute" or _txt(_f(n, "attribute")) != "dependencies":
                    continue
                p = n.parent
                is_assign = p is not None and p.type == "assignment" and _f(p, "left") == n
                is_del = p is not None and p.type == "delete_statement"
                sp = p.parent if p is not None else None
                is_sub_mut = (
                    p is not None
                    and p.type == "subscript"
                    and _f(p, "value") == n
                    and sp is not None
                    and (
                        (sp.type == "assignment" and _f(sp, "left") == p)
                        or sp.type == "delete_statement"
                    )
                )
                is_mut = (
                    p is not None
                    and p.type == "attribute"
                    and _f(p, "object") == n
                    and _txt(_f(p, "attribute")) in {"clear", "pop", "remove"}
                    and p.parent is not None
                    and p.parent.type == "call"
                    and _f(p.parent, "function") == p
                )
                if not (is_assign or is_del or is_sub_mut or is_mut):
                    continue
                obj_text = _name(_f(n, "object"))
                if re.fullmatch(r"[\w.]+", obj_text) and not self.project.replaced(mod, obj_text):
                    target = self.project.resolve(mod, obj_text)
                    if target and target[0] == "internal":
                        out.add((target[1], target[2]))
                        continue
                out.add(("*", "*"))
        return out

    def deps_mutated_target(self, target: tuple[str, ...] | None) -> bool:
        """Whether ``target`` (or an unknown object) had ``.dependencies`` mutated."""
        if ("*", "*") in self.mutated_deps:
            return True
        if not self.mutated_deps:
            return False
        return bool(
            target and target[0] == "internal" and (target[1], target[2]) in self.mutated_deps
        )

    def deps_mutated(self, module: str, receiver: str) -> bool:
        """Whether ``receiver`` (or an unknown object) had ``.dependencies`` mutated."""
        return self.deps_mutated_target(self.project.resolve(module, receiver))

    @cached_property
    def bad_exception_handler(self) -> bool:
        """Whether an auth-relevant error handler may return < 400 or is unreadable."""
        for mod, src in self.sources.items():
            if b"exception_handler" not in src:
                continue
            root = _parse(src)
            for n in _walk(root):
                if n.type == "decorated_definition":
                    defn = _f(n, "definition")
                    for dec in _kids(n):
                        if dec.type != "decorator":
                            continue
                        expr = _kids(dec)[0] if _kids(dec) else None
                        if expr is None or expr.type != "call":
                            continue
                        if _name(_f(expr, "function")).rsplit(".", 1)[-1] != "exception_handler":
                            continue
                        args = [a for a in _kids(_f(expr, "arguments")) if a.type != "comment"]
                        exc_arg = args[0] if args else None
                        if self._exc_matters(mod, exc_arg) and not _harmless_exc_handler(defn):
                            return True
                elif n.type == "call":
                    fn_name = _name(_f(n, "function")).rsplit(".", 1)[-1]
                    if fn_name == "add_exception_handler":
                        args = _f(n, "arguments")
                        named = _named(args)
                        plain = [
                            a for a in _kids(args) if a.type not in {"keyword_argument", "comment"}
                        ]
                        exc_arg = named.get("exc_class_or_status_code") or (
                            plain[0] if plain else None
                        )
                        h_arg = named.get("handler") or (plain[1] if len(plain) >= 2 else None)
                        if self._exc_matters(mod, exc_arg) and not self._harmless_handler_ref(
                            mod, h_arg
                        ):
                            return True
                elif n.type == "keyword_argument" and _txt(_f(n, "name")) == "exception_handlers":
                    val = _f(n, "value")
                    if val is None or val.type != "dictionary":
                        return True
                    for pair in _kids(val):
                        if pair.type == "pair":
                            k, v = _f(pair, "key"), _f(pair, "value")
                            if self._exc_matters(mod, k) and not self._harmless_handler_ref(mod, v):
                                return True
                        elif pair.type != "comment":
                            return True
        return False

    def _exc_matters(self, module: str, exc_node: Node | None) -> bool:
        if exc_node is None:
            return True
        if exc_node.type == "integer":
            return _txt(exc_node) in {"401", "403"}
        name = _name(exc_node)
        if not re.fullmatch(r"[\w.]+", name) or self.project.replaced(module, name):
            return True
        target = self.project.resolve(module, name)
        if target is None:
            return True
        if target[0] == "external":
            if target[1] in _MATTER_EXC_TARGETS:
                return True
            if (m := _STATUS.match(target[1])) and m[1] in {"401", "403"}:
                return True
            return target[1] in {"http.HTTPStatus.UNAUTHORIZED", "http.HTTPStatus.FORBIDDEN"}
        if target[0] == "internal":
            facts = self.project.facts(target[1])
            if (
                facts is not None
                and target[2] in facts.classes
                and not self.project.replaced(target[1], target[2])
            ):
                return self._is_auth_exc_class(target[1], target[2])
            return True
        return True

    def _is_auth_exc_class(
        self, module: str, cls_name: str, seen: frozenset[tuple[str, str]] = frozenset()
    ) -> bool:
        if cls_name in _PY_LOGIN_ERRORS or _LOGIN_ERR.search(cls_name):
            return True
        key = (module, cls_name)
        if key in seen:
            return False
        facts = self.project.facts(module)
        if facts is None or cls_name not in facts.classes:
            return False
        for base in facts.classes[cls_name]:
            if not re.fullmatch(r"[\w.]+", base) or self.project.replaced(module, base):
                return True
            target = self.project.resolve(module, base)
            if target is None:
                continue
            if target[0] == "external":
                if _HTTP_ERROR.match(target[1]):
                    return True
            elif target[0] == "internal" and self._is_auth_exc_class(
                target[1], target[2], seen | {key}
            ):
                return True
        return False

    def _harmless_handler_ref(self, module: str, ref: Node | None) -> bool:
        if ref is None:
            return False
        if ref.type == "lambda":
            return _harmless_exc_handler(ref)
        name = _name(ref)
        if not re.fullmatch(r"[\w.]+", name) or self.project.replaced(module, name):
            return False
        target = self.project.resolve(module, name)
        if not target or target[0] != "internal":
            return False
        node = _find_py_decl(self.root(target[1]), target[2])
        return _harmless_exc_handler(node)

    def root(self, module: str) -> Node | None:
        facts = self.project.facts(module)
        return _parse(facts.source_bytes) if facts else None

    def library(self, module: str, name: str) -> str:
        """The dotted library name that ``name`` surely is, or an empty string."""
        target = None if self.project.replaced(module, name) else self.project.resolve(module, name)
        return target[1] if target and target[0] == "external" else ""

    def marker(self, module: str, marker: str) -> bool:
        """Whether ``marker`` always applies and is FastAPI's own."""
        if (
            marker == "?"
            or marker.rsplit(".", 1)[-1] not in MARKERS
            or not re.fullmatch(r"[\w.]+", marker)
            or self.project.replaced(module, marker)
        ):
            return False
        target = self.project.resolve(module, marker)
        return bool(
            target is not None and target[0] == "external" and target[1].startswith("fastapi.")
        )

    # --- security schemes

    def scheme(self, module: str, text: str) -> str | None:
        """``refuses`` or ``optional`` for a scheme object, None for anything else."""
        return self.scheme_with_at(module, text)[0]

    def scheme_with_at(self, module: str, text: str) -> tuple[str | None, str]:
        """Like :meth:`scheme`, also returning ``module:line`` where the scheme is created."""
        at = ""
        if re.fullmatch(r"[\w.]+", text):
            target = self.project.resolve(module, text)
            if not target or target[0] != "internal" or self.project.replaced(module, text):
                return None, ""
            facts = self.project.facts(target[1])
            node = facts.string_const_nodes.get(target[2]) if facts else None
            module = target[1]
            if node is not None:
                at = f"{module}:{node.start_point[0] + 1}"
        else:
            stmts = _kids(_parse(text.encode()))
            node = _kids(stmts[0])[0] if len(stmts) == 1 and _kids(stmts[0]) else None
        if node is None or node.type != "call":
            return None, ""
        return self.built(module, _name(_f(node, "function")), _f(node, "arguments")), at

    def built(self, module: str, cls: str, args: Node | None, depth: int = 0) -> str | None:
        """What an object of class ``cls`` made with ``args`` does with a stranger."""
        named = _named(args)
        if "*" in named or self.flag_set or depth > 3:
            return None
        lib = self.library(module, cls)
        if lib:
            if re.match(r"fastapi\.security\.(base\.)?SecurityBase$", lib):
                return "no call" if depth else None
            plain = [a for a in _kids(args) if a.type not in {"keyword_argument", "comment"}]
            if not lib.startswith("fastapi.") or lib.rsplit(".", 1)[-1] not in SCHEMES:
                return None
            flag = named.get("auto_error")
            kind = flag.type if flag is not None else "true"
            return {"true": "refuses", "false": "optional"}.get(kind) if len(plain) < 2 else None
        target = self.project.resolve(module, cls)
        if not target or target[0] != "internal" or self.project.replaced(module, cls):
            return None
        facts = self.project.facts(target[1])
        bases = facts.classes.get(target[2], []) if facts else []
        node = _find_py_decl(self.root(target[1]), target[2])
        if len(bases) != 1 or node is None or node.type != "class_definition":
            return None
        if _FLAG_SET.search(_txt(node)):
            return None
        own: dict[str, Node | None] = {}
        for c in _kids(_f(node, "body")):
            if c.type in {"comment", "pass_statement"}:
                continue
            if (
                c.type == "expression_statement"
                and len(_kids(c)) == 1
                and _kids(c)[0].type == "string"
            ):
                continue
            d = _f(c, "definition") if c.type == "decorated_definition" else c
            if d is None or d.type != "function_definition":
                return None
            own[_txt(_f(d, "name"))] = d if d is c else None
        if own.keys() & {
            "auto_error",
            "__new__",
            "__getattribute__",
            "__getattr__",
            "__init_subclass__",
        }:
            return None
        made = args
        if "__init__" in own:
            plain = [a for a in _kids(args) if a.type not in {"keyword_argument", "comment"}]
            if plain:
                return None
            made = _safe_super_init_args(own["__init__"])
            if made is None:
                return None
        got = self.built(target[1], bases[0], made, depth + 1)
        if "__call__" in own:
            return got if got == "refuses" and self.asks_base(own["__call__"]) else None
        return got

    def asks_base(self, call: Node | None) -> bool:
        """Whether ``__call__`` starts by asking the library, and never hides its refusal."""
        if call is None:
            return False
        params = [p for p in _kids(_f(call, "parameters")) if p.type != "comment"]
        if len(params) < 2:
            return False
        req_name = _param_name(params[1])
        body = [n for n in _kids(_f(call, "body")) if n.type != "comment"]
        if body and body[0].type == "expression_statement" and _kids(body[0])[0].type == "string":
            body = body[1:]
        first = body[0] if body else None
        if first is not None and first.type == "try_statement":
            rest = _kids(first)[1:]
            if any(n.type != "except_clause" or not only_raises(n) for n in rest):
                return False
            first = _kids(_f(first, "body"))[0]
        if first is None or first.type not in {"return_statement", "expression_statement"}:
            return False
        expr: Node | None = _kids(first)[0] if _kids(first) else None
        if expr is not None and expr.type == "assignment":
            expr = _f(expr, "right")
        if expr is None or expr.type != "await" or _kids(expr)[0].type != "call":
            return False
        call_node = _kids(expr)[0]
        m = _SUPER.match(_name(_f(call_node, "function")))
        if not (m and m[2] == "__call__"):
            return False
        call_args = [a for a in _kids(_f(call_node, "arguments")) if a.type != "comment"]
        return (
            len(call_args) == 1
            and call_args[0].type == "identifier"
            and _txt(call_args[0]) == req_name
        )

    # --- functions

    def _is_overridden(self, module: str, text: str) -> bool:
        if ("*", "*") in self.overridden:
            return True
        if not self.overridden or not re.fullmatch(r"[\w.]+", text):
            return False
        target = self.project.resolve(module, text)
        return bool(
            target and target[0] == "internal" and (target[1], target[2]) in self.overridden
        )

    def refuses(
        self, module: str, text: str, path: frozenset[tuple[str, str]] = frozenset()
    ) -> bool:
        """Whether ``Depends(text)`` never lets a caller without a login through."""
        return self.refuses_with_evidence(module, text, path)[0]

    def refuses_with_evidence(
        self, module: str, text: str, path: frozenset[tuple[str, str]] = frozenset()
    ) -> tuple[bool, str]:
        """Like :meth:`refuses`, also returning ``module:line`` of the refusal or scheme."""
        if self.bad_exception_handler or self._is_overridden(module, text):
            return False, ""
        kind, scheme_at = self.scheme_with_at(module, text)
        if kind is not None:
            # An object without ``__call__`` stops FastAPI from starting: nobody gets in.
            return (True, scheme_at) if kind in {"refuses", "no call"} else (False, "")
        found = self.function(module, text)
        if found is None or found in path:
            return False, ""
        if found not in self.proven:
            fn = self.project.facts(found[0]).functions[found[1]]
            out, ev = False, ""
            for marker, dep, where in self.project.function_dependencies(found[0], fn):
                if self.marker(where, marker):
                    dep_ok, dep_ev = self.refuses_with_evidence(where, dep, path | {found})
                    if dep_ok:
                        out, ev = True, dep_ev
                        break
            if not out:
                out, ev = DependencyReader(self).refuses_with_evidence(*found)
            if path and not out:
                return False, ""
            self.proven[found] = out
            self.proven_at[found] = ev if out else ""
        return self.proven[found], self.proven_at.get(found, "")

    def function(self, module: str, text: str) -> tuple[str, str] | None:
        """The one undecorated project function that ``text`` names."""
        if not re.fullmatch(r"[\w.]+", text) or self.project.replaced(module, text):
            return None
        target = self.project.resolve(module, text)
        facts = self.project.facts(target[1]) if target and target[0] == "internal" else None
        fn = facts.functions.get(target[2]) if facts else None
        return (target[1], target[2]) if fn is not None and not fn.decorator_texts else None

    def keeps_signature(self, module: str, decorators: list[str]) -> bool:
        """Whether FastAPI still sees the handler's own parameters below ``decorators``."""
        for text in decorators:
            name = re.sub(r"\s+", "", re.split(r"[(#]", text, maxsplit=1)[0])
            if self.project.replaced(module, name):
                return False
            target = self.project.resolve(module, name)
            if target and target[0] == "internal":
                node = _find_py_decl(self.root(target[1]), target[2])
                if (
                    node is None
                    or not re.search(r"\b(wraps|update_wrapper)\(", _txt(node))
                    or re.search(r"\b__signature__\b", _txt(node))
                ):
                    return False
            elif target and target[0] == "external":
                if not _NEUTRAL_DECORATORS.match(target[1]):
                    return False
            else:
                return False
        return True


def _safe_super_init_args(init: Node | None) -> Node | None:
    """Return ``super().__init__()`` args when splat-free and ``auto_error`` is absent/True."""
    if init is None:
        return None
    body = _f(init, "body")
    calls = [
        n
        for n in _walk(body)
        if n.type == "call" and (m := _SUPER.match(_name(_f(n, "function")))) and m[2] == "__init__"
    ]
    if len(calls) != 1:
        return None
    # Require the super().__init__ call to be an unconditional top-level statement in __init__.
    top = [_kids(s)[0] for s in _kids(body) if s.type == "expression_statement" and _kids(s)]
    if calls[0] not in top:
        return None
    inner = _f(calls[0], "arguments")
    named = _named(inner)
    if "*" in named:
        return None
    flag = named.get("auto_error")
    if flag is not None and flag.type != "true":
        return None
    return inner


def _harmless_exc_handler(fn_node: Node | None) -> bool:
    if fn_node is None:
        return False
    params = [p for p in _kids(_f(fn_node, "parameters")) if p.type != "comment"]
    if len(params) < 2:
        return False
    exc_param = _param_name(params[1])
    if fn_node.type == "lambda":
        return _harmless_response(_f(fn_node, "body"), exc_param)
    if fn_node.type != "function_definition":
        return False
    body = _f(fn_node, "body")
    returns = [n for n in _walk(body) if n.type == "return_statement"]
    raises = [n for n in _walk(body) if n.type == "raise_statement"]
    if not returns and not raises:
        return False
    return all(_harmless_response(_kids(r)[0] if _kids(r) else None, exc_param) for r in returns)


def _harmless_response(expr: Node | None, exc_param: str) -> bool:
    if expr is None or expr.type != "call":
        return False
    args = _f(expr, "arguments")
    named = _named(args)
    if "*" in named:
        return False
    plain = [a for a in _kids(args) if a.type not in {"keyword_argument", "comment"}]
    status_node = named.get("status_code") or (plain[1] if len(plain) >= 2 else None)
    if status_node is None:
        return False
    if status_node.type == "attribute" and _name(status_node) == f"{exc_param}.status_code":
        return True
    if status_node.type == "integer":
        try:
            return int(_txt(status_node)) >= 400
        except ValueError:
            return False
    return False


def only_raises(n: Node) -> bool:
    """Whether an ``except`` clause always ends in ``raise``."""
    body = [c for c in _kids(_kids(n)[-1]) if c.type != "comment"]
    return (
        bool(body)
        and body[-1].type == "raise_statement"
        and not any(
            c.type in {"return_statement", "break_statement", "continue_statement", "yield"}
            for c in _walk(n)
        )
    )


class DependencyReader(PythonReader):
    """Runs a dependency for a caller whose optional login is missing."""

    def __init__(self, logins: FastApiLogins) -> None:
        super().__init__()
        self.logins = logins

    def refuses(self, module: str, name: str) -> bool:
        return self.refuses_with_evidence(module, name)[0]

    def refuses_with_evidence(self, module: str, name: str) -> tuple[bool, str]:
        target = self.logins.project.guard_target(name, module)
        if target is None or target.kind != "function":
            return False, ""
        ctx = _ResolveContext(self.logins.project.guard_target, EXPRESS_SEMANTICS)
        outs, _ = self.analyze_function(target, GuardRef(name, module), ctx, 0)
        ok = "refused_auth" in outs and set(outs) <= {"refused_auth", "stopped_non_auth"}
        return ok, (ctx.refusals[0] if ok and ctx.refusals else "")

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        try:
            self.enter(guard.file_path, guard.name)
            return "continue"
        except RecursionError:
            return "unresolved"
        except _Exit as left:
            how, val = left.args
            try:
                out = self.refuse(bool(val.data)) if how == "throw" else "unresolved"
                if out == "refused_auth":
                    self.refusal_at = val.at
                return out
            except _Exit:
                return "unresolved"

    def enter(self, module: str, name: str) -> Val:
        """Call a dependency as FastAPI does: what its parameters depend on runs first."""
        target = self.logins.project.guard_target(name, module)
        if target is None or target.kind != "function" or len(self.stack) > 4:
            raise _Exit("unresolved", CMP)
        node = _find_py_decl(self.logins.root(target.file_path), target.symbol or "")
        if node is None or node.type != "function_definition":
            raise _Exit("unresolved", CMP)
        params = {_param_name(p): p for p in _kids(_f(node, "parameters"))}
        given = {pname: self.value(target.file_path, p) for pname, p in params.items()}
        if _NO_LOGIN in given.values():
            # The same login by another way: ``token: str | None = Query(None)``.
            for pname, p in params.items():
                if given[pname] == UNKNOWN and self.other_token(target.file_path, pname, p):
                    given[pname] = _NO_LOGIN
        self.stack.append((module, name))
        try:
            return self.run((node, self.env.new_child(), target.file_path), [Val("kw", given)])
        finally:
            self.stack.pop()

    def value(self, module: str, param: Node) -> Val:
        """What FastAPI passes for ``param``: only a login that is surely missing is known."""
        deps = self.logins.project.parameter_dependencies(module, param)
        if len(deps) == 1 and self.logins.marker(deps[0][2], deps[0][0]):
            _marker, text, where = deps[0]
            fn_node = param.parent.parent if param.parent is not None else None
            if (
                where == module
                and fn_node is not None
                and (
                    self.logins.project.bound_locally(module, fn_node, _marker.split(".", 1)[0])
                    or self.logins.project.bound_locally(
                        module, fn_node, re.split(r"[.(]", text, maxsplit=1)[0]
                    )
                )
            ):
                return UNKNOWN
            if self.logins._is_overridden(where, text):
                return UNKNOWN
            if self.logins.scheme(where, text) == "optional":
                return _NO_LOGIN
            if (fn := self.logins.function(where, text)) is not None:
                try:
                    return self.enter(*fn)
                except _Exit as left:
                    if left.args[0] == "throw":
                        raise
            return UNKNOWN
        kind = _name(_f(param, "type"))
        plain = not deps and re.fullmatch(r"[\w.]+", kind)
        if plain and _REQUESTS.match(self.logins.library(module, kind)):
            return Val("req", "")
        return UNKNOWN

    def other_token(self, module: str, name: str, param: Node) -> bool:
        made = _f(param, "value")
        if not _TOKEN.match(name) or made is None or made.type != "call":
            return False
        lib = self.logins.library(module, _name(_f(made, "function")))
        args = _kids(_f(made, "arguments"))
        return (
            bool(re.match(r"fastapi\.(param_functions\.)?(Query|Header|Cookie)$", lib))
            and bool(args)
            and args[0].type == "none"
        )

    def member(self, v: Val, key: str) -> Val:
        if v.kind == "req" and not v.data and key not in {"headers", "cookies"}:
            return UNKNOWN  # middleware may have put a guest there
        return super().member(v, key)

    def imported(self, name: str) -> Val:
        m = (
            _STATUS.match(self.logins.library(self.fp, name))
            if "." in name or "HTTP_" in name
            else None
        )
        return Val("lit", int(m[1])) if m else UNKNOWN

    def stmt(self, n: Node | None) -> None:
        if n is not None and n.type == "try_statement":
            body, *rest = _kids(n)
            if any(c.type != "except_clause" or not only_raises(c) for c in rest):
                raise _Exit("unresolved", CMP)
            return self.stmt(body)
        if n is not None and n.type == "raise_statement" and _kids(n):
            what = _kids(n)[0]
            line_at = f"{self.fp}:{n.start_point[0] + 1}" if self.fp else self.here
            prev_here = self.here
            self.here = line_at
            try:
                if what.type == "identifier" and self.env.get(_txt(what), UNKNOWN).kind == "err":
                    err = self.env[_txt(what)]
                    if err.data and not err.at and line_at:
                        err = replace(err, at=line_at)
                    raise _Exit("throw", err)
                if what.type == "call" and self.is_error(_f(what, "function")):
                    err = self.ev(what)
                    if err.kind == "err" and err.data and not err.at and line_at:
                        err = replace(err, at=line_at)
                    raise _Exit("throw", err)
            finally:
                self.here = prev_here
        return super().stmt(n)

    def is_error(self, fn: Node | None) -> bool:
        name = _name(fn)
        return name not in self.env and bool(_HTTP_ERROR.match(self.logins.library(self.fp, name)))

    def call(self, n: Node) -> Val:
        if self.is_error(_f(n, "function")):
            args = self.args(_f(n, "arguments"))
            kw = args.pop().data if args and args[-1].kind == "kw" else {}
            code = args[0] if args else kw.get("status_code", UNKNOWN)
            is_login = code.kind == "lit" and code.data in {401, 403}
            return Val("err", is_login, at=self.here if is_login else "")
        return super().call(n)
