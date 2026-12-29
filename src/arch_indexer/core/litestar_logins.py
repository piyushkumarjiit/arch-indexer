# SPDX-License-Identifier: FSL-1.1-ALv2
"""Which Litestar ``guards=[...]`` and ``opt`` rules refuse a caller who sends no login."""

from __future__ import annotations

import re
import sqlite3
from functools import cached_property
from pathlib import Path

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from arch_indexer.core.auth_resolver import (
    EXPRESS_SEMANTICS,
    UNDEF,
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
from arch_indexer.core.source_scope import is_test_path

_LIB = "litestar_security."
# Guard makers that never let the anonymous principal through (litestar-security 0.13).
_REFUSE = {
    f"requires_{n}"
    for n in ("authenticated", "assurance", "scope", "role", "capability", "tenant", "tenant_role")
}
_ANY, _ALL = {"requires_any_of", "requires_one_of"}, {"requires_all_of"}
_NO_LOGIN = Val("id", ("lit", None))
_ERRORS = {"NotAuthorizedException": True, "PermissionDeniedException": True}
_ERRORS |= {"HTTPException": False, "ClientException": False, "NotFoundException": False}
# Code that may give a caller without a login a user of its own.
_SCOPE_WRITE = re.compile(
    r"scope\.(?:update|setdefault)\("
    r"|scope\[[^\]\n]+\]\s*(?:\|\s*)?=(?!=)"
    r"|scope\s*\|="
    r"|\{[^}]*\*\*scope\b"
)
_AUTH_RES_ALIAS = re.compile(r"\bAuthenticationResult\s+as\s+([A-Za-z_]\w*)")
_AUTH_RES_ASSIGN = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:[\w.]+\.)?AuthenticationResult\b")
_MATTER_EXC_NAMES = {
    "NotAuthorizedException",
    "PermissionDeniedException",
    "ClientException",
    "HTTPException",
    "LitestarException",
    "Exception",
    "BaseException",
}
_MATTER_EXC_CODES = {
    "401",
    "403",
    "HTTP_401_UNAUTHORIZED",
    "HTTP_403_FORBIDDEN",
    "UNAUTHORIZED",
    "FORBIDDEN",
}
_UNRELATED_BUILTIN_EXCS = {
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BlockingIOError",
    "BrokenPipeError",
    "BufferError",
    "ChildProcessError",
    "ConnectionAbortedError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "DeprecationWarning",
    "EOFError",
    "FileExistsError",
    "FileNotFoundError",
    "FloatingPointError",
    "GeneratorExit",
    "IOError",
    "ImportError",
    "IndentationError",
    "IndexError",
    "InterruptedError",
    "IsADirectoryError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "ModuleNotFoundError",
    "NameError",
    "NotADirectoryError",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PermissionError",
    "ProcessLookupError",
    "RecursionError",
    "ReferenceError",
    "RuntimeError",
    "RuntimeWarning",
    "StopAsyncIteration",
    "StopIteration",
    "SyntaxError",
    "SystemError",
    "SystemExit",
    "TabError",
    "TimeoutError",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "UnicodeTranslateError",
    "UserWarning",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
}
_HTTP_4XX_5XX = re.compile(r"^HTTP_[45]\d\d_")
_NESTED = {"function_definition", "class_definition", "lambda"}


def _parse(src: bytes) -> Node:
    return Parser(Language(tspython.language())).parse(src).root_node


def _call(text: str) -> Node | None:
    root = _parse(text.encode())
    node = _kids(root)[0] if len(_kids(root)) == 1 else None
    node = _kids(node)[0] if node is not None and _kids(node) else None
    return node if node is not None and node.type == "call" else None


def _unwrap_parens(node: Node | None) -> Node | None:
    while node is not None and node.type == "parenthesized_expression" and _kids(node):
        node = _kids(node)[0]
    return node


def _walk_shallow(root: Node, skip_types: set[str]):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        if node is not root and node.type in skip_types:
            continue
        stack.extend(reversed(node.children))


def _node_at_line(root: Node, line: int) -> Node | None:
    """Find the innermost class or function definition containing 1-based ``line``."""
    if line <= 0:
        return None
    target_row = line - 1
    best: Node | None = None
    for n in _walk(root):
        if (
            n.type in {"function_definition", "class_definition"}
            and n.start_point[0] <= target_row <= n.end_point[0]
            and (best is None or n.start_byte >= best.start_byte)
        ):
            best = n
    return best


def _second_param_name(fn: Node) -> str | None:
    params = [p for p in _kids(_f(fn, "parameters")) if p.type != "comment"]
    if len(params) < 2:
        return None
    p = params[1]
    if p.type == "identifier":
        return _txt(p)
    if p.type in {"typed_parameter", "default_parameter", "typed_default_parameter"}:
        for c in _kids(p):
            if c.type == "identifier":
                return _txt(c)
    return None


def _attr_obj(attr: Node) -> str | None:
    obj = _f(attr, "object")
    return _txt(obj) if obj is not None and obj.type == "identifier" else None


def _mentions(root: Node, name: str):
    """Yield every place code names ``name``: a variable, an attribute, a keyword or a string."""
    for n in _walk(root):
        if n.type == "identifier" and _txt(n) == name:
            holder = n.parent
            is_attr = (
                holder is not None and holder.type == "attribute" and _f(holder, "attribute") == n
            )
            yield holder if is_attr else n
        elif n.type == "string" and _txt(n).strip("rbuRBU").strip("\"'") == name:
            yield n


def _class_of(node: Node) -> str:
    """Name of the class whose body runs ``node``, or an empty string."""
    up = node.parent
    while up is not None and up.type not in {"function_definition", "lambda"}:
        if up.type == "class_definition":
            return _txt(_f(up, "name"))
        up = up.parent
    return ""


class LitestarLogins:
    """Proves whether Litestar route guards or ``opt`` policies refuse anonymous callers."""

    def __init__(self, conn: sqlite3.Connection, repo_root: Path) -> None:
        # Imported here: the plugin imports this package.
        from arch_indexer.plugins.python_plugin import _ImportMap, _Resolver

        files = [
            {"path": str(p), "module": str(m or "")}
            for p, m in conn.execute("SELECT path, module FROM files WHERE language = 'python'")
        ]
        cache: dict[tuple[str, ...], bool] = {}
        parser = Parser(Language(tspython.language()))
        names = _ImportMap.build(repo_root, files, cache)
        self.project = _Resolver(parser, repo_root, files, names.translate, cache)
        self.modules = {f["path"]: f["module"] for f in files}

    @cached_property
    def non_test_modules(self) -> list[tuple[str, bytes]]:
        out: list[tuple[str, bytes]] = []
        for p, m in self.modules.items():
            if is_test_path(p):
                continue
            facts = self.project.facts(m)
            if facts is not None:
                out.append((m, facts.source_bytes))
        return out

    @cached_property
    def texts(self) -> list[str]:
        return [raw.decode("utf-8", "replace") for _, raw in self.non_test_modules]

    @cached_property
    def controller_names(self) -> set[str]:
        names: set[str] = set()
        for _, raw in self.non_test_modules:
            if b"class " not in raw:
                continue
            for n in _walk(_parse(raw)):
                if n.type == "class_definition":
                    name_n = _f(n, "name")
                    if name_n is not None:
                        names.add(_txt(name_n))
        return names

    @cached_property
    def guests(self) -> bool:
        if any(_SCOPE_WRITE.search(t) for t in self.texts):
            return True
        if not any("AuthenticationResult" in t for t in self.texts):
            return False
        aliases = {"AuthenticationResult"}
        for t in self.texts:
            aliases.update(_AUTH_RES_ALIAS.findall(t))
            aliases.update(_AUTH_RES_ASSIGN.findall(t))
        pat = re.compile(r"\b(?:" + "|".join(re.escape(a) for a in sorted(aliases)) + r")\s*\(")
        return any(pat.search(t) for t in self.texts)

    @cached_property
    def plugin(self) -> bool:
        """Whether the project turns ``opt={"auth": ...}`` policies on."""
        return any("SecurityPlugin(" in t and "litestar_security" in t for t in self.texts)

    def _owner(self, node: Node) -> str:
        """The class a mention of a setting belongs to, or an empty string for any class."""
        if node.type == "attribute":
            obj = _attr_obj(node)
            return obj if obj is not None and obj in self.controller_names else ""
        return _class_of(node) if node.type == "identifier" else ""

    def _with_subclasses(self, names: set[str]) -> frozenset[str]:
        queue = list(names)
        while queue:
            for sub in self.controller_subclasses.get(queue.pop(), ()):
                if sub not in names:
                    names.add(sub)
                    queue.append(sub)
        return frozenset(names)

    @cached_property
    def guard_mutations(self) -> tuple[bool, frozenset[str]]:
        """Return ``(all_cancelled, cancelled_controller_names)`` for ``guards``.

        Only ``guards=[...]`` and a plain ``guards = ...`` keep a guard list as written. Code that
        reaches the list in any other way may empty it.
        """
        owners: set[str] = set()
        for _, raw in self.non_test_modules:
            if b"guards" not in raw:
                continue
            for n in _mentions(_parse(raw), "guards"):
                holder = n.parent
                if n.type == "identifier" and (
                    not _class_of(n)
                    or (holder is not None and holder.type in {"keyword_argument", "assignment"})
                ):
                    continue
                call = holder.parent if holder is not None else None
                if n.type == "string" and (
                    call is None or _txt(_f(call, "function")) not in {"setattr", "delattr"}
                ):
                    continue
                owners.add(self._owner(n))
        return "" in owners, self._with_subclasses(owners - {""})

    @cached_property
    def controller_subclasses(self) -> dict[str, set[str]]:
        subclasses: dict[str, set[str]] = {}
        for _, raw in self.non_test_modules:
            if b"class " not in raw:
                continue
            for n in _walk(_parse(raw)):
                if n.type != "class_definition":
                    continue
                cls_n = _f(n, "name")
                supers = _f(n, "superclasses")
                if cls_n is None or supers is None:
                    continue
                cls_name = _txt(cls_n)
                for s in _kids(supers):
                    if s.type in {"identifier", "attribute"}:
                        base = re.sub(r"\s+", "", _txt(s)).rsplit(".", 1)[-1]
                        subclasses.setdefault(base, set()).add(cls_name)
        return subclasses

    @cached_property
    def exc_cancellations(self) -> tuple[bool, frozenset[str]]:
        """Return ``(all_cancelled, cancelled_controller_names)`` for ``exception_handlers``.

        Every mention must be a form this class can read and prove harmless; any other one may
        answer a refused caller with a success.
        """
        owners: set[str] = set()
        for mod, raw in self.non_test_modules:
            if b"exception_handlers" not in raw:
                continue
            for n in _mentions(_parse(raw), "exception_handlers"):
                if not self._exc_mention_harmless(mod, n):
                    owners.add(self._owner(n))
        return "" in owners, self._with_subclasses(owners - {""})

    def _exc_mention_harmless(self, mod: str, n: Node, seen: frozenset[str] = frozenset()) -> bool:
        holder = n.parent
        if holder is None or n.type == "string":
            return False
        if holder.type == "keyword_argument" and _f(holder, "name") == n:
            call = holder.parent.parent if holder.parent is not None else None
            if call is not None and call.parent is not None and call.parent.type == "decorator":
                return True  # one route only: ``route`` reads it
            return self._exc_dict_harmless(mod, _f(holder, "value"))
        if holder.type == "assignment" and _f(holder, "left") == n:
            value = _f(holder, "right")
            return value is None or value.type == "none" or self._exc_dict_harmless(mod, value)
        if holder.type == "assignment":  # a second name: every use of it must be harmless too
            alias = _f(holder, "left")
            if alias is None or alias.type != "identifier" or _txt(alias) in seen:
                return False
            root = n
            while root.parent is not None:
                root = root.parent
            seen |= {_txt(alias)}
            uses = [u for u in _mentions(root, _txt(alias)) if u != alias]
            return all(self._exc_mention_harmless(mod, u, seen) for u in uses)
        if holder.type == "subscript" and _f(holder, "value") == n:
            put = holder.parent
            return (
                put is not None
                and put.type == "assignment"
                and _f(put, "left") == holder
                and (
                    not self._exc_key_matters(mod, _f(holder, "subscript"))
                    or self._handler_harmless(mod, _f(put, "right"))
                )
            )
        if holder.type == "attribute" and _txt(_f(holder, "attribute")) == "update":
            call = holder.parent
            if call is None or call.type != "call" or _f(call, "function") != holder:
                return False
            args = [a for a in _kids(_f(call, "arguments")) if a.type != "comment"]
            return len(args) == 1 and self._exc_dict_harmless(mod, args[0])
        return False

    def _local(self, module: str, node: Node, name: str) -> bool:
        """Whether a function or class around ``node`` gives ``name`` its own meaning."""
        return node.parent is not None and self.project.bound_locally(
            module, node, name.split(".", 1)[0]
        )

    def _exc_key_matters(self, module: str, key: Node | None) -> bool:
        key = _unwrap_parens(key)
        if key is None:
            return True
        if key.type == "integer":
            return _txt(key) in {"401", "403"}
        if key.type == "tuple":
            return any(self._exc_key_matters(module, c) for c in _kids(key))
        if key.type in {"identifier", "attribute"}:
            txt = re.sub(r"\s+", "", _txt(key))
            tail = txt.rsplit(".", 1)[-1]
            if tail in _MATTER_EXC_NAMES or tail in _MATTER_EXC_CODES:
                return True
            if self.project.replaced(module, txt) or self._local(module, key, txt):
                return True
            target = self.project.resolve(module, txt)
            if target and target[0] == "external":
                ext_tail = target[1].rsplit(".", 1)[-1]
                return ext_tail in _MATTER_EXC_NAMES or ext_tail in _MATTER_EXC_CODES
            if target and target[0] == "internal":
                # Litestar looks a handler up by the class of the error and its parents, so a class
                # of this project never answers for one of Litestar's own errors.
                facts = self.project.facts(target[1])
                found = facts and _find_py_decl(_parse(facts.source_bytes), target[2] or "")
                return not (found and found.type == "class_definition")
            builtin = target is None and txt.removeprefix("builtins.") in _UNRELATED_BUILTIN_EXCS
            return not builtin
        return True

    def _exc_dict_harmless(self, module: str, val: Node | None) -> bool:
        val = _unwrap_parens(val)
        if val is None or val.type != "dictionary":
            return False
        for item in _kids(val):
            if item.type == "comment":
                continue
            if item.type != "pair":
                return False
            if self._exc_key_matters(module, _f(item, "key")) and not self._handler_harmless(
                module, _f(item, "value")
            ):
                return False
        return True

    def _handler_harmless(self, module: str, val: Node | None) -> bool:
        val = _unwrap_parens(val)
        if val is None:
            return False
        if val.type in {"identifier", "attribute"}:
            name = re.sub(r"\s+", "", _txt(val))
            if self._local(module, val, name):
                return False
            if self.library(module, name).startswith("litestar."):
                return True
            if self.project.replaced(module, name):
                return False
            target = self.project.resolve(module, name)
            if target and target[0] == "internal":
                facts = self.project.facts(target[1])
                if facts is None:
                    return False
                fn = _find_py_decl(_parse(facts.source_bytes), target[2] or "")
                if fn is None or fn.type != "function_definition":
                    return False
                return self._fn_handler_harmless(target[1], fn)
            return False
        if val.type == "lambda":
            exc_param = _second_param_name(val)
            body = _f(val, "body")
            if body is not None and self._exc_mutated(body, exc_param):
                exc_param = None
            return self._expr_is_harmless_response(body, exc_param)
        return False

    @staticmethod
    def _exc_mutated(root: Node, exc_param: str | None) -> bool:
        if not exc_param:
            return False
        skip = _NESTED
        for n in _walk_shallow(root, skip):
            if n.type in {"assignment", "augmented_assignment", "named_expression"}:
                left = _f(n, "left") if n.type != "named_expression" else _f(n, "name")
                if left is not None and (
                    (left.type == "identifier" and _txt(left) == exc_param)
                    or (left.type == "attribute" and _attr_obj(left) == exc_param)
                ):
                    return True
            elif n.type == "delete_statement":
                for c in _kids(n):
                    if (c.type == "identifier" and _txt(c) == exc_param) or (
                        c.type == "attribute" and _attr_obj(c) == exc_param
                    ):
                        return True
            elif n.type == "call":
                fn = _f(n, "function")
                if fn is not None and _txt(fn) == "setattr":
                    args = [a for a in _kids(_f(n, "arguments")) if a.type != "comment"]
                    if args and args[0].type == "identifier" and _txt(args[0]) == exc_param:
                        return True
        return False

    def _fn_handler_harmless(self, module: str, fn: Node) -> bool:
        exc_param = _second_param_name(fn)
        body = _f(fn, "body")
        if body is None:
            return False
        if self._exc_mutated(body, exc_param):
            exc_param = None
        has_exit = False
        for n in _walk_shallow(body, _NESTED):
            if n.type == "try_statement":
                return False
            if n.type == "return_statement":
                has_exit = True
                ret = _kids(n)[0] if _kids(n) else None
                if not self._expr_is_harmless_response(ret, exc_param):
                    return False
            elif n.type == "raise_statement":
                has_exit = True
        return has_exit

    def _expr_is_harmless_response(self, expr: Node | None, exc_param: str | None) -> bool:
        expr = _unwrap_parens(expr)
        if expr is None:
            return False
        if expr.type == "conditional_expression":
            kids = _kids(expr)
            if len(kids) != 3:
                return False
            return self._expr_is_harmless_response(
                kids[0], exc_param
            ) and self._expr_is_harmless_response(kids[2], exc_param)
        if expr.type != "call":
            return False
        fn_txt = re.sub(r"\s+", "", _txt(_f(expr, "function")))
        if not fn_txt.rsplit(".", 1)[-1].endswith("Response"):
            return False
        args = [a for a in _kids(_f(expr, "arguments")) if a.type != "comment"]
        sc_node: Node | None = None
        pos_count = 0
        for arg in args:
            if arg.type == "keyword_argument":
                if _txt(_f(arg, "name")) == "status_code":
                    sc_node = _f(arg, "value")
            elif arg.type in {"list_splat", "dictionary_splat"}:
                return False
            else:
                if pos_count == 1:
                    sc_node = arg
                pos_count += 1
        return self._status_is_harmless(sc_node, exc_param)

    @staticmethod
    def _status_is_harmless(sc: Node | None, exc_param: str | None) -> bool:
        sc = _unwrap_parens(sc)
        if sc is None:
            return False
        if sc.type == "integer":
            try:
                return int(_txt(sc)) >= 400
            except ValueError:
                return False
        if sc.type in {"identifier", "attribute"}:
            txt = re.sub(r"\s+", "", _txt(sc))
            tail = txt.rsplit(".", 1)[-1]
            if _HTTP_4XX_5XX.match(tail):
                return True
            if exc_param and sc.type == "attribute":
                obj = _txt(_f(sc, "object"))
                attr = _txt(_f(sc, "attribute"))
                return obj == exc_param and attr in {"status_code", "status"}
            return False
        if sc.type == "call" and exc_param and _txt(_f(sc, "function")) == "getattr":
            gargs = [a for a in _kids(_f(sc, "arguments")) if a.type != "comment"]
            if (
                len(gargs) in {2, 3}
                and _txt(gargs[0]) == exc_param
                and _txt(gargs[1]).strip("\"'") in {"status_code", "status"}
            ):
                if len(gargs) == 2:
                    return True
                d = gargs[2]
                if d.type == "integer":
                    try:
                        return int(_txt(d)) >= 400
                    except ValueError:
                        return False
        return False

    def route(self, path: str, decorator: str, owner: str, line: int = 0) -> bool:
        """Whether a stranger is refused by the route's guards, or those of its controller."""
        return self.route_with_evidence(path, decorator, owner, line)[0]

    def route_with_evidence(
        self, path: str, decorator: str, owner: str, line: int = 0
    ) -> tuple[bool, dict[str, str]]:
        """Like :meth:`route`, also returning ``{auth_symbol: 'file:line'}``."""
        all_g_mut, _ = self.guard_mutations
        all_e_mut, ctrl_e_mut = self.exc_cancellations
        if all_g_mut or all_e_mut:
            return False, {}
        cls_name = owner.rsplit(".", 1)[-1] if owner else ""
        if cls_name and cls_name in ctrl_e_mut:
            return False, {}

        module = self.modules.get(path, "")
        call = _call(decorator.strip().lstrip("@"))
        args = _kids(_f(call, "arguments"))
        for arg in args:
            if (
                arg.type == "keyword_argument"
                and _txt(_f(arg, "name")) == "exception_handlers"
                and not self._exc_dict_harmless(module, _f(arg, "value"))
            ):
                return False, {}

        facts = self.project.facts(module)
        route_node = _node_at_line(_parse(facts.source_bytes), line) if facts else None
        kw_nodes = _route_kw_nodes(route_node, decorator)

        for arg in args:
            key, value = _txt(_f(arg, "name")), _f(arg, "value")
            if arg.type != "keyword_argument" or value is None:
                continue
            if key == "guards":
                real_guards = kw_nodes.get("guards") or value
                guard_path = path if "guards" in kw_nodes else ""
                ok, ev_map = self.any_refuses_with_evidence(
                    module, real_guards, route_node, guard_path
                )
                if ok:
                    return True, ev_map
            if key == "opt" and value.type == "dictionary" and self.policy(module, value):
                opt_node = kw_nodes.get("opt")
                ev = (
                    f"{path}:{opt_node.start_point[0] + 1}" if opt_node is not None and path else ""
                )
                return True, {"opt:auth": ev}
        if bool(cls_name):
            return self.class_refuses_with_evidence(module, cls_name)
        return False, {}

    def class_refuses(self, module: str, cls: str) -> bool:
        """Whether the controller's one ``guards = [...]`` refuses."""
        return self.class_refuses_with_evidence(module, cls)[0]

    def class_refuses_with_evidence(self, module: str, cls: str) -> tuple[bool, dict[str, str]]:
        """Like :meth:`class_refuses`, also returning ``{auth_symbol: 'file:line'}``."""
        all_g_mut, ctrl_g_mut = self.guard_mutations
        all_e_mut, ctrl_e_mut = self.exc_cancellations
        if all_g_mut or all_e_mut or cls in ctrl_g_mut or cls in ctrl_e_mut:
            return False, {}
        facts = self.project.facts(module)
        if facts is None or cls in facts.rebound:
            return False, {}
        root = _parse(facts.source_bytes)
        for n in _walk(root):
            if n.type == "class_definition" and _txt(_f(n, "name")) == cls:
                body = _f(n, "body")
                if body is None:
                    return False, {}
                sets = [
                    _f(kid.children[0], "right")
                    for kid in _kids(body)
                    if kid.type == "expression_statement"
                    and kid.children[0].type == "assignment"
                    and _txt(_f(kid.children[0], "left")) == "guards"
                ]
                named = [
                    m
                    for m in _walk_shallow(body, _NESTED)
                    if m.type == "identifier"
                    and _txt(m) == "guards"
                    and m.parent is not None
                    and m.parent.type not in {"keyword_argument", "attribute"}
                ]
                if len(sets) == len(named) == 1 and sets[0] is not None:
                    path = self.project.paths.get(module, "")
                    return self.any_refuses_with_evidence(module, sets[0], sets[0], path)
                return False, {}
        return False, {}

    def any_refuses(self, module: str, guards: Node, scope_node: Node | None = None) -> bool:
        return self.any_refuses_with_evidence(module, guards, scope_node)[0]

    def any_refuses_with_evidence(
        self, module: str, guards: Node, scope_node: Node | None = None, path: str = ""
    ) -> tuple[bool, dict[str, str]]:
        if guards.type not in {"list", "tuple"}:
            return False, {}
        ev_map: dict[str, str] = {}
        proven = False
        for g in _kids(guards):
            ok, ev = GuardReader(self, scope_node).refuses_with_evidence(module, g, path)
            if ok:
                proven = True
                sym = re.sub(r"\s+", "", _txt(g)).split("(", 1)[0].rsplit(".", 1)[-1]
                if sym and sym not in ev_map:
                    ev_map[sym] = ev
        return proven, ev_map

    def policy(self, module: str, opt: Node) -> bool:
        """``opt={"auth": required("session")}``, a rule of the litestar-security plugin."""
        pairs = [p for p in _kids(opt) if p.type == "pair"]
        if len(pairs) != len([p for p in _kids(opt) if p.type != "comment"]) or not self.plugin:
            return False
        named = [_f(p, "value") for p in pairs if _txt(_f(p, "key")).strip("\"'") == "auth"]
        if len(named) != 1 or named[0] is None or named[0].type != "call":
            return False
        return self._policy_refuses(module, named[0])

    def _policy_refuses(self, module: str, node: Node) -> bool:
        if node.type == "string":
            val = _txt(node).strip("\"'").strip().lower()
            return bool(val) and val not in {"anonymous", "public", "none", "guest", "*"}
        if node.type != "call":
            return False
        lib = self.library(module, re.sub(r"\s+", "", _txt(_f(node, "function"))))
        if not lib.startswith(_LIB):
            return False
        short = lib.rsplit(".", 1)[-1]
        if short == "required":
            return True
        args = [a for a in _kids(_f(node, "arguments")) if a.type != "comment"]
        if any(a.type in {"list_splat", "dictionary_splat"} for a in args):
            return False
        if short == "any_of":
            return bool(args) and all(self._policy_refuses(module, a) for a in args)
        if short == "all_of":
            return bool(args) and any(self._policy_refuses(module, a) for a in args)
        return False

    def library(self, module: str, name: str) -> str:
        """The dotted library name that ``name`` surely is, or an empty string."""
        target = None if self.project.replaced(module, name) else self.project.resolve(module, name)
        return target[1] if target and target[0] == "external" else ""


def _route_kw_nodes(route_node: Node | None, decorator: str) -> dict[str, Node]:
    """Return ``{kw_name: value_node}`` from the matching decorator in ``route_node``."""
    if route_node is None:
        return {}
    dec_parent = route_node.parent if route_node.type != "decorated_definition" else route_node
    if dec_parent is None or dec_parent.type != "decorated_definition":
        return {}
    target_txt = re.sub(r"\s+", "", decorator.strip().lstrip("@"))
    for dec in _kids(dec_parent)[:-1]:
        call = _kids(dec)[0] if _kids(dec) else None
        if call is None or call.type != "call":
            continue
        if re.sub(r"\s+", "", _txt(call)) == target_txt:
            out: dict[str, Node] = {}
            for arg in _kids(_f(call, "arguments")):
                if arg.type == "keyword_argument" and (v := _f(arg, "value")) is not None:
                    out[_txt(_f(arg, "name"))] = v
            return out
    return {}


class GuardReader(PythonReader):
    """Runs a guard with ``(connection, handler)`` for a caller without a login."""

    def __init__(self, logins: LitestarLogins, scope_node: Node | None = None) -> None:
        super().__init__()
        self.logins = logins
        self.scope_node = scope_node

    def refuses(self, module: str, guard: Node) -> bool:
        return self.refuses_with_evidence(module, guard)[0]

    def refuses_with_evidence(self, module: str, guard: Node, path: str = "") -> tuple[bool, str]:
        self.guard = guard
        ref = GuardRef(_txt(guard), module)
        ctx = _ResolveContext(self.logins.project.guard_target, EXPRESS_SEMANTICS)
        outs, _ = self.analyze_function(ResolvedTarget("guard"), ref, ctx, 0)
        ok = "refused_auth" in outs and set(outs) <= {"refused_auth", "stopped_non_auth"}
        if not ok:
            return False, ""
        if ctx.refusals:
            mod, sep, ln = ctx.refusals[0].rpartition(":")
            fp = self.logins.project.paths.get(mod, "")
            return True, (f"{fp}:{ln}" if sep and fp and ln.isdigit() else "")
        return True, (f"{path}:{guard.start_point[0] + 1}" if path else "")

    def one_path(self, target: ResolvedTarget, guard: GuardRef) -> str:
        try:
            self.fp = guard.file_path
            self.ask(self.guard_of(self.guard))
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

    def guard_of(self, n: Node) -> Val:
        """The guard an expression stands for; a call is a guard factory."""
        if n.type == "call":
            fn_name = re.sub(r"\s+", "", _txt(_f(n, "function"))).split(".", 1)[0]
            if self.scope_node is not None and self.logins.project.bound_locally(
                self.fp, self.scope_node, fn_name
            ):
                raise _Exit("unresolved", UNDEF)
            return self.ev(n)
        name = re.sub(r"\s+", "", _txt(n))
        if not re.fullmatch(r"[\w.]+", name):
            raise _Exit("unresolved", UNDEF)
        if self.scope_node is not None and self.logins.project.bound_locally(
            self.fp, self.scope_node, name.split(".", 1)[0]
        ):
            raise _Exit("unresolved", UNDEF)
        target = self.ctx.resolve_name(name, self.fp)
        if target is None or target.kind != "function":
            raise _Exit("unresolved", UNDEF)
        return Val("function", target)

    def ask(self, guard: Val) -> None:
        """Litestar calls ``guard(connection, handler)``."""
        if guard.kind == "rule":
            self.no_login(guard.data)
            return
        fn = guard.data[0] if guard.kind == "fn" else None
        if guard.kind == "function":
            facts = self.logins.project.facts(guard.data.file_path)
            if facts is None:
                raise _Exit("unresolved", UNDEF)
            fn = _find_py_decl(_parse(facts.source_bytes), guard.data.symbol or "")
        if fn is None or fn.type != "function_definition":
            raise _Exit("unresolved", UNDEF)
        params = [p for p in _kids(_f(fn, "parameters")) if p.type != "comment"]
        plain = {"identifier", "typed_parameter", "default_parameter", "typed_default_parameter"}
        if len(params) < 2 and all(p.type in plain and "*" not in _txt(p) for p in params):
            self.no_login(True)  # the call itself fails, so nobody gets in
        self.invoke(guard, [Val("req", ""), UNKNOWN])

    def no_login(self, refused: bool) -> None:
        if refused:
            self.seen.add("id")
            raise _Exit("throw", Val("err", True))

    def member(self, v: Val, key: str) -> Val:
        if v.kind == "req" and v.data in {"", "scope"} and key in {"user", "auth"}:
            return UNKNOWN if self.logins.guests else _NO_LOGIN
        if v.kind == "req" and not v.data and key not in {"headers", "cookies", "scope"}:
            return UNKNOWN
        if v.kind == "req" and v.data == "scope":
            return UNKNOWN
        return super().member(v, key)

    def stmt(self, n: Node | None) -> None:
        if n is not None and n.type == "try_statement":
            raise _Exit("unresolved", UNDEF)
        if n is not None and n.type == "raise_statement":
            if _kids(n):
                what = _kids(n)[0]
                made = _f(what, "function") if what.type == "call" else what
                lib = self.logins.library(self.fp, re.sub(r"\s+", "", _txt(made)))
                short = lib.rsplit(".", 1)[-1]
                if lib.startswith("litestar.") and short in _ERRORS:
                    args = _f(what, "arguments")
                    named = {_txt(_f(a, "name")): _txt(_f(a, "value")) for a in _kids(args)}
                    code = named.get("status_code", "")
                    is_login = _ERRORS[short] or code in {"401", "403"}
                    line_at = f"{self.fp}:{n.start_point[0] + 1}" if self.fp else self.here
                    raise _Exit("throw", Val("err", is_login, at=line_at if is_login else ""))
            raise _Exit("throw", Val("err", False))
        super().stmt(n)

    def call(self, n: Node) -> Val:
        name = re.sub(r"\s+", "", _txt(_f(n, "function")))
        lib = self.logins.library(self.fp, name) if re.fullmatch(r"[\w.]+", name) else ""
        short = lib.rsplit(".", 1)[-1]
        if lib.startswith(_LIB) and name.split(".", 1)[0] not in self.env:
            if short in _REFUSE:
                return Val("rule", True)
            if short in _ANY | _ALL:
                got = [self.guard_of(a) for a in _kids(_f(n, "arguments")) if a.type != "comment"]
                rules = [g.kind == "rule" and g.data for g in got]
                return Val("rule", bool(rules) and (all if short in _ANY else any)(rules))
        return super().call(n)
