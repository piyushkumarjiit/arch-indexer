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
    r"|scope\[[^\]\n]+\]\s*=(?!=)"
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
_GUARD_MUT_METHODS = {"clear", "pop", "remove"}
_EXC_CALLS = {"Litestar", "Router", "AppConfig"}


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


def _guards_target_obj(node: Node | None) -> tuple[bool, str | None]:
    """If ``node`` is ``<x>.guards`` or ``<x>.guards[...]``, return ``(True, x_ident_or_None)``."""
    if node is None:
        return False, None
    if node.type == "subscript":
        node = _f(node, "value")
    if node is not None and node.type == "attribute" and _txt(_f(node, "attribute")) == "guards":
        return True, _attr_obj(node)
    return False, None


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

    @cached_property
    def guard_mutations(self) -> tuple[bool, frozenset[str]]:
        """Return ``(all_cancelled, cancelled_controller_names)`` for ``.guards`` mutations."""
        all_cancelled = False
        cancelled: set[str] = set()
        ctrls = self.controller_names
        for _, raw in self.non_test_modules:
            if b".guards" not in raw:
                continue
            for n in _walk(_parse(raw)):
                hit, obj = False, None
                if n.type in {"assignment", "augmented_assignment"}:
                    hit, obj = _guards_target_obj(_f(n, "left"))
                elif n.type == "delete_statement":
                    for c in _kids(n):
                        hit, obj = _guards_target_obj(c)
                        if hit:
                            break
                elif n.type == "call":
                    fn = _f(n, "function")
                    if (
                        fn is not None
                        and fn.type == "attribute"
                        and _txt(_f(fn, "attribute")) in _GUARD_MUT_METHODS
                    ):
                        hit, obj = _guards_target_obj(_f(fn, "object"))
                if hit:
                    if obj is not None and obj in ctrls:
                        cancelled.add(obj)
                    else:
                        all_cancelled = True
        return all_cancelled, frozenset(cancelled)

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

    def _record_cancel(self, obj: str | None, cancelled: set[str]) -> bool:
        if obj is not None and obj in self.controller_names:
            cancelled.add(obj)
            return False
        return True

    @cached_property
    def exc_cancellations(self) -> tuple[bool, frozenset[str]]:
        """Return ``(all_cancelled, cancelled_controller_names)`` for ``exception_handlers``."""
        all_cancelled = False
        cancelled: set[str] = set()
        for mod, raw in self.non_test_modules:
            if b"exception_handlers" not in raw:
                continue
            root = _parse(raw)
            handler_vars = self._collect_exc_handler_vars(root)
            for n in _walk(root):
                if n.type == "call":
                    fn = _f(n, "function")
                    tail = re.sub(r"\s+", "", _txt(fn)).rsplit(".", 1)[-1]
                    if tail in _EXC_CALLS:
                        for arg in _kids(_f(n, "arguments")):
                            if (
                                arg.type == "keyword_argument"
                                and _txt(_f(arg, "name")) == "exception_handlers"
                                and not self._exc_dict_harmless(mod, _f(arg, "value"))
                            ):
                                all_cancelled = True
                    elif fn and fn.type == "attribute" and _txt(_f(fn, "attribute")) == "update":
                        recv = _f(fn, "object")
                        is_eh_attr = (
                            recv is not None
                            and recv.type == "attribute"
                            and _txt(_f(recv, "attribute")) == "exception_handlers"
                        )
                        is_eh_var = (
                            recv is not None
                            and recv.type == "identifier"
                            and _txt(recv) in handler_vars
                        )
                        if is_eh_attr or is_eh_var:
                            args = [a for a in _kids(_f(n, "arguments")) if a.type != "comment"]
                            if len(args) != 1 or not self._exc_dict_harmless(mod, args[0]):
                                obj = _attr_obj(recv) if is_eh_attr else None
                                all_cancelled |= self._record_cancel(obj, cancelled)
                elif n.type == "class_definition":
                    cls_name = _txt(_f(n, "name"))
                    body = _f(n, "body")
                    if body is None:
                        continue
                    for node in _walk_shallow(
                        body, {"function_definition", "class_definition", "lambda"}
                    ):
                        if node.type == "assignment":
                            left = _f(node, "left")
                            if left is not None and _txt(left) == "exception_handlers":
                                if not self._exc_dict_harmless(mod, _f(node, "right")):
                                    cancelled.add(cls_name)
                            elif left is not None and left.type == "subscript":
                                val = _f(left, "value")
                                if (
                                    val is not None
                                    and val.type == "identifier"
                                    and _txt(val) == "exception_handlers"
                                    and self._exc_key_matters(mod, _f(left, "subscript"))
                                    and not self._handler_harmless(mod, _f(node, "right"))
                                ):
                                    cancelled.add(cls_name)
                        elif node.type == "augmented_assignment":
                            left = _f(node, "left")
                            if (
                                left is not None
                                and left.type == "identifier"
                                and _txt(left) == "exception_handlers"
                            ):
                                cancelled.add(cls_name)
                        elif node.type == "call":
                            fn = _f(node, "function")
                            if (
                                fn is not None
                                and fn.type == "attribute"
                                and _txt(_f(fn, "attribute")) == "update"
                            ):
                                recv = _f(fn, "object")
                                if (
                                    recv is not None
                                    and recv.type == "identifier"
                                    and _txt(recv) == "exception_handlers"
                                ):
                                    args = [
                                        a
                                        for a in _kids(_f(node, "arguments"))
                                        if a.type != "comment"
                                    ]
                                    if len(args) != 1 or not self._exc_dict_harmless(mod, args[0]):
                                        cancelled.add(cls_name)
                elif n.type == "assignment":
                    left = _f(n, "left")
                    if (
                        left is not None
                        and left.type == "attribute"
                        and _txt(_f(left, "attribute")) == "exception_handlers"
                        and not self._inside_class_body(n)
                        and not self._exc_dict_harmless(mod, _f(n, "right"))
                    ):
                        all_cancelled |= self._record_cancel(_attr_obj(left), cancelled)
                    elif left is not None and left.type == "subscript":
                        val = _f(left, "value")
                        is_eh_attr = (
                            val is not None
                            and val.type == "attribute"
                            and _txt(_f(val, "attribute")) == "exception_handlers"
                        )
                        is_eh_var = (
                            val is not None
                            and val.type == "identifier"
                            and _txt(val) in handler_vars
                        )
                        if (
                            (is_eh_attr or is_eh_var)
                            and self._exc_key_matters(mod, _f(left, "subscript"))
                            and not self._handler_harmless(mod, _f(n, "right"))
                        ):
                            obj = _attr_obj(val) if is_eh_attr else None
                            all_cancelled |= self._record_cancel(obj, cancelled)
        subclasses = self.controller_subclasses
        queue = list(cancelled)
        while queue:
            cur = queue.pop()
            for sub in subclasses.get(cur, ()):
                if sub not in cancelled:
                    cancelled.add(sub)
                    queue.append(sub)
        return all_cancelled, frozenset(cancelled)

    @staticmethod
    def _inside_class_body(node: Node) -> bool:
        p = node.parent
        return (
            p is not None
            and p.type == "expression_statement"
            and p.parent is not None
            and p.parent.type == "block"
            and p.parent.parent is not None
            and p.parent.parent.type == "class_definition"
        )

    @staticmethod
    def _collect_exc_handler_vars(root: Node) -> set[str]:
        out: set[str] = set()
        for n in _walk(root):
            if n.type == "assignment":
                left, right = _f(n, "left"), _f(n, "right")
                if (
                    left is not None
                    and left.type == "identifier"
                    and right is not None
                    and right.type == "attribute"
                    and _txt(_f(right, "attribute")) == "exception_handlers"
                ):
                    out.add(_txt(left))
        return out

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
            if self.project.replaced(module, txt):
                return True
            target = self.project.resolve(module, txt)
            if target and target[0] == "external":
                ext_tail = target[1].rsplit(".", 1)[-1]
                return ext_tail in _MATTER_EXC_NAMES or ext_tail in _MATTER_EXC_CODES
            if target is None and txt.removeprefix("builtins.") in _UNRELATED_BUILTIN_EXCS:
                return False
            return True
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
        skip = {"function_definition", "class_definition", "lambda"}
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
        for n in _walk_shallow(body, {"function_definition", "class_definition", "lambda"}):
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
        all_g_mut, _ = self.guard_mutations
        all_e_mut, ctrl_e_mut = self.exc_cancellations
        if all_g_mut or all_e_mut:
            return False
        cls_name = owner.rsplit(".", 1)[-1] if owner else ""
        if cls_name and cls_name in ctrl_e_mut:
            return False

        module = self.modules.get(path, "")
        call = _call(decorator.strip().lstrip("@"))
        args = _kids(_f(call, "arguments"))
        for arg in args:
            if (
                arg.type == "keyword_argument"
                and _txt(_f(arg, "name")) == "exception_handlers"
                and not self._exc_dict_harmless(module, _f(arg, "value"))
            ):
                return False

        facts = self.project.facts(module)
        route_node = _node_at_line(_parse(facts.source_bytes), line) if facts else None

        for arg in args:
            key, value = _txt(_f(arg, "name")), _f(arg, "value")
            if arg.type != "keyword_argument" or value is None:
                continue
            if key == "guards" and self.any_refuses(module, value, route_node):
                return True
            if key == "opt" and value.type == "dictionary" and self.policy(module, value):
                return True
        return bool(cls_name) and self.class_refuses(module, cls_name)

    def class_refuses(self, module: str, cls: str) -> bool:
        """Whether the controller's one ``guards = [...]`` refuses."""
        all_g_mut, ctrl_g_mut = self.guard_mutations
        all_e_mut, ctrl_e_mut = self.exc_cancellations
        if all_g_mut or all_e_mut or cls in ctrl_g_mut or cls in ctrl_e_mut:
            return False
        facts = self.project.facts(module)
        if facts is None or cls in facts.rebound:
            return False
        root = _parse(facts.source_bytes)
        for n in _walk(root):
            if n.type == "class_definition" and _txt(_f(n, "name")) == cls:
                body = _f(n, "body")
                if body is None:
                    return False
                sets: list[Node | None] = []
                for node in _walk_shallow(body, {"function_definition", "class_definition", "lambda"}):
                    if node.type == "assignment":
                        left = _f(node, "left")
                        is_direct = (
                            node.parent is not None
                            and node.parent.type == "expression_statement"
                            and node.parent.parent == body
                        )
                        if is_direct and left is not None and _txt(left) == "guards":
                            sets.append(_f(node, "right"))
                        elif self._is_guards_ref(left):
                            return False
                    elif node.type == "augmented_assignment":
                        if self._is_guards_ref(_f(node, "left")):
                            return False
                    elif node.type == "delete_statement":
                        if any(self._is_guards_ref(c) for c in _kids(node)):
                            return False
                    elif node.type == "call":
                        fn = _f(node, "function")
                        if (
                            fn is not None
                            and fn.type == "attribute"
                            and _txt(_f(fn, "attribute")) in _GUARD_MUT_METHODS
                            and self._is_guards_ref(_f(fn, "object"))
                        ):
                            return False
                return (
                    len(sets) == 1
                    and sets[0] is not None
                    and self.any_refuses(module, sets[0], sets[0])
                )
        return False

    @staticmethod
    def _is_guards_ref(node: Node | None) -> bool:
        if node is None:
            return False
        if node.type == "subscript":
            node = _f(node, "value")
        return node is not None and node.type == "identifier" and _txt(node) == "guards"

    def any_refuses(self, module: str, guards: Node, scope_node: Node | None = None) -> bool:
        if guards.type not in {"list", "tuple"}:
            return False
        return any(GuardReader(self, scope_node).refuses(module, g) for g in _kids(guards))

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


class GuardReader(PythonReader):
    """Runs a guard with ``(connection, handler)`` for a caller without a login."""

    def __init__(self, logins: LitestarLogins, scope_node: Node | None = None) -> None:
        super().__init__()
        self.logins = logins
        self.scope_node = scope_node

    def refuses(self, module: str, guard: Node) -> bool:
        self.guard = guard
        ref = GuardRef(_txt(guard), module)
        ctx = _ResolveContext(self.logins.project.guard_target, EXPRESS_SEMANTICS)
        outs, _ = self.analyze_function(ResolvedTarget("guard"), ref, ctx, 0)
        return "refused_auth" in outs and set(outs) <= {"refused_auth", "stopped_non_auth"}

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
                return self.refuse(bool(val.data)) if how == "throw" else "unresolved"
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
                    raise _Exit("throw", Val("err", _ERRORS[short] or code in {"401", "403"}))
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
