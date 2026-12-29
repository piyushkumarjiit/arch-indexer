"""Flask code that runs before every guard, read for one question: may it sign a stranger in?

A short list of harmless shapes is accepted. Any other code counts as signing the stranger in.
"""

from __future__ import annotations

import builtins
import os
import re
import sys
from functools import cached_property
from pathlib import Path
from typing import Any

from tree_sitter import Node

from arch_indexer.core import auth_resolver as ar
from arch_indexer.core.auth_resolver import Val, _Exit, _f, _kids, _txt, _walk
from arch_indexer.core.source_scope import is_test_path

# An ``after_request`` hook signs a stranger in from the second request on.
_HOOKS = re.compile(r"(before|after)_(app_)?(first_)?request$|(app_)?url_value_preprocessor$")
# Classes whose methods Flask calls by itself, and the settings that name one.
_CALLED = re.compile(r"(session_interface|request_class|response_class)$")
_FLASK_BASE = re.compile(
    r"(flask|quart|werkzeug)\.([\w.]+\.)?(Blueprint|Scaffold|App|Request|Response)$|[\w.]*Flask(App)?$"
)
# Other ways into Flask's own request handling: its tables, signals and replaced methods.
_TABLES = re.compile(
    rb"(before|after)_request_funcs|url_value_preprocessors|\b(message_flashed|template_rendered"
    rb"|request_(started|finished|tearing_down)|got_request_exception|before_render_template"
    rb"|appcontext_(pushed|popped|tearing_down))\b|\.(((pre)?process|(full_)?dispatch|finalize)"
    rb"_(request|response)|(open|save|make_null)_session|make_response|request_context|handle_\w+)"
    rb"[ \t]*=(?!=)|[\"']((before|after)_(app_)?(first_)?(request)?|(app_)?url_value_preprocessor"
    rb"|session_interface)[\"']"
)
_HOOK_WORDS = re.compile(rb"_request\b|url_value_prep|session_interface|_class\b|\bclass\s")
# What may be done with an object called ``session``, whether it is Flask's or a database's.
_SESSION_USES = re.compile(
    r"(get|pop|clear|keys|items|values|permanent|modified|new|sid|add|add_all|commit|rollback|flush"
    r"|query|execute|scalars?|delete|close|remove|refresh|merge)$"
)
_SESSION = re.compile(r"flask\.(\w+\.)?session\b")
# The parts of Flask that leave the session alone; any other name in it is refused.
_FLASK_SAFE = re.compile(
    r"flask\.((globals|helpers|wrappers|app|blueprints|templating|json|sessions|views|typing|config)\b"
    r"(?!\.\w*(ctx|cv_)|$)|(session|request|g|current_app|redirect|url_for|abort|jsonify|flash|escape"
    r"|make_response|render_template(_string)?|send_\w+|get_flashed_messages"
    r"|has_\w+_context|stream_with_context|after_this_request|Flask|Blueprint|Request|Response|Config"
    r"|Markup|__version__)\b)"
)
_SIGN_IN = re.compile(
    r"(?i)(?!flask_login\.(utils\.)?(current_user|logout_user|\w+Mixin)\b|werkzeug\.security\b)"
    r".*(login|sign_?in|auth|security|principal|dance|social|oidc|saml|sso\b|ldap)"
)
# Library objects that project code hangs its own things on.
_CARRY = re.compile(
    r"flask\.(\w+\.)?(g|current_app(?!\.(config|logger)\b))\.|flask_login\.current_user\."
)
_DYNAMIC = re.compile(
    r"(eval|exec|globals|locals|vars|setattr|__import__|import_module|attrgetter|methodcaller"
    r"|run_path|run_module)\(|\w*[^\x00-\x7f]"
    r"|getattr\((?![\w.]+,\s*([\"'])(?!session)\w+\2\s*[,)])"
)
_ID_WRITE = re.compile(r"\.\s*(environ|cookies|authorization|session|_\w*user)\b|request\.headers")
_CREDENTIAL = re.compile(
    r"(?<![a-z])(auth(orization)?|jwt|api[-_]?key|remember)(?![a-z])|token(?![a-z])", re.I
)
_DEFINED = re.compile(rb"(?m)\b(?:def|class)\s+(\w+)|^[ \t]*(\w+)[ \t]*(?::.*)?=(?!=)")
_VIEW = re.compile(r"class\s+\w+\([^)]*(Resource|View)\b")  # Flask makes these objects, not code
_CODE = (".py", ".pyx", ".so", ".pyd")
# What a class that answers for the session itself would define.
_ANSWERS = re.compile(r"(get|pop|keys|items|values|__(?!init__)\w+__)$")
_VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}
_MAX_STEPS = 2000


def _around(n: Node, kind: str = "function_definition") -> Node | None:
    """The nearest function, or other ``kind`` of node, around ``n``."""
    up = n.parent
    while up is not None and up.type != kind:
        up = up.parent
    return up


# Calls that make a session, or a dict that may become one.
_SESSION_MADE = re.compile(r"(Session|Dict)$|^(session_class|dict)$")


def _login_key(key: Node | None) -> bool:
    raw = (key.text or b"").decode("utf-8", "replace") if key else ""
    text = re.sub(r"^[rRuUfFbB]+(?=['\"])", "", raw).strip("\"'")
    return bool(ar._PY_IDENTITY.match(f"session.{text}")) or text == "_user_id"


def _bad_key(key: Node | None) -> bool:
    prefixed = bool(key and not (key.text or b"").startswith((b'"', b"'")))
    return (
        key is None
        or key.type != "string"
        or prefixed
        or bool(re.search(r"[{\\]", _txt(key)))
        or _login_key(key)
    )


def _stored(n: Node) -> bool:
    """Whether a statement writes to ``n``."""
    while n.parent and re.search("pattern|target|parenthesized", n.parent.type):
        n = n.parent
        if n.type == "as_pattern_target":
            return True
    return bool(n.parent and "operator" not in n.parent.type and _f(n.parent, "left") == n)


def _bound(fn: Node | None) -> dict[str, list[tuple[Node, Node | None]]]:
    """Names bound in ``fn`` and the functions around it: where, and to which value."""
    found: dict[str, list[tuple[Node, Node | None]]] = {}
    while fn is not None:
        for n in _walk(fn):
            kind = n.parent.type if n.type == "identifier" and n.parent else ""
            imp = n.parent.parent if kind == "dotted_name" and n.parent else None
            defined = (
                kind in {"function_definition", "class_definition"} and _f(n.parent, "name") == n
            )
            if defined and _around(n.parent) == fn:
                found.setdefault(_txt(n), []).append((n, None))
                continue
            if kind != "nonlocal_statement" and (not kind or _around(n) != fn):
                continue
            plain = kind == "assignment" and _f(n.parent, "left") == n
            walrus = kind == "named_expression" and _f(n.parent, "name") == n
            aliased = kind == "aliased_import" and _f(n.parent, "alias") == n
            imported = bool(
                imp
                and imp.type in {"import_statement", "import_from_statement"}
                and n.parent in imp.children_by_field_name("name")
                and n.parent.children[0] == n
            )
            if (
                plain
                or walrus
                or aliased
                or imported
                or _stored(n)
                or re.search("parameter|pattern|target|nonlocal|global", kind)
            ):
                found.setdefault(_txt(n), []).append((n, _f(n.parent, "right") if plain else None))
        fn = _around(fn)
    return found


class _Stranger(ar.PythonReader):
    """Answers a condition for a request that carries no login."""

    bound: dict[str, list[tuple[Node, Node | None]]] = {}
    sources = b""  # all sources of the project
    vet = staticmethod(lambda _path, _call: True)  # Flask's rules, not Django's
    module = ""

    def decide(self, test: Node, module: str, names: Any) -> bool | None:
        self.cond, fn = test, _around(test)
        loops = re.search(r"(?m)^\s*(async\s+)?(for|while)\b", _txt(fn))
        # An assignment further down has not run yet, unless a loop comes back to the test.
        self.now = {
            name: [v for at, v in made if loops or _around(at) != fn or at.end_byte < test.end_byte]
            for name, made in self.bound.items()
        }
        ctx = ar._ResolveContext(names.guard_target, ar.EXPRESS_SEMANTICS)
        guard = ar.GuardRef("", module)
        outs, _ = self.analyze_function(ar.ResolvedTarget("function"), guard, ctx, 0)
        return {"yes": True, "no": False}.get(outs[0]) if len(outs) == 1 else None

    def one_path(self, target: ar.ResolvedTarget, guard: ar.GuardRef) -> str:
        self.env = self.env.new_child()
        try:
            return "yes" if self.test(self.ev(self.cond)) else "no"
        except Exception:  # what the reader gives up on is simply not known
            return "unresolved"

    def ev(self, n: Node | None) -> Val:
        name = _txt(n) if n and n.type == "identifier" and not self.stack else ""
        if name in self.now and name not in self.env:
            self.env[name] = ar.UNKNOWN
            if len(values := self.now[name]) == 1 and values[0]:
                self.env[name] = self.ev(values[0])
        return super().ev(n)

    def member(self, v: Val, key: str) -> Val:
        sent = v.kind == "req" and v.data in {"headers", "cookies", "args"}
        # The site may hand a cookie to a stranger, so its name must only ever be read.
        other = (
            rb"(?<!cookies\.get\()(?<!cookies\[)[\"']%s[\"']|set_cookie\((?!\s*[\"']\w+[\"']\s*[,)])"
            rb"|(?i:set-cookie)|SESSION_COOKIE_NAME\s*\]\s*=\s*(?![\"']\w+[\"'])"
        ) % re.escape(key).encode()
        given = v.data == "cookies" and re.search(other, self.sources)
        if sent and not given and _CREDENTIAL.search(key) and not ar._NOT_LOGIN_HEADER.search(key):
            return Val("id", ("lit", None))
        return super().member(v, key)

    def compare(self, n: Node) -> Val:
        if len(n.children) != 3:
            return ar.UNKNOWN  # a chain, such as ``a == None != b``
        op, a, b = _txt(n.children[1]), self.ev(n.children[0]), self.ev(n.children[-1])
        if a.data == ("lit", None) and b.kind == "lit" and op in {"==", "!="}:
            return Val("lit", (b.data is None) is (op == "=="))
        return super().compare(n)

    def unread(self, name: str, prop: str, args: list[Val], obj: Val | None = None) -> Val:
        head = name.split(".")[0]
        missing = prop == "get" and [a.data for a in args[:-1]] == [("lit", None)]
        if missing and head not in self.bound and self.no_none(head):
            return args[0]  # nothing is stored under a missing token
        return super().unread(name, prop, args, obj)

    def no_none(self, name: str) -> bool:
        """Whether ``name`` is a table of written-out keys that the project only looks up."""
        tables = [n for n in _walk(self.trees[self.module]) if n.type == "dictionary"]
        made = [
            n
            for n in tables
            if not _around(n)
            and n.parent
            and n.parent.type == "assignment"
            and _f(n.parent, "right") == n
            and _txt(_f(n.parent, "left")) == name
        ]
        uses = re.findall(rb"\b%s\b(?!\.get\()" % re.escape(name.encode()), self.sources)
        if len(made) != 1 or len(uses) != 1:
            return False
        return {getattr(_f(p, "key"), "type", "") for p in _kids(made[0])} <= {"string", "integer"}


class HookReader:
    """Finds a project's hooks, and reads each the way a stranger's request runs it."""

    def __init__(self, names: Any, texts: dict[str, bytes]) -> None:
        self.names, self.texts = names, texts  # the plugin's name resolver; module sources
        self.found: dict[str, list[tuple[str, Node]]] = {}
        self.files: dict[str, dict[str, None]] = {}  # name -> modules that may define it
        for module, raw in texts.items():
            for a, b in _DEFINED.findall(raw):
                self.files.setdefault((a or b).decode(), {})[module] = None
        self._given: dict[tuple[str, bool], bool] = {}
        self._harmless: dict[tuple[Any, ...], bool] = {}
        self.stranger = _Stranger()
        self.stranger.sources = b"\n".join(texts.values())
        # Reading a session class, which may write no key; reading one whose methods Flask calls.
        self.whole = self.every = False
        # The app of each hook that is not harmless; None when it may be any app.
        self.unsafe: list[Any] = [None for raw in texts.values() if _TABLES.search(raw)]
        for module in [m for m, raw in texts.items() if _HOOK_WORDS.search(raw)]:
            for n in _walk(self.root(module)):
                self.whole = self.every = False
                up = n.parent.type if n.parent else ""
                if n.type == "attribute" and n.parent:
                    self.hook(module, n, n.parent)
                elif n.type == "identifier" and up != "attribute" and _CALLED.match(_txt(n)):
                    self.setting(module, _txt(n), n)  # in a class body, or an argument
                elif n.type == "class_definition" and (kind := self.flask_class(module, n)):
                    self.every = True
                    # An app is made before any request; a request object is made in one.
                    app = not re.search("Request|Response", kind)
                    init = [c for c in _kids(_f(n, "body")) if _txt(c).startswith("def __init__")]
                    if not self.harmless(module, n, *(init[:1] if app else ())):
                        self.unsafe.append(None)
        self.whole = self.every = False

    def root(self, module: str) -> Node:
        if module not in self.stranger.trees:
            self.stranger._decl(module, "", self.texts[module])
        return self.stranger.trees[module]

    def hook(self, module: str, n: Node, use: Node) -> None:
        """Judge the hook that ``n``, such as ``app.before_request``, registers."""
        word, code = _txt(_f(n, "attribute")), None
        if _CALLED.match(word) and _stored(n):
            return self.setting(module, word, n)
        if not _HOOKS.match(word):
            return
        if use.type == "decorator":
            code = use.parent
        elif use.type == "call":
            if not (args := _kids(_f(use, "arguments"))):
                return  # another object's method: Flask's needs a function
            code = args[0] if len(args) == 1 else None  # ``Flask.before_request(app, hook)``
        elif use.parent and _HOOKS.match(_txt(_f(_f(use.parent, "function"), "attribute"))):
            return  # the function being registered, read with that call
        if not self.harmless(module, code, use):
            self.unsafe.append(self.app(module, _txt(_f(n, "object")), n))

    def setting(self, module: str, word: str, n: Node) -> None:
        """Judge the class that ``n``, such as ``app.session_interface``, is set to."""
        self.every, self.whole = True, word == "session_interface"
        plain = n.parent and n.parent.type == "assignment" and _f(n.parent, "left") == n
        if not self.harmless(module, _f(n.parent, "right") if plain else None):
            self.unsafe.append(None)

    def flask_class(self, module: str, n: Node, depth: int = 0) -> str:
        """The part of Flask (an app, blueprint, request or response) a class is a kind of."""
        for base in _walk(_f(n, "superclasses")) if _f(n, "superclasses") else ():
            target = self.names.login_target(module, re.sub(r"\s+", "", _txt(base)))
            own = target is not None and target[0] != "external"
            lib = "" if own else target[1] if target else _txt(base)
            if _FLASK_BASE.match(lib):
                return lib
            for home, d in self.defs(target[2]) if own and depth < 9 else ():
                part = _f(d, "definition") or d
                if home == target[1] and (lib := self.flask_class(home, part, depth + 1)):
                    return lib
        return ""

    def app(self, module: str, name: str, at: Node) -> Any:
        """The Flask app, built in plain sight, that ``name`` stands for."""
        fn = _around(at)
        scope = _txt(_f(fn, "name")) or None
        target = self.names.resolve_mount_target(module, name, func_scope=scope)
        facts = self.names.facts(target[1]) if target and target[0] == "internal" else None
        if facts is None:
            return None
        scope, _, var = target[2].rpartition("::")
        if (
            self.is_given(var, skip_self=True)
            or facts.replaced(var)
            or (not scope and name.split(".")[0] in _bound(fn))
        ):
            return None
        made = facts.local_vars.get((scope, var)) if scope else facts.variables.get(var)
        by = self.names.login_target(target[1], made) if made else None
        return target if by and by[1] == "flask.Flask" else None

    def signs_in(self, module: str, receiver: str, handler: Node) -> bool:
        """Whether a hook may sign a stranger in before the guards of this route."""
        mine = self.app(module, receiver, handler) if self.unsafe else None
        return any(mine is None or app is None or app == mine for app in self.unsafe)

    def harmless(self, module: str, code: Node | None, skip: Node | None = None) -> bool:
        """Whether ``code`` surely leaves a stranger a stranger. Each piece of code is read once."""
        top = code
        while top is not None and top.parent is not None:
            top = top.parent
        # A decorator's text is parsed by itself, so its places are not those of the file.
        own = top.text if top and top.text != self.texts.get(module) else None
        at = [n and (n.start_byte, n.end_byte, n.type) for n in (code, skip)]
        key = (module, *at, own, self.every, self.whole)
        if key not in self._harmless:
            self._harmless[key] = self._reads_harmless(module, code, skip)
        return self._harmless[key]

    def _reads_harmless(self, module: str, code: Node | None, skip: Node | None) -> bool:
        self.todo, seen = [(module, code, self.every)], set()
        try:
            while self.todo:
                self.module, n, self.every = self.todo.pop()
                if n is None or self.module not in self.texts or len(seen) > _MAX_STEPS:
                    return False
                if (at := (self.module, n.start_byte, n.end_byte, self.every)) not in seen:
                    seen.add(at)
                    self.enter(n, skip)
        except (_Exit, RecursionError):
            return False
        return True

    def enter(self, n: Node, skip: Node | None) -> None:
        self.stranger.module, fn = self.module, _f(n, "definition") or n
        self.stranger.bound = _bound(fn if fn.type == "function_definition" else _around(fn))
        for d in [d for d in _kids(n)[:-1] if n != fn and d != skip]:
            self.look(d)
        if fn.type == "function_definition":
            self.block(_f(fn, "body"))
        elif fn.type == "class_definition":
            self.look(_f(fn, "superclasses"))
            for c in _kids(_f(fn, "body")):
                method = _f(c, "definition") or c
                name = _txt(_f(method, "name"))
                if method.type != "function_definition":
                    self.look(c)
                    name = re.split(r"\W", _txt(c))[0]
                if self.whole and self.every and _ANSWERS.match(name):
                    raise _Exit("unresolved")  # it answers for the session itself
                elif c != skip and (self.every or name.startswith("__")):
                    self.todo.append((self.module, c, self.every))
        else:
            if skip and n.parent and n.parent.parent == skip:
                self.runs(n)
            self.look(n)

    def block(self, n: Node | None) -> bool:
        """Read statements in order; True when a stranger's request surely stops in them."""
        return any(self.stmt(c) for c in _kids(n))

    def stmt(self, n: Node) -> bool:
        if n.type == "if_statement":
            stops = True
            for br in [n, *n.children_by_field_name("alternative")]:
                if (test := _f(br, "condition")) is None:
                    return self.block(_f(br, "body")) and stops
                self.look(test)
                taken = self.stranger.decide(test, self.module, self.names)
                if taken is not False:
                    stops = self.block(_f(br, "consequence")) and stops
                if taken:
                    return stops
            return False
        if n.type in {"decorated_definition", "class_definition"}:
            self.todo.append((self.module, n, self.every))
        elif n.type != "function_definition":
            self.look(n)
        else:  # its body is read where its name is used
            for p in _kids(_f(n, "parameters")):
                self.look(_f(p, "value"))
        return n.type in {"return_statement", "raise_statement"}

    def look(self, n: Node | None) -> None:
        """Check each name in ``n``, following the project's own."""
        kind = n.type if n else "comment"
        if n is None or kind == "comment":
            return
        read = {"block": self.block, "identifier": self.name, "attribute": self.attribute}.get(kind)
        if read or kind.startswith("import_"):
            (read or self.imports)(n)
            return
        if kind == "call":
            self.runs(_f(n, "function") or n, _txt(_f(n, "arguments")))
            if self.whole and self.fills(n):
                raise _Exit("unresolved")
        if (
            (kind == "subscript" and _stored(n) and _ID_WRITE.search(_txt(n)))
            or (self.whole and _stored(n) and re.split(r"\W", _txt(n))[0] in self.stranger.bound)
            or (self.whole and kind == "pair" and _bad_key(_f(n, "key")))
            or (self.whole and kind == "keyword_argument" and _login_key(_f(n, "name")))
        ):
            raise _Exit("unresolved")
        for c in [_f(n, "value")] if kind == "keyword_argument" else _kids(n):
            self.look(c)

    def imports(self, n: Node) -> None:
        """An import inside a function: the same rules as for one at the top of the file."""
        home = _f(n, "module_name")
        names = [_txt(_f(k, "name") or k) for k in n.children_by_field_name("name")] or ["*"]
        for lib in [f"{_txt(home)}.{k}" if home else k for k in names]:
            if _SESSION.match(lib) or lib.startswith("."):
                raise _Exit("unresolved")
            if lib.rpartition(".")[0] not in self.texts and lib not in self.texts:
                self.checked(lib)

    def is_given(self, name: str, skip_self: bool = False) -> bool:
        """Whether ``.name`` is assigned anywhere in the project (or via ``setattr``)."""
        key = (name, skip_self)
        if key not in self._given:
            pat = rb"\.%s\b|setattr\s*\(" % re.escape(name.encode())
            hit = False
            for m, raw in self.texts.items():
                if not re.search(pat, raw):
                    continue
                for n in _walk(self.root(m)):
                    if n.type == "attribute" and _txt(_f(n, "attribute")) == name and _stored(n):
                        if skip_self and _txt(_f(n, "object")) == "self":
                            fn = _around(n)
                            if fn and _around(fn, "class_definition"):
                                continue
                        hit = True
                        break
                    if n.type == "call" and _txt(_f(n, "function")) == "setattr":
                        args = _kids(_f(n, "arguments"))
                        if (
                            len(args) >= 2
                            and args[1].type == "string"
                            and _txt(args[1]).strip("\"'") == name
                        ):
                            hit = True
                            break
                if hit:
                    break
            self._given[key] = hit
        return self._given[key]

    def fills(self, call: Node) -> bool:
        """Whether a call may make a session or dict that already holds a login."""
        fn = _f(call, "function") or call
        names = [_txt(_f(fn, "attribute")) or _txt(fn), self.library(fn).rpartition(".")[2]]
        if names[0] == "__init__":  # of the class it names, or of any base of the class around it
            around = _around(call, "class_definition")
            of_base = _txt(_f(fn, "object")).startswith("super(")
            bases = _f(around, "superclasses") if of_base and around else _f(fn, "object")
            names = re.findall(r"\w+", _txt(bases))
        if not any(_SESSION_MADE.search(name) for name in names):
            return False
        for arg in _kids(_f(call, "arguments")):
            if arg.type == "keyword_argument":
                if _txt(_f(arg, "name")) == "initial" and not self.stored_data(_f(arg, "value")):
                    return True
            elif not self.stored_data(arg):
                return True
        return False

    def stored_data(self, n: Node | None) -> bool:
        """Whether ``n`` holds what an earlier session held, or pairs that are read themselves."""
        if n is None or n.type in {"none", "dictionary"}:
            return n is not None and not any(c.type == "dictionary_splat" for c in _kids(n))
        if n.type == "call":  # ``serializer.loads(value)``, with the value not written in the code
            args = _f(n, "arguments")
            loads = _txt(_f(_f(n, "function"), "attribute")) == "loads"
            return loads and args is not None and not any(c.type == "string" for c in _walk(args))
        if n.type != "identifier" or (fn := _around(n)) is None:
            return False
        if len(found := _bound(fn).get(_txt(n), [])) != 1:
            return False
        at, value = found[0]
        if value is not None:
            return value.type == "call" and self.stored_data(value)
        if at.parent and at.parent.type == "function_definition":
            return True  # a function, such as ``on_update``, is no login
        if _around(at) != fn or not at.parent or "parameter" not in at.parent.type:
            return False
        return _txt(_f(fn, "name")) in {"__init__", "open_session", "save_session"}

    def runs(self, fn: Node, args: str = "") -> None:
        """What is called must have a name that leads to its code."""
        attr = _txt(_f(fn, "attribute"))
        name = attr or _txt(fn)
        lib = self.library(fn)
        dynamic = _DYNAMIC.match(lib.rpartition(".")[2] + args) or _DYNAMIC.match(name + args)
        if dynamic or (
            self.whole and re.match(r"(setdefault|update|fromkeys)\(|dict\(.*=", name + args)
        ):
            raise _Exit("unresolved")
        if fn.type == "lambda" or (attr and lib and not self.is_given(name)):
            return
        known = attr or name in dir(builtins) or self.defs(name) or lib
        loose = r"\b(for\b.*\b|as )NAME\b|\bNAME\b[^\n=(]*=(?!=)|import\s+\*"
        loose = loose.replace("NAME", re.escape(name))
        unsure = not known and re.search(loose.encode(), self.texts[self.module])
        if (
            fn.type not in {"identifier", "attribute"}
            or (self.is_given(name) if attr else name in self.stranger.bound)
            or name in self.outside[1]
            or unsure
        ):
            raise _Exit("unresolved")

    def library(self, n: Node) -> str:
        """The library name behind ``n``; also for one step into an object a library made."""
        name = re.sub(r"\s+", "", _txt(n))
        head, _, rest = name.partition(".")
        if not re.fullmatch(r"[\w.]+", name) or head in self.stranger.bound:
            return ""
        target = self.names.login_target(self.module, name)
        if target and target[0] == "internal" and target[1] not in dict(self.defs(target[2])):
            target = None  # not a name of that module, so a member of an object
        if target is None and rest and "." not in rest and not self.is_given(rest):
            at = self.names.login_target(self.module, head)
            facts = self.names.facts(at[1]) if at and at[0] == "internal" else None
            made = facts.variables.get(at[2]) if facts and not facts.replaced(at[2]) else None
            target = self.names.login_target(at[1], made) if made else None
            for _ in range(5):  # a project class: does the method come from a library base?
                if not target or target[0] != "internal":
                    break
                home, same = target[1], self.defs(target[2])
                found = [_f(d, "definition") or d for m, d in same if m == home]
                bases = _kids(_f(found[0], "superclasses")) if len(found) == 1 else []
                own = found and re.search(rf"def {rest}\b|(?m:^)\s*{rest}\s*[:=]", _txt(found[0]))
                plain = len(bases) == 1 and not own and found[0].type == "class_definition"
                target = self.names.login_target(home, _txt(bases[0])) if plain else None
        lib = target[1] if target and target[0] == "external" else ""
        return "" if _CARRY.match(self.checked(lib)) else lib

    def checked(self, lib: str) -> str:
        """``lib`` itself, when it is a real library's and not known to touch the login."""
        flask = lib.startswith("flask.") and not _FLASK_SAFE.match(lib)
        if lib and (_SIGN_IN.match(lib) or flask or self.in_repo(lib.split(".")[0])):
            raise _Exit("unresolved")
        return lib

    @cached_property
    def outside(self) -> tuple[set[str], set[str]]:
        """Import names of code files anywhere in the repository, and what unread ones define."""
        heads, defined = set[str](), set[str]()
        read = set(self.names.paths.values())
        for at, dirs, files in os.walk(self.names.repo_root):
            venv = dirs if "pyvenv.cfg" in files else ()
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "site-packages", *venv}]
            rel = Path(at).relative_to(self.names.repo_root)
            code = [f for f in files if f.endswith(_CODE) and not is_test_path(str(rel / f))]
            if "__init__.py" not in files:
                heads |= {f.split(".")[0] for f in code}
                if code and rel.parts:
                    heads.add(rel.name)
            elif not (Path(at).parent / "__init__.py").exists():
                heads.add(rel.name)
            for f in code:
                if str(rel / f) not in read and f.endswith((".py", ".pyx")):
                    raw = (Path(at) / f).read_bytes()
                    defined |= {(a or b).decode() for a, b in _DEFINED.findall(raw)}
        return heads - sys.stdlib_module_names, defined

    def in_repo(self, head: str) -> bool:
        """Whether a name taken for a library's is a file or folder of the project."""
        at = self.names.repo_root / self.names.paths[self.module]
        near = [d for d in at.parents if d.is_relative_to(self.names.repo_root)]
        near = [d for d in near if d == near[-1] or not (d / "__init__.py").exists()]
        return head in self.outside[0] or any(
            (d / head).is_dir() or any((d / (head + end)).exists() for end in _CODE) for d in near
        )

    def name(self, n: Node) -> None:
        name, lib = _txt(n), self.library(n)
        if _SESSION.match(lib) or (name == "session" and name not in self.stranger.bound):
            self.session(n)
        elif not lib and (
            name not in self.stranger.bound
            or any(
                at.parent and at.parent.type == "function_definition"
                for at, _ in self.stranger.bound[name]
            )
        ):
            self.follow(name, [d for d in self.defs(name) if not self.method(d[1])])

    def attribute(self, n: Node) -> None:
        base, attr, lib = _f(n, "object"), _txt(_f(n, "attribute")), self.library(n)
        if (_stored(n) and _ID_WRITE.search(_txt(n))) or (attr == "as_view" and not lib):
            raise _Exit("unresolved")
        if attr == "session" or lib and _SESSION.fullmatch(lib):
            self.session(n)
        if not _SESSION.match(lib):
            if lib or (attr.startswith("__") and _txt(base).startswith("super(")):
                return  # a base class is read with its class
            if not (_SESSION_USES.match(attr) and base and self.library(base)):
                called = _f(n.parent, "function") == n
                name = _txt(n) if _txt(n).split(".")[0] not in self.stranger.bound else "."
                self.follow(name, [d for d in self.defs(attr) if called or self.method(d[1])])
        self.look(base)

    def session(self, n: Node) -> None:
        """Flask's session: read it, or write one literal key that is not a login."""
        p = n.parent
        if p is None or p.type in {"comparison_operator", "not_operator"}:
            return
        attr = _txt(_f(p, "attribute")) if p.type == "attribute" else ""
        key = _f(p, "subscript") if p.type == "subscript" else None
        if attr == "setdefault":
            key = next(iter(_kids(_f(p.parent, "arguments"))), None)
        elif attr and _stored(p) and attr not in {"permanent", "modified"}:
            raise _Exit("unresolved")
        elif _SESSION_USES.match(attr) or (key and _f(p, "value") == n and not _stored(p)):
            return
        if _bad_key(key):
            raise _Exit("unresolved")

    def follow(self, name: str, found: list[tuple[str, Node]]) -> None:
        """Read the definition ``name`` leads to; if that is not known, all in ``found``."""
        target = self.names.login_target(self.module, name)
        here = "." not in name and name not in self.names.facts(self.module).bindings
        home = target[1] if target and target[0] == "internal" else self.module if here else ""
        if home not in {"", *self.texts}:
            raise _Exit("unresolved")  # a file that is not read, such as a test helper
        sure = []
        if home and not self.names.replaced(self.module, name):
            last = target[2].rpartition(".")[2] if target else name
            sure = [d for d in self.defs(last) if d[0] == home]
        self.todo += [(*d, self.every and bool(sure)) for d in sure or found]

    def method(self, n: Node) -> bool:
        return bool(n.parent and n.parent.parent and n.parent.parent.type == "class_definition")

    def view(self, home: str, n: Node | None) -> bool:
        """Whether ``n`` is a view class that only Flask makes objects of."""
        name = _txt(_f(n, "name"))
        if n is None or not _VIEW.match(_txt(n)):
            return False
        for module in [m for m, raw in self.texts.items() if name.encode() in raw]:
            for use in _walk(self.root(module)):
                up = use.parent
                if use.type != "identifier" or _txt(use) != name or up is None:
                    continue
                member = up.type == "attribute" and _f(up, "attribute") == use
                called = _txt(_f(up.parent, "alias")) or (_txt(up) if member else name)
                target = self.names.login_target(module, called)
                if target and target[:2] != ("internal", home):
                    continue  # something else of the same name
                if up.type == "attribute":
                    use, up = up, up.parent
                call = _txt(_f(up.parent, "function")) if up.type == "argument_list" else ""
                if not (
                    (up.type == "class_definition" and _f(up, "name") == use)
                    or (up.type == "dotted_name" and up.parent.type == "import_from_statement")
                    or (
                        call.endswith((".add_resource", ".delete_memoized"))
                        and not self.defs(call.rpartition(".")[2])
                    )
                    or re.search(r"\.(as_view|endpoint)$", _txt(use))
                ):
                    return False  # used in some other way, so perhaps made and called by code
        return True

    def defs(self, name: str) -> list[tuple[str, Node]]:
        """All functions and classes with this name, and module or class values given to it."""
        if name not in self.found:
            out = self.found[name] = []
            for module in self.files.get(name, ()):
                for n in _walk(self.root(module)):
                    if n.type in {"function_definition", "class_definition"}:
                        view = name in _VERBS and self.view(module, _around(n, "class_definition"))
                        if _txt(_f(n, "name")) == name and not view and n.parent:
                            up = n.parent.type == "decorated_definition"
                            out.append((module, n.parent if up else n))
                    elif n.type == "assignment" and _txt(_f(n, "left")) == name and not _around(n):
                        out += [(module, value) for value in [_f(n, "right")] if value]
        return self.found[name]
