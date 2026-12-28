"""A Flask request hook that may sign every visitor in stops a route from being ``protected``."""

from __future__ import annotations

from pathlib import Path

import pytest
import tree_sitter_python as tspython
from tree_sitter import Language, Parser

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index
from arch_indexer.plugins.python_plugin import _Resolver
from arch_indexer.store import IndexStore

TOP = """from functools import partial, wraps
import flask
from flask import Flask, Blueprint, request, session, redirect, g, current_app
app = Flask(__name__)
"""
GUARD = """def login_required(f):
    @wraps(f)
    def inner(*a, **k):
        if "user_id" not in session:
            return redirect("/login")
        return f(*a, **k)
    return inner
"""
ROUTE = """
@app.route("/p")
@login_required
def p():
    return "OPEN"
"""
HOOK = "@app.before_request\ndef h():\n    "
SIGN = 'session["user_id"] = 1'
HELPER = f"from flask import session\ndef ensure():\n    {SIGN}\n"
SVC = f"""class Svc:
    def ensure(self):
        {SIGN}
    @staticmethod
    def put():
        {SIGN}
svc = Svc()
"""
SESSIONS = "from flask.sessions import SecureCookieSession, SecureCookieSessionInterface\n"


def _protected(tmp_path: Path, files: dict[str, str]) -> bool:
    """Whether route ``p`` of ``app.py`` reads ``protected``."""
    for rel, text in files.items():
        (tmp_path / rel).write_text(text, encoding="utf-8")
    records = [{"module": rel.removesuffix(".py"), "path": rel} for rel in files]
    parser = Parser(Language(tspython.language()))
    names = _Resolver(parser, tmp_path, records, lambda name, _project, _path: name, {})
    hooks = names.hooks
    route = next(n for m, n in hooks.defs("p") if m == "app")
    receiver = files["app.py"].rpartition(".route(")[0].rpartition("@")[2]
    guards = names.login_guards("app", ["login_required"], flask=True)
    return bool(guards) and not hooks.signs_in("app", receiver, route.children[-1])


def _index(repo: Path, cache: Path) -> dict[str, tuple[str, str | None]]:
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(paths.index_db) as store:
        rows = store.conn.execute(
            "SELECT route_or_trigger, auth_symbols_json, auth_status, auth_status_reason "
            "FROM entrypoints WHERE kind = 'http'"
        ).fetchall()
    return {
        r[0]: (resolve_route_auth_status({"auth_symbols_json": r[1], "auth_status": r[2]}), r[3])
        for r in rows
    }


# Every one of these lets a stranger read ``/p`` on a real Flask, at the latest on the
# second request.
OPEN = {
    "direct": HOOK + SIGN,
    "if_absent": HOOK + 'if "user_id" not in session:\n        ' + SIGN,
    "setdefault": HOOK + 'session.setdefault("user_id", 1)',
    "update": HOOK + "session.update(user_id=1)",
    "helper": f"def e():\n    {SIGN}\n{HOOK}e()",
    "call_form": f"def h():\n    {SIGN}\napp.before_request(h)",
    "lambda": 'app.before_request(lambda: session.update({"user_id": 1}))',
    "blueprint_app_hook": 'bp = Blueprint("b", __name__)\n@bp.before_app_request\n'
    f"def h():\n    {SIGN}",
    "after_request": f"@app.after_request\ndef h(r):\n    {SIGN}\n    return r",
    "url_value": f"@app.url_value_preprocessor\ndef h(e, v):\n    {SIGN}",
    "import_flask": HOOK + 'flask.session["user_id"] = 1',
    "method": SVC + HOOK + "svc.ensure()",
    "method_in_with": SVC + HOOK + "with open('x'):\n        svc.ensure()",
    "static_method": SVC + HOOK + "Svc.put()",
    "nested_helper": "def setup(app):\n    def e():\n        "
    + SIGN
    + "\n    @app.before_request\n    def h():\n        e()\nsetup(app)",
    "second_decorator": f"def d(f):\n    @wraps(f)\n    def w():\n        {SIGN}\n    return w\n"
    "@app.before_request\n@d\ndef h():\n    pass",
    "decorator_over_lines": "def d(**o):\n    def x(f):\n        @wraps(f)\n        def w():\n"
    f"            {SIGN}\n        return w\n    return x\n"
    "@app.before_request\n@d(\n    v=1,\n)\ndef h():\n    pass",
    "registrar_alias": f"def h():\n    {SIGN}\nreg = app.before_request\nreg(h)",
    "registrar_getattr": f'def h():\n    {SIGN}\ngetattr(app, "before_request")(h)',
    "registrar_loop": f"def h():\n    {SIGN}\nfor f in [h]:\n    app.before_request(f)",
    "registrar_table": f"def h():\n    {SIGN}\napp.before_request_funcs[None] = [h]",
    "signal": f"def h(s):\n    {SIGN}\nflask.request_started.connect(h, app)",
    "partial": f"def e(v):\n    {SIGN}\napp.before_request(partial(e, 1))",
    "flask_subclass": f"class App(Flask):\n    def preprocess_request(self):\n        {SIGN}\n",
    "tuple_target": HOOK + 'session["user_id"], session["lang"] = 1, "en"',
    "list_target": HOOK + '[session["user_id"]] = [1]',
    "with_target": HOOK + 'with open("x") as session["user_id"]:\n        pass',
    "alias": HOOK + 's = session\n    for k in ("user_id",):\n        s[k] = 1',
    "import_alias": HOOK + 'from flask import session as s\n    s["user_id"] = 1',
    "passed_on": 'def fill(s):\n    s["user_id"] = 1\n' + HOOK + "fill(session)",
    "setitem": HOOK + '[session.__setitem__(k, 1) for k in ("user_id",)]',
    "computed_key": 'N = "user_id"\n' + HOOK + "session[N] = 1",
    "getattr_session": HOOK + 'getattr(session, "update")({"user_id": 1})',
    "exec": HOOK + "exec(\"session['user_id'] = 1\")",
    "table_call": f'def e():\n    {SIGN}\nT = {{"e": e}}\n{HOOK}T["e"]()',
    "patched_method": SVC + f"def e(self):\n    {SIGN}\nSvc.go = e\n{HOOK}svc.go()",
    "property": f"class S:\n    @property\n    def u(self):\n        {SIGN}\ns = S()\n{HOOK}s.u",
    "constructor": f"class S:\n    def __init__(self):\n        {SIGN}\n{HOOK}S()",
    "on_current_app": SVC + "app.svc = svc\n" + HOOK + "current_app.svc.ensure()",
    "nested_default": f"def e():\n    {SIGN}\n{HOOK}def q(v=e()):\n        pass",
    "nested_same_name": f"def e():\n    pass\n{HOOK}def e():\n        {SIGN}\n    e()",
    "no_token": HOOK + 'if not request.headers.get("Authorization"):\n        ' + SIGN,
    "wrong_token_only": HOOK + 'if request.headers.get("X-Token") != "bad":\n        ' + SIGN,
    "token_default": HOOK + 'if request.cookies.get("remember", "yes"):\n        ' + SIGN,
    "token_reassigned": HOOK
    + 'tok = request.headers.get("X-Token")\n    tok = tok or "guest"\n    if tok:\n        '
    + SIGN,
    "token_in_loop": HOOK + 'tok = request.headers.get("X-Token")\n    for i in (1, 2):\n'
    f'        if tok:\n            {SIGN}\n        tok = "a"',
    "table_with_none": "T = {None: 1}\n" + HOOK + 'u = T.get(request.headers.get("X-Token"))\n'
    f"    if u:\n        {SIGN}",
    "table_default": 'T = {"a": 1}\n' + HOOK + 'u = T.get(request.headers.get("X-Token"), 5)\n'
    f"    if u:\n        {SIGN}",
    "author_is_no_token": HOOK + 'if request.args.get("author", 1):\n        ' + SIGN,
    "session_class": SESSIONS + "class S(SecureCookieSessionInterface):\n"
    "    def open_session(self, app, request):\n"
    "        s = super().open_session(app, request)\n"
    '        s["user_id"] = 1\n        return s\napp.session_interface = S()',
    "session_answers": SESSIONS + "class C(SecureCookieSession):\n"
    "    def __contains__(self, k):\n        return True\n"
    "class S(SecureCookieSessionInterface):\n    session_class = C\napp.session_interface = S()",
}


@pytest.mark.parametrize("hook", OPEN.values(), ids=OPEN)
def test_hook_that_may_sign_everyone_in(tmp_path: Path, hook: str) -> None:
    assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + "\n" + ROUTE})


IMPORTED = {
    "module": ("import helpers\n" + HOOK + "helpers.ensure()", HELPER),
    "conditional": (
        "try:\n    from helpers import ensure\nexcept ImportError:\n    ensure = None\n"
        + HOOK
        + "ensure()",
        HELPER,
    ),
    "star": ("from helpers import *\n" + HOOK + "ensure()", HELPER),
    "registered_there": (
        "import helpers\nhelpers.init(app)",
        "from flask import session\ndef init(a):\n    @a.before_request\n"
        f"    def h():\n        {SIGN}\n",
    ),
    "own_name_for_session": (
        "from helpers import s\n" + HOOK + 's["user_id"] = 1',
        "from flask.globals import session as s\n",
    ),
}


@pytest.mark.parametrize(("hook", "helpers"), IMPORTED.values(), ids=IMPORTED)
def test_hook_code_in_another_file(tmp_path: Path, hook: str, helpers: str) -> None:
    files = {"app.py": TOP + GUARD + hook + "\n" + ROUTE, "helpers.py": helpers}
    assert not _protected(tmp_path, files)


def test_guard_that_signs_in_before_it_checks(tmp_path: Path) -> None:
    check = '        if "user_id" not in session:\n'
    for call, expected in (("svc.ensure()", False), ("svc.ping()", True)):
        guard = GUARD.replace(check, f"        {call}\n{check}")
        svc = SVC.replace("svc = ", "    def ping(self):\n        return 1\nsvc = ")
        files = {"app.py": TOP + svc + guard + ROUTE}
        assert _protected(tmp_path, files) is expected


HARMLESS = {
    "none": "",
    "token_equals": HOOK + 'if request.headers.get("Authorization") == "good":\n        ' + SIGN,
    "token_table": 'TOKENS = {"a": 1}\n' + HOOK + 'tok = request.headers.get("X-Token")\n'
    '    user = TOKENS.get(tok)\n    if user:\n        session["user_id"] = user',
    "remember_cookie": HOOK + 'if request.cookies.get("remember"):\n        ' + SIGN,
    "token_argument": HOOK + 'if request.args.get("token") == "good":\n        ' + SIGN,
    "other_key": HOOK + 'session["lang"] = "en"\n    session.permanent = True',
    "signed_in_already": HOOK + 'if not session.get("user_id"):\n        return None\n    ' + SIGN,
    "logout": HOOK + 'session.pop("user_id", None)',
    "g_user": HOOK + 'g.user = session.get("user_id")',
    "timer_and_log": "import logging, time\nlog = logging.getLogger(__name__)\n"
    + HOOK
    + 'g.t = time.time()\n    log.info("%s", request.path)',
    "other_app": f'other = Flask("o")\n@other.before_request\ndef h():\n    {SIGN}',
    "project_method": "class DB:\n    def ping(self):\n        return 1\ndb = DB()\n"
    + HOOK
    + "db.ping()",
}


@pytest.mark.parametrize("hook", HARMLESS.values(), ids=HARMLESS)
def test_harmless_hook_keeps_protected(tmp_path: Path, hook: str) -> None:
    assert _protected(tmp_path, {"app.py": TOP + GUARD + hook + "\n" + ROUTE})


def test_hooks_shaped_like_ctfd_keep_protected(tmp_path: Path) -> None:
    app = """
from sessions import CachingSessionInterface
from security import authed, login_user, lookup_user_token
def init_request_processors(app):
    @app.before_request
    def tracker():
        if authed():
            track = Tracking(user_id=session["id"])
            db.session.add(track)
    @app.before_request
    def tokens():
        token = request.headers.get("Authorization")
        if token and (request.is_json or request.method == "POST"):
            try:
                token_type, token = token.split(" ", 1)
                user = lookup_user_token(token)
            except Exception:
                flask.abort(401)
            else:
                login_user(user)
    @app.before_request
    def csrf():
        func = app.view_functions[request.endpoint]
        if hasattr(func, "_bypass_csrf"):
            return
        if not session.get("nonce"):
            session["nonce"] = "n"
class App(Flask):
    def __init__(self, *args, **kwargs):
        self.session_interface = CachingSessionInterface(key_prefix="session")
        Flask.__init__(self, *args, **kwargs)
"""
    security = """from flask import session
def authed():
    return bool(session.get("id", False))
def login_user(user):
    session["id"] = user.id
def lookup_user_token(token):
    return token
"""
    sessions = """from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict
class CachedSession(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None):
        CallbackDict.__init__(self, initial)
        self.sid = sid
class CachingSessionInterface(SessionInterface):
    session_class = CachedSession
    def __init__(self, key_prefix):
        self.key_prefix = key_prefix
    def open_session(self, app, request):
        return self.session_class(sid=request.cookies.get(app.config["SESSION_COOKIE_NAME"]))
"""
    files = {"app.py": TOP + app + GUARD.replace("user_id", "id") + ROUTE}
    files |= {"security.py": security, "sessions.py": sessions}
    assert _protected(tmp_path, files)
    files["app.py"] = files["app.py"].replace("if token and (", "if (")
    assert not _protected(tmp_path, files)


def test_route_on_a_blueprint_is_under_every_hook(tmp_path: Path) -> None:
    route = ROUTE.replace("@app.", "@bp.") + "app.register_blueprint(bp)\n"
    for hooked in ("app", "bp"):
        hook = f'bp = Blueprint("b", __name__)\n@{hooked}.before_request\ndef h():\n    {SIGN}\n'
        assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + route})


def test_index_follows_a_changed_hook_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(TOP + GUARD + ROUTE, encoding="utf-8")
    hook = "from app import app\nfrom helpers import fill\n" + HOOK + "fill()\n"
    signs = f"from flask import session\ndef fill():\n    {SIGN}\n"
    unread = ("not_determined", "unresolved_guard")
    for name, change, expected in (
        ("start", {}, ("protected", None)),
        ("harmless", {"hook.py": hook, "helpers.py": "def fill(): pass\n"}, ("protected", None)),
        ("helper", {"helpers.py": signs}, unread),
        ("mended", {"helpers.py": "def fill(): pass\n"}, ("protected", None)),
        ("again", {"helpers.py": signs}, unread),
        ("removed", {"hook.py": ""}, ("protected", None)),
    ):
        for rel, text in change.items():
            (repo / rel).write_text(text, encoding="utf-8")
            if not text:
                (repo / rel).unlink()
        assert _index(repo, tmp_path / "cache")["/p"] == expected, name
        assert _index(repo, tmp_path / name)["/p"] == expected, name


VENDORED = (
    "from flask import session\ndef prepare():\n    {0}\nclass C:\n    def go(self):\n        {0}\n"
)
VENDORED = VENDORED.format(SIGN) + "obj = C()\n"
NO_TOKEN = 'request.headers.get("X-Token")'
LOOKUP = f"{HOOK}u = T.get({NO_TOKEN})\n    if u:\n        {SIGN}"
OPENS = """        s = super().open_session(app, request)
        s["user_id"] = 1
        return s
"""
INTERFACE = f"{SESSIONS}class S(SecureCookieSessionInterface):\n"
OWN_APP = "app = App(__name__)"
VIEW = "from flask.views import View\nclass V(View):\n    def get(self):\n        " + SIGN + "\n"


def _flask_part(base: str, method: str) -> str:
    """A subclass of a part of Flask with one method that signs in."""
    name = method.split("(")[0]
    return (
        f"class Part({base}):\n    def {method}:\n        {SIGN}\n"
        f"        return super().{name}({method.partition('(self')[2].strip(', )')})\n"
    )


@pytest.mark.parametrize(
    "hook",
    [
        "from vendor.helper import prepare\n" + HOOK + "prepare()",
        HOOK + "from vendor.helper import prepare\n    prepare()",
        HOOK + "import vendor.helper as v\n    v.prepare()",
        "from vendor.helper import obj\n" + HOOK + "obj.go()",
        "from vendor.helper import C\nc = C()\n" + HOOK + "c.go()",
        "from signer import prepare\n" + HOOK + "prepare()",
        "import importlib\n" + HOOK + 'importlib.import_module("vendor.helper").prepare()',
    ],
    ids=["function", "local", "module", "object", "made", "on_sys_path", "import_module"],
)
def test_hook_into_repository_code_that_is_not_indexed(tmp_path: Path, hook: str) -> None:
    for rel in ("vendor/helper.py", "third_party/signer.py"):
        (tmp_path / rel).parent.mkdir()
        (tmp_path / rel).write_text(VENDORED, encoding="utf-8")
    assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE})


def test_index_reads_a_hook_into_an_excluded_folder_as_unread(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "vendor").mkdir(parents=True)
    hook = "from vendor.helper import prepare\n" + HOOK + "prepare()"
    (repo / "app.py").write_text(TOP + GUARD + hook + ROUTE, encoding="utf-8")
    (repo / "vendor" / "helper.py").write_text(VENDORED, encoding="utf-8")
    assert _index(repo, tmp_path / "cache")["/p"] == ("not_determined", "unresolved_guard")


OPEN_AFTER_REVIEW = {
    # Flask's own names that lead to the session
    "request_ctx": "from flask.globals import request_ctx\n"
    + HOOK
    + "request_ctx.session.update(user_id=1)",
    "flask_globals": HOOK + "flask.globals.request_ctx.session.update(user_id=1)",
    "local_request_ctx": HOOK
    + "from flask.globals import request_ctx as rc\n    rc.session.update(user_id=1)",
    "getattr_joined": HOOK + 'getattr(flask, "ses" "sion").update(user_id=1)',
    "escaped_key": HOOK + 'session["\\x75ser_id"] = 1',
    # conditions that a stranger can meet
    "chained_test": HOOK + f'if {NO_TOKEN} == None != "x":\n        {SIGN}',
    "none_added_later": "T = {}\nT[None] = 1\n" + LOOKUP,
    "none_after_a_nested_table": 'T = {"x": {}, None: 1}\n' + LOOKUP,
    "none_by_update": 'T = {"a": 1}\nT.update({None: 1})\n' + LOOKUP,
    "none_by_spread": 'X = {None: 1}\nT = {"a": 1, **X}\n' + LOOKUP,
    "none_by_name": "N = None\nT = {N: 1}\n" + LOOKUP,
    "session_cookie": HOOK
    + f'if request.cookies.get("session"):\n        {SIGN}\n    session["lang"] = "en"',
    "renamed_session_cookie": 'app.config["SESSION_COOKIE_NAME"] = "auth_token"\n'
    + HOOK
    + f'if request.cookies.get("auth_token"):\n        {SIGN}\n    session["lang"] = "en"',
    "cookie_the_site_sets": "@app.after_request\ndef a(r):\n"
    + '    r.set_cookie("remember", "1")\n    return r\n'
    + HOOK
    + f'if request.cookies.get("remember"):\n        {SIGN}',
    # classes whose methods Flask calls by itself
    "save_session": INTERFACE
    + f"    def save_session(self, app, session, response):\n        {SIGN}\n"
    + "        super().save_session(app, session, response)\napp.session_interface = S()",
    "interface_in_class_body": INTERFACE
    + "    def open_session(self, app, request):\n"
    + OPENS
    + f"class App(Flask):\n    session_interface = S()\n{OWN_APP}",
    "interface_in_type_call": INTERFACE
    + "    def open_session(self, app, request):\n"
    + OPENS
    + f'App = type("App", (Flask,), {{"session_interface": S()}})\n{OWN_APP}',
    "session_answers_by_lambda": SESSIONS
    + "class C(SecureCookieSession):\n    __contains__ = lambda self, k: True\n"
    + "class S(SecureCookieSessionInterface):\n    session_class = C\n"
    + "app.session_interface = S()",
    "process_response": _flask_part("Flask", "process_response(self, r)") + "app = Part(__name__)",
    "dispatch_request": _flask_part("Flask", "dispatch_request(self)") + "app = Part(__name__)",
    "app_grandchild": "class Mid(Flask):\n    pass\n"
    + _flask_part("Mid", "make_response(self, rv)")
    + "app = Part(__name__)",
    "replaced_method": f"def pr(r):\n    {SIGN}\n    return r\napp.process_response = pr",
    "response_class": _flask_part("flask.Response", "__init__(self, *a)")
    + "app.response_class = Part",
    "response_grandchild": "class Mid(flask.Response):\n    pass\n"
    + _flask_part("Mid", "__init__(self, *a)")
    + f"class App(Flask):\n    response_class = Part\n{OWN_APP}",
    "request_class": _flask_part("flask.Request", "get_data(self)") + "app.request_class = Part",
    # other ways to register
    "unbound_registrar": f"def h():\n    {SIGN}\nFlask.before_request(app, h)",
    "keyword_registrar": f"def h():\n    {SIGN}\napp.before_request(f=h)",
    "split_registrar": f'def h():\n    {SIGN}\ngetattr(app, "before_" + "request")(h)',
    "signal_alias": "from flask import request_started as rs\n"
    + f"def h(s):\n    {SIGN}\nrs.connect(h, app)",
    # names that only look harmless
    "named_like_a_session": f"class U:\n    def commit(self):\n        {SIGN}\nuser_session = U()\n"
    + HOOK
    + "user_session.commit()",
    "view_called_by_code": VIEW + "v = V()\n" + HOOK + "v.get()",
    "view_subclass": VIEW + "class W(V):\n    pass\nw = W()\n" + HOOK + "w.get()",
    "view_alias": VIEW + "X = V\n" + HOOK + "X().get()",
    "library_object_changed": "import logging\nlog = logging.getLogger('x')\n"
    + f"def e():\n    {SIGN}\nlog.debug = e\n{HOOK}log.debug()",
    "library_subclass": "import threading\nclass D(threading.local):\n"
    + f"    def go(self):\n        {SIGN}\nd = D()\n{HOOK}d.go()",
    "called_result": f"class C:\n    def go(self):\n        {SIGN}\n"
    + f"def make():\n    return C()\n{HOOK}make().go()",
}


@pytest.mark.parametrize("hook", OPEN_AFTER_REVIEW.values(), ids=OPEN_AFTER_REVIEW)
def test_open_app_found_in_review(tmp_path: Path, hook: str) -> None:
    assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE})


def test_app_that_another_file_replaces_is_under_every_hook(tmp_path: Path) -> None:
    hook = f'other = Flask("other")\n@other.before_request\ndef h():\n    {SIGN}\nimport wire\n'
    for change in ("m.app = m.other", 'setattr(m, "app", m.other)'):
        wire = f'import sys\nm = sys.modules["app"]\n{change}\n'
        assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE, "wire.py": wire})


def test_view_imported_and_called_by_a_hook(tmp_path: Path) -> None:
    views = "from flask import session\n" + VIEW
    for hook in ("import views\n{}views.V().get()", "from views import V as Z\n{}Z().get()"):
        app = TOP + GUARD + hook.format(HOOK) + ROUTE
        assert not _protected(tmp_path, {"app.py": app, "views.py": views})


@pytest.mark.parametrize(
    "hook",
    [
        "class App(Flask):\n    def process_response(self, r):\n        r.headers['X-A'] = '1'\n"
        f"        return super().process_response(r)\n{OWN_APP}",
        VIEW + "app.add_url_rule('/v', view_func=V.as_view('v'))\n" + HOOK + "g.a = {}.get('a')",
        HOOK + "import time\n    g.t = time.time()",
    ],
    ids=["app_subclass", "view_made_by_flask", "library_import"],
)
def test_harmless_code_that_flask_runs_keeps_protected(tmp_path: Path, hook: str) -> None:
    assert _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE})


def test_object_that_keeps_the_app_does_not_replace_it(tmp_path: Path) -> None:
    hook = f'other = Flask("other")\n@other.before_request\ndef h():\n    {SIGN}\n'
    keeps = "class Extension:\n    def __init__(self, app):\n        self.app = app\n"
    assert _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE, "extension.py": keeps})


SVC_KEPT = f"class Kept:\n    def ensure(self):\n        {SIGN}\nkept = Kept()\n"
PATCHED = f"import logging\nlog = logging.getLogger('x')\ndef e(*a):\n    {SIGN}\n"
OPEN_AFTER_SECOND_REVIEW = {
    # the same Flask object under the name of another of its modules
    "flask_app_session": "from flask.app import session as s\n" + HOOK + 's["user_id"] = 1',
    "flask_helpers_session": "from flask.helpers import session as s\n"
    + HOOK
    + "s.update(user_id=1)",
    "globals_current_app": "from flask.globals import current_app as ca\n"
    + SVC_KEPT
    + f"app.kept = kept\n{HOOK}ca.kept.ensure()",
    "globals_g": "from flask.globals import g as fg\n"
    + SVC_KEPT
    + f"@app.before_request\ndef first():\n    fg.kept = kept\n{HOOK}fg.kept.ensure()",
    "logger_method_changed": f"def e(*a):\n    {SIGN}\napp.logger.info = e\n"
    + HOOK
    + 'flask.current_app.logger.info("x")',
    # a table that is not the plain one its name also has elsewhere
    "none_behind_or": 'T = {None: 1} or {}\ndef unused():\n    T = {"a": 1}\n' + LOOKUP,
    "none_from_comprehension": "T = {k: 1 for k in [None]}\ndef unused():\n"
    + '    T = {"a": 1}\n'
    + LOOKUP,
    # cookies that the site sets in another spelling
    "cookie_by_header": "@app.after_request\ndef a(r):\n"
    + '    r.headers.add("Set-Cookie", "remember=1; Path=/")\n    return r\n'
    + HOOK
    + f'if request.cookies.get("remember"):\n        {SIGN}',
    "cookie_name_joined": "@app.after_request\ndef a(r):\n"
    + '    r.set_cookie("rem" + "ember", "1")\n    return r\n'
    + HOOK
    + f'if request.cookies.get("remember"):\n        {SIGN}',
    # library objects changed in another spelling
    "setattr_over_lines": PATCHED
    + f'setattr(\n    log,\n    "debug",\n    e,\n)\n{HOOK}log.debug(1)',
    "target_in_brackets": f"{PATCHED}(log.debug) = e\n{HOOK}log.debug(1)",
    # view classes that project code runs
    "view_function_called": VIEW + 'v = V.as_view("v")\n' + HOOK + "v()",
    "project_add_resource": VIEW
    + "class Box:\n    def add_resource(self, c):\n        self.v = c()\nbox = Box()\n"
    + f"box.add_resource(V)\n{HOOK}box.v.get()",
}


@pytest.mark.parametrize("hook", OPEN_AFTER_SECOND_REVIEW.values(), ids=OPEN_AFTER_SECOND_REVIEW)
def test_open_app_found_in_second_review(tmp_path: Path, hook: str) -> None:
    assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE})


@pytest.mark.parametrize(
    "wire",
    [
        "import app as self\nself.app = self.other\n",
        'import app as m\nsetattr(\n    m,\n    "app",\n    m.other,\n)\n',
        "import app as m\n(m.app) = m.other\n",
    ],
    ids=["module_named_self", "setattr_over_lines", "target_in_brackets"],
)
def test_app_replaced_in_another_spelling(tmp_path: Path, wire: str) -> None:
    hook = f'other = Flask("other")\n@other.before_request\ndef h():\n    {SIGN}\nimport wire\n'
    assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE, "wire.py": wire})


def test_hook_into_a_folder_without_init_that_holds_no_def(tmp_path: Path) -> None:
    helper = tmp_path / "third_party" / "pkg" / "helper.py"
    helper.parent.mkdir(parents=True)
    helper.write_text(
        "from flask import session\nprepare = lambda: session.update(user_id=1)\n", encoding="utf-8"
    )
    hook = "from pkg.helper import prepare\n" + HOOK + "prepare()"
    assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE})


def test_keyword_argument_is_not_an_assignment(tmp_path: Path) -> None:
    """``Column(db.String, nullable=False)`` does not change ``String``."""
    hook = (
        "from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy(app)\n"
        "class Item(db.Model):\n    name = db.Column(db.String, nullable=False)\n"
        f"    kind = db.Column(db.String(80))\n{HOOK}db.String(80)"
    )
    assert _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE})


@pytest.mark.parametrize("ask", ['has_perm("x")', 'has_perms(["x"])', "groups.exists()"])
def test_django_answers_are_not_used_for_a_flask_user(tmp_path: Path, ask: str) -> None:
    """The user class is the project's own here, so a stranger may well have the permission."""
    hook = (
        "from flask_login import current_user\n" + HOOK + f"if current_user.{ask}:\n        {SIGN}"
    )
    assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE})
    guard = (
        "from flask_login import current_user\ndef login_required(f):\n    @wraps(f)\n"
        f"    def w(*a, **k):\n        if not current_user.{ask}:\n"
        '            return redirect("/login")\n        return f(*a, **k)\n    return w\n'
    )
    assert not _protected(tmp_path, {"app.py": TOP + guard + ROUTE})


def _opens(made: str, before: str = "") -> str:
    """An app whose session interface opens every session with the expression ``made``."""
    return (
        f"{SESSIONS}{before}class S(SecureCookieSessionInterface):\n"
        f"    def open_session(self, a, r):\n        return {made}\napp.session_interface = S()"
    )


@pytest.mark.parametrize(
    "hook",
    [
        HOOK + 'session[r"user_id"] = 1',
        HOOK + 'session[f"user_id"] = 1',
        HOOK + 'session[u"user_id"] = 1',
        HOOK + 'session.setdefault(f"user_id", 1)',
        _opens('{f"user_id": 1}'),
        HOOK + 'tok = request.headers.get("X-Token")\n    if (tok := "guest"):\n        ' + SIGN,
        HOOK + "session.get = lambda *a: 1",
        _opens('{"\\x75ser_id": 1}'),
        _opens('{"user" "_id": 1}'),
        _opens("{K: 1}", 'K = "user_id"\n'),
        _opens("SecureCookieSession(user_id=1)"),
        _opens('dict([("user_id", 1)])'),
        _opens('dict.fromkeys(["user_id"], 1)'),
        _opens('SecureCookieSession([("user_id", 1)])'),
        _opens('self.session_class([("user_id", 1)])'),
        "from werkzeug.datastructures import CallbackDict\n"
        + _opens('CallbackDict([("user_id", 1)])'),
        _opens("SecureCookieSession(PAIRS)", 'PAIRS = [("user_id", 1)]\n'),
        _opens("SecureCookieSession(**DATA)", 'DATA = {"user_id": 1}\n'),
        f'tok = "guest"\n{HOOK}if False:\n        tok = request.headers.get("X-Token")\n'
        f"    global tok\n    if tok:\n        {SIGN}",
        HOOK
        + 'tok = request.headers.get("X-Token")\n    import math as tok\n    if tok:\n        '
        + SIGN,
        f'{HOOK}tok = request.headers.get("X-Token")\n'
        f"    def tok():\n        pass\n    if tok:\n        {SIGN}",
        f'{HOOK}tok = request.headers.get("X-Token")\n'
        f"    class tok:\n        pass\n    if tok:\n        {SIGN}",
    ],
    ids=[
        "raw_string_key",
        "f_string_key",
        "unicode_string_key",
        "setdefault_f_string_key",
        "session_interface_f_string_pair",
        "walrus_rebind",
        "session_attr_write",
        "session_interface_escaped_pair",
        "session_interface_concat_pair",
        "session_interface_var_pair",
        "session_interface_kwarg",
        "session_interface_dict_list",
        "session_interface_fromkeys",
        "session_interface_positional_session",
        "session_interface_positional_session_class",
        "session_interface_positional_callback_dict",
        "session_interface_positional_const",
        "session_interface_kwarg_splat",
        "global_rebind",
        "import_alias_rebind",
        "nested_def_rebind",
        "nested_class_rebind",
    ],
)
def test_open_app_review_bypasses_closed(tmp_path: Path, hook: str) -> None:
    assert not _protected(tmp_path, {"app.py": TOP + GUARD + hook + ROUTE})


def test_login_guards_on_test_module_does_not_keyerror(tmp_path: Path) -> None:
    test_file = tmp_path / "tests" / "test_app.py"
    test_file.parent.mkdir(parents=True)
    helper_guard = (
        "def check():\n    return True\n"
        "def login_required(f):\n    @wraps(f)\n    def inner(*a, **k):\n"
        '        if not check():\n            return redirect("/login")\n'
        "        return f(*a, **k)\n    return inner\n"
    )
    test_file.write_text(TOP + helper_guard + ROUTE, encoding="utf-8")
    records = [{"module": "tests.test_app", "path": "tests/test_app.py"}]
    parser = Parser(Language(tspython.language()))
    names = _Resolver(parser, tmp_path, records, lambda name, _project, _path: name, {})
    assert names.login_guards("tests.test_app", ["login_required"], flask=True) == []
    assert names._guard_reader.vet is None


def test_server_side_callback_dict_session_interface_keeps_protected(tmp_path: Path) -> None:
    sessions = (
        "from flask.sessions import SessionInterface, SessionMixin\n"
        "from werkzeug.datastructures import CallbackDict\n"
        "class ServerSession(CallbackDict, SessionMixin):\n"
        "    def __init__(self, initial=None, sid=None):\n"
        "        CallbackDict.__init__(self, initial)\n"
        "        self.sid = sid\n"
        "class ServerSessionInterface(SessionInterface):\n"
        "    session_class = ServerSession\n"
        "    def open_session(self, app, request):\n"
        '        sid = request.cookies.get(app.config["SESSION_COOKIE_NAME"])\n'
        "        if not sid:\n"
        '            return self.session_class(sid="anon")\n'
        "        return self.session_class(sid=sid)\n"
        "app.session_interface = ServerSessionInterface()\n"
    )
    assert _protected(tmp_path, {"app.py": TOP + GUARD + sessions + ROUTE})


MAKE = "    def make(self, data):\n        return SecureCookieSession(data)\n"
FILLED = "class Filled(SecureCookieSession):\n    def __init__(self):\n"
FILLED += "        super().__init__(PAIRS)\n"


@pytest.mark.parametrize(
    ("made", "method", "extra", "closed"),
    [
        ("SecureCookieSession()", "", "", True),
        ("SecureCookieSession(None)", "", "", True),
        ('SecureCookieSession(initial=[("user_id", 1)])', "", "", False),
        ("self.session_class(initial=PAIRS)", "", "", False),
        ('SCS([("user_id", 1)])', "", "", False),
        ("SecureCookieSession({**MORE})", "", "", False),
        ("SecureCookieSession(json.loads('{\"user_id\": 1}'))", "", "", False),
        ("self.make(PAIRS)", MAKE, "", False),
        ("Filled()", "", FILLED, False),
    ],
)
def test_a_new_session_may_not_be_filled_from_code(
    tmp_path: Path, made: str, method: str, extra: str, closed: bool
) -> None:
    sessions = (
        f"{SESSIONS}import json\nfrom flask.sessions import SecureCookieSession as SCS\n"
        f'PAIRS = [("user_id", 1)]\nMORE = dict(PAIRS)\n{extra}'
        f"class S(SecureCookieSessionInterface):\n{method}"
        f"    def open_session(self, app, request):\n        return {made}\n"
        "app.session_interface = S()\n"
    )
    assert _protected(tmp_path, {"app.py": TOP + GUARD + sessions + ROUTE}) is closed


def test_a_stored_session_that_is_loaded_again_keeps_protected(tmp_path: Path) -> None:
    """The pattern of Flask-Session and CTFd: load what an earlier request saved."""
    sessions = (
        "from flask.sessions import SessionInterface, SessionMixin, TaggedJSONSerializer\n"
        "from werkzeug.datastructures import CallbackDict\nfrom store import cache\n"
        "class Row:\n    def __init__(self, **kwargs):\n        super().__init__(**kwargs)\n"
        "class ServerSession(CallbackDict, SessionMixin):\n"
        "    def __init__(self, initial=None, sid=None):\n"
        "        def on_update(self):\n            self.modified = True\n"
        "        CallbackDict.__init__(self, initial, on_update)\n"
        "        self.sid = sid\n"
        "class ServerSessionInterface(SessionInterface):\n"
        "    serializer = TaggedJSONSerializer()\n    session_class = ServerSession\n"
        "    def open_session(self, app, request):\n"
        '        sid = request.cookies.get(app.config["SESSION_COOKIE_NAME"])\n'
        "        row = Row(sid=sid)\n        val = cache.get(sid)\n"
        "        if val is not None:\n            data = self.serializer.loads(val)\n"
        "            return self.session_class(data, sid=sid)\n"
        "        return self.session_class(sid=sid)\n"
        "    def save_session(self, app, session, response):\n"
        "        cache.set(session.sid, self.serializer.dumps(dict(session)))\n"
        "app.session_interface = ServerSessionInterface()\n"
    )
    assert _protected(tmp_path, {"app.py": TOP + GUARD + sessions + ROUTE})
