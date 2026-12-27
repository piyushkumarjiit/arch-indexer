"""``login_required`` counts by name only when a library surely provides it."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import resolve_route_auth_status
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore

FLASK = (
    "from functools import wraps\n"
    "from flask import Flask, redirect, session\n"
    "{0}\n"
    "app = Flask(__name__)\n"
    "@app.route('/p')\n"
    "@login_required\n"
    "def p(): return 'OPEN'\n"
)
OPEN = "def login_required(f): return f\n"
REFUSES = (
    "from functools import wraps\n"
    "from flask import redirect, session\n"
    "def login_required(f):\n"
    "    @wraps(f)\n"
    "    def w(*a, **k):\n"
    "        if 'user_id' not in session: return redirect('/login')\n"
    "        return f(*a, **k)\n"
    "    return w\n"
)
LIBRARY = "from flask_login import login_required"


def _login(tmp_path: Path, files: dict[str, str], cache: str = "cache") -> str:
    """The login status of route ``/p`` in a project made of ``files``."""
    repo = tmp_path / "repo"
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    run_index(repo, offline=True, tier2_only=True, cache_dir=tmp_path / cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=tmp_path / cache)
    with IndexStore(paths.index_db) as store:
        rows = store.conn.execute(
            "SELECT auth_symbols_json, auth_status FROM entrypoints "
            "WHERE kind = 'http' AND route_or_trigger = '/p'"
        ).fetchall()
    assert len(rows) == 1, rows
    return resolve_route_auth_status({"auth_symbols_json": rows[0][0], "auth_status": rows[0][1]})


@pytest.mark.parametrize(
    "files",
    [
        {"app.py": FLASK.format(LIBRARY)},
        {"app.py": FLASK.format("from flask_login.utils import login_required")},
        {"app.py": FLASK.format("from flask_login import *")},
        {"app.py": FLASK.format("from auth import login_required"), "auth.py": LIBRARY + "\n"},
        {
            "app.py": FLASK.format("import flask_login").replace(
                "@login_required", "@flask_login.login_required"
            )
        },
        {"app.py": FLASK.format("from helpers import login_required"), "helpers.py": REFUSES},
        {
            "pyproject.toml": "[project]\nname = 'x'\nversion = '1'\n",
            "web/app.py": FLASK.format("from helpers import login_required"),
            "web/helpers.py": REFUSES,
        },
    ],
    ids=["import", "utils", "star", "reexport", "attribute", "own", "own_beside_script"],
)
def test_flask_library_or_refusing_project_guard_is_protected(
    tmp_path: Path, files: dict[str, str]
) -> None:
    assert _login(tmp_path, files) == "protected"


@pytest.mark.parametrize(
    "files",
    [
        {"app.py": FLASK.format(OPEN)},
        {"app.py": FLASK.format("login_required = lambda f: f")},
        {"app.py": FLASK.format("from helpers import login_required"), "helpers.py": OPEN},
        {"app.py": FLASK.format("from helpers import *"), "helpers.py": OPEN},
        {"app.py": FLASK.format(LIBRARY), "flask_login.py": OPEN},
        {
            "pyproject.toml": "[project]\nname = 'x'\nversion = '1'\n",
            "web/app.py": FLASK.format(LIBRARY),
            "web/flask_login.py": OPEN,
        },
        {"app.py": FLASK.format(f"{LIBRARY}\n{OPEN}")},
        {"app.py": FLASK.format(f"{LIBRARY}\nfrom helpers import *"), "helpers.py": OPEN},
        {"app.py": FLASK.format("from acme_auth import login_required")},
        {
            "app.py": FLASK.format("def login_required_soon(f): return f").replace(
                "@login_required", "@login_required_soon"
            )
        },
        {
            "app.py": f"from flask import Flask\n{LIBRARY}\n"
            "def routes(app, login_required):\n"
            "    @app.route('/p')\n"
            "    @login_required\n"
            "    def p(): return 'OPEN'\n"
            "app = Flask(__name__)\n"
            "routes(app, lambda f: f)\n"
        },
        {
            "app.py": f"from flask import Flask\n{LIBRARY}\n"
            "def create_app():\n"
            "    app = Flask(__name__)\n"
            f"    {OPEN}"
            "    @app.route('/p')\n"
            "    @login_required\n"
            "    def p(): return 'OPEN'\n"
            "    return app\n"
        },
    ],
    ids=[
        "own",
        "lambda",
        "imported",
        "star",
        "project_named_flask_login",
        "flask_login_beside_script",
        "redefined",
        "star_over_library",
        "unknown_package",
        "longer_name",
        "parameter",
        "nested",
    ],
)
def test_flask_open_login_required_is_not_determined(tmp_path: Path, files: dict[str, str]) -> None:
    """Each of these apps answers a stranger with 200 in real Flask."""
    assert _login(tmp_path, files) == "not_determined"


VIEW = "from django.http import HttpResponse\n{0}\n@login_required\n"
VIEW += "def p(request): return HttpResponse('OPEN')\n"
CLASS_VIEW = (
    "from django.http import HttpResponse\n"
    "from django.utils.decorators import method_decorator\n"
    "from django.views import View\n"
    "{0}\n"
    "@method_decorator(login_required, name='dispatch')\n"
    "class P(View):\n"
    "    def get(self, request): return HttpResponse('OPEN')\n"
)
DISPATCH_VIEW = CLASS_VIEW.replace(
    "@method_decorator(login_required, name='dispatch')\n", ""
).replace(
    "    def get(",
    "    @method_decorator(login_required)\n"
    "    def dispatch(self, *a, **k): return super().dispatch(*a, **k)\n"
    "    def get(",
)
PLAIN_VIEW = VIEW.format("").replace("@login_required\n", "")
URLS = "from django.urls import path\nimport views\n{0}\nurlpatterns = [path('p', {1})]\n"
DJANGO = "from django.contrib.auth.decorators import login_required"
DJANGO_REFUSES = (
    "from django.shortcuts import redirect\n"
    "def login_required(f):\n"
    "    def w(request, *a, **k):\n"
    "        if not request.user.is_authenticated: return redirect('/login')\n"
    "        return f(request, *a, **k)\n"
    "    return w\n"
)


@pytest.mark.parametrize(
    ("source", "expected"),
    [(DJANGO, "protected"), (DJANGO_REFUSES, "protected"), (OPEN, "not_determined")],
    ids=["library", "own", "open"],
)
@pytest.mark.parametrize("where", ["function", "class", "dispatch", "urlconf"])
def test_django_login_required(tmp_path: Path, where: str, source: str, expected: str) -> None:
    views = {"function": VIEW, "class": CLASS_VIEW, "dispatch": DISPATCH_VIEW}
    call = {"function": "views.p", "urlconf": "login_required(views.p)"}
    files = {
        "views.py": views[where].format(source) if where in views else PLAIN_VIEW,
        "urls.py": URLS.format(
            source if where == "urlconf" else "", call.get(where, "views.P.as_view()")
        ),
    }
    assert _login(tmp_path, files) == expected


QUART = (
    "from quart import Quart\n"
    "{0}\n"
    "app = Quart(__name__)\n"
    "@app.route('/p')\n"
    "@login_required\n"
    "async def p(): return 'OPEN'\n"
)


@pytest.mark.parametrize(
    ("app", "expected"),
    [
        (QUART.format("from quart_auth import login_required"), "protected"),
        (QUART.format("from quart_auth import (\n    login_required,\n)"), "protected"),
        (
            QUART.format("import quart_auth").replace("@login", "@quart_auth.login"),
            "protected",
        ),
        (QUART.format(OPEN), "not_determined"),
        (QUART.format("from helpers import login_required"), "not_determined"),
        (QUART.format(f"from quart_auth import login_required\n{OPEN}"), "not_determined"),
        (QUART.format("from .quart_auth import login_required"), "not_determined"),
        (
            QUART.format("from quart_auth import login_required").replace(
                "@app.route('/p')\n@login_required\n", "@login_required\n@app.route('/p')\n"
            ),
            "not_determined",
        ),
    ],
    ids=[
        "library",
        "multiline",
        "attribute",
        "own",
        "imported",
        "redefined",
        "relative",
        "above_route",
    ],
)
def test_quart_login_required(tmp_path: Path, app: str, expected: str) -> None:
    assert _login(tmp_path, {"app.py": app, "helpers.py": OPEN}) == expected


def test_fastapi_unread_login_required_is_never_public(tmp_path: Path) -> None:
    """Dropping the name must not turn the route into a stated ``public`` one."""
    app = f"from fastapi import FastAPI\n{OPEN}app = FastAPI()\n"
    app += "@app.get('/p')\n@login_required\nasync def p(): return 'OPEN'\n"
    assert _login(tmp_path, {"app.py": app}) == "not_determined"


@pytest.mark.parametrize(
    "files",
    [
        {
            "app.py": FLASK.format("from one import login_required"),
            "one.py": "from two import login_required\n",
            "two.py": "from one import login_required\n",
        },
        {
            "pyproject.toml": "[project]\nname = 'x'\nversion = '1'\n",
            "web/app.py": FLASK.format(LIBRARY),
            "web/flask_login.py": LIBRARY + "\n",
        },
        {"app.py": FLASK.format("def login_required(f): return login_required(f)")},
        {"app.py": FLASK.format("login_required = login_required")},
        {
            "app.py": FLASK.format(
                f"def login_required(f):\n    x = {'str(' * 400}f{')' * 400}\n    return f"
            )
        },
    ],
    ids=["import_cycle", "module_imports_itself", "calls_itself", "names_itself", "deep_calls"],
)
def test_circular_or_deep_guard_does_not_crash(tmp_path: Path, files: dict[str, str]) -> None:
    assert _login(tmp_path, files) == "not_determined"


def test_changed_helper_updates_the_route(tmp_path: Path) -> None:
    """An incremental run after the guard changes gives the same answer as a full one."""
    app = {"app.py": FLASK.format("from helpers import login_required")}
    assert _login(tmp_path, {**app, "helpers.py": REFUSES}) == "protected"
    assert _login(tmp_path, {"helpers.py": OPEN}) == "not_determined"
    assert _login(tmp_path, {"helpers.py": LIBRARY + "\n"}) == "protected"


@pytest.mark.parametrize(
    "files",
    [
        {"app.py": FLASK.format("from flask_login import *"), "flask_login.py": OPEN},
        {"app.py": FLASK.format("globals()['login_' + 'required'] = lambda f: f")},
        {"app.py": FLASK.format(f"{LIBRARY}\nglobals()['login_required'] = lambda f: f")},
        {
            "app.py": FLASK.format(
                "import flask_login\nsetattr(flask_login, 'login_required', lambda f: f)"
            ).replace("@login_required", "@flask_login.login_required")
        },
        {
            "app.py": f"from flask import Flask\n{LIBRARY}\n"
            "def create_app():\n"
            "    app = Flask(__name__)\n"
            "    for login_required in [lambda f: f]:\n"
            "        @app.route('/p')\n"
            "        @login_required\n"
            "        def p(): return 'OPEN'\n"
            "    return app\n"
        },
        {
            "views.py": (
                "from django.contrib.auth.decorators import login_required\n"
                "from django.http import HttpResponse\n"
                "from django.utils.decorators import method_decorator\n"
                "from django.views import View\n"
                "class P(View):\n"
                "    def login_required(f): return f\n"
                "    @method_decorator(login_required)\n"
                "    def dispatch(self, *a, **k): return super().dispatch(*a, **k)\n"
                "    def get(self, request): return HttpResponse('OPEN')\n"
            ),
            "urls.py": URLS.format("", "views.P.as_view()"),
        },
        {
            "app.py": QUART.format(
                "import quart_auth\nquart_auth.login_required = lambda f: f"
            ).replace("@login_required", "@quart_auth.login_required")
        },
        {
            "app.py": QUART.format(
                "from quart_auth import login_required\nglobals()['login_required'] = lambda f: f"
            )
        },
        {
            "auth.py": OPEN,
            "app.py": (
                "from fastapi import FastAPI\nimport auth\napp = FastAPI()\n"
                "@app.get('/p')\n@auth.login_required\nasync def p(): return {'ok': True}\n"
            ),
        },
    ],
    ids=[
        "star_local_flask_login",
        "globals_concat",
        "flask_globals_rebind",
        "flask_setattr_rebind",
        "nested_for_rebind",
        "django_class_local_login",
        "quart_attr_rebind",
        "quart_globals_rebind",
        "fastapi_attr_guard",
    ],
)
def test_adversarial_rebinds_and_shadowing_are_not_determined(
    tmp_path: Path, files: dict[str, str]
) -> None:
    assert _login(tmp_path, files) == "not_determined"


@pytest.mark.parametrize(
    "files",
    [
        {
            "app.py": QUART.format(
                "get_auth = lambda: type('A', (), {'login_required': lambda f: f})"
            ).replace("@login_required", "@get_auth().login_required")
        },
        {
            "app.py": QUART.format("Login_Required = lambda f: f").replace(
                "@login_required", "@Login_Required"
            )
        },
        {"app.py": QUART.format(OPEN).replace("@login_required", "@(login_required)")},
        {
            "auth.py": OPEN,
            "app.py": QUART.format("import auth").replace(
                "@login_required", "@auth . login_required"
            ),
        },
        {"app.py": QUART.format("from quart_auth import login_required"), "quart_auth.py": OPEN},
        {
            "pyproject.toml": "[project]\nname = 'x'\nversion = '1'\n",
            "web/app.py": QUART.format("from quart_auth import login_required"),
            "web/quart_auth.py": OPEN,
        },
        {
            "pyproject.toml": "[project]\nname = 'x'\nversion = '1'\n",
            "web/sub/app.py": QUART.format("from quart_auth import login_required"),
            "web/quart_auth.py": OPEN,
        },
    ],
    ids=[
        "call_attr",
        "mixed_case",
        "parenthesized",
        "spaced_attr",
        "local_quart_auth",
        "quart_auth_beside_script",
        "quart_auth_in_parent",
    ],
)
def test_quart_regex_bypass_and_local_shadowing_are_not_determined(
    tmp_path: Path, files: dict[str, str]
) -> None:
    assert _login(tmp_path, files) == "not_determined"
