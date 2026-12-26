"""Acceptance and contract tests for PR 6a: Python login resolver, Flask and Django."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_resolver import (
    GuardRef,
    PythonReader,
    ResolvedTarget,
    resolve_guards,
)
from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    resolve_route_auth_status,
)
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


def _index_repo(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    repo.mkdir(exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    with IndexStore(paths.index_db) as store:
        rows = store.conn.execute(
            "SELECT kind, name, method, route_or_trigger, auth_symbols_json, "
            "auth_status, auth_status_reason FROM entrypoints WHERE kind = 'http'"
        ).fetchall()
    return [
        {
            "kind": r[0],
            "name": r[1],
            "method": r[2],
            "route_or_trigger": r[3],
            "auth_symbols_json": r[4],
            "auth_status": r[5],
            "auth_status_reason": r[6],
        }
        for r in rows
    ]


def _ep(eps: list[dict], path: str, method: str | None = None) -> dict:
    for ep in eps:
        if ep.get("route_or_trigger") == path and (
            method is None or method in (ep.get("method") or "")
        ):
            return ep
    raise AssertionError(f"Missing route {path!r} ({method}) in {eps!r}")


def test_admins_only_across_three_files_is_protected(tmp_path: Path) -> None:
    """Acceptance 1: admins_only -> is_admin -> authed -> session.get('id') across 3 files."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/utils/user/__init__.py": (
                "from flask import session\n"
                "\n"
                "def authed():\n"
                '    return bool(session.get("id", False))\n'
                "\n"
                "def get_current_user_attrs():\n"
                "    return None\n"
                "\n"
                "def is_admin():\n"
                "    if authed():\n"
                '        return get_current_user_attrs().type == "admin"\n'
                "    else:\n"
                "        return False\n"
            ),
            "app/utils/decorators/__init__.py": (
                "import functools\n"
                "from flask import abort\n"
                "from app.utils.user import is_admin\n"
                "\n"
                "def admins_only(f):\n"
                "    @functools.wraps(f)\n"
                "    def _admins_only(*args, **kwargs):\n"
                "        if not is_admin():\n"
                "            abort(403)\n"
                "        return f(*args, **kwargs)\n"
                "    return _admins_only\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.utils.decorators import admins_only\n"
                "\n"
                "app = Flask(__name__)\n"
                "\n"
                '@app.route("/admin")\n'
                "@admins_only\n"
                "def admin_panel():\n"
                '    return "admin"\n'
                "\n"
                '@app.route("/health")\n'
                "def health():\n"
                '    return "ok"\n'
            ),
        },
    )
    admin = _ep(eps, "/admin")
    assert admin["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(admin["auth_symbols_json"])

    health = _ep(eps, "/health")
    assert resolve_route_auth_status(health) == AUTH_STATUS_NOT_DETERMINED
    assert health["auth_status"] != AUTH_STATUS_PUBLIC
    assert json.loads(health["auth_symbols_json"]) == []


def test_ctfd_non_auth_decorators_not_protected(tmp_path: Path) -> None:
    """Acceptance 2: during_ctf_time_only, require_verified_emails, visibility, ratelimit."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/utils/config.py": (
                "def get_config(key):\n"
                "    return None\n"
                "def ctf_started():\n"
                "    return True\n"
                "def ctf_ended():\n"
                "    return False\n"
            ),
            "app/utils/user.py": (
                "from flask import session\n"
                "def authed():\n"
                '    return bool(session.get("id", False))\n'
                "def is_verified():\n"
                "    if authed():\n"
                "        return True\n"
                "    return False\n"
            ),
            "app/utils/decorators.py": (
                "import functools\n"
                "from flask import abort, redirect, url_for\n"
                "from app.utils.config import get_config, ctf_started, ctf_ended\n"
                "from app.utils.user import is_verified\n"
                "\n"
                "def during_ctf_time_only(f):\n"
                "    @functools.wraps(f)\n"
                "    def _during(*args, **kwargs):\n"
                "        if not ctf_started() or ctf_ended():\n"
                "            abort(403)\n"
                "        return f(*args, **kwargs)\n"
                "    return _during\n"
                "\n"
                "def require_verified_emails(f):\n"
                "    @functools.wraps(f)\n"
                "    def _verify(*args, **kwargs):\n"
                '        if get_config("verify_emails"):\n'
                "            if not is_verified():\n"
                '                return redirect(url_for("auth.confirm"))\n'
                "        return f(*args, **kwargs)\n"
                "    return _verify\n"
                "\n"
                "def check_account_visibility(f):\n"
                "    @functools.wraps(f)\n"
                "    def _vis(*args, **kwargs):\n"
                '        v = get_config("account_visibility")\n'
                '        if v == "public":\n'
                "            return f(*args, **kwargs)\n"
                "        abort(403)\n"
                "    return _vis\n"
                "\n"
                'def ratelimit(method="POST", key="ip", rate="5/m"):\n'
                "    def decorator(f):\n"
                "        @functools.wraps(f)\n"
                "        def _rl(*args, **kwargs):\n"
                "            if get_config(key):\n"
                "                abort(429)\n"
                "            return f(*args, **kwargs)\n"
                "        return _rl\n"
                "    return decorator\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.utils.decorators import (\n"
                "    during_ctf_time_only,\n"
                "    require_verified_emails,\n"
                "    check_account_visibility,\n"
                "    ratelimit,\n"
                ")\n"
                "\n"
                "app = Flask(__name__)\n"
                "\n"
                '@app.route("/time")\n'
                "@during_ctf_time_only\n"
                "def r_time():\n"
                '    return "ok"\n'
                "\n"
                '@app.route("/verify")\n'
                "@require_verified_emails\n"
                "def r_verify():\n"
                '    return "ok"\n'
                "\n"
                '@app.route("/vis")\n'
                "@check_account_visibility\n"
                "def r_vis():\n"
                '    return "ok"\n'
                "\n"
                '@app.route("/rate")\n'
                '@ratelimit(method="POST", key="ip", rate="5/m")\n'
                "def r_rate():\n"
                '    return "ok"\n'
            ),
        },
    )
    for path in ("/time", "/verify", "/vis", "/rate"):
        ep = _ep(eps, path)
        assert ep["auth_status"] != AUTH_STATUS_PROTECTED, f"{path} should not be protected"
        assert json.loads(ep["auth_symbols_json"]) == []


def test_require_team_style_404_or_refusal_is_protected(tmp_path: Path) -> None:
    """Acceptance 3: require_team (404 in one mode, auth refusal in the other) is protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/decorators.py": (
                "import functools\n"
                "from flask import abort, redirect, session, url_for\n"
                "\n"
                "def is_teams_mode():\n"
                '    return get_config("user_mode") == "teams"\n'
                "\n"
                "def require_team(f):\n"
                "    @functools.wraps(f)\n"
                "    def _require_team(*args, **kwargs):\n"
                "        if is_teams_mode():\n"
                '            if not session.get("id"):\n'
                '                return redirect(url_for("auth.login"))\n'
                "            return f(*args, **kwargs)\n"
                "        else:\n"
                "            abort(404)\n"
                "    return _require_team\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.decorators import require_team\n"
                "\n"
                "app = Flask(__name__)\n"
                "\n"
                '@app.route("/team")\n'
                "@require_team\n"
                "def team_page():\n"
                '    return "team"\n'
            ),
        },
    )
    team = _ep(eps, "/team")
    assert team["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(team["auth_symbols_json"])


def test_django_authorize_and_dispatcher_view(tmp_path: Path) -> None:
    """Acceptance 4 & 5: @authorize (header/body, 400 bad JSON, error(..., 401)) & dispatcher."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "hc"\nversion = "0.1.0"\n',
            "hc/api/decorators.py": (
                "import functools\n"
                "import json\n"
                "from django.http import JsonResponse\n"
                "\n"
                "def error(msg, status=400):\n"
                '    return JsonResponse({"error": msg}, status=status)\n'
                "\n"
                "def authorize(f):\n"
                "    @functools.wraps(f)\n"
                "    def wrapper(request, *args, **kwargs):\n"
                '        if "X-Api-Key" in request.headers:\n'
                '            api_key = request.headers["X-Api-Key"]\n'
                "        elif request.body:\n"
                "            try:\n"
                "                doc = json.loads(request.body)\n"
                '                api_key = doc.get("api_key", "")\n'
                "            except ValueError:\n"
                '                return error("bad json", 400)\n'
                "        else:\n"
                '            api_key = ""\n'
                "        if not api_key:\n"
                '            return error("missing api key", 401)\n'
                "        return f(request, *args, **kwargs)\n"
                "    return wrapper\n"
            ),
            "hc/api/views.py": (
                "from django.http import HttpResponse, HttpResponseNotAllowed\n"
                "from django.views.decorators.csrf import csrf_exempt\n"
                "from hc.api.decorators import authorize\n"
                "\n"
                "@authorize\n"
                "def list_checks(request):\n"
                '    return HttpResponse("list")\n'
                "\n"
                "@authorize\n"
                "def create_check(request):\n"
                '    return HttpResponse("create")\n'
                "\n"
                "@csrf_exempt\n"
                "def checks(request):\n"
                '    if request.method == "GET":\n'
                "        return list_checks(request)\n"
                '    if request.method == "POST":\n'
                "        return create_check(request)\n"
                '    return HttpResponseNotAllowed(["GET", "POST"])\n'
                "\n"
                "@csrf_exempt\n"
                "def ping(request):\n"
                '    return HttpResponse("OK")\n'
            ),
            "hc/urls.py": (
                "from django.urls import path\n"
                "from hc.api import views\n"
                "\n"
                "urlpatterns = [\n"
                '    path("api/v1/checks/", views.checks),\n'
                '    path("api/v1/list/", views.list_checks),\n'
                '    path("ping/", views.ping),\n'
                "]\n"
            ),
        },
    )
    listed = _ep(eps, "/api/v1/list/")
    assert listed["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(listed["auth_symbols_json"])

    dispatched = _ep(eps, "/api/v1/checks/")
    assert dispatched["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(dispatched["auth_symbols_json"])

    ping = _ep(eps, "/ping/")
    assert resolve_route_auth_status(ping) == AUTH_STATUS_NOT_DETERMINED
    assert ping["auth_status"] != AUTH_STATUS_PUBLIC
    assert json.loads(ping["auth_symbols_json"]) == []


def test_flask_httpauth_token_auth_login_required(tmp_path: Path) -> None:
    """Acceptance 6: @token_auth.login_required is protected; optional=True is optional."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "microblog"\nversion = "0.1.0"\n',
            "app/api/auth.py": (
                "from flask_httpauth import HTTPTokenAuth\ntoken_auth = HTTPTokenAuth()\n"
            ),
            "app/api/users.py": (
                "from flask import Blueprint\n"
                "from app.api.auth import token_auth\n"
                "\n"
                'bp = Blueprint("api", __name__)\n'
                "\n"
                '@bp.route("/users")\n'
                "@token_auth.login_required\n"
                "def get_users():\n"
                '    return "users"\n'
                "\n"
                '@bp.route("/users/opt")\n'
                "@token_auth.login_required(optional=True)\n"
                "def get_users_opt():\n"
                '    return "opt"\n'
            ),
        },
    )
    users = _ep(eps, "/users")
    assert users["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(users["auth_symbols_json"])

    opt = _ep(eps, "/users/opt")
    assert resolve_route_auth_status(opt) == AUTH_STATUS_NOT_DETERMINED
    assert opt["auth_status"] != AUTH_STATUS_PUBLIC
    assert json.loads(opt["auth_symbols_json"]) == []


def test_handler_reading_identity_and_before_request(tmp_path: Path) -> None:
    """Contracts 4 & 5: handler reading identity or before_request -> not_determined."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/routes.py": (
                "from flask import Flask, session\n"
                "\n"
                "app = Flask(__name__)\n"
                "\n"
                '@app.route("/me")\n'
                "def me():\n"
                '    return session.get("id") or ""\n'
            ),
        },
    )
    me = _ep(eps, "/me")
    assert resolve_route_auth_status(me) == AUTH_STATUS_NOT_DETERMINED
    assert me["auth_status"] != AUTH_STATUS_PUBLIC
    assert json.loads(me["auth_symbols_json"]) == []


def test_editing_decorator_file_equals_full_index(tmp_path: Path) -> None:
    """Acceptance 7: editing only a decorator file produces the same index as a full index."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname = "app"\nversion = "0.1.0"\n')
    dec_file = repo / "app" / "decorators.py"
    dec_file.parent.mkdir(parents=True)
    dec_file.write_text(
        "import functools\n"
        "def my_guard(f):\n"
        "    @functools.wraps(f)\n"
        "    def wrapper(*args, **kwargs):\n"
        "        return f(*args, **kwargs)\n"
        "    return wrapper\n",
        encoding="utf-8",
    )
    (repo / "app" / "routes.py").write_text(
        "from flask import Flask\n"
        "from app.decorators import my_guard\n"
        "app = Flask(__name__)\n"
        '@app.route("/secret")\n'
        "@my_guard\n"
        "def secret():\n"
        '    return "ok"\n',
        encoding="utf-8",
    )
    idx_dir = tmp_path / "idx"
    run_index(repo, offline=True, tier2_only=True, cache_dir=idx_dir)

    # Now edit only the decorator file to enforce auth
    dec_file.write_text(
        "import functools\n"
        "from flask import abort, session\n"
        "def my_guard(f):\n"
        "    @functools.wraps(f)\n"
        "    def wrapper(*args, **kwargs):\n"
        '        if not session.get("id"):\n'
        "            abort(403)\n"
        "        return f(*args, **kwargs)\n"
        "    return wrapper\n",
        encoding="utf-8",
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=idx_dir)

    # Compare with a fresh full index
    full_dir = tmp_path / "full_idx"
    run_index(repo, offline=True, tier2_only=True, force_full=True, cache_dir=full_dir)

    def _read_eps(cache_dir: Path) -> list[tuple[str, str | None, str]]:
        paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
        with IndexStore(paths.index_db) as store:
            return [
                tuple(r)
                for r in store.conn.execute(
                    "SELECT route_or_trigger, auth_status, auth_symbols_json "
                    "FROM entrypoints WHERE kind = 'http' ORDER BY route_or_trigger"
                ).fetchall()
            ]

    partial_eps = _read_eps(idx_dir)
    full_eps = _read_eps(full_dir)
    assert partial_eps == full_eps
    assert partial_eps == [("/secret", AUTH_STATUS_PROTECTED, json.dumps(["my_guard"]))]


def test_python_reader_direct_resolve_guards() -> None:
    """Smoke test PythonReader directly through resolve_guards."""
    src = (
        "from flask import abort\n"
        "from flask_login import current_user\n"
        "def auth_only(f):\n"
        "    def inner(*args, **kwargs):\n"
        "        if not current_user.is_authenticated:\n"
        "            abort(401)\n"
        "        return f(*args, **kwargs)\n"
        "    return inner\n"
    )

    def _resolve(name: str, fp: str) -> ResolvedTarget | None:
        if name == "auth_only":
            return ResolvedTarget("function", file_path="dec.py", source=src, symbol=name)
        if name == "current_user":
            return ResolvedTarget("library", library_name="flask_login.current_user")
        if name == "abort":
            return ResolvedTarget("library", library_name="flask.abort")
        return None

    res = resolve_guards(
        [GuardRef("auth_only", "dec.py")],
        _resolve,
        reader=PythonReader(),
    )
    assert res.status == AUTH_STATUS_PROTECTED
    assert res.auth_symbols == ["auth_only"]


def test_d01_bare_name_and_star_import_only_flask(tmp_path: Path) -> None:
    """D01: bare session without flask import or with non-flask star import is not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/db.py": 'session = {"id": 1}\n',
            "app/dec.py": (
                "import functools\n"
                "from flask import abort\n"
                "from app.db import *\n"
                "def guard_star(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def guard_bare(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        if not g.user:\n"
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.dec import guard_star, guard_bare\n"
                "app = Flask(__name__)\n"
                '@app.route("/star")\n'
                "@guard_star\n"
                'def r_star(): return "ok"\n'
                '@app.route("/bare")\n'
                "@guard_bare\n"
                'def r_bare(): return "ok"\n'
            ),
        },
    )
    for path in ("/star", "/bare"):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []


def test_d02_external_or_method_abort_not_protected(tmp_path: Path) -> None:
    """D02: external abort() or logger.abort(401) does not count as Flask abort."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/thirdparty_logger.py": (
                "def abort(code): pass\n"
                "class Logger:\n"
                "    def abort(self, c): pass\n"
                "logger = Logger()\n"
            ),
            "app/dec.py": (
                "import functools\n"
                "from flask import session\n"
                "from thirdparty_logger import abort, logger\n"
                "def g_ext(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_meth(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not session.get("id"):\n'
                "            logger.abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.dec import g_ext, g_meth\n"
                "app = Flask(__name__)\n"
                '@app.route("/ext")\n'
                "@g_ext\n"
                'def r_ext(): return "ok"\n'
                '@app.route("/meth")\n'
                "@g_meth\n"
                'def r_meth(): return "ok"\n'
            ),
        },
    )
    for path in ("/ext", "/meth"):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []


def test_d03_d04_request_and_session_mutation_not_protected(tmp_path: Path) -> None:
    """D03 & D04: header case mutation and dynamic session subscript mutation are not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/dec.py": (
                "import functools\n"
                "from django.http import HttpResponseForbidden\n"
                "from flask import abort, session\n"
                "def get_key(): return 'id'\n"
                "def g_hdr(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(request, *a, **kw):\n"
                '        request.headers["Authorization"] = "Bearer fake"\n'
                '        if not request.headers.get("Authorization"):\n'
                "            return HttpResponseForbidden()\n"
                "        return f(request, *a, **kw)\n"
                "    return w\n"
                "def g_dyn(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        k = get_key()\n"
                '        session[k] = "guest"\n'
                '        if not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.dec import g_hdr, g_dyn\n"
                "app = Flask(__name__)\n"
                '@app.route("/hdr")\n'
                "@g_hdr\n"
                'def r_hdr(): return "ok"\n'
                '@app.route("/dyn")\n'
                "@g_dyn\n"
                'def r_dyn(): return "ok"\n'
            ),
        },
    )
    for path in ("/hdr", "/dyn"):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []


def test_d05_d06_django_dispatcher_missing_else_and_fake_req(tmp_path: Path) -> None:
    """D05 & D06: dispatcher without full return paths or with non-request arg is not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "hc"\nversion = "0.1.0"\n',
            "hc/dec.py": (
                "import functools\n"
                "from django.http import HttpResponseForbidden\n"
                "def guard(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(request, *a, **kw):\n"
                '        if not request.headers.get("X-Api-Key"):\n'
                "            return HttpResponseForbidden()\n"
                "        return f(request, *a, **kw)\n"
                "    return w\n"
            ),
            "hc/views.py": (
                "from django.http import HttpResponse\n"
                "from hc.dec import guard\n"
                "admin_req = object()\n"
                "@guard\n"
                "def post_v(request):\n"
                '    return HttpResponse("ok")\n'
                "def disp_no_else(request):\n"
                '    if request.method == "POST":\n'
                "        return post_v(request)\n"
                "def disp_fake_req(request):\n"
                "    return post_v(admin_req)\n"
            ),
            "hc/urls.py": (
                "from django.urls import path\n"
                "from hc import views\n"
                "urlpatterns = [\n"
                '    path("noelse/", views.disp_no_else),\n'
                '    path("fakereq/", views.disp_fake_req),\n'
                "]\n"
            ),
        },
    )
    for path in ("/noelse/", "/fakereq/"):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []


def test_d07_flask_decorator_above_route_substring_not_protected(tmp_path: Path) -> None:
    """D07 & F1: decorator above @app.route containing route text is still ignored."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/dec.py": (
                "import functools\n"
                "from flask import abort, session\n"
                "def guard(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def wrap(x): return lambda f: f\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.dec import guard, wrap\n"
                "app = Flask(__name__)\n"
                '@wrap(app.route("/x"))\n'
                "@guard\n"
                '@app.route("/x")\n'
                'def r_x(): return "ok"\n'
            ),
        },
    )
    ep = _ep(eps, "/x")
    assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
    assert json.loads(ep["auth_symbols_json"]) == []


def test_d08_d09_httpauth_positional_and_whitespace_not_protected(tmp_path: Path) -> None:
    """D08 & D09: flask_httpauth positional args and whitespace before ( are not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/auth.py": (
                "from flask_httpauth import HTTPTokenAuth\ntoken_auth = HTTPTokenAuth()\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.auth import token_auth\n"
                "app = Flask(__name__)\n"
                '@app.route("/pos")\n'
                "@token_auth.login_required(None, None, True)\n"
                'def r_pos(): return "ok"\n'
                '@app.route("/ws")\n'
                "@token_auth . login_required(optional=True)\n"
                'def r_ws(): return "ok"\n'
            ),
        },
    )
    for path in ("/pos", "/ws"):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []


def test_d10_shadowing_reassignment_and_conditional_def_not_protected(tmp_path: Path) -> None:
    """D10 & Opus Sec 5: reassigned token_auth, def+import, conditional def, dup import/view."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/other.py": "def g_imp(f): return f\n",
            "app/db.py": 'session = {"id": 1}\n',
            "app/auth.py": (
                "from flask_httpauth import HTTPTokenAuth\n"
                "class Fake:\n"
                "    def login_required(self, f): return f\n"
                "token_auth = HTTPTokenAuth()\n"
                "token_auth = Fake()\n"
            ),
            "app/dec.py": (
                "import functools\n"
                "from flask import abort, session\n"
                "USE_AUTH = False\n"
                "def g_imp(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not session.get("id"): abort(401)\n'
                "        return f(*a, **kw)\n"
                "    return w\n"
                "from app.other import g_imp\n"
                "if USE_AUTH:\n"
                "    def g_cond(f):\n"
                "        @functools.wraps(f)\n"
                "        def w(*a, **kw):\n"
                '            if not session.get("id"): abort(401)\n'
                "            return f(*a, **kw)\n"
                "        return w\n"
            ),
            "app/dup_imp.py": (
                "import functools\n"
                "from flask import abort, session\n"
                "from app.db import session\n"
                "def g_dup_imp(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not session.get("id"): abort(401)\n'
                "        return f(*a, **kw)\n"
                "    return w\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.auth import token_auth\n"
                "from app.dec import g_imp, g_cond\n"
                "from app.dup_imp import g_dup_imp\n"
                "app = Flask(__name__)\n"
                '@app.route("/reassigned")\n'
                "@token_auth.login_required\n"
                'def r_re(): return "ok"\n'
                '@app.route("/defimp")\n'
                "@g_imp\n"
                'def r_di(): return "ok"\n'
                '@app.route("/cond")\n'
                "@g_cond\n"
                'def r_co(): return "ok"\n'
                '@app.route("/dupimp")\n'
                "@g_dup_imp\n"
                'def r_dupi(): return "ok"\n'
            ),
            "app/dj_views.py": (
                "from django.contrib.auth.decorators import login_required\n"
                "from django.http import HttpResponse\n"
                "@login_required\n"
                'def dup_v(request): return HttpResponse("1")\n'
                'def dup_v(request): return HttpResponse("2")\n'
            ),
            "app/urls.py": (
                "from django.urls import path\n"
                "from app import dj_views\n"
                'urlpatterns = [path("dupview/", dj_views.dup_v)]\n'
            ),
        },
    )
    for path in ("/reassigned", "/defimp", "/cond", "/dupimp", "/dupview/"):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []


def test_f8_f9_settings_apikey_and_unreadable_constructs_not_protected(tmp_path: Path) -> None:
    """F8 & F9: settings.api_key and with/yield/try-finally in guard are not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/dec.py": (
                "import functools\n"
                "from flask import abort, session\n"
                "settings = object()\n"
                "def g_settings(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        if not settings.api_key:\n"
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_with(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        with ctx():\n"
                '            if not session.get("id"): abort(401)\n'
                "        return f(*a, **kw)\n"
                "    return w\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.dec import g_settings, g_with\n"
                "app = Flask(__name__)\n"
                '@app.route("/settings")\n'
                "@g_settings\n"
                'def r_set(): return "ok"\n'
                '@app.route("/with")\n'
                "@g_with\n"
                'def r_with(): return "ok"\n'
            ),
        },
    )
    for path in ("/settings", "/with"):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []


def test_abort_401_after_unrecognised_session_key_does_not_crash_index(tmp_path: Path) -> None:
    """T11: abort(401) after unrecognised session key indexes cleanly without crash."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/dec.py": (
                "import functools\n"
                "from flask import abort, session\n"
                "def g_key(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not session.get("custom_non_auth_flag"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.dec import g_key\n"
                "app = Flask(__name__)\n"
                '@app.route("/flag")\n'
                "@g_key\n"
                'def r_flag(): return "ok"\n'
            ),
        },
    )
    ep = _ep(eps, "/flag")
    assert resolve_route_auth_status(ep) == AUTH_STATUS_NOT_DETERMINED
    assert json.loads(ep["auth_symbols_json"]) == []


def test_rebound_dispatcher_dict_mutation_and_get_default_kwarg_not_protected(
    tmp_path: Path,
) -> None:
    """Rebound Django dispatchers, mutated config dicts, and .get(default=...) are not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/dec.py": (
                "import functools\n"
                "from flask import abort, request, session\n"
                "def g_dict_mut(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        cfg = {"require_login": True}\n'
                '        cfg["require_login"] = False\n'
                '        if cfg["require_login"] and not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_nested_mut(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        cfg = {"nested": {"require_login": True}}\n'
                '        cfg["nested"]["require_login"] = False\n'
                '        if cfg["nested"]["require_login"] and not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_get_kw_fallback(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not request.headers.get("Authorization", default="Bearer fallback"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_get_kw_empty(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        if not request.headers.get("Authorization", default=""):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_dict_get_default(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        cfg = {}\n"
                '        if not cfg.get("allow_anon", True):\n'
                '            if not session.get("id"): abort(401)\n'
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_dict_get_kw_default(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        cfg = {}\n"
                '        if not cfg.get("allow_anon", default=True):\n'
                '            if not session.get("id"): abort(401)\n'
                "        return f(*a, **kw)\n"
                "    return w\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.dec import (\n"
                "    g_dict_get_default,\n"
                "    g_dict_get_kw_default,\n"
                "    g_dict_mut,\n"
                "    g_get_kw_empty,\n"
                "    g_get_kw_fallback,\n"
                "    g_nested_mut,\n"
                ")\n"
                "app = Flask(__name__)\n"
                '@app.route("/dict-mut")\n'
                "@g_dict_mut\n"
                'def r_dm(): return "ok"\n'
                '@app.route("/nested-mut")\n'
                "@g_nested_mut\n"
                'def r_nm(): return "ok"\n'
                '@app.route("/get-kw-fallback")\n'
                "@g_get_kw_fallback\n"
                'def r_gkw(): return "ok"\n'
                '@app.route("/get-kw-empty")\n'
                "@g_get_kw_empty\n"
                'def r_gkwe(): return "ok"\n'
                '@app.route("/dict-get-default")\n'
                "@g_dict_get_default\n"
                'def r_dgd(): return "ok"\n'
                '@app.route("/dict-get-kw-default")\n'
                "@g_dict_get_kw_default\n"
                'def r_dgkd(): return "ok"\n'
            ),
            "app/priv.py": (
                "from django.contrib.auth.decorators import login_required\n"
                "from django.http import HttpResponse\n"
                "@login_required\n"
                'def helper(request): return HttpResponse("secret")\n'
            ),
            "app/pub.py": (
                "from django.http import HttpResponse\n"
                'def helper(request): return HttpResponse("public")\n'
            ),
            "app/dj_views.py": (
                "from django.http import HttpResponse\n"
                "from app.priv import helper as priv_view\n"
                "from app.priv import helper\n"
                "from app.pub import helper\n"
                "def dispatch_redef(request):\n"
                "    return priv_view(request)\n"
                "def dispatch_redef(request):\n"
                '    return HttpResponse("public")\n'
                "def dispatch_rebound_target(request):\n"
                "    return helper(request)\n"
            ),
            "app/urls.py": (
                "from django.urls import path\n"
                "from app import dj_views\n"
                "urlpatterns = [\n"
                '    path("dispatch-redef/", dj_views.dispatch_redef),\n'
                '    path("dispatch-rebound/", dj_views.dispatch_rebound_target),\n'
                "]\n"
            ),
        },
    )
    for path in (
        "/dict-mut",
        "/nested-mut",
        "/get-kw-fallback",
        "/dict-get-default",
        "/dict-get-kw-default",
        "/dispatch-redef/",
        "/dispatch-rebound/",
    ):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []

    ep_empty = _ep(eps, "/get-kw-empty")
    assert resolve_route_auth_status(ep_empty) == AUTH_STATUS_PROTECTED
    assert json.loads(ep_empty["auth_symbols_json"]) == ["g_get_kw_empty"]


def test_dynamic_dict_keys_alias_mutation_and_local_module_shadowing_not_protected(
    tmp_path: Path,
) -> None:
    """Dynamic dict keys, aliased/helper dict mutations, and shadowed modules are not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/helpers.py": (
                'from flask import session\ndef is_admin():\n    return bool(session.get("id"))\n'
            ),
            "app/dec.py": (
                "import functools\n"
                "import flask\n"
                "from flask import abort, session\n"
                "from app import helpers\n"
                "def g_dyn_key_get(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        k = get_flag_name()\n"
                "        cfg = {k: True}\n"
                '        if not cfg.get("allow_anon", False):\n'
                '            if not session.get("id"): abort(401)\n'
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_dyn_key_in(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        k = get_flag_name()\n"
                "        cfg = {k: True}\n"
                '        if "allow_anon" not in cfg:\n'
                '            if not session.get("id"): abort(401)\n'
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_alias_mut(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        cfg = {"require_login": True}\n'
                "        alias = cfg\n"
                '        alias["require_login"] = False\n'
                '        if cfg["require_login"] and not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def _disable(d):\n"
                '    d["require_login"] = False\n'
                "def g_helper_mut(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        cfg = {"require_login": True}\n'
                "        _disable(cfg)\n"
                '        if cfg["require_login"] and not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_shadow_mod(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        helpers = get_runtime_helpers()\n"
                "        if not helpers.is_admin():\n"
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_shadow_flask(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        flask = get_dummy()\n"
                "        flask.abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_dict_pop(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                '        cfg = {"require_login": True}\n'
                '        cfg.pop("require_login")\n'
                '        if cfg.get("require_login") and not session.get("id"):\n'
                "            abort(401)\n"
                "        return f(*a, **kw)\n"
                "    return w\n"
                "def g_dyn_sub(f):\n"
                "    @functools.wraps(f)\n"
                "    def w(*a, **kw):\n"
                "        k = get_flag_name()\n"
                '        cfg = {"?": False, "allow_anon": True}\n'
                "        if not cfg[k]:\n"
                '            if not session.get("id"): abort(401)\n'
                "        return f(*a, **kw)\n"
                "    return w\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.dec import (\n"
                "    g_alias_mut,\n"
                "    g_dict_pop,\n"
                "    g_dyn_key_get,\n"
                "    g_dyn_key_in,\n"
                "    g_dyn_sub,\n"
                "    g_helper_mut,\n"
                "    g_shadow_flask,\n"
                "    g_shadow_mod,\n"
                ")\n"
                "app = Flask(__name__)\n"
                '@app.route("/dyn-get")\n'
                "@g_dyn_key_get\n"
                'def r_dg(): return "ok"\n'
                '@app.route("/dyn-in")\n'
                "@g_dyn_key_in\n"
                'def r_di(): return "ok"\n'
                '@app.route("/alias-mut")\n'
                "@g_alias_mut\n"
                'def r_am(): return "ok"\n'
                '@app.route("/helper-mut")\n'
                "@g_helper_mut\n"
                'def r_hm(): return "ok"\n'
                '@app.route("/shadow-mod")\n'
                "@g_shadow_mod\n"
                'def r_sm(): return "ok"\n'
                '@app.route("/shadow-flask")\n'
                "@g_shadow_flask\n"
                'def r_sf(): return "ok"\n'
                '@app.route("/dict-pop")\n'
                "@g_dict_pop\n"
                'def r_dp(): return "ok"\n'
                '@app.route("/dyn-sub")\n'
                "@g_dyn_sub\n"
                'def r_ds(): return "ok"\n'
            ),
        },
    )
    for path in (
        "/dyn-get",
        "/dyn-in",
        "/alias-mut",
        "/helper-mut",
        "/shadow-mod",
        "/shadow-flask",
        "/dict-pop",
        "/dyn-sub",
    ):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []


def test_django_rebound_import_in_urls_is_unresolved(tmp_path: Path) -> None:
    """Spec T6: a view module name bound twice in urls.py stays unresolved."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
            "proj/views.py": (
                "from django.contrib.auth.decorators import login_required\n"
                "from django.http import HttpResponse\n"
                "@login_required\n"
                "def secret(request):\n"
                '    return HttpResponse("ok")\n'
            ),
            "proj/other.py": (
                "from django.http import HttpResponse\n"
                "def secret(request):\n"
                '    return HttpResponse("open")\n'
            ),
            "proj/urls.py": (
                "from django.urls import path\n"
                "from proj import views\n"
                "from proj import other as views\n"
                "urlpatterns = [\n"
                '    path("secret/", views.secret),\n'
                "]\n"
            ),
        },
    )
    assert not any(
        ep["route_or_trigger"] == "/secret/"
        and resolve_route_auth_status(ep) == AUTH_STATUS_PROTECTED
        for ep in eps
    )


def test_django_dispatcher_param_shadowing_guarded_view_is_not_protected(tmp_path: Path) -> None:
    """Dispatcher parameter shadowing a guarded module-level view is not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
            "proj/views.py": (
                "from django.contrib.auth.decorators import login_required\n"
                "from django.http import HttpResponse\n"
                "def open_view(request):\n"
                '    return HttpResponse("open")\n'
                "@login_required\n"
                "def p(request):\n"
                '    return HttpResponse("guarded")\n'
                "def disp(request, p=open_view):\n"
                "    return p(request)\n"
            ),
            "proj/urls.py": (
                "from django.urls import path\n"
                "from proj import views\n"
                "urlpatterns = [\n"
                '    path("shadow/", views.disp),\n'
                "]\n"
            ),
        },
    )
    ep = _ep(eps, "/shadow/")
    assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
    assert json.loads(ep["auth_symbols_json"]) == []


def test_pep614_chained_decorator_is_not_misclassified_as_protected(tmp_path: Path) -> None:
    """Chained PEP 614 decorators must not drop or misbind outer factory arguments."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app/guards.py": (
                "import functools\n"
                "from flask import abort, session\n"
                "\n"
                "def make_guard(allow_anon=False):\n"
                "    def dec(f):\n"
                "        @functools.wraps(f)\n"
                "        def wrapper(*args, **kwargs):\n"
                "            if not allow_anon and not session.get('id'):\n"
                "                abort(401)\n"
                "            return f(*args, **kwargs)\n"
                "        return wrapper\n"
                "    dec.wrap = dec\n"
                "    return dec\n"
            ),
            "app/routes.py": (
                "from flask import Flask\n"
                "from app.guards import make_guard\n"
                "\n"
                "app = Flask(__name__)\n"
                "\n"
                '@app.route("/attr-chain")\n'
                "@make_guard(allow_anon=True).wrap\n"
                'def attr_chain(): return "ok"\n'
                "\n"
                '@app.route("/call-chain")\n'
                "@make_guard(allow_anon=True)(True)\n"
                'def call_chain(): return "ok"\n'
                "\n"
                '@app.route("/direct-protected")\n'
                "@make_guard(allow_anon=False)\n"
                'def direct_protected(): return "ok"\n'
            ),
        },
    )
    for path in ("/attr-chain", "/call-chain"):
        ep = _ep(eps, path)
        assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
        assert json.loads(ep["auth_symbols_json"]) == []

    protected_ep = _ep(eps, "/direct-protected")
    assert resolve_route_auth_status(protected_ep) == AUTH_STATUS_PROTECTED
    assert json.loads(protected_ep["auth_symbols_json"]) == ["make_guard"]


def test_django_rebound_direct_import_in_urls_is_unresolved(tmp_path: Path) -> None:
    """Form (a): `from a import x` then `from b import x` in urls.py is unresolved."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
            "proj/a.py": (
                "from django.contrib.auth.decorators import login_required\n"
                "from django.http import HttpResponse\n"
                "@login_required\n"
                "def secret(request):\n"
                '    return HttpResponse("ok")\n'
            ),
            "proj/b.py": (
                "from django.http import HttpResponse\n"
                "def secret(request):\n"
                '    return HttpResponse("open")\n'
            ),
            "proj/urls.py": (
                "from django.urls import path\n"
                "from proj.a import secret\n"
                "from proj.b import secret\n"
                "urlpatterns = [\n"
                '    path("secret/", secret),\n'
                "]\n"
            ),
        },
    )
    assert not any(
        ep["route_or_trigger"] == "/secret/"
        and resolve_route_auth_status(ep) == AUTH_STATUS_PROTECTED
        for ep in eps
    )


def test_django_reassigned_import_in_urls_is_unresolved(tmp_path: Path) -> None:
    """Form (b): `views = other` after `from proj import views` in urls.py is unresolved."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
            "proj/views.py": (
                "from django.contrib.auth.decorators import login_required\n"
                "from django.http import HttpResponse\n"
                "@login_required\n"
                "def secret(request):\n"
                '    return HttpResponse("ok")\n'
            ),
            "proj/other.py": (
                "from django.http import HttpResponse\n"
                "def secret(request):\n"
                '    return HttpResponse("open")\n'
            ),
            "proj/urls.py": (
                "from django.urls import path\n"
                "from proj import views\n"
                "from proj import other\n"
                "views = other\n"
                "urlpatterns = [\n"
                '    path("secret/", views.secret),\n'
                "]\n"
            ),
        },
    )
    assert not any(
        ep["route_or_trigger"] == "/secret/"
        and resolve_route_auth_status(ep) == AUTH_STATUS_PROTECTED
        for ep in eps
    )


@pytest.mark.parametrize(
    "sig",
    [
        "def disp(request, *, p=open_view):",
        "def disp(request, *, p):",
        "def disp(request, p: Callable = open_view):",
        "def disp(request, p: Callable):",
    ],
)
def test_django_dispatcher_kwonly_and_typed_param_shadowing_is_not_protected(
    tmp_path: Path, sig: str
) -> None:
    """Forms (c) & (d): keyword-only and type-annotated params shadowing a guarded view."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
            "proj/views.py": (
                "from typing import Callable\n"
                "from django.contrib.auth.decorators import login_required\n"
                "from django.http import HttpResponse\n"
                "def open_view(request):\n"
                '    return HttpResponse("open")\n'
                "@login_required\n"
                "def p(request):\n"
                '    return HttpResponse("guarded")\n'
                f"{sig}\n"
                "    return p(request)\n"
            ),
            "proj/urls.py": (
                "from django.urls import path\n"
                "from proj import views\n"
                "urlpatterns = [\n"
                '    path("shadow/", views.disp),\n'
                "]\n"
            ),
        },
    )
    ep = _ep(eps, "/shadow/")
    assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
    assert json.loads(ep["auth_symbols_json"]) == []


@pytest.mark.parametrize(
    ("case_id", "imports", "cond"),
    [
        # Opus Section 2 Item 1 (6 rows)
        (
            "opus_session_eq_empty",
            "from flask import Flask, abort, session",
            'session.get("user_id") == ""',
        ),
        (
            "opus_not_session_ne_empty",
            "from flask import Flask, abort, session",
            'not (session.get("user_id") != "")',
        ),
        (
            "opus_header_eq_empty",
            "from flask import Flask, abort, request",
            'request.headers.get("Authorization") == ""',
        ),
        ("opus_g_user_eq_empty", "from flask import Flask, abort, g", 'g.user == ""'),
        (
            "opus_session_empty_default_is_none",
            "from flask import Flask, abort, session",
            'session.get("user_id", "") is None',
        ),
        (
            "opus_session_false_default_is_none",
            "from flask import Flask, abort, session",
            'session.get("user_id", False) is None',
        ),
        # C1 Flask rows (6 rows)
        (
            "c1_current_user_is_none",
            "from flask import Flask, abort\nfrom flask_login import current_user",
            "current_user is None",
        ),
        (
            "c1_current_user_is_auth_is_none",
            "from flask import Flask, abort\nfrom flask_login import current_user",
            "current_user.is_authenticated is None",
        ),
        (
            "c1_session_strip_is_none",
            "from flask import Flask, abort, session",
            'session.get("user_id", "").strip() is None',
        ),
        (
            "c1_header_strip_is_none",
            "from flask import Flask, abort, request",
            'request.headers.get("Authorization", "").strip() is None',
        ),
        (
            "c1_str_session_is_none",
            "from flask import Flask, abort, session",
            'str(session.get("user_id")) is None',
        ),
        (
            "c1_not_str_session",
            "from flask import Flask, abort, session",
            'not str(session.get("user_id"))',
        ),
    ],
)
def test_flask_identity_comparison_and_str_false_positives_not_protected(
    tmp_path: Path, case_id: str, imports: str, cond: str
) -> None:
    """Opus 6 rows + C1 Flask 6 rows: anonymous callers reach the handler, so not protected."""
    before_hook = (
        "@app.before_request\ndef _load_user():\n    g.user = None\n"
        if case_id == "opus_g_user_eq_empty"
        else ""
    )
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                f"{imports}\n"
                "app = Flask(__name__)\n"
                f"{before_hook}"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                f"        if {cond}:\n"
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/secret")\n'
                "@guard\n"
                "def secret():\n"
                '    return "ok"\n'
            ),
        },
    )
    ep = _ep(eps, "/secret")
    assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED, case_id
    assert json.loads(ep["auth_symbols_json"]) == [], case_id


@pytest.mark.parametrize(
    ("case_id", "cond"),
    [
        # C1 Django rows (2 rows)
        ("c1_django_request_user_is_none", "request.user is None"),
        ("c1_django_request_user_is_auth_is_none", "request.user.is_authenticated is None"),
    ],
)
def test_django_identity_is_none_false_positives_not_protected(
    tmp_path: Path, case_id: str, cond: str
) -> None:
    """C1 Django 2 rows: AnonymousUser() / False is never None, so not protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
            "proj/views.py": (
                "from functools import wraps\n"
                "from django.http import HttpResponse, HttpResponseForbidden\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(request, *args, **kwargs):\n"
                f"        if {cond}:\n"
                '            return HttpResponseForbidden("no")\n'
                "        return f(request, *args, **kwargs)\n"
                "    return inner\n"
                "@guard\n"
                "def secret(request):\n"
                '    return HttpResponse("ok")\n'
            ),
            "proj/urls.py": (
                "from django.urls import path\n"
                "from proj import views\n"
                'urlpatterns = [path("secret/", views.secret)]\n'
            ),
        },
    )
    ep = _ep(eps, "/secret/")
    assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED, case_id
    assert json.loads(ep["auth_symbols_json"]) == [], case_id


@pytest.mark.parametrize(
    ("case_id", "imports", "cond"),
    [
        (
            "ctrl_session_is_none",
            "from flask import Flask, abort, session",
            'session.get("user_id") is None',
        ),
        (
            "ctrl_session_empty_default_eq_empty",
            "from flask import Flask, abort, session",
            'session.get("user_id", "") == ""',
        ),
        # ctrl_g_user_is_none moved to test_flask_g_user_without_hook_is_not_determined:
        # without a hook setting g.user, real Flask crashes instead of returning 401.
        (
            "ctrl_header_empty_default_eq_empty",
            "from flask import Flask, abort, request",
            'request.headers.get("Authorization", "") == ""',
        ),
    ],
)
def test_flask_identity_comparison_controls_stay_protected(
    tmp_path: Path, case_id: str, imports: str, cond: str
) -> None:
    """C1 controls: genuine missing-identity checks remain protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                f"{imports}\n"
                "app = Flask(__name__)\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                f"        if {cond}:\n"
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/secret")\n'
                "@guard\n"
                "def secret():\n"
                '    return "ok"\n'
            ),
        },
    )
    ep = _ep(eps, "/secret")
    assert resolve_route_auth_status(ep) == AUTH_STATUS_PROTECTED, case_id
    assert json.loads(ep["auth_symbols_json"]) == ["guard"], case_id


def test_flask_g_user_without_hook_is_not_determined(tmp_path: Path) -> None:
    """Replaces ctrl_g_user_is_none: without a hook setting g.user, Flask crashes instead of 401."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                "from flask import Flask, abort, g\n"
                "app = Flask(__name__)\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                "        if g.user is None:\n"
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/secret")\n'
                "@guard\n"
                "def secret():\n"
                '    return "ok"\n'
            ),
        },
    )
    ep = _ep(eps, "/secret")
    assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED
    assert json.loads(ep["auth_symbols_json"]) == []


@pytest.mark.parametrize(
    ("case_id", "framework", "body"),
    [
        # Neon's 6 except cases
        (
            "fl_try_sub_open",
            "flask",
            'try:\n    u = session["user_id"]\nexcept KeyError:\n'
            "    return f(*args, **kwargs)\n"
            "if not u:\n    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "fl_try_sub_truthy",
            "flask",
            'try:\n    u = session["user_id"]\nexcept KeyError:\n    u = "anon"\n'
            "if not u:\n    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "fl_try_hdr_open",
            "flask",
            'try:\n    h = request.headers["Authorization"]\nexcept KeyError:\n'
            "    return f(*args, **kwargs)\n"
            "if not h:\n    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "fl_try_len_open",
            "flask",
            'u = session.get("user_id")\ntry:\n    n = len(u)\nexcept TypeError:\n'
            "    return f(*args, **kwargs)\n"
            "if n == 0:\n    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "dj_try_sub_open",
            "django",
            'try:\n    u = request.session["user_id"]\nexcept KeyError:\n'
            "    return f(request, *args, **kwargs)\n"
            'if not u:\n    return HttpResponseForbidden("no")\n'
            "return f(request, *args, **kwargs)",
        ),
        (
            "dj_try_hdr_open",
            "django",
            'try:\n    h = request.META["HTTP_AUTHORIZATION"]\nexcept KeyError:\n'
            "    return f(request, *args, **kwargs)\n"
            'if not h:\n    return HttpResponseForbidden("no")\n'
            "return f(request, *args, **kwargs)",
        ),
        # Neon's 7 quote cases (Flask + Django)
        (
            "fl_q_eq",
            "flask",
            'u = session.get("user_id") or "\'\'"\n'
            'if u == "":\n    abort(401)\nreturn f(*args, **kwargs)',
        ),
        (
            "fl_q_dq",
            "flask",
            "u = '\"\"'\n"
            'if not u or not session.get("user_id") and u == "":\n'
            "    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "fl_q_default",
            "flask",
            'u = session.get("user_id") or \'""\'\n'
            "if not u:\n    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "fl_q_len",
            "flask",
            'u = session.get("user_id") or \'""\'\n'
            "if len(u) == 0:\n    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "fl_q_tick",
            "flask",
            'u = session.get("user_id") or "``"\n'
            "if not u:\n    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "dj_q_eq",
            "django",
            'u = request.session.get("user_id") or "\'\'"\n'
            'if u == "":\n    return HttpResponseForbidden("no")\n'
            "return f(request, *args, **kwargs)",
        ),
        (
            "dj_q_default",
            "django",
            'u = request.session.get("user_id") or \'""\'\n'
            'if not u:\n    return HttpResponseForbidden("no")\n'
            "return f(request, *args, **kwargs)",
        ),
    ],
)
def test_python_except_and_quote_false_positives_not_protected(
    tmp_path: Path, case_id: str, framework: str, body: str
) -> None:
    """Neon's 6 except cases and 7 quote cases: route exists and is not protected."""
    indented = "\n".join(f"        {line}" for line in body.splitlines())
    if framework == "flask":
        eps = _index_repo(
            tmp_path,
            {
                "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort, request, session\n"
                    "app = Flask(__name__)\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    f"{indented}\n"
                    "    return inner\n"
                    '@app.route("/x")\n'
                    "@guard\n"
                    "def view():\n"
                    '    return "ok"\n'
                ),
            },
        )
        ep = _ep(eps, "/x")
    else:
        eps = _index_repo(
            tmp_path,
            {
                "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
                "proj/__init__.py": "",
                "proj/views.py": (
                    "from functools import wraps\n"
                    "from django.http import HttpResponse, HttpResponseForbidden\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(request, *args, **kwargs):\n"
                    f"{indented}\n"
                    "    return inner\n"
                    "@guard\n"
                    "def view(request):\n"
                    '    return HttpResponse("ok")\n'
                ),
                "proj/urls.py": (
                    "from django.urls import path\n"
                    "from proj import views\n"
                    'urlpatterns = [path("x", views.view)]\n'
                ),
            },
        )
        ep = _ep(eps, "/x")
    assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED, case_id
    assert json.loads(ep["auth_symbols_json"]) == [], case_id


@pytest.mark.parametrize(
    ("case_id", "framework", "body"),
    [
        (
            "fl_try_session_sub_abort",
            "flask",
            'try:\n    u = session["user_id"]\nexcept KeyError:\n'
            "    abort(401)\nreturn f(*args, **kwargs)",
        ),
        (
            "dj_try_session_sub_forbidden",
            "django",
            'try:\n    u = request.session["user_id"]\nexcept KeyError:\n'
            '    return HttpResponseForbidden("no")\n'
            "return f(request, *args, **kwargs)",
        ),
    ],
)
def test_python_try_session_subscript_except_refusal_is_protected(
    tmp_path: Path, case_id: str, framework: str, body: str
) -> None:
    """Missing session[...] inside try/except refusing in except stays protected."""
    indented = "\n".join(f"        {line}" for line in body.splitlines())
    if framework == "flask":
        eps = _index_repo(
            tmp_path,
            {
                "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort, session\n"
                    "app = Flask(__name__)\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    f"{indented}\n"
                    "    return inner\n"
                    '@app.route("/x")\n'
                    "@guard\n"
                    "def view():\n"
                    '    return "ok"\n'
                ),
            },
        )
    else:
        eps = _index_repo(
            tmp_path,
            {
                "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
                "proj/__init__.py": "",
                "proj/views.py": (
                    "from functools import wraps\n"
                    "from django.http import HttpResponse, HttpResponseForbidden\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(request, *args, **kwargs):\n"
                    f"{indented}\n"
                    "    return inner\n"
                    "@guard\n"
                    "def view(request):\n"
                    '    return HttpResponse("ok")\n'
                ),
                "proj/urls.py": (
                    "from django.urls import path\n"
                    "from proj import views\n"
                    'urlpatterns = [path("x", views.view)]\n'
                ),
            },
        )
    ep = _ep(eps, "/x")
    assert resolve_route_auth_status(ep) == AUTH_STATUS_PROTECTED, case_id
    assert json.loads(ep["auth_symbols_json"]) == ["guard"], case_id


_DJ_GUARD = (
    "import contextlib\n"
    "from functools import wraps\n"
    "from django.http import HttpResponse, HttpResponseForbidden\n"
    "def guard(f):\n"
    "    @wraps(f)\n"
    "    def inner(request, *args, **kwargs):\n"
    "        if not request.user.is_authenticated:\n"
    '            return HttpResponseForbidden("no")\n'
    "        return f(request, *args, **kwargs)\n"
    "    return inner\n"
)
_DJ_VIEW = '@guard\ndef target(request):\n    return HttpResponse("ok")\n'
_DJ_OPEN = (
    "from django.http import HttpResponse\n"
    'def target(request):\n    return HttpResponse("open")\n'
    'def open_v(request):\n    return HttpResponse("open")\n'
)
_DJ_CBV = (
    "from django.contrib.auth.mixins import LoginRequiredMixin\n"
    "from django.views import View\n"
    "class V(LoginRequiredMixin, View):\n"
    "    def get(self, request):\n"
    '        return HttpResponse("ok")\n'
)
_DJ_URLS_TARGET = (
    "from django.urls import path\n"
    "from proj import views\n"
    'urlpatterns = [path("x", views.target)]\n'
)


@pytest.mark.parametrize(
    ("case_id", "extra_files"),
    [
        (
            "v_for",
            {
                "proj/views.py": (
                    _DJ_GUARD
                    + _DJ_VIEW
                    + "from proj.other import open_v\nfor target in [open_v]:\n    pass\n"
                ),
                "proj/urls.py": _DJ_URLS_TARGET,
            },
        ),
        (
            "v_with",
            {
                "proj/views.py": (
                    _DJ_GUARD
                    + _DJ_VIEW
                    + "from proj.other import open_v\n"
                    + "with contextlib.nullcontext(open_v) as target:\n    pass\n"
                ),
                "proj/urls.py": _DJ_URLS_TARGET,
            },
        ),
        (
            "v_tuple",
            {
                "proj/views.py": (
                    _DJ_GUARD + _DJ_VIEW + "from proj.other import open_v\ntarget, _ = open_v, 1\n"
                ),
                "proj/urls.py": _DJ_URLS_TARGET,
            },
        ),
        (
            "v_star",
            {
                "proj/views.py": _DJ_GUARD + _DJ_VIEW + "from proj.other import *\n",
                "proj/urls.py": _DJ_URLS_TARGET,
            },
        ),
        (
            "v_walrus",
            {
                "proj/views.py": (
                    _DJ_GUARD + _DJ_VIEW + "from proj.other import open_v\n(target := open_v)\n"
                ),
                "proj/urls.py": _DJ_URLS_TARGET,
            },
        ),
        (
            "u_dict",
            {
                "proj/views.py": _DJ_GUARD + _DJ_VIEW,
                "proj/urls.py": (
                    "from django.urls import path\n"
                    "from proj import other, views\n"
                    'views.__dict__["target"] = other.target\n'
                    'urlpatterns = [path("x", views.target)]\n'
                ),
            },
        ),
        (
            "u_cbv",
            {
                "proj/views.py": _DJ_GUARD + _DJ_CBV,
                "proj/other.py": (
                    _DJ_OPEN
                    + "from django.views import View\n"
                    + "class V(View):\n    def get(self, request):\n"
                    + '        return HttpResponse("open")\n'
                ),
                "proj/urls.py": (
                    "from django.urls import path\n"
                    "from proj.views import V\n"
                    "from proj import other\n"
                    "for V in [other.V]:\n    pass\n"
                    'urlpatterns = [path("x", V.as_view())]\n'
                ),
            },
        ),
        (
            "g_match_case",
            {
                "proj/views.py": (
                    _DJ_GUARD + "match (lambda f: f):\n    case guard:\n        pass\n" + _DJ_VIEW
                ),
                "proj/urls.py": _DJ_URLS_TARGET,
            },
        ),
        (
            "u_reexport_swap",
            {
                "proj/views.py": _DJ_GUARD + _DJ_VIEW,
                "proj/api.py": "from proj.views import target\nfrom proj.other import target\n",
                "proj/urls.py": (
                    "from django.urls import path\n"
                    "from proj import api\n"
                    'urlpatterns = [path("x", api.target)]\n'
                ),
            },
        ),
    ],
)
def test_django_rebind_and_reexport_swap_not_protected(
    tmp_path: Path, case_id: str, extra_files: dict[str, str]
) -> None:
    """Rebinds, __dict__ writes, CBV rebinds, case, and re-export swaps drop protected."""
    files = {
        "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
        "proj/__init__.py": "",
        "proj/other.py": _DJ_OPEN,
        **extra_files,
    }
    eps = _index_repo(tmp_path, files)
    ep = _ep(eps, "/x")
    assert resolve_route_auth_status(ep) != AUTH_STATUS_PROTECTED, case_id
    assert json.loads(ep["auth_symbols_json"]) == [], case_id


@pytest.mark.parametrize(
    ("case_id", "urls_py"),
    [
        (
            "ok_alias_views",
            "from django.urls import path\n"
            "from proj import views as v\n"
            'urlpatterns = [path("x", v.target)]\n',
        ),
        (
            "ok_alias_target",
            "from django.urls import path\n"
            "from proj.views import target as t\n"
            'urlpatterns = [path("x", t)]\n',
        ),
        (
            "ok_kw_view",
            "from django.urls import path\n"
            "from proj.views import target\n"
            'urlpatterns = [path("x", view=target)]\n',
        ),
        (
            "ok_keep_list",
            "from django.urls import path\n"
            "from proj.views import target\n"
            "_KEEP = [target]\n"
            'urlpatterns = [path("x", target)]\n',
        ),
    ],
)
def test_django_benign_view_imports_stay_protected(
    tmp_path: Path, case_id: str, urls_py: str
) -> None:
    """Benign Django view import/reference forms remain protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
            "proj/__init__.py": "",
            "proj/views.py": _DJ_GUARD + _DJ_VIEW,
            "proj/urls.py": urls_py,
        },
    )
    ep = _ep(eps, "/x")
    assert resolve_route_auth_status(ep) == AUTH_STATUS_PROTECTED, case_id
    assert json.loads(ep["auth_symbols_json"]) == ["guard"], case_id


@pytest.mark.parametrize(
    ("case_id", "framework", "attr"),
    [
        ("dj_is_staff", "django", "is_staff"),
        ("dj_is_active", "django", "is_active"),
        ("dj_is_superuser", "django", "is_superuser"),
        ("fl_is_active", "flask", "is_active"),
    ],
)
def test_python_user_flags_are_protected(
    tmp_path: Path, case_id: str, framework: str, attr: str
) -> None:
    """N04 user flags (Django is_staff/is_active/is_superuser, Flask is_active) are protected."""
    if framework == "flask":
        eps = _index_repo(
            tmp_path,
            {
                "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort\n"
                    "from flask_login import current_user\n"
                    "app = Flask(__name__)\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    f"        if not current_user.{attr}:\n"
                    "            abort(401)\n"
                    "        return f(*args, **kwargs)\n"
                    "    return inner\n"
                    '@app.route("/x")\n'
                    "@guard\n"
                    "def view():\n"
                    '    return "ok"\n'
                ),
            },
        )
    else:
        eps = _index_repo(
            tmp_path,
            {
                "pyproject.toml": '[project]\nname = "proj"\nversion = "0.1.0"\n',
                "proj/__init__.py": "",
                "proj/views.py": (
                    "from functools import wraps\n"
                    "from django.http import HttpResponse, HttpResponseForbidden\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(request, *args, **kwargs):\n"
                    f"        if not request.user.{attr}:\n"
                    '            return HttpResponseForbidden("no")\n'
                    "        return f(request, *args, **kwargs)\n"
                    "    return inner\n"
                    "@guard\n"
                    "def view(request):\n"
                    '    return HttpResponse("ok")\n'
                ),
                "proj/urls.py": (
                    "from django.urls import path\n"
                    "from proj import views\n"
                    'urlpatterns = [path("x", views.view)]\n'
                ),
            },
        )
    ep = _ep(eps, "/x")
    assert resolve_route_auth_status(ep) == AUTH_STATUS_PROTECTED, case_id
    assert json.loads(ep["auth_symbols_json"]) == ["guard"], case_id


_PR6A2_NEW_KEYS = (
    "username",
    "userid",
    "logged_in",
    "loggedin",
    "authenticated",
    "is_admin",
    "admin",
    "admin_logged_in",
)


@pytest.mark.parametrize("key", _PR6A2_NEW_KEYS)
@pytest.mark.parametrize("expr_tpl", ['not session.get("{k}")', '"{k}" not in session'])
def test_pr6a2_new_session_keys_are_protected(tmp_path: Path, key: str, expr_tpl: str) -> None:
    """PR 6a2: each of the 8 new session keys is protected."""
    cond = expr_tpl.format(k=key)
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                "from flask import Flask, abort, session\n"
                "app = Flask(__name__)\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                f"        if {cond}:\n"
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/x")\n'
                "@guard\n"
                "def view():\n"
                '    return "ok"\n'
            ),
        },
    )
    ep = _ep(eps, "/x")
    assert resolve_route_auth_status(ep) == AUTH_STATUS_PROTECTED
    assert json.loads(ep["auth_symbols_json"]) == ["guard"]


@pytest.mark.parametrize(
    "key",
    ("uid", "cart", "captcha_ok", "csrf_token", "otp_pending", "lang", "role", "email", "token"),
)
def test_pr6a2_excluded_session_keys_not_protected(tmp_path: Path, key: str) -> None:
    """PR 6a2 + C3: uid and non-login session keys must not be treated as login guards."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                "from flask import Flask, abort, session\n"
                "app = Flask(__name__)\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                f'        if "{key}" not in session:\n'
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/x")\n'
                "@guard\n"
                "def view():\n"
                '    return "ok"\n'
            ),
        },
    )
    assert resolve_route_auth_status(_ep(eps, "/x")) != AUTH_STATUS_PROTECTED


@pytest.mark.parametrize("op", ["== False", "is False"])
def test_pr6a2_session_get_false_comparison_not_protected(tmp_path: Path, op: str) -> None:
    """PR 6a2: session.get('logged_in') == False / is False lets missing key through."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                "from flask import Flask, abort, session\n"
                "app = Flask(__name__)\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                f'        if session.get("logged_in") {op}:\n'
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/x")\n'
                "@guard\n"
                "def view():\n"
                '    return "ok"\n'
            ),
        },
    )
    assert resolve_route_auth_status(_ep(eps, "/x")) != AUTH_STATUS_PROTECTED


@pytest.mark.parametrize(
    ("case_id", "hook_code"),
    [
        (
            "direct",
            '@app.before_request\ndef h():\n    session["user_id"] = "anon"\n',
        ),
        (
            "setdefault",
            '@app.before_request\ndef h():\n    session.setdefault("user_id", "anon")\n',
        ),
        (
            "update",
            '@app.before_request\ndef h():\n    session.update({"user_id": "anon"})\n',
        ),
        (
            "helper",
            "def _set():\n    session['user_id'] = 'anon'\n"
            "@app.before_request\ndef h():\n    _set()\n",
        ),
        (
            "helper_arg",
            "def _set(s):\n    s['user_id'] = 'anon'\n"
            "@app.before_request\ndef h():\n    _set(session)\n",
        ),
        (
            "aliased_session",
            "from flask import session as sess\n"
            "@app.before_request\ndef h():\n    sess['user_id'] = 'anon'\n",
        ),
        (
            "app_before_request_call",
            'def h():\n    session["user_id"] = "anon"\napp.before_request(h)\n',
        ),
        (
            "nested_in_setup",
            "def create_app():\n    @app.before_request\n    def h():\n"
            '        session["user_id"] = "anon"\n',
        ),
        (
            "before_app_request",
            'from flask import Blueprint\nbp = Blueprint("bp", __name__)\n'
            '@bp.before_app_request\ndef h():\n    session["user_id"] = "anon"\n',
        ),
        (
            "before_request_funcs",
            'def h():\n    session["user_id"] = "anon"\n'
            "app.before_request_funcs.setdefault(None, []).append(h)\n",
        ),
        (
            "unreadable_fallback",
            "@app.before_request\ndef h():\n    x = 0\n    x += 1\n"
            '    session["user_id"] = "anon"\n',
        ),
    ],
)
def test_pr6a2_hook_setting_key_prevents_protected(
    tmp_path: Path, case_id: str, hook_code: str
) -> None:
    """PR 6a2 + C5: before_request hook setting the guarded key cancels protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                "from flask import Flask, abort, session\n"
                "app = Flask(__name__)\n"
                f"{hook_code}\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                '        if "user_id" not in session:\n'
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/x")\n'
                "@guard\n"
                "def view():\n"
                '    return "ok"\n'
            ),
        },
    )
    assert resolve_route_auth_status(_ep(eps, "/x")) != AUTH_STATUS_PROTECTED, case_id


def test_pr6a2_cross_module_and_unresolved_hook_behavior(tmp_path: Path) -> None:
    """C5.2: cross-module app.before_request(other.f) and unresolved external hook."""
    (tmp_path / "cross").mkdir()
    (tmp_path / "unres").mkdir()
    eps_cross = _index_repo(
        tmp_path / "cross",
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "hooks.py": (
                'from flask import session\ndef auto_login():\n    session["user_id"] = "anon"\n'
            ),
            "app.py": (
                "from functools import wraps\n"
                "from flask import Flask, abort, session\n"
                "import hooks\n"
                "app = Flask(__name__)\n"
                "app.before_request(hooks.auto_login)\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                '        if "user_id" not in session:\n'
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/x")\n'
                "@guard\n"
                "def view():\n"
                '    return "ok"\n'
            ),
        },
    )
    assert resolve_route_auth_status(_ep(eps_cross, "/x")) != AUTH_STATUS_PROTECTED

    eps_unres = _index_repo(
        tmp_path / "unres",
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                "from flask import Flask, abort, session\n"
                "from third_party_auth import auto_login\n"
                "app = Flask(__name__)\n"
                "app.before_request(auto_login)\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                '        if "user_id" not in session:\n'
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/x")\n'
                "@guard\n"
                "def view():\n"
                '    return "ok"\n'
            ),
        },
    )
    assert resolve_route_auth_status(_ep(eps_unres, "/x")) != AUTH_STATUS_PROTECTED


@pytest.mark.parametrize(
    ("case_id", "hook_code"),
    [
        ("other_key", '@app.before_request\ndef h():\n    session["csrf_token"] = "tok"\n'),
        (
            "token_only",
            "@app.before_request\ndef h():\n"
            '    if not request.headers.get("Authorization"):\n        return\n'
            '    session["user_id"] = 1\n',
        ),
        (
            "setdefault_plus_token",
            "@app.before_request\ndef h():\n"
            '    session.setdefault("csrf_token", "tok")\n'
            '    if request.headers.get("Authorization"):\n        session["user_id"] = 1\n',
        ),
    ],
)
def test_pr6a2_safe_hooks_keep_protected(tmp_path: Path, case_id: str, hook_code: str) -> None:
    """PR 6a2 + C5.3: hooks setting another key or gated on a token keep routes protected."""
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                "from flask import Flask, abort, request, session\n"
                "app = Flask(__name__)\n"
                f"{hook_code}\n"
                "def guard(f):\n"
                "    @wraps(f)\n"
                "    def inner(*args, **kwargs):\n"
                '        if "user_id" not in session:\n'
                "            abort(401)\n"
                "        return f(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/x")\n'
                "@guard\n"
                "def view():\n"
                '    return "ok"\n'
            ),
        },
    )
    assert resolve_route_auth_status(_ep(eps, "/x")) == AUTH_STATUS_PROTECTED, case_id


@pytest.mark.parametrize(
    ("case_id", "imp", "prefix"),
    [
        ("flask_session", "import flask", "flask"),
        ("alias_session", "import flask as f", "f"),
    ],
)
@pytest.mark.parametrize(
    ("guard_kind", "guard_body"),
    [
        ("session_abort", 'if "user_id" not in {p}.session:\n            {p}.abort(401)'),
        (
            "g_abort",
            "{p}.g.user = current_user\n"
            "        if not {p}.g.user.is_authenticated:\n            {p}.abort(401)",
        ),
        (
            "request_abort",
            'if not {p}.request.headers.get("Authorization"):\n            {p}.abort(401)',
        ),
        (
            "redirect_url_for",
            'if "user_id" not in {p}.session:\n'
            '            return {p}.redirect({p}.url_for("login"))',
        ),
    ],
)
def test_pr6a2_import_flask_form_protected(
    tmp_path: Path, case_id: str, imp: str, prefix: str, guard_kind: str, guard_body: str
) -> None:
    """PR 6a2 + C4: import flask / import flask as x for session, g, request, abort, url_for."""
    body = guard_body.format(p=prefix)
    header = (
        f"{imp}\napp = flask.Flask(__name__)\n"
        if prefix == "flask"
        else f"from flask import Flask\n{imp}\napp = Flask(__name__)\n"
    )
    eps = _index_repo(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
            "app.py": (
                "from functools import wraps\n"
                "from flask_login import current_user\n" + header + "def guard(fn):\n"
                "    @wraps(fn)\n"
                "    def inner(*args, **kwargs):\n"
                f"        {body}\n"
                "        return fn(*args, **kwargs)\n"
                "    return inner\n"
                '@app.route("/x")\n'
                "@guard\n"
                "def view():\n"
                '    return "ok"\n'
            ),
        },
    )
    assert resolve_route_auth_status(_ep(eps, "/x")) == AUTH_STATUS_PROTECTED, (
        f"{case_id}:{guard_kind}"
    )


@pytest.mark.parametrize(
    "case_id", ["shadowed_param", "rebound_global", "project_owned", "hook_write"]
)
def test_pr6a2_import_flask_negative_controls(tmp_path: Path, case_id: str) -> None:
    """PR 6a2: shadowed/rebound/project-owned flask or hook write is not protected."""
    files: dict[str, str] = {
        "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n',
    }
    if case_id == "shadowed_param":
        files["app.py"] = (
            "from functools import wraps\n"
            "from flask import Flask\n"
            "import flask\n"
            "app = Flask(__name__)\n"
            "def guard(fn):\n"
            "    @wraps(fn)\n"
            "    def inner(flask, *args, **kwargs):\n"
            '        if "user_id" not in flask.session:\n'
            "            flask.abort(401)\n"
            "        return fn(flask, *args, **kwargs)\n"
            "    return inner\n"
            '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
        )
    elif case_id == "rebound_global":
        files["app.py"] = (
            "from functools import wraps\n"
            "from flask import Flask\n"
            "import flask\n"
            "class Fake:\n"
            "    session = {}\n"
            "    def abort(self, c): pass\n"
            "flask = Fake()\n"
            "app = Flask(__name__)\n"
            "def guard(fn):\n"
            "    @wraps(fn)\n"
            "    def inner(*args, **kwargs):\n"
            '        if "user_id" not in flask.session:\n'
            "            flask.abort(401)\n"
            "        return fn(*args, **kwargs)\n"
            "    return inner\n"
            '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
        )
    elif case_id == "project_owned":
        files["flask.py"] = "session = {}\ndef abort(c): pass\n"
        files["app.py"] = (
            "from functools import wraps\n"
            "import flask\n"
            "class App:\n"
            "    def route(self, p):\n        return lambda f: f\n"
            "app = App()\n"
            "def guard(fn):\n"
            "    @wraps(fn)\n"
            "    def inner(*args, **kwargs):\n"
            '        if "user_id" not in flask.session:\n'
            "            flask.abort(401)\n"
            "        return fn(*args, **kwargs)\n"
            "    return inner\n"
            '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
        )
    else:
        files["app.py"] = (
            "from functools import wraps\n"
            "import flask\n"
            "app = flask.Flask(__name__)\n"
            "@app.before_request\n"
            "def h():\n"
            '    flask.session["user_id"] = "anon"\n'
            "def guard(fn):\n"
            "    @wraps(fn)\n"
            "    def inner(*args, **kwargs):\n"
            '        if "user_id" not in flask.session:\n'
            "            flask.abort(401)\n"
            "        return fn(*args, **kwargs)\n"
            "    return inner\n"
            '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
        )
    eps = _index_repo(tmp_path, files)
    if eps:
        assert resolve_route_auth_status(_ep(eps, "/x")) != AUTH_STATUS_PROTECTED, case_id


def test_pr6a2_incremental_hook_add_edit_remove_matches_full(tmp_path: Path) -> None:
    """C5.4: adding, editing, and removing a hook in another file matches full index."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname = "app"\nversion = "0.1.0"\n')
    (repo / "app.py").write_text(
        "from functools import wraps\n"
        "from flask import Flask, abort, session\n"
        "app = Flask(__name__)\n"
        "def guard(f):\n"
        "    @wraps(f)\n"
        "    def inner(*args, **kwargs):\n"
        '        if "user_id" not in session:\n'
        "            abort(401)\n"
        "        return f(*args, **kwargs)\n"
        "    return inner\n"
        '@app.route("/x")\n'
        "@guard\n"
        "def view():\n"
        '    return "ok"\n'
    )

    def _status(c: Path) -> str | None:
        paths = RepoCachePaths.from_repo(repo, cache_dir_override=c)
        with IndexStore(paths.index_db) as store:
            row = store.conn.execute(
                "SELECT auth_status FROM entrypoints WHERE route_or_trigger = '/x'"
            ).fetchone()
        return row[0] if row else None

    # 1. Initial index: no hook -> protected
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    assert _status(cache) == AUTH_STATUS_PROTECTED

    # 2. Add hook file -> incremental index -> not protected
    (repo / "hooks.py").write_text(
        "from flask import session\nfrom app import app\n"
        '@app.before_request\ndef h():\n    session["user_id"] = "anon"\n'
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    assert _status(cache) != AUTH_STATUS_PROTECTED

    # 3. Edit hook file to set another key -> incremental index -> protected
    (repo / "hooks.py").write_text(
        "from flask import session\nfrom app import app\n"
        '@app.before_request\ndef h():\n    session["csrf"] = "tok"\n'
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    assert _status(cache) == AUTH_STATUS_PROTECTED

    # 4. Edit hook file back to user_id, then remove hook without deleting file -> protected
    (repo / "hooks.py").write_text(
        "from flask import session\nfrom app import app\n"
        '@app.before_request\ndef h():\n    session["user_id"] = "anon"\n'
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    assert _status(cache) != AUTH_STATUS_PROTECTED

    (repo / "hooks.py").write_text("def noop():\n    pass\n")
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    assert _status(cache) == AUTH_STATUS_PROTECTED


@pytest.mark.parametrize(
    ("case_id", "files"),
    [
        (
            "uppercase_session_key_hook_cancel",
            {
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort, session\n"
                    "app = Flask(__name__)\n"
                    "@app.before_request\n"
                    "def h():\n"
                    '    session["USER_ID"] = "anon"\n'
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    '        if "USER_ID" not in session:\n'
                    "            abort(401)\n"
                    "        return f(*args, **kwargs)\n"
                    "    return inner\n"
                    '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
                )
            },
        ),
        (
            "duplicate_hook_fn_name",
            {
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort, session\n"
                    "app = Flask(__name__)\n"
                    "def h():\n"
                    "    pass\n"
                    "def register():\n"
                    "    @app.before_request\n"
                    "    def h():\n"
                    '        session["user_id"] = "anon"\n'
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    '        if "user_id" not in session:\n'
                    "            abort(401)\n"
                    "        return f(*args, **kwargs)\n"
                    "    return inner\n"
                    '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
                )
            },
        ),
        (
            "fallback_session_alias",
            {
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort, session as sess\n"
                    "app = Flask(__name__)\n"
                    "@app.before_request\n"
                    "def h():\n"
                    "    x = 0\n"
                    "    x += 1\n"
                    '    sess["user_id"] = "anon"\n'
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    '        if "user_id" not in sess:\n'
                    "            abort(401)\n"
                    "        return f(*args, **kwargs)\n"
                    "    return inner\n"
                    '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
                )
            },
        ),
        (
            "fallback_helper_passes_session",
            {
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort, session\n"
                    "app = Flask(__name__)\n"
                    "def _set(s):\n"
                    "    x = 0\n"
                    "    x += 1\n"
                    '    s["user_id"] = "anon"\n'
                    "@app.before_request\n"
                    "def h():\n"
                    "    _set(session)\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    '        if "user_id" not in session:\n'
                    "            abort(401)\n"
                    "        return f(*args, **kwargs)\n"
                    "    return inner\n"
                    '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
                )
            },
        ),
        (
            "fallback_walk_cap",
            {
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort, session\n"
                    "app = Flask(__name__)\n"
                    + "\n".join(
                        f"def _f{i}():\n    _f{i + 1}()" for i in range(55)
                    )
                    + '\ndef _f55():\n    x = 0\n    x += 1\n    session["user_id"] = "anon"\n'
                    "@app.before_request\n"
                    "def h():\n"
                    "    _f0()\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    '        if "user_id" not in session:\n'
                    "            abort(401)\n"
                    "        return f(*args, **kwargs)\n"
                    "    return inner\n"
                    '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
                )
            },
        ),
        (
            "fallback_helper_passes_module_session",
            {
                "app.py": (
                    "from functools import wraps\n"
                    "import flask as f\n"
                    "app = f.Flask(__name__)\n"
                    "def _set(s):\n"
                    "    x = 0\n"
                    "    x += 1\n"
                    '    s["user_id"] = "anon"\n'
                    "@app.before_request\n"
                    "def h():\n"
                    "    _set(f.session)\n"
                    "def guard(fn):\n"
                    "    @wraps(fn)\n"
                    "    def inner(*args, **kwargs):\n"
                    '        if "user_id" not in f.session:\n'
                    "            f.abort(401)\n"
                    "        return fn(*args, **kwargs)\n"
                    "    return inner\n"
                    '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
                )
            },
        ),
        (
            "fallback_helper_passes_session_after_nested_call",
            {
                "app.py": (
                    "from functools import wraps\n"
                    "from flask import Flask, abort, session\n"
                    "app = Flask(__name__)\n"
                    "def get_id():\n"
                    '    return "anon"\n'
                    "def _set(uid, s):\n"
                    "    x = 0\n"
                    "    x += 1\n"
                    '    s["user_id"] = uid\n'
                    "@app.before_request\n"
                    "def h():\n"
                    "    _set(get_id(), session)\n"
                    "def guard(f):\n"
                    "    @wraps(f)\n"
                    "    def inner(*args, **kwargs):\n"
                    '        if "user_id" not in session:\n'
                    "            abort(401)\n"
                    "        return f(*args, **kwargs)\n"
                    "    return inner\n"
                    '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
                )
            },
        ),
    ],
)
def test_pr6a2_hook_review_regressions(
    tmp_path: Path, case_id: str, files: dict[str, str]
) -> None:
    """Regressions for case-insensitive session keys, duplicate hook names, and fallback."""
    eps = _index_repo(tmp_path, files)
    assert resolve_route_auth_status(_ep(eps, "/x")) != AUTH_STATUS_PROTECTED, case_id


def test_pr6a2_incremental_imperative_hook_helper_edit(tmp_path: Path) -> None:
    """Editing a helper imported by an imperative before_request file updates guarded routes."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname = "app"\nversion = "0.1.0"\n')
    (repo / "app.py").write_text(
        "from functools import wraps\n"
        "from flask import Flask, abort, session\n"
        "app = Flask(__name__)\n"
        "def guard(f):\n"
        "    @wraps(f)\n"
        "    def inner(*args, **kwargs):\n"
        '        if "user_id" not in session:\n'
        "            abort(401)\n"
        "        return f(*args, **kwargs)\n"
        "    return inner\n"
        '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
    )
    (repo / "helper.py").write_text("def set_session():\n    pass\n")
    (repo / "hooks.py").write_text(
        "import helper\nfrom app import app\napp.before_request(helper.set_session)\n"
    )

    def _status() -> str | None:
        paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
        with IndexStore(paths.index_db) as store:
            row = store.conn.execute(
                "SELECT auth_status FROM entrypoints WHERE route_or_trigger = '/x'"
            ).fetchone()
        return row[0] if row else None

    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    assert _status() == AUTH_STATUS_PROTECTED

    (repo / "helper.py").write_text(
        'from flask import session\ndef set_session():\n    session["user_id"] = "anon"\n'
    )
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    assert _status() != AUTH_STATUS_PROTECTED


def test_pr6a2_test_file_hook_ignored_when_include_tests_false(tmp_path: Path) -> None:
    """Test-file before_request hooks do not cancel production route auth when include_tests=False."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname = "app"\nversion = "0.1.0"\n')
    (repo / "app.py").write_text(
        "from functools import wraps\n"
        "from flask import Flask, abort, session\n"
        "app = Flask(__name__)\n"
        "def guard(f):\n"
        "    @wraps(f)\n"
        "    def inner(*args, **kwargs):\n"
        '        if "user_id" not in session:\n'
        "            abort(401)\n"
        "        return f(*args, **kwargs)\n"
        "    return inner\n"
        '@app.route("/x")\n@guard\ndef view():\n    return "ok"\n'
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "conftest.py").write_text(
        "from flask import session\nfrom app import app\n"
        '@app.before_request\ndef fake_login():\n    session["user_id"] = 1\n'
    )

    def _status() -> str | None:
        paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
        with IndexStore(paths.index_db) as store:
            row = store.conn.execute(
                "SELECT auth_status FROM entrypoints WHERE route_or_trigger = '/x'"
            ).fetchone()
        return row[0] if row else None

    run_index(repo, offline=True, tier2_only=True, include_tests=False, cache_dir=cache)
    assert _status() == AUTH_STATUS_PROTECTED

    (repo / "tests" / "conftest.py").write_text(
        "from flask import session\nfrom app import app\n"
        '@app.before_request\ndef fake_login():\n    session["user_id"] = 2\n'
    )
    run_index(repo, offline=True, tier2_only=True, include_tests=False, cache_dir=cache)
    assert _status() == AUTH_STATUS_PROTECTED
