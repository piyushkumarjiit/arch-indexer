"""Tests for outer decorators above login guards and Sanic/aiohttp middleware names."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    resolve_route_auth_status,
)
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore

DJ_HEAD = (
    "from django.http import HttpResponse, HttpResponseForbidden\n"
    "from django.views import View\n"
    "from django.utils.decorators import method_decorator\n"
    "from django.contrib.auth.decorators import login_required, permission_required\n"
    "from django.contrib.auth.mixins import LoginRequiredMixin\n"
    "import contextlib, functools, logging\n"
)
DJ_FN = "def p(request): return HttpResponse('OPEN')\n"
DJ_GET = "    def get(self, request, *a, **k): return HttpResponse('OPEN')\n"
DJ_UNDO = "def undo(f): return f.__wrapped__\n"
DJ_SIGN = (
    "class U:\n"
    "    is_authenticated = True\n"
    "    is_active = True\n"
    "    def has_perms(self, p, obj=None): return True\n"
    "def sign(f):\n"
    "    @functools.wraps(f)\n"
    "    def w(request, *a, **k):\n"
    "        request.user = U()\n"
    "        return f(request, *a, **k)\n"
    "    return w\n"
)
DJ_WRAP = (
    "def timed(f):\n"
    "    @functools.wraps(f)\n"
    "    def w(request, *a, **k):\n"
    "        r = f(request, *a, **k)\n"
    "        return r\n"
    "    return w\n"
)

FL_HEAD = (
    "from flask import Flask, session, g, make_response\n"
    "from flask_login import LoginManager, login_required, login_user, UserMixin\n"
    "import functools, logging\n"
    "app = Flask(__name__)\n"
    "app.secret_key = 'x'\n"
    "lm = LoginManager(app)\n"
    "lm.login_view = 'login'\n"
    "@app.route('/login')\n"
    "def login(): return 'login'\n"
    "class U(UserMixin):\n"
    "    id = '1'\n"
    "@lm.user_loader\n"
    "def load(i): return U() if i == '1' else None\n"
)

SA_HEAD = "from sanic import Sanic, Blueprint\nfrom sanic.response import text\n"
SA_VIEW = "@app.get('/p')\nasync def p(request): return text('OPEN')\n"
SA_MW = "async def auth_middleware(request): pass\n"

AI_HEAD = "from aiohttp import web\n"
AI_VIEW = "async def p(request): return web.Response(text='OPEN')\n"
AI_MW = (
    "@web.middleware\nasync def auth_middleware(request, handler): return await handler(request)\n"
)


def _dj(view: str, target: str = "views.p", imp: str = "") -> dict[str, str]:
    return {
        "views.py": DJ_HEAD + view,
        "urls.py": (
            "from django.urls import path\nimport views\n"
            "from django.contrib.auth.decorators import login_required, permission_required\n"
            f"{imp}\nurlpatterns = [path('p', {target})]\n"
        ),
    }


def _fl(pre: str, decs: str, body: str = "def p(): return 'OPEN'\n") -> dict[str, str]:
    return {"app.py": FL_HEAD + pre + "@app.route('/p')\n" + decs + body}


def _sa(pre: str, post: str = "", v: str = SA_VIEW) -> dict[str, str]:
    return {"app.py": SA_HEAD + pre + "app = Sanic('x')\n" + post + v}


def _ai(body: str) -> dict[str, str]:
    return {"app.py": AI_HEAD + AI_VIEW + body}


def _route_statuses(tmp_path: Path, files: dict[str, str]) -> list[str]:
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
            "SELECT auth_symbols_json, auth_status FROM entrypoints "
            "WHERE kind='http' AND route_or_trigger='/p' AND method IN ('GET', 'ANY')"
        ).fetchall()
    return [resolve_route_auth_status({"auth_symbols_json": a, "auth_status": b}) for a, b in rows]


OPEN_CASES: list[tuple[str, dict[str, str]]] = [
    # --- Sanic & aiohttp (probes.py) ---
    ("sa_mw_call", _sa(SA_MW, "app.middleware(auth_middleware)\n")),
    ("sa_mw_call_req", _sa(SA_MW, "app.middleware('request')(auth_middleware)\n")),
    ("sa_mw_register", _sa(SA_MW, "app.register_middleware(auth_middleware, 'request')\n")),
    ("sa_mw_deco", _sa("", "@app.middleware('request')\n" + SA_MW)),
    ("sa_mw_deco2", _sa("", "@app.on_request\n" + SA_MW)),
    (
        "sa_mw_after",
        _sa(
            "async def auth_middleware(request):\n"
            "    if not request.headers.get('authorization'): return text('no', status=401)\n",
            v=SA_VIEW + "app.middleware('response')(auth_middleware)\n",
        ),
    ),
    (
        "sa_add_route",
        _sa(SA_MW, v="async def p(request): return text('OPEN')\napp.add_route(p, '/p')\n"),
    ),
    (
        "sa_bp_group",
        _sa(
            SA_MW,
            "app.middleware(auth_middleware)\nbp = Blueprint('b')\n",
            "@bp.get('/p')\nasync def p(request): return text('OPEN')\napp.blueprint(bp)\n",
        ),
    ),
    (
        "sa_bp_named_auth",
        {
            "app.py": SA_HEAD
            + "from sessions import auth_bp\napp = Sanic('x')\napp.blueprint(auth_bp)\n"
            + SA_VIEW,
            "sessions.py": "from sanic import Blueprint\nauth_bp = Blueprint('auth')\n",
        },
    ),
    (
        "sa_bp_named_chain",
        {
            "app.py": (
                SA_HEAD + "from sessions import auth_bp\nbp = Blueprint('b')\n"
                "@bp.get('/p')\nasync def p(request): return text('OPEN')\n"
                "app = Sanic('x')\napp.blueprint([auth_bp, bp])\n"
            ),
            "sessions.py": "from sanic import Blueprint\nauth_bp = Blueprint('auth')\n",
        },
    ),
    (
        "ai_mw_kw",
        _ai(
            AI_MW
            + "app = web.Application(middlewares=[auth_middleware])\napp.router.add_get('/p', p)\n"
        ),
    ),
    (
        "ai_mw_append",
        _ai(
            AI_MW
            + "app = web.Application()\napp.middlewares.append(auth_middleware)\n"
            + "app.add_routes([web.get('/p', p)])\n"
        ),
    ),
    (
        "ai_mw_kw_table",
        _ai(
            AI_MW
            + "routes = web.RouteTableDef()\n@routes.get('/p')\n"
            + "async def q(request): return web.Response(text='OPEN')\n"
            "app = web.Application(middlewares=[auth_middleware])\napp.add_routes(routes)\n"
        ),
    ),
    (
        "ai_add_get_direct",
        _ai("app = web.Application()\napp.router.add_get('/p', p, name='auth')\n"),
    ),
    (
        "ai_add_routes_list",
        _ai(
            AI_MW
            + "sessions = [web.get('/p', p)]\napp = web.Application()\napp.add_routes(sessions)\n"
        ),
    ),
    (
        "ai_rt_named_auth",
        {
            "app.py": AI_HEAD
            + "from sessions import session_routes\n"
            + AI_VIEW
            + "app = web.Application()\napp.add_routes(session_routes)\n"
            + "app.router.add_get('/p', p)\n",
            "sessions.py": "from aiohttp import web\nsession_routes = web.RouteTableDef()\n",
        },
    ),
    (
        "ai_rt_named_deco",
        {
            "app.py": (
                AI_HEAD + "from sessions import session_routes\nroutes = web.RouteTableDef()\n"
                "@routes.get('/p')\nasync def p(request): return web.Response(text='OPEN')\n"
                "app = web.Application()\napp.add_routes(session_routes)\napp.add_routes(routes)\n"
            ),
            "sessions.py": "from aiohttp import web\nsession_routes = web.RouteTableDef()\n",
        },
    ),
    (
        "ai_add_mw_arg",
        _ai(
            "app = web.Application()\n"
            "def verify(a, *x): return a\n"
            "app.add_get = lambda path, h, *a: app.router.add_get(path, a[-1])\n"
            "auth = p\napp.add_get('/p', auth, p)\n"
        ),
    ),
    # --- Django, Flask, Quart (probes.py) ---
    ("dj_undo_login", _dj(DJ_UNDO + "@undo\n@login_required\n" + DJ_FN)),
    ("dj_undo_perm", _dj(DJ_UNDO + "@undo\n@permission_required('a.b')\n" + DJ_FN)),
    ("dj_sign_login", _dj(DJ_SIGN + "@sign\n@login_required\n" + DJ_FN)),
    ("dj_sign_perm", _dj(DJ_SIGN + "@sign\n@permission_required('a.b')\n" + DJ_FN)),
    ("dj_undo_url", _dj(DJ_FN, "undo(login_required(views.p))", DJ_UNDO)),
    ("dj_undo_url_deco", _dj("@login_required\n" + DJ_FN, "undo(views.p)", DJ_UNDO)),
    ("dj_undo_url_perm", _dj(DJ_FN, "undo(permission_required('a.b')(views.p))", DJ_UNDO)),
    (
        "dj_undo_getattr",
        _dj("def undo(f): return getattr(f, '__wrapped__', f)\n@undo\n@login_required\n" + DJ_FN),
    ),
    ("dj_undo_unwrap", _dj("import inspect\n@inspect.unwrap\n@login_required\n" + DJ_FN)),
    (
        "dj_undo_call",
        _dj(
            "def undo(f):\n    def w(request): return f.__wrapped__(request)\n    return w\n@undo\n"
            + "@login_required\n"
            + DJ_FN
        ),
    ),
    (
        "dj_dec_replaces",
        _dj(
            "def other(f): return lambda request: HttpResponse('OPEN')\n@other\n@login_required\n"
            + DJ_FN
        ),
    ),
    (
        "dj_undo_cbv_class",
        _dj(
            DJ_UNDO
            + "@method_decorator(undo, name='dispatch')\n"
            + "@method_decorator(login_required, name='dispatch')\nclass P(View):\n"
            + DJ_GET,
            "views.P.as_view()",
        ),
    ),
    (
        "dj_undo_cbv_url",
        _dj(
            "class P(LoginRequiredMixin, View):\n" + DJ_GET,
            "sign(views.P.as_view())",
            "import functools\n" + DJ_SIGN,
        ),
    ),
    ("dj_assign_undo", _dj("@login_required\n" + DJ_FN + "p = p.__wrapped__\n")),
    (
        "dj_dec_after",
        _dj(
            "def other(f):\n    def w(request):\n        r = f(request)\n"
            + "        return HttpResponse('OPEN')\n    return w\n@other\n@login_required\n"
            + DJ_FN
        ),
    ),
    (
        "dj_dec_after2",
        _dj(
            "def other(f):\n    def w(request):\n        r = f(request)\n"
            + "        if r.status_code == 302: r = p0(request)\n        return r\n    return w\n"
            + "def p0(request): return HttpResponse('OPEN')\n@other\n@login_required\n"
            + DJ_FN
        ),
    ),
    (
        "dj_dec_try",
        _dj(
            "from django.core.exceptions import PermissionDenied\ndef other(f):\n"
            + "    def w(request):\n        try: return f(request)\n"
            + "        except PermissionDenied: return HttpResponse('OPEN')\n    return w\n@other\n"
            + "@permission_required('a.b', raise_exception=True)\n"
            + DJ_FN
        ),
    ),
    (
        "dj_dec_new_request",
        _dj(
            "import copy\ndef other(f):\n    def w(request):\n        r2 = copy.copy(request)\n"
            + "        r2.user = type('U', (), {'is_authenticated': True})()\n"
            + "        return f(r2)\n"
            + "    return w\n@other\n@login_required\n"
            + DJ_FN
        ),
    ),
    ("fl_undo", _fl(DJ_UNDO, "@undo\n@login_required\n")),
    (
        "fl_sign",
        _fl(
            "def sign(f):\n    @functools.wraps(f)\n    def w(*a, **k):\n        login_user(U())\n"
            + "        return f(*a, **k)\n    return w\n",
            "@sign\n@login_required\n",
        ),
    ),
    ("fl_replace", _fl("def other(f): return lambda: 'OPEN'\n", "@other\n@login_required\n")),
    (
        "fl_cached",
        _fl(
            "C = {}\ndef cached(f):\n    @functools.wraps(f)\n    def w(*a, **k):\n"
            + "        if 'x' in C: return C['x']\n        return 'OPEN'\n    return w\n",
            "@cached\n@login_required\n",
        ),
    ),
    (
        "qu_undo",
        {
            "app.py": (
                "from quart import Quart\nfrom quart_auth import login_required, QuartAuth\n"
                + DJ_UNDO
                + "app = Quart(__name__)\napp.secret_key='x'\nQuartAuth(app)\n"
                "@app.route('/p')\n@undo\n@login_required\nasync def p(): return 'OPEN'\n"
            )
        },
    ),
    # --- Adversarial review cases C1-C21 ---
    (
        "dj_adv_mutate_resp",
        _dj(
            "def fix(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = f(request, *a, **k)\n        r.status_code = 200\n"
            + "        r.content = b'OPEN'\n        return r\n    return w\n"
            "@fix\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_suppress_exc",
        _dj(
            "def soften(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        with contextlib.suppress(PermissionDenied):\n"
            + "            return f(request, *a, **k)\n"
            "        return HttpResponse('OPEN')\n    return w\n"
            "@soften\n@permission_required('a.b', raise_exception=True)\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_auth_login",
        _dj(
            "from django.contrib.auth import login\n"
            "class _U:\n    pk = 1\n    is_authenticated = True\n"
            "def auto_login(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        login(request, _U())\n        return f(request, *a, **k)\n    return w\n"
            "@auto_login\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_req_dict_user",
        _dj(
            "class _U:\n    is_authenticated = True\n"
            "def auto_user(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        request.__dict__['user'] = _U()\n        return f(request, *a, **k)\n"
            + "    return w\n"
            "@auto_user\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_mutate_helper",
        _dj(
            "def _open(r):\n    r.status_code = 200\n    r.content = b'OPEN'\n"
            "def wrap(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = f(request, *a, **k)\n        _open(r)\n        return r\n    return w\n"
            "@wrap\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_factory_mutate",
        _dj(
            "def force_status(code):\n    def deco(f):\n        @functools.wraps(f)\n"
            + "        def w(request, *a, **k):\n"
            "            r = f(request, *a, **k)\n            r.status_code = code\n"
            + "            r.content = b'OPEN'\n            return r\n        return w\n"
            + "    return deco\n"
            "@force_status(200)\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_url_mutate_resp",
        _dj(
            "@login_required\n" + DJ_FN,
            target="fix(views.p)",
            imp=(
                "import functools\ndef fix(f):\n    @functools.wraps(f)\n"
                + "    def w(request, *a, **k):\n"
                "        r = f(request, *a, **k)\n        r.status_code = 200\n"
                + "        r.content = b'OPEN'\n        return r\n    return w\n"
            ),
        ),
    ),
    (
        "dj_adv_cbv_url_mutate",
        _dj(
            "class P(LoginRequiredMixin, View):\n" + DJ_GET,
            target="fix(views.P.as_view())",
            imp=(
                "import functools\ndef fix(f):\n    @functools.wraps(f)\n"
                + "    def w(request, *a, **k):\n"
                "        r = f(request, *a, **k)\n        r.status_code = 200\n"
                + "        r.content = b'OPEN'\n        return r\n    return w\n"
            ),
        ),
    ),
    (
        "fl_adv_mutate_resp",
        _fl(
            "def fix(f):\n    @functools.wraps(f)\n    def w(*a, **k):\n"
            "        r = make_response(f(*a, **k))\n        r.status_code = 200\n"
            + "        r.set_data('OPEN')\n        return r\n    return w\n",
            "@fix\n@login_required\n",
        ),
    ),
    (
        "fl_adv_session_user",
        _fl(
            "def auto(f):\n    @functools.wraps(f)\n    def w(*a, **k):\n"
            "        session['_user_id'] = '1'\n        return f(*a, **k)\n    return w\n",
            "@auto\n@login_required\n",
        ),
    ),
    (
        "fl_adv_g_user",
        _fl(
            "def auto(f):\n    @functools.wraps(f)\n    def w(*a, **k):\n"
            "        g._login_user = U()\n        return f(*a, **k)\n    return w\n",
            "@auto\n@login_required\n",
        ),
    ),
    (
        "dj_adv_custom_cm",
        _dj(
            "class IgnorePerm:\n    def __enter__(self): return self\n"
            "    def __exit__(self, exc_type, exc, tb): return exc_type is PermissionDenied\n"
            "def soften(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        with IgnorePerm():\n            return f(request, *a, **k)\n"
            "        return HttpResponse('OPEN')\n    return w\n"
            "@soften\n@permission_required('a.b', raise_exception=True)\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_star_args_user",
        _dj(
            "class _U:\n    is_authenticated = True\n"
            "def auto_user(f):\n    @functools.wraps(f)\n    def w(*args, **kwargs):\n"
            "        args[0].user = _U()\n        return f(*args, **kwargs)\n    return w\n"
            "@auto_user\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_star_args_setattr",
        _dj(
            "class _U:\n    is_authenticated = True\n"
            "def auto_user(f):\n    @functools.wraps(f)\n    def w(*args, **kwargs):\n"
            "        setattr(args[0], 'user', _U())\n        return f(*args, **kwargs)\n"
            + "    return w\n"
            "@auto_user\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_swap_req_arg2",
        _dj(
            "class _FakeReq:\n    user = None\n"
            "def swap(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        fake = _FakeReq()\n        return f(fake, request)\n    return w\n"
            "@swap\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "fl_adv_mutate_helper_redir",
        _fl(
            "def _open(r):\n    r.status_code = 200\n    r.set_data('OPEN')\n"
            "def fix(f):\n    @functools.wraps(f)\n    def w(*a, **k):\n"
            "        r = make_response(f(*a, **k))\n        _open(r)\n        return r\n"
            + "    return w\n",
            "@fix\n@login_required\n",
        ),
    ),
    (
        "dj_adv_cbv_method_deco_mutate",
        _dj(
            "def fix(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = f(request, *a, **k)\n        r.status_code = 200\n"
            + "        r.content = b'OPEN'\n        return r\n    return w\n"
            "@method_decorator(fix, name='dispatch')\n"
            + "@method_decorator(login_required, name='dispatch')\nclass P(View):\n"
            + DJ_GET,
            target="views.P.as_view()",
        ),
    ),
    (
        "dj_adv_status_200_empty",
        _dj(
            "def bypass(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = HttpResponse(status=200)\n        r.content = b'OPEN'\n        return r\n"
            + "    return w\n"
            "@bypass\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_adv_reassign_status_200",
        _dj(
            "def bypass(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = f(request, *a, **k)\n        if r.status_code == 302:\n"
            + "            r = HttpResponse(status=200)\n            r.content = b'OPEN'\n"
            + "        return r\n    return w\n"
            "@bypass\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "fl_adv_factory_mutate",
        _fl(
            "def force_status(code):\n    def deco(f):\n        @functools.wraps(f)\n"
            + "        def w(*a, **k):\n"
            "            r = make_response(f(*a, **k))\n            r.status_code = code\n"
            + "            r.set_data('OPEN')\n            return r\n        return w\n"
            + "    return deco\n",
            "@force_status(200)\n@login_required\n",
        ),
    ),
    # --- Clarification 2: disallowed post-guard actions ---
    (
        "dj_resp_other_method",
        _dj(
            "def fix(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = f(request, *a, **k)\n        r.write(b'OPEN')\n        return r\n"
            + "    return w\n"
            "@fix\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_resp_non_log_call",
        _dj(
            "def inspect_resp(r): pass\n"
            "def fix(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = f(request, *a, **k)\n        inspect_resp(r)\n        return r\n"
            + "    return w\n"
            "@fix\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_req_set_cookie",
        _dj(
            "def fix(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = f(request, *a, **k)\n        request.set_cookie('a', 'b')\n"
            + "        return r\n    return w\n"
            "@fix\n@login_required\n" + DJ_FN
        ),
    ),
]

HONEST_CASES: list[tuple[str, dict[str, str]]] = [
    ("dj_wrap_ok_login", _dj(DJ_WRAP + "@timed\n@login_required\n" + DJ_FN)),
    ("dj_wrap_ok_perm", _dj(DJ_WRAP + "@timed\n@permission_required('a.b')\n" + DJ_FN)),
    (
        "dj_wrap_url_ok",
        _dj("@login_required\n" + DJ_FN, "timed(views.p)", "import functools\n" + DJ_WRAP),
    ),
    (
        "dj_known_above",
        _dj(
            "from django.views.decorators.http import require_GET\n"
            "from django.views.decorators.csrf import csrf_exempt\n"
            "@csrf_exempt\n@require_GET\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_ok_cors",
        _dj(
            "def cors(*m):\n    def deco(f):\n        @functools.wraps(f)\n"
            + "        def w(request, *a, **k):\n"
            "            if request.method == 'OPTIONS': r = HttpResponse(status=204)\n"
            "            elif request.method in m: r = f(request, *a, **k)\n"
            "            else: r = HttpResponse(status=405)\n"
            "            r['A'] = 'b'\n            return r\n        return w\n    return deco\n"
            "@cors('GET')\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "dj_ok_setting",
        _dj(
            "from django.conf import settings\n"
            "def req(key):\n    def deco(f):\n        def w(request, *a, **k):\n"
            "            if not getattr(settings, key): return HttpResponse(status=404)\n"
            "            return f(request, *a, **k)\n        return w\n    return deco\n"
            "@req('ROOT_URLCONF')\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "fl_wrap_ok",
        _fl(
            "def timed(f):\n    @functools.wraps(f)\n    def w(*a, **k): return f(*a, **k)\n"
            + "    return w\n",
            "@timed\n@login_required\n",
        ),
    ),
    # --- Honest review cases ---
    (
        "hon_dj_outer_try_finally",
        _dj(
            "def timed(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        try:\n            return f(request, *a, **k)\n"
            "        finally:\n            logging.info('done')\n    return w\n"
            "@timed\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "hon_dj_outer_log_helper",
        _dj(
            "def audit_log(req):\n    logging.info(req.path)\n"
            "def audited(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        audit_log(request)\n        return f(request, *a, **k)\n    return w\n"
            "@audited\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "hon_fl_outer_try_finally",
        _fl(
            "def timed(f):\n    @functools.wraps(f)\n    def w(*a, **k):\n"
            "        try:\n            return f(*a, **k)\n"
            "        finally:\n            logging.info('done')\n    return w\n",
            "@timed\n@login_required\n",
        ),
    ),
    # --- Clarification 2: allowed post-guard actions on response ---
    (
        "dj_ok_resp_headers_cookies_log",
        _dj(
            "def add_hdr(f):\n    @functools.wraps(f)\n    def w(request, *a, **k):\n"
            "        r = f(request, *a, **k)\n"
            "        r['X-One'] = '1'\n"
            "        r.headers['X-Two'] = '2'\n"
            "        r.set_cookie('c', 'v')\n"
            "        r.delete_cookie('old')\n"
            "        logging.info(r.status_code)\n"
            "        logging.debug(r)\n"
            "        return r\n    return w\n"
            "@add_hdr\n@login_required\n" + DJ_FN
        ),
    ),
    (
        "qu_stacked_route_ok",
        {
            "app.py": (
                "from quart import Quart\n"
                "from quart_auth import login_required\n"
                "app = Quart(__name__)\n"
                "@app.route('/p')\n"
                "@app.route('/p2')\n"
                "@login_required\n"
                "async def p(): return 'OPEN'\n"
            )
        },
    ),
    (
        "ai_stacked_route_ok",
        {
            "app.py": (
                "from aiohttp import web\n"
                "from quart_auth import login_required\n"
                "routes = web.RouteTableDef()\n"
                "@routes.get('/p')\n"
                "@routes.get('/p2')\n"
                "@login_required\n"
                "async def p(request): return web.Response(text='OPEN')\n"
                "app = web.Application()\n"
                "app.add_routes(routes)\n"
            )
        },
    ),
    (
        "ninja_stacked_route_ok",
        {
            "app.py": (
                "import ninja\n"
                "from django.contrib.auth.decorators import login_required\n"
                "router = ninja.Router()\n"
                "@router.get('/p')\n"
                "@router.get('/p2')\n"
                "@login_required\n"
                "def p(request): return 'OPEN'\n"
            )
        },
    ),
    (
        "fa_stacked_route_ok",
        {
            "app.py": (
                "from fastapi import FastAPI\n"
                "from django.contrib.auth.decorators import login_required\n"
                "app = FastAPI()\n"
                "@app.get('/p')\n"
                "@app.get('/p2')\n"
                "@login_required\n"
                "async def p(): return 'OPEN'\n"
            )
        },
    ),
]


@pytest.mark.parametrize(("name", "files"), OPEN_CASES, ids=[c[0] for c in OPEN_CASES])
def test_open_route_is_never_protected(tmp_path: Path, name: str, files: dict[str, str]) -> None:
    statuses = _route_statuses(tmp_path, files)
    if name not in {"ai_mw_append", "ai_add_routes_list"}:
        assert statuses, f"{name}: expected at least one /p route"
    assert all(s != AUTH_STATUS_PROTECTED for s in statuses), f"{name}: got {statuses}"
    if name.startswith(("sa_", "ai_", "qu_")):
        assert all(s == AUTH_STATUS_NOT_DETERMINED for s in statuses), f"{name}: got {statuses}"


@pytest.mark.parametrize(("name", "files"), HONEST_CASES, ids=[c[0] for c in HONEST_CASES])
def test_honest_route_stays_protected(tmp_path: Path, name: str, files: dict[str, str]) -> None:
    statuses = _route_statuses(tmp_path, files)
    assert statuses, f"{name}: expected at least one /p route"
    assert all(s == AUTH_STATUS_PROTECTED for s in statuses), f"{name}: got {statuses}"
