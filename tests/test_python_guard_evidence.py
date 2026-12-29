"""Tests for Python auth_evidence (guard refusal lines) across all Python login shapes."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.proof import login_proof
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def _index_and_get_eps(repo: Path, cache_dir: Path) -> list[dict]:
    run_index(repo, cache_dir=cache_dir, tier2_only=True)
    db_path = next(cache_dir.rglob("*.db"))
    with IndexStore(db_path, read_only=True) as store:
        return [ep for ep in store.get_entrypoint_records() if ep.get("kind") == "http"]


def test_django_and_flask_decorator_auth_evidence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "auth.py").write_text(
        "from functools import wraps\n"
        "from django.http import HttpResponseForbidden\n"
        "def require_login(view):\n"
        "    @wraps(view)\n"
        "    def wrapper(request, *args, **kwargs):\n"
        "        if not request.user.is_authenticated:\n"
        "            return HttpResponseForbidden()\n"
        "        return view(request, *args, **kwargs)\n"
        "    return wrapper\n"
    )
    (repo / "app" / "views.py").write_text(
        "from django.contrib.auth.decorators import login_required\n"
        "from django.http import JsonResponse\n"
        "from app.auth import require_login\n"
        "@require_login\n"
        "def secret_a(request):\n"
        "    return JsonResponse({'ok': True})\n"
        "@require_login\n"
        "def secret_b(request):\n"
        "    return JsonResponse({'ok': True})\n"
        "@login_required\n"
        "def lib_protected(request):\n"
        "    return JsonResponse({'ok': True})\n"
    )
    (repo / "app" / "urls.py").write_text(
        "from django.urls import path\n"
        "from app import views\n"
        "urlpatterns = [\n"
        "    path('a/', views.secret_a),\n"
        "    path('b/', views.secret_b),\n"
        "    path('lib/', views.lib_protected),\n"
        "]\n"
    )
    (repo / "app" / "flask_app.py").write_text(
        "from functools import wraps\n"
        "from flask import Flask, abort, session\n"
        "from flask_login import login_required\n"
        "app = Flask(__name__)\n"
        "def require_session(fn):\n"
        "    @wraps(fn)\n"
        "    def inner(*args, **kwargs):\n"
        "        if 'user_id' not in session:\n"
        "            abort(401)\n"
        "        return fn(*args, **kwargs)\n"
        "    return inner\n"
        "@app.get('/flask/custom')\n"
        "@require_session\n"
        "def flask_custom():\n"
        "    return {'ok': True}\n"
        "@app.get('/flask/lib')\n"
        "@login_required\n"
        "def flask_lib():\n"
        "    return {'ok': True}\n"
    )

    eps = {ep["route_or_trigger"]: ep for ep in _index_and_get_eps(repo, tmp_path / "cache")}
    assert json.loads(eps["/a/"]["auth_evidence"]) == ["app/auth.py:7"]
    # Second route with cached guard keeps the refusal line.
    assert json.loads(eps["/b/"]["auth_evidence"]) == ["app/auth.py:7"]
    # Library decorator points at the line in this repo that applies it.
    assert json.loads(eps["/lib/"]["auth_evidence"]) == ["app/views.py:10"]
    assert json.loads(eps["/flask/custom"]["auth_evidence"]) == ["app/flask_app.py:9"]
    assert json.loads(eps["/flask/lib"]["auth_evidence"]) == ["app/flask_app.py:17"]


def test_django_cbv_and_dispatcher_auth_evidence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "decorators.py").write_text(
        "from functools import wraps\n"
        "from django.http import HttpResponseForbidden\n"
        "def authorize(fn):\n"
        "    @wraps(fn)\n"
        "    def wrap(request, *args, **kwargs):\n"
        "        if not request.user.is_authenticated:\n"
        "            return HttpResponseForbidden()\n"
        "        return fn(request, *args, **kwargs)\n"
        "    return wrap\n"
        "def authorize_read(fn):\n"
        "    @wraps(fn)\n"
        "    def wrap(request, *args, **kwargs):\n"
        "        if not request.user.is_authenticated:\n"
        "            return HttpResponseForbidden()\n"
        "        return fn(request, *args, **kwargs)\n"
        "    return wrap\n"
    )
    (repo / "app" / "views.py").write_text(
        "from django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin\n"
        "from django.http import JsonResponse\n"
        "from django.views import View\n"
        "from rest_framework.authentication import SessionAuthentication\n"
        "from rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.views import APIView\n"
        "from app.decorators import authorize, authorize_read\n"
        "@authorize\n"
        "def create_item(request):\n"
        "    return JsonResponse({'created': True})\n"
        "@authorize_read\n"
        "def get_items(request):\n"
        "    return JsonResponse({'items': []})\n"
        "def items_dispatch(request):\n"
        "    if request.method == 'POST':\n"
        "        return create_item(request)\n"
        "    return get_items(request)\n"
        "class MixinView(LoginRequiredMixin, View):\n"
        "    def get(self, request):\n"
        "        return JsonResponse({'ok': True})\n"
        "class StaffView(UserPassesTestMixin, View):\n"
        "    def test_func(self):\n"
        "        if not self.request.user.is_staff:\n"
        "            return False\n"
        "        return True\n"
        "    def get(self, request):\n"
        "        return JsonResponse({'ok': True})\n"
        "class DrfView(APIView):\n"
        "    authentication_classes = [SessionAuthentication]\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request):\n"
        "        return JsonResponse({'ok': True})\n"
    )
    (repo / "app" / "urls.py").write_text(
        "from django.urls import path\n"
        "from app import views\n"
        "urlpatterns = [\n"
        "    path('items/', views.items_dispatch),\n"
        "    path('mixin/', views.MixinView.as_view()),\n"
        "    path('staff/', views.StaffView.as_view()),\n"
        "    path('drf/', views.DrfView.as_view()),\n"
        "]\n"
    )

    eps = {ep["route_or_trigger"]: ep for ep in _index_and_get_eps(repo, tmp_path / "cache")}
    assert json.loads(eps["/items/"]["auth_symbols_json"]) == ["authorize", "authorize_read"]
    assert json.loads(eps["/items/"]["auth_evidence"]) == [
        "app/decorators.py:7",
        "app/decorators.py:14",
    ]
    assert json.loads(eps["/mixin/"]["auth_evidence"]) == ["app/views.py:18"]
    assert json.loads(eps["/staff/"]["auth_evidence"]) == ["app/views.py:24"]
    assert json.loads(eps["/drf/"]["auth_evidence"]) == ["app/views.py:30"]


def test_fastapi_depends_auth_evidence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "deps.py").write_text(
        "from typing import Annotated\n"
        "from fastapi import Cookie, Depends, HTTPException\n"
        "from fastapi.security import HTTPBearer, OAuth2PasswordBearer\n"
        "oauth2_scheme = OAuth2PasswordBearer(tokenUrl='/token')\n"
        "optional_bearer = HTTPBearer(auto_error=False)\n"
        "def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]):\n"
        "    return {'sub': token}\n"
        "def require_admin(user: Annotated[dict, Depends(get_current_user)]):\n"
        "    if not user.get('admin'):\n"
        "        raise HTTPException(status_code=403, detail='forbidden')\n"
        "    return user\n"
        "def check_cookie(creds: Annotated[object, Depends(optional_bearer)]):\n"
        "    if not creds:\n"
        "        raise HTTPException(status_code=401, detail='missing')\n"
        "    return creds\n"
    )
    (repo / "app" / "main.py").write_text(
        "from typing import Annotated\n"
        "from fastapi import Depends, FastAPI\n"
        "from app.deps import check_cookie, get_current_user, require_admin\n"
        "app = FastAPI()\n"
        "@app.get('/me')\n"
        "def read_me(user: Annotated[dict, Depends(get_current_user)]):\n"
        "    return user\n"
        "@app.get('/me2')\n"
        "def read_me2(user: Annotated[dict, Depends(get_current_user)]):\n"
        "    return user\n"
        "@app.get('/admin')\n"
        "def read_admin(user: Annotated[dict, Depends(require_admin)]):\n"
        "    return user\n"
        "@app.get('/cookie')\n"
        "def read_cookie(s: Annotated[str, Depends(check_cookie)]):\n"
        "    return {'s': s}\n"
    )

    eps = {ep["route_or_trigger"]: ep for ep in _index_and_get_eps(repo, tmp_path / "cache")}
    assert json.loads(eps["/me"]["auth_evidence"]) == ["app/deps.py:4"]
    # Cached dependency keeps its evidence line.
    assert json.loads(eps["/me2"]["auth_evidence"]) == ["app/deps.py:4"]
    assert json.loads(eps["/admin"]["auth_evidence"]) == ["app/deps.py:4"]
    assert json.loads(eps["/cookie"]["auth_evidence"]) == ["app/deps.py:14"]


def test_litestar_guard_auth_evidence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\nname = "app"\ndependencies = ["litestar"]\n')
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "guards.py").write_text(
        "from litestar.connection import ASGIConnection\n"
        "from litestar.exceptions import NotAuthorizedException\n"
        "from litestar.handlers import BaseRouteHandler\n"
        "def require_user(connection: ASGIConnection, _: BaseRouteHandler) -> None:\n"
        "    if not connection.user:\n"
        "        raise NotAuthorizedException()\n"
    )
    (repo / "app" / "controllers.py").write_text(
        "from litestar import Controller, Litestar, get\n"
        "from litestar_security import SecurityPlugin, any_of, requires_role\n"
        "from app.guards import require_user\n"
        "class ItemController(Controller):\n"
        "    path = '/items'\n"
        "    @get('/', guards=[require_user])\n"
        "    async def list_items(self) -> list:\n"
        "        return []\n"
        "    @get('/policy', opt={'auth': any_of('session', 'api-key')})\n"
        "    async def policy_item(self) -> dict:\n"
        "        return {}\n"
        "class AdminController(Controller):\n"
        "    path = '/admin'\n"
        "    guards = [requires_role('superuser')]\n"
        "    @get('/stats')\n"
        "    async def stats(self) -> dict:\n"
        "        return {}\n"
        "app = Litestar(\n"
        "    route_handlers=[ItemController, AdminController], plugins=[SecurityPlugin()]\n"
        ")\n"
    )

    eps = {ep["route_or_trigger"]: ep for ep in _index_and_get_eps(repo, tmp_path / "cache")}
    assert json.loads(eps["/items"]["auth_evidence"]) == ["app/guards.py:6"]
    assert json.loads(eps["/items/policy"]["auth_evidence"]) == ["app/controllers.py:9"]
    assert json.loads(eps["/admin/stats"]["auth_evidence"]) == ["app/controllers.py:14"]


def test_module_name_never_appears_as_path(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg" / "sub").mkdir(parents=True)
    (repo / "pkg" / "api").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("")
    (repo / "pkg" / "sub" / "__init__.py").write_text("")
    (repo / "pkg" / "api" / "__init__.py").write_text("")
    (repo / "pkg" / "sub" / "auth.py").write_text(
        "from functools import wraps\n"
        "from django.http import HttpResponseForbidden\n"
        "def require_auth(fn):\n"
        "    @wraps(fn)\n"
        "    def wrapper(request, *args, **kwargs):\n"
        "        if not request.user.is_authenticated:\n"
        "            return HttpResponseForbidden()\n"
        "        return fn(request, *args, **kwargs)\n"
        "    return wrapper\n"
    )
    (repo / "pkg" / "api" / "views.py").write_text(
        "from django.http import JsonResponse\n"
        "from pkg.sub.auth import require_auth\n"
        "@require_auth\n"
        "def endpoint(request):\n"
        "    return JsonResponse({'ok': True})\n"
    )
    (repo / "pkg" / "api" / "urls.py").write_text(
        "from django.urls import path\n"
        "from pkg.api import views\n"
        "urlpatterns = [path('ep/', views.endpoint)]\n"
    )

    eps = _index_and_get_eps(repo, tmp_path / "cache")
    ep = next(e for e in eps if e["route_or_trigger"] == "/ep/")
    ev_list = json.loads(ep["auth_evidence"])
    assert ev_list == ["pkg/sub/auth.py:7"]
    for ev in ev_list:
        assert ev
        path_part = ev.rsplit(":", 1)[0]
        assert path_part.endswith(".py")
        assert (repo / path_part).is_file()
        assert "pkg.sub.auth" not in ev
    assert login_proof(ep, lang="python") == "rule:python.login pkg/sub/auth.py:7"


def test_python_guard_edit_updates_line_on_incremental_run(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg" / "auth").mkdir(parents=True)
    (repo / "pkg" / "api").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("")
    (repo / "pkg" / "auth" / "__init__.py").write_text("")
    (repo / "pkg" / "api" / "__init__.py").write_text("")
    guard_file = repo / "pkg" / "auth" / "guards.py"
    guard_file.write_text(
        "from functools import wraps\n"
        "from django.http import HttpResponseForbidden\n"
        "def require_auth(fn):\n"
        "    @wraps(fn)\n"
        "    def wrapper(request, *args, **kwargs):\n"
        "        if not request.user.is_authenticated:\n"
        "            return HttpResponseForbidden()\n"
        "        return fn(request, *args, **kwargs)\n"
        "    return wrapper\n"
    )
    (repo / "pkg" / "api" / "views.py").write_text(
        "from django.http import JsonResponse\n"
        "from pkg.auth.guards import require_auth\n"
        "@require_auth\n"
        "def endpoint(request):\n"
        "    return JsonResponse({'ok': True})\n"
    )
    (repo / "pkg" / "api" / "urls.py").write_text(
        "from django.urls import path\n"
        "from pkg.api import views\n"
        "urlpatterns = [path('ep/', views.endpoint)]\n"
    )

    cache_dir = tmp_path / "cache"
    eps1 = _index_and_get_eps(repo, cache_dir)
    ep1 = next(e for e in eps1 if e["route_or_trigger"] == "/ep/")
    assert json.loads(ep1["auth_evidence"]) == ["pkg/auth/guards.py:7"]

    # Shift the refusal line in pkg/auth/guards.py without changing its API signature.
    guard_file.write_text("\n\n" + guard_file.read_text())
    eps2 = _index_and_get_eps(repo, cache_dir)
    ep2 = next(e for e in eps2 if e["route_or_trigger"] == "/ep/")
    assert json.loads(ep2["auth_evidence"]) == ["pkg/auth/guards.py:9"]
