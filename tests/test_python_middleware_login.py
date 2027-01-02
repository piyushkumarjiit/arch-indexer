# SPDX-License-Identifier: BUSL-1.1
"""Tests for FastAPI/Starlette middleware and Flask before_request login guards."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import (
    AUTH_REASON_NO_GUARD_DECORATOR,
    AUTH_REASON_SETTING_DEPENDENT,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    resolve_route_auth_status,
)
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


def _index_repo(
    tmp_path: Path, files: dict[str, str]
) -> dict[str, tuple[str, str | None, str, str | None]]:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    out: dict[str, tuple[str, str | None, str, str | None]] = {}
    with IndexStore(paths.index_db) as store:
        rows = store.conn.execute(
            "SELECT route_or_trigger, auth_symbols_json, auth_status, "
            "auth_status_reason, auth_evidence "
            "FROM entrypoints WHERE kind='http'"
        ).fetchall()
    for route, syms, status, reason, ev in rows:
        resolved = resolve_route_auth_status({"auth_symbols_json": syms, "auth_status": status})
        out[route] = (resolved, reason, syms, ev)
    return out


def test_fastapi_http_middleware_decorator_with_allowlist(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import JSONResponse\n"
            "app = FastAPI()\n"
            "PUBLIC = {'/health', '/login'}\n"
            "@app.middleware('http')\n"
            "async def auth_mw(request: Request, call_next):\n"
            "    if request.url.path in PUBLIC or request.url.path.startswith('/public'):\n"
            "        return await call_next(request)\n"
            "    if not request.headers.get('Authorization'):\n"
            "        return JSONResponse({'detail': 'Unauthorized'}, status_code=401)\n"
            "    return await call_next(request)\n"
            "@app.get('/health')\n"
            "def health(): return {'ok': True}\n"
            "@app.get('/public/info')\n"
            "def pub_info(): return {'ok': True}\n"
            "@app.get('/api/items')\n"
            "def items(): return []\n"
        )
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/health"][0] == AUTH_STATUS_PUBLIC
    assert routes["/public/info"][0] == AUTH_STATUS_PUBLIC
    assert routes["/api/items"][0] == AUTH_STATUS_PROTECTED
    assert "auth_mw" in routes["/api/items"][2]
    assert routes["/api/items"][3]


def test_fastapi_add_middleware_base_http_and_included_router(tmp_path: Path) -> None:
    files = {
        "mw.py": (
            "from starlette.middleware.base import BaseHTTPMiddleware\n"
            "from fastapi.responses import Response\n"
            "class AuthMiddleware(BaseHTTPMiddleware):\n"
            "    async def dispatch(self, request, call_next):\n"
            "        if request.url.path == '/health':\n"
            "            return await call_next(request)\n"
            "        if not request.headers.get('X-API-Key'):\n"
            "            return Response(status_code=403)\n"
            "        return await call_next(request)\n"
        ),
        "routes.py": (
            "from fastapi import APIRouter\n"
            "router = APIRouter(prefix='/v1')\n"
            "@router.get('/secret')\n"
            "def secret(): return {'s': 1}\n"
        ),
        "app.py": (
            "from fastapi import FastAPI\n"
            "from fastapi.middleware.cors import CORSMiddleware\n"
            "from mw import AuthMiddleware\n"
            "from routes import router\n"
            "app = FastAPI()\n"
            "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
            "app.add_middleware(AuthMiddleware)\n"
            "app.include_router(router)\n"
            "@app.get('/health')\n"
            "def health(): return {'ok': True}\n"
        ),
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/health"][0] == AUTH_STATUS_PUBLIC
    assert routes["/v1/secret"][0] == AUTH_STATUS_PROTECTED
    assert "AuthMiddleware" in routes["/v1/secret"][2]


def test_fastapi_pure_asgi_and_init_middleware(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from fastapi import FastAPI\n"
            "from starlette.middleware import Middleware\n"
            "class AsgiAuth:\n"
            "    def __init__(self, app):\n"
            "        self.app = app\n"
            "    async def __call__(self, scope, receive, send):\n"
            "        if scope['type'] != 'http':\n"
            "            return await self.app(scope, receive, send)\n"
            "        if not scope['headers'].get('authorization'):\n"
            "            await send(\n"
            "                {'type': 'http.response.start', 'status': 401, 'headers': []}\n"
            "            )\n"
            "            return\n"
            "        await self.app(scope, receive, send)\n"
            "app = FastAPI(middleware=[Middleware(AsgiAuth)])\n"
            "@app.get('/private')\n"
            "def private(): return {'ok': True}\n"
        )
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/private"][0] == AUTH_STATUS_PROTECTED


def test_fastapi_router_level_dependencies(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from fastapi import FastAPI, APIRouter, Depends\n"
            "from fastapi.security import HTTPBearer\n"
            "bearer = HTTPBearer()\n"
            "r1 = APIRouter(prefix='/r1', dependencies=[Depends(bearer)])\n"
            "@r1.get('/a')\n"
            "def a(): return 1\n"
            "r2 = APIRouter(prefix='/r2')\n"
            "@r2.get('/b')\n"
            "def b(): return 2\n"
            "app = FastAPI()\n"
            "app.include_router(r1)\n"
            "app.include_router(r2, dependencies=[Depends(bearer)])\n"
        )
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/r1/a"][0] == AUTH_STATUS_PROTECTED
    assert routes["/r2/b"][0] == AUTH_STATUS_PROTECTED


def test_fastapi_middleware_negative_cases(tmp_path: Path) -> None:
    files = {
        "app_cors.py": (
            "from fastapi import FastAPI\n"
            "from fastapi.middleware.cors import CORSMiddleware\n"
            "app = FastAPI()\n"
            "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
            "@app.get('/open')\n"
            "def open_ep(): return 1\n"
        ),
        "app_noop.py": (
            "from fastapi import FastAPI, Request\n"
            "app = FastAPI()\n"
            "@app.middleware('http')\n"
            "async def timing(request: Request, call_next):\n"
            "    return await call_next(request)\n"
            "@app.get('/noop')\n"
            "def noop_ep(): return 1\n"
        ),
        "app_400.py": (
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import JSONResponse\n"
            "app = FastAPI()\n"
            "@app.middleware('http')\n"
            "async def bad_status(request: Request, call_next):\n"
            "    if not request.headers.get('Authorization'):\n"
            "        return JSONResponse({'err': 'bad'}, status_code=400)\n"
            "    return await call_next(request)\n"
            "@app.get('/bad')\n"
            "def bad_ep(): return 1\n"
        ),
        "app_cond.py": (
            "import os\n"
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import JSONResponse\n"
            "app = FastAPI()\n"
            "@app.middleware('http')\n"
            "async def cond_auth(request: Request, call_next):\n"
            "    if os.getenv('DISABLE_AUTH'):\n"
            "        return await call_next(request)\n"
            "    if not request.headers.get('Authorization'):\n"
            "        return JSONResponse({'err': 'no'}, status_code=401)\n"
            "    return await call_next(request)\n"
            "@app.get('/cond')\n"
            "def cond_ep(): return 1\n"
        ),
        "app_dyn_allow.py": (
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import JSONResponse\n"
            "app = FastAPI()\n"
            "def is_public(p: str) -> bool:\n"
            "    return p in load_from_db()\n"
            "@app.middleware('http')\n"
            "async def dyn_auth(request: Request, call_next):\n"
            "    if is_public(request.url.path):\n"
            "        return await call_next(request)\n"
            "    if not request.headers.get('Authorization'):\n"
            "        return JSONResponse({'err': 'no'}, status_code=401)\n"
            "    return await call_next(request)\n"
            "@app.get('/dyn')\n"
            "def dyn_ep(): return 1\n"
        ),
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/open"][0] == AUTH_STATUS_PUBLIC
    assert routes["/noop"][0] == AUTH_STATUS_PUBLIC
    assert routes["/bad"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/bad"][1] == AUTH_REASON_UNRESOLVED_GUARD
    assert routes["/cond"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/cond"][1] == AUTH_REASON_SETTING_DEPENDENT
    assert routes["/dyn"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/dyn"][1] == AUTH_REASON_SETTING_DEPENDENT


def test_flask_before_request_guards_and_negative_cases(tmp_path: Path) -> None:
    files = {
        "app_ok.py": (
            "from flask import Flask, Blueprint, request, jsonify\n"
            "app = Flask(__name__)\n"
            "bp = Blueprint('api', __name__, url_prefix='/api')\n"
            "@app.before_request\n"
            "def check_auth():\n"
            "    if request.path in ('/health', '/login'):\n"
            "        return None\n"
            "    if not request.headers.get('Authorization'):\n"
            "        return jsonify({'error': 'Unauthorized'}), 401\n"
            "@app.route('/health')\n"
            "def health(): return 'ok'\n"
            "@bp.route('/items')\n"
            "def items(): return []\n"
            "app.register_blueprint(bp)\n"
        ),
        "app_cond.py": (
            "import os\n"
            "from flask import Flask, request, jsonify\n"
            "def create_app():\n"
            "    app = Flask(__name__)\n"
            "    def enforce():\n"
            "        if os.environ.get('AUTH_DISABLED'):\n"
            "            return None\n"
            "        if not request.headers.get('Authorization'):\n"
            "            return jsonify({'error': 'Unauthorized'}), 401\n"
            "    app.before_request(enforce)\n"
            "    @app.route('/cond_flask')\n"
            "    def cond_flask(): return 'x'\n"
            "    return app\n"
        ),
        "app_noop.py": (
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "@app.before_request\n"
            "def noop():\n"
            "    return None\n"
            "@app.route('/noop_flask')\n"
            "def noop_flask(): return 'x'\n"
        ),
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/health"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/health"][1] == AUTH_REASON_NO_GUARD_DECORATOR
    assert routes["/api/items"][0] == AUTH_STATUS_PROTECTED
    assert "check_auth" in routes["/api/items"][2]
    assert routes["/cond_flask"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/cond_flask"][1] == AUTH_REASON_SETTING_DEPENDENT
    assert routes["/noop_flask"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/noop_flask"][1] == AUTH_REASON_NO_GUARD_DECORATOR


def test_middleware_unread_refusal_does_not_crash(tmp_path: Path) -> None:
    files = {
        "app_http.py": (
            "from fastapi import FastAPI, HTTPException, Request\n"
            "app = FastAPI()\n"
            "@app.middleware('http')\n"
            "async def body_mw(request: Request, call_next):\n"
            "    payload = await request.json()\n"
            "    if not payload:\n"
            "        raise HTTPException(status_code=401)\n"
            "    return await call_next(request)\n"
            "@app.post('/submit')\n"
            "def submit(): return {'ok': True}\n"
        ),
        "app_return.py": (
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import JSONResponse\n"
            "app = FastAPI()\n"
            "@app.middleware('http')\n"
            "async def body_ret_mw(request: Request, call_next):\n"
            "    payload = await request.json()\n"
            "    if not payload:\n"
            "        return JSONResponse({'detail': 'Unauthorized'}, status_code=401)\n"
            "    return await call_next(request)\n"
            "@app.post('/submit_ret')\n"
            "def submit_ret(): return {'ok': True}\n"
        ),
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/submit"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/submit"][1] == AUTH_REASON_UNRESOLVED_GUARD
    assert routes["/submit_ret"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/submit_ret"][1] == AUTH_REASON_UNRESOLVED_GUARD


def test_flask_factory_decorated_before_request(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from flask import Flask, request, jsonify\n"
            "def create_app():\n"
            "    app = Flask(__name__)\n"
            "    @app.before_request\n"
            "    def check_auth():\n"
            "        if not request.headers.get('Authorization'):\n"
            "            return jsonify({'error': 'Unauthorized'}), 401\n"
            "    @app.route('/secret')\n"
            "    def secret(): return 'ok'\n"
            "    return app\n"
        )
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/secret"][0] == AUTH_STATUS_PROTECTED
    assert "check_auth" in routes["/secret"][2]


def test_parameterized_route_allowlist_is_conservative(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import JSONResponse\n"
            "app = FastAPI()\n"
            "@app.middleware('http')\n"
            "async def auth_mw(request: Request, call_next):\n"
            "    if request.url.path in {'/users/public', '/health'}:\n"
            "        return await call_next(request)\n"
            "    if request.url.path.endswith('/open') or request.url.path.startswith('/pub'):\n"
            "        return await call_next(request)\n"
            "    if not request.headers.get('Authorization'):\n"
            "        return JSONResponse({'detail': 'Unauthorized'}, status_code=401)\n"
            "    return await call_next(request)\n"
            "@app.get('/users/{username}')\n"
            "def user_profile(username: str): return {'u': username}\n"
            "@app.get('/{path:path}')\n"
            "def catch_all(path: str): return {'p': path}\n"
            "@app.get('/api/users/{username}')\n"
            "def api_user(username: str): return {'u': username}\n"
        ),
        "app_strict.py": (
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import JSONResponse\n"
            "app = FastAPI()\n"
            "@app.middleware('http')\n"
            "async def strict_mw(request: Request, call_next):\n"
            "    if request.url.path in {'/users/public', '/health'}:\n"
            "        return await call_next(request)\n"
            "    if request.url.path.startswith('/pub'):\n"
            "        return await call_next(request)\n"
            "    if not request.headers.get('Authorization'):\n"
            "        return JSONResponse({'detail': 'Unauthorized'}, status_code=401)\n"
            "    return await call_next(request)\n"
            "@app.get('/api/orders/{order_id}')\n"
            "def api_order(order_id: str): return {'id': order_id}\n"
        ),
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/users/{username}"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/users/{username}"][1] == AUTH_REASON_SETTING_DEPENDENT
    assert routes["/{path:path}"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/{path:path}"][1] == AUTH_REASON_SETTING_DEPENDENT
    assert routes["/api/users/{username}"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/api/users/{username}"][1] == AUTH_REASON_SETTING_DEPENDENT
    assert routes["/api/orders/{order_id}"][0] == AUTH_STATUS_PROTECTED


def test_multi_mounted_router_does_not_leak_middleware(tmp_path: Path) -> None:
    files = {
        "routes.py": (
            "from fastapi import APIRouter\n"
            "router = APIRouter()\n"
            "@router.get('/secret')\n"
            "def secret(): return {'ok': True}\n"
        ),
        "app.py": (
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import JSONResponse\n"
            "from routes import router\n"
            "app_admin = FastAPI()\n"
            "@app_admin.middleware('http')\n"
            "async def admin_auth(request: Request, call_next):\n"
            "    if not request.headers.get('Authorization'):\n"
            "        return JSONResponse({'detail': 'Unauthorized'}, status_code=401)\n"
            "    return await call_next(request)\n"
            "app_admin.include_router(router, prefix='/admin')\n"
            "app_public = FastAPI()\n"
            "app_public.include_router(router, prefix='/public')\n"
        ),
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/admin/secret"][0] == AUTH_STATUS_PROTECTED
    assert "admin_auth" in routes["/admin/secret"][2]
    assert routes["/public/secret"][0] == AUTH_STATUS_PUBLIC
    assert routes["/public/secret"][1] is None
    assert "admin_auth" not in routes["/public/secret"][2]


def test_starlette_bad_exception_handler_blocks_middleware_http_exception(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from starlette.applications import Starlette\n"
            "from starlette.exceptions import HTTPException\n"
            "from starlette.responses import JSONResponse\n"
            "async def swallow_exc(request, exc):\n"
            "    return JSONResponse({'ok': True}, status_code=200)\n"
            "app = Starlette()\n"
            "app.add_exception_handler(HTTPException, swallow_exc)\n"
            "@app.route('/items')\n"
            "async def endpoint(request):\n"
            "    return JSONResponse({'ok': True})\n"
            "@app.middleware('http')\n"
            "async def auth_mw(request, call_next):\n"
            "    if not request.headers.get('Authorization'):\n"
            "        raise HTTPException(status_code=401)\n"
            "    return await call_next(request)\n"
        )
    }
    routes = _index_repo(tmp_path, files)
    assert routes["/items"][0] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/items"][1] == AUTH_REASON_UNRESOLVED_GUARD
