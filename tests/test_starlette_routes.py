# SPDX-License-Identifier: BUSL-1.1
"""Tests for Starlette decorator route extraction and middleware login guards."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
    resolve_route_auth_status,
)
from arch_indexer.indexer import run_index
from arch_indexer.store import IndexStore


def _index_starlette_routes(tmp_path: Path, files: dict[str, str]) -> dict[str, dict[str, object]]:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    out: dict[str, dict[str, object]] = {}
    with IndexStore(paths.index_db) as store:
        rows = store.conn.execute(
            "SELECT name, method, route_or_trigger, auth_symbols_json, "
            "auth_status, auth_status_reason, auth_evidence "
            "FROM entrypoints WHERE kind='http'"
        ).fetchall()
    for name, method, route, syms, status, reason, ev in rows:
        out[route] = {
            "name": name,
            "method": method,
            "auth_status": resolve_route_auth_status(
                {"auth_symbols_json": syms, "auth_status": status}
            ),
            "auth_status_reason": reason,
            "auth_symbols_json": syms,
            "auth_evidence": ev,
        }
    return out


def test_starlette_decorator_routes_with_and_without_methods(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from starlette.applications import Starlette\n"
            "from starlette.responses import JSONResponse\n"
            "app = Starlette()\n"
            "@app.route('/ping')\n"
            "async def ping(request):\n"
            "    return JSONResponse({'ok': True})\n"
            "@app.route('/items', methods=['GET', 'POST'])\n"
            "async def items(request):\n"
            "    return JSONResponse({'items': []})\n"
        )
    }
    routes = _index_starlette_routes(tmp_path, files)
    assert set(routes) == {"/ping", "/items"}
    assert routes["/ping"]["name"] == "ping"
    assert routes["/ping"]["method"] == "GET"
    assert routes["/ping"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/items"]["name"] == "items"
    assert routes["/items"]["method"] == "GET,POST"
    assert routes["/items"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_starlette_middleware_guarded_and_handler_signals(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from starlette.applications import Starlette\n"
            "from starlette.middleware import Middleware\n"
            "from starlette.middleware.base import BaseHTTPMiddleware\n"
            "from starlette.responses import JSONResponse, Response\n"
            "class AuthMiddleware(BaseHTTPMiddleware):\n"
            "    async def dispatch(self, request, call_next):\n"
            "        if request.url.path in ('/health', '/manual'):\n"
            "            return await call_next(request)\n"
            "        if not request.headers.get('Authorization'):\n"
            "            return Response(status_code=401)\n"
            "        return await call_next(request)\n"
            "app = Starlette(middleware=[Middleware(AuthMiddleware)])\n"
            "@app.route('/health')\n"
            "async def health(request):\n"
            "    return JSONResponse({'ok': True})\n"
            "@app.route('/private', methods=['POST'])\n"
            "async def private(request):\n"
            "    return JSONResponse({'secret': True})\n"
            "@app.route('/manual')\n"
            "async def manual(request):\n"
            "    if not request.headers.get('X-Token'):\n"
            "        return Response(status_code=403)\n"
            "    return JSONResponse({'ok': True})\n"
        )
    }
    routes = _index_starlette_routes(tmp_path, files)
    assert set(routes) == {"/health", "/private", "/manual"}
    assert routes["/health"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/private"]["auth_status"] == AUTH_STATUS_PROTECTED
    assert "AuthMiddleware" in str(routes["/private"]["auth_symbols_json"])
    assert routes["/private"]["auth_evidence"] is not None
    assert routes["/manual"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert routes["/manual"]["auth_status_reason"] == AUTH_REASON_FRAMEWORK_NOT_READ


def test_starlette_requires_and_request_user_not_public(tmp_path: Path) -> None:
    files = {
        "app.py": (
            "from starlette.applications import Starlette\n"
            "from starlette.authentication import requires\n"
            "from starlette.responses import JSONResponse, RedirectResponse\n"
            "app = Starlette()\n"
            "@app.route('/admin')\n"
            "@requires('authenticated')\n"
            "async def admin(request):\n"
            "    return JSONResponse({'admin': True})\n"
            "@app.route('/profile')\n"
            "async def profile(request):\n"
            "    if not request.user.is_authenticated:\n"
            "        return RedirectResponse('/login')\n"
            "    return JSONResponse({'user': request.user.display_name})\n"
        )
    }
    routes = _index_starlette_routes(tmp_path, files)
    assert set(routes) == {"/admin", "/profile"}
    for path in ("/admin", "/profile"):
        assert routes[path]["auth_status"] != AUTH_STATUS_PUBLIC
        assert routes[path]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
        assert routes[path]["auth_status_reason"] == AUTH_REASON_FRAMEWORK_NOT_READ
