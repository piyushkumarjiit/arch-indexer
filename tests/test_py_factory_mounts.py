# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Python factory-function app/router mount and prefix composition."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin


def _index_files(tmp_path: Path, files: list[Path], unit_name: str = "root") -> list[dict]:
    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id=f"python:{unit_name}",
        name=unit_name,
        language="python",
        root_dir=tmp_path,
        files=sorted(files),
    )
    return plugin.index_unit_tier2(unit).entrypoints


def test_aiohttp_subapp_mounted_inside_make_app(tmp_path: Path) -> None:
    """Local subapp mounted via app.add_subapp inside make_app() composes its prefix."""
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "app.py").write_text(
        """\
from aiohttp import web


async def health(request):
    return web.Response(text="ok")


async def list_users(request):
    return web.json_response([])


def make_app():
    app = web.Application()
    app.router.add_get("/health", health)

    users_sub = web.Application()
    users_sub.router.add_get("/users", list_users)
    app.add_subapp("/api/v1", users_sub)
    return app
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(pkg.glob("*.py")), unit_name="pkg")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/health") in http
    assert ("GET", "/api/v1/users") in http
    assert ("GET", "/users") not in http


def test_aiohttp_cross_file_factory_call_add_subapp(tmp_path: Path) -> None:
    """app.add_subapp('/shop', build_sub()) composes prefix across factory return."""
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "sub.py").write_text(
        """\
from aiohttp import web


async def list_items(request):
    return web.json_response([])


def build_sub():
    sub = web.Application()
    sub.router.add_get("/items", list_items)
    return sub
""",
        encoding="utf-8",
    )
    (pkg / "app.py").write_text(
        """\
from aiohttp import web
from pkg.sub import build_sub


def make_app():
    app = web.Application()
    app.add_subapp("/shop", build_sub())
    return app
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(pkg.glob("*.py")), unit_name="pkg")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/shop/items") in http
    assert ("GET", "/items") not in http


def test_aiohttp_nested_subapps_and_helper_inside_factory(tmp_path: Path) -> None:
    """Nested local subapps and helper_mount inside make_app() compose full prefix chain."""
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "app.py").write_text(
        """\
from aiohttp import web


async def ping(request):
    return web.Response(text="pong")


def setup_v1(sub: web.Application) -> None:
    sub.router.add_get("/ping", ping)


def make_app():
    app = web.Application()
    api = web.Application()
    v1 = web.Application()
    setup_v1(v1)
    api.add_subapp("/v1", v1)
    app.add_subapp("/api", api)
    return app
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(pkg.glob("*.py")), unit_name="pkg")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/api/v1/ping") in http
    assert ("GET", "/ping") not in http


def test_fastapi_local_parent_router_include_router_in_factory(tmp_path: Path) -> None:
    """Local APIRouter(prefix=...) inside create_app() composes with mounted sub-routers."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")
    (app_dir / "sub.py").write_text(
        """\
from fastapi import APIRouter

router = APIRouter()


@router.get("/sub")
async def get_sub():
    return []
""",
        encoding="utf-8",
    )
    (app_dir / "main.py").write_text(
        """\
from fastapi import APIRouter, FastAPI
from app.sub import router as sub_router


def create_app() -> FastAPI:
    app = FastAPI()
    parent_router = APIRouter(prefix="/v1")
    parent_router.include_router(sub_router, prefix="/nested")
    app.include_router(parent_router, prefix="/api")
    return app
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app_dir.glob("*.py")), unit_name="app")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/api/v1/nested/sub") in http
    assert ("GET", "/nested/sub") not in http


def test_fastapi_include_router_factory_call_and_local_var(tmp_path: Path) -> None:
    """include_router(build_router(), prefix=...) and local var alias compose prefixes."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")
    (app_dir / "built.py").write_text(
        """\
from fastapi import APIRouter


def build_router() -> APIRouter:
    r = APIRouter(prefix="/inner")

    @r.get("/built")
    async def get_built():
        return []

    return r


def build_second() -> APIRouter:
    r2 = APIRouter()

    @r2.post("/second")
    async def post_second():
        return {}

    return r2
""",
        encoding="utf-8",
    )
    (app_dir / "main.py").write_text(
        """\
from fastapi import FastAPI
from app.built import build_router, build_second


def create_app() -> FastAPI:
    app = FastAPI()
    app.include_router(build_router(), prefix="/factory")
    sec = build_second()
    app.include_router(sec, prefix="/sec")
    return app
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app_dir.glob("*.py")), unit_name="app")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/factory/inner/built") in http
    assert ("POST", "/sec/second") in http
    assert ("GET", "/built") not in http
    assert ("POST", "/second") not in http


def test_aiohttp_factory_root_route_with_same_name_module_var(tmp_path: Path) -> None:
    """Module-level app = make_app() does not drop factory-local app.router root routes."""
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "app.py").write_text(
        """\
from aiohttp import web


async def health(request):
    return web.Response(text="ok")


async def list_users(request):
    return web.json_response([])


def make_app():
    app = web.Application()
    app.router.add_get("/health", health)

    sub = web.Application()
    sub.router.add_get("/users", list_users)
    app.add_subapp("/api/v1", sub)
    return app


app = make_app()
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(pkg.glob("*.py")), unit_name="pkg")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/health") in http
    assert ("GET", "/api/v1/users") in http
    assert ("GET", "/users") not in http


def test_fastapi_factory_returning_module_level_and_imported_router(tmp_path: Path) -> None:
    """Factories returning module-level or imported routers compose mount prefixes."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")
    (app_dir / "users.py").write_text(
        """\
from fastapi import APIRouter

users_router = APIRouter(prefix="/users")


@users_router.get("/")
async def list_users():
    return []
""",
        encoding="utf-8",
    )
    (app_dir / "orders.py").write_text(
        """\
from fastapi import APIRouter

orders_router = APIRouter(prefix="/orders")


@orders_router.get("/list")
async def list_orders():
    return []


def get_orders_router() -> APIRouter:
    return orders_router
""",
        encoding="utf-8",
    )
    (app_dir / "main.py").write_text(
        """\
from fastapi import FastAPI
from app.orders import get_orders_router
from app.users import users_router


def get_users_router():
    return users_router


def create_app() -> FastAPI:
    app = FastAPI()
    app.include_router(get_users_router(), prefix="/api/v1")
    app.include_router(get_orders_router(), prefix="/api/v1")
    return app
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app_dir.glob("*.py")), unit_name="app")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/api/v1/users/") in http
    assert ("GET", "/api/v1/orders/list") in http
    assert ("GET", "/users/") not in http
    assert ("GET", "/orders/list") not in http
