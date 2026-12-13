# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for FastAPI / Flask router prefix constant, concatenation, and settings resolution."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin


def _index_python_files(tmp_path: Path, files: list[Path]) -> set[tuple[str, str, str]]:
    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=tmp_path,
        files=sorted(files),
    )
    res = plugin.index_unit_tier2(unit)
    return {(e["method"], e["route_or_trigger"], e["name"]) for e in res.entrypoints}


def test_literal_and_module_constant_prefix(tmp_path: Path) -> None:
    """include_router and APIRouter resolve literal and module-level string constants."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    constants_py = app_dir / "constants.py"
    constants_py.write_text(
        'API_PREFIX = "/api"\nUSERS_PREFIX: str = "/users"\n',
        encoding="utf-8",
    )

    items_py = app_dir / "items.py"
    items_py.write_text(
        """\
from fastapi import APIRouter

ITEMS_PREFIX = "/items"
router = APIRouter(prefix=ITEMS_PREFIX)


@router.get("/")
def list_items() -> list:
    return []
""",
        encoding="utf-8",
    )

    users_py = app_dir / "users.py"
    users_py.write_text(
        """\
from fastapi import APIRouter

router = APIRouter()


@router.get("/{user_id}")
def get_user(user_id: str) -> dict:
    return {"id": user_id}
""",
        encoding="utf-8",
    )

    health_py = app_dir / "health.py"
    health_py.write_text(
        """\
from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
def health() -> dict:
    return {"ok": True}
""",
        encoding="utf-8",
    )

    main_py = app_dir / "main.py"
    main_py.write_text(
        """\
from fastapi import FastAPI
from app import constants, health, items, users

LOCAL_PREFIX = "/v1"

app = FastAPI()
app.include_router(health.router, prefix="/sys")
app.include_router(items.router, prefix=LOCAL_PREFIX)
app.include_router(users.router, prefix=constants.USERS_PREFIX)
""",
        encoding="utf-8",
    )

    routes = _index_python_files(
        tmp_path,
        [app_dir / "__init__.py", constants_py, items_py, users_py, health_py, main_py],
    )
    assert ("GET", "/sys/health", "health") in routes
    assert ("GET", "/v1/items/", "list_items") in routes
    assert ("GET", "/users/{user_id}", "get_user") in routes


def test_concat_and_fstring_prefix(tmp_path: Path) -> None:
    """include_router and APIRouter resolve simple f-strings and + concatenation."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    routes_py = app_dir / "routes.py"
    routes_py.write_text(
        """\
from fastapi import APIRouter

BASE = "/api"
v1_router = APIRouter(prefix=f"{BASE}/v1")
v2_router = APIRouter(prefix=BASE + "/v2")


@v1_router.get("/ping")
def ping_v1() -> dict:
    return {"v": 1}


@v2_router.get("/ping")
def ping_v2() -> dict:
    return {"v": 2}
""",
        encoding="utf-8",
    )

    main_py = app_dir / "main.py"
    main_py.write_text(
        """\
from fastapi import FastAPI
from app.routes import BASE, v1_router, v2_router

app = FastAPI()
app.include_router(v1_router, prefix=BASE + "/public")
app.include_router(v2_router, prefix=f"{BASE}/internal")
""",
        encoding="utf-8",
    )

    routes = _index_python_files(
        tmp_path,
        [app_dir / "__init__.py", routes_py, main_py],
    )
    assert ("GET", "/api/public/api/v1/ping", "ping_v1") in routes
    assert ("GET", "/api/internal/api/v2/ping", "ping_v2") in routes


def test_fstring_prefix_unescapes_braces_and_escape_sequences(tmp_path: Path) -> None:
    """f-string prefixes follow Python semantics: ``{{``/``}}`` become braces, escapes decode."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    routes_py = app_dir / "routes.py"
    routes_py.write_text(
        """\
from fastapi import APIRouter

BASE = "/api"
org_router = APIRouter(prefix=f"{BASE}/orgs/{{org_id}}")
hex_router = APIRouter(prefix=f"{BASE}\\x2fhex")
raw_router = APIRouter(prefix=rf"{BASE}/raw\\x2f")


@org_router.get("/items")
def org_items() -> list:
    return []


@hex_router.get("/items")
def hex_items() -> list:
    return []


@raw_router.get("/items")
def raw_items() -> list:
    return []
""",
        encoding="utf-8",
    )

    routes = _index_python_files(tmp_path, [app_dir / "__init__.py", routes_py])
    assert ("GET", "/api/orgs/{org_id}/items", "org_items") in routes
    assert ("GET", "/api/hex/items", "hex_items") in routes
    assert ("GET", "/api/raw\\x2f/items", "raw_items") in routes


def test_basesettings_instance_attribute_prefix(tmp_path: Path) -> None:
    """include_router resolves settings.API_V1_STR from imported and local BaseSettings."""
    app_dir = tmp_path / "app"
    core_dir = app_dir / "core"
    core_dir.mkdir(parents=True)
    (app_dir / "__init__.py").write_text("", encoding="utf-8")
    (core_dir / "__init__.py").write_text("", encoding="utf-8")

    config_py = core_dir / "config.py"
    config_py.write_text(
        """\
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    API_V1_STR: str = "/api/v1"


settings = Settings()
""",
        encoding="utf-8",
    )

    items_py = app_dir / "items.py"
    items_py.write_text(
        """\
from fastapi import APIRouter

router = APIRouter()


@router.get("/items/{item_id}")
def read_item(item_id: int) -> dict:
    return {"item_id": item_id}
""",
        encoding="utf-8",
    )

    local_py = app_dir / "local_mod.py"
    local_py.write_text(
        """\
from dataclasses import dataclass
from fastapi import APIRouter


@dataclass
class LocalConfig:
    PREFIX: str = "/local/v1"


cfg = LocalConfig()
router = APIRouter(prefix=cfg.PREFIX)


@router.get("/status")
def local_status() -> dict:
    return {"ok": True}
""",
        encoding="utf-8",
    )

    main_py = app_dir / "main.py"
    main_py.write_text(
        """\
from fastapi import FastAPI
from app import items, local_mod
from app.core.config import settings

app = FastAPI()
app.include_router(items.router, prefix=settings.API_V1_STR)
app.include_router(local_mod.router)
""",
        encoding="utf-8",
    )

    routes = _index_python_files(
        tmp_path,
        [app_dir / "__init__.py", core_dir / "__init__.py", config_py, items_py, local_py, main_py],
    )
    assert ("GET", "/api/v1/items/{item_id}", "read_item") in routes
    assert ("GET", "/local/v1/status", "local_status") in routes


def test_nested_include_router_composition_with_settings(tmp_path: Path) -> None:
    """Nested include_router composition combines settings prefix and sub-router prefixes."""
    app_dir = tmp_path / "app"
    api_dir = app_dir / "api"
    routes_dir = api_dir / "routes"
    core_dir = app_dir / "core"
    routes_dir.mkdir(parents=True)
    core_dir.mkdir(parents=True)
    (app_dir / "__init__.py").write_text("", encoding="utf-8")
    (api_dir / "__init__.py").write_text("", encoding="utf-8")
    (routes_dir / "__init__.py").write_text("", encoding="utf-8")
    (core_dir / "__init__.py").write_text("", encoding="utf-8")

    config_py = core_dir / "config.py"
    config_py.write_text(
        """\
class Settings:
    API_V1_STR: str = "/api/v1"


settings = Settings()
""",
        encoding="utf-8",
    )

    items_py = routes_dir / "items.py"
    items_py.write_text(
        """\
from fastapi import APIRouter

ITEMS_PREFIX = "/items"
router = APIRouter(prefix=ITEMS_PREFIX, tags=["items"])


@router.get("/{id}")
def read_item(id: str) -> dict:
    return {"id": id}
""",
        encoding="utf-8",
    )

    api_main_py = api_dir / "main.py"
    api_main_py.write_text(
        """\
from fastapi import APIRouter
from app.api.routes import items

api_router = APIRouter()
api_router.include_router(items.router)
""",
        encoding="utf-8",
    )

    main_py = app_dir / "main.py"
    main_py.write_text(
        """\
from fastapi import FastAPI
from app.api.main import api_router
from app.core.config import settings

app = FastAPI()
app.include_router(api_router, prefix=settings.API_V1_STR)
""",
        encoding="utf-8",
    )

    routes = _index_python_files(
        tmp_path,
        [
            app_dir / "__init__.py",
            api_dir / "__init__.py",
            routes_dir / "__init__.py",
            core_dir / "__init__.py",
            config_py,
            items_py,
            api_main_py,
            main_py,
        ],
    )
    assert ("GET", "/api/v1/items/{id}", "read_item") in routes


def test_inherited_settings_factory_and_flask_blueprint_prefix(tmp_path: Path) -> None:
    """Resolve inherited Settings via factory return type and Flask register_blueprint."""
    app_dir = tmp_path / "svc"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    base_py = app_dir / "base_cfg.py"
    base_py.write_text(
        """\
from pydantic_settings import BaseSettings


class BaseAppSettings(BaseSettings):
    API_V1_STR: str = "/api/v1"
""",
        encoding="utf-8",
    )

    cfg_py = app_dir / "cfg.py"
    cfg_py.write_text(
        """\
from functools import lru_cache
from svc.base_cfg import BaseAppSettings


class AppSettings(BaseAppSettings):
    APP_NAME: str = "demo"


@lru_cache
def get_settings() -> AppSettings:
    return AppSettings()


settings = get_settings()
""",
        encoding="utf-8",
    )

    bp_py = app_dir / "bp.py"
    bp_py.write_text(
        """\
from flask import Blueprint

BP_PREFIX = "/bp"
bp = Blueprint("bp", __name__, url_prefix=BP_PREFIX)


@bp.route("/ping")
def ping() -> str:
    return "pong"
""",
        encoding="utf-8",
    )

    flask_app_py = app_dir / "flask_app.py"
    flask_app_py.write_text(
        """\
from flask import Flask
from svc.bp import bp
from svc.cfg import settings

app = Flask(__name__)
app.register_blueprint(bp, url_prefix=f"{settings.API_V1_STR}/admin")
""",
        encoding="utf-8",
    )

    routes = _index_python_files(
        tmp_path,
        [app_dir / "__init__.py", base_py, cfg_py, bp_py, flask_app_py],
    )
    assert ("GET", "/api/v1/admin/ping", "ping") in routes


def test_unresolvable_dynamic_prefixes_are_ignored(tmp_path: Path) -> None:
    """Unresolvable function-call, runtime-env, and unknown prefixes are ignored cleanly."""
    app_dir = tmp_path / "dyn_app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    cfg_py = app_dir / "cfg.py"
    cfg_py.write_text(
        """\
import os
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    MISSING_DEFAULT: str = Field(default_factory=lambda: "/dyn")
    ENV_PREFIX: str = os.getenv("API_PREFIX", "/fallback")


settings = Settings()
""",
        encoding="utf-8",
    )

    routes_py = app_dir / "routes.py"
    routes_py.write_text(
        """\
from fastapi import APIRouter
from flask import Blueprint

r_call = APIRouter()
r_missing = APIRouter()
bp = Blueprint("bp", __name__)


@r_call.get("/a")
def ep_call() -> dict:
    return {}


@r_missing.get("/b")
def ep_missing() -> dict:
    return {}


@bp.route("/c")
def ep_bp() -> str:
    return "ok"
""",
        encoding="utf-8",
    )

    main_py = app_dir / "main.py"
    main_py.write_text(
        """\
from fastapi import FastAPI
from flask import Flask
from dyn_app.cfg import settings
from dyn_app.routes import bp, r_call, r_missing


def get_prefix() -> str:
    return "/dyn"


app = FastAPI()
app.include_router(r_call, prefix=get_prefix())
app.include_router(r_missing, prefix=settings.MISSING_DEFAULT)

flask_app = Flask(__name__)
flask_app.register_blueprint(bp, url_prefix=unknown_var)
""",
        encoding="utf-8",
    )

    routes = _index_python_files(
        tmp_path,
        [app_dir / "__init__.py", cfg_py, routes_py, main_py],
    )
    assert ("GET", "/a", "ep_call") in routes
    assert ("GET", "/b", "ep_missing") in routes
    assert ("GET", "/c", "ep_bp") in routes
    for _, route, _ in routes:
        assert "get_prefix" not in route
        assert "MISSING_DEFAULT" not in route
        assert "unknown_var" not in route
