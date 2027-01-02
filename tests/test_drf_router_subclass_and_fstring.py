# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for DRF router subclasses with custom routes and f-string register prefixes."""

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


def test_drf_simple_router_subclass_with_custom_singleton_routes(tmp_path: Path) -> None:
    """SimpleRouter subclass with custom Route/DynamicRoute emits mapped singleton routes."""
    core = tmp_path / "core"
    users = tmp_path / "users"
    cloud = tmp_path / "cloud"
    integrations = tmp_path / "integrations"
    main = tmp_path / "main"
    for d in (core, users, cloud, integrations, main):
        d.mkdir()
        (d / "__init__.py").write_text("", encoding="utf-8")

    (core / "routers.py").write_text(
        """\
from rest_framework.routers import DynamicRoute, Route, SimpleRouter


class SingletonRouter(SimpleRouter):
    routes = [
        Route(
            url=r"^{prefix}{trailing_slash}$",
            mapping={
                "get": "retrieve",
                "post": "create",
                "put": "update",
                "patch": "partial_update",
                "delete": "destroy",
            },
            name="{basename}",
            detail=False,
            initkwargs={"suffix": "Instance"},
        ),
        DynamicRoute(
            url=r"^{prefix}/{url_path}{trailing_slash}$",
            name="{basename}-{url_name}",
            detail=False,
            initkwargs={},
        ),
    ]
""",
        encoding="utf-8",
    )
    (users / "views.py").write_text(
        """\
from rest_framework.decorators import action
from rest_framework.viewsets import GenericViewSet


class AccountViewSet(GenericViewSet):
    def retrieve(self, request):
        return None

    def partial_update(self, request):
        return None

    def destroy(self, request):
        return None

    @action(detail=False, methods=["post"], url_path="disable")
    def disable(self, request):
        return None
""",
        encoding="utf-8",
    )
    (cloud / "views.py").write_text(
        """\
from users.views import AccountViewSet as BaseAccountViewSet


class AccountViewSet(BaseAccountViewSet):
    def retrieve(self, request):
        return super().retrieve(request)
""",
        encoding="utf-8",
    )
    (integrations / "views.py").write_text(
        """\
from rest_framework.decorators import action
from rest_framework.viewsets import GenericViewSet


class EndurainViewSet(GenericViewSet):
    def retrieve(self, request):
        return None

    def destroy(self, request):
        return None

    @action(detail=False, methods=["post"], url_path="connect")
    def connect(self, request):
        return None

    @action(detail=False, methods=["get"], url_path=r"activities/(?P<activity_id>\\d+)")
    def activity_detail(self, request, activity_id=None):
        return None

    @action(detail=True, methods=["post"])
    def ignored_detail(self, request, pk=None):
        return None
""",
        encoding="utf-8",
    )
    (integrations / "urls.py").write_text(
        """\
from django.urls import include, path
from core.routers import SingletonRouter
from integrations.views import EndurainViewSet

router = SingletonRouter()
router.register(r"endurain", EndurainViewSet, basename="endurain")

urlpatterns = [
    path("", include(router.urls)),
]
""",
        encoding="utf-8",
    )
    (main / "api_urls.py").write_text(
        """\
from django.urls import include, path
from cloud.views import AccountViewSet
from core.routers import SingletonRouter

account_router = SingletonRouter()
account_router.register(r"account", AccountViewSet, basename="account")

urlpatterns = [
    path("", include(account_router.urls)),
    path("integrations/", include("integrations.urls")),
]
""",
        encoding="utf-8",
    )
    (main / "urls.py").write_text(
        """\
from django.urls import include, path

urlpatterns = [
    path("api/", include("main.api_urls")),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(tmp_path.rglob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/api/account/") in http
    assert ("PATCH", "/api/account/") in http
    assert ("DELETE", "/api/account/") in http
    assert ("POST", "/api/account/disable/") in http
    assert ("POST", "/api/account/") not in http
    assert ("PUT", "/api/account/") not in http
    assert ("GET", "/api/account/{pk}/") not in http

    assert ("GET", "/api/integrations/endurain/") in http
    assert ("DELETE", "/api/integrations/endurain/") in http
    assert ("POST", "/api/integrations/endurain/connect/") in http
    assert ("GET", "/api/integrations/endurain/activities/{activity_id}/") in http
    assert ("GET", "/api/integrations/endurain/{pk}/") not in http
    assert ("POST", "/api/integrations/endurain/{pk}/ignored_detail/") not in http


def test_drf_default_router_subclass_without_custom_routes(tmp_path: Path) -> None:
    """DefaultRouter subclass with no custom routes keeps standard list/detail/action routes."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")
    (app / "routers.py").write_text(
        """\
from rest_framework.routers import DefaultRouter


class BaseRouter(DefaultRouter):
    pass


class ApiRouter(BaseRouter):
    pass
""",
        encoding="utf-8",
    )
    (app / "views.py").write_text(
        """\
from rest_framework.decorators import action
from rest_framework.viewsets import ModelViewSet


class ItemViewSet(ModelViewSet):
    @action(detail=True, methods=["post"])
    def archive(self, request, pk=None):
        return None
""",
        encoding="utf-8",
    )
    (app / "urls.py").write_text(
        """\
from django.urls import include, path
from app.routers import ApiRouter
from app.views import ItemViewSet

router = ApiRouter()
router.register("items", ItemViewSet, basename="item")

urlpatterns = [
    path("api/", include(router.urls)),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/api/items/") in http
    assert ("POST", "/api/items/") in http
    assert ("GET", "/api/items/{pk}/") in http
    assert ("PUT", "/api/items/{pk}/") in http
    assert ("PATCH", "/api/items/{pk}/") in http
    assert ("DELETE", "/api/items/{pk}/") in http
    assert ("POST", "/api/items/{pk}/archive/") in http


def test_drf_router_register_fstring_module_constant_prefix(tmp_path: Path) -> None:
    """router.register resolves f-string prefixes when every interpolated name is a constant."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")
    (app / "views.py").write_text(
        """\
from rest_framework.viewsets import ModelViewSet


class SharedEnvVariablesViewSet(ModelViewSet):
    pass


class ThingViewSet(ModelViewSet):
    pass
""",
        encoding="utf-8",
    )
    (app / "urls.py").write_text(
        """\
from django.urls import include, path
from rest_framework import routers
from app import views

DJANGO_SLUG_REGEX = r"[-a-zA-Z0-9_]+"

router = routers.SimpleRouter()
router.register(
    rf"projects/(?P<project_slug>{DJANGO_SLUG_REGEX})/(?P<env_slug>{DJANGO_SLUG_REGEX})/variables",
    views.SharedEnvVariablesViewSet,
    basename="environment.variables",
)
router.register(f"{API_VERSION}/things", views.ThingViewSet, basename="thing")

API_VERSION = "v2"

urlpatterns = [
    path("api/", include(router.urls)),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/api/projects/{project_slug}/{env_slug}/variables/") in http
    assert ("POST", "/api/projects/{project_slug}/{env_slug}/variables/") in http
    assert ("GET", "/api/projects/{project_slug}/{env_slug}/variables/{pk}/") in http
    assert ("PUT", "/api/projects/{project_slug}/{env_slug}/variables/{pk}/") in http
    assert ("PATCH", "/api/projects/{project_slug}/{env_slug}/variables/{pk}/") in http
    assert ("DELETE", "/api/projects/{project_slug}/{env_slug}/variables/{pk}/") in http
    assert ("GET", "/api/v2/things/") in http
    assert ("GET", "/api/v2/things/{pk}/") in http


def test_drf_router_register_fstring_non_constant_keeps_current_behavior(tmp_path: Path) -> None:
    """f-string prefixes with missing, rebound, non-string, or call interpolations stay dropped."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")
    (app / "views.py").write_text(
        """\
from rest_framework.viewsets import ModelViewSet


class ItemViewSet(ModelViewSet):
    pass
""",
        encoding="utf-8",
    )
    (app / "urls.py").write_text(
        """\
from django.urls import include, path
from rest_framework.routers import SimpleRouter
from app.views import ItemViewSet

STATIC_PREFIX = "ok"
REBOUND = "first"
REBOUND = "second"


class NotAString:
    pass


def get_prefix():
    return "dyn"


router = SimpleRouter()
router.register(f"missing/{UNKNOWN}", ItemViewSet)
router.register(f"partial/{STATIC_PREFIX}/{UNKNOWN}", ItemViewSet)
router.register(f"rebound/{REBOUND}", ItemViewSet)
router.register(f"call/{get_prefix()}", ItemViewSet)
router.register(f"conv/{STATIC_PREFIX!r}", ItemViewSet)
router.register(f"cls/{NotAString}", ItemViewSet)

urlpatterns = [
    path("api/", include(router.urls)),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}
    assert http == set()


def test_drf_urlpatterns_plus_equals_router_urls_preserves_include_prefix(tmp_path: Path) -> None:
    """``urlpatterns += router.urls`` links the DRF router under an included parent prefix."""
    proj = tmp_path / "proj"
    api = tmp_path / "api"
    for d in (proj, api):
        d.mkdir()
        (d / "__init__.py").write_text("", encoding="utf-8")

    (api / "views.py").write_text(
        """\
from rest_framework.viewsets import ModelViewSet


class SharedEnvVariablesViewSet(ModelViewSet):
    pass
""",
        encoding="utf-8",
    )
    (api / "urls.py").write_text(
        """\
from rest_framework import routers
from api import views

DJANGO_SLUG_REGEX = r"[-a-zA-Z0-9_]+"
urlpatterns = []

router = routers.SimpleRouter()
router.register(
    rf"projects/(?P<project_slug>{DJANGO_SLUG_REGEX})/(?P<env_slug>{DJANGO_SLUG_REGEX})/variables",
    views.SharedEnvVariablesViewSet,
    basename="environment.variables",
)
urlpatterns += router.urls
""",
        encoding="utf-8",
    )
    (proj / "urls.py").write_text(
        """\
from django.urls import include, path

urlpatterns = [
    path("api/", include("api.urls")),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(tmp_path.rglob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/api/projects/{project_slug}/{env_slug}/variables/") in http
    assert ("POST", "/api/projects/{project_slug}/{env_slug}/variables/") in http
    assert ("GET", "/api/projects/{project_slug}/{env_slug}/variables/{pk}/") in http
    assert ("PUT", "/api/projects/{project_slug}/{env_slug}/variables/{pk}/") in http
    assert ("PATCH", "/api/projects/{project_slug}/{env_slug}/variables/{pk}/") in http
    assert ("DELETE", "/api/projects/{project_slug}/{env_slug}/variables/{pk}/") in http


def test_drf_positional_dynamic_route_detail_true(tmp_path: Path) -> None:
    """Positional DynamicRoute(..., True, {}) parses detail=True and mounts detail actions."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")

    (app / "routers.py").write_text(
        """\
from rest_framework.routers import DynamicRoute, Route, SimpleRouter


class PositionalRouter(SimpleRouter):
    routes = [
        Route(
            r"^{prefix}{trailing_slash}$",
            {"get": "list"},
            "{basename}-list",
            False,
            {},
        ),
        DynamicRoute(
            r"^{prefix}/{lookup}/{url_path}{trailing_slash}$",
            "{basename}-{url_name}",
            True,
            {},
        ),
    ]
""",
        encoding="utf-8",
    )
    (app / "views.py").write_text(
        """\
from rest_framework.decorators import action
from rest_framework.viewsets import GenericViewSet


class ItemViewSet(GenericViewSet):
    def list(self, request):
        return None

    @action(detail=True, methods=["post"], url_path="archive")
    def archive(self, request, pk=None):
        return None

    @action(detail=False, methods=["post"], url_path="bulk")
    def bulk(self, request):
        return None
""",
        encoding="utf-8",
    )
    (app / "urls.py").write_text(
        """\
from app.routers import PositionalRouter
from app.views import ItemViewSet

router = PositionalRouter()
router.register(r"items", ItemViewSet, basename="item")
urlpatterns = router.urls
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/items/") in http
    assert ("POST", "/items/{pk}/archive/") in http
    assert ("POST", "/items/bulk/") not in http
