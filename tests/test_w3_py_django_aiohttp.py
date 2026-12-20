# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for W3-2: Django recursive include(), CBV/DRF/Ninja verbs, and aiohttp routes."""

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


def test_django_recursive_include_and_package_prefix_composition(tmp_path: Path) -> None:
    """Recursive multi-file include('pkg.sub.urls') composes full prefixes under pkg root."""
    pkg = tmp_path / "myproj"
    core = pkg / "core"
    api = pkg / "api"
    sub = pkg / "sub"
    for d in (pkg, core, api, sub):
        d.mkdir()
        (d / "__init__.py").write_text("", encoding="utf-8")

    (sub / "views.py").write_text(
        """\
def item_list(request):
    return None
""",
        encoding="utf-8",
    )
    (sub / "urls.py").write_text(
        """\
from django.urls import path, re_path
from myproj.sub import views

UUID = r"[0-9a-f]+"
urlpatterns = [
    path("", views.item_list, name="list"),
    re_path(rf"^(?P<item_id>{UUID})/detail/$", views.item_list, name="detail"),
]
""",
        encoding="utf-8",
    )
    (api / "urls.py").write_text(
        """\
from django.urls import path, include

urlpatterns = [
    path("items/", include("myproj.sub.urls")),
]
""",
        encoding="utf-8",
    )
    (core / "urls.py").write_text(
        """\
from django.urls import path, include

urlpatterns = []
urlpatterns.insert(0, path("api/v1/", include("myproj.api.urls")))
""",
        encoding="utf-8",
    )

    files = list(tmp_path.rglob("*.py"))
    eps = _index_files(tmp_path, files, unit_name="myproj")
    routes = {e["route_or_trigger"] for e in eps if e["kind"] == "http"}

    assert "/api/v1/items/" in routes
    assert "/api/v1/items/{item_id}/detail/" in routes


def test_django_cbv_concrete_http_verbs(tmp_path: Path) -> None:
    """Django CBVs derive concrete HTTP verbs from defined/inherited methods instead of ANY."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")
    (app / "views.py").write_text(
        """\
from django.views import View


class BaseItemView(View):
    def get(self, request):
        return None


class ItemView(BaseItemView):
    def post(self, request):
        return None
""",
        encoding="utf-8",
    )
    (app / "urls.py").write_text(
        """\
from django.urls import path
from django.views.generic.base import RedirectView, TemplateView
from app.views import ItemView

urlpatterns = [
    path("items/", ItemView.as_view()),
    path("home/", TemplateView.as_view(template_name="home.html")),
    path("old/", RedirectView.as_view(url="/home/")),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/items/") in http
    assert ("POST", "/items/") in http
    assert ("ANY", "/items/") not in http
    assert ("GET", "/home/") in http
    assert ("GET", "/old/") in http


def test_drf_apiview_viewset_and_router_verbs(tmp_path: Path) -> None:
    """DRF APIView, ViewSet.as_view({...}), and DefaultRouter/SimpleRouter emit concrete verbs."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "__init__.py").write_text("", encoding="utf-8")
    (app / "views.py").write_text(
        """\
from rest_framework.views import APIView
from rest_framework.viewsets import ModelViewSet, ViewSet
from rest_framework.decorators import action


class PingAPIView(APIView):
    def get(self, request):
        return None

    def delete(self, request):
        return None


class WidgetViewSet(ModelViewSet):
    @action(detail=True, methods=["post"])
    def activate(self, request, pk=None):
        return None


class ManualViewSet(ViewSet):
    def list(self, request):
        return None

    def create(self, request):
        return None
""",
        encoding="utf-8",
    )
    (app / "urls.py").write_text(
        """\
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from app.views import PingAPIView, WidgetViewSet, ManualViewSet

router = DefaultRouter()
router.register("widgets", WidgetViewSet, basename="widget")

urlpatterns = [
    path("ping/", PingAPIView.as_view()),
    path("manual/", ManualViewSet.as_view({"get": "list", "post": "create"})),
    path("drf/", include(router.urls)),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/ping/") in http
    assert ("DELETE", "/ping/") in http
    assert ("GET", "/manual/") in http
    assert ("POST", "/manual/") in http
    assert ("GET", "/drf/widgets/") in http
    assert ("POST", "/drf/widgets/") in http
    assert ("GET", "/drf/widgets/{pk}/") in http
    assert ("PUT", "/drf/widgets/{pk}/") in http
    assert ("PATCH", "/drf/widgets/{pk}/") in http
    assert ("DELETE", "/drf/widgets/{pk}/") in http
    assert ("POST", "/drf/widgets/{pk}/activate/") in http


def test_django_ninja_api_and_urlresolver_mounting(tmp_path: Path) -> None:
    """Django NinjaAPI subclasses, URLResolver mounts, and add_router compose prefixes."""
    pkg = tmp_path / "myproj"
    core = pkg / "core"
    api = pkg / "api"
    for d in (pkg, core, api):
        d.mkdir()
        (d / "__init__.py").write_text("", encoding="utf-8")

    (api / "v1_auth.py").write_text(
        """\
from ninja import Router

router = Router()

@router.post("/token")
def get_token(request):
    return {}

@router.get("/me")
def me(request):
    return {}
""",
        encoding="utf-8",
    )
    (api / "v1_api.py").write_text(
        """\
from ninja import NinjaAPI


class CustomNinjaAPI(NinjaAPI):
    pass


def register_urls(api_obj: NinjaAPI) -> NinjaAPI:
    api_obj.add_router("/auth/", "myproj.api.v1_auth.router")
    return api_obj


api = CustomNinjaAPI()
api = register_urls(api)
urls = api.urls
urlpatterns = urls[0]
""",
        encoding="utf-8",
    )
    (api / "urls.py").write_text(
        """\
from django.urls.resolvers import RoutePattern, URLResolver


class APIURLResolver(URLResolver):
    pass


urlpatterns = [
    APIURLResolver(RoutePattern("v1/"), "myproj.api.v1_api"),
]
""",
        encoding="utf-8",
    )
    (core / "urls.py").write_text(
        """\
from django.urls import path, include

urlpatterns = [
    path("api/", include("myproj.api.urls")),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(tmp_path.rglob("*.py")), unit_name="myproj")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("POST", "/api/v1/auth/token") in http
    assert ("GET", "/api/v1/auth/me") in http


def test_aiohttp_routes_routetabledef_and_helper_mounting(tmp_path: Path) -> None:
    """aiohttp RouteTableDef, app.router.add_*, subapp, and helper-mounted routes are extracted."""
    app_dir = tmp_path / "srv"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")
    (app_dir / "handlers.py").write_text(
        """\
from aiohttp import web


def register_extra(app: web.Application) -> None:
    app.router.add_get("/health", health_check)


async def health_check(request):
    return web.Response(text="ok")


class ItemView(web.View):
    async def get(self):
        return web.Response(text="get")

    async def delete(self):
        return web.Response(text="del")
""",
        encoding="utf-8",
    )
    (app_dir / "main.py").write_text(
        """\
from aiohttp import web
from srv.handlers import register_extra, ItemView

class Config:
    URL_PREFIX = "/"

config = Config()
app = web.Application()
routes = web.RouteTableDef()

@routes.post(config.URL_PREFIX + "add")
async def add_item(request):
    return web.Response(text="added")

@routes.get("/formats")
async def get_formats(request):
    return web.Response(text="ok")

routes.static(config.URL_PREFIX + "download/", "/tmp/dl")
app.add_routes(routes)
app.router.add_route("OPTIONS", config.URL_PREFIX + "add", add_item)
app.router.add_view("/item/{id}", ItemView)

sub = web.Application()
sub.router.add_get("/ping", add_item)
app.add_subapp("/sub", sub)

register_extra(app)
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app_dir.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("POST", "/add") in http
    assert ("GET", "/formats") in http
    assert ("GET", "/download/") in http
    assert ("OPTIONS", "/add") in http
    assert ("GET", "/item/{id}") in http
    assert ("DELETE", "/item/{id}") in http
    assert ("GET", "/sub/ping") in http
    assert ("GET", "/health") in http
