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


def test_aiohttp_route_method_view_and_subapp_helper_prefix(tmp_path: Path) -> None:
    """@routes.route preserves method, @routes.view handles fn/class, helper gets subapp prefix."""
    app_dir = tmp_path / "srv"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")
    (app_dir / "helpers.py").write_text(
        """\
from aiohttp import web


def register_sub_routes(sub_app: web.Application) -> None:
    sub_app.router.add_get("/health", sub_health)


async def sub_health(request):
    return web.Response(text="ok")
""",
        encoding="utf-8",
    )
    (app_dir / "main.py").write_text(
        """\
from aiohttp import web
from srv.helpers import register_sub_routes

app = web.Application()
routes = web.RouteTableDef()


@routes.route("POST", "/items")
async def create_item(request):
    return web.Response(text="created")


@routes.route("*", "/wildcard")
async def wildcard(request):
    return web.Response(text="any")


@routes.view("/fn-view")
async def fn_view(request):
    return web.Response(text="fn")


@routes.view("/cls-view")
class ClsView(web.View):
    async def get(self):
        return web.Response(text="get")

    async def patch(self):
        return web.Response(text="patch")


app.add_routes(routes)

sub = web.Application()
app.add_subapp("/sub", sub)
register_sub_routes(sub)
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app_dir.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("POST", "/items") in http
    assert ("GET", "/items") not in http
    assert ("ANY", "/wildcard") in http
    assert ("GET", "/wildcard") not in http
    assert ("ANY", "/fn-view") in http
    assert ("VIEW", "/fn-view") not in http
    assert ("GET", "/cls-view") in http
    assert ("PATCH", "/cls-view") in http
    assert ("GET", "/sub/health") in http
    assert ("GET", "/health") not in http


def test_cross_module_ninja_helper_and_urlresolver_identifier_no_spurious_root(
    tmp_path: Path,
) -> None:
    """Cross-module NinjaAPI helper gets parent prefixes; URLResolver identifier emits no leaf."""
    pkg = tmp_path / "myproj"
    api = pkg / "api"
    for d in (pkg, api):
        d.mkdir()
        (d / "__init__.py").write_text("", encoding="utf-8")

    (api / "a_register.py").write_text(
        """\
from ninja import NinjaAPI


def register_urls(api_obj: NinjaAPI) -> NinjaAPI:
    api_obj.add_router("/auth/", "myproj.api.v1_auth.router")
    return api_obj
""",
        encoding="utf-8",
    )
    (api / "v1_auth.py").write_text(
        """\
from ninja import Router

router = Router()


@router.post("/token")
def get_token(request):
    return {}
""",
        encoding="utf-8",
    )
    (api / "v1_api.py").write_text(
        """\
from ninja import NinjaAPI
from myproj.api.a_register import register_urls

api = NinjaAPI()
register_urls(api)
urlpatterns = api.urls[0]
""",
        encoding="utf-8",
    )
    (api / "urls.py").write_text(
        """\
from django.urls import path
from django.urls.resolvers import RoutePattern, URLResolver
from myproj.api import v1_api


def ping(request):
    return None


sub_patterns = [path("ping/", ping)]

urlpatterns = [
    URLResolver(RoutePattern("v1/"), v1_api.urlpatterns),
    URLResolver(RoutePattern("v2/"), sub_patterns),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(tmp_path.rglob("*.py")), unit_name="myproj")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("POST", "/v1/auth/token") in http
    assert ("ANY", "/v2/ping/") in http
    assert ("ANY", "/v1/") not in http
    assert ("ANY", "/v2/") not in http


def test_non_aiohttp_router_add_not_emitted(tmp_path: Path) -> None:
    """Unrelated classes or Starlette calling *.router.add_* do not emit aiohttp entrypoints."""
    app_dir = tmp_path / "other"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")
    (app_dir / "custom.py").write_text(
        """\
class CustomApp:
    def setup(self):
        self.router.add_get("/fake", self.handle)
        self.router.add_route("POST", "/fake-post", self.handle)

    def handle(self, req):
        return None
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(app_dir.glob("*.py")))
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}
    assert http == set()


def test_drf_router_package_root_and_django_modeladmin_get_urls(tmp_path: Path) -> None:
    """DRF ViewSet resolves under package root; module-level ModelAdmin.get_urls uses app label."""
    pkg = tmp_path / "myproj"
    billing = pkg / "billing"
    for d in (pkg, billing):
        d.mkdir()
        (d / "__init__.py").write_text("", encoding="utf-8")

    (billing / "views.py").write_text(
        """\
from rest_framework.viewsets import ModelViewSet


class InvoiceViewSet(ModelViewSet):
    pass
""",
        encoding="utf-8",
    )
    (billing / "urls.py").write_text(
        """\
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from myproj.billing.views import InvoiceViewSet

router = DefaultRouter()
router.register("invoices", InvoiceViewSet, basename="invoice")

urlpatterns = [
    path("drf/", include(router.urls)),
]
""",
        encoding="utf-8",
    )
    (billing / "admin.py").write_text(
        """\
from django.contrib import admin
from django.urls import path


class Order:
    pass


class OrderAdmin(admin.ModelAdmin):
    def get_urls(self):
        urls = super().get_urls()
        urls.append(path("export/", self.admin_site.admin_view(self.export_view)))
        urls.extend([path("summary/", self.summary_view)])
        return urls

    def export_view(self, request):
        return None

    def summary_view(self, request):
        return None


admin.site.register(Order, OrderAdmin)
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(tmp_path.rglob("*.py")), unit_name="myproj")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/drf/invoices/") in http
    assert ("POST", "/drf/invoices/") in http
    assert ("GET", "/drf/invoices/{pk}/") in http
    assert ("ANY", "/admin/billing/order/export/") in http
    assert ("ANY", "/admin/billing/order/summary/") in http
    assert ("ANY", "/admin/myproj/order/export/") not in http


def test_package_root_imported_drf_router_ninja_subclass_and_urlresolver(
    tmp_path: Path,
) -> None:
    """Imported DRF router, NinjaAPI subclass, and URLResolver resolve under package root."""
    pkg = tmp_path / "myproj"
    billing = pkg / "billing"
    api = pkg / "api"
    for d in (pkg, billing, api):
        d.mkdir()
        (d / "__init__.py").write_text("", encoding="utf-8")

    (billing / "views.py").write_text(
        """\
from rest_framework.viewsets import ReadOnlyModelViewSet


class LedgerViewSet(ReadOnlyModelViewSet):
    pass
""",
        encoding="utf-8",
    )
    (billing / "routers.py").write_text(
        """\
from rest_framework.routers import DefaultRouter
from myproj.billing.views import LedgerViewSet

router = DefaultRouter()
router.register("ledgers", LedgerViewSet, basename="ledger")
""",
        encoding="utf-8",
    )
    (billing / "urls.py").write_text(
        """\
from django.urls import path, include
from myproj.billing.routers import router

urlpatterns = [
    path("drf/", include(router.urls)),
]
""",
        encoding="utf-8",
    )

    (api / "base.py").write_text(
        """\
from django.urls.resolvers import URLResolver
from ninja import NinjaAPI


class BaseNinjaAPI(NinjaAPI):
    pass


class BaseURLResolver(URLResolver):
    pass
""",
        encoding="utf-8",
    )
    (api / "app.py").write_text(
        """\
from myproj.api.base import BaseNinjaAPI


class CustomNinjaAPI(BaseNinjaAPI):
    pass


api = CustomNinjaAPI()


@api.get("/ping")
def ping(request):
    return {}
""",
        encoding="utf-8",
    )
    (api / "v1_urls.py").write_text(
        """\
from myproj.api.app import api

urlpatterns = api.urls[0]
""",
        encoding="utf-8",
    )
    (api / "resolvers.py").write_text(
        """\
from myproj.api.base import BaseURLResolver


class APIURLResolver(BaseURLResolver):
    pass
""",
        encoding="utf-8",
    )
    (api / "urls.py").write_text(
        """\
from django.urls.resolvers import RoutePattern
from myproj.api.resolvers import APIURLResolver

urlpatterns = [
    APIURLResolver(RoutePattern("v1/"), "myproj.api.v1_urls"),
]
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(tmp_path.rglob("*.py")), unit_name="myproj")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/drf/ledgers/") in http
    assert ("GET", "/drf/ledgers/{pk}/") in http
    assert ("GET", "/v1/ping") in http
    assert ("ANY", "/v1/") not in http


def test_direct_ninja_urls_imported_drf_register_and_qualified_helper(
    tmp_path: Path,
) -> None:
    """Direct path(..., api.urls), imported DRF register, pkg-root add_view, qualified helper."""
    pkg = tmp_path / "myproj"
    api = pkg / "api"
    srv = pkg / "srv"
    for d in (pkg, api, srv):
        d.mkdir()
        (d / "__init__.py").write_text("", encoding="utf-8")

    (api / "ninja_app.py").write_text(
        """\
from ninja import NinjaAPI

api = NinjaAPI()


@api.post("/add")
def add_item(request):
    return {}
""",
        encoding="utf-8",
    )
    (api / "router.py").write_text(
        """\
from rest_framework.routers import DefaultRouter

router = DefaultRouter()
""",
        encoding="utf-8",
    )
    (api / "views.py").write_text(
        """\
from rest_framework.viewsets import ReadOnlyModelViewSet


class TaskViewSet(ReadOnlyModelViewSet):
    pass
""",
        encoding="utf-8",
    )
    (api / "urls.py").write_text(
        """\
from django.urls import include, path
from myproj.api.ninja_app import api
from myproj.api.router import router
from myproj.api.views import TaskViewSet

router.register("tasks", TaskViewSet, basename="task")

urlpatterns = [
    path("api/", api.urls),
    path("drf/", include(router.urls)),
]
""",
        encoding="utf-8",
    )

    (srv / "handlers.py").write_text(
        """\
from aiohttp import web


class ItemView(web.View):
    async def get(self):
        return web.Response(text="get")

    async def delete(self):
        return web.Response(text="del")


def register_sub_routes(sub_app: web.Application) -> None:
    sub_app.router.add_get("/health", sub_health)


async def sub_health(request):
    return web.Response(text="ok")
""",
        encoding="utf-8",
    )
    (srv / "main.py").write_text(
        """\
from aiohttp import web
from myproj.srv import handlers
from myproj.srv.handlers import ItemView

app = web.Application()
app.router.add_view("/item/{id}", ItemView)

sub = web.Application()
app.add_subapp("/sub", sub)
handlers.register_sub_routes(sub)
""",
        encoding="utf-8",
    )

    eps = _index_files(tmp_path, list(tmp_path.rglob("*.py")), unit_name="myproj")
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("POST", "/api/add") in http
    assert ("POST", "/add") not in http
    assert ("ANY", "/api/") not in http
    assert ("GET", "/drf/tasks/") in http
    assert ("GET", "/drf/tasks/{pk}/") in http
    assert ("GET", "/item/{id}") in http
    assert ("DELETE", "/item/{id}") in http
    assert ("ANY", "/item/{id}") not in http
    assert ("GET", "/sub/health") in http
    assert ("GET", "/health") not in http


def test_aiohttp_subapp_mount_survives_cross_unit_mount_cache(tmp_path: Path) -> None:
    """A sibling unit indexed first must not drop aiohttp ``add_subapp`` prefixes.

    The CLI indexes several units with one plugin instance (a forked worker handles
    more than one unit when units exceed the worker cap), sharing the repository-wide
    mount cache. aiohttp documents that routes on a sub-application registered with
    ``app.add_subapp("/sub", sub)`` are served under ``/sub``, so ``/health`` must be
    reported as ``/sub/health`` regardless of which unit populated the cache first.
    """
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "other" / "util.py").write_text("def noop():\n    return 1\n", encoding="utf-8")
    srv = tmp_path / "srv"
    srv.mkdir()
    (srv / "__init__.py").write_text("", encoding="utf-8")
    (srv / "helpers.py").write_text(
        """\
from aiohttp import web


async def health(request):
    return web.Response(text="ok")
""",
        encoding="utf-8",
    )
    (srv / "app.py").write_text(
        """\
from aiohttp import web
from srv.helpers import health

app = web.Application()
sub = web.Application()
sub.router.add_get("/health", health)
app.add_subapp("/sub", sub)
""",
        encoding="utf-8",
    )

    plugin = PythonPlugin()
    units = {
        name: IndexUnit(
            unit_id=f"python:{name}",
            name=name,
            language="python",
            root_dir=tmp_path,
            files=sorted((tmp_path / name).rglob("*.py")),
        )
        for name in ("other", "srv")
    }
    definitions = {name: plugin.extract_definitions(u) for name, u in units.items()}
    all_records = [rec for files, _syms in definitions.values() for rec in files]
    symbol_context = {"file_records": {plugin.name: all_records}}

    plugin.index_unit_tier2(
        units["other"], symbol_context=symbol_context, definitions=definitions["other"]
    )
    eps = plugin.index_unit_tier2(
        units["srv"], symbol_context=symbol_context, definitions=definitions["srv"]
    ).entrypoints
    http = {(e["method"], e["route_or_trigger"]) for e in eps if e["kind"] == "http"}

    assert ("GET", "/sub/health") in http
    assert ("GET", "/health") not in http
