# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Django urlpatterns (path/re_path/url/include) and BaseCommand extraction."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.python_plugin import PythonPlugin


def _index_django_files(tmp_path: Path, files: list[Path]) -> list[dict]:
    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=tmp_path,
        files=sorted(files),
    )
    res = plugin.index_unit_tier2(unit)
    return res.entrypoints


def test_django_path_converters_and_cbv(tmp_path: Path) -> None:
    """path() extracts routes with converter normalization, view functions, and CBV as_view()."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    views_py = app_dir / "views.py"
    views_py.write_text(
        """\
from django.contrib.auth.decorators import login_required


@login_required
def ping_detail(request, code):
    return None


def item_by_id(request, id, name):
    return None


class StatusView:
    @classmethod
    def as_view(cls):
        return cls()

    def get(self, request):
        return None
""",
        encoding="utf-8",
    )

    urls_py = app_dir / "urls.py"
    urls_py.write_text(
        """\
from django.urls import path
from app import views

urlpatterns = [
    path("ping/<uuid:code>/", views.ping_detail, name="ping-detail"),
    path("items/<int:id>/<slug:name>/", views.item_by_id),
]
urlpatterns += [
    path("status/", views.StatusView.as_view(), name="status"),
]
""",
        encoding="utf-8",
    )

    eps = _index_django_files(tmp_path, [app_dir / "__init__.py", views_py, urls_py])
    http_eps = [e for e in eps if e["kind"] == "http"]
    routes = {(e["route_or_trigger"], e["symbol_fqname"]) for e in http_eps}

    assert ("/ping/{code}/", "app.views.ping_detail") in routes
    assert ("/items/{id}/{name}/", "app.views.item_by_id") in routes
    assert ("/status/", "app.views.StatusView") in routes

    ping_ep = next(e for e in http_eps if e["route_or_trigger"] == "/ping/{code}/")
    assert "login_required" in ping_ep["auth_symbols_json"]


def test_django_re_path_and_legacy_url(tmp_path: Path) -> None:
    """re_path() and django.conf.urls.url() normalize regex groups (?P<name>...)."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    views_py = app_dir / "views.py"
    views_py.write_text(
        """\
def check_log(request, code, log_id):
    return None


def badge(request, badge_key):
    return None
""",
        encoding="utf-8",
    )

    urls_py = app_dir / "urls.py"
    urls_py.write_text(
        """\
from django.conf.urls import url
from django.urls import re_path
from app import views

urlpatterns = [
    re_path(r"^checks/(?P<code>[\\w-]+)/log/(?P<log_id>[0-9]+)/$", views.check_log),
    url(r"^badge/(?P<badge_key>(?:svg|json))/$", views.badge),
]
""",
        encoding="utf-8",
    )

    eps = _index_django_files(tmp_path, [app_dir / "__init__.py", views_py, urls_py])
    routes = {(e["route_or_trigger"], e["symbol_fqname"]) for e in eps if e["kind"] == "http"}

    assert ("/checks/{code}/log/{log_id}/", "app.views.check_log") in routes
    assert ("/badge/{badge_key}/", "app.views.badge") in routes


def test_django_nested_include_and_tuple_include(tmp_path: Path) -> None:
    """include('pkg.urls') and include((patterns, app_name)) compose prefixes across modules."""
    proj = tmp_path / "proj"
    api = proj / "api"
    accounts = proj / "accounts"
    for d in (proj, api, accounts):
        d.mkdir(parents=True)
        (d / "__init__.py").write_text("", encoding="utf-8")

    api_views = api / "views.py"
    api_views.write_text("def list_checks(request):\n    return None\n", encoding="utf-8")

    api_urls = api / "urls.py"
    api_urls.write_text(
        """\
from django.urls import path
from proj.api import views

urlpatterns = [
    path("checks/", views.list_checks),
]
""",
        encoding="utf-8",
    )

    acc_views = accounts / "views.py"
    acc_views.write_text("def profile(request):\n    return None\n", encoding="utf-8")

    acc_urls = accounts / "urls.py"
    acc_urls.write_text(
        """\
from django.urls import include, path
from proj.accounts import views

account_patterns = [
    path("profile/", views.profile),
]

urlpatterns = [
    path("v2/", include((account_patterns, "accounts"))),
]
""",
        encoding="utf-8",
    )

    root_urls = proj / "urls.py"
    root_urls.write_text(
        """\
from django.urls import include, path

urlpatterns = [
    path("api/v1/", include("proj.api.urls")),
    path("accounts/", include(("proj.accounts.urls", "accounts"))),
]
""",
        encoding="utf-8",
    )

    files = [
        proj / "__init__.py",
        api / "__init__.py",
        accounts / "__init__.py",
        api_views,
        api_urls,
        acc_views,
        acc_urls,
        root_urls,
    ]
    eps = _index_django_files(tmp_path, files)
    routes = {(e["route_or_trigger"], e["symbol_fqname"]) for e in eps if e["kind"] == "http"}

    assert ("/api/v1/checks/", "proj.api.views.list_checks") in routes
    assert ("/accounts/v2/profile/", "proj.accounts.views.profile") in routes


def test_django_include_cycle_guard(tmp_path: Path) -> None:
    """Cyclic include() between two urls.py files terminates cleanly."""
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")

    views_py = pkg / "views.py"
    views_py.write_text("def home(request):\n    return None\n", encoding="utf-8")

    a_urls = pkg / "urls_a.py"
    b_urls = pkg / "urls_b.py"
    a_urls.write_text(
        """\
from django.urls import include, path
from pkg import views

urlpatterns = [
    path("home/", views.home),
    path("b/", include("pkg.urls_b")),
]
""",
        encoding="utf-8",
    )
    b_urls.write_text(
        """\
from django.urls import include, path

urlpatterns = [
    path("a/", include("pkg.urls_a")),
]
""",
        encoding="utf-8",
    )

    eps = _index_django_files(tmp_path, [pkg / "__init__.py", views_py, a_urls, b_urls])
    routes = {(e["route_or_trigger"], e["symbol_fqname"]) for e in eps if e["kind"] == "http"}
    # Each include edge of the a -> b -> a cycle is traversed once before the guard stops.
    assert routes == {("/b/a/home/", "pkg.views.home")}


def _write_inline_include_project(tmp_path: Path) -> list[Path]:
    site = tmp_path / "site"
    site.mkdir()
    init = site / "__init__.py"
    init.write_text("", encoding="utf-8")
    views_py = site / "views.py"
    views_py.write_text(
        "def index(request):\n    return None\n\n\ndef detail(request, pk):\n    return None\n",
        encoding="utf-8",
    )
    child_urls = site / "child_urls.py"
    child_urls.write_text(
        """\
from django.urls import path
from site import views

urlpatterns = [
    path("detail/<int:pk>/", views.detail),
]
""",
        encoding="utf-8",
    )
    root_urls = site / "urls.py"
    root_urls.write_text(
        """\
from django.urls import include, path
from site import views

urlpatterns = [
    path("api/", include([
        path("index/", views.index),
        path("v1/", include("site.child_urls")),
    ])),
]
""",
        encoding="utf-8",
    )
    return [init, views_py, child_urls, root_urls]


_INLINE_EXPECTED = {
    ("/api/index/", "site.views.index"),
    ("/api/v1/detail/{pk}/", "site.views.detail"),
}


def test_django_inline_include_and_nested_string_include(tmp_path: Path) -> None:
    """include([...]) lists emit routes, and string includes nested inside them keep the prefix."""
    eps = _index_django_files(tmp_path, _write_inline_include_project(tmp_path))
    routes = {(e["route_or_trigger"], e["symbol_fqname"]) for e in eps if e["kind"] == "http"}
    assert routes == _INLINE_EXPECTED


def test_django_inline_include_survives_mount_cache_hit(tmp_path: Path) -> None:
    """A second index pass that reuses cached mounts still emits inline-include routes."""
    files = _write_inline_include_project(tmp_path)
    plugin = PythonPlugin()
    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=tmp_path,
        files=sorted(files),
    )
    plugin.index_unit_tier2(unit)
    eps = plugin.index_unit_tier2(unit).entrypoints
    routes = {(e["route_or_trigger"], e["symbol_fqname"]) for e in eps if e["kind"] == "http"}
    assert routes == _INLINE_EXPECTED


def test_django_decorator_factory_wrappers_and_cbv_mixins(tmp_path: Path) -> None:
    """wrapper(args)(view) factories resolve the view and record auth; CBV auth mixins count."""
    app = tmp_path / "shop"
    app.mkdir()
    init = app / "__init__.py"
    init.write_text("", encoding="utf-8")
    views_py = app / "views.py"
    views_py.write_text(
        """\
from django.contrib.auth.mixins import LoginRequiredMixin
from django.views import View


def orders(request):
    return None


def report(request):
    return None


class BaseSecureView(LoginRequiredMixin, View):
    pass


class AccountView(BaseSecureView):
    pass
""",
        encoding="utf-8",
    )
    urls = app / "urls.py"
    urls.write_text(
        """\
from django.contrib.auth.decorators import permission_required
from django.urls import path
from django.views.decorators.cache import cache_page
from shop import views

urlpatterns = [
    path("orders/", permission_required("shop.view_order")(views.orders)),
    path("report/", cache_page(60)(views.report)),
    path("account/", views.AccountView.as_view()),
]
""",
        encoding="utf-8",
    )
    eps = _index_django_files(tmp_path, [init, views_py, urls])
    got = {
        (e["route_or_trigger"], e["symbol_fqname"], e["auth_symbols_json"])
        for e in eps
        if e["kind"] == "http"
    }
    assert got == {
        ("/orders/", "shop.views.orders", '["permission_required"]'),
        ("/report/", "shop.views.report", "[]"),
        ("/account/", "shop.views.AccountView", '["LoginRequiredMixin"]'),
    }


def test_django_command_ignores_private_modules_and_helper_classes(tmp_path: Path) -> None:
    """Django only loads ``Command`` from non-underscore modules in management/commands."""
    cmd_dir = tmp_path / "ops" / "management" / "commands"
    cmd_dir.mkdir(parents=True)
    inits = []
    for d in (tmp_path / "ops", tmp_path / "ops" / "management", cmd_dir):
        f = d / "__init__.py"
        f.write_text("", encoding="utf-8")
        inits.append(f)
    base = cmd_dir / "_base.py"
    base.write_text(
        """\
from django.core.management.base import BaseCommand


class BaseOpsCommand(BaseCommand):
    def handle(self, *args, **options):
        return None
""",
        encoding="utf-8",
    )
    cleanup = cmd_dir / "cleanup.py"
    cleanup.write_text(
        """\
from django.core.management.base import BaseCommand


class Helper(BaseCommand):
    def handle(self, *args, **options):
        return None


class Command(BaseCommand):
    def handle(self, *args, **options):
        return None
""",
        encoding="utf-8",
    )
    eps = _index_django_files(tmp_path, [*inits, base, cleanup])
    cli = {(e["name"], e["symbol_fqname"]) for e in eps if e["kind"] == "cli"}
    assert cli == {("cleanup", "ops.management.commands.cleanup.Command.handle")}


def test_django_management_command_cli_entrypoint(tmp_path: Path) -> None:
    """BaseCommand subclasses in management/commands emit cli entrypoints."""
    cmd_dir = tmp_path / "hc" / "api" / "management" / "commands"
    cmd_dir.mkdir(parents=True)
    for d in (
        tmp_path / "hc",
        tmp_path / "hc" / "api",
        tmp_path / "hc" / "api" / "management",
        cmd_dir,
    ):
        (d / "__init__.py").write_text("", encoding="utf-8")

    sendalerts = cmd_dir / "sendalerts.py"
    sendalerts.write_text(
        """\
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Send alerts"

    def handle(self, *args, **options):
        return None
""",
        encoding="utf-8",
    )

    helper = cmd_dir / "not_a_command.py"
    helper.write_text(
        """\
class Helper:
    def handle(self):
        return None
""",
        encoding="utf-8",
    )

    outside = tmp_path / "hc" / "api" / "other.py"
    outside.write_text(
        """\
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    def handle(self, *args, **options):
        return None
""",
        encoding="utf-8",
    )

    files = [
        tmp_path / "hc" / "__init__.py",
        tmp_path / "hc" / "api" / "__init__.py",
        tmp_path / "hc" / "api" / "management" / "__init__.py",
        cmd_dir / "__init__.py",
        sendalerts,
        helper,
        outside,
    ]
    eps = _index_django_files(tmp_path, files)
    cli_eps = [e for e in eps if e["kind"] == "cli"]

    assert len(cli_eps) == 1
    assert cli_eps[0]["name"] == "sendalerts"
    assert cli_eps[0]["symbol_fqname"] == "hc.api.management.commands.sendalerts.Command.handle"
    assert cli_eps[0]["file_path"] == "hc/api/management/commands/sendalerts.py"


def test_non_django_urlpatterns_ignored(tmp_path: Path) -> None:
    """Files without django.urls or django.conf.urls imports do not emit Django routes."""
    app_dir = tmp_path / "plain"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    mod = app_dir / "urls.py"
    mod.write_text(
        """\
def path(route, view):
    return (route, view)


def handler():
    return None


urlpatterns = [
    path("hello/", handler),
]
""",
        encoding="utf-8",
    )

    eps = _index_django_files(tmp_path, [app_dir / "__init__.py", mod])
    assert [e for e in eps if e["kind"] == "http"] == []


def test_django_command_with_inherited_handle(tmp_path: Path) -> None:
    """``Command`` classes inheriting ``handle`` (LabelCommand, project bases) are commands."""
    cmd_dir = tmp_path / "ops" / "management" / "commands"
    cmd_dir.mkdir(parents=True)
    inits = []
    for d in (tmp_path / "ops", tmp_path / "ops" / "management", cmd_dir):
        f = d / "__init__.py"
        f.write_text("", encoding="utf-8")
        inits.append(f)
    base = cmd_dir / "_base.py"
    base.write_text(
        """\
from django.core.management.base import BaseCommand


class OpsCommand(BaseCommand):
    def handle(self, *args, **options):
        return None
""",
        encoding="utf-8",
    )
    purge = cmd_dir / "purge.py"
    purge.write_text(
        """\
from django.core.management.base import LabelCommand


class Command(LabelCommand):
    def handle_label(self, label, **options):
        return None
""",
        encoding="utf-8",
    )
    rotate = cmd_dir / "rotate.py"
    rotate.write_text(
        """\
from ops.management.commands._base import OpsCommand


class Command(OpsCommand):
    help = "Rotate keys"
""",
        encoding="utf-8",
    )
    eps = _index_django_files(tmp_path, [*inits, base, purge, rotate])
    cli = {(e["name"], e["symbol_fqname"]) for e in eps if e["kind"] == "cli"}
    assert cli == {
        ("purge", "ops.management.commands.purge.Command.handle_label"),
        ("rotate", "ops.management.commands.rotate.Command"),
    }


def test_django_cbv_method_decorator_auth(tmp_path: Path) -> None:
    """``method_decorator(login_required)`` on a CBV class or its ``dispatch`` records auth."""
    app = tmp_path / "desk"
    app.mkdir()
    init = app / "__init__.py"
    init.write_text("", encoding="utf-8")
    views_py = app / "views.py"
    views_py.write_text(
        """\
from django.contrib.auth.decorators import login_required, permission_required
from django.utils.decorators import method_decorator
from django.views import View


@method_decorator(login_required, name="dispatch")
class InboxView(View):
    pass


class TicketView(View):
    @method_decorator([permission_required("desk.view_ticket")])
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)


class PublicView(View):
    pass
""",
        encoding="utf-8",
    )
    urls = app / "urls.py"
    urls.write_text(
        """\
from django.urls import path
from desk import views

urlpatterns = [
    path("inbox/", views.InboxView.as_view()),
    path("ticket/", views.TicketView.as_view()),
    path("public/", views.PublicView.as_view()),
]
""",
        encoding="utf-8",
    )
    eps = _index_django_files(tmp_path, [init, views_py, urls])
    got = {(e["route_or_trigger"], e["auth_symbols_json"]) for e in eps if e["kind"] == "http"}
    assert got == {
        ("/inbox/", '["login_required"]'),
        ("/ticket/", '["permission_required"]'),
        ("/public/", "[]"),
    }


def test_django_class_method_decorator_scoped_to_named_method(tmp_path: Path) -> None:
    """A class ``method_decorator`` guarding only ``post`` does not mark the ANY route as authed."""
    app = tmp_path / "blog"
    app.mkdir()
    init = app / "__init__.py"
    init.write_text("", encoding="utf-8")
    views_py = app / "views.py"
    views_py.write_text(
        """\
from django.contrib.auth.decorators import login_required
from django.utils.decorators import method_decorator
from django.views import View


@method_decorator(login_required, name="post")
class CommentView(View):
    def get(self, request):
        return None

    def post(self, request):
        return None


@method_decorator(login_required, "dispatch")
class DraftView(View):
    pass
""",
        encoding="utf-8",
    )
    urls = app / "urls.py"
    urls.write_text(
        """\
from django.urls import path
from blog import views

urlpatterns = [
    path("comments/", views.CommentView.as_view()),
    path("drafts/", views.DraftView.as_view()),
]
""",
        encoding="utf-8",
    )
    eps = _index_django_files(tmp_path, [init, views_py, urls])
    got = {(e["route_or_trigger"], e["auth_symbols_json"]) for e in eps if e["kind"] == "http"}
    assert got == {("/comments/", "[]"), ("/drafts/", '["login_required"]')}


def test_django_command_via_management_reexport(tmp_path: Path) -> None:
    """``BaseCommand`` imported from ``django.core.management`` (name or module) is recognized."""
    cmd_dir = tmp_path / "jobs" / "management" / "commands"
    cmd_dir.mkdir(parents=True)
    inits = []
    for d in (tmp_path / "jobs", tmp_path / "jobs" / "management", cmd_dir):
        f = d / "__init__.py"
        f.write_text("", encoding="utf-8")
        inits.append(f)
    by_name = cmd_dir / "sync.py"
    by_name.write_text(
        """\
from django.core.management import BaseCommand


class Command(BaseCommand):
    def handle(self, *args, **options):
        return None
""",
        encoding="utf-8",
    )
    by_module = cmd_dir / "purge.py"
    by_module.write_text(
        """\
from django.core import management


class Command(management.BaseCommand):
    def handle(self, *args, **options):
        return None
""",
        encoding="utf-8",
    )
    eps = _index_django_files(tmp_path, [*inits, by_name, by_module])
    cli = {(e["name"], e["symbol_fqname"]) for e in eps if e["kind"] == "cli"}
    assert cli == {
        ("sync", "jobs.management.commands.sync.Command.handle"),
        ("purge", "jobs.management.commands.purge.Command.handle"),
    }


def test_django_unlisted_and_deep_wrappers_keep_route(tmp_path: Path) -> None:
    """Unknown wrappers and four nested wrappers around ``.as_view()`` still resolve the view."""
    app = tmp_path / "portal"
    app.mkdir()
    init = app / "__init__.py"
    init.write_text("", encoding="utf-8")
    views_py = app / "views.py"
    views_py.write_text(
        """\
from django.views import View


def foo(request):
    return None


class PanelView(View):
    pass
""",
        encoding="utf-8",
    )
    urls = app / "urls.py"
    urls.write_text(
        """\
from django.contrib.auth.decorators import login_required
from django.urls import path
from django.views.decorators.cache import cache_page
from django.views.decorators.clickjacking import xframe_options_exempt
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.gzip import gzip_page
from portal import views

urlpatterns = [
    path("foo/", csrf_protect(views.foo)),
    path(
        "panel/",
        gzip_page(xframe_options_exempt(login_required(cache_page(30)(views.PanelView.as_view())))),
    ),
]
""",
        encoding="utf-8",
    )
    eps = _index_django_files(tmp_path, [init, views_py, urls])
    got = {
        (e["route_or_trigger"], e["symbol_fqname"], e["auth_symbols_json"])
        for e in eps
        if e["kind"] == "http"
    }
    assert got == {
        ("/foo/", "portal.views.foo", "[]"),
        ("/panel/", "portal.views.PanelView", '["login_required"]'),
    }


def test_django_six_wrappers_around_as_view(tmp_path: Path) -> None:
    """Six wrappers around ``X.as_view()`` resolve; ``.as_view()`` is not a wrapper level."""
    app = tmp_path / "hub"
    app.mkdir()
    init = app / "__init__.py"
    init.write_text("", encoding="utf-8")
    views_py = app / "views.py"
    views_py.write_text(
        "from django.views import View\n\n\nclass BoardView(View):\n    pass\n",
        encoding="utf-8",
    )
    urls = app / "urls.py"
    urls.write_text(
        """\
from django.contrib.auth.decorators import login_required
from django.urls import path
from django.views.decorators.cache import cache_page, never_cache
from django.views.decorators.clickjacking import xframe_options_exempt
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.gzip import gzip_page
from hub import views

urlpatterns = [
    path(
        "board/",
        gzip_page(
            xframe_options_exempt(
                csrf_protect(
                    never_cache(login_required(cache_page(30)(views.BoardView.as_view())))
                )
            )
        ),
    ),
]
""",
        encoding="utf-8",
    )
    eps = _index_django_files(tmp_path, [init, views_py, urls])
    got = {
        (e["route_or_trigger"], e["symbol_fqname"], e["auth_symbols_json"])
        for e in eps
        if e["kind"] == "http"
    }
    assert got == {("/board/", "hub.views.BoardView", '["login_required"]')}
