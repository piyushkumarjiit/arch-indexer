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
from django.urls import path
from proj.accounts import views

account_patterns = [
    path("profile/", views.profile),
]

urlpatterns = [
    path("v2/", path),
]
""",
        encoding="utf-8",
    )
    # Overwrite acc_urls cleanly with include((account_patterns, "accounts"))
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
    assert any(sym == "pkg.views.home" for _, sym in routes)


def test_django_management_command_cli_entrypoint(tmp_path: Path) -> None:
    """BaseCommand subclasses with handle() in management/commands emit cli entrypoints."""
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
