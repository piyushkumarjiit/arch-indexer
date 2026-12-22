# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for W4-9 Django function-based view HTTP method extraction."""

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
    return [e for e in res.entrypoints if e["kind"] == "http"]


def test_django_fbv_request_method_branches_emit_per_method_routes(tmp_path: Path) -> None:
    """Django FBVs branching on request.method emit distinct per-method HTTP entrypoints."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    views_py = app_dir / "views.py"
    views_py.write_text(
        """\
from django.http import HttpResponse, HttpResponseNotAllowed
from django.shortcuts import render


def login_view(request):
    if request.method == "POST":
        return HttpResponse("ok")
    return render(request, "login.html")


def item_view(request, item_id):
    if request.method == "POST":
        return HttpResponse("updated")
    if request.method == "DELETE":
        return HttpResponse("deleted")
    return HttpResponse("item")


def post_only_checked(request):
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])
    return HttpResponse("created")
""",
        encoding="utf-8",
    )

    urls_py = app_dir / "urls.py"
    urls_py.write_text(
        """\
from django.urls import path
from app import views

urlpatterns = [
    path("login/", views.login_view),
    path("items/<int:item_id>/", views.item_view),
    path("submit/", views.post_only_checked),
]
""",
        encoding="utf-8",
    )

    eps = _index_django_files(tmp_path, [app_dir / "__init__.py", views_py, urls_py])
    by_route: dict[str, set[str]] = {}
    for e in eps:
        by_route.setdefault(e["route_or_trigger"], set()).add(e["method"])

    assert by_route["/login/"] == {"GET", "POST"}
    assert by_route["/items/{item_id}/"] == {"GET", "POST", "DELETE"}
    assert by_route["/submit/"] == {"POST"}


def test_django_fbv_require_http_decorators(tmp_path: Path) -> None:
    """Django @require_POST, @require_GET, and @require_http_methods emit exact methods."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    views_py = app_dir / "views.py"
    views_py.write_text(
        """\
from django.views.decorators.http import require_GET, require_POST, require_http_methods


@require_POST
def create_item(request):
    return None


@require_GET
def list_items(request):
    return None


@require_http_methods(["PUT", "PATCH"])
def modify_item(request):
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
    path("items/create/", views.create_item),
    path("items/", views.list_items),
    path("items/modify/", views.modify_item),
]
""",
        encoding="utf-8",
    )

    eps = _index_django_files(tmp_path, [app_dir / "__init__.py", views_py, urls_py])
    by_route: dict[str, set[str]] = {}
    for e in eps:
        by_route.setdefault(e["route_or_trigger"], set()).add(e["method"])

    assert by_route["/items/create/"] == {"POST"}
    assert by_route["/items/"] == {"GET"}
    assert by_route["/items/modify/"] == {"PUT", "PATCH"}


def test_django_fbv_plain_and_non_http_method_negative(tmp_path: Path) -> None:
    """Plain FBVs without method guards stay ANY, and non-HTTP literals are ignored."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    views_py = app_dir / "views.py"
    views_py.write_text(
        """\
def plain_view(request):
    def helper(other):
        if other.method == "POST":
            return True
        return False

    if request.method == "FOO":
        return None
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
    path("plain/", views.plain_view),
]
""",
        encoding="utf-8",
    )

    eps = _index_django_files(tmp_path, [app_dir / "__init__.py", views_py, urls_py])
    assert [(e["route_or_trigger"], e["method"]) for e in eps] == [("/plain/", "ANY")]


def test_django_fbv_urlconf_require_wrappers(tmp_path: Path) -> None:
    """URLconf require_* wrappers override body heuristics and ANY fallback."""
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "__init__.py").write_text("", encoding="utf-8")

    views_py = app_dir / "views.py"
    views_py.write_text(
        """\
from django.http import HttpResponse


def plain_handler(request):
    return HttpResponse("ok")


def branched_handler(request):
    if request.method == "POST":
        return HttpResponse("posted")
    return HttpResponse("fallback")
""",
        encoding="utf-8",
    )

    urls_py = app_dir / "urls.py"
    urls_py.write_text(
        """\
from django.contrib.auth.decorators import login_required
from django.urls import path
from django.views.decorators.http import (
    require_GET,
    require_POST,
    require_http_methods,
    require_safe,
)
from app import views

urlpatterns = [
    path("wrapped-post/", require_POST(views.plain_handler)),
    path("wrapped-get/", require_GET(views.plain_handler)),
    path("wrapped-safe/", require_safe(views.plain_handler)),
    path("wrapped-multi/", require_http_methods(["POST", "PUT"])(views.plain_handler)),
    path("wrapped-auth-post/", login_required(require_POST(views.branched_handler))),
]
""",
        encoding="utf-8",
    )

    eps = _index_django_files(tmp_path, [app_dir / "__init__.py", views_py, urls_py])
    by_route: dict[str, set[str]] = {}
    for e in eps:
        by_route.setdefault(e["route_or_trigger"], set()).add(e["method"])

    assert by_route["/wrapped-post/"] == {"POST"}
    assert by_route["/wrapped-get/"] == {"GET"}
    assert by_route["/wrapped-safe/"] == {"GET", "HEAD"}
    assert by_route["/wrapped-multi/"] == {"POST", "PUT"}
    assert by_route["/wrapped-auth-post/"] == {"POST"}
