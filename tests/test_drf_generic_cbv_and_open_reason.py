"""Tests for DRF generic CBV verbs, MRO http_method_names, and drf_permission_open."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.proof import login_proof
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def _write_repo(repo: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(content, encoding="utf-8")


def _index_http_rows(repo: Path, cache: Path) -> list[dict]:
    run_index(repo, offline=True, tier2_only=True, cache_dir=cache)
    with IndexStore(RepoCachePaths.from_repo(repo, cache_dir_override=cache).index_db) as store:
        store.conn.row_factory = sqlite3.Row
        rows = store.conn.execute(
            "SELECT * FROM entrypoints WHERE kind = 'http' ORDER BY route_or_trigger, method"
        ).fetchall()
    return [dict(r) for r in rows]


_SETTINGS = """\
INSTALLED_APPS = ["rest_framework"]
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
"""


def test_drf_nine_generic_cbvs_emit_exact_methods_with_zero_any(tmp_path: Path) -> None:
    files = {
        "pyproject.toml": '[project]\nname = "shop"\nversion = "0.1.0"\n'
        'dependencies = ["django", "djangorestframework"]\n',
        "shop/__init__.py": "",
        "shop/settings.py": _SETTINGS,
        "shop/views.py": """\
from rest_framework import generics

class ItemList(generics.ListAPIView): pass
class ItemCreate(generics.CreateAPIView): pass
class ItemRetrieve(generics.RetrieveAPIView): pass
class ItemUpdate(generics.UpdateAPIView): pass
class ItemDestroy(generics.DestroyAPIView): pass
class ItemListCreate(generics.ListCreateAPIView): pass
class ItemRetrieveUpdate(generics.RetrieveUpdateAPIView): pass
class ItemRetrieveDestroy(generics.RetrieveDestroyAPIView): pass
class ItemRetrieveUpdateDestroy(generics.RetrieveUpdateDestroyAPIView): pass
""",
        "shop/urls.py": """\
from django.urls import path
from shop import views

urlpatterns = [
    path("list/", views.ItemList.as_view()),
    path("create/", views.ItemCreate.as_view()),
    path("retrieve/", views.ItemRetrieve.as_view()),
    path("update/", views.ItemUpdate.as_view()),
    path("destroy/", views.ItemDestroy.as_view()),
    path("list-create/", views.ItemListCreate.as_view()),
    path("retrieve-update/", views.ItemRetrieveUpdate.as_view()),
    path("retrieve-destroy/", views.ItemRetrieveDestroy.as_view()),
    path("retrieve-update-destroy/", views.ItemRetrieveUpdateDestroy.as_view()),
]
""",
    }
    _write_repo(tmp_path / "repo", files)
    rows = _index_http_rows(tmp_path / "repo", tmp_path / "cache")

    by_route: dict[str, set[str]] = {}
    for row in rows:
        by_route.setdefault(row["route_or_trigger"], set()).add(row["method"])

    assert all(row["method"] != "ANY" for row in rows)
    assert by_route == {
        "/list/": {"GET"},
        "/create/": {"POST"},
        "/retrieve/": {"GET"},
        "/update/": {"PUT", "PATCH"},
        "/destroy/": {"DELETE"},
        "/list-create/": {"GET", "POST"},
        "/retrieve-update/": {"GET", "PUT", "PATCH"},
        "/retrieve-destroy/": {"GET", "DELETE"},
        "/retrieve-update-destroy/": {"GET", "PUT", "PATCH", "DELETE"},
    }


def test_http_method_names_mro_precedence_and_dynamic_fallback(tmp_path: Path) -> None:
    files = {
        "pyproject.toml": '[project]\nname = "shop"\nversion = "0.1.0"\n'
        'dependencies = ["django", "djangorestframework"]\n',
        "shop/__init__.py": "",
        "shop/settings.py": _SETTINGS,
        "shop/views.py": """\
from rest_framework import generics
from rest_framework.views import APIView

class BasePatchable(generics.RetrieveUpdateDestroyAPIView):
    http_method_names = ["get", "put", "patch"]

class SubOnlyGetPatch(BasePatchable):
    http_method_names = ["get", "patch"]

class LeftMixin:
    http_method_names = ["get", "delete"]

class RightMixin:
    http_method_names = ["get", "put"]

class MultiInheritView(LeftMixin, RightMixin, generics.RetrieveUpdateDestroyAPIView):
    pass

class DynamicMethodNamesView(generics.RetrieveUpdateDestroyAPIView):
    http_method_names = [*APIView.http_method_names]
""",
        "shop/urls.py": """\
from django.urls import path
from shop import views

urlpatterns = [
    path("sub/", views.SubOnlyGetPatch.as_view()),
    path("multi/", views.MultiInheritView.as_view()),
    path("dynamic/", views.DynamicMethodNamesView.as_view()),
]
""",
    }
    _write_repo(tmp_path / "repo", files)
    rows = _index_http_rows(tmp_path / "repo", tmp_path / "cache")

    by_route: dict[str, set[str]] = {}
    for row in rows:
        by_route.setdefault(row["route_or_trigger"], set()).add(row["method"])

    assert by_route["/sub/"] == {"GET", "PATCH"}
    assert by_route["/multi/"] == {"GET", "DELETE"}
    assert by_route["/dynamic/"] == {"GET", "PUT", "PATCH", "DELETE"}


def test_retrieve_destroy_get_permissions_branches_per_method(tmp_path: Path) -> None:
    files = {
        "pyproject.toml": '[project]\nname = "shop"\nversion = "0.1.0"\n'
        'dependencies = ["django", "djangorestframework"]\n',
        "shop/__init__.py": "",
        "shop/settings.py": _SETTINGS,
        "shop/views.py": """\
from rest_framework import generics
from rest_framework.permissions import AllowAny, IsAuthenticated

class ItemView(generics.RetrieveDestroyAPIView):
    def get_permissions(self):
        if self.request.method == "GET":
            return [AllowAny()]
        return [IsAuthenticated()]
""",
        "shop/urls.py": """\
from django.urls import path
from shop import views

urlpatterns = [
    path("items/", views.ItemView.as_view()),
]
""",
    }
    _write_repo(tmp_path / "repo", files)
    rows = _index_http_rows(tmp_path / "repo", tmp_path / "cache")
    by_method = {row["method"]: row for row in rows if row["route_or_trigger"] == "/items/"}

    assert set(by_method) == {"GET", "DELETE"}
    assert by_method["GET"]["auth_status"] == "not_determined"
    assert by_method["GET"]["auth_status_reason"] == "drf_permission_open"
    assert by_method["DELETE"]["auth_status"] == "protected"
    assert json.loads(by_method["DELETE"]["auth_symbols_json"]) == ["IsAuthenticated"]


def test_allow_any_emits_drf_permission_open_even_when_handler_raises(tmp_path: Path) -> None:
    files = {
        "pyproject.toml": '[project]\nname = "shop"\nversion = "0.1.0"\n'
        'dependencies = ["django", "djangorestframework"]\n',
        "shop/__init__.py": "",
        "shop/settings.py": _SETTINGS,
        "shop/views.py": """\
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView

class OpenView(APIView):
    permission_classes = [AllowAny]
    def get(self, request):
        return {}

class OpenHandlerDeniedView(APIView):
    permission_classes = [AllowAny]
    def delete(self, request):
        raise PermissionDenied("not allowed")
""",
        "shop/urls.py": """\
from django.urls import path
from shop import views

urlpatterns = [
    path("open/", views.OpenView.as_view()),
    path("open-denied/", views.OpenHandlerDeniedView.as_view()),
]
""",
    }
    _write_repo(tmp_path / "repo", files)
    rows = _index_http_rows(tmp_path / "repo", tmp_path / "cache")
    by_route = {row["route_or_trigger"]: row for row in rows}

    for route in ("/open/", "/open-denied/"):
        row = by_route[route]
        assert row["auth_status"] == "not_determined"
        assert row["auth_status_reason"] == "drf_permission_open"
        assert login_proof(row, lang="python") == "unknown:drf_permission_open"


def test_plain_django_view_and_replaced_drf_view_stay_none(tmp_path: Path) -> None:
    files = {
        "pyproject.toml": '[project]\nname = "shop"\nversion = "0.1.0"\n'
        'dependencies = ["django", "djangorestframework"]\n',
        "shop/__init__.py": "",
        "shop/settings.py": _SETTINGS,
        "shop/views.py": """\
from django.views import View
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView

class PlainView(View):
    def get(self, request):
        return None

class ReplacedOpenView(APIView):
    permission_classes = [AllowAny]
    def get(self, request):
        return {}

ReplacedOpenView = PlainView
""",
        "shop/urls.py": """\
from django.urls import path
from shop import views

urlpatterns = [
    path("plain/", views.PlainView.as_view()),
    path("replaced/", views.ReplacedOpenView.as_view()),
]
""",
    }
    _write_repo(tmp_path / "repo", files)
    rows = _index_http_rows(tmp_path / "repo", tmp_path / "cache")
    by_route = {row["route_or_trigger"]: row for row in rows}

    for route in ("/plain/", "/replaced/"):
        row = by_route[route]
        assert row["auth_status"] is None
        assert row["auth_status_reason"] is None


def test_dynamic_http_method_names_override_clears_base_and_prior_literal(
    tmp_path: Path,
) -> None:
    files = {
        "pyproject.toml": '[project]\nname = "shop"\nversion = "0.1.0"\n'
        'dependencies = ["django", "djangorestframework"]\n',
        "shop/__init__.py": "",
        "shop/settings.py": _SETTINGS,
        "shop/views.py": """\
from rest_framework import generics
from rest_framework.views import APIView

class BaseGetOnly(generics.RetrieveUpdateDestroyAPIView):
    http_method_names = ["get"]

class SubDynamicOverride(BaseGetOnly):
    http_method_names = [*BaseGetOnly.http_method_names, "delete"]

class ReassignedDynamic(generics.RetrieveUpdateDestroyAPIView):
    http_method_names = ["get"]
    http_method_names = [*APIView.http_method_names]
""",
        "shop/urls.py": """\
from django.urls import path
from shop import views

urlpatterns = [
    path("sub-dynamic/", views.SubDynamicOverride.as_view()),
    path("reassigned-dynamic/", views.ReassignedDynamic.as_view()),
]
""",
    }
    _write_repo(tmp_path / "repo", files)
    rows = _index_http_rows(tmp_path / "repo", tmp_path / "cache")

    by_route: dict[str, set[str]] = {}
    for row in rows:
        by_route.setdefault(row["route_or_trigger"], set()).add(row["method"])

    assert by_route["/sub-dynamic/"] == {"GET", "PUT", "PATCH", "DELETE"}
    assert by_route["/reassigned-dynamic/"] == {"GET", "PUT", "PATCH", "DELETE"}

