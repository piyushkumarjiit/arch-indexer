"""Step 3b DRF tests: Item 5 (passthrough exception handler) and Item 7 (get_permissions)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_drf_login import _index, _write


def _statuses(root: Path) -> dict[tuple[str, str], str]:
    return {
        k: v[0]
        for k, v in _index(root, root.parent / f"{root.name}_cache").items()
        if k[0].startswith("/api/")
    }


def _make_app(
    tmp_path: Path, settings_py: str, views_py: str, extra: dict[str, str] | None = None
) -> Path:
    files = {
        "proj/__init__.py": "",
        "proj/settings.py": settings_py,
        "proj/views.py": views_py,
        "proj/urls.py": (
            "from django.urls import path\n"
            "from proj.views import ItemView\n"
            "urlpatterns = [path('api/items/', ItemView.as_view())]\n"
        ),
    }
    if extra:
        files.update(extra)
    _write(tmp_path, files)
    return tmp_path


# -- Item 5: Passthrough exception handler --------------------------------------------------------


def test_item5_passthrough_handler_with_safe_mapper_accepted(tmp_path: Path) -> None:
    settings = (
        "REST_FRAMEWORK = {\n"
        "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],\n"
        "    'EXCEPTION_HANDLER': 'proj.exceptions.api_exception_handler',\n"
        "}\n"
    )
    views = (
        "from rest_framework.views import APIView\n"
        "from rest_framework.response import Response\n"
        "class ItemView(APIView):\n"
        "    def get(self, request):\n"
        "        return Response('ok')\n"
    )
    exceptions = """
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.db import DatabaseError, IntegrityError
from django.http import Http404
from rest_framework import exceptions
from rest_framework.views import exception_handler

class ServiceError(Exception):
    pass

def to_api_exception(exc):
    if isinstance(exc, ServiceError):
        return exceptions.ValidationError(str(exc))
    if isinstance(exc, Http404):
        return exceptions.NotFound()
    if isinstance(exc, IntegrityError):
        return exceptions.ValidationError("conflict")
    if isinstance(exc, DatabaseError):
        return exceptions.APIException("db")
    if isinstance(exc, DjangoPermissionDenied):
        return exceptions.PermissionDenied(str(exc) or None)
    return exc

def api_exception_handler(exc: Exception, context: dict):
    exc = to_api_exception(exc)
    response = exception_handler(exc, context)
    if response is None:
        return None
    if response is not None:
        response.data["status_code"] = 400
    return response
"""
    root = _make_app(tmp_path, settings, views, {"proj/exceptions.py": exceptions})
    got = _statuses(root)
    assert got[("/api/items/", "GET")] == "protected"


def test_item5_direct_return_passthrough_accepted(tmp_path: Path) -> None:
    settings = (
        "REST_FRAMEWORK = {\n"
        "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],\n"
        "    'EXCEPTION_HANDLER': 'proj.exceptions.api_exception_handler',\n"
        "}\n"
    )
    views = (
        "from rest_framework.views import APIView\n"
        "from rest_framework.response import Response\n"
        "class ItemView(APIView):\n"
        "    def get(self, request):\n"
        "        return Response('ok')\n"
    )
    exceptions = """
from django.http import Http404
from rest_framework import exceptions
from rest_framework.views import exception_handler

def to_api_exception(exc):
    if isinstance(exc, Http404):
        return exceptions.NotFound()
    return exc

def api_exception_handler(exc, context):
    exc = to_api_exception(exc)
    return exception_handler(exc, context)
"""
    root = _make_app(tmp_path, settings, views, {"proj/exceptions.py": exceptions})
    assert _statuses(root)[("/api/items/", "GET")] == "protected"


@pytest.mark.parametrize(
    "exceptions_py",
    [
        pytest.param(
            """
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from rest_framework.views import exception_handler

class Ok:
    def __init__(self, code):
        self.status_code = code

def to_api_exception(exc):
    if isinstance(exc, DjangoPermissionDenied):
        return Ok(200)
    return exc

def api_exception_handler(exc, context):
    exc = to_api_exception(exc)
    return exception_handler(exc, context)
""",
            id="django-permission-denied-returns-ok200",
        ),
        pytest.param(
            """
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from rest_framework import exceptions
from rest_framework.views import exception_handler

def to_api_exception(exc):
    if isinstance(exc, DjangoPermissionDenied):
        return exceptions.ErrorDetail("nope")
    return exc

def api_exception_handler(exc, context):
    exc = to_api_exception(exc)
    return exception_handler(exc, context)
""",
            id="django-permission-denied-returns-errordetail",
        ),
        pytest.param(
            """
from rest_framework.views import exception_handler

def api_exception_handler(exc, context):
    response = exception_handler(exc, context)
    if response is not None:
        response.status_code = 200
    return response
""",
            id="status-code-200",
        ),
        pytest.param(
            """
from rest_framework.views import exception_handler

def helper(resp):
    return resp

def api_exception_handler(exc, context):
    response = exception_handler(exc, context)
    helper(response)
    return response
""",
            id="helper-passed-response",
        ),
        pytest.param(
            """
from rest_framework.views import exception_handler

class Exception:
    pass

class ServiceError(Exception):
    pass

def to_api_exception(exc):
    if isinstance(exc, ServiceError):
        return exc
    return exc

def api_exception_handler(exc, context):
    exc = to_api_exception(exc)
    return exception_handler(exc, context)
""",
            id="shadowed-exception",
        ),
        pytest.param(
            """
from abc import ABCMeta
from rest_framework.views import exception_handler

class ServiceError(Exception, metaclass=ABCMeta):
    pass

def to_api_exception(exc):
    if isinstance(exc, ServiceError):
        return exc
    return exc

def api_exception_handler(exc, context):
    exc = to_api_exception(exc)
    return exception_handler(exc, context)
""",
            id="metaclass-abcmeta",
        ),
        pytest.param(
            """
from django.http import Http404
from rest_framework import exceptions
from rest_framework.views import exception_handler

def to_api_exception(exc):
    if isinstance(exc, Http404):
        return exceptions.NotFound()
    else:
        return exc
    return exc

def api_exception_handler(exc, context):
    exc = to_api_exception(exc)
    return exception_handler(exc, context)
""",
            id="else-in-mapper",
        ),
        pytest.param(
            """
from rest_framework.response import Response
from rest_framework.views import exception_handler

def api_exception_handler(exc, context):
    response = exception_handler(exc, context)
    if response is None:
        return Response(200)
    return response
""",
            id="returning-response-200",
        ),
        pytest.param(
            """
from rest_framework.views import exception_handler

def api_exception_handler(exc, context):
    response = exception_handler(exc, context)
    if response is not None:
        context["extra"] = 1
    return response
""",
            id="mutating-context",
        ),
        pytest.param(
            """
from rest_framework.views import exception_handler

async def api_exception_handler(exc, context):
    return exception_handler(exc, context)
""",
            id="async-handler",
        ),
    ],
)
def test_item5_passthrough_handler_rejected(tmp_path: Path, exceptions_py: str) -> None:
    settings = (
        "REST_FRAMEWORK = {\n"
        "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],\n"
        "    'EXCEPTION_HANDLER': 'proj.exceptions.api_exception_handler',\n"
        "}\n"
    )
    views = (
        "from rest_framework.views import APIView\n"
        "from rest_framework.response import Response\n"
        "class ItemView(APIView):\n"
        "    def get(self, request):\n"
        "        return Response('ok')\n"
    )
    root = _make_app(tmp_path, settings, views, {"proj/exceptions.py": exceptions_py})
    assert _statuses(root)[("/api/items/", "GET")] == "not_determined"


# -- Item 7: get_permissions() method/action reader -----------------------------------------------


def test_item7_get_permissions_by_method_two_literal_lists(tmp_path: Path) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    views = """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

class ItemView(APIView):
    def get_permissions(self):
        if self.request.method == "GET":
            return [AllowAny()]
        return [IsAuthenticated()]

    def get(self, request):
        return Response("ok")

    def post(self, request):
        return Response("ok")
"""
    root = _make_app(tmp_path, settings, views)
    got = _statuses(root)
    assert got[("/api/items/", "GET")] == "not_determined"
    assert got[("/api/items/", "POST")] == "protected"


def test_item7_get_permissions_by_action_and_class_sets(tmp_path: Path) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    views = """
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import ViewSet

class PlaceViewSet(ViewSet):
    permission_classes = [IsAuthenticated]
    OWN_PLACES_ACTIONS = {"mine", "owned"}
    COPY_ACTIONS = ("copy",)

    def get_permissions(self):
        if self.action == "list":
            return [AllowAny()]
        if self.action in self.OWN_PLACES_ACTIONS or self.action in self.COPY_ACTIONS:
            return [IsAuthenticated()]
        return super().get_permissions()

    def list(self, request):
        return Response("list")

    def create(self, request):
        return Response("create")

    @action(detail=False, methods=["get"])
    def mine(self, request):
        return Response("mine")

    @action(detail=False, methods=["post"])
    def copy(self, request):
        return Response("copy")
"""
    urls = (
        "from rest_framework.routers import DefaultRouter\n"
        "from proj.views import PlaceViewSet\n"
        "router = DefaultRouter()\n"
        "router.register('places', PlaceViewSet, basename='places')\n"
        "urlpatterns = router.urls\n"
    )
    files = {
        "proj/__init__.py": "",
        "proj/settings.py": settings,
        "proj/views.py": views,
        "proj/urls.py": (
            "from django.urls import include, path\n"
            "urlpatterns = [path('api/', include('proj.router_urls'))]\n"
        ),
        "proj/router_urls.py": urls,
    }
    _write(tmp_path, files)
    got = _statuses(tmp_path)
    assert got[("/api/places/", "GET")] == "not_determined"
    assert got[("/api/places/", "POST")] == "protected"
    assert got[("/api/places/mine/", "GET")] == "protected"
    assert got[("/api/places/copy/", "POST")] == "protected"


@pytest.mark.parametrize(
    "views_py",
    [
        pytest.param(
            """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

class ItemView(APIView):
    def get_permissions(self):
        if self.action == "list":
            return [AllowAny()]
        return [IsAuthenticated()]

    def get(self, request):
        return Response("ok")
""",
            id="action-is-none-on-apiview",
        ),
        pytest.param(
            """
from rest_framework.permissions import IsAuthenticated, IsAdminUser
from rest_framework.response import Response
from rest_framework.views import APIView

class ItemView(APIView):
    def get_permissions(self):
        return [(IsAuthenticated & IsAdminUser)()]

    def get(self, request):
        return Response("ok")
""",
            id="combined-perm-call-rejected",
        ),
        pytest.param(
            """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

class ItemView(APIView):
    permission_classes = [IsAuthenticated]

    def get_permissions(self):
        if self.request.method == "GET":
            return [AllowAny()]
        return super().get_permissions()

    def get(self, request):
        return Response("ok")

    def post(self, request):
        return Response("ok")
""",
            id="bymethod-super-fallback-rejected",
        ),
        pytest.param(
            """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

class ItemView(APIView):
    permission_classes = [IsAuthenticated]

    def get_permissions(self):
        if self.request.method == "GET":
            return [AllowAny()]
        else:
            return super().get_permissions()

    def get(self, request):
        return Response("ok")

    def post(self, request):
        return Response("ok")
""",
            id="bymethod-else-super-fallback-rejected",
        ),
    ],
)
def test_item7_get_permissions_rejected(tmp_path: Path, views_py: str) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    root = _make_app(tmp_path, settings, views_py)
    got = _statuses(root)
    assert all(status == "not_determined" for status in got.values())


def test_item7_unknown_method_any_returns_not_determined() -> None:
    from arch_indexer.core.auth_resolver import ResolvedTarget
    from arch_indexer.core.drf_permissions import DrfReader

    views = """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

class ItemView(APIView):
    def get_permissions(self):
        if self.request.method == "GET":
            return [AllowAny()]
        return [IsAuthenticated()]

    def get(self, request):
        return Response("ok")
"""
    lib_map = {
        "APIView": "rest_framework.views.APIView",
        "AllowAny": "rest_framework.permissions.AllowAny",
        "IsAuthenticated": "rest_framework.permissions.IsAuthenticated",
    }

    def resolve_name(name: str, fp: str) -> ResolvedTarget | None:
        return (
            ResolvedTarget(kind="library", library_name=lib_map[name]) if name in lib_map else None
        )

    drf = DrfReader(resolve_name, lambda s: ("", s), [])
    drf.texts["proj.settings"] = b"REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    drf.settings = ["proj.settings"]
    drf._decl("proj.settings", "", drf.texts["proj.settings"])
    drf.texts["proj.views"] = views.encode()
    drf.learn()
    target = ResolvedTarget(kind="class", file_path="proj.views", symbol="ItemView")
    syms, reason = drf.login(target, "ANY", None, ("", ()))
    assert syms == []
    assert reason is not None


def test_item7_get_permissions_attr_override_via_as_view_rejected(tmp_path: Path) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    views = """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import ViewSet

class PlaceViewSet(ViewSet):
    OPEN_ACTIONS = {"list"}

    def get_permissions(self):
        if self.action in self.OPEN_ACTIONS:
            return [AllowAny()]
        return [IsAuthenticated()]

    def create(self, request):
        return Response("created")
"""
    files = {
        "proj/__init__.py": "",
        "proj/settings.py": settings,
        "proj/views.py": views,
        "proj/urls.py": (
            "from django.urls import path\n"
            "from proj.views import PlaceViewSet\n"
            "urlpatterns = [path('api/places/', "
            "PlaceViewSet.as_view({'post': 'create'}, OPEN_ACTIONS={'create'}))]\n"
        ),
    }
    _write(tmp_path, files)
    assert _statuses(tmp_path)[("/api/places/", "POST")] == "not_determined"


@pytest.mark.parametrize(
    ("as_view_args", "post_status"),
    [
        pytest.param("", "protected", id="class-attr-honoured"),
        pytest.param("PUBLIC_METHODS=('GET', 'POST')", "not_determined", id="as-view-override"),
    ],
)
def test_item7_get_permissions_method_set_overridden_via_as_view(
    tmp_path: Path, as_view_args: str, post_status: str
) -> None:
    # DRF's ``as_view(**initkwargs)`` sets each keyword on the view instance, so
    # ``PUBLIC_METHODS`` passed there replaces the class tuple the reader read. The
    # no-kwarg case proves the route is otherwise readable, so the override case
    # fails if the reader ignores ``as_view()`` keyword overrides.
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    views = """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

class ItemView(APIView):
    PUBLIC_METHODS = ("GET",)

    def get_permissions(self):
        if self.request.method in self.PUBLIC_METHODS:
            return [AllowAny()]
        return [IsAuthenticated()]

    def get(self, request):
        return Response("ok")

    def post(self, request):
        return Response("ok")
"""
    urls = (
        "from django.urls import path\n"
        "from proj.views import ItemView\n"
        f"urlpatterns = [path('api/items/', ItemView.as_view({as_view_args}))]\n"
    )
    root = _make_app(tmp_path, settings, views)
    (root / "proj" / "urls.py").write_text(urls)
    got = _statuses(root)
    assert got[("/api/items/", "GET")] == "not_determined"
    assert got[("/api/items/", "POST")] == post_status


def test_item7_get_permissions_if_else_and_unrelated_mutator(tmp_path: Path) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    views = """
from rest_framework import permissions
from rest_framework.response import Response
from rest_framework.views import APIView

def sync_group(group, perm):
    group.permissions.add(perm)

class ItemView(APIView):
    def get_permissions(self):
        if self.request.method == "GET":
            return [permissions.AllowAny()]
        else:
            return [permissions.IsAuthenticated()]

    def get(self, request):
        return Response("ok")

    def post(self, request):
        return Response("ok")
"""
    root = _make_app(tmp_path, settings, views)
    got = _statuses(root)
    assert got[("/api/items/", "GET")] == "not_determined"
    assert got[("/api/items/", "POST")] == "protected"


@pytest.mark.parametrize(
    "views_py",
    [
        pytest.param(
            """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import ViewSet

class PlaceViewSet(ViewSet):
    OPEN_ACTIONS = {"list"}

    def get_permissions(self):
        if self.action in self.OPEN_ACTIONS:
            return [AllowAny()]
        return [IsAuthenticated()]

    def create(self, request):
        self.OPEN_ACTIONS.add("create")
        return Response("created")
""",
            id="self-attr-in-place-mutation",
        ),
        pytest.param(
            """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import ViewSet

class BaseViewSet(ViewSet):
    OPEN_ACTIONS = {"list"}

    def get_permissions(self):
        if self.action in self.OPEN_ACTIONS:
            return [AllowAny()]
        return [IsAuthenticated()]

class PlaceViewSet(BaseViewSet):
    def create(self, request):
        return Response("created")

PlaceViewSet.OPEN_ACTIONS.add("create")
""",
            id="subclass-attr-in-place-mutation",
        ),
        pytest.param(
            """
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import ViewSet

def widen(view):
    view.OPEN_ACTIONS.add("create")

class PlaceViewSet(ViewSet):
    OPEN_ACTIONS = {"list"}

    def get_permissions(self):
        if self.action in self.OPEN_ACTIONS:
            return [AllowAny()]
        return [IsAuthenticated()]

    def create(self, request):
        widen(self)
        return Response("created")
""",
            id="unnamed-ref-in-place-mutation",
        ),
    ],
)
def test_item7_get_permissions_attr_mutation_rejected(tmp_path: Path, views_py: str) -> None:
    settings = "REST_FRAMEWORK = {'DEFAULT_AUTHENTICATION_CLASSES': []}\n"
    files = {
        "proj/__init__.py": "",
        "proj/settings.py": settings,
        "proj/views.py": views_py,
        "proj/urls.py": (
            "from django.urls import path\n"
            "from proj.views import PlaceViewSet\n"
            "urlpatterns = [path('api/places/', PlaceViewSet.as_view({'post': 'create'}))]\n"
        ),
    }
    _write(tmp_path, files)
    assert _statuses(tmp_path)[("/api/places/", "POST")] == "not_determined"
